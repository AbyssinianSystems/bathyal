// SPDX-License-Identifier: GPL-3.0-or-later
//! A Wayland client for windows on screen (ADR-023), original code written from
//! the protocol specifications (`wayland.xml`, `xdg-shell.xml`). It speaks only
//! what Bathyal's windows need: shared-memory buffers, the xdg toplevel role and
//! pointer input. Events of other interfaces or opcodes are skipped by size.
//!
//! Wire format: each message is a header of two 32-bit words, the object id and
//! `size << 16 | opcode`, then 32-bit arguments in host byte order. A string is its
//! length with the NUL, the bytes, the NUL and padding to 4 bytes. File
//! descriptors travel as `SCM_RIGHTS` ancillary data, not in the message body.

use std::collections::VecDeque;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::ptr;

use platform::PointerEvent;

/// wl_display is always object 1; the registry is the first object Bathyal
/// creates.
const DISPLAY: u32 = 1;
const REGISTRY: u32 = 2;

// Request opcodes, by interface.
const DISPLAY_SYNC: u16 = 0;
const DISPLAY_GET_REGISTRY: u16 = 1;
const REGISTRY_BIND: u16 = 0;
const COMPOSITOR_CREATE_SURFACE: u16 = 0;
const SHM_CREATE_POOL: u16 = 0;
const SHM_POOL_CREATE_BUFFER: u16 = 0;
const SHM_POOL_DESTROY: u16 = 1;
const BUFFER_DESTROY: u16 = 0;
const SURFACE_DESTROY: u16 = 0;
const SURFACE_ATTACH: u16 = 1;
const SURFACE_DAMAGE: u16 = 2;
const SURFACE_COMMIT: u16 = 6;
const SEAT_GET_POINTER: u16 = 0;
const WM_BASE_GET_XDG_SURFACE: u16 = 2;
const WM_BASE_PONG: u16 = 3;
const XDG_SURFACE_DESTROY: u16 = 0;
const XDG_SURFACE_GET_TOPLEVEL: u16 = 1;
const XDG_SURFACE_ACK_CONFIGURE: u16 = 4;
const TOPLEVEL_DESTROY: u16 = 0;
const TOPLEVEL_SET_TITLE: u16 = 2;

// Event opcodes, by interface.
const DISPLAY_ERROR: u16 = 0;
const REGISTRY_GLOBAL: u16 = 0;
const CALLBACK_DONE: u16 = 0;
const BUFFER_RELEASE: u16 = 0;
const SEAT_CAPABILITIES: u16 = 0;
const POINTER_ENTER: u16 = 0;
const POINTER_LEAVE: u16 = 1;
const POINTER_MOTION: u16 = 2;
const POINTER_BUTTON: u16 = 3;
const WM_BASE_PING: u16 = 0;
const XDG_SURFACE_CONFIGURE: u16 = 0;

/// wl_seat capability bit for a pointer.
const SEAT_CAPABILITY_POINTER: u32 = 1;
/// wl_shm format: 32-bit pixels, 0xXXRRGGBB in host order, as a DIB stores them.
const SHM_FORMAT_XRGB8888: u32 = 1;
/// Linux input event codes for the pointer buttons Bathyal reports.
const BTN_LEFT: u32 = 0x110;
const BTN_RIGHT: u32 = 0x111;
const BTN_MIDDLE: u32 = 0x112;

/// How long a round trip may wait for the compositor.
const ROUNDTRIP_TIMEOUT_MS: i32 = 2000;

/// One request argument.
enum Arg<'a> {
    Uint(u32),
    Int(i32),
    Str(&'a str),
    Fd(RawFd),
}

/// A window's shared memory: two buffers of the window's size, side by side.
struct Pool {
    id: u32,
    /// Keeps the memfd open as long as the pool lives.
    _fd: OwnedFd,
    map: *mut u8,
    size: usize,
    buffers: [Buffer; 2],
}

struct Buffer {
    id: u32,
    /// Attached and not yet released by the compositor: must not be written.
    busy: bool,
}

struct Window {
    id: u32,
    surface: u32,
    xdg_surface: u32,
    toplevel: u32,
    width: u32,
    height: u32,
    /// The compositor sent the first configure, so buffers may be attached.
    configured: bool,
    pool: Pool,
    /// Pixels to show once a buffer is free or the window is configured.
    pending: Option<Vec<u32>>,
}

/// A connection to a Wayland compositor.
pub struct Wayland {
    stream: UnixStream,
    out: Vec<u8>,
    input: Vec<u8>,
    next_id: u32,
    compositor: u32,
    shm: u32,
    wm_base: u32,
    seat: u32,
    pointer: u32,
    /// The callback a round trip waits on, and whether it is done.
    sync: u32,
    synced: bool,
    windows: Vec<Window>,
    next_window: u32,
    events: VecDeque<PointerEvent>,
    /// The window under the pointer (0 for none), the pointer position in it and
    /// the buttons down.
    focus: u32,
    x: i32,
    y: i32,
    buttons: u32,
}

// SAFETY: the pool mappings are owned by the connection and touched only through
// `&mut self`.
unsafe impl Send for Wayland {}

fn protocol_error(what: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.into())
}

impl Wayland {
    /// Connect to the compositor named by `WAYLAND_DISPLAY`, relative to
    /// `XDG_RUNTIME_DIR` unless it is an absolute path.
    pub fn connect() -> io::Result<Self> {
        let display = std::env::var_os("WAYLAND_DISPLAY").ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        let path = if display.to_string_lossy().starts_with('/') {
            std::path::PathBuf::from(display)
        } else {
            let runtime = std::env::var_os("XDG_RUNTIME_DIR").ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
            std::path::Path::new(&runtime).join(display)
        };
        Self::with_stream(UnixStream::connect(path)?)
    }

    /// Set up a connection on `stream`: bind the globals Bathyal uses and get the
    /// seat's pointer.
    pub fn with_stream(stream: UnixStream) -> io::Result<Self> {
        let mut w = Self {
            stream,
            out: Vec::new(),
            input: Vec::new(),
            next_id: 2,
            compositor: 0,
            shm: 0,
            wm_base: 0,
            seat: 0,
            pointer: 0,
            sync: 0,
            synced: false,
            windows: Vec::new(),
            next_window: 1,
            events: VecDeque::new(),
            focus: 0,
            x: 0,
            y: 0,
            buttons: 0,
        };
        let registry = w.new_id();
        debug_assert_eq!(registry, REGISTRY);
        w.request(DISPLAY, DISPLAY_GET_REGISTRY, &[Arg::Uint(registry)])?;
        // The first round trip lists the globals (and binds them as they come);
        // the second gets the seat's capabilities.
        w.roundtrip()?;
        if w.compositor == 0 || w.shm == 0 || w.wm_base == 0 {
            return Err(protocol_error("the compositor lacks wl_compositor, wl_shm or xdg_wm_base"));
        }
        w.roundtrip()?;
        Ok(w)
    }

    fn new_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    /// Queue a request, or send it at once with its file descriptor.
    fn request(&mut self, object: u32, opcode: u16, args: &[Arg<'_>]) -> io::Result<()> {
        let start = self.out.len();
        self.out.extend_from_slice(&object.to_ne_bytes());
        self.out.extend_from_slice(&[0; 4]);
        let mut fd = None;
        for arg in args {
            match *arg {
                Arg::Uint(v) => self.out.extend_from_slice(&v.to_ne_bytes()),
                Arg::Int(v) => self.out.extend_from_slice(&v.to_ne_bytes()),
                Arg::Str(s) => {
                    self.out.extend_from_slice(&(s.len() as u32 + 1).to_ne_bytes());
                    self.out.extend_from_slice(s.as_bytes());
                    self.out.push(0);
                    while !self.out.len().is_multiple_of(4) {
                        self.out.push(0);
                    }
                }
                Arg::Fd(f) => fd = Some(f),
            }
        }
        let size = self.out.len() - start;
        let word = (size as u32) << 16 | u32::from(opcode);
        self.out[start + 4..start + 8].copy_from_slice(&word.to_ne_bytes());
        match fd {
            Some(fd) => self.send_with_fd(fd),
            None => Ok(()),
        }
    }

    /// Send everything queued, with `fd` attached to it.
    fn send_with_fd(&mut self, fd: RawFd) -> io::Result<()> {
        let mut iov = libc::iovec { iov_base: self.out.as_mut_ptr().cast(), iov_len: self.out.len() };
        // SAFETY: CMSG_SPACE is a pure size computation.
        let space = unsafe { libc::CMSG_SPACE(core::mem::size_of::<RawFd>() as u32) } as usize;
        let mut control = vec![0u8; space];
        // SAFETY: an all-zero msghdr is valid; the fields set below point at live
        // buffers.
        let mut msg: libc::msghdr = unsafe { core::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        // SAFETY: the control buffer holds one cmsghdr with room for one fd.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(core::mem::size_of::<RawFd>() as u32) as _;
            ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>(), fd);
        }
        // SAFETY: msg describes the buffers above.
        let sent = unsafe { libc::sendmsg(self.stream.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        let sent = sent as usize;
        self.out.drain(..sent);
        // The descriptor went with the first byte; the rest is ordinary data.
        self.flush()
    }

    /// Send everything queued.
    pub fn flush(&mut self) -> io::Result<()> {
        if !self.out.is_empty() {
            self.stream.write_all(&self.out)?;
            self.out.clear();
        }
        Ok(())
    }

    /// Read what the compositor sent within `timeout_ms` (0: only what is already
    /// there) and handle it. Returns whether anything arrived.
    fn read_events(&mut self, timeout_ms: i32) -> io::Result<bool> {
        let mut pfd = libc::pollfd { fd: self.stream.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid pollfd.
        let ready = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if ready < 0 {
            let e = io::Error::last_os_error();
            return if e.kind() == io::ErrorKind::Interrupted { Ok(false) } else { Err(e) };
        }
        if ready == 0 {
            return Ok(false);
        }
        let mut buf = [0u8; 4096];
        // SAFETY: recv into a local buffer.
        let n = unsafe { libc::recv(self.stream.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) };
        if n < 0 {
            let e = io::Error::last_os_error();
            return if e.kind() == io::ErrorKind::WouldBlock { Ok(false) } else { Err(e) };
        }
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        self.input.extend_from_slice(&buf[..n as usize]);
        self.dispatch()?;
        Ok(true)
    }

    /// Handle every complete event in the input buffer.
    fn dispatch(&mut self) -> io::Result<()> {
        let mut at = 0;
        while self.input.len() - at >= 8 {
            let object = word(&self.input, at);
            let header = word(&self.input, at + 4);
            let size = (header >> 16) as usize;
            if size < 8 || !size.is_multiple_of(4) {
                return Err(protocol_error("bad event size"));
            }
            if self.input.len() - at < size {
                break;
            }
            let body = self.input[at + 8..at + size].to_vec();
            at += size;
            self.event(object, header as u16, &body)?;
        }
        self.input.drain(..at);
        self.flush()
    }

    fn event(&mut self, object: u32, opcode: u16, body: &[u8]) -> io::Result<()> {
        let arg = |i: usize| body.get(4 * i..4 * i + 4).map_or(0, |b| u32::from_ne_bytes([b[0], b[1], b[2], b[3]]));
        if object == DISPLAY {
            if opcode == DISPLAY_ERROR {
                let message = string_at(body, 8).unwrap_or_default();
                return Err(protocol_error(format!("compositor error on object {} code {}: {message}", arg(0), arg(1))));
            }
            // delete_id: ids are never reused here, so there is nothing to free.
            return Ok(());
        }
        if object == REGISTRY && opcode == REGISTRY_GLOBAL {
            let (name, interface) = (arg(0), string_at(body, 4).unwrap_or_default());
            let version_at = 4 + 4 + (interface.len() + 1).div_ceil(4) * 4;
            let version = arg(version_at / 4);
            let id = self.next_id;
            let (slot, max) = match interface.as_str() {
                "wl_compositor" => (&mut self.compositor, 4),
                "wl_shm" => (&mut self.shm, 1),
                "xdg_wm_base" => (&mut self.wm_base, 1),
                "wl_seat" => (&mut self.seat, 1),
                _ => return Ok(()),
            };
            if *slot != 0 {
                return Ok(());
            }
            *slot = id;
            self.next_id += 1;
            return self.request(
                REGISTRY,
                REGISTRY_BIND,
                &[Arg::Uint(name), Arg::Str(&interface), Arg::Uint(version.min(max)), Arg::Uint(id)],
            );
        }
        if object == self.sync && self.sync != 0 && opcode == CALLBACK_DONE {
            self.synced = true;
            return Ok(());
        }
        if object == self.wm_base && opcode == WM_BASE_PING {
            return self.request(self.wm_base, WM_BASE_PONG, &[Arg::Uint(arg(0))]);
        }
        if object == self.seat && opcode == SEAT_CAPABILITIES {
            if arg(0) & SEAT_CAPABILITY_POINTER != 0 && self.pointer == 0 {
                self.pointer = self.new_id();
                return self.request(self.seat, SEAT_GET_POINTER, &[Arg::Uint(self.pointer)]);
            }
            return Ok(());
        }
        if object == self.pointer && self.pointer != 0 {
            return self.pointer_event(opcode, &arg);
        }
        if let Some(i) = self.windows.iter().position(|w| w.xdg_surface == object) {
            if opcode == XDG_SURFACE_CONFIGURE {
                let xdg = self.windows[i].xdg_surface;
                self.request(xdg, XDG_SURFACE_ACK_CONFIGURE, &[Arg::Uint(arg(0))])?;
                self.windows[i].configured = true;
                return self.present_pending(i);
            }
            return Ok(());
        }
        for i in 0..self.windows.len() {
            if let Some(b) = self.windows[i].pool.buffers.iter_mut().find(|b| b.id == object) {
                if opcode == BUFFER_RELEASE {
                    b.busy = false;
                    return self.present_pending(i);
                }
                return Ok(());
            }
        }
        // Surface enter and leave, toplevel configure and close, shm formats.
        Ok(())
    }

    fn pointer_event(&mut self, opcode: u16, arg: &dyn Fn(usize) -> u32) -> io::Result<()> {
        // wl_fixed_t: 24.8 signed fixed point.
        let fixed = |v: u32| (v as i32) >> 8;
        match opcode {
            POINTER_ENTER => {
                let surface = arg(1);
                self.focus = self.windows.iter().find(|w| w.surface == surface).map_or(0, |w| w.id);
                (self.x, self.y) = (fixed(arg(2)), fixed(arg(3)));
            }
            POINTER_LEAVE => {
                self.focus = 0;
                return Ok(());
            }
            POINTER_MOTION => (self.x, self.y) = (fixed(arg(1)), fixed(arg(2))),
            POINTER_BUTTON => {
                let bit = match arg(2) {
                    BTN_LEFT => 1,
                    BTN_RIGHT => 2,
                    BTN_MIDDLE => 4,
                    _ => return Ok(()),
                };
                if arg(3) == 1 {
                    self.buttons |= bit;
                } else {
                    self.buttons &= !bit;
                }
            }
            _ => return Ok(()),
        }
        if self.focus != 0 {
            self.events.push_back(PointerEvent { window: self.focus, x: self.x, y: self.y, buttons: self.buttons });
        }
        Ok(())
    }

    /// Send everything and wait until the compositor has handled it.
    fn roundtrip(&mut self) -> io::Result<()> {
        self.sync = self.new_id();
        self.synced = false;
        self.request(DISPLAY, DISPLAY_SYNC, &[Arg::Uint(self.sync)])?;
        self.flush()?;
        while !self.synced {
            if !self.read_events(ROUNDTRIP_TIMEOUT_MS)? {
                return Err(io::Error::from(io::ErrorKind::TimedOut));
            }
        }
        self.sync = 0;
        Ok(())
    }

    /// Create a toplevel window of `width` by `height` pixels. Returns its id.
    pub fn show(&mut self, width: u32, height: u32) -> io::Result<u32> {
        let (width, height) = (width.max(1), height.max(1));
        let pool = self.create_pool(width, height)?;
        let surface = self.new_id();
        self.request(self.compositor, COMPOSITOR_CREATE_SURFACE, &[Arg::Uint(surface)])?;
        let xdg_surface = self.new_id();
        self.request(self.wm_base, WM_BASE_GET_XDG_SURFACE, &[Arg::Uint(xdg_surface), Arg::Uint(surface)])?;
        let toplevel = self.new_id();
        self.request(xdg_surface, XDG_SURFACE_GET_TOPLEVEL, &[Arg::Uint(toplevel)])?;
        self.request(toplevel, TOPLEVEL_SET_TITLE, &[Arg::Str("Bathyal")])?;
        // The first commit carries no buffer; the compositor answers with configure.
        self.request(surface, SURFACE_COMMIT, &[])?;
        let id = self.next_window;
        self.next_window += 1;
        self.windows.push(Window { id, surface, xdg_surface, toplevel, width, height, configured: false, pool, pending: None });
        self.flush()?;
        Ok(id)
    }

    fn create_pool(&mut self, width: u32, height: u32) -> io::Result<Pool> {
        let one = width as usize * height as usize * 4;
        let size = one * 2;
        // SAFETY: memfd_create with a static name.
        let raw = unsafe { libc::memfd_create(c"bathyal-window".as_ptr(), libc::MFD_CLOEXEC) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a descriptor memfd_create just returned and nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: plain calls on our own descriptor.
        let map = unsafe {
            if libc::ftruncate(raw, size as libc::off_t) != 0 {
                return Err(io::Error::last_os_error());
            }
            libc::mmap(ptr::null_mut(), size, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED, raw, 0)
        };
        if map == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let id = self.new_id();
        self.request(self.shm, SHM_CREATE_POOL, &[Arg::Uint(id), Arg::Fd(raw), Arg::Int(size as i32)])?;
        let mut buffers = [Buffer { id: 0, busy: false }, Buffer { id: 0, busy: false }];
        for (i, b) in buffers.iter_mut().enumerate() {
            b.id = self.new_id();
            let args = [
                Arg::Uint(b.id),
                Arg::Int((i * one) as i32),
                Arg::Int(width as i32),
                Arg::Int(height as i32),
                Arg::Int(width as i32 * 4),
                Arg::Uint(SHM_FORMAT_XRGB8888),
            ];
            self.request(id, SHM_POOL_CREATE_BUFFER, &args)?;
        }
        Ok(Pool { id, _fd: fd, map: map.cast(), size, buffers })
    }

    /// Show `pixels` (rows `stride` pixels apart) in window `id`, now if a buffer
    /// is free, else as soon as one is.
    pub fn present(&mut self, id: u32, pixels: &[u32], width: u32, height: u32, stride: u32) -> io::Result<()> {
        let Some(i) = self.windows.iter().position(|w| w.id == id) else {
            return Ok(());
        };
        let w = &mut self.windows[i];
        let mut frame = vec![0u32; w.width as usize * w.height as usize];
        let rows = height.min(w.height) as usize;
        let cols = width.min(w.width) as usize;
        for y in 0..rows {
            let src = y * stride as usize;
            if let Some(row) = pixels.get(src..src + cols) {
                frame[y * w.width as usize..][..cols].copy_from_slice(row);
            }
        }
        w.pending = Some(frame);
        self.present_pending(i)
    }

    fn present_pending(&mut self, i: usize) -> io::Result<()> {
        let w = &mut self.windows[i];
        if !w.configured || w.pending.is_none() {
            return Ok(());
        }
        let Some(b) = w.pool.buffers.iter().position(|b| !b.busy) else {
            return Ok(());
        };
        let frame = w.pending.take().unwrap_or_default();
        let one = w.width as usize * w.height as usize;
        // SAFETY: buffer `b` covers pixels [b * one, (b + 1) * one) of the mapping,
        // and the compositor does not read it until it is attached below.
        unsafe { ptr::copy_nonoverlapping(frame.as_ptr(), w.pool.map.cast::<u32>().add(b * one), one) };
        w.pool.buffers[b].busy = true;
        let (surface, buffer, width, height) = (w.surface, w.pool.buffers[b].id, w.width as i32, w.height as i32);
        self.request(surface, SURFACE_ATTACH, &[Arg::Uint(buffer), Arg::Int(0), Arg::Int(0)])?;
        self.request(surface, SURFACE_DAMAGE, &[Arg::Int(0), Arg::Int(0), Arg::Int(width), Arg::Int(height)])?;
        self.request(surface, SURFACE_COMMIT, &[])?;
        self.flush()
    }

    pub fn destroy(&mut self, id: u32) -> io::Result<()> {
        let Some(i) = self.windows.iter().position(|w| w.id == id) else {
            return Ok(());
        };
        let w = self.windows.remove(i);
        if self.focus == id {
            self.focus = 0;
        }
        self.request(w.toplevel, TOPLEVEL_DESTROY, &[])?;
        self.request(w.xdg_surface, XDG_SURFACE_DESTROY, &[])?;
        self.request(w.surface, SURFACE_DESTROY, &[])?;
        for b in &w.pool.buffers {
            self.request(b.id, BUFFER_DESTROY, &[])?;
        }
        self.request(w.pool.id, SHM_POOL_DESTROY, &[])?;
        // SAFETY: the pool's own mapping; the compositor keeps its own.
        unsafe { libc::munmap(w.pool.map.cast(), w.pool.size) };
        self.flush()
    }

    /// The next pointer event, reading what the compositor has sent so far.
    pub fn poll(&mut self) -> io::Result<Option<PointerEvent>> {
        if self.events.is_empty() {
            while self.read_events(0)? {}
        }
        Ok(self.events.pop_front())
    }
}

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// The string argument at byte offset `at` of an event body, without its NUL.
fn string_at(body: &[u8], at: usize) -> Option<String> {
    let len = word(body.get(at..at + 4)?, 0) as usize;
    let bytes = body.get(at + 4..at + 4 + len.checked_sub(1)?)?;
    Some(String::from_utf8_lossy(bytes).into_owned())
}

#[cfg(test)]
mod tests {
    //! A scripted compositor on a socket pair: it checks the requests Bathyal sends
    //! and feeds it globals, configure, ping and pointer events (ADR-023).

    use super::*;
    use std::time::{Duration, Instant};

    struct Compositor {
        stream: UnixStream,
        input: Vec<u8>,
        fds: Vec<OwnedFd>,
    }

    /// A request as the compositor sees it: object, opcode, body words.
    struct Request {
        object: u32,
        opcode: u16,
        words: Vec<u32>,
    }

    impl Request {
        /// The string argument starting at word `at`.
        fn string(&self, at: usize) -> String {
            let bytes: Vec<u8> = self.words[at..].iter().flat_map(|w| w.to_ne_bytes()).collect();
            string_at(&bytes, 0).unwrap()
        }
    }

    fn encode_str(s: &str) -> Vec<u32> {
        let mut bytes = s.as_bytes().to_vec();
        bytes.push(0);
        while !bytes.len().is_multiple_of(4) {
            bytes.push(0);
        }
        let mut words = vec![s.len() as u32 + 1];
        words.extend(bytes.chunks(4).map(|c| u32::from_ne_bytes([c[0], c[1], c[2], c[3]])));
        words
    }

    impl Compositor {
        fn send(&mut self, object: u32, opcode: u16, words: &[u32]) {
            let size = 8 + 4 * words.len() as u32;
            let mut out = vec![object, size << 16 | u32::from(opcode)];
            out.extend_from_slice(words);
            let bytes: Vec<u8> = out.iter().flat_map(|w| w.to_ne_bytes()).collect();
            self.stream.write_all(&bytes).unwrap();
        }

        /// The next request, waiting up to five seconds. File descriptors that come
        /// with it are kept in `fds`.
        fn next(&mut self) -> Request {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if self.input.len() >= 8 {
                    let size = (word(&self.input, 4) >> 16) as usize;
                    if self.input.len() >= size {
                        let words = (8..size).step_by(4).map(|at| word(&self.input, at)).collect();
                        let r = Request { object: word(&self.input, 0), opcode: word(&self.input, 4) as u16, words };
                        self.input.drain(..size);
                        return r;
                    }
                }
                assert!(Instant::now() < deadline, "no request from the client");
                self.receive();
            }
        }

        fn receive(&mut self) {
            let mut buf = [0u8; 4096];
            let mut control = [0u8; 64];
            let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
            // SAFETY: a zeroed msghdr pointing at local buffers.
            let mut msg: libc::msghdr = unsafe { core::mem::zeroed() };
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = control.len() as _;
            let mut pfd = libc::pollfd { fd: self.stream.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: valid pollfd and msghdr.
            let n = unsafe {
                if libc::poll(&mut pfd, 1, 100) <= 0 {
                    return;
                }
                libc::recvmsg(self.stream.as_raw_fd(), &mut msg, 0)
            };
            assert!(n > 0, "client hung up");
            self.input.extend_from_slice(&buf[..n as usize]);
            // SAFETY: walking the control messages recvmsg filled in.
            unsafe {
                let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
                while !cmsg.is_null() {
                    if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                        let fd = ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>());
                        self.fds.push(OwnedFd::from_raw_fd(fd));
                    }
                    cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
                }
            }
        }

        fn expect(&mut self, object: u32, opcode: u16) -> Request {
            let r = self.next();
            assert_eq!((r.object, r.opcode), (object, opcode), "unexpected request");
            r
        }
    }

    #[test]
    fn window_and_pointer_through_a_scripted_compositor() {
        let (client_end, server_end) = UnixStream::pair().unwrap();
        let pixels: Vec<u32> = (0..8).map(|i| 0x0010_2030 + i).collect();
        let shown = pixels.clone();
        let client = std::thread::spawn(move || {
            let mut w = Wayland::with_stream(client_end).unwrap();
            let id = w.show(4, 2).unwrap();
            w.present(id, &shown, 4, 2, 4).unwrap();
            let mut events = Vec::new();
            let deadline = Instant::now() + Duration::from_secs(5);
            while events.len() < 3 && Instant::now() < deadline {
                match w.poll().unwrap() {
                    Some(e) => events.push(e),
                    None => std::thread::sleep(Duration::from_millis(1)),
                }
            }
            w.destroy(id).unwrap();
            (id, events)
        });

        let mut c = Compositor { stream: server_end, input: Vec::new(), fds: Vec::new() };
        // Globals.
        c.expect(DISPLAY, DISPLAY_GET_REGISTRY);
        let sync = c.expect(DISPLAY, DISPLAY_SYNC).words[0];
        for (name, interface, version) in [(1, "wl_compositor", 5), (2, "wl_output", 4), (3, "wl_shm", 1), (4, "xdg_wm_base", 5), (5, "wl_seat", 7)] {
            let mut words = vec![name];
            words.extend(encode_str(interface));
            words.push(version);
            c.send(REGISTRY, REGISTRY_GLOBAL, &words);
        }
        c.send(sync, CALLBACK_DONE, &[0]);
        // Binds, at most the versions Bathyal speaks; wl_output is not bound.
        let mut ids = std::collections::HashMap::new();
        for _ in 0..4 {
            let r = c.expect(REGISTRY, REGISTRY_BIND);
            let interface = r.string(1);
            let after = 1 + 1 + (interface.len() + 1).div_ceil(4);
            ids.insert(interface.clone(), (r.words[after], r.words[after + 1]));
        }
        assert_eq!(ids["wl_compositor"].0, 4);
        assert_eq!(ids["xdg_wm_base"].0, 1);
        assert_eq!(ids["wl_seat"].0, 1);
        let (compositor, shm, wm_base, seat) =
            (ids["wl_compositor"].1, ids["wl_shm"].1, ids["xdg_wm_base"].1, ids["wl_seat"].1);
        let sync = c.expect(DISPLAY, DISPLAY_SYNC).words[0];
        c.send(seat, SEAT_CAPABILITIES, &[SEAT_CAPABILITY_POINTER]);
        c.send(sync, CALLBACK_DONE, &[0]);
        let pointer = c.expect(seat, SEAT_GET_POINTER).words[0];

        // The window: a pool of two 4x2 XRGB buffers, a surface with the toplevel
        // role, and a first commit without a buffer.
        let pool = c.expect(shm, SHM_CREATE_POOL);
        assert_eq!(pool.words[1], 64);
        let memfd = c.fds.pop().expect("the pool's memfd");
        let mut buffers = Vec::new();
        for offset in [0, 32] {
            let b = c.expect(pool.words[0], SHM_POOL_CREATE_BUFFER);
            assert_eq!(&b.words[1..], &[offset, 4, 2, 16, SHM_FORMAT_XRGB8888]);
            buffers.push(b.words[0]);
        }
        let surface = c.expect(compositor, COMPOSITOR_CREATE_SURFACE).words[0];
        let xdg = c.expect(wm_base, WM_BASE_GET_XDG_SURFACE);
        assert_eq!(xdg.words[1], surface);
        let toplevel = c.expect(xdg.words[0], XDG_SURFACE_GET_TOPLEVEL).words[0];
        c.expect(toplevel, TOPLEVEL_SET_TITLE);
        c.expect(surface, SURFACE_COMMIT);

        // Nothing is attached before configure; after it, the pending frame is.
        c.send(xdg.words[0], XDG_SURFACE_CONFIGURE, &[77]);
        assert_eq!(c.expect(xdg.words[0], XDG_SURFACE_ACK_CONFIGURE).words, [77]);
        assert_eq!(c.expect(surface, SURFACE_ATTACH).words, [buffers[0], 0, 0]);
        assert_eq!(c.expect(surface, SURFACE_DAMAGE).words, [0, 0, 4, 2]);
        c.expect(surface, SURFACE_COMMIT);
        let mut shown = [0u32; 8];
        // SAFETY: reading the first buffer of the client's 64-byte pool.
        unsafe {
            let map = libc::mmap(ptr::null_mut(), 64, libc::PROT_READ, libc::MAP_SHARED, memfd.as_raw_fd(), 0);
            assert_ne!(map, libc::MAP_FAILED);
            ptr::copy_nonoverlapping(map.cast::<u32>(), shown.as_mut_ptr(), 8);
            libc::munmap(map, 64);
        }
        assert_eq!(shown.to_vec(), pixels);

        // Ping, then the pointer enters at (1.5, 1), presses the left button and
        // moves; an unknown event in between is skipped.
        c.send(wm_base, WM_BASE_PING, &[9]);
        c.send(pointer, POINTER_ENTER, &[1, surface, 3 << 7, 1 << 8]);
        c.send(pointer, 5, &[]);
        c.send(pointer, POINTER_BUTTON, &[2, 100, BTN_LEFT, 1]);
        c.send(pointer, POINTER_MOTION, &[101, 3 << 8, 1 << 8]);
        assert_eq!(c.expect(wm_base, WM_BASE_PONG).words, [9]);

        // Destroy: role objects first, then the surface, buffers and pool.
        c.expect(toplevel, TOPLEVEL_DESTROY);
        c.expect(xdg.words[0], XDG_SURFACE_DESTROY);
        c.expect(surface, SURFACE_DESTROY);
        c.expect(buffers[0], BUFFER_DESTROY);
        c.expect(buffers[1], BUFFER_DESTROY);
        c.expect(pool.words[0], SHM_POOL_DESTROY);

        let (id, events) = client.join().unwrap();
        assert_eq!(
            events,
            [
                PointerEvent { window: id, x: 1, y: 1, buttons: 0 },
                PointerEvent { window: id, x: 1, y: 1, buttons: 1 },
                PointerEvent { window: id, x: 3, y: 1, buttons: 1 },
            ]
        );
    }

    #[test]
    fn compositor_error_ends_the_connection() {
        let (client_end, server_end) = UnixStream::pair().unwrap();
        let client = std::thread::spawn(move || Wayland::with_stream(client_end).err().map(|e| e.to_string()));
        let mut c = Compositor { stream: server_end, input: Vec::new(), fds: Vec::new() };
        c.expect(DISPLAY, DISPLAY_GET_REGISTRY);
        c.expect(DISPLAY, DISPLAY_SYNC);
        let mut words = vec![DISPLAY, 3];
        words.extend(encode_str("bad request"));
        c.send(DISPLAY, DISPLAY_ERROR, &words);
        let error = client.join().unwrap().expect("an error");
        assert!(error.contains("bad request"), "{error}");
    }
}
