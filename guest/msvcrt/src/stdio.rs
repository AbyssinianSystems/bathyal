// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! Standard I/O: low-level file descriptors and FILE streams over kernel32 handles.
//!
//! Original, from the C standard and Microsoft's C runtime documentation. As in
//! msvcrt, newline translation belongs to the descriptor: in text mode (the
//! default) writing `\n` writes `\r\n`, and reading drops the `\r` of `\r\n` and
//! stops at Ctrl+Z. Streams buffer 4 KiB, except stderr and console streams, which
//! are unbuffered. FILE has msvcrt's documented `_iobuf` layout and flag values
//! where programs can see them: MinGW's static code sets and clears `_IOLOCKED`
//! (0x8000) in `_flag` around stream calls, and treats streams past `_iob[19]` as
//! `_FILEX`, a FILE with a lock after it. So `_iob` has msvcrt's 20 entries. Each
//! stream call holds that stream's lock (`_lock(16 + index)`), as msvcrt's do, so
//! threads may share a stream; opening a stream and first-use setup hold lock 1.
//! A descriptor used directly is not locked. `ftell` on a text-mode stream counts
//! bytes as read after translation.

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_BROKEN_PIPE, ERROR_FILE_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, GENERIC_READ,
    GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, FILE_TYPE_CHAR, OPEN_ALWAYS, OPEN_EXISTING};
use windows_sys::Win32::System::Console::{STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};

use crate::misc::{set_errno, EBADF, EINVAL};
use crate::{heap, not_implemented};

#[cfg_attr(target_arch = "x86", link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated"))]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> HANDLE;
    fn GetFileType(file: HANDLE) -> u32;
    fn ReadFile(file: HANDLE, buffer: *mut c_void, length: u32, read: *mut u32, overlapped: *mut c_void) -> i32;
    fn WriteFile(file: HANDLE, buffer: *const c_void, length: u32, written: *mut u32, overlapped: *mut c_void) -> i32;
    fn CreateFileW(name: *const u16, access: u32, share: u32, security: *const c_void, creation: u32, flags: u32, template: HANDLE) -> HANDLE;
    fn CloseHandle(handle: HANDLE) -> i32;
    fn SetFilePointerEx(file: HANDLE, distance: i64, new_position: *mut i64, method: u32) -> i32;
    fn GetLastError() -> u32;
}

const ENOENT: i32 = 2;
const EACCES: i32 = 13;
const EEXIST: i32 = 17;
const EMFILE: i32 = 24;
const EOF: i32 = -1;

/// Map a Win32 error to errno, as msvcrt's documented `_doserrno` mapping does for
/// the errors file calls give.
fn errno_from_win32(error: u32) -> i32 {
    match error {
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => ENOENT,
        ERROR_ACCESS_DENIED => EACCES,
        ERROR_FILE_EXISTS | ERROR_ALREADY_EXISTS => EEXIST,
        _ => EINVAL,
    }
}

// ---- file descriptors ----

const FD_OPEN: u8 = 0x01;
const FD_EOF: u8 = 0x02;
const FD_DEVICE: u8 = 0x40;
const FD_TEXT: u8 = 0x80;
const MAX_FDS: usize = 64;

pub const O_TEXT: i32 = 0x4000;
pub const O_BINARY: i32 = 0x8000;
const O_WTEXT: i32 = 0x10000;
const O_U16TEXT: i32 = 0x20000;
const O_U8TEXT: i32 = 0x40000;

#[derive(Clone, Copy)]
struct Fd {
    handle: HANDLE,
    flags: u8,
    /// A byte read ahead while looking for the `\n` of `\r\n`, or -1.
    peek: i16,
}

const CLOSED: Fd = Fd { handle: ptr::null_mut(), flags: 0, peek: -1 };
static mut FDS: [Fd; MAX_FDS] = [CLOSED; MAX_FDS];
static STD_READY: AtomicBool = AtomicBool::new(false);

/// The lock that guards opening streams and descriptors and first-use setup.
const OPEN_LOCK: i32 = 1;
/// msvcrt's lock number for `_iob[0]`; stream `i` uses `STREAM_LOCKS + i`.
const STREAM_LOCKS: i32 = 16;

/// Holds a lock from crate::misc for its lifetime.
struct Held(i32);

impl Held {
    fn new(number: i32) -> Self {
        crate::misc::_lock(number);
        Self(number)
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        crate::misc::_unlock(self.0);
    }
}

/// Lock the stream `f` for one call, if it is one of `_iob`'s.
fn lock_stream(f: *mut FILE) -> Option<Held> {
    let index = (f as usize).checked_sub(iob() as usize)? / size_of::<FILE>();
    (index < MAX_STREAMS && (f as usize - iob() as usize).is_multiple_of(size_of::<FILE>())).then(|| Held::new(STREAM_LOCKS + index as i32))
}

fn fds() -> &'static mut [Fd; MAX_FDS] {
    // SAFETY: entries change under a stream's lock or OPEN_LOCK (see the module
    // note). The standard descriptors are opened on first use.
    unsafe {
        let fds = (&raw mut FDS).as_mut().unwrap_unchecked();
        if !STD_READY.load(Ordering::Acquire) {
            let _open = Held::new(OPEN_LOCK);
            if STD_READY.load(Ordering::Relaxed) {
                return fds;
            }
            // Windows' msvcrt sets these up before main, so the program's last
            // error never sees GetFileType clear it.
            crate::misc::keep_last_error(|| {
                for (fd, which) in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE].into_iter().enumerate() {
                    let handle = GetStdHandle(which);
                    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                        continue;
                    }
                    let device = if GetFileType(handle) == FILE_TYPE_CHAR { FD_DEVICE } else { 0 };
                    fds[fd] = Fd { handle, flags: FD_OPEN | FD_TEXT | device, peek: -1 };
                }
            });
            STD_READY.store(true, Ordering::Release);
        }
        fds
    }
}

fn fd_entry(fd: i32) -> Option<&'static mut Fd> {
    let fd = usize::try_from(fd).ok().filter(|&f| f < MAX_FDS)?;
    let entry = &mut fds()[fd];
    (entry.flags & FD_OPEN != 0).then_some(entry)
}

fn open_fd(handle: HANDLE, text: bool) -> Option<i32> {
    let fds = fds();
    let index = fds.iter().position(|f| f.flags & FD_OPEN == 0)?;
    fds[index] = Fd { handle, flags: FD_OPEN | if text { FD_TEXT } else { 0 }, peek: -1 };
    Some(index as i32)
}

fn raw_write(handle: HANDLE, bytes: &[u8]) -> bool {
    let mut done = 0;
    while done < bytes.len() {
        let mut written = 0;
        let chunk = (bytes.len() - done).min(u32::MAX as usize) as u32;
        // SAFETY: the slice is valid for reads.
        if unsafe { WriteFile(handle, bytes[done..].as_ptr().cast(), chunk, &mut written, ptr::null_mut()) } == 0 || written == 0 {
            return false;
        }
        done += written as usize;
    }
    true
}

/// Write to a descriptor, translating `\n` to `\r\n` in text mode.
fn fd_write(fd: i32, bytes: &[u8]) -> Result<(), ()> {
    let Some(entry) = fd_entry(fd) else {
        set_errno(EBADF);
        return Err(());
    };
    if entry.flags & FD_TEXT == 0 {
        return if raw_write(entry.handle, bytes) { Ok(()) } else { Err(()) };
    }
    let mut out = [0u8; 1024];
    let mut n = 0;
    for &b in bytes {
        if n + 2 > out.len() {
            if !raw_write(entry.handle, &out[..n]) {
                return Err(());
            }
            n = 0;
        }
        if b == b'\n' {
            out[n] = b'\r';
            n += 1;
        }
        out[n] = b;
        n += 1;
    }
    if raw_write(entry.handle, &out[..n]) { Ok(()) } else { Err(()) }
}

fn raw_read(handle: HANDLE, buf: &mut [u8]) -> Result<usize, ()> {
    let mut read = 0;
    let len = buf.len().min(u32::MAX as usize) as u32;
    // SAFETY: the slice is valid for writes.
    if unsafe { ReadFile(handle, buf.as_mut_ptr().cast(), len, &mut read, ptr::null_mut()) } == 0 {
        // SAFETY: plain kernel32 call. A broken pipe is the end of input.
        return if unsafe { GetLastError() } == ERROR_BROKEN_PIPE { Ok(0) } else { Err(()) };
    }
    Ok(read as usize)
}

/// Read from a descriptor; in text mode `\r\n` becomes `\n` and Ctrl+Z ends input.
/// Ok(0) is the end of input.
fn fd_read(fd: i32, buf: &mut [u8]) -> Result<usize, ()> {
    let Some(entry) = fd_entry(fd) else {
        set_errno(EBADF);
        return Err(());
    };
    if buf.is_empty() || entry.flags & FD_EOF != 0 {
        return Ok(0);
    }
    let mut n = 0;
    if entry.peek >= 0 {
        buf[0] = entry.peek as u8;
        entry.peek = -1;
        n = 1;
    }
    if n < buf.len() {
        n += raw_read(entry.handle, &mut buf[n..])?;
    }
    if entry.flags & FD_TEXT == 0 || n == 0 {
        return Ok(n);
    }
    let (mut src, mut dst) = (0, 0);
    while src < n {
        let b = buf[src];
        src += 1;
        if b == 0x1A && entry.flags & FD_DEVICE == 0 {
            entry.flags |= FD_EOF;
            break;
        }
        if b == b'\r' {
            // Look at the next byte, reading one more if this was the last.
            let next = if src < n {
                Some(buf[src])
            } else {
                let mut one = [0u8];
                match raw_read(entry.handle, &mut one)? {
                    0 => None,
                    _ => {
                        if one[0] != b'\n' {
                            entry.peek = i16::from(one[0]);
                        }
                        Some(one[0])
                    }
                }
            };
            if next == Some(b'\n') {
                if src < n {
                    src += 1;
                }
                buf[dst] = b'\n';
                dst += 1;
                continue;
            }
        }
        buf[dst] = b;
        dst += 1;
    }
    Ok(dst)
}

fn fd_seek(fd: i32, offset: i64, whence: i32) -> Result<i64, ()> {
    let Some(entry) = fd_entry(fd) else {
        set_errno(EBADF);
        return Err(());
    };
    let mut position = 0;
    // SAFETY: plain kernel32 call; whence values equal FILE_BEGIN/CURRENT/END.
    if unsafe { SetFilePointerEx(entry.handle, offset, &mut position, whence as u32) } == 0 {
        set_errno(EINVAL);
        return Err(());
    }
    entry.flags &= !FD_EOF;
    entry.peek = -1;
    Ok(position)
}

/// Set a descriptor's translation mode; returns the previous one. The UTF-16 and
/// UTF-8 modes are not implemented.
#[unsafe(no_mangle)]
pub extern "C" fn _setmode(fd: i32, mode: i32) -> i32 {
    let Some(entry) = fd_entry(fd) else {
        set_errno(EBADF);
        return -1;
    };
    let old = if entry.flags & FD_TEXT != 0 { O_TEXT } else { O_BINARY };
    match mode {
        O_TEXT => entry.flags |= FD_TEXT,
        O_BINARY => entry.flags &= !FD_TEXT,
        O_WTEXT | O_U16TEXT | O_U8TEXT => {
            not_implemented("msvcrt._setmode (Unicode modes)");
            return -1;
        }
        _ => {
            set_errno(EINVAL);
            return -1;
        }
    }
    old
}

/// Nonzero for a character device: a console or NUL.
#[unsafe(no_mangle)]
pub extern "C" fn _isatty(fd: i32) -> i32 {
    match fd_entry(fd) {
        Some(entry) => i32::from(entry.flags & FD_DEVICE != 0) * FD_DEVICE as i32,
        None => {
            set_errno(EBADF);
            0
        }
    }
}

// ---- streams ----

// msvcrt's `_flag` bits: _IOREAD, _IOWRT, _IONBF, _IOMYBUF, _IOEOF, _IOERR, _IORW.
const S_READ: u32 = 0x1;
const S_WRITE: u32 = 0x2;
const S_NOBUF: u32 = 0x4;
const S_MYBUF: u32 = 0x8;
const S_EOF: u32 = 0x10;
const S_ERR: u32 = 0x20;
const S_RW: u32 = 0x80;
// Bathyal's own, above msvcrt's bits (0x8000 is MinGW's _IOLOCKED).
const S_APPEND: u32 = 0x1_0000;
/// The buffer holds data read (`pos..len` unread) or data to write (`..pos`).
const S_READING: u32 = 0x2_0000;
const S_WRITING: u32 = 0x4_0000;
/// A stream is open when it may read or write, as in msvcrt.
const S_OPEN: u32 = S_READ | S_WRITE | S_RW;

const BUFSIZ: u32 = 4096;
const IOFBF: i32 = 0;
const IOLBF: i32 = 0x40;
const IONBF: i32 = 4;

/// msvcrt's `_iobuf`. `_flag`, `_file`, `_base` and `_bufsiz` hold what their names
/// say; Bathyal keeps its buffer positions where `_ptr` is and the ungetc character
/// in `_charbuf`.
///
/// `_cnt` stays 0, so the `_fgetc_nolock` and `_fputc_nolock` macros of MinGW's
/// header, which read `_ptr` as a pointer, fall through to `_filbuf` and `_flsbuf`.
#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[allow(clippy::upper_case_acronyms)] // C's name for it.
pub struct FILE {
    /// In `_ptr`.
    pos: u32,
    len: u32,
    _cnt: i32,
    _pad: u32,
    /// `_base`.
    buf: *mut u8,
    /// `_flag`.
    flags: u32,
    /// `_file`.
    fd: i32,
    /// `_charbuf`: a character pushed back by ungetc, or -1.
    ungot: i32,
    /// `_bufsiz`.
    cap: u32,
    _tmpfname: *mut u8,
}

/// The 32-bit `_iobuf`: `_ptr` is 4 bytes, so the end of the buffered data (`len`)
/// lives in `_tmpfname`'s place, which only msvcrt itself reads.
#[cfg(target_arch = "x86")]
#[repr(C)]
#[allow(clippy::upper_case_acronyms)] // C's name for it.
pub struct FILE {
    /// In `_ptr`.
    pos: u32,
    _cnt: i32,
    /// `_base`.
    buf: *mut u8,
    /// `_flag`.
    flags: u32,
    /// `_file`.
    fd: i32,
    /// `_charbuf`: a character pushed back by ungetc, or -1.
    ungot: i32,
    /// `_bufsiz`.
    cap: u32,
    /// In `_tmpfname`.
    len: u32,
}

#[cfg(target_arch = "x86_64")]
const _: () = assert!(size_of::<FILE>() == 48);
#[cfg(target_arch = "x86_64")]
const _: () = assert!(core::mem::offset_of!(FILE, flags) == 0x18 && core::mem::offset_of!(FILE, fd) == 0x1C);
#[cfg(target_arch = "x86")]
const _: () = assert!(size_of::<FILE>() == 32);
#[cfg(target_arch = "x86")]
const _: () = assert!(core::mem::offset_of!(FILE, flags) == 0x0C && core::mem::offset_of!(FILE, fd) == 0x10);

/// msvcrt's _IOB_ENTRIES.
const MAX_STREAMS: usize = 20;
#[cfg(target_arch = "x86_64")]
const EMPTY: FILE = FILE { pos: 0, len: 0, _cnt: 0, _pad: 0, buf: ptr::null_mut(), flags: 0, fd: -1, ungot: -1, cap: 0, _tmpfname: ptr::null_mut() };
#[cfg(target_arch = "x86")]
const EMPTY: FILE = FILE { pos: 0, _cnt: 0, buf: ptr::null_mut(), flags: 0, fd: -1, ungot: -1, cap: 0, len: 0 };
/// `_iob`: stdin, stdout and stderr, then streams fopen opens. Exported as data:
/// 32-bit MinGW programs index it directly (`__acrt_iob_func` in libmsvcrt.a), so
/// [`stream`] finishes its setup when handed one of its entries.
#[unsafe(no_mangle)]
#[allow(non_upper_case_globals)]
static mut _iob: [FILE; MAX_STREAMS] = [EMPTY; MAX_STREAMS];
static IOB_READY: AtomicBool = AtomicBool::new(false);

fn iob() -> *mut FILE {
    // SAFETY: setup runs once under OPEN_LOCK.
    unsafe {
        let iob = (&raw mut _iob).cast::<FILE>();
        if !IOB_READY.load(Ordering::Acquire) {
            let _open = Held::new(OPEN_LOCK);
            if IOB_READY.load(Ordering::Relaxed) {
                return iob;
            }
            for fd in 0..3 {
                let s = &mut *iob.add(fd);
                s.fd = fd as i32;
                s.flags = if fd == 0 { S_READ } else { S_WRITE };
                let device = fd_entry(fd as i32).is_some_and(|e| e.flags & FD_DEVICE != 0);
                if fd == 2 || device {
                    s.flags |= S_NOBUF;
                }
            }
            IOB_READY.store(true, Ordering::Release);
        }
        iob
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn __iob_func() -> *mut FILE {
    iob()
}

/// # Safety
/// `f` must be a stream from this runtime.
unsafe fn stream<'a>(f: *mut FILE) -> Option<&'a mut FILE> {
    let first = (&raw mut _iob).cast::<FILE>();
    if !IOB_READY.load(Ordering::Acquire) && (first..first.wrapping_add(MAX_STREAMS)).contains(&f) {
        iob();
    }
    // SAFETY: caller contract.
    let s = unsafe { f.as_mut()? };
    if s.flags & S_OPEN == 0 {
        set_errno(EINVAL);
        return None;
    }
    Some(s)
}

/// Make sure a buffered stream has its buffer.
fn ensure_buffer(s: &mut FILE) {
    if s.buf.is_null() && s.flags & S_NOBUF == 0 {
        let buf = heap::alloc(BUFSIZ as usize, false).cast::<u8>();
        if buf.is_null() {
            s.flags |= S_NOBUF;
        } else {
            s.buf = buf;
            s.cap = BUFSIZ;
            s.flags |= S_MYBUF;
        }
    }
}

/// Write out pending data, or drop read-ahead (moving the descriptor back to the
/// stream's position).
fn flush_stream(s: &mut FILE) -> i32 {
    if s.flags & S_WRITING != 0 {
        s.flags &= !S_WRITING;
        let pending = s.pos as usize;
        s.pos = 0;
        if pending > 0 {
            // SAFETY: the buffer holds `pending` bytes to write.
            let bytes = unsafe { core::slice::from_raw_parts(s.buf, pending) };
            if fd_write(s.fd, bytes).is_err() {
                s.flags |= S_ERR;
                return EOF;
            }
        }
    } else if s.flags & S_READING != 0 {
        let unread = i64::from(s.len - s.pos) + i64::from(s.ungot >= 0);
        s.flags &= !S_READING;
        s.pos = 0;
        s.len = 0;
        s.ungot = -1;
        if unread > 0 {
            let _ = fd_seek(s.fd, -unread, 1);
        }
    }
    0
}

fn put_bytes(s: &mut FILE, bytes: &[u8]) -> usize {
    if s.flags & (S_WRITE | S_RW) == 0 {
        s.flags |= S_ERR;
        set_errno(EBADF);
        return 0;
    }
    if s.flags & S_READING != 0 {
        flush_stream(s);
    }
    if s.flags & S_APPEND != 0 && s.flags & S_WRITING == 0 {
        let _ = fd_seek(s.fd, 0, 2);
    }
    ensure_buffer(s);
    if s.buf.is_null() {
        if fd_write(s.fd, bytes).is_err() {
            s.flags |= S_ERR;
            return 0;
        }
        return bytes.len();
    }
    s.flags |= S_WRITING;
    let mut done = 0;
    while done < bytes.len() {
        if s.pos == s.cap {
            // The stream's error flag records a failed flush.
            if flush_stream(s) == EOF {
                return 0;
            }
            s.flags |= S_WRITING;
        }
        let n = ((s.cap - s.pos) as usize).min(bytes.len() - done);
        // SAFETY: within the buffer.
        unsafe { ptr::copy_nonoverlapping(bytes[done..].as_ptr(), s.buf.add(s.pos as usize), n) };
        s.pos += n as u32;
        done += n;
    }
    done
}

/// The next byte, or EOF.
fn get_byte(s: &mut FILE) -> i32 {
    if s.ungot >= 0 {
        let c = s.ungot;
        s.ungot = -1;
        return c;
    }
    if s.flags & (S_READ | S_RW) == 0 {
        s.flags |= S_ERR;
        set_errno(EBADF);
        return EOF;
    }
    if s.flags & S_WRITING != 0 {
        flush_stream(s);
    }
    ensure_buffer(s);
    if s.flags & S_READING != 0 && s.pos < s.len {
        // SAFETY: within the data read.
        let c = unsafe { *s.buf.add(s.pos as usize) };
        s.pos += 1;
        return i32::from(c);
    }
    let mut one = [0u8];
    // SAFETY: the buffer, or one byte for an unbuffered stream.
    let target = if s.buf.is_null() { &mut one[..] } else { unsafe { core::slice::from_raw_parts_mut(s.buf, s.cap as usize) } };
    match fd_read(s.fd, target) {
        Ok(0) => {
            s.flags |= S_EOF;
            EOF
        }
        Ok(n) => {
            let c = i32::from(target[0]);
            if !s.buf.is_null() {
                s.flags |= S_READING;
                s.pos = 1;
                s.len = n as u32;
            }
            c
        }
        Err(()) => {
            s.flags |= S_ERR;
            EOF
        }
    }
}

/// fflush's documented effect: write out pending output. A stream being read
/// keeps its buffer; only a character pushed back by ungetc is dropped.
fn fflush_stream(s: &mut FILE) -> i32 {
    if s.flags & S_READING != 0 {
        s.ungot = -1;
        return 0;
    }
    flush_stream(s)
}

/// Flush every stream open for output; the count that failed is not reported.
pub fn flush_all() {
    let iob = iob();
    for i in 0..MAX_STREAMS {
        let _held = Held::new(STREAM_LOCKS + i as i32);
        // SAFETY: an element of _iob, under its lock.
        let s = unsafe { &mut *iob.add(i) };
        if s.flags & S_OPEN != 0 && s.flags & S_WRITING != 0 {
            flush_stream(s);
        }
    }
}

/// # Safety
/// `f` must be null or a stream from this runtime.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fflush(f: *mut FILE) -> i32 {
    let _held = lock_stream(f);
    if f.is_null() {
        flush_all();
        return 0;
    }
    // SAFETY: caller contract.
    match unsafe { stream(f) } {
        Some(s) => fflush_stream(s),
        None => EOF,
    }
}

/// # Safety
/// `data` must hold `size * count` bytes; `f` must be a stream from this runtime.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fwrite(data: *const c_void, size: usize, count: usize, f: *mut FILE) -> usize {
    let _held = lock_stream(f);
    let Some(total) = size.checked_mul(count).filter(|&t| t > 0) else { return 0 };
    // SAFETY: caller contract.
    let Some(s) = (unsafe { stream(f) }) else { return 0 };
    // SAFETY: caller contract.
    let bytes = unsafe { core::slice::from_raw_parts(data.cast::<u8>(), total) };
    put_bytes(s, bytes) / size
}

/// # Safety
/// `text` must be NUL-terminated; `f` a stream from this runtime.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fputs(text: *const u8, f: *mut FILE) -> i32 {
    let _held = lock_stream(f);
    // SAFETY: caller contract.
    let Some(s) = (unsafe { stream(f) }) else { return EOF };
    // SAFETY: caller contract.
    let bytes = unsafe { core::slice::from_raw_parts(text, crate::string::strlen(text.cast())) };
    if put_bytes(s, bytes) == bytes.len() { 0 } else { EOF }
}

/// `text` and a newline to stdout.
///
/// # Safety
/// `text` must be NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn puts(text: *const u8) -> i32 {
    let out = iob().wrapping_add(1);
    let _held = lock_stream(out);
    // SAFETY: _iob[1] is stdout; caller contract for `text`.
    unsafe {
        if fputs(text, out) == EOF {
            return EOF;
        }
        fputc(i32::from(b'\n'), out)
    }
}

/// # Safety
/// `f` must be a stream from this runtime.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fputc(c: i32, f: *mut FILE) -> i32 {
    let _held = lock_stream(f);
    // SAFETY: caller contract.
    let Some(s) = (unsafe { stream(f) }) else { return EOF };
    if put_bytes(s, &[c as u8]) == 1 { i32::from(c as u8) } else { EOF }
}

/// # Safety
/// `f` must be a stream from this runtime.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn putc(c: i32, f: *mut FILE) -> i32 {
    let _held = lock_stream(f);
    // SAFETY: caller contract.
    unsafe { fputc(c, f) }
}

/// # Safety
/// `f` must be a stream from this runtime.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fgetc(f: *mut FILE) -> i32 {
    let _held = lock_stream(f);
    // SAFETY: caller contract.
    match unsafe { stream(f) } {
        Some(s) => get_byte(s),
        None => EOF,
    }
}

/// # Safety
/// `f` must be a stream from this runtime.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn getc(f: *mut FILE) -> i32 {
    let _held = lock_stream(f);
    // SAFETY: caller contract.
    unsafe { fgetc(f) }
}

/// # Safety
/// `f` must be a stream from this runtime.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ungetc(c: i32, f: *mut FILE) -> i32 {
    let _held = lock_stream(f);
    // SAFETY: caller contract.
    let Some(s) = (unsafe { stream(f) }) else { return EOF };
    if c == EOF || s.ungot >= 0 {
        return EOF;
    }
    s.ungot = i32::from(c as u8);
    s.flags &= !S_EOF;
    s.ungot
}

/// # Safety
/// `buf` must be writable for `n` bytes; `f` a stream from this runtime.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fgets(buf: *mut u8, n: i32, f: *mut FILE) -> *mut u8 {
    let _held = lock_stream(f);
    // SAFETY: caller contract.
    let Some(s) = (unsafe { stream(f) }) else { return ptr::null_mut() };
    if n <= 0 {
        return ptr::null_mut();
    }
    let mut i = 0usize;
    while i + 1 < n as usize {
        let c = get_byte(s);
        if c == EOF {
            if i == 0 || s.flags & S_ERR != 0 {
                return ptr::null_mut();
            }
            break;
        }
        // SAFETY: caller contract; i < n - 1.
        unsafe { *buf.add(i) = c as u8 };
        i += 1;
        if c == i32::from(b'\n') {
            break;
        }
    }
    // SAFETY: i < n.
    unsafe { *buf.add(i) = 0 };
    buf
}

/// # Safety
/// `data` must be writable for `size * count` bytes; `f` a stream from this runtime.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fread(data: *mut c_void, size: usize, count: usize, f: *mut FILE) -> usize {
    let _held = lock_stream(f);
    let Some(total) = size.checked_mul(count).filter(|&t| t > 0) else { return 0 };
    // SAFETY: caller contract.
    let Some(s) = (unsafe { stream(f) }) else { return 0 };
    let out = data.cast::<u8>();
    let mut done = 0;
    while done < total {
        let c = get_byte(s);
        if c == EOF {
            break;
        }
        // SAFETY: caller contract.
        unsafe { *out.add(done) = c as u8 };
        done += 1;
    }
    done / size
}

/// # Safety
/// `f` must be a stream from this runtime.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ferror(f: *mut FILE) -> i32 {
    let _held = lock_stream(f);
    // SAFETY: caller contract.
    unsafe { stream(f) }.map_or(0, |s| (s.flags & S_ERR) as i32)
}

/// # Safety
/// `f` must be a stream from this runtime.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn feof(f: *mut FILE) -> i32 {
    let _held = lock_stream(f);
    // SAFETY: caller contract.
    unsafe { stream(f) }.map_or(0, |s| (s.flags & S_EOF) as i32)
}

/// # Safety
/// `f` must be a stream from this runtime.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn clearerr(f: *mut FILE) {
    let _held = lock_stream(f);
    // SAFETY: caller contract.
    if let Some(s) = unsafe { stream(f) } {
        s.flags &= !(S_ERR | S_EOF);
    }
}

/// # Safety
/// `f` must be a stream from this runtime.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _fileno(f: *mut FILE) -> i32 {
    let _held = lock_stream(f);
    // SAFETY: caller contract.
    unsafe { stream(f) }.map_or(-1, |s| s.fd)
}

/// # Safety
/// `f` must be a stream from this runtime.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fseek(f: *mut FILE, offset: i32, whence: i32) -> i32 {
    let _held = lock_stream(f);
    // SAFETY: caller contract.
    let Some(s) = (unsafe { stream(f) }) else { return -1 };
    if !(0..=2).contains(&whence) {
        set_errno(EINVAL);
        return -1;
    }
    if flush_stream(s) == EOF {
        return -1;
    }
    s.flags &= !S_EOF;
    if fd_seek(s.fd, i64::from(offset), whence).is_err() { -1 } else { 0 }
}

/// # Safety
/// `f` must be a stream from this runtime.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ftell(f: *mut FILE) -> i32 {
    let _held = lock_stream(f);
    // SAFETY: caller contract.
    let Some(s) = (unsafe { stream(f) }) else { return -1 };
    let Ok(position) = fd_seek(s.fd, 0, 1) else { return -1 };
    let adjust = if s.flags & S_READING != 0 {
        -(i64::from(s.len - s.pos) + i64::from(s.ungot >= 0))
    } else if s.flags & S_WRITING != 0 {
        i64::from(s.pos)
    } else {
        0
    };
    match i32::try_from(position + adjust) {
        Ok(p) => p,
        Err(_) => {
            set_errno(EINVAL);
            -1
        }
    }
}

/// # Safety
/// `f` must be a stream from this runtime.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rewind(f: *mut FILE) {
    let _held = lock_stream(f);
    // SAFETY: caller contract.
    unsafe {
        fseek(f, 0, 0);
        clearerr(f);
    }
}

/// # Safety
/// `f` must be a stream from this runtime; `buf` null or writable for `size` bytes
/// while the stream uses it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn setvbuf(f: *mut FILE, buf: *mut u8, mode: i32, size: usize) -> i32 {
    let _held = lock_stream(f);
    // SAFETY: caller contract.
    let Some(s) = (unsafe { stream(f) }) else { return -1 };
    if mode != IONBF && mode != IOFBF && mode != IOLBF || (mode != IONBF && !(2..=i32::MAX as usize).contains(&size)) {
        set_errno(EINVAL);
        return -1;
    }
    flush_stream(s);
    if s.flags & S_MYBUF != 0 {
        // SAFETY: allocated in ensure_buffer.
        unsafe { heap::free(s.buf.cast()) };
    }
    s.flags &= !(S_MYBUF | S_NOBUF);
    s.buf = ptr::null_mut();
    s.cap = 0;
    if mode == IONBF {
        s.flags |= S_NOBUF;
    } else if !buf.is_null() {
        s.buf = buf;
        s.cap = size as u32;
    } else {
        let own = heap::alloc(size, false).cast::<u8>();
        if own.is_null() {
            return -1;
        }
        s.buf = own;
        s.cap = size as u32;
        s.flags |= S_MYBUF;
    }
    0
}

/// # Safety
/// `f` must be a stream from this runtime.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fclose(f: *mut FILE) -> i32 {
    let _held = lock_stream(f);
    // SAFETY: caller contract.
    let Some(s) = (unsafe { stream(f) }) else { return EOF };
    let mut result = flush_stream(s);
    if s.flags & S_MYBUF != 0 {
        // SAFETY: allocated in ensure_buffer or setvbuf.
        unsafe { heap::free(s.buf.cast()) };
    }
    if let Some(entry) = fd_entry(s.fd) {
        // SAFETY: the descriptor's handle.
        if unsafe { CloseHandle(entry.handle) } == 0 {
            result = EOF;
        }
        *entry = CLOSED;
    }
    *s = EMPTY;
    result
}

/// Open a file: mode is r, w or a, then optionally + and b or t.
///
/// # Safety
/// Both strings must be NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _wfopen(name: *const u16, mode: *const u16) -> *mut FILE {
    // SAFETY: caller contract.
    let mode = unsafe { core::slice::from_raw_parts(mode, crate::string::wcslen(mode)) };
    let (mut flags, creation, access) = match mode.first().map(|&c| c as u8) {
        Some(b'r') => (S_READ, OPEN_EXISTING, GENERIC_READ),
        Some(b'w') => (S_WRITE, CREATE_ALWAYS, GENERIC_WRITE),
        Some(b'a') => (S_WRITE | S_APPEND, OPEN_ALWAYS, GENERIC_WRITE),
        _ => {
            set_errno(EINVAL);
            return ptr::null_mut();
        }
    };
    let mut access = access;
    // SAFETY: plain read of the runtime's default mode.
    let mut text = unsafe { crate::_fmode } != O_BINARY;
    for &c in &mode[1..] {
        match c as u8 {
            b'+' => {
                flags = (flags & !(S_READ | S_WRITE)) | S_RW;
                access = GENERIC_READ | GENERIC_WRITE;
            }
            b'b' => text = false,
            b't' => text = true,
            b' ' => {}
            _ => {
                not_implemented("msvcrt._wfopen mode flags beyond r, w, a, +, b and t");
                set_errno(EINVAL);
                return ptr::null_mut();
            }
        }
    }
    let iob = iob();
    let _open = Held::new(OPEN_LOCK);
    // SAFETY: elements of _iob, claimed under OPEN_LOCK.
    let Some(slot) = (3..MAX_STREAMS).map(|i| unsafe { &mut *iob.add(i) }).find(|s| s.flags & S_OPEN == 0) else {
        set_errno(EMFILE);
        return ptr::null_mut();
    };
    // SAFETY: caller contract; plain kernel32 call. Read and write sharing, as msvcrt.
    let handle = unsafe { CreateFileW(name, access, 3, ptr::null(), creation, FILE_ATTRIBUTE_NORMAL, ptr::null_mut()) };
    if handle == INVALID_HANDLE_VALUE {
        // SAFETY: plain kernel32 call.
        set_errno(errno_from_win32(unsafe { GetLastError() }));
        return ptr::null_mut();
    }
    let Some(fd) = open_fd(handle, text) else {
        // SAFETY: the handle just opened.
        unsafe { CloseHandle(handle) };
        set_errno(EMFILE);
        return ptr::null_mut();
    };
    *slot = EMPTY;
    slot.fd = fd;
    slot.flags = flags;
    slot
}

/// Narrow names are ASCII until code pages exist.
///
/// # Safety
/// Both strings must be NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn fopen(name: *const u8, mode: *const u8) -> *mut FILE {
    let (mut wide_name, mut wide_mode) = ([0u16; 261], [0u16; 16]);
    // SAFETY: caller contract.
    let widened = unsafe { widen_ascii(name, &mut wide_name) && widen_ascii(mode, &mut wide_mode) };
    if !widened {
        not_implemented("msvcrt.fopen: a name or mode beyond ASCII or too long");
        set_errno(EINVAL);
        return ptr::null_mut();
    }
    // SAFETY: both are NUL-terminated.
    unsafe { _wfopen(wide_name.as_ptr(), wide_mode.as_ptr()) }
}

/// Copy a NUL-terminated ASCII string into `out` as UTF-16, NUL included.
///
/// # Safety
/// `text` must be NUL-terminated.
unsafe fn widen_ascii(text: *const u8, out: &mut [u16]) -> bool {
    for (i, w) in out.iter_mut().enumerate() {
        // SAFETY: caller contract; stops at the NUL.
        let b = unsafe { *text.add(i) };
        if b >= 0x80 {
            return false;
        }
        *w = u16::from(b);
        if b == 0 {
            return true;
        }
    }
    false
}

#[unsafe(no_mangle)]
pub extern "C" fn fgetws(_buf: *mut u16, _n: i32, _f: *mut FILE) -> *mut u16 {
    not_implemented("msvcrt.fgetws");
    ptr::null_mut()
}

#[unsafe(no_mangle)]
pub extern "C" fn fputws(_text: *const u16, _f: *mut FILE) -> i32 {
    not_implemented("msvcrt.fputws");
    EOF
}

// ---- formatted output ----

/// fprintf(stream, format, ...): spill the register arguments into their home
/// slots so all variadic arguments sit in memory in order, then call vfprintf with
/// a va_list pointing at the first.
#[cfg(target_arch = "x86_64")]
#[unsafe(no_mangle)]
#[unsafe(naked)]
pub extern "C" fn fprintf() {
    core::arch::naked_asm!(
        "mov [rsp + 24], r8",
        "mov [rsp + 32], r9",
        "sub rsp, 40",
        "lea r8, [rsp + 40 + 24]",
        "call {vfprintf}",
        "add rsp, 40",
        "ret",
        vfprintf = sym vfprintf,
    )
}

/// fprintf(stream, format, ...): cdecl arguments are already in memory in order,
/// so the va_list is the address after `format`.
#[cfg(target_arch = "x86")]
#[unsafe(no_mangle)]
#[unsafe(naked)]
pub extern "C" fn fprintf() {
    core::arch::naked_asm!(
        "lea eax, [esp + 12]",
        "push eax",
        "push dword ptr [esp + 12]",
        "push dword ptr [esp + 12]",
        "call {vfprintf}",
        "add esp, 12",
        "ret",
        vfprintf = sym vfprintf,
    )
}

/// # Safety
/// `format` must be NUL-terminated and `args` hold the arguments it names.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vfprintf(f: *mut FILE, format: *const u8, args: *const u8) -> i32 {
    let _held = lock_stream(f);
    // SAFETY: caller contract.
    let Some(s) = (unsafe { stream(f) }) else { return -1 };
    let mut out = StreamOut { stream: s, count: 0, failed: false };
    // SAFETY: caller contract.
    unsafe { crate::printf::format(&mut out, format, args) };
    if out.failed { -1 } else { out.count as i32 }
}

struct StreamOut<'a> {
    stream: &'a mut FILE,
    count: usize,
    failed: bool,
}

impl crate::printf::Sink for StreamOut<'_> {
    fn put(&mut self, bytes: &[u8]) {
        if put_bytes(self.stream, bytes) == bytes.len() {
            self.count += bytes.len();
        } else {
            self.failed = true;
        }
    }
}

/// Print msvcrt's console assertion message to stderr.
///
/// # Safety
/// The strings must be NUL-terminated.
pub unsafe fn report_assertion(expression: *const u8, file: *const u8, line: u32) {
    let err = iob().wrapping_add(2);
    let _held = lock_stream(err);
    // SAFETY: caller contract; stderr is a stream from this runtime.
    unsafe {
        let s = &mut *err;
        let mut out = StreamOut { stream: s, count: 0, failed: false };
        // A va_list: one pointer-sized slot per argument, on both machines.
        let args = [expression as usize, file as usize, line as usize];
        crate::printf::format(&mut out, c"Assertion failed: %s, file %s, line %u\n".as_ptr().cast(), args.as_ptr().cast());
        flush_stream(out.stream);
    }
}
