// SPDX-License-Identifier: GPL-3.0-or-later
//! The platform trait.
//!
//! The NT personality (`nt/`) reaches the machine only through [`Platform`]. The Linux
//! userspace backend implements it first; Bathyal's own kernel implements it later.
//! This crate is `no_std` so the same trait compiles into that kernel.
//!
//! It covers memory and its protections, guest threads (their system calls and faults go
//! to a [`GuestHandler`]), waits and wakes, clocks, the standard streams, files, windows
//! and pointer input, logging, and exit.

#![no_std]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use core::fmt;
use core::sync::atomic::AtomicU32;

/// Page protection for a mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protection {
    NoAccess,
    ReadOnly,
    ReadWrite,
    ReadExecute,
    ReadWriteExecute,
}

/// A host error: what kind it is, for the NT personality, and the backend's native
/// error number, for diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    pub kind: ErrorKind,
    pub code: i32,
}

/// The host failures the NT personality tells apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    NotFound,
    AlreadyExists,
    /// A path component that should be a directory is not one.
    NotADirectory,
    IsADirectory,
    DirectoryNotEmpty,
    PermissionDenied,
    Other,
}

impl Error {
    pub const fn new(kind: ErrorKind, code: i32) -> Self {
        Self { kind, code }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "host error {} ({:?})", self.code, self.kind)
    }
}

/// An open host file, as the backend numbers it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostFile(pub u64);

/// What a call that changes a file's times or read-only state works on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileTarget<'a> {
    Open(HostFile),
    /// Directories have no [`HostFile`], so they go by path.
    Directory(&'a str),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileInfo {
    pub directory: bool,
    /// Nobody may write to a file. On a directory only a mark: its entries can change.
    pub read_only: bool,
    pub size: u64,
    pub times: FileTimes,
    /// Two paths or handles name the same file when `id` and `volume` both match. 0
    /// in listings the backend does not fill them in for.
    pub id: u64,
    pub volume: u64,
}

/// A file's times in nanoseconds since 1970-01-01 UTC (before it, negative).
/// A backend without a creation time reports the modification time.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileTimes {
    pub created: i64,
    pub accessed: i64,
    pub modified: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    pub name: String,
    pub info: FileInfo,
}

pub type Result<T> = core::result::Result<T, Error>;

/// The host's standard streams, which back the guest's standard handles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StdStream {
    Input,
    Output,
    Error,
}

/// What a standard stream is connected to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamKind {
    /// An interactive terminal.
    Console,
    /// A pipe or socket.
    Pipe,
    /// A regular file.
    File,
    /// Anything else, such as a character device that is not a terminal.
    Other,
}

/// Where a guest thread starts.
#[derive(Clone, Copy, Debug)]
pub struct GuestEntry {
    /// Address of the first guest instruction.
    pub entry: u64,
    /// Initial stack pointer. Must be 16-byte aligned minus 8, as if `entry` had been called.
    pub stack_pointer: u64,
    /// Value for the GS base: the guest thread's TEB.
    pub teb: u64,
    /// First integer argument (`rcx`).
    pub arg0: u64,
    /// Second integer argument (`rdx`).
    pub arg1: u64,
    /// For a 32-bit thread (WoW64, `docs/wow64.md`): the value for the FS base, its
    /// 32-bit TEB. The thread then runs in compatibility mode; its arguments are on
    /// the stack, so `arg0` and `arg1` are not used. 0 for a 64-bit thread.
    pub teb32: u64,
}

/// One guest system call, as the guest's `syscall` instruction left it.
///
/// Arguments follow the Windows x64 system call convention: the first four in `r10`,
/// `rdx`, `r8`, `r9`, the rest on the guest stack. A 32-bit thread's ntdll passes them
/// already widened to 64 bits (`docs/wow64.md`). The backend hides where they live.
pub trait SyscallFrame {
    /// The system call number from `eax`.
    fn number(&self) -> u32;
    /// Argument `index`, counted from zero.
    fn arg(&self, index: usize) -> u64;
    /// The guest's registers at the `syscall` instruction (`rip` is after it).
    fn context(&self) -> GuestContext;
    /// Resume the guest with `context` instead of returning from the system call:
    /// every register, `rax` included, comes from `context`.
    fn set_context(&mut self, context: &GuestContext);
    /// End the calling guest thread instead of returning to it. Other guest threads
    /// keep running.
    fn end_thread(&mut self);
}

/// The guest's user-mode register state.
#[derive(Clone, Copy)]
#[repr(C, align(16))]
pub struct GuestContext {
    /// rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8 to r15: the order x86 numbers them.
    pub gpr: [u64; 16],
    pub rip: u64,
    pub rflags: u64,
    /// The FXSAVE image: x87 state, MXCSR and the XMM registers.
    pub fxsave: [u8; 512],
}

impl GuestContext {
    pub const RAX: usize = 0;
    pub const RCX: usize = 1;
    pub const RDX: usize = 2;
    pub const RSP: usize = 4;
}

impl Default for GuestContext {
    fn default() -> Self {
        Self { gpr: [0; 16], rip: 0, rflags: 0, fxsave: [0; 512] }
    }
}

/// What kind of processor fault guest code took.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultKind {
    AccessViolation,
    IllegalInstruction,
    IntegerDivideByZero,
    Breakpoint,
    /// Anything else, with the backend's native fault number.
    Other(i32),
}

/// What an access violation tried to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
    Execute,
}

/// A processor fault in guest code.
#[derive(Clone, Copy, Debug)]
pub struct GuestFault {
    pub kind: FaultKind,
    /// Address of the faulting instruction. For a breakpoint, the address after the
    /// `int3`: x86 reports it as a trap, after the instruction.
    pub pc: u64,
    /// The inaccessible address, for access violations.
    pub address: u64,
    /// What the access violation tried to do.
    pub access: Access,
    /// The guest ran 32-bit code (compatibility mode) at the fault, so it gets an
    /// x86 exception frame.
    pub compat: bool,
}

/// The host's time zone, with the rule for daylight saving time in force now.
/// Biases are what to add to local time to get UTC, in minutes, as on Windows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimeZone {
    /// The name of standard time.
    pub name: String,
    pub bias: i32,
    /// `None` if the clocks do not change.
    pub daylight: Option<ZoneDaylight>,
}

/// UTC.
impl Default for TimeZone {
    fn default() -> Self {
        Self { name: String::from("UTC"), bias: 0, daylight: None }
    }
}

/// Daylight saving time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneDaylight {
    pub name: String,
    pub bias: i32,
    pub starts: ZoneChange,
    pub ends: ZoneChange,
}

/// When the clocks change every year, in the local time in force until then.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ZoneChange {
    /// From 1.
    pub month: u8,
    /// Which `weekday` of the month: 1 is the first, 5 the last.
    pub week: u8,
    /// From 0, Sunday.
    pub weekday: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub milliseconds: u16,
}

/// Processor time in nanoseconds: running the process's own code, and in the host's
/// kernel on its behalf.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuTimes {
    pub user_ns: u64,
    pub kernel_ns: u64,
}

/// `Platform::guest_clock` clock number: what `monotonic_ns` reads.
pub const GUEST_CLOCK_MONOTONIC: u32 = 0;
/// `Platform::guest_clock` clock number: what `realtime_ns` reads.
pub const GUEST_CLOCK_REALTIME: u32 = 1;

/// Receives what guest code raises: system calls and faults, from every guest
/// thread at once.
pub trait GuestHandler: Sync {
    /// A system call. Returns the NTSTATUS the guest sees in `rax`.
    fn syscall(&self, frame: &mut dyn SyscallFrame) -> u64;

    /// A fault in guest code, with the guest's registers at the fault. The guest
    /// resumes with `context` as the handler leaves it.
    fn fault(&self, fault: &GuestFault, context: &mut GuestContext);
}

pub trait Platform: Sync {
    /// Size of a page in bytes.
    fn page_size(&self) -> usize;

    /// Map `len` bytes of zeroed memory with `prot`. With `at`, the mapping must land
    /// exactly there or fail without disturbing existing mappings.
    fn map(&self, at: Option<usize>, len: usize, prot: Protection) -> Result<*mut u8>;

    /// Map `len` bytes of zeroed memory with `prot` wherever the host has room, with
    /// the whole range below `limit`. For 32-bit processes, which must stay below 2 GB.
    fn map_below(&self, limit: usize, len: usize, prot: Protection) -> Result<*mut u8>;

    /// Change the protection of a range previously returned by [`Platform::map`].
    fn protect(&self, addr: *mut u8, len: usize, prot: Protection) -> Result<()>;

    /// Release a mapped range entirely. Any part of a mapping may be released.
    fn unmap(&self, addr: *mut u8, len: usize) -> Result<()>;

    /// Discard a mapped range's contents and make it inaccessible, keeping the
    /// address range reserved. Making it accessible again yields zeroed pages.
    fn decommit(&self, addr: *mut u8, len: usize) -> Result<()>;

    /// Copy `buf.len()` bytes of guest memory at `addr` into `buf`. Fails, without
    /// faulting, if any of it is not readable: a bad guest pointer becomes an error
    /// the NT personality reports as `STATUS_ACCESS_VIOLATION`.
    fn read_guest(&self, addr: u64, buf: &mut [u8]) -> Result<()>;

    /// Copy `bytes` into guest memory at `addr`. Fails, without faulting, if any of
    /// it is not writable.
    fn write_guest(&self, addr: u64, bytes: &[u8]) -> Result<()>;

    /// What a standard stream is connected to.
    fn std_kind(&self, stream: StdStream) -> StreamKind;

    /// Whether a standard stream is an interactive console (terminal) rather than a
    /// file or pipe.
    fn std_is_console(&self, stream: StdStream) -> bool {
        self.std_kind(stream) == StreamKind::Console
    }

    /// Columns and rows of the terminal the standard streams are on, if there is one
    /// and it knows.
    fn console_size(&self) -> Option<(u16, u16)>;

    /// Write bytes to a standard stream. Returns the number of bytes written.
    fn write_std(&self, stream: StdStream, bytes: &[u8]) -> Result<usize>;

    /// Read bytes from a standard stream, blocking until some arrive. Returns the
    /// number read; 0 means end of input.
    fn read_std(&self, stream: StdStream, buf: &mut [u8]) -> Result<usize>;

    /// Diagnostic log for Bathyal itself, never seen by the guest.
    fn log(&self, args: fmt::Arguments<'_>);

    /// End the process with `code`.
    fn exit(&self, code: u32) -> !;

    /// Run the first guest thread on the calling thread: point GS at `entry.teb`,
    /// switch to the guest stack and jump. Every system call and fault of every guest
    /// thread goes to `handler`. Does not return: the process ends by a system call.
    fn run_guest(&self, entry: GuestEntry, handler: &'static dyn GuestHandler) -> !;

    /// Start another guest thread at `entry`, after `run_guest`.
    fn spawn_guest(&self, entry: GuestEntry) -> Result<()>;

    /// The TEB of the calling guest thread.
    fn current_teb(&self) -> u64;

    /// Block while `*word == expected`, for at most `timeout_ns` nanoseconds (no
    /// limit with `None`). Returns false on timeout. May return early.
    fn wait(&self, word: &AtomicU32, expected: u32, timeout_ns: Option<u64>) -> bool;

    /// Wake up to `count` threads blocked in `wait` on `word`.
    fn wake(&self, word: &AtomicU32, count: u32);

    /// Nanoseconds on a clock that never goes backwards.
    fn monotonic_ns(&self) -> u64;

    /// Sleep for `ns` nanoseconds; 0 gives up the processor once.
    fn sleep(&self, ns: u64);

    /// Wall-clock time: nanoseconds since 1970-01-01 00:00:00 UTC.
    fn realtime_ns(&self) -> u64;

    /// Processor time all threads of the process have used so far.
    fn cpu_times(&self) -> CpuTimes;

    /// The time zone the host shows local time in. A backend that has none keeps UTC.
    fn time_zone(&self) -> TimeZone {
        TimeZone::default()
    }

    /// The address of a function guest code calls to read a clock without a system call,
    /// or `None` if the backend has none; the guest then asks through system calls.
    /// Called once, before any guest code runs.
    ///
    /// The function is 64-bit code with the Windows x64 calling convention:
    /// `u64 clock(u32 which)` takes a `GUEST_CLOCK_*` number and returns nanoseconds, on
    /// the same clock as `monotonic_ns` or `realtime_ns`. It runs as guest code: on the
    /// guest's stack, on any guest thread, without relying on FS or GS.
    fn guest_clock(&self) -> Option<u64> {
        None
    }

    /// Number of processors the process may run on.
    fn processor_count(&self) -> u32;

    // Files. Paths are host paths: components joined by `/`, relative to the
    // process's working directory. Case and name rules are the backend's; the NT
    // personality applies Windows' on top.

    /// Open an existing regular file, or with `create_new` create one that must not
    /// exist. Opens for writing too when `write` is set; `truncate` empties it.
    fn open_file(&self, path: &str, write: bool, create_new: bool, truncate: bool) -> Result<HostFile>;

    fn close_file(&self, file: HostFile);

    /// Read at `offset`; returns 0 at end of file.
    fn read_at(&self, file: HostFile, offset: u64, buf: &mut [u8]) -> Result<usize>;

    fn write_at(&self, file: HostFile, offset: u64, buf: &[u8]) -> Result<usize>;

    fn file_size(&self, file: HostFile) -> Result<u64>;

    /// What `file_info` reports, for an open file.
    fn handle_info(&self, file: HostFile) -> Result<FileInfo>;

    /// Write a file's data through to its storage device.
    fn flush_file(&self, file: HostFile) -> Result<()>;

    /// Extend with zeros or truncate.
    fn set_file_size(&self, file: HostFile, size: u64) -> Result<()>;

    /// Set the last access and last write times, in nanoseconds since 1970-01-01 UTC.
    /// `None` leaves a time as it is. Needs no write access to the data. Fails, with
    /// the times as they were, if the file system cannot hold one.
    fn set_file_times(&self, target: FileTarget<'_>, accessed: Option<i64>, modified: Option<i64>) -> Result<()>;

    /// Make a file or directory read-only, or a file writable again to its owner.
    /// Handles already open keep their access. The NT personality refuses writers, so
    /// this only has to be kept and reported in [`FileInfo::read_only`].
    fn set_read_only(&self, target: FileTarget<'_>, read_only: bool) -> Result<()>;

    /// What is at `path`, following symbolic links.
    fn file_info(&self, path: &str) -> Result<FileInfo>;

    /// A directory's entries, without `.` and `..`, in no particular order.
    fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>>;

    fn create_dir(&self, path: &str) -> Result<()>;

    fn remove_file(&self, path: &str) -> Result<()>;

    /// Remove an empty directory.
    fn remove_dir(&self, path: &str) -> Result<()>;

    /// Rename; with `replace` false, fail if `to` exists.
    fn rename(&self, from: &str, to: &str, replace: bool) -> Result<()>;

    // Display (ADR-023). A backend without a display keeps the defaults: windows
    // are discarded and no input arrives.

    /// Put a window of `width` by `height` pixels on screen. Returns its id, or 0
    /// when there is no display.
    fn window_show(&self, width: u32, height: u32) -> u32 {
        let _ = (width, height);
        0
    }

    /// Show `pixels` in window `id`: `height` rows of `width` pixels, `stride`
    /// pixels apart, each 0x00RRGGBB.
    fn window_present(&self, id: u32, pixels: &[u32], width: u32, height: u32, stride: u32) {
        let _ = (id, pixels, width, height, stride);
    }

    fn window_destroy(&self, id: u32) {
        let _ = id;
    }

    /// The next pointer event on any window, without waiting.
    fn input_poll(&self) -> Option<PointerEvent> {
        None
    }
}

/// Pointer input on a window that [`Platform::window_show`] made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PointerEvent {
    pub window: u32,
    /// The pointer position in the window, in pixels from its top-left corner.
    pub x: i32,
    pub y: i32,
    /// Buttons down after this event: bit 0 left, bit 1 right, bit 2 middle.
    pub buttons: u32,
}
