// SPDX-License-Identifier: GPL-3.0-or-later
//! Bathyal's system call ABI between the guest `ntdll.dll` and the NT personality.
//!
//! The numbers are Bathyal's own. Windows system call numbers change between builds
//! and are not documented, so Bathyal does not reuse them; programs that issue raw
//! Windows system calls are an M10 problem.
//!
//! This file has no dependencies: the guest `ntdll` crate includes it by path so both
//! sides share one definition.

pub const NT_TERMINATE_PROCESS: u32 = 0x0001;
pub const NT_WRITE_FILE: u32 = 0x0002;
pub const NT_DEVICE_IO_CONTROL_FILE: u32 = 0x0003;
pub const NT_ALLOCATE_VIRTUAL_MEMORY: u32 = 0x0004;
pub const NT_FREE_VIRTUAL_MEMORY: u32 = 0x0005;
pub const NT_PROTECT_VIRTUAL_MEMORY: u32 = 0x0006;
pub const NT_QUERY_VIRTUAL_MEMORY: u32 = 0x0007;
pub const NT_CONTINUE: u32 = 0x0008;
pub const NT_RAISE_EXCEPTION: u32 = 0x0009;
pub const NT_TERMINATE_THREAD: u32 = 0x000A;
pub const NT_WAIT_FOR_SINGLE_OBJECT: u32 = 0x000B;
pub const NT_CLOSE: u32 = 0x000C;
pub const NT_QUERY_INFORMATION_THREAD: u32 = 0x000D;
pub const NT_DELAY_EXECUTION: u32 = 0x000E;
pub const NT_CREATE_EVENT: u32 = 0x000F;
pub const NT_SET_EVENT: u32 = 0x0010;
pub const NT_RESET_EVENT: u32 = 0x0011;
pub const NT_CREATE_MUTANT: u32 = 0x0012;
pub const NT_RELEASE_MUTANT: u32 = 0x0013;
pub const NT_CREATE_SEMAPHORE: u32 = 0x0014;
pub const NT_RELEASE_SEMAPHORE: u32 = 0x0015;
pub const NT_WAIT_FOR_MULTIPLE_OBJECTS: u32 = 0x0016;
pub const NT_CREATE_FILE: u32 = 0x0017;
pub const NT_OPEN_FILE: u32 = 0x0018;
pub const NT_READ_FILE: u32 = 0x0019;
pub const NT_QUERY_INFORMATION_FILE: u32 = 0x001A;
pub const NT_SET_INFORMATION_FILE: u32 = 0x001B;
pub const NT_QUERY_DIRECTORY_FILE: u32 = 0x001C;
pub const NT_DELETE_FILE: u32 = 0x001D;
pub const NT_QUERY_SYSTEM_TIME: u32 = 0x001E;
pub const NT_QUERY_PERFORMANCE_COUNTER: u32 = 0x001F;
pub const NT_QUERY_SYSTEM_INFORMATION: u32 = 0x0020;
pub const NT_FLUSH_BUFFERS_FILE: u32 = 0x0021;
pub const NT_LOCK_FILE: u32 = 0x0022;
pub const NT_UNLOCK_FILE: u32 = 0x0023;
pub const NT_QUERY_VOLUME_INFORMATION_FILE: u32 = 0x0024;

/// Counts per second of the performance counter.
pub const PERFORMANCE_FREQUENCY: u64 = 10_000_000;
/// 100 ns intervals from 1601-01-01 to 1970-01-01.
pub const UNIX_EPOCH_AS_FILETIME: u64 = 116_444_736_000_000_000;

/// Clock numbers `StartBlock::clock` takes: the platform crate's `GUEST_CLOCK_*`,
/// repeated here because this file has no dependencies.
pub const CLOCK_MONOTONIC: u32 = 0;
pub const CLOCK_REALTIME: u32 = 1;

/// Most handles one wait takes (`MAXIMUM_WAIT_OBJECTS`, repeated here because this
/// file has no dependencies).
pub const MAXIMUM_WAIT_OBJECTS: usize = 64;

/// Bathyal-private: create a thread in the current process. Arguments: start routine,
/// its argument, flags (none supported yet), stack commit, stack reservation (0 for
/// the executable's; at least the commit), *ThreadHandle, *ThreadId (may be null). The thread starts in guest
/// ntdll's `BathyalThreadStart(start, argument)`. Exported by guest ntdll as
/// `BathyalCreateThread`.
pub const NT_BATHYAL_CREATE_THREAD: u32 = 0x1001;

/// Bathyal-private: block while the u32 at an address equals a value. Arguments:
/// address (4-byte aligned), expected value, *Timeout (an NT interval; null waits
/// without limit). Returns STATUS_SUCCESS, possibly early or spuriously, or
/// STATUS_TIMEOUT. Exported by guest ntdll as `BathyalWaitOnAddress`.
pub const NT_BATHYAL_WAIT_ON_ADDRESS: u32 = 0x1002;

/// Bathyal-private: wake up to `count` threads blocked on an address. Arguments:
/// address, count. Exported by guest ntdll as `BathyalWakeAddress`.
pub const NT_BATHYAL_WAKE_ADDRESS: u32 = 0x1003;

/// Bathyal-private display calls (ADR-023), exported by guest ntdll under the same
/// names. `BathyalWindowShow(width, height, *Id)` puts a window on screen and
/// writes its id, 0 when there is no display.
pub const NT_BATHYAL_WINDOW_SHOW: u32 = 0x1010;
/// `BathyalWindowPresent(id, pixels, width, height, stride)`: show `height` rows of
/// `width` 32-bit 0x00RRGGBB pixels, rows `stride` pixels apart.
pub const NT_BATHYAL_WINDOW_PRESENT: u32 = 0x1011;
/// `BathyalWindowDestroy(id)`.
pub const NT_BATHYAL_WINDOW_DESTROY: u32 = 0x1012;
/// `BathyalInputPoll(*InputEvent)`: the next pointer event, or
/// STATUS_NO_MORE_ENTRIES.
pub const NT_BATHYAL_INPUT_POLL: u32 = 0x1013;

/// What `BathyalInputPoll` writes: the same layout for 32-bit and 64-bit guests.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct InputEvent {
    /// The window, as `BathyalWindowShow` numbered it.
    pub window: u32,
    /// The pointer position in the window.
    pub x: i32,
    pub y: i32,
    /// Buttons down after the event: bit 0 left, bit 1 right, bit 2 middle.
    pub buttons: u32,
}

/// Bathyal-private: copy guest memory. Arguments: destination, source, length (at
/// most `COPY_MEMORY_LIMIT`). Returns STATUS_SUCCESS, or STATUS_ACCESS_VIOLATION
/// without faulting if either range is bad. The i686 ntdll's WoW64 thunks read and
/// write their caller's arguments through it, as Windows' WoW64 layer catches a bad
/// caller pointer instead of faulting (ADR-020).
pub const NT_BATHYAL_COPY_MEMORY: u32 = 0x1004;

/// Most bytes one `NT_BATHYAL_COPY_MEMORY` call copies: a FILE_RENAME_INFORMATION
/// with the longest NT name fits.
pub const COPY_MEMORY_LIMIT: usize = 0x2_0000;

/// Bathyal-private: `BathyalQueryTimeZone(*TIME_ZONE_INFORMATION)` writes the host's
/// time zone. The structure is the same for 32-bit and 64-bit guests. Windows uses an
/// `NtQuerySystemInformation` class that windows-rs metadata does not describe.
pub const NT_BATHYAL_QUERY_TIME_ZONE: u32 = 0x1005;

/// Bathyal-private `NtQueryInformationThread` class: the thread's exit status as a
/// u32, STATUS_PENDING (STILL_ACTIVE) while it runs. Windows reports this in
/// `THREAD_BASIC_INFORMATION`, which windows-rs metadata does not describe.
pub const THREAD_INFO_BATHYAL_EXIT_STATUS: u32 = 0x1000;

/// Bytes allocated for each TEB. Windows' x64 TEB is smaller than this; Bathyal keeps
/// per-thread data of its own in the space after it, at `TEB_BATHYAL_PRIVATE`.
pub const TEB_ALLOCATION: usize = 0x2000;

/// Offset from the TEB of Bathyal's per-thread data, past the end of Windows' TEB.
/// u64 0: guest ntdll's CONTEXT of the exception being dispatched, or 0.
/// u64 1: the thread's fiber-local values (guest ntdll's fls.rs), or 0.
pub const TEB_BATHYAL_PRIVATE: usize = 0x1F00;

/// `NtCurrentThread()`: the pseudo handle -2.
pub const CURRENT_THREAD: u64 = u64::MAX - 1;

/// Device type of console handles: `FILE_DEVICE_CONSOLE` (windows-sys
/// `Win32::System::Ioctl`, repeated here because this file has no dependencies).
const FILE_DEVICE_CONSOLE: u32 = 0x50;
/// `METHOD_NEITHER` (windows-sys `Win32::System::Ioctl`): buffers are raw guest pointers.
const METHOD_NEITHER: u32 = 3;

/// Bathyal-private console control code: write UTF-16 text to a console.
/// Input buffer: the UTF-16 code units; input length in bytes. On success the
/// I/O status block's `Information` holds the bytes consumed.
/// A handle that is not a console fails with `STATUS_INVALID_DEVICE_REQUEST`.
pub const IOCTL_BATHYAL_CONSOLE_WRITE: u32 = console_code(0x800);

/// Bathyal-private: the console mode, a u32 in the output buffer.
pub const IOCTL_BATHYAL_CONSOLE_GET_MODE: u32 = console_code(0x801);
/// Bathyal-private: set the console mode to the u32 in the input buffer.
pub const IOCTL_BATHYAL_CONSOLE_SET_MODE: u32 = console_code(0x802);
/// Bathyal-private: read typed UTF-16 text into the output buffer, blocking until a
/// line is typed. `Information` holds the bytes read.
pub const IOCTL_BATHYAL_CONSOLE_READ: u32 = console_code(0x803);
/// Bathyal-private: the screen's size, two u16 (columns, rows) in the output buffer.
pub const IOCTL_BATHYAL_CONSOLE_SIZE: u32 = console_code(0x804);

const fn console_code(function: u32) -> u32 {
    (FILE_DEVICE_CONSOLE << 16) | (function << 2) | METHOD_NEITHER
}

/// Index into `RTL_USER_PROCESS_PARAMETERS.Reserved2` of the standard input handle;
/// output and error follow. Bathyal's choice for these reserved slots; believed to
/// match Windows' private layout but not verified against it.
pub const PARAMS_STD_HANDLE_SLOT: usize = 2;

/// Index into `PEB.Reserved3` holding `ImageBaseAddress` (PEB offset 0x10 on x64,
/// 0x8 on x86): the executable's load address, as GetModuleHandle(NULL) returns it.
pub const PEB_IMAGE_BASE_SLOT: usize = 1;

/// Index into `TEB.Reserved2` holding `LastErrorValue` (TEB offset 0x68).
pub const TEB_LAST_ERROR_SLOT: usize = 0;

/// Bathyal-private: log that guest code called something Bathyal has not implemented.
/// Arguments: pointer to the UTF-8 name (for example `msvcrt.fprintf`), its length.
/// Returns STATUS_NOT_IMPLEMENTED. Exported by guest ntdll as `BathyalNotImplemented`.
pub const NT_BATHYAL_NOT_IMPLEMENTED: u32 = 0x1000;

/// Index into `TEB.Reserved1` holding `ThreadLocalStoragePointer` (TEB offset 0x58):
/// the array of the thread's implicit TLS blocks, indexed by each image's TLS index.
pub const TEB_TLS_POINTER_SLOT: usize = 11;

/// Most initialization routines one process start can run.
pub const MAX_INIT_ROUTINES: usize = 64;

/// `InitRoutine::kind`: a DLL entry point. Returning FALSE fails process start with
/// STATUS_DLL_INIT_FAILED.
pub const INIT_DLL_MAIN: u64 = 0;
/// `InitRoutine::kind`: a TLS callback. Its return value is ignored.
pub const INIT_TLS_CALLBACK: u64 = 1;

/// One routine to call before the executable's entry point, as
/// `routine(module, DLL_PROCESS_ATTACH, reserved)`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct InitRoutine {
    pub routine: u64,
    pub module: u64,
    pub kind: u64,
}

/// What the NT personality hands guest ntdll's `BathyalProcessStart`: routines to run
/// in order (each module's TLS callbacks, then its DLL entry point, dependencies
/// first), then the executable's entry point, called with the PEB. Its return value
/// becomes the exit code.
#[repr(C)]
pub struct StartBlock {
    pub exe_entry: u64,
    /// A 64-bit function, `u64 clock(u32 which)`, that reads a clock in nanoseconds
    /// without a system call (`Platform::guest_clock`), or 0.
    pub clock: u64,
    pub count: u64,
    pub routines: [InitRoutine; MAX_INIT_ROUTINES],
}

/// Index into `RTL_USER_PROCESS_PARAMETERS.Reserved2` of `CurrentDirectory.DosPath`
/// (offset 0x38), a UNICODE_STRING over two slots. Its handle at 0x48 is unused.
pub const PARAMS_CURRENT_DIRECTORY_SLOT: usize = 5;

/// Process parameters with the field that follows windows-sys' declaration, whose
/// position (offset 0x80 on x64, 0x48 on x86) follows from that struct's size.
/// Bathyal's own components are all that relies on it.
#[repr(C)]
pub struct ProcessParameters<P> {
    pub documented: P,
    /// `NAME=VALUE` strings in UTF-16, each NUL-terminated, then one more NUL.
    pub environment: *mut u16,
}

/// The drive whose root is the host working directory, until the C: drive prefix
/// (M7) gives each drive a directory of its own. It is the initial current directory.
pub const DRIVE_ROOT: &str = "C:\\";

/// Index into `TEB.Reserved1` of `ClientId` (TEB offset 0x40): the process id, then
/// the thread id at the next slot.
pub const TEB_CLIENT_ID_SLOT: usize = 8;

/// WoW64: a 32-bit process's thread has a 64-bit TEB and, this far after it, a 32-bit
/// TEB, as on Windows. FS points at the 32-bit one.
pub const TEB32_OFFSET: usize = 0x2000;

/// Bytes allocated for each TEB of a 32-bit process: the 64-bit TEB (with Bathyal's
/// private area), then the 32-bit TEB.
pub const TEB_ALLOCATION_WOW64: usize = 0x3000;

/// The process facts a 32-bit process's guest ntdll needs to build its 32-bit PEB and
/// process parameters (`docs/wow64.md`): the host builds only the 64-bit ones. Each
/// string is a pointer to UTF-16 code units below 4 GB and its length in bytes.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ProcessInfo {
    pub std_handles: [u64; 3],
    pub image_path: [u64; 2],
    pub command_line: [u64; 2],
    pub current_directory: [u64; 2],
    /// The environment block: a pointer to it, below 4 GB (see `ProcessParameters`).
    pub environment: u64,
    /// The 64-bit system call stub the ntdll far-calls through CS 0x33, below 4 GB
    /// (nt/src/wow64_stub.rs).
    pub syscall_stub: u64,
    /// The stub beside it that calls `StartBlock::clock` for 32-bit code.
    pub clock_stub: u64,
    /// The executable's load address, for the 32-bit PEB's ImageBaseAddress.
    pub image_base: u64,
}

/// What a 32-bit process's `BathyalProcessStart` receives: the start block, then the
/// process facts.
#[repr(C)]
pub struct StartBlock32 {
    pub start: StartBlock,
    pub process: ProcessInfo,
}
