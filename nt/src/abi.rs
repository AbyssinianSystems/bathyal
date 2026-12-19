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

/// Device type of console handles: `FILE_DEVICE_CONSOLE` (windows-sys
/// `Win32::System::Ioctl`, repeated here because this file has no dependencies).
const FILE_DEVICE_CONSOLE: u32 = 0x50;
/// `METHOD_NEITHER` (windows-sys `Win32::System::Ioctl`): buffers are raw guest pointers.
const METHOD_NEITHER: u32 = 3;

/// Bathyal-private console control code: write UTF-16 text to a console.
/// Input buffer: the UTF-16 code units; input length in bytes. On success the
/// I/O status block's `Information` holds the bytes consumed.
/// A handle that is not a console fails with `STATUS_INVALID_DEVICE_REQUEST`.
pub const IOCTL_BATHYAL_CONSOLE_WRITE: u32 = (FILE_DEVICE_CONSOLE << 16) | (0x800 << 2) | METHOD_NEITHER;

/// Index into `RTL_USER_PROCESS_PARAMETERS.Reserved2` of the standard input handle;
/// output and error follow. Bathyal's choice for these reserved slots; believed to
/// match Windows' private layout but not verified against it.
pub const PARAMS_STD_HANDLE_SLOT: usize = 2;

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
    pub count: u64,
    pub routines: [InitRoutine; MAX_INIT_ROUTINES],
}

/// Index into `TEB.Reserved1` of `ClientId` (TEB offset 0x40): the process id, then
/// the thread id at the next slot.
pub const TEB_CLIENT_ID_SLOT: usize = 8;
