// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! Bathyal's guest `ntdll.dll`.
//!
//! Each `Nt*` export is a system call stub in the shape Windows uses: move the first
//! argument from `rcx` to `r10` (the `syscall` instruction overwrites `rcx`), load the
//! call number into `eax`, `syscall`, return. The numbers are Bathyal's own, from
//! nt/src/abi.rs. On Linux, Syscall User Dispatch turns each `syscall` into a SIGSYS
//! that Bathyal answers. The 32-bit build thunks its calls to that ABI instead
//! (wow64.rs).

#![no_std]
#![allow(non_snake_case)]

#[cfg(target_arch = "x86_64")]
use core::arch::naked_asm;
#[cfg(target_arch = "x86")]
pub use wow64::*;

#[path = "../../rt.rs"]
mod rt;

#[path = "../../mem.rs"]
#[macro_use]
mod mem;
mem_exports!();

mod clock;
mod fls;
mod heap;
#[cfg(target_arch = "x86")]
mod process32;
#[cfg(target_arch = "x86_64")]
mod seh;
#[cfg(target_arch = "x86")]
mod seh32;
mod thread;
mod vectored;
#[cfg(target_arch = "x86")]
mod wow64;

#[path = "../../../nt/src/abi.rs"]
#[allow(dead_code)]
mod abi;

// On x86 these are wow64.rs's thunks instead.
#[cfg(target_arch = "x86_64")]
macro_rules! syscall_stub {
    ($name:ident, $number:expr) => {
        #[unsafe(no_mangle)]
        #[unsafe(naked)]
        pub extern "system" fn $name() {
            naked_asm!("mov r10, rcx", "mov eax, {n}", "syscall", "ret", n = const $number)
        }
    };
}
#[cfg(target_arch = "x86")]
macro_rules! syscall_stub {
    ($name:ident, $number:expr) => {};
}

syscall_stub!(NtTerminateProcess, abi::NT_TERMINATE_PROCESS);
syscall_stub!(NtWriteFile, abi::NT_WRITE_FILE);
syscall_stub!(NtDeviceIoControlFile, abi::NT_DEVICE_IO_CONTROL_FILE);
syscall_stub!(NtAllocateVirtualMemory, abi::NT_ALLOCATE_VIRTUAL_MEMORY);
syscall_stub!(NtFreeVirtualMemory, abi::NT_FREE_VIRTUAL_MEMORY);
syscall_stub!(NtProtectVirtualMemory, abi::NT_PROTECT_VIRTUAL_MEMORY);
syscall_stub!(NtQueryVirtualMemory, abi::NT_QUERY_VIRTUAL_MEMORY);
syscall_stub!(NtContinue, abi::NT_CONTINUE);
syscall_stub!(NtRaiseException, abi::NT_RAISE_EXCEPTION);
syscall_stub!(NtTerminateThread, abi::NT_TERMINATE_THREAD);
syscall_stub!(NtWaitForSingleObject, abi::NT_WAIT_FOR_SINGLE_OBJECT);
syscall_stub!(NtClose, abi::NT_CLOSE);
syscall_stub!(NtQueryInformationThread, abi::NT_QUERY_INFORMATION_THREAD);
syscall_stub!(NtDelayExecution, abi::NT_DELAY_EXECUTION);
syscall_stub!(NtCreateEvent, abi::NT_CREATE_EVENT);
syscall_stub!(NtSetEvent, abi::NT_SET_EVENT);
syscall_stub!(NtResetEvent, abi::NT_RESET_EVENT);
syscall_stub!(NtCreateMutant, abi::NT_CREATE_MUTANT);
syscall_stub!(NtReleaseMutant, abi::NT_RELEASE_MUTANT);
syscall_stub!(NtCreateSemaphore, abi::NT_CREATE_SEMAPHORE);
syscall_stub!(NtReleaseSemaphore, abi::NT_RELEASE_SEMAPHORE);
syscall_stub!(NtWaitForMultipleObjects, abi::NT_WAIT_FOR_MULTIPLE_OBJECTS);
syscall_stub!(NtCreateFile, abi::NT_CREATE_FILE);
syscall_stub!(NtOpenFile, abi::NT_OPEN_FILE);
syscall_stub!(NtReadFile, abi::NT_READ_FILE);
syscall_stub!(NtQueryInformationFile, abi::NT_QUERY_INFORMATION_FILE);
syscall_stub!(NtSetInformationFile, abi::NT_SET_INFORMATION_FILE);
syscall_stub!(NtQueryDirectoryFile, abi::NT_QUERY_DIRECTORY_FILE);
syscall_stub!(NtDeleteFile, abi::NT_DELETE_FILE);
syscall_stub!(NtQuerySystemTime, abi::NT_QUERY_SYSTEM_TIME);
syscall_stub!(NtQueryPerformanceCounter, abi::NT_QUERY_PERFORMANCE_COUNTER);
syscall_stub!(NtQuerySystemInformation, abi::NT_QUERY_SYSTEM_INFORMATION);
syscall_stub!(NtFlushBuffersFile, abi::NT_FLUSH_BUFFERS_FILE);
syscall_stub!(NtLockFile, abi::NT_LOCK_FILE);
syscall_stub!(NtUnlockFile, abi::NT_UNLOCK_FILE);
syscall_stub!(NtQueryVolumeInformationFile, abi::NT_QUERY_VOLUME_INFORMATION_FILE);
syscall_stub!(NtQueryInformationProcess, abi::NT_QUERY_INFORMATION_PROCESS);
syscall_stub!(BathyalCreateThread, abi::NT_BATHYAL_CREATE_THREAD);
syscall_stub!(BathyalWaitOnAddress, abi::NT_BATHYAL_WAIT_ON_ADDRESS);
syscall_stub!(BathyalWakeAddress, abi::NT_BATHYAL_WAKE_ADDRESS);
// Bathyal-private: BathyalNotImplemented(name: *const u8, len: usize) -> NTSTATUS.
// Guest DLLs call it from every stub so the host logs which function was reached.
syscall_stub!(BathyalNotImplemented, abi::NT_BATHYAL_NOT_IMPLEMENTED);
// Bathyal-private display calls (ADR-023), for guest user32.
syscall_stub!(BathyalWindowShow, abi::NT_BATHYAL_WINDOW_SHOW);
syscall_stub!(BathyalWindowPresent, abi::NT_BATHYAL_WINDOW_PRESENT);
syscall_stub!(BathyalWindowDestroy, abi::NT_BATHYAL_WINDOW_DESTROY);
syscall_stub!(BathyalQueryTimeZone, abi::NT_BATHYAL_QUERY_TIME_ZONE);
syscall_stub!(BathyalInputPoll, abi::NT_BATHYAL_INPUT_POLL);

/// Signature shared by DLL entry points and TLS callbacks.
type InitFn = unsafe extern "system" fn(module: usize, reason: u32, reserved: usize) -> i32;
type EntryFn = unsafe extern "system" fn(peb: usize) -> u32;
type TerminateFn = unsafe extern "system" fn(process: isize, status: i32) -> i32;

/// The x87 control word every Windows thread starts with: all exceptions masked,
/// round to nearest, 53-bit precision (observed on Windows 11 via
/// tests/programs/seh_context.c, as 64-bit and 32-bit builds). Linux starts threads
/// at 0x37f (64-bit precision), so each guest thread sets it before any program code.
const INITIAL_FPU_CONTROL: u16 = 0x27f;

fn set_initial_fpu_control() {
    let control = INITIAL_FPU_CONTROL;
    // SAFETY: loads the x87 control word from a local.
    unsafe { core::arch::asm!("fldcw [{}]", in(reg) &control, options(nostack, readonly)) };
}

fn terminate(status: i32) -> ! {
    // SAFETY: NtTerminateProcess is a stub with this Windows signature.
    unsafe {
        let f: TerminateFn = core::mem::transmute(NtTerminateProcess as *const () as usize);
        f(-1, status);
        core::arch::asm!("ud2", options(noreturn))
    }
}

/// Bathyal-private process start, where the host first enters the guest (the role
/// LdrInitializeThunk plays on Windows). Runs each TLS callback and DLL entry point
/// in the order the host gave, then the executable's entry point with the PEB, and
/// ends the process with its return value.
///
/// # Safety
/// `block` must be the start block Bathyal built for this process.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BathyalProcessStart(block: *const abi::StartBlock) -> ! {
    set_initial_fpu_control();
    thread::set_start_block(block);
    // SAFETY: caller contract.
    clock::set_clock(unsafe { (*block).clock });
    // A 32-bit process builds its 32-bit PEB and process parameters first.
    // SAFETY: a 32-bit process's block is a StartBlock32.
    #[cfg(target_arch = "x86")]
    unsafe {
        process32::build_peb(block.cast())
    };
    // SAFETY: the host built the block; routines are code in loaded images. The PEB
    // is mapped; the process heap is set before any DLL runs.
    unsafe {
        let peb = (*(rt::teb() as *const windows_sys::Win32::System::Threading::TEB)).ProcessEnvironmentBlock as usize;
        (*(peb as *mut windows_sys::Win32::System::Threading::PEB)).Reserved4[1] = heap::process_heap();
        let block = &*block;
        // DllMain's reserved argument is non-NULL for DLLs loaded at process start.
        let reserved = block as *const abi::StartBlock as usize;
        for r in &block.routines[..block.count as usize] {
            let f: InitFn = core::mem::transmute(r.routine as usize);
            let ok = f(r.module as usize, DLL_PROCESS_ATTACH, reserved);
            if r.kind == abi::INIT_DLL_MAIN && ok == 0 {
                terminate(STATUS_DLL_INIT_FAILED);
            }
        }
        let entry: EntryFn = core::mem::transmute(block.exe_entry as usize);
        let code = entry(peb);
        terminate(code as i32)
    }
}

use windows_sys::Win32::Foundation::{
    ERROR_BAD_LENGTH, ERROR_INVALID_ADDRESS, ERROR_INVALID_FUNCTION, ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER,
    ERROR_MR_MID_NOT_FOUND, ERROR_NOT_ENOUGH_MEMORY, ERROR_SUCCESS, NTSTATUS, STATUS_CONFLICTING_ADDRESSES,
    STATUS_DLL_INIT_FAILED, STATUS_FREE_VM_NOT_AT_BASE, STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_DEVICE_REQUEST,
    STATUS_INVALID_HANDLE, STATUS_INVALID_PAGE_PROTECTION, STATUS_INVALID_PARAMETER, STATUS_MEMORY_NOT_ALLOCATED,
    STATUS_NOT_COMMITTED, STATUS_NOT_IMPLEMENTED, STATUS_NO_MEMORY, STATUS_SUCCESS, STATUS_OBJECT_TYPE_MISMATCH,
    STATUS_SEMAPHORE_LIMIT_EXCEEDED, STATUS_MUTANT_NOT_OWNED, ERROR_TOO_MANY_POSTS, ERROR_NOT_OWNER, STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_NO_SUCH_FILE, ERROR_FILE_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND, ERROR_PATH_NOT_FOUND, STATUS_OBJECT_NAME_COLLISION,
    ERROR_ALREADY_EXISTS, STATUS_ACCESS_DENIED, STATUS_FILE_IS_A_DIRECTORY, ERROR_ACCESS_DENIED, STATUS_DIRECTORY_NOT_EMPTY,
    ERROR_DIR_NOT_EMPTY, STATUS_NOT_A_DIRECTORY, ERROR_DIRECTORY, STATUS_NO_MORE_FILES, ERROR_NO_MORE_FILES,
    STATUS_OBJECT_NAME_INVALID, ERROR_INVALID_NAME, STATUS_END_OF_FILE, ERROR_HANDLE_EOF, STATUS_BUFFER_TOO_SMALL,
    ERROR_INSUFFICIENT_BUFFER,
};
use windows_sys::Win32::System::SystemServices::DLL_PROCESS_ATTACH;

/// Map an NTSTATUS to a Win32 error code. Only the statuses Bathyal returns so far;
/// anything else maps to ERROR_MR_MID_NOT_FOUND, as Windows does for unknown codes.
#[unsafe(no_mangle)]
pub extern "system" fn RtlNtStatusToDosError(status: NTSTATUS) -> u32 {
    match status {
        STATUS_SUCCESS => ERROR_SUCCESS,
        STATUS_INVALID_HANDLE | STATUS_OBJECT_TYPE_MISMATCH => ERROR_INVALID_HANDLE,
        STATUS_SEMAPHORE_LIMIT_EXCEEDED => ERROR_TOO_MANY_POSTS,
        STATUS_MUTANT_NOT_OWNED => ERROR_NOT_OWNER,
        windows_sys::Win32::Foundation::STATUS_LOCK_NOT_GRANTED | windows_sys::Win32::Foundation::STATUS_FILE_LOCK_CONFLICT => {
            windows_sys::Win32::Foundation::ERROR_LOCK_VIOLATION
        }
        windows_sys::Win32::Foundation::STATUS_RANGE_NOT_LOCKED => windows_sys::Win32::Foundation::ERROR_NOT_LOCKED,
        windows_sys::Win32::Foundation::STATUS_PIPE_BROKEN => windows_sys::Win32::Foundation::ERROR_BROKEN_PIPE,
        STATUS_OBJECT_NAME_NOT_FOUND | STATUS_NO_SUCH_FILE => ERROR_FILE_NOT_FOUND,
        STATUS_OBJECT_PATH_NOT_FOUND => ERROR_PATH_NOT_FOUND,
        STATUS_OBJECT_NAME_COLLISION => ERROR_ALREADY_EXISTS,
        STATUS_ACCESS_DENIED | STATUS_FILE_IS_A_DIRECTORY | windows_sys::Win32::Foundation::STATUS_CANNOT_DELETE
        | windows_sys::Win32::Foundation::STATUS_DELETE_PENDING => ERROR_ACCESS_DENIED,
        STATUS_DIRECTORY_NOT_EMPTY => ERROR_DIR_NOT_EMPTY,
        STATUS_NOT_A_DIRECTORY => ERROR_DIRECTORY,
        STATUS_NO_MORE_FILES => ERROR_NO_MORE_FILES,
        STATUS_OBJECT_NAME_INVALID => ERROR_INVALID_NAME,
        STATUS_END_OF_FILE => ERROR_HANDLE_EOF,
        STATUS_BUFFER_TOO_SMALL => ERROR_INSUFFICIENT_BUFFER,
        STATUS_INVALID_PARAMETER | STATUS_INVALID_PAGE_PROTECTION | windows_sys::Win32::Foundation::STATUS_UNABLE_TO_FREE_VM => ERROR_INVALID_PARAMETER,
        STATUS_CONFLICTING_ADDRESSES | STATUS_NOT_COMMITTED | STATUS_FREE_VM_NOT_AT_BASE | STATUS_MEMORY_NOT_ALLOCATED => {
            ERROR_INVALID_ADDRESS
        }
        STATUS_NO_MEMORY => ERROR_NOT_ENOUGH_MEMORY,
        windows_sys::Win32::Foundation::STATUS_ACCESS_VIOLATION => windows_sys::Win32::Foundation::ERROR_NOACCESS,
        windows_sys::Win32::Foundation::STATUS_INVALID_USER_BUFFER => windows_sys::Win32::Foundation::ERROR_INVALID_USER_BUFFER,
        STATUS_INFO_LENGTH_MISMATCH => ERROR_BAD_LENGTH,
        STATUS_INVALID_DEVICE_REQUEST | STATUS_NOT_IMPLEMENTED => ERROR_INVALID_FUNCTION,
        _ => ERROR_MR_MID_NOT_FOUND,
    }
}
