// SPDX-License-Identifier: GPL-3.0-or-later
//! Bathyal's guest `ntdll.dll`.
//!
//! Each `Nt*` export is a system call stub in the shape Windows uses: move the first
//! argument from `rcx` to `r10` (the `syscall` instruction overwrites `rcx`), load the
//! call number into `eax`, `syscall`, return. The numbers are Bathyal's own, from
//! nt/src/abi.rs. On Linux, Syscall User Dispatch turns each `syscall` into a SIGSYS
//! that Bathyal answers.

#![no_std]
#![allow(non_snake_case)]

use core::arch::naked_asm;

#[path = "../../../nt/src/abi.rs"]
#[allow(dead_code)]
mod abi;

macro_rules! syscall_stub {
    ($name:ident, $number:expr) => {
        #[unsafe(no_mangle)]
        #[unsafe(naked)]
        pub extern "system" fn $name() {
            naked_asm!("mov r10, rcx", "mov eax, {n}", "syscall", "ret", n = const $number)
        }
    };
}

syscall_stub!(NtTerminateProcess, abi::NT_TERMINATE_PROCESS);
syscall_stub!(NtWriteFile, abi::NT_WRITE_FILE);
syscall_stub!(NtDeviceIoControlFile, abi::NT_DEVICE_IO_CONTROL_FILE);

use windows_sys::Win32::Foundation::{
    ERROR_INVALID_FUNCTION, ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER, ERROR_MR_MID_NOT_FOUND, ERROR_SUCCESS, NTSTATUS,
    STATUS_INVALID_DEVICE_REQUEST, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, STATUS_NOT_IMPLEMENTED, STATUS_SUCCESS,
};

/// Map an NTSTATUS to a Win32 error code. Only the statuses Bathyal returns so far;
/// anything else maps to ERROR_MR_MID_NOT_FOUND, as Windows does for unknown codes.
#[unsafe(no_mangle)]
pub extern "system" fn RtlNtStatusToDosError(status: NTSTATUS) -> u32 {
    match status {
        STATUS_SUCCESS => ERROR_SUCCESS,
        STATUS_INVALID_HANDLE => ERROR_INVALID_HANDLE,
        STATUS_INVALID_PARAMETER => ERROR_INVALID_PARAMETER,
        STATUS_INVALID_DEVICE_REQUEST | STATUS_NOT_IMPLEMENTED => ERROR_INVALID_FUNCTION,
        _ => ERROR_MR_MID_NOT_FOUND,
    }
}

// DLL entry point: return TRUE. Bathyal's ntdll needs no initialization. Written in assembly
// so it stays out of the export table: rustc exports every #[no_mangle] function,
// and Windows DLLs do not export their entry point.
core::arch::global_asm!(".globl DllMainCRTStartup", "DllMainCRTStartup:", "mov eax, 1", "ret");

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    // No unwinding in guest DLLs: stop at an invalid instruction.
    // SAFETY: ud2 only raises an invalid-opcode fault.
    unsafe { core::arch::asm!("ud2", options(noreturn)) }
}
