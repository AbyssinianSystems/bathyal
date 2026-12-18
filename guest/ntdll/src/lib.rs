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

// NTSTATUS and Win32 error values, from the Windows documentation.
const STATUS_SUCCESS: i32 = 0;
const STATUS_INVALID_HANDLE: i32 = 0xC000_0008_u32 as i32;
const STATUS_INVALID_PARAMETER: i32 = 0xC000_000D_u32 as i32;
const STATUS_INVALID_DEVICE_REQUEST: i32 = 0xC000_0010_u32 as i32;
const STATUS_NOT_IMPLEMENTED: i32 = 0xC000_0002_u32 as i32;
const ERROR_SUCCESS: u32 = 0;
const ERROR_INVALID_FUNCTION: u32 = 1;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_MR_MID_NOT_FOUND: u32 = 317;

/// Map an NTSTATUS to a Win32 error code. Only the statuses Bathyal returns so far;
/// anything else maps to ERROR_MR_MID_NOT_FOUND, as Windows does for unknown codes.
#[unsafe(no_mangle)]
pub extern "system" fn RtlNtStatusToDosError(status: i32) -> u32 {
    match status {
        STATUS_SUCCESS => ERROR_SUCCESS,
        STATUS_INVALID_HANDLE => ERROR_INVALID_HANDLE,
        STATUS_INVALID_PARAMETER => ERROR_INVALID_PARAMETER,
        STATUS_INVALID_DEVICE_REQUEST | STATUS_NOT_IMPLEMENTED => ERROR_INVALID_FUNCTION,
        _ => ERROR_MR_MID_NOT_FOUND,
    }
}

/// DLL entry point. Bathyal's ntdll needs no initialization.
#[unsafe(no_mangle)]
pub extern "system" fn DllMainCRTStartup(_module: usize, _reason: u32, _reserved: usize) -> i32 {
    1
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    // No unwinding in guest DLLs: stop at an invalid instruction.
    // SAFETY: ud2 only raises an invalid-opcode fault.
    unsafe { core::arch::asm!("ud2", options(noreturn)) }
}
