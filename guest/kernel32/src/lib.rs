// SPDX-License-Identifier: GPL-3.0-or-later
//! Bathyal's guest `kernel32.dll`. Milestone 1 exports: GetStdHandle, WriteConsoleW,
//! WriteFile, GetLastError, ExitProcess. Each is a thin layer over ntdll, as on Windows.

#![no_std]
#![allow(non_snake_case)]

use core::arch::asm;
use core::ffi::c_void;
use core::ptr;

use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{ERROR_INVALID_HANDLE, FALSE, HANDLE, INVALID_HANDLE_VALUE, NTSTATUS, TRUE};
use windows_sys::Win32::System::Console::{STD_ERROR_HANDLE, STD_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};
use windows_sys::Win32::System::IO::{IO_STATUS_BLOCK, OVERLAPPED};
use windows_sys::Win32::System::Threading::TEB;

#[path = "../../../nt/src/abi.rs"]
#[allow(dead_code)]
mod abi;

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn NtTerminateProcess(process: HANDLE, status: NTSTATUS) -> NTSTATUS;
    fn NtWriteFile(
        file: HANDLE,
        event: HANDLE,
        apc: *mut c_void,
        apc_context: *mut c_void,
        iosb: *mut IO_STATUS_BLOCK,
        buffer: *const c_void,
        length: u32,
        offset: *const i64,
        key: *const u32,
    ) -> NTSTATUS;
    fn NtDeviceIoControlFile(
        file: HANDLE,
        event: HANDLE,
        apc: *mut c_void,
        apc_context: *mut c_void,
        iosb: *mut IO_STATUS_BLOCK,
        code: u32,
        input: *const c_void,
        input_length: u32,
        output: *mut c_void,
        output_length: u32,
    ) -> NTSTATUS;
    fn RtlNtStatusToDosError(status: NTSTATUS) -> u32;
}

/// The current thread's TEB, read through GS as Windows code does.
fn teb() -> *mut TEB {
    let teb: *mut TEB;
    // SAFETY: Bathyal points GS at the TEB before guest code runs; NT_TIB.Self is at 0x30.
    unsafe { asm!("mov {}, gs:[0x30]", out(reg) teb, options(nostack, readonly, preserves_flags)) };
    teb
}

fn set_last_error(error: u32) {
    // SAFETY: the TEB is mapped and owned by this thread.
    unsafe { (*teb()).Reserved2[abi::TEB_LAST_ERROR_SLOT] = error as usize as *mut c_void };
}

fn fail(status: NTSTATUS) -> BOOL {
    // SAFETY: plain function in ntdll.
    set_last_error(unsafe { RtlNtStatusToDosError(status) });
    FALSE
}

#[unsafe(no_mangle)]
pub extern "system" fn GetLastError() -> u32 {
    // SAFETY: the TEB is mapped and owned by this thread.
    unsafe { (*teb()).Reserved2[abi::TEB_LAST_ERROR_SLOT] as usize as u32 }
}

#[unsafe(no_mangle)]
pub extern "system" fn GetStdHandle(which: STD_HANDLE) -> HANDLE {
    let slot = match which {
        STD_INPUT_HANDLE => 0,
        STD_OUTPUT_HANDLE => 1,
        STD_ERROR_HANDLE => 2,
        _ => {
            set_last_error(ERROR_INVALID_HANDLE);
            return INVALID_HANDLE_VALUE;
        }
    };
    // SAFETY: Bathyal builds the PEB and process parameters before guest code runs.
    unsafe { (*(*(*teb()).ProcessEnvironmentBlock).ProcessParameters).Reserved2[abi::PARAMS_STD_HANDLE_SLOT + slot] }
}

/// # Safety
/// `buffer` must hold `chars` UTF-16 units; `written` must be null or writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn WriteConsoleW(console: HANDLE, buffer: *const c_void, chars: u32, written: *mut u32, _reserved: *const c_void) -> BOOL {
    let mut iosb = IO_STATUS_BLOCK { Anonymous: unsafe { core::mem::zeroed() }, Information: 0 };
    let Some(bytes) = chars.checked_mul(2) else {
        return fail(windows_sys::Win32::Foundation::STATUS_INVALID_PARAMETER);
    };
    // SAFETY: arguments pass through to ntdll; Bathyal checks the handle.
    let status = unsafe {
        NtDeviceIoControlFile(console, ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), &mut iosb, abi::IOCTL_BATHYAL_CONSOLE_WRITE, buffer, bytes, ptr::null_mut(), 0)
    };
    if status < 0 {
        return fail(status);
    }
    if !written.is_null() {
        // SAFETY: caller-provided out pointer.
        unsafe { *written = (iosb.Information / 2) as u32 };
    }
    TRUE
}

/// # Safety
/// `buffer` must hold `length` bytes; `written` and `overlapped` must be null or valid.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn WriteFile(file: HANDLE, buffer: *const c_void, length: u32, written: *mut u32, overlapped: *mut OVERLAPPED) -> BOOL {
    // Documented: WriteFile zeroes *written before doing any work.
    if !written.is_null() {
        // SAFETY: caller-provided out pointer.
        unsafe { *written = 0 };
    }
    let (event, offset) = if overlapped.is_null() {
        (ptr::null_mut(), ptr::null())
    } else {
        // Bathyal answers overlapped writes with STATUS_NOT_IMPLEMENTED for now.
        // SAFETY: caller-provided OVERLAPPED.
        unsafe { ((*overlapped).hEvent, ptr::addr_of!((*overlapped).Anonymous).cast::<i64>()) }
    };
    let mut iosb = IO_STATUS_BLOCK { Anonymous: unsafe { core::mem::zeroed() }, Information: 0 };
    // SAFETY: arguments pass through to ntdll; Bathyal checks the handle.
    let status = unsafe { NtWriteFile(file, event, ptr::null_mut(), ptr::null_mut(), &mut iosb, buffer, length, offset, ptr::null()) };
    if status < 0 {
        return fail(status);
    }
    if !written.is_null() {
        // SAFETY: caller-provided out pointer.
        unsafe { *written = iosb.Information as u32 };
    }
    TRUE
}

#[unsafe(no_mangle)]
pub extern "system" fn ExitProcess(code: u32) -> ! {
    // SAFETY: -1 is the current-process pseudo handle.
    unsafe { NtTerminateProcess(-1isize as HANDLE, code as NTSTATUS) };
    // NtTerminateProcess on the current process does not return.
    // SAFETY: ud2 only raises an invalid-opcode fault.
    unsafe { asm!("ud2", options(noreturn)) }
}

// DLL entry point: return TRUE. Bathyal's kernel32 needs no initialization. Written in assembly
// so it stays out of the export table: rustc exports every #[no_mangle] function,
// and Windows DLLs do not export their entry point.
core::arch::global_asm!(".globl DllMainCRTStartup", "DllMainCRTStartup:", "mov eax, 1", "ret");

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    // No unwinding in guest DLLs: stop at an invalid instruction.
    // SAFETY: ud2 only raises an invalid-opcode fault.
    unsafe { core::arch::asm!("ud2", options(noreturn)) }
}
