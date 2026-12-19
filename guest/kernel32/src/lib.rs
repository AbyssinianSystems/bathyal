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
use windows_sys::Win32::System::Diagnostics::Debug::{
    RtlRaiseException, EXCEPTION_RECORD, LPTOP_LEVEL_EXCEPTION_FILTER, PVECTORED_EXCEPTION_HANDLER,
};
use windows_sys::Win32::System::SystemServices::{EXCEPTION_NONCONTINUABLE, EXCEPTION_SOFTWARE_ORIGINATE};
use windows_sys::Win32::System::Memory::MEMORY_BASIC_INFORMATION;
use windows_sys::Win32::System::Threading::{CRITICAL_SECTION, TEB};

#[path = "../../rt.rs"]
mod rt;

#[path = "../../mem.rs"]
#[macro_use]
mod mem;
mem_private!();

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
    fn NtAllocateVirtualMemory(process: HANDLE, base: *mut *mut c_void, zero_bits: usize, size: *mut usize, kind: u32, protect: u32) -> NTSTATUS;
    fn NtFreeVirtualMemory(process: HANDLE, base: *mut *mut c_void, size: *mut usize, kind: u32) -> NTSTATUS;
    fn NtProtectVirtualMemory(process: HANDLE, base: *mut *mut c_void, size: *mut usize, protect: u32, old: *mut u32) -> NTSTATUS;
    fn NtQueryVirtualMemory(process: HANDLE, base: *const c_void, class: u32, info: *mut c_void, length: usize, returned: *mut usize) -> NTSTATUS;
    fn RtlNtStatusToDosError(status: NTSTATUS) -> u32;
    fn RtlAddVectoredExceptionHandler(first: u32, handler: PVECTORED_EXCEPTION_HANDLER) -> *mut c_void;
    fn RtlRemoveVectoredExceptionHandler(handle: *mut c_void) -> u32;
    fn BathyalSetUnhandledExceptionFilter(filter: LPTOP_LEVEL_EXCEPTION_FILTER) -> LPTOP_LEVEL_EXCEPTION_FILTER;
    fn BathyalNotImplemented(name: *const u8, len: usize) -> NTSTATUS;
}

/// Log on the host that a stubbed function was called, and set the last error as
/// for STATUS_NOT_IMPLEMENTED.
fn not_implemented(name: &str) {
    // SAFETY: plain ntdll calls with a valid string.
    unsafe {
        let status = BathyalNotImplemented(name.as_ptr(), name.len());
        set_last_error(RtlNtStatusToDosError(status));
    }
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

// ---- M2: imports of MinGW's default CRT startup ----

fn current_thread_id() -> HANDLE {
    // SAFETY: the TEB is mapped and owned by this thread.
    unsafe { (*teb()).Reserved1[abi::TEB_CLIENT_ID_SLOT + 1] }
}

// Critical sections. Bathyal runs one thread so far, so a section is never
// contended; waiting arrives with threads (M2). Field values follow the documented
// Vista-and-later layout: LockCount is -1 when free and -2 when held with no waiters.

/// # Safety
/// `section` must point to writable memory for a CRITICAL_SECTION.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn InitializeCriticalSection(section: *mut CRITICAL_SECTION) {
    // SAFETY: caller-provided section.
    unsafe {
        ptr::write_bytes(section, 0, 1);
        (*section).LockCount = -1;
    }
}

/// # Safety
/// `section` must be an initialized CRITICAL_SECTION.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn EnterCriticalSection(section: *mut CRITICAL_SECTION) {
    let me = current_thread_id();
    // SAFETY: caller-provided section.
    unsafe {
        let cs = &mut *section;
        if cs.OwningThread == me {
            cs.RecursionCount += 1;
            return;
        }
        if !cs.OwningThread.is_null() {
            // Held by another thread: impossible until Bathyal has threads.
            not_implemented("kernel32.EnterCriticalSection (contended)");
        }
        cs.OwningThread = me;
        cs.RecursionCount = 1;
        cs.LockCount = -2;
    }
}

/// # Safety
/// `section` must be an initialized CRITICAL_SECTION owned by this thread.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn LeaveCriticalSection(section: *mut CRITICAL_SECTION) {
    // SAFETY: caller-provided section.
    unsafe {
        let cs = &mut *section;
        cs.RecursionCount -= 1;
        if cs.RecursionCount <= 0 {
            cs.RecursionCount = 0;
            cs.OwningThread = ptr::null_mut();
            cs.LockCount = -1;
        }
    }
}

/// # Safety
/// `section` must be an initialized CRITICAL_SECTION that no thread holds.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DeleteCriticalSection(_section: *mut CRITICAL_SECTION) {
    // Nothing to release: Bathyal's sections own no kernel objects yet.
}

#[unsafe(no_mangle)]
pub extern "system" fn TlsGetValue(_index: u32) -> *mut c_void {
    not_implemented("kernel32.TlsGetValue");
    ptr::null_mut()
}

/// The current-process pseudo-handle.
const CURRENT_PROCESS: HANDLE = -1isize as HANDLE;

/// Set the last error from `status` and return whether it is success.
fn succeeded(status: NTSTATUS) -> bool {
    if status < 0 {
        // SAFETY: plain ntdll call.
        set_last_error(unsafe { RtlNtStatusToDosError(status) });
        false
    } else {
        true
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn VirtualAlloc(address: *mut c_void, size: usize, kind: u32, protect: u32) -> *mut c_void {
    let (mut base, mut size) = (address, size);
    // SAFETY: plain ntdll call with local out-parameters.
    let status = unsafe { NtAllocateVirtualMemory(CURRENT_PROCESS, &mut base, 0, &mut size, kind, protect) };
    if succeeded(status) { base } else { ptr::null_mut() }
}

#[unsafe(no_mangle)]
pub extern "system" fn VirtualFree(address: *mut c_void, size: usize, kind: u32) -> BOOL {
    let (mut base, mut size) = (address, size);
    // SAFETY: plain ntdll call with local out-parameters.
    let status = unsafe { NtFreeVirtualMemory(CURRENT_PROCESS, &mut base, &mut size, kind) };
    if succeeded(status) { TRUE } else { FALSE }
}

/// # Safety
/// `old` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn VirtualProtect(address: *mut c_void, size: usize, protect: u32, old: *mut u32) -> BOOL {
    let (mut base, mut size) = (address, size);
    // SAFETY: plain ntdll call; `old` is the caller's.
    let status = unsafe { NtProtectVirtualMemory(CURRENT_PROCESS, &mut base, &mut size, protect, old) };
    if succeeded(status) { TRUE } else { FALSE }
}

/// Returns the bytes written to `buffer`, or 0 on failure.
///
/// # Safety
/// `buffer` must hold `length` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn VirtualQuery(address: *const c_void, buffer: *mut MEMORY_BASIC_INFORMATION, length: usize) -> usize {
    let mut returned = 0;
    // SAFETY: plain ntdll call; class 0 is MemoryBasicInformation.
    let status = unsafe { NtQueryVirtualMemory(CURRENT_PROCESS, address, 0, buffer.cast(), length, &mut returned) };
    if succeeded(status) { returned } else { 0 }
}

/// Install a new top-level exception filter and return the previous one. ntdll
/// keeps it and calls it for exceptions no handler took.
#[unsafe(no_mangle)]
pub extern "system" fn SetUnhandledExceptionFilter(filter: LPTOP_LEVEL_EXCEPTION_FILTER) -> LPTOP_LEVEL_EXCEPTION_FILTER {
    // SAFETY: plain ntdll call.
    unsafe { BathyalSetUnhandledExceptionFilter(filter) }
}

#[unsafe(no_mangle)]
pub extern "system" fn AddVectoredExceptionHandler(first: u32, handler: PVECTORED_EXCEPTION_HANDLER) -> *mut c_void {
    // SAFETY: plain ntdll call.
    unsafe { RtlAddVectoredExceptionHandler(first, handler) }
}

// ntdll only compares the handle with the ones it handed out; it never dereferences it.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub extern "system" fn RemoveVectoredExceptionHandler(handle: *mut c_void) -> u32 {
    // SAFETY: plain ntdll call.
    unsafe { RtlRemoveVectoredExceptionHandler(handle) }
}

/// Raise a software exception. Windows marks it EXCEPTION_SOFTWARE_ORIGINATE (observed
/// via tests/programs/seh_vectored.c) and keeps only EXCEPTION_NONCONTINUABLE of
/// `flags`. At most 15 arguments (EXCEPTION_MAXIMUM_PARAMETERS) are kept.
///
/// # Safety
/// `arguments` must hold `count` values, or be null.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn RaiseException(code: u32, flags: u32, count: u32, arguments: *const usize) {
    // SAFETY: plain data; all-zero is valid.
    let mut record: EXCEPTION_RECORD = unsafe { core::mem::zeroed() };
    record.ExceptionCode = code as NTSTATUS;
    record.ExceptionFlags = (flags & EXCEPTION_NONCONTINUABLE) | EXCEPTION_SOFTWARE_ORIGINATE;
    if !arguments.is_null() {
        let n = (count as usize).min(record.ExceptionInformation.len());
        // SAFETY: caller contract.
        unsafe { ptr::copy_nonoverlapping(arguments, record.ExceptionInformation.as_mut_ptr(), n) };
        record.NumberParameters = n as u32;
    }
    // SAFETY: plain call; returns if a handler continues execution. windows-sys
    // declares it as a kernel32 export: kernel32 forwards it to ntdll.
    unsafe { RtlRaiseException(&record) }
}

#[unsafe(no_mangle)]
pub extern "system" fn Sleep(_milliseconds: u32) {
    not_implemented("kernel32.Sleep");
}
