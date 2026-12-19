// SPDX-License-Identifier: GPL-3.0-or-later
//! Exceptions in the 32-bit ntdll: not implemented yet.
//!
//! Original. x86 SEH is a chain of frames from fs:[0], unlike x64's table-based
//! unwinding (seh.rs), so it needs its own dispatcher. Until a 32-bit exception test
//! needs one, these exports exist so kernel32 links and the host finds its entry
//! points; each reports STATUS_NOT_IMPLEMENTED.

use core::ffi::c_void;

use windows_sys::Win32::System::Diagnostics::Debug::{EXCEPTION_RECORD, LPTOP_LEVEL_EXCEPTION_FILTER, PVECTORED_EXCEPTION_HANDLER};

fn not_implemented(name: &str) {
    crate::wow64::not_implemented(name);
}

/// Logs STATUS_NOT_IMPLEMENTED and returns null.
#[unsafe(no_mangle)]
pub extern "system" fn RtlAddVectoredExceptionHandler(_first: u32, _handler: PVECTORED_EXCEPTION_HANDLER) -> *mut c_void {
    not_implemented("RtlAddVectoredExceptionHandler (x86)");
    core::ptr::null_mut()
}

/// Logs STATUS_NOT_IMPLEMENTED and returns 0.
#[unsafe(no_mangle)]
pub extern "system" fn RtlRemoveVectoredExceptionHandler(_handle: *mut c_void) -> u32 {
    not_implemented("RtlRemoveVectoredExceptionHandler (x86)");
    0
}

/// Logs STATUS_NOT_IMPLEMENTED and returns null (no previous filter).
#[unsafe(no_mangle)]
pub extern "system" fn BathyalSetUnhandledExceptionFilter(_filter: LPTOP_LEVEL_EXCEPTION_FILTER) -> LPTOP_LEVEL_EXCEPTION_FILTER {
    not_implemented("SetUnhandledExceptionFilter (x86)");
    None
}

/// Logs STATUS_NOT_IMPLEMENTED and ends the process: no handler can run.
///
/// # Safety
/// No requirements; the record is not read.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn RtlRaiseException(record: *mut EXCEPTION_RECORD) {
    not_implemented("RtlRaiseException (x86)");
    // SAFETY: the caller passed a record; on Windows an unhandled exception ends the
    // process with its code.
    let code = if record.is_null() { 0 } else { unsafe { (*record).ExceptionCode } };
    crate::terminate(code)
}

/// Where the host would resume a thread that took a hardware exception. Logs
/// STATUS_NOT_IMPLEMENTED and ends the process with the exception code.
///
/// # Safety
/// Entered by the host only.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn BathyalExceptionDispatcher(record: *mut EXCEPTION_RECORD, _context: *mut c_void) -> ! {
    not_implemented("exception dispatch (x86)");
    // SAFETY: the host wrote the record.
    let code = if record.is_null() { 0 } else { unsafe { (*record).ExceptionCode } };
    crate::terminate(code)
}
