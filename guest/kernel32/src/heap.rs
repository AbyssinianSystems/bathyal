// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! Heap functions over ntdll's process heap.
//!
//! Original, from the Win32 documentation. Only the process heap exists: HeapCreate
//! and HeapDestroy are stubs until a program needs private heaps.

use core::ffi::c_void;
use core::ptr;

use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{ERROR_INVALID_PARAMETER, ERROR_NOT_ENOUGH_MEMORY, FALSE, HANDLE, HLOCAL, TRUE};

use crate::{not_implemented, set_last_error, teb};

#[cfg_attr(target_arch = "x86", link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated"))]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn RtlAllocateHeap(heap: HANDLE, flags: u32, size: usize) -> *mut c_void;
    fn RtlFreeHeap(heap: HANDLE, flags: u32, block: *mut c_void) -> u8;
    fn RtlReAllocateHeap(heap: HANDLE, flags: u32, block: *mut c_void, size: usize) -> *mut c_void;
    fn RtlSizeHeap(heap: HANDLE, flags: u32, block: *const c_void) -> usize;
}

/// `PEB.ProcessHeap`, which ntdll sets at process start.
#[unsafe(no_mangle)]
pub extern "system" fn GetProcessHeap() -> HANDLE {
    // SAFETY: the TEB and PEB are mapped for the whole process.
    unsafe { (*(*teb()).ProcessEnvironmentBlock).Reserved4[1] }
}

// A HANDLE is an opaque value here, never dereferenced.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub extern "system" fn HeapAlloc(heap: HANDLE, flags: u32, size: usize) -> *mut c_void {
    // SAFETY: plain ntdll call.
    let block = unsafe { RtlAllocateHeap(heap, flags, size) };
    if block.is_null() {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
    }
    block
}

/// # Safety
/// `block` must be null or a live block of `heap`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn HeapFree(heap: HANDLE, flags: u32, block: *mut c_void) -> BOOL {
    // SAFETY: caller contract.
    if unsafe { RtlFreeHeap(heap, flags, block) } != 0 {
        TRUE
    } else {
        set_last_error(ERROR_INVALID_PARAMETER);
        FALSE
    }
}

/// # Safety
/// `block` must be a live block of `heap`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn HeapReAlloc(heap: HANDLE, flags: u32, block: *mut c_void, size: usize) -> *mut c_void {
    // SAFETY: caller contract.
    let new = unsafe { RtlReAllocateHeap(heap, flags, block, size) };
    if new.is_null() {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
    }
    new
}

/// # Safety
/// `block` must be a live block of `heap`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn HeapSize(heap: HANDLE, flags: u32, block: *const c_void) -> usize {
    // SAFETY: caller contract.
    unsafe { RtlSizeHeap(heap, flags, block) }
}

#[unsafe(no_mangle)]
pub extern "system" fn HeapCreate(_options: u32, _initial: usize, _maximum: usize) -> HANDLE {
    not_implemented("kernel32.HeapCreate");
    ptr::null_mut()
}

// A HANDLE is an opaque value here, never dereferenced.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub extern "system" fn HeapDestroy(_heap: HANDLE) -> BOOL {
    not_implemented("kernel32.HeapDestroy");
    FALSE
}

// A HANDLE is an opaque value here, never dereferenced.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub extern "system" fn HeapCompact(_heap: HANDLE, _flags: u32) -> usize {
    not_implemented("kernel32.HeapCompact");
    0
}

// A HANDLE is an opaque value here, never dereferenced.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
#[unsafe(no_mangle)]
pub extern "system" fn HeapValidate(_heap: HANDLE, _flags: u32, _block: *const c_void) -> BOOL {
    not_implemented("kernel32.HeapValidate");
    FALSE
}

/// Local memory is the process heap, as on Windows. Returns null on success.
///
/// # Safety
/// `block` must be null or a live block of the process heap.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn LocalFree(block: HLOCAL) -> HLOCAL {
    // SAFETY: caller contract.
    if block.is_null() || unsafe { RtlFreeHeap(GetProcessHeap(), 0, block) } != 0 {
        ptr::null_mut()
    } else {
        set_last_error(ERROR_INVALID_PARAMETER);
        block
    }
}
