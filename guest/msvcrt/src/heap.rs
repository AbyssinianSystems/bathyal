// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! The C heap is the process heap, as in Microsoft's C runtime.

use core::ffi::c_void;

use windows_sys::Win32::Foundation::HANDLE;

#[cfg_attr(target_arch = "x86", link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated"))]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GetProcessHeap() -> HANDLE;
    fn HeapAlloc(heap: HANDLE, flags: u32, size: usize) -> *mut c_void;
    fn HeapFree(heap: HANDLE, flags: u32, block: *mut c_void) -> i32;
    fn HeapReAlloc(heap: HANDLE, flags: u32, block: *mut c_void, size: usize) -> *mut c_void;
}

const HEAP_ZERO_MEMORY: u32 = 0x8;

pub fn alloc(size: usize, zero: bool) -> *mut c_void {
    // SAFETY: plain kernel32 calls.
    unsafe { HeapAlloc(GetProcessHeap(), if zero { HEAP_ZERO_MEMORY } else { 0 }, size) }
}

/// # Safety
/// `block` must be null or a live block of the process heap.
pub unsafe fn free(block: *mut c_void) {
    if !block.is_null() {
        // SAFETY: caller contract.
        unsafe { HeapFree(GetProcessHeap(), 0, block) };
    }
}

/// # Safety
/// `block` must be a live block of the process heap.
pub unsafe fn realloc(block: *mut c_void, size: usize) -> *mut c_void {
    // SAFETY: caller contract.
    unsafe { HeapReAlloc(GetProcessHeap(), 0, block, size) }
}
