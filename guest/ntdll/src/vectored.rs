// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! Vectored exception handlers and the top-level filter, shared by the 64-bit
//! dispatcher (seh.rs) and the 32-bit one (seh32.rs). Original.
//!
//! Vectored handlers run before any frame-based handler, in the order
//! RtlAddVectoredExceptionHandler set; the top-level filter, which kernel32's
//! SetUnhandledExceptionFilter sets, runs once no handler took the exception.

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicUsize, Ordering};

use windows_sys::Win32::System::Diagnostics::Debug::{
    EXCEPTION_CONTINUE_EXECUTION, EXCEPTION_POINTERS, LPTOP_LEVEL_EXCEPTION_FILTER, PVECTORED_EXCEPTION_HANDLER,
};

use crate::thread::Lock;

const MAX_VECTORED: usize = 64;

struct Vectored {
    handlers: [PVECTORED_EXCEPTION_HANDLER; MAX_VECTORED],
    /// Indices into `handlers`, in calling order.
    order: [usize; MAX_VECTORED],
    count: usize,
}

/// Guarded by VECTORED_LOCK.
static mut VECTORED: Vectored = Vectored { handlers: [None; MAX_VECTORED], order: [0; MAX_VECTORED], count: 0 };
static VECTORED_LOCK: Lock = Lock::new();
/// The top-level filter's address, or 0.
static TOP_LEVEL_FILTER: AtomicUsize = AtomicUsize::new(0);

/// Add a vectored handler, first in line if `first` is nonzero. Returns a handle for
/// RtlRemoveVectoredExceptionHandler, or null if the table is full.
#[unsafe(no_mangle)]
pub extern "system" fn RtlAddVectoredExceptionHandler(first: u32, handler: PVECTORED_EXCEPTION_HANDLER) -> *mut c_void {
    // SAFETY: VECTORED is only touched under its lock.
    VECTORED_LOCK.with(|| unsafe {
        let v = &mut *ptr::addr_of_mut!(VECTORED);
        let Some(slot) = v.handlers.iter().position(|h| h.is_none()) else { return ptr::null_mut() };
        if handler.is_none() {
            return ptr::null_mut();
        }
        v.handlers[slot] = handler;
        if first != 0 {
            v.order.copy_within(0..v.count, 1);
            v.order[0] = slot;
        } else {
            v.order[v.count] = slot;
        }
        v.count += 1;
        ptr::addr_of_mut!(v.handlers[slot]).cast()
    })
}

/// Remove a vectored handler. Returns nonzero if `handle` was registered.
#[unsafe(no_mangle)]
pub extern "system" fn RtlRemoveVectoredExceptionHandler(handle: *mut c_void) -> u32 {
    // SAFETY: VECTORED is only touched under its lock.
    VECTORED_LOCK.with(|| unsafe {
        let v = &mut *ptr::addr_of_mut!(VECTORED);
        let Some(pos) = (0..v.count).find(|&i| ptr::addr_of_mut!(v.handlers[v.order[i]]).cast() == handle) else { return 0 };
        v.handlers[v.order[pos]] = None;
        v.order.copy_within(pos + 1..v.count, pos);
        v.count -= 1;
        1
    })
}

/// Bathyal-private: set the filter called for exceptions no handler took, returning
/// the previous one. kernel32's SetUnhandledExceptionFilter calls it.
#[unsafe(no_mangle)]
pub extern "system" fn BathyalSetUnhandledExceptionFilter(filter: LPTOP_LEVEL_EXCEPTION_FILTER) -> LPTOP_LEVEL_EXCEPTION_FILTER {
    let previous = TOP_LEVEL_FILTER.swap(filter.map_or(0, |f| f as usize), Ordering::AcqRel);
    // SAFETY: only filters (or 0, None) are stored.
    unsafe { core::mem::transmute::<usize, LPTOP_LEVEL_EXCEPTION_FILTER>(previous) }
}

/// Offer the exception to each vectored handler. True if one continued execution.
///
/// # Safety
/// `pointers` must point at a valid record and context.
pub unsafe fn call_handlers(pointers: &mut EXCEPTION_POINTERS) -> bool {
    // Handlers run without the lock, and may add or remove handlers: take a copy.
    // A handler removed meanwhile by another thread may still be called once.
    // SAFETY: VECTORED is only touched under its lock.
    let (handlers, order, count) = VECTORED_LOCK.with(|| unsafe {
        let v = &*ptr::addr_of!(VECTORED);
        (v.handlers, v.order, v.count)
    });
    for &slot in &order[..count] {
        if let Some(h) = handlers[slot] {
            // SAFETY: a handler the program registered; caller contract.
            if unsafe { h(pointers) } == EXCEPTION_CONTINUE_EXECUTION {
                return true;
            }
        }
    }
    false
}

/// The filter SetUnhandledExceptionFilter set, if any.
pub fn top_level_filter() -> LPTOP_LEVEL_EXCEPTION_FILTER {
    // SAFETY: only filters (or 0, None) are stored.
    unsafe { core::mem::transmute::<usize, LPTOP_LEVEL_EXCEPTION_FILTER>(TOP_LEVEL_FILTER.load(Ordering::Acquire)) }
}
