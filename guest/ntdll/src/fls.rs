// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! Fiber-local storage. Bathyal has no fibers, so every thread is one: a slot belongs
//! to the thread, and its callback runs when the thread or the process ends.
//!
//! Original, from the Win32 documentation. It lives in ntdll because threads end here;
//! kernel32's Fls functions are thin layers over the Bathyal-private exports below. A
//! thread's values are in a heap block that its Bathyal-private TEB area points to,
//! allocated when it first sets a value.

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

use windows_sys::Win32::System::Memory::HEAP_ZERO_MEMORY;
use windows_sys::Win32::System::Threading::{FLS_OUT_OF_INDEXES, PFLS_CALLBACK_FUNCTION};

use crate::heap::{process_heap, RtlAllocateHeap, RtlFreeHeap};
use crate::thread::private;

/// Slots a process can have, 0 never being handed out. Windows had 128 before it
/// raised the limit; no program Bathyal runs needs more.
const SLOTS: usize = 128;

const FREE: u8 = 0;
const CLAIMED: u8 = 1;
const IN_USE: u8 = 2;

static STATE: [AtomicU8; SLOTS] = [const { AtomicU8::new(FREE) }; SLOTS];
/// Each slot's callback, 0 for none.
static CALLBACKS: [AtomicUsize; SLOTS] = [const { AtomicUsize::new(0) }; SLOTS];

type Values = [*mut c_void; SLOTS];

/// Where this thread's value block pointer is kept.
fn block_slot() -> *mut *mut Values {
    // SAFETY: the private area has room; its second u64 is this pointer.
    unsafe { private().add(1).cast() }
}

/// This thread's value for a slot in use, or None before it set any.
fn value(index: usize) -> Option<*mut *mut c_void> {
    // SAFETY: the private area and the block belong to this thread.
    unsafe {
        let block = *block_slot();
        (!block.is_null()).then(|| (&raw mut (*block)[index]))
    }
}

fn in_use(index: u32) -> bool {
    index != 0 && STATE.get(index as usize).is_some_and(|s| s.load(Ordering::Acquire) == IN_USE)
}

/// A new slot, or FLS_OUT_OF_INDEXES.
#[unsafe(no_mangle)]
pub extern "system" fn BathyalFlsAlloc(callback: PFLS_CALLBACK_FUNCTION) -> u32 {
    for (index, state) in STATE.iter().enumerate().skip(1) {
        if state.compare_exchange(FREE, CLAIMED, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
            CALLBACKS[index].store(callback.map_or(0, |f| f as usize), Ordering::Relaxed);
            state.store(IN_USE, Ordering::Release);
            return index as u32;
        }
    }
    FLS_OUT_OF_INDEXES
}

/// Call the slot's callback with `value`, if both are set.
fn call_back(index: usize, value: *mut c_void) {
    let callback = CALLBACKS[index].load(Ordering::Relaxed);
    if !value.is_null() && callback != 0 {
        // SAFETY: BathyalFlsAlloc stored a callback of this type.
        unsafe { core::mem::transmute::<usize, unsafe extern "system" fn(*const c_void)>(callback)(value) };
    }
}

/// Free a slot; 0 if it is not in use. Runs the callback for the calling thread's
/// value only; Windows runs it for every thread that set one.
#[unsafe(no_mangle)]
pub extern "system" fn BathyalFlsFree(index: u32) -> u32 {
    if !in_use(index) {
        return 0;
    }
    if let Some(slot) = value(index as usize) {
        // SAFETY: this thread's value. Observed on Windows: it is already gone when the
        // callback runs.
        call_back(index as usize, unsafe { ptr::replace(slot, ptr::null_mut()) });
    }
    STATE[index as usize].store(FREE, Ordering::Release);
    1
}

/// Where the calling thread keeps its value of the slot. Null for an index that no
/// process can have, or if memory runs out.
#[unsafe(no_mangle)]
pub extern "system" fn BathyalFlsValue(index: u32) -> *mut *mut c_void {
    if index == 0 || index as usize >= SLOTS {
        return ptr::null_mut();
    }
    if value(index as usize).is_none() {
        let block = RtlAllocateHeap(process_heap(), HEAP_ZERO_MEMORY, size_of::<Values>());
        // SAFETY: this thread's private area.
        unsafe { *block_slot() = block.cast() };
    }
    value(index as usize).unwrap_or(ptr::null_mut())
}

/// Run the callbacks for the calling thread's values and free them, because the
/// thread or the process is ending. Whether Windows runs them before or after the
/// DLL_THREAD_DETACH calls has not been checked.
#[unsafe(no_mangle)]
pub extern "system" fn BathyalFlsExit() {
    // SAFETY: this thread's private area.
    let block = unsafe { *block_slot() };
    if block.is_null() {
        return;
    }
    for index in 1..SLOTS {
        if in_use(index as u32) {
            // SAFETY: this thread's block. Observed on Windows: the callback still
            // finds the value in its slot.
            call_back(index, unsafe { (*block)[index] });
        }
    }
    // SAFETY: the block came from BathyalFlsValue, and a thread keeps the one it has.
    unsafe {
        *block_slot() = ptr::null_mut();
        RtlFreeHeap(process_heap(), 0, block.cast());
    }
}
