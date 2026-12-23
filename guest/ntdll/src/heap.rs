// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! The process heap: RtlAllocateHeap, RtlFreeHeap, RtlReAllocateHeap, RtlSizeHeap.
//!
//! Original. Not the Windows heap's design, only its documented behavior. Blocks
//! up to 32 KiB come from power-of-two size classes carved out of 1 MiB chunks of
//! virtual memory, and freed blocks go back on their class's list; larger blocks
//! are mapped on their own and unmapped when freed. Every block has a 16-byte
//! header holding the size asked for, which RtlSizeHeap reports. One lock covers
//! the whole heap. Process start stores the heap's handle in `PEB.ProcessHeap`
//! (`Reserved4[1]`, offset 0x30), where GetProcessHeap reads it.

use core::ffi::c_void;
use core::ptr;

use windows_sys::Win32::Foundation::{HANDLE, NTSTATUS};
use windows_sys::Win32::System::Memory::{HEAP_REALLOC_IN_PLACE_ONLY, HEAP_ZERO_MEMORY, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE};

use crate::thread::Lock;

#[cfg_attr(target_arch = "x86", link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated"))]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn NtAllocateVirtualMemory(process: HANDLE, base: *mut *mut c_void, zero_bits: usize, size: *mut usize, kind: u32, protect: u32) -> NTSTATUS;
    fn NtFreeVirtualMemory(process: HANDLE, base: *mut *mut c_void, size: *mut usize, kind: u32) -> NTSTATUS;
}

const CURRENT_PROCESS: HANDLE = -1isize as HANDLE;
const HEADER: usize = 16;
/// Smallest class: 16 bytes of payload; class `c` holds `16 << c`.
const MIN_SHIFT: u32 = 4;
const CLASSES: usize = 12;
const LARGEST_CLASS: usize = 1 << (MIN_SHIFT as usize + CLASSES - 1);
const CHUNK: usize = 1 << 20;
/// Header class value for a block mapped on its own.
const LARGE: u32 = u32::MAX;
const MAGIC: u32 = 0x4248_4541; // "AEHB"

#[repr(C)]
struct Header {
    /// Bytes asked for.
    size: usize,
    /// Size class, or LARGE.
    class: u32,
    magic: u32,
}

struct State {
    /// Free blocks per class; the first word of a free payload links to the next.
    free: [*mut u8; CLASSES],
    /// Unused part of the current chunk.
    next: *mut u8,
    end: *mut u8,
}

pub struct Heap {
    lock: Lock,
    state: core::cell::UnsafeCell<State>,
}

// SAFETY: state is only touched under the lock.
unsafe impl Sync for Heap {}

/// The process heap.
pub static PROCESS_HEAP: Heap = Heap {
    lock: Lock::new(),
    state: core::cell::UnsafeCell::new(State { free: [ptr::null_mut(); CLASSES], next: ptr::null_mut(), end: ptr::null_mut() }),
};

fn class_of(size: usize) -> Option<u32> {
    if size > LARGEST_CLASS {
        return None;
    }
    let shift = size.max(1).next_power_of_two().trailing_zeros().max(MIN_SHIFT);
    Some(shift - MIN_SHIFT)
}

fn capacity(class: u32) -> usize {
    1 << (class + MIN_SHIFT)
}

fn map(size: usize) -> *mut u8 {
    let mut base = ptr::null_mut();
    let mut len = size;
    // SAFETY: plain ntdll call with valid out pointers.
    let status = unsafe { NtAllocateVirtualMemory(CURRENT_PROCESS, &mut base, 0, &mut len, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) };
    if status < 0 { ptr::null_mut() } else { base.cast() }
}

impl Heap {
    /// A new block of at least `size` bytes, or null.
    pub fn alloc(&self, size: usize, zero: bool) -> *mut u8 {
        let Some(class) = class_of(size) else {
            let Some(total) = size.checked_add(HEADER) else { return ptr::null_mut() };
            let block = map(total);
            if block.is_null() {
                return ptr::null_mut();
            }
            // SAFETY: a fresh zeroed mapping with room for the header.
            unsafe { block.cast::<Header>().write(Header { size, class: LARGE, magic: MAGIC }) };
            // SAFETY: inside the mapping.
            return unsafe { block.add(HEADER) };
        };
        let payload = self.lock.with(|| {
            // SAFETY: under the lock.
            let state = unsafe { &mut *self.state.get() };
            let head = &mut state.free[class as usize];
            if !head.is_null() {
                let block = *head;
                // SAFETY: free blocks link through their first word.
                *head = unsafe { *(block as *mut *mut u8) };
                return block;
            }
            let need = HEADER + capacity(class);
            if (state.end as usize) - (state.next as usize) < need {
                let chunk = map(CHUNK);
                if chunk.is_null() {
                    return ptr::null_mut();
                }
                state.next = chunk;
                // SAFETY: the end of the new chunk.
                state.end = unsafe { chunk.add(CHUNK) };
            }
            let header = state.next;
            // SAFETY: the chunk has room for `need` more bytes.
            unsafe {
                state.next = header.add(need);
                header.add(HEADER)
            }
        });
        if payload.is_null() {
            return payload;
        }
        // SAFETY: the payload has its header before it and capacity(class) bytes.
        unsafe {
            payload.sub(HEADER).cast::<Header>().write(Header { size, class, magic: MAGIC });
            if zero {
                ptr::write_bytes(payload, 0, size);
            }
        }
        payload
    }

    /// The header of a block from `alloc`, or None if it does not look like one.
    ///
    /// # Safety
    /// `block` must be null or readable 16 bytes before it.
    unsafe fn header(block: *mut u8) -> Option<*mut Header> {
        if block.is_null() || !(block as usize).is_multiple_of(16) {
            return None;
        }
        // SAFETY: caller contract.
        let header = unsafe { block.sub(HEADER).cast::<Header>() };
        // SAFETY: as above.
        (unsafe { (*header).magic } == MAGIC).then_some(header)
    }

    /// # Safety
    /// `block` must come from `alloc` and not be freed yet.
    pub unsafe fn free(&self, block: *mut u8) -> bool {
        // SAFETY: caller contract.
        let Some(header) = (unsafe { Self::header(block) }) else { return false };
        // SAFETY: a live block's header.
        let class = unsafe { (*header).class };
        if class == LARGE {
            let mut base = header.cast::<c_void>();
            let mut size = 0;
            // SAFETY: the whole mapping goes.
            return unsafe { NtFreeVirtualMemory(CURRENT_PROCESS, &mut base, &mut size, MEM_RELEASE) } >= 0;
        }
        self.lock.with(|| {
            // SAFETY: under the lock; the block is no longer in use.
            unsafe {
                (*header).magic = 0;
                let state = &mut *self.state.get();
                *(block as *mut *mut u8) = state.free[class as usize];
                state.free[class as usize] = block;
            }
        });
        true
    }

    /// The size asked for when `block` was allocated or last resized.
    ///
    /// # Safety
    /// `block` must come from `alloc` and not be freed yet.
    pub unsafe fn size(&self, block: *mut u8) -> Option<usize> {
        // SAFETY: caller contract.
        unsafe { Self::header(block).map(|h| (*h).size) }
    }

    /// # Safety
    /// `block` must come from `alloc` and not be freed yet.
    pub unsafe fn realloc(&self, block: *mut u8, size: usize, zero: bool, in_place_only: bool) -> *mut u8 {
        // SAFETY: caller contract.
        let Some(header) = (unsafe { Self::header(block) }) else { return ptr::null_mut() };
        // SAFETY: a live block's header.
        let (old, class) = unsafe { ((*header).size, (*header).class) };
        let room = if class == LARGE { old } else { capacity(class) };
        if size <= room {
            // SAFETY: within the block.
            unsafe {
                if zero && size > old {
                    ptr::write_bytes(block.add(old), 0, size - old);
                }
                (*header).size = size;
            }
            return block;
        }
        if in_place_only {
            return ptr::null_mut();
        }
        let new = self.alloc(size, zero);
        if !new.is_null() {
            // SAFETY: both blocks hold at least `old` bytes.
            unsafe {
                ptr::copy_nonoverlapping(block, new, old);
                self.free(block);
            }
        }
        new
    }
}

fn heap(handle: HANDLE) -> Option<&'static Heap> {
    ptr::eq(handle.cast::<Heap>(), &PROCESS_HEAP).then_some(&PROCESS_HEAP)
}

/// RtlAllocateHeap(HeapHandle, Flags, Size). The process heap only.
#[unsafe(no_mangle)]
pub extern "system" fn RtlAllocateHeap(handle: HANDLE, flags: u32, size: usize) -> *mut c_void {
    match heap(handle) {
        Some(h) => h.alloc(size, flags & HEAP_ZERO_MEMORY != 0).cast(),
        None => ptr::null_mut(),
    }
}

/// RtlFreeHeap(HeapHandle, Flags, BaseAddress). Freeing null succeeds.
///
/// # Safety
/// `block` must be null or a live block of this heap.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn RtlFreeHeap(handle: HANDLE, _flags: u32, block: *mut c_void) -> u8 {
    let Some(h) = heap(handle) else { return 0 };
    // SAFETY: caller contract.
    u8::from(block.is_null() || unsafe { h.free(block.cast()) })
}

/// RtlReAllocateHeap(HeapHandle, Flags, BaseAddress, Size)
///
/// # Safety
/// `block` must be a live block of this heap.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn RtlReAllocateHeap(handle: HANDLE, flags: u32, block: *mut c_void, size: usize) -> *mut c_void {
    let Some(h) = heap(handle) else { return ptr::null_mut() };
    // SAFETY: caller contract.
    unsafe { h.realloc(block.cast(), size, flags & HEAP_ZERO_MEMORY != 0, flags & HEAP_REALLOC_IN_PLACE_ONLY != 0).cast() }
}

/// RtlSizeHeap(HeapHandle, Flags, BaseAddress): the size asked for, or `usize::MAX`
/// (-1) on failure.
///
/// # Safety
/// `block` must be a live block of this heap.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn RtlSizeHeap(handle: HANDLE, _flags: u32, block: *const c_void) -> usize {
    let Some(h) = heap(handle) else { return usize::MAX };
    // SAFETY: caller contract.
    unsafe { h.size(block.cast_mut().cast()) }.unwrap_or(usize::MAX)
}

/// The process heap's handle.
pub fn process_heap() -> HANDLE {
    (&PROCESS_HEAP as *const Heap).cast_mut().cast()
}
