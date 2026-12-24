// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! Interlocked singly linked lists.
//!
//! Original, from the Win32 documentation and the SLIST_HEADER layouts windows-sys
//! describes. The whole header changes in one compare-and-swap, and the sequence
//! number in it changes with every push, so a header that was reused in between is
//! never mistaken for the old one.

use core::ptr;

use windows_sys::Win32::System::Kernel::{SLIST_ENTRY, SLIST_HEADER};

/// The header as one integer, and how its fields sit in it.
#[cfg(target_arch = "x86_64")]
mod word {
    use core::arch::x86_64::cmpxchg16b;
    use core::sync::atomic::Ordering;

    /// Depth in bits 0 to 15, sequence in 16 to 63, the first entry's address in 64
    /// to 127 (its low 4 bits are reserved; entries are 16-byte aligned).
    pub type Word = u128;

    pub fn pack(first: usize, depth: u16, sequence: u64) -> Word {
        (first as u128) << 64 | u128::from(sequence & 0xFFFF_FFFF_FFFF) << 16 | u128::from(depth)
    }

    pub fn unpack(word: Word) -> (usize, u16, u64) {
        ((word >> 64) as usize & !0xF, word as u16, (word >> 16) as u64 & 0xFFFF_FFFF_FFFF)
    }

    /// Swap if the header still holds `old`; returns what it held.
    ///
    /// # Safety
    /// `header` must be a live, 16-byte aligned header. Every x64 processor Windows
    /// 8.1 and later runs on has CMPXCHG16B.
    #[target_feature(enable = "cmpxchg16b")]
    pub unsafe fn swap(header: *mut Word, old: Word, new: Word) -> Word {
        // SAFETY: caller contract.
        unsafe { cmpxchg16b(header, old, new, Ordering::AcqRel, Ordering::Acquire) }
    }
}

#[cfg(target_arch = "x86")]
mod word {
    use core::sync::atomic::{AtomicU64, Ordering};

    /// The first entry's address in bits 0 to 31, depth in 32 to 47, sequence above.
    pub type Word = u64;

    pub fn pack(first: usize, depth: u16, sequence: u64) -> Word {
        first as u64 | u64::from(depth) << 32 | (sequence & 0xFFFF) << 48
    }

    pub fn unpack(word: Word) -> (usize, u16, u64) {
        (word as u32 as usize, (word >> 32) as u16, word >> 48)
    }

    /// Swap if the header still holds `old`; returns what it held.
    ///
    /// # Safety
    /// `header` must be a live, 8-byte aligned header.
    pub unsafe fn swap(header: *mut Word, old: Word, new: Word) -> Word {
        // SAFETY: caller contract.
        let header = unsafe { AtomicU64::from_ptr(header) };
        header.compare_exchange(old, new, Ordering::AcqRel, Ordering::Acquire).unwrap_or_else(|now| now)
    }
}

/// Replace the header with what `next` makes of it; returns what it held.
///
/// # Safety
/// `header` must be a live header.
unsafe fn update(header: *mut SLIST_HEADER, next: impl Fn(word::Word) -> word::Word) -> word::Word {
    let header = header.cast::<word::Word>();
    let mut old = 0;
    loop {
        // SAFETY: caller contract. The first pass only reads, unless the header is
        // zero, where the swap is right.
        let now = unsafe { word::swap(header, old, next(old)) };
        if now == old {
            return old;
        }
        old = now;
    }
}

/// # Safety
/// `header` must be writable and aligned for SLIST_HEADER.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn InitializeSListHead(header: *mut SLIST_HEADER) {
    // SAFETY: caller contract.
    unsafe { ptr::write_bytes(header, 0, 1) };
}

/// Returns the entry that was first, or null.
///
/// # Safety
/// `header` must be initialized and `entry` a live, aligned entry in no list.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn InterlockedPushEntrySList(header: *mut SLIST_HEADER, entry: *mut SLIST_ENTRY) -> *mut SLIST_ENTRY {
    // SAFETY: caller contract. The entry is private until the swap succeeds.
    let old = unsafe {
        update(header, |old| {
            let (first, depth, sequence) = word::unpack(old);
            (*entry).Next = first as *mut SLIST_ENTRY;
            word::pack(entry as usize, depth.wrapping_add(1), sequence.wrapping_add(1))
        })
    };
    word::unpack(old).0 as *mut SLIST_ENTRY
}

/// Empties the list and returns what was its first entry, or null.
///
/// # Safety
/// `header` must be initialized.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn InterlockedFlushSList(header: *mut SLIST_HEADER) -> *mut SLIST_ENTRY {
    // SAFETY: caller contract.
    let old = unsafe { update(header, |old| word::pack(0, 0, word::unpack(old).2)) };
    word::unpack(old).0 as *mut SLIST_ENTRY
}
