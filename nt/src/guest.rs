// SPDX-License-Identifier: GPL-3.0-or-later
//! Guest memory access for system calls.
//!
//! Original. Every pointer a guest passes to a system call is read and written
//! through the platform's `read_guest` and `write_guest`, which fail instead of
//! faulting. A bad pointer is then `STATUS_ACCESS_VIOLATION`, the status a Windows
//! system call returns when probing a caller's buffer fails, instead of a fault in
//! Bathyal that ends the process (ADR-020).
//!
//! This is robustness, not a security boundary: guest code shares Bathyal's address
//! space (docs/security.md).

use alloc::vec;
use alloc::vec::Vec;
use core::mem::{size_of, MaybeUninit};

use platform::Platform;
use windows_sys::Win32::Foundation::{NTSTATUS, STATUS_ACCESS_VIOLATION};

/// Read a `T` (plain old data) at guest address `addr`.
pub fn read<T: Copy, P: Platform + ?Sized>(platform: &P, addr: u64) -> Result<T, NTSTATUS> {
    let mut value = MaybeUninit::<T>::uninit();
    // SAFETY: the slice covers exactly `value`'s bytes.
    let bytes = unsafe { core::slice::from_raw_parts_mut(value.as_mut_ptr().cast::<u8>(), size_of::<T>()) };
    platform.read_guest(addr, bytes).map_err(|_| STATUS_ACCESS_VIOLATION)?;
    // SAFETY: every byte was written, and T is plain old data.
    Ok(unsafe { value.assume_init() })
}

/// Write a `T` (plain old data) to guest address `addr`.
pub fn write<T: Copy, P: Platform + ?Sized>(platform: &P, addr: u64, value: T) -> Result<(), NTSTATUS> {
    // SAFETY: the slice covers exactly `value`'s bytes.
    let bytes = unsafe { core::slice::from_raw_parts((&value as *const T).cast::<u8>(), size_of::<T>()) };
    write_bytes(platform, addr, bytes)
}

/// `len` bytes of guest memory at `addr`.
pub fn read_bytes<P: Platform + ?Sized>(platform: &P, addr: u64, len: usize) -> Result<Vec<u8>, NTSTATUS> {
    let mut buf = vec![0; len];
    platform.read_guest(addr, &mut buf).map_err(|_| STATUS_ACCESS_VIOLATION)?;
    Ok(buf)
}

/// Copy `bytes` to guest memory at `addr`.
pub fn write_bytes<P: Platform + ?Sized>(platform: &P, addr: u64, bytes: &[u8]) -> Result<(), NTSTATUS> {
    platform.write_guest(addr, bytes).map_err(|_| STATUS_ACCESS_VIOLATION)
}

/// `count` UTF-16 units at `addr`.
pub fn read_u16s<P: Platform + ?Sized>(platform: &P, addr: u64, count: usize) -> Result<Vec<u16>, NTSTATUS> {
    let bytes = read_bytes(platform, addr, count * 2)?;
    Ok(bytes.as_chunks::<2>().0.iter().map(|&c| u16::from_le_bytes(c)).collect())
}

/// Write `value` at `addr` if `addr` is not null: optional out parameters.
pub fn write_optional<T: Copy, P: Platform + ?Sized>(platform: &P, addr: u64, value: T) -> Result<(), NTSTATUS> {
    if addr == 0 {
        return Ok(());
    }
    write(platform, addr, value)
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;

    use super::*;
    use crate::test_support::MockPlatform;

    #[test]
    fn bad_pointers_are_access_violations() {
        let p: &MockPlatform = Box::leak(Box::default());
        let mut x: u64 = 0;
        let addr = &mut x as *mut u64 as u64;
        write(p, addr, 0x1122_3344_5566_7788u64).unwrap();
        assert_eq!(read::<u64, _>(p, addr), Ok(0x1122_3344_5566_7788));
        assert_eq!(read::<u32, _>(p, 0x10), Err(STATUS_ACCESS_VIOLATION));
        assert_eq!(write(p, 0, 1u8), Err(STATUS_ACCESS_VIOLATION));
        assert_eq!(write_optional(p, 0, 1u8), Ok(()));
        assert_eq!(read_u16s(p, addr, 2), Ok(vec![0x7788, 0x5566]));
    }
}
