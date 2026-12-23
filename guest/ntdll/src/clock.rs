// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! Clock reads without a system call (ADR-021).
//!
//! Original. The start block carries the address of a 64-bit host function that reads
//! a clock on the calling thread. 64-bit code calls it directly; 32-bit code far-calls
//! it through the second stub in the WoW64 page. A host without one passes 0, and the
//! same reads go through `NtQueryPerformanceCounter` and `NtQuerySystemTime`.

use core::mem::transmute;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::abi;

/// The host's clock function, or 0. Set once, before any other guest code runs.
static CLOCK: AtomicU64 = AtomicU64::new(0);

/// Record where the clock function is.
pub fn set_clock(address: u64) {
    CLOCK.store(address, Ordering::Release);
}

/// Nanoseconds on one of the `abi::CLOCK_*` clocks, if the host gave a function.
fn read(clock: u32) -> Option<u64> {
    let address = CLOCK.load(Ordering::Acquire);
    if address == 0 {
        return None;
    }
    // SAFETY: the host passed the address of a function with this signature.
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let f: unsafe extern "system" fn(u32) -> u64 = transmute(address as usize);
        Some(f(clock))
    }
    // SAFETY: CLOCK holds a 64-bit clock function's address, as the stub needs.
    #[cfg(target_arch = "x86")]
    unsafe {
        Some(crate::wow64::read_clock(clock, CLOCK.as_ptr()))
    }
}

/// Bathyal-private: the performance counter, `abi::PERFORMANCE_FREQUENCY` counts per
/// second. The same value `NtQueryPerformanceCounter` reports.
#[unsafe(no_mangle)]
pub extern "system" fn BathyalPerformanceCounter() -> i64 {
    if let Some(ns) = read(abi::CLOCK_MONOTONIC) {
        return (ns / (1_000_000_000 / abi::PERFORMANCE_FREQUENCY)) as i64;
    }
    let mut counter = 0i64;
    // SAFETY: NtQueryPerformanceCounter is a stub with this Windows signature.
    unsafe {
        let f: unsafe extern "system" fn(*mut i64, *mut i64) -> i32 = transmute(crate::NtQueryPerformanceCounter as *const () as usize);
        f(&mut counter, core::ptr::null_mut());
    }
    counter
}

/// Bathyal-private: the time of day as `NtQuerySystemTime` reports it, in 100 ns
/// intervals since 1601-01-01 UTC.
#[unsafe(no_mangle)]
pub extern "system" fn BathyalSystemTime() -> i64 {
    if let Some(ns) = read(abi::CLOCK_REALTIME) {
        return (abi::UNIX_EPOCH_AS_FILETIME + ns / 100) as i64;
    }
    let mut time = 0i64;
    // SAFETY: NtQuerySystemTime is a stub with this Windows signature.
    unsafe {
        let f: unsafe extern "system" fn(*mut i64) -> i32 = transmute(crate::NtQuerySystemTime as *const () as usize);
        f(&mut time);
    }
    time
}
