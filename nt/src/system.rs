// SPDX-License-Identifier: GPL-3.0-or-later
//! System-wide queries: the time of day, the performance counter and basic system
//! information.
//!
//! Original. System time counts 100 ns intervals since 1601-01-01 UTC, as Windows
//! documents for FILETIME. The performance counter runs at 10 MHz, the frequency
//! Windows reports on current x64 systems.

use platform::{Platform, SyscallFrame};
use windows_sys::Wdk::System::SystemInformation::SystemBasicInformation;
use windows_sys::Win32::Foundation::{NTSTATUS, STATUS_ACCESS_VIOLATION, STATUS_INFO_LENGTH_MISMATCH, STATUS_SUCCESS};
use windows_sys::Win32::System::WindowsProgramming::SYSTEM_BASIC_INFORMATION;

use crate::guest;
use crate::abi::{PERFORMANCE_FREQUENCY, UNIX_EPOCH_AS_FILETIME};
use crate::syscalls::Nt;

const _: () = assert!(
    crate::abi::CLOCK_MONOTONIC == platform::GUEST_CLOCK_MONOTONIC && crate::abi::CLOCK_REALTIME == platform::GUEST_CLOCK_REALTIME
);

/// STATUS_SUCCESS, or the error.
fn status(result: Result<(), NTSTATUS>) -> NTSTATUS {
    result.err().unwrap_or(STATUS_SUCCESS)
}

impl<P: Platform> Nt<P> {
    /// NtQuerySystemTime(*SystemTime)
    pub fn query_system_time(&self, f: &dyn SyscallFrame) -> NTSTATUS {
        let out = f.arg(0);
        if out == 0 {
            return STATUS_ACCESS_VIOLATION;
        }
        let now = UNIX_EPOCH_AS_FILETIME + self.platform.realtime_ns() / 100;
        status(guest::write(self.platform, out, now))
    }

    /// NtQueryPerformanceCounter(*Counter, *Frequency). Frequency may be null.
    pub fn query_performance_counter(&self, f: &dyn SyscallFrame) -> NTSTATUS {
        let (counter, frequency) = (f.arg(0), f.arg(1));
        if counter == 0 {
            return STATUS_ACCESS_VIOLATION;
        }
        let count = self.platform.monotonic_ns() / (1_000_000_000 / PERFORMANCE_FREQUENCY);
        status(guest::write(self.platform, counter, count).and_then(|()| guest::write_optional(self.platform, frequency, PERFORMANCE_FREQUENCY)))
    }

    /// NtQuerySystemInformation(Class, *Information, Length, *ReturnLength).
    /// SystemBasicInformation only, and of it only the documented
    /// NumberOfProcessors; the reserved fields are zero.
    pub fn query_system_information(&self, f: &dyn SyscallFrame) -> NTSTATUS {
        let (class, info, length, returned) = (f.arg(0) as i32, f.arg(1), f.arg(2) as usize, f.arg(3));
        if class != SystemBasicInformation {
            return self.not_implemented(format_args!("NtQuerySystemInformation class {class}"));
        }
        let size = size_of::<SYSTEM_BASIC_INFORMATION>();
        if let Err(e) = guest::write_optional(self.platform, returned, size as u32) {
            return e;
        }
        if length != size {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        // SAFETY: plain data; all-zero is valid.
        let mut basic: SYSTEM_BASIC_INFORMATION = unsafe { core::mem::zeroed() };
        basic.NumberOfProcessors = self.platform.processor_count().min(64) as i8;
        status(guest::write(self.platform, info, basic))
    }
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;
    use alloc::vec;
    use core::sync::atomic::Ordering;

    use platform::Platform;
    use windows_sys::Win32::System::WindowsProgramming::SYSTEM_BASIC_INFORMATION;

    use super::*;
    use crate::handles::Handles;
    use crate::test_support::{Call, MockPlatform};

    fn nt() -> (Nt<MockPlatform>, &'static MockPlatform) {
        let platform: &'static MockPlatform = Box::leak(Box::default());
        (Nt::new(platform, Handles::default(), crate::vm::AddressSpace::new(platform.page_size())), platform)
    }

    #[test]
    fn time_counts_from_1601_and_the_counter_runs_at_10_mhz() {
        let (nt, platform) = nt();
        platform.now.store(1_500_000_000, Ordering::Relaxed);
        let mut time = 0u64;
        assert_eq!(nt.query_system_time(&Call { args: vec![&mut time as *mut _ as u64], ..Call::default() }), STATUS_SUCCESS);
        assert_eq!(time, UNIX_EPOCH_AS_FILETIME + 15_000_000);
        let (mut count, mut freq) = (0u64, 0u64);
        let args = vec![&mut count as *mut _ as u64, &mut freq as *mut _ as u64];
        assert_eq!(nt.query_performance_counter(&Call { args, ..Call::default() }), STATUS_SUCCESS);
        assert_eq!((count, freq), (15_000_000, 10_000_000));
    }

    #[test]
    fn basic_information_reports_processors() {
        let (nt, _) = nt();
        let mut info: SYSTEM_BASIC_INFORMATION = unsafe { core::mem::zeroed() };
        let size = size_of::<SYSTEM_BASIC_INFORMATION>() as u64;
        let args = vec![0, &mut info as *mut _ as u64, size, 0];
        assert_eq!(nt.query_system_information(&Call { args, ..Call::default() }), STATUS_SUCCESS);
        assert_eq!(info.NumberOfProcessors, 4);
        let args = vec![0, &mut info as *mut _ as u64, size - 1, 0];
        assert_eq!(nt.query_system_information(&Call { args, ..Call::default() }), STATUS_INFO_LENGTH_MISMATCH);
    }
}
