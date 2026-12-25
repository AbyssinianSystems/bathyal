// SPDX-License-Identifier: GPL-3.0-or-later
//! System-wide queries: the time of day, the time zone, the performance counter and
//! basic system information; and the process's own times.
//!
//! Original. System time counts 100 ns intervals since 1601-01-01 UTC, as Windows
//! documents for FILETIME. The performance counter runs at 10 MHz, the frequency
//! Windows reports on current x64 systems.

use platform::{Platform, SyscallFrame, TimeZone, ZoneChange};
use windows_sys::Wdk::System::SystemInformation::SystemBasicInformation;
use windows_sys::Wdk::System::SystemServices::KERNEL_USER_TIMES;
use windows_sys::Wdk::System::Threading::ProcessTimes;
use windows_sys::Win32::Foundation::{
    NTSTATUS, STATUS_ACCESS_VIOLATION, STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_HANDLE, STATUS_OBJECT_TYPE_MISMATCH, STATUS_SUCCESS, SYSTEMTIME,
};
use windows_sys::Win32::System::Time::TIME_ZONE_INFORMATION;
use windows_sys::Win32::System::WindowsProgramming::SYSTEM_BASIC_INFORMATION;

use crate::guest;
use crate::abi::{PERFORMANCE_FREQUENCY, UNIX_EPOCH_AS_FILETIME};
use crate::handles::CURRENT_PROCESS;
use crate::syscalls::Nt;

const _: () = assert!(
    crate::abi::CLOCK_MONOTONIC == platform::GUEST_CLOCK_MONOTONIC && crate::abi::CLOCK_REALTIME == platform::GUEST_CLOCK_REALTIME
);

/// STATUS_SUCCESS, or the error.
fn status(result: Result<(), NTSTATUS>) -> NTSTATUS {
    result.err().unwrap_or(STATUS_SUCCESS)
}

/// A change as Windows writes one that comes every year: year 0, and the week in wDay.
fn change(c: ZoneChange) -> SYSTEMTIME {
    SYSTEMTIME {
        wYear: 0,
        wMonth: c.month.into(),
        wDayOfWeek: c.weekday.into(),
        wDay: c.week.into(),
        wHour: c.hour.into(),
        wMinute: c.minute.into(),
        wSecond: c.second.into(),
        wMilliseconds: c.milliseconds,
    }
}

fn zone_information(zone: &TimeZone) -> TIME_ZONE_INFORMATION {
    // Cut to 31 characters: the last is a null.
    let name = |text: &str| {
        let mut name = [0; 32];
        name[..31].iter_mut().zip(text.encode_utf16()).for_each(|(to, from)| *to = from);
        name
    };
    let mut information = TIME_ZONE_INFORMATION { Bias: zone.bias, StandardName: name(&zone.name), DaylightName: name(&zone.name), ..Default::default() };
    if let Some(daylight) = &zone.daylight {
        information.StandardDate = change(daylight.ends);
        information.DaylightName = name(&daylight.name);
        information.DaylightDate = change(daylight.starts);
        information.DaylightBias = daylight.bias - zone.bias;
    }
    information
}

impl<P: Platform> Nt<P> {
    /// BathyalQueryTimeZone(*TimeZoneInformation)
    pub fn query_time_zone(&self, f: &dyn SyscallFrame) -> NTSTATUS {
        status(guest::write(self.platform, f.arg(0), zone_information(&self.platform.time_zone())))
    }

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

    /// NtQueryInformationProcess(ProcessHandle, Class, *Information, Length,
    /// *ReturnLength). ProcessTimes of the current process only.
    pub fn query_information_process(&self, f: &dyn SyscallFrame) -> Result<(), NTSTATUS> {
        let (process, class, info, length, returned) = (f.arg(0), f.arg(1) as i32, f.arg(2), f.arg(3) as u32 as usize, f.arg(4));
        if class != ProcessTimes {
            return Err(self.not_implemented(format_args!("NtQueryInformationProcess class {class}")));
        }
        let size = size_of::<KERNEL_USER_TIMES>();
        if length != size {
            return Err(STATUS_INFO_LENGTH_MISMATCH);
        }
        if process != CURRENT_PROCESS {
            // There are no real process handles.
            return Err(if self.handles.get(process).is_some() { STATUS_OBJECT_TYPE_MISMATCH } else { STATUS_INVALID_HANDLE });
        }
        let used = self.platform.cpu_times();
        let times = KERNEL_USER_TIMES {
            CreateTime: (UNIX_EPOCH_AS_FILETIME + self.started_ns / 100) as i64,
            ExitTime: 0,
            KernelTime: (used.kernel_ns / 100) as i64,
            UserTime: (used.user_ns / 100) as i64,
        };
        guest::write(self.platform, info, times)?;
        guest::write_optional(self.platform, returned, size as u32)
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
    use crate::handles::{Handles, Object};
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
    fn process_times_are_the_current_process_only() {
        let platform: &'static MockPlatform = Box::leak(Box::default());
        platform.now.store(1_500_000_000, Ordering::Relaxed);
        let mut nt = Nt::new(platform, Handles::default(), crate::vm::AddressSpace::new(platform.page_size()));
        platform.now.store(9_000_000_000, Ordering::Relaxed);
        let std = nt.handles.insert(Object::Std(platform::StdStream::Input));
        let (mut times, mut returned) = (KERNEL_USER_TIMES::default(), 0u32);
        let mut query = |process: u64, class: i32, length: u64| {
            let args = vec![process, class as u64, &raw mut times as u64, length, &raw mut returned as u64];
            nt.query_information_process(&Call { args, ..Call::default() })
        };
        assert_eq!(query(CURRENT_PROCESS, ProcessTimes, 31), Err(STATUS_INFO_LENGTH_MISMATCH));
        assert_eq!(query(0, ProcessTimes, 32), Err(STATUS_INVALID_HANDLE));
        assert_eq!(query(std, ProcessTimes, 32), Err(STATUS_OBJECT_TYPE_MISMATCH));
        assert_eq!(query(CURRENT_PROCESS, 0, 32), Err(windows_sys::Win32::Foundation::STATUS_NOT_IMPLEMENTED));
        // The length is 32 bits: the rest of its register means nothing.
        assert_eq!(query(CURRENT_PROCESS, ProcessTimes, 0xDEAD_0000_0020), Ok(()));
        assert_eq!(returned, 32);
        assert_eq!((times.CreateTime as u64, times.ExitTime), (UNIX_EPOCH_AS_FILETIME + 15_000_000, 0));
        assert_eq!((times.KernelTime, times.UserTime), (300, 20_000_000));
    }

    #[test]
    fn time_zone_is_written_as_windows_does() {
        use platform::ZoneDaylight;
        let starts = ZoneChange { month: 3, week: 2, hour: 2, ..ZoneChange::default() };
        let ends = ZoneChange { month: 11, week: 1, hour: 2, ..ZoneChange::default() };
        let daylight = ZoneDaylight { name: "MDT".into(), bias: 360, starts, ends };
        let zone = zone_information(&TimeZone { name: "a name of more than thirty-one characters".into(), bias: 420, daylight: Some(daylight) });
        assert_eq!((zone.Bias, zone.StandardBias, zone.DaylightBias), (420, 0, -60));
        assert_eq!((zone.DaylightDate.wMonth, zone.DaylightDate.wDay, zone.StandardDate.wMonth, zone.StandardDate.wDay), (3, 2, 11, 1));
        assert!(zone.StandardName[30] != 0 && zone.StandardName[31] == 0);
        assert_eq!(zone.DaylightName[..4], [77, 68, 84, 0]);

        let (nt, _) = nt();
        let mut utc = TIME_ZONE_INFORMATION { Bias: 1, ..Default::default() };
        assert_eq!(nt.query_time_zone(&Call { args: vec![&mut utc as *mut _ as u64], ..Call::default() }), STATUS_SUCCESS);
        assert_eq!((utc.Bias, utc.StandardDate.wMonth, utc.StandardName[0]), (0, 0, u16::from(b'U')));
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
