// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! Time of day, time zones and timers.
//!
//! Original, from the Win32 documentation. A FILETIME counts 100 ns intervals since
//! 1601-01-01 UTC. Calendar conversion uses the days-from-civil algorithm Howard
//! Hinnant published in the public domain ("chrono-Compatible Low-Level Date
//! Algorithms").

use core::ffi::c_void;
use core::ptr;

use windows_sys::core::BOOL;
use windows_sys::Wdk::System::SystemServices::KERNEL_USER_TIMES;
use windows_sys::Wdk::System::Threading::{ProcessTimes, PROCESSINFOCLASS};
use windows_sys::Win32::Foundation::{ERROR_INVALID_PARAMETER, FALSE, FILETIME, HANDLE, SYSTEMTIME, TRUE};
use windows_sys::Win32::System::SystemServices::{TIME_ZONE_ID_DAYLIGHT, TIME_ZONE_ID_STANDARD, TIME_ZONE_ID_UNKNOWN};
use windows_sys::Win32::System::Time::{TIME_ZONE_ID_INVALID, TIME_ZONE_INFORMATION};

use crate::abi::PERFORMANCE_FREQUENCY;
use crate::set_last_error;

#[cfg_attr(target_arch = "x86", link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated"))]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    // Bathyal-private: clock reads that need no system call (ADR-021).
    fn BathyalSystemTime() -> i64;
    fn BathyalPerformanceCounter() -> i64;
    // Bathyal-private: the host's time zone.
    fn BathyalQueryTimeZone(out: *mut TIME_ZONE_INFORMATION) -> i32;
    fn NtQueryInformationProcess(process: HANDLE, class: PROCESSINFOCLASS, info: *mut c_void, length: u32, returned: *mut u32) -> i32;
    fn RtlNtStatusToDosError(status: i32) -> u32;
}

const TICKS_PER_DAY: u64 = 864_000_000_000;
const TICKS_PER_MINUTE: i64 = 600_000_000;
/// Days from 0000-03-01 (the algorithm's epoch) to 1601-01-01.
const DAYS_TO_1601: i64 = 584_694;

fn now() -> u64 {
    // SAFETY: no preconditions.
    unsafe { BathyalSystemTime() as u64 }
}

fn filetime(ticks: u64) -> FILETIME {
    FILETIME { dwLowDateTime: ticks as u32, dwHighDateTime: (ticks >> 32) as u32 }
}

/// Year, month and day for a day count from 0000-03-01.
fn civil(days: i64) -> (i64, u32, u32) {
    let era = days.div_euclid(146_097);
    let doe = days.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// Day count from 0000-03-01 for a civil date.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = year - i64::from(month <= 2);
    let era = year.div_euclid(400);
    let yoe = year.rem_euclid(400);
    let m = i64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe
}

/// # Safety
/// `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetSystemTimeAsFileTime(out: *mut FILETIME) {
    // SAFETY: caller contract.
    unsafe { *out = filetime(now()) };
}

/// # Safety
/// `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetSystemTimePreciseAsFileTime(out: *mut FILETIME) {
    // SAFETY: caller contract.
    unsafe { *out = filetime(now()) };
}

/// A FILETIME count as a date and time.
fn system_time(ticks: u64) -> SYSTEMTIME {
    let days = (ticks / TICKS_PER_DAY) as i64;
    let rest = ticks % TICKS_PER_DAY;
    let (year, month, day) = civil(days + DAYS_TO_1601);
    // 1601-01-01 was a Monday; Sunday is 0.
    let weekday = ((days + 1) % 7) as u16;
    SYSTEMTIME {
        wYear: year as u16,
        wMonth: month as u16,
        wDayOfWeek: weekday,
        wDay: day as u16,
        wHour: (rest / 36_000_000_000) as u16,
        wMinute: (rest / 600_000_000 % 60) as u16,
        wSecond: (rest / 10_000_000 % 60) as u16,
        wMilliseconds: (rest / 10_000 % 1000) as u16,
    }
}

/// # Safety
/// `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetSystemTime(out: *mut SYSTEMTIME) {
    // SAFETY: caller contract.
    unsafe { *out = system_time(now()) };
}

/// Observed on Windows: every time that is not negative as a signed number has a date,
/// also the ones after 30827 that SystemTimeToFileTime refuses.
///
/// # Safety
/// `time` must be readable and `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn FileTimeToSystemTime(time: *const FILETIME, out: *mut SYSTEMTIME) -> BOOL {
    // SAFETY: caller contract.
    let time = unsafe { *time };
    let ticks = u64::from(time.dwHighDateTime) << 32 | u64::from(time.dwLowDateTime);
    if ticks > i64::MAX as u64 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    // SAFETY: caller contract.
    unsafe { *out = system_time(ticks) };
    TRUE
}

/// A date and time as a FILETIME count, or `None` if there is no such time. The day of
/// the week does not matter.
fn ticks_of(t: &SYSTEMTIME) -> Option<u64> {
    let valid = (1601..=30827).contains(&t.wYear)
        && (1..=12).contains(&t.wMonth)
        && t.wDay >= 1
        && t.wHour < 24
        && t.wMinute < 60
        && t.wSecond < 60
        && t.wMilliseconds < 1000;
    let days = days_from_civil(i64::from(t.wYear), u32::from(t.wMonth), u32::from(t.wDay));
    // The day must exist in its month: converting back gives the same date.
    if !valid || civil(days) != (i64::from(t.wYear), u32::from(t.wMonth), u32::from(t.wDay)) {
        return None;
    }
    Some((days - DAYS_TO_1601) as u64 * TICKS_PER_DAY + time_of_day(t))
}

/// The time of day alone, in ticks.
fn time_of_day(t: &SYSTEMTIME) -> u64 {
    u64::from(t.wHour) * 36_000_000_000 + u64::from(t.wMinute) * TICKS_PER_MINUTE as u64 + u64::from(t.wSecond) * 10_000_000 + u64::from(t.wMilliseconds) * 10_000
}

/// # Safety
/// `time` must be readable and `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn SystemTimeToFileTime(time: *const SYSTEMTIME, out: *mut FILETIME) -> BOOL {
    // SAFETY: caller contract.
    let Some(ticks) = ticks_of(unsafe { &*time }) else {
        set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    };
    // SAFETY: caller contract.
    unsafe { *out = filetime(ticks) };
    TRUE
}

/// When a zone's change happens in `year`, on the clock in force until then. With a
/// year the change is a date; without, wDay counts wDayOfWeek in the month, 5 for the
/// last. `None` if the change makes no sense. Observed on Windows: a wDayOfWeek of 7 is
/// not refused. That it counts as Sunday, and that 8 is refused, are guesses.
fn change_in(change: &SYSTEMTIME, year: i64) -> Option<i64> {
    if change.wYear != 0 {
        return ticks_of(change).map(|t| t as i64);
    }
    let (month, week, weekday) = (u32::from(change.wMonth), i64::from(change.wDay), i64::from(change.wDayOfWeek));
    if !(1..=12).contains(&month) || !(1..=5).contains(&week) || weekday > 7 || change.wHour > 23 || change.wMinute > 59 || change.wSecond > 59 || change.wMilliseconds > 999 {
        return None;
    }
    let first = days_from_civil(year, month, 1) - DAYS_TO_1601;
    let next = if month == 12 { days_from_civil(year + 1, 1, 1) } else { days_from_civil(year, month + 1, 1) } - DAYS_TO_1601;
    // Day 0, 1601-01-01, was a Monday.
    let mut day = first + (weekday - (first + 1)).rem_euclid(7) + 7 * (week - 1);
    if day >= next {
        day -= 7;
    }
    Some(day * TICKS_PER_DAY as i64 + time_of_day(change) as i64)
}

/// Which of the zone's times is in force at `utc`, as a TIME_ZONE_ID, and its whole
/// bias in ticks. `None` if a change makes no sense.
fn zone_at(zone: &TIME_ZONE_INFORMATION, utc: i64) -> Option<(u32, i64)> {
    let ticks = |minutes: i32| i64::from(minutes) * TICKS_PER_MINUTE;
    if zone.StandardDate.wMonth == 0 || zone.DaylightDate.wMonth == 0 {
        return Some((TIME_ZONE_ID_UNKNOWN, ticks(zone.Bias)));
    }
    let standard = ticks(zone.Bias) + ticks(zone.StandardBias);
    let daylight = ticks(zone.Bias) + ticks(zone.DaylightBias);
    let (year, ..) = civil((utc - standard).div_euclid(TICKS_PER_DAY as i64) + DAYS_TO_1601);
    let starts = change_in(&zone.DaylightDate, year)? + standard;
    let ends = change_in(&zone.StandardDate, year)? + daylight;
    // South of the equator the year starts in daylight time.
    let in_daylight = if starts < ends { (starts..ends).contains(&utc) } else { !(ends..starts).contains(&utc) };
    Some(if in_daylight { (TIME_ZONE_ID_DAYLIGHT, daylight) } else { (TIME_ZONE_ID_STANDARD, standard) })
}

/// The host's time zone, or the error.
fn host_zone() -> Result<TIME_ZONE_INFORMATION, u32> {
    let mut zone = TIME_ZONE_INFORMATION::default();
    // SAFETY: valid out pointer.
    match unsafe { BathyalQueryTimeZone(&mut zone) } {
        0 => Ok(zone),
        // SAFETY: no preconditions.
        status => Err(unsafe { RtlNtStatusToDosError(status) }),
    }
}

/// # Safety
/// `out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetTimeZoneInformation(out: *mut TIME_ZONE_INFORMATION) -> u32 {
    match host_zone() {
        Ok(zone) => {
            // SAFETY: caller contract.
            unsafe { *out = zone };
            zone_at(&zone, now() as i64).map_or(TIME_ZONE_ID_UNKNOWN, |(id, _)| id)
        }
        Err(error) => {
            set_last_error(error);
            TIME_ZONE_ID_INVALID
        }
    }
}

/// # Safety
/// `zone` must be null, for the host's zone, or readable; `utc` readable and `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn SystemTimeToTzSpecificLocalTime(zone: *const TIME_ZONE_INFORMATION, utc: *const SYSTEMTIME, out: *mut SYSTEMTIME) -> BOOL {
    // SAFETY: caller contract.
    let zone = if zone.is_null() { host_zone() } else { Ok(unsafe { *zone }) };
    let local = zone.and_then(|zone| {
        // SAFETY: caller contract.
        let utc = ticks_of(unsafe { &*utc }).ok_or(ERROR_INVALID_PARAMETER)? as i64;
        let (_, bias) = zone_at(&zone, utc).ok_or(ERROR_INVALID_PARAMETER)?;
        u64::try_from(utc - bias).map_err(|_| ERROR_INVALID_PARAMETER)
    });
    match local {
        Ok(ticks) => {
            // SAFETY: caller contract.
            unsafe { *out = system_time(ticks) };
            TRUE
        }
        Err(error) => {
            set_last_error(error);
            FALSE
        }
    }
}

/// # Safety
/// `counter` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn QueryPerformanceCounter(counter: *mut i64) -> BOOL {
    // SAFETY: caller contract.
    unsafe { *counter = BathyalPerformanceCounter() };
    TRUE
}

/// # Safety
/// `frequency` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn QueryPerformanceFrequency(frequency: *mut i64) -> BOOL {
    // SAFETY: caller contract.
    unsafe { *frequency = PERFORMANCE_FREQUENCY as i64 };
    TRUE
}

/// Milliseconds since an arbitrary start, from the performance counter.
#[unsafe(no_mangle)]
pub extern "system" fn GetTickCount64() -> u64 {
    // SAFETY: no preconditions.
    let counter = unsafe { BathyalPerformanceCounter() };
    counter as u64 / (PERFORMANCE_FREQUENCY / 1000)
}

#[unsafe(no_mangle)]
pub extern "system" fn GetTickCount() -> u32 {
    GetTickCount64() as u32
}

/// When the process started and how much processor time its threads have used, in user
/// mode and in the kernel. The exit time stays 0 while it runs.
///
/// # Safety
/// The four pointers must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GetProcessTimes(process: HANDLE, creation: *mut FILETIME, exit: *mut FILETIME, kernel: *mut FILETIME, user: *mut FILETIME) -> BOOL {
    let mut times = KERNEL_USER_TIMES::default();
    // SAFETY: a valid buffer of the size given.
    let status = unsafe { NtQueryInformationProcess(process, ProcessTimes, (&raw mut times).cast(), size_of::<KERNEL_USER_TIMES>() as u32, ptr::null_mut()) };
    if status < 0 {
        // SAFETY: no preconditions.
        set_last_error(unsafe { RtlNtStatusToDosError(status) });
        return FALSE;
    }
    // SAFETY: caller contract.
    unsafe {
        *creation = filetime(times.CreateTime as u64);
        *exit = filetime(times.ExitTime as u64);
        *kernel = filetime(times.KernelTime as u64);
        *user = filetime(times.UserTime as u64);
    }
    TRUE
}
