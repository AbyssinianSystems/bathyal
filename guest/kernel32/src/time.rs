// SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception
//! Time of day and timers.
//!
//! Original, from the Win32 documentation. A FILETIME counts 100 ns intervals since
//! 1601-01-01 UTC. Calendar conversion uses the days-from-civil algorithm Howard
//! Hinnant published in the public domain ("chrono-Compatible Low-Level Date
//! Algorithms").

use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{ERROR_INVALID_PARAMETER, FALSE, FILETIME, SYSTEMTIME, TRUE};

use crate::abi::PERFORMANCE_FREQUENCY;
use crate::set_last_error;

#[cfg_attr(target_arch = "x86", link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated"))]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    // Bathyal-private: clock reads that need no system call (ADR-021).
    fn BathyalSystemTime() -> i64;
    fn BathyalPerformanceCounter() -> i64;
}

const TICKS_PER_DAY: u64 = 864_000_000_000;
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

/// # Safety
/// `time` must be readable and `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn SystemTimeToFileTime(time: *const SYSTEMTIME, out: *mut FILETIME) -> BOOL {
    // SAFETY: caller contract.
    let t = unsafe { &*time };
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
        set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    let ticks = (days - DAYS_TO_1601) as u64 * TICKS_PER_DAY
        + u64::from(t.wHour) * 36_000_000_000
        + u64::from(t.wMinute) * 600_000_000
        + u64::from(t.wSecond) * 10_000_000
        + u64::from(t.wMilliseconds) * 10_000;
    // SAFETY: caller contract.
    unsafe { *out = filetime(ticks) };
    TRUE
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
