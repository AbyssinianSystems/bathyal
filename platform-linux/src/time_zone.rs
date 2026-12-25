// SPDX-License-Identifier: GPL-3.0-or-later
//! The host's time zone.
//!
//! Original, from RFC 9636 (TZif files) and POSIX's description of `TZ`. The zone is
//! `TZ` if set, else `/etc/localtime`, as for other Linux programs. The last line of a
//! TZif file is a `TZ` string with the rule in force from now on, which is all a
//! Windows `TIME_ZONE_INFORMATION` can hold too.

use std::path::Path;

use platform::{TimeZone, ZoneChange, ZoneDaylight};

/// The zone file of the whole system.
pub const LOCALTIME: &str = "/etc/localtime";
const ZONE_FILES: &str = "/usr/share/zoneinfo";
const DAY: i64 = 86_400;

/// The zone `tz` (the value of `TZ`) or `localtime` (`LOCALTIME`) gives, with changes
/// that hold for `year`. `None` if it cannot be read or understood.
pub fn host_zone(tz: Option<&str>, localtime: &Path, year: i32) -> Option<TimeZone> {
    let Some(tz) = tz else {
        // Without the file the zone is UTC, as for glibc.
        // A link to nowhere is a mistake to report.
        return if localtime.symlink_metadata().is_ok() { from_file(localtime, year) } else { Some(TimeZone::default()) };
    };
    let name = tz.strip_prefix(':').unwrap_or(tz);
    if name.is_empty() {
        return Some(TimeZone::default());
    }
    // An absolute name replaces the directory.
    from_file(&Path::new(ZONE_FILES).join(name), year).or_else(|| parse(name, year))
}

fn from_file(path: &Path, year: i32) -> Option<TimeZone> {
    if !path.is_file() {
        return None;
    }
    parse(footer(&std::fs::read(path).ok()?)?, year)
}

/// The `TZ` string between the last two newlines of a TZif file, version 2 or later.
fn footer(file: &[u8]) -> Option<&str> {
    if !file.starts_with(b"TZif") || *file.get(4)? < b'2' {
        return None;
    }
    let text = file.strip_suffix(b"\n")?;
    let start = text.iter().rposition(|&b| b == b'\n')? + 1;
    std::str::from_utf8(&text[start..]).ok()
}

/// Year, month from 1, day, weekday from Sunday, of a day that may lie outside its month.
fn date(year: i32, month: i32, day: i32) -> (i32, u8, i32, u8) {
    // SAFETY: all-zero is a valid tm; timegm normalizes it and fills in the weekday.
    unsafe {
        let mut tm: libc::tm = core::mem::zeroed();
        (tm.tm_year, tm.tm_mon, tm.tm_mday) = (year - 1900, month - 1, day);
        libc::timegm(&mut tm);
        (tm.tm_year + 1900, tm.tm_mon as u8 + 1, tm.tm_mday, tm.tm_wday as u8)
    }
}

fn days_in(year: i32, month: i32) -> i32 {
    date(year, month + 1, 0).2
}

struct Parser<'a>(&'a str);

impl<'a> Parser<'a> {
    fn eat(&mut self, c: char) -> bool {
        let rest = self.0.strip_prefix(c);
        self.0 = rest.unwrap_or(self.0);
        rest.is_some()
    }

    fn take(&mut self, keep: impl Fn(char) -> bool) -> &'a str {
        let end = self.0.find(|c| !keep(c)).unwrap_or(self.0.len());
        let (taken, rest) = self.0.split_at(end);
        self.0 = rest;
        taken
    }

    /// `MST` or `<+0530>`.
    fn name(&mut self) -> Option<&'a str> {
        let name = if self.eat('<') {
            let name = self.take(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-');
            self.eat('>').then_some(name)?
        } else {
            self.take(|c| c.is_ascii_alphabetic())
        };
        (name.len() >= 3).then_some(name)
    }

    fn number(&mut self, range: core::ops::RangeInclusive<i32>) -> Option<i32> {
        self.take(|c| c.is_ascii_digit()).parse().ok().filter(|n| range.contains(n))
    }

    /// `[+-]hh[:mm[:ss]]` in seconds.
    fn time(&mut self) -> Option<i32> {
        let negative = self.eat('-');
        if !negative {
            self.eat('+');
        }
        let mut seconds = self.number(0..=167)? * 3600;
        for unit in [60, 1] {
            if !self.eat(':') {
                break;
            }
            seconds += self.number(0..=59)? * unit;
        }
        Some(if negative { -seconds } else { seconds })
    }

    /// `,date[/time]` as a Windows change: a weekday's nth (5: last) time in a month.
    /// Where that cannot say the same for every year, it is right for `year`.
    fn change(&mut self, year: i32) -> Option<ZoneChange> {
        if !self.eat(',') {
            return None;
        }
        // The rule's own week and weekday, and its day in `year`.
        let (month, day, exact) = if self.eat('M') {
            let month = self.number(1..=12)?;
            let week = self.eat('.').then(|| self.number(1..=5))??;
            let weekday = self.eat('.').then(|| self.number(0..=6))??;
            let first = i32::from(date(year, month, 1).3);
            let mut day = 1 + (weekday - first).rem_euclid(7) + 7 * (week - 1);
            if day > days_in(year, month) {
                day -= 7;
            }
            (month, day, Some((week as u8, weekday as u8)))
        } else if self.eat('J') {
            // 1 to 365, never counting February 29.
            let day = self.number(1..=365)?;
            (1, day + i32::from(day >= 60 && days_in(year, 2) == 29), None)
        } else {
            (1, self.number(0..=365)? + 1, None)
        };
        let seconds = i64::from(if self.eat('/') { self.time()? } else { 2 * 3600 });

        // Windows writes midnight at the end of a day as that day's last millisecond.
        let (shift, seconds, milliseconds) =
            if seconds == DAY { (0, DAY - 1, 999) } else { (seconds.div_euclid(DAY) as i32, seconds.rem_euclid(DAY), 0) };
        let (month, week, weekday) = match exact {
            Some((week, weekday)) if shift == 0 => (month as u8, week, weekday),
            _ => {
                let (year, month, day, weekday) = date(year, month, day + shift);
                let last = day + 7 > days_in(year, i32::from(month));
                (month, if last { 5 } else { (day - 1) as u8 / 7 + 1 }, weekday)
            }
        };
        Some(ZoneChange { month, week, weekday, hour: (seconds / 3600) as u8, minute: (seconds / 60 % 60) as u8, second: (seconds % 60) as u8, milliseconds })
    }
}

/// A POSIX `TZ` string: `MST7MDT,M3.2.0,M11.1.0`.
fn parse(text: &str, year: i32) -> Option<TimeZone> {
    let mut p = Parser(text);
    let name = p.name()?.to_string();
    let bias = p.time()? / 60;
    if p.0.is_empty() {
        return Some(TimeZone { name, bias, daylight: None });
    }
    let other = p.name()?.to_string();
    let other_bias = if p.0.is_empty() || p.0.starts_with(',') { bias - 60 } else { p.time()? / 60 };
    if p.0.is_empty() {
        // What glibc assumes without a rule.
        p.0 = ",M3.2.0,M11.1.0";
    }
    // RFC 9636's way to write daylight time all year: it ends as it starts again.
    let all_year = ["0/0", "J1/0"].iter().any(|start| {
        p.0.strip_prefix(',').and_then(|rule| rule.strip_prefix(start)?.strip_prefix(",J365/")).is_some_and(|end| {
            let mut end = Parser(end);
            end.time() == Some(24 * 3600 + (bias - other_bias) * 60) && end.0.is_empty()
        })
    });
    if all_year {
        return Some(TimeZone { name: other, bias: other_bias, daylight: None });
    }
    let (starts, ends) = (p.change(year)?, p.change(year)?);
    if !p.0.is_empty() {
        return None;
    }
    // Ireland's rule calls winter the daylight time, an hour behind. Windows expects
    // daylight time to be ahead.
    Some(if other_bias > bias {
        TimeZone { name: other, bias: other_bias, daylight: Some(ZoneDaylight { name, bias, starts: ends, ends: starts }) }
    } else {
        TimeZone { name, bias, daylight: Some(ZoneDaylight { name: other, bias: other_bias, starts, ends }) }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn change(month: u8, week: u8, weekday: u8, hour: u8) -> ZoneChange {
        ZoneChange { month, week, weekday, hour, ..ZoneChange::default() }
    }

    fn daylight(text: &str, year: i32) -> (TimeZone, ZoneDaylight) {
        let zone = parse(text, year).expect(text);
        let daylight = zone.daylight.clone().expect(text);
        (zone, daylight)
    }

    #[test]
    fn reads_rules_as_windows_writes_them() {
        let (zone, d) = daylight("MST7MDT,M3.2.0,M11.1.0", 2026);
        assert_eq!((zone.name.as_str(), zone.bias, d.name.as_str(), d.bias), ("MST", 420, "MDT", 360));
        assert_eq!((d.starts, d.ends), (change(3, 2, 0, 2), change(11, 1, 0, 2)));
        assert_eq!(daylight("MST7MDT", 2026), (zone, d));
        let (zone, d) = daylight("<+1030>-10:30<+11>-11,M10.1.0,M4.1.0", 2026);
        assert_eq!((zone.name.as_str(), zone.bias, d.name.as_str(), d.bias), ("+1030", -630, "+11", -660));
        assert_eq!((d.starts, d.ends), (change(10, 1, 0, 2), change(4, 1, 0, 2)));
        assert_eq!(parse("IST-5:30", 2026), Some(TimeZone { name: "IST".into(), bias: -330, daylight: None }));
    }

    #[test]
    fn summer_is_daylight_time_in_ireland_too() {
        let (zone, d) = daylight("IST-1GMT0,M10.5.0,M3.5.0/1", 2026);
        assert_eq!((zone.name.as_str(), zone.bias, d.name.as_str(), d.bias), ("GMT", 0, "IST", -60));
        assert_eq!((d.starts, d.ends), (change(3, 5, 0, 1), change(10, 5, 0, 2)));
    }

    #[test]
    fn daylight_time_all_year_has_no_changes() {
        for (text, name, bias) in [("EST5EDT,0/0,J365/25", "EDT", 240), ("XXX3EDT4,0/0,J365/23", "EDT", 240), ("EST5EDT,J1/0,J365/25", "EDT", 240)] {
            assert_eq!(parse(text, 2026), Some(TimeZone { name: name.into(), bias, daylight: None }), "{text}");
        }
    }

    #[test]
    fn changes_outside_their_day_move_to_the_day_they_fall_on() {
        // Friday after the fourth Thursday of March at 2:00: March 27, 2026, the last
        // Friday, and March 24, 2028, the fourth.
        assert_eq!(daylight("IST-2IDT,M3.4.4/26,M10.5.0", 2026).1.starts, change(3, 5, 5, 2));
        assert_eq!(daylight("IST-2IDT,M3.4.4/26,M10.5.0", 2028).1.starts, change(3, 4, 5, 2));
        // The last Sunday of March 2026, the 29th, at -1:00.
        assert_eq!(daylight("<-02>2<-01>,M3.5.0/-1,M10.5.0/0", 2026).1.starts, change(3, 5, 6, 23));
        // Midnight at the end of a day stays on that day.
        let end = ZoneChange { minute: 59, second: 59, milliseconds: 999, ..change(10, 5, 4, 23) };
        assert_eq!(daylight("EET-2EEST,M4.5.5/0,M10.5.4/24", 2026).1.ends, end);
    }

    #[test]
    fn day_numbers_count_leap_days_as_posix_says() {
        // J60 is always March 1; 59 is February 29 in a leap year.
        for (year, plain) in [(2026, change(3, 1, 0, 2)), (2028, change(2, 5, 2, 2))] {
            let d = daylight("AAA0BBB,J60,59", year).1;
            assert_eq!((d.starts.month, d.starts.week), (3, 1));
            assert_eq!(d.ends, plain);
        }
    }

    #[test]
    fn refuses_what_is_not_a_zone() {
        for text in ["", "MST", "M7", "MST7MDT,M3.2.0", "MST7MDT,M13.2.0,M11.1.0", "MST7MDT,M3.2.0,M11.1.0x", "MST7MDT,M3.2.7,M11.1.0", "<MST7", "MST200"] {
            assert_eq!(parse(text, 2026), None, "{text}");
        }
    }

    #[test]
    fn finds_the_rule_at_the_end_of_a_zone_file() {
        assert_eq!(footer(b"TZif2\0\0data\nmore\nMST7\n"), Some("MST7"));
        assert_eq!(footer(b"TZif\0data\nMST7\n"), None);
        assert_eq!(footer(b"text\nMST7\n"), None);
    }

    #[test]
    fn tz_comes_first_and_utc_is_the_empty_zone() {
        assert_eq!(host_zone(Some(""), Path::new(LOCALTIME), 2026), Some(TimeZone::default()));
        assert_eq!(host_zone(Some("ABC-3"), Path::new(LOCALTIME), 2026).map(|z| z.bias), Some(-180));
        assert_eq!(host_zone(Some(":MST7"), Path::new(LOCALTIME), 2026).map(|z| z.bias), Some(420));
        assert_eq!(host_zone(Some("No/Such_Zone"), Path::new(LOCALTIME), 2026), None);
    }

    #[test]
    fn without_tz_the_zone_is_the_systems_file() {
        let dir = std::env::temp_dir().join(format!("bathyal-zone-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("localtime");
        let missing = host_zone(None, &file, 2026);
        std::os::unix::fs::symlink(dir.join("zone"), &file).unwrap();
        let dangling = host_zone(None, &file, 2026);
        std::fs::write(dir.join("zone"), b"TZif2\0\0data\nMST7MDT,M3.2.0,M11.1.0\n").unwrap();
        let linked = host_zone(None, &file, 2026);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!((missing, dangling), (Some(TimeZone::default()), None));
        assert_eq!(linked, parse("MST7MDT", 2026));
    }
}
