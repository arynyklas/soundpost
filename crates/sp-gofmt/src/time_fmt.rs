// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Pure sans-IO Go `time.Format` and `time.Parse` layout engine.
//!
//! Operates purely on decomposed civil/instant values so callers can supply
//! offsets and abbreviations from `sp-model::timezone` without consulting any
//! host clock or timezone files.

use std::fmt;

/// Decomposed timestamp in a specific timezone offset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZonedTime {
    pub year: i32,
    pub month: u8,       // 1..=12
    pub day: u8,         // 1..=31
    pub hour: u8,        // 0..=23
    pub minute: u8,      // 0..=59
    pub second: u8,      // 0..=59
    pub nanosecond: u32, // 0..=999_999_999
    pub weekday: u8,     // 0=Sunday .. 6=Saturday
    pub year_day: u16,   // 1..=366
    pub offset_secs: i32,
    pub zone_abbr: String,
}

/// Parsed fields returned by [`parse_time_layout`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedTime {
    pub year: i32,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub nanosecond: u32,
    pub offset_secs: Option<i32>,
    pub zone_abbr: Option<String>,
}

/// Error returned when a value fails to match a Go time layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseTimeError {
    pub layout: String,
    pub value: String,
    pub reason: String,
}

impl fmt::Display for ParseTimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "parsing time {:?} as {:?}: {}",
            self.value, self.layout, self.reason
        )
    }
}

impl std::error::Error for ParseTimeError {}

const LONG_DAYS: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];
const SHORT_DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const LONG_MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
const SHORT_MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Converts a Unix timestamp in seconds + UTC offset seconds into a [`ZonedTime`].
pub fn zoned_from_unix(unix_secs: i64, nsec: u32, offset_secs: i32, zone_abbr: &str) -> ZonedTime {
    let local = unix_secs + i64::from(offset_secs);
    let days = local.div_euclid(86_400);
    let rem = local.rem_euclid(86_400) as u32;
    let hour = (rem / 3600) as u8;
    let minute = ((rem % 3600) / 60) as u8;
    let second = (rem % 60) as u8;

    let (year, month, day) = civil_from_days(days);
    // 1970-01-01 was Thursday (4)
    let weekday = (days + 4).rem_euclid(7) as u8;
    let jan1 = days_from_civil(year, 1, 1);
    let year_day = (days - jan1 + 1) as u16;

    ZonedTime {
        year,
        month,
        day,
        hour,
        minute,
        second,
        nanosecond: nsec,
        weekday,
        year_day,
        offset_secs,
        zone_abbr: zone_abbr.to_string(),
    }
}

/// Howard Hinnant's civil-from-days algorithm (proleptic Gregorian, exact for all i64 days).
pub fn civil_from_days(z: i64) -> (i32, u8, u8) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + i64::from(m <= 2)) as i32;
    (year, m as u8, d as u8)
}

/// Inverse of [`civil_from_days`]: days since 1970-01-01.
pub fn days_from_civil(y: i32, m: u8, d: u8) -> i64 {
    let y = i64::from(y) - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(m);
    let d = u64::from(d);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Formats `t` using a Go `time.Format` layout string (reference time `Mon Jan 2 15:04:05 MST 2006`).
pub fn format_time_layout(t: &ZonedTime, layout: &str) -> String {
    let mut out = String::with_capacity(layout.len() + 16);
    let mut rest = layout;
    while !rest.is_empty() {
        let (prefix, tok, suffix) = next_std_chunk(rest);
        out.push_str(prefix);
        if let Some(tok) = tok {
            emit_token(&mut out, t, tok);
        }
        rest = suffix;
    }
    out
}

/// Formats `t` in Go's `time.Time.String()` format (`2006-01-02 15:04:05.999999999 -0700 MST`).
pub fn format_time_go_string(t: &ZonedTime) -> String {
    format_time_layout(t, "2006-01-02 15:04:05.999999999 -0700 MST")
}

#[derive(Clone, Copy, Debug)]
enum StdTok {
    LongMonth,
    Month,
    NumMonth,
    ZeroMonth,
    LongWeekDay,
    WeekDay,
    Day,
    UnderDay,
    ZeroDay,
    UnderYearDay,
    ZeroYearDay,
    Hour,
    Hour12,
    ZeroHour12,
    Minute,
    ZeroMinute,
    Second,
    ZeroSecond,
    LongYear,
    Year,
    Pm,
    PmLower,
    Tz,
    Iso8601Tz,              // Z0700
    Iso8601SecondsTz,       // Z070000
    Iso8601ShortTz,         // Z07
    Iso8601ColonTz,         // Z07:00
    Iso8601ColonSecondsTz,  // Z07:00:00
    NumTz,                  // -0700
    NumSecondsTz,           // -070000
    NumShortTz,             // -07
    NumColonTz,             // -07:00
    NumColonSecondsTz,      // -07:00:00
    FracSecond0(usize, u8), // .000 or ,000
    FracSecond9(usize, u8), // .999 or ,999
}

fn is_lower_word_boundary(s: &str, idx: usize) -> bool {
    match s.as_bytes().get(idx) {
        Some(b) => !b.is_ascii_lowercase(),
        None => true,
    }
}

fn next_std_chunk(layout: &str) -> (&str, Option<StdTok>, &str) {
    let b = layout.as_bytes();
    let n = b.len();
    for i in 0..n {
        match b[i] {
            b'J' => {
                if layout[i..].starts_with("January") && is_lower_word_boundary(layout, i + 7) {
                    return (&layout[..i], Some(StdTok::LongMonth), &layout[i + 7..]);
                }
                if layout[i..].starts_with("Jan") && is_lower_word_boundary(layout, i + 3) {
                    return (&layout[..i], Some(StdTok::Month), &layout[i + 3..]);
                }
            }
            b'M' => {
                if layout[i..].starts_with("Monday") && is_lower_word_boundary(layout, i + 6) {
                    return (&layout[..i], Some(StdTok::LongWeekDay), &layout[i + 6..]);
                }
                if layout[i..].starts_with("Mon") && is_lower_word_boundary(layout, i + 3) {
                    return (&layout[..i], Some(StdTok::WeekDay), &layout[i + 3..]);
                }
                if layout[i..].starts_with("MST") {
                    return (&layout[..i], Some(StdTok::Tz), &layout[i + 3..]);
                }
            }
            b'0' => {
                if layout[i..].starts_with("002") {
                    return (&layout[..i], Some(StdTok::ZeroYearDay), &layout[i + 3..]);
                }
                if i + 1 < n {
                    let tok = match b[i + 1] {
                        b'1' => Some(StdTok::ZeroMonth),
                        b'2' => Some(StdTok::ZeroDay),
                        b'3' => Some(StdTok::ZeroHour12),
                        b'4' => Some(StdTok::ZeroMinute),
                        b'5' => Some(StdTok::ZeroSecond),
                        b'6' => Some(StdTok::Year),
                        _ => None,
                    };
                    if let Some(t) = tok {
                        return (&layout[..i], Some(t), &layout[i + 2..]);
                    }
                }
            }
            b'1' => {
                if layout[i..].starts_with("15") {
                    return (&layout[..i], Some(StdTok::Hour), &layout[i + 2..]);
                }
                return (&layout[..i], Some(StdTok::NumMonth), &layout[i + 1..]);
            }
            b'2' => {
                if layout[i..].starts_with("2006") {
                    return (&layout[..i], Some(StdTok::LongYear), &layout[i + 4..]);
                }
                return (&layout[..i], Some(StdTok::Day), &layout[i + 1..]);
            }
            b'_' => {
                if layout[i..].starts_with("__2") {
                    return (&layout[..i], Some(StdTok::UnderYearDay), &layout[i + 3..]);
                }
                if layout[i..].starts_with("_2006") {
                    // Go treats `_` as literal before `2006`
                    continue;
                }
                if layout[i..].starts_with("_2") {
                    return (&layout[..i], Some(StdTok::UnderDay), &layout[i + 2..]);
                }
            }
            b'3' => return (&layout[..i], Some(StdTok::Hour12), &layout[i + 1..]),
            b'4' => return (&layout[..i], Some(StdTok::Minute), &layout[i + 1..]),
            b'5' => return (&layout[..i], Some(StdTok::Second), &layout[i + 1..]),
            b'P' => {
                if layout[i..].starts_with("PM") {
                    return (&layout[..i], Some(StdTok::Pm), &layout[i + 2..]);
                }
            }
            b'p' => {
                if layout[i..].starts_with("pm") {
                    return (&layout[..i], Some(StdTok::PmLower), &layout[i + 2..]);
                }
            }
            b'-' => {
                if layout[i..].starts_with("-07:00:00") {
                    return (
                        &layout[..i],
                        Some(StdTok::NumColonSecondsTz),
                        &layout[i + 9..],
                    );
                }
                if layout[i..].starts_with("-070000") {
                    return (&layout[..i], Some(StdTok::NumSecondsTz), &layout[i + 7..]);
                }
                if layout[i..].starts_with("-07:00") {
                    return (&layout[..i], Some(StdTok::NumColonTz), &layout[i + 6..]);
                }
                if layout[i..].starts_with("-0700") {
                    return (&layout[..i], Some(StdTok::NumTz), &layout[i + 5..]);
                }
                if layout[i..].starts_with("-07") {
                    return (&layout[..i], Some(StdTok::NumShortTz), &layout[i + 3..]);
                }
            }
            b'Z' => {
                if layout[i..].starts_with("Z07:00:00") {
                    return (
                        &layout[..i],
                        Some(StdTok::Iso8601ColonSecondsTz),
                        &layout[i + 9..],
                    );
                }
                if layout[i..].starts_with("Z070000") {
                    return (
                        &layout[..i],
                        Some(StdTok::Iso8601SecondsTz),
                        &layout[i + 7..],
                    );
                }
                if layout[i..].starts_with("Z07:00") {
                    return (&layout[..i], Some(StdTok::Iso8601ColonTz), &layout[i + 6..]);
                }
                if layout[i..].starts_with("Z0700") {
                    return (&layout[..i], Some(StdTok::Iso8601Tz), &layout[i + 5..]);
                }
                if layout[i..].starts_with("Z07") {
                    return (&layout[..i], Some(StdTok::Iso8601ShortTz), &layout[i + 3..]);
                }
            }
            b'.' | b',' => {
                let sep = b[i];
                if i + 1 < n && (b[i + 1] == b'0' || b[i + 1] == b'9') {
                    let ch = b[i + 1];
                    let mut j = i + 1;
                    while j < n && b[j] == ch {
                        j += 1;
                    }
                    // Not followed by another digit
                    if j == n || !b[j].is_ascii_digit() {
                        let count = j - (i + 1);
                        let tok = if ch == b'0' {
                            StdTok::FracSecond0(count, sep)
                        } else {
                            StdTok::FracSecond9(count, sep)
                        };
                        return (&layout[..i], Some(tok), &layout[j..]);
                    }
                }
            }
            _ => {}
        }
    }
    (layout, None, "")
}

fn emit_token(out: &mut String, t: &ZonedTime, tok: StdTok) {
    use std::fmt::Write as _;
    match tok {
        StdTok::LongMonth => out.push_str(LONG_MONTHS[(t.month.clamp(1, 12) - 1) as usize]),
        StdTok::Month => out.push_str(SHORT_MONTHS[(t.month.clamp(1, 12) - 1) as usize]),
        StdTok::NumMonth => {
            let _ = write!(out, "{}", t.month);
        }
        StdTok::ZeroMonth => {
            let _ = write!(out, "{:02}", t.month);
        }
        StdTok::LongWeekDay => out.push_str(LONG_DAYS[(t.weekday % 7) as usize]),
        StdTok::WeekDay => out.push_str(SHORT_DAYS[(t.weekday % 7) as usize]),
        StdTok::Day => {
            let _ = write!(out, "{}", t.day);
        }
        StdTok::UnderDay => {
            let _ = write!(out, "{:2}", t.day);
        }
        StdTok::ZeroDay => {
            let _ = write!(out, "{:02}", t.day);
        }
        StdTok::UnderYearDay => {
            let _ = write!(out, "{:3}", t.year_day);
        }
        StdTok::ZeroYearDay => {
            let _ = write!(out, "{:03}", t.year_day);
        }
        StdTok::Hour => {
            let _ = write!(out, "{:02}", t.hour);
        }
        StdTok::Hour12 => {
            let mut hr = t.hour % 12;
            if hr == 0 {
                hr = 12;
            }
            let _ = write!(out, "{hr}");
        }
        StdTok::ZeroHour12 => {
            let mut hr = t.hour % 12;
            if hr == 0 {
                hr = 12;
            }
            let _ = write!(out, "{hr:02}");
        }
        StdTok::Minute => {
            let _ = write!(out, "{}", t.minute);
        }
        StdTok::ZeroMinute => {
            let _ = write!(out, "{:02}", t.minute);
        }
        StdTok::Second => {
            let _ = write!(out, "{}", t.second);
        }
        StdTok::ZeroSecond => {
            let _ = write!(out, "{:02}", t.second);
        }
        StdTok::LongYear => {
            if t.year < 0 {
                let _ = write!(out, "-{:04}", t.year.unsigned_abs());
            } else {
                let _ = write!(out, "{:04}", t.year);
            }
        }
        StdTok::Year => {
            let y = t.year.rem_euclid(100);
            let _ = write!(out, "{y:02}");
        }
        StdTok::Pm => out.push_str(if t.hour >= 12 { "PM" } else { "AM" }),
        StdTok::PmLower => out.push_str(if t.hour >= 12 { "pm" } else { "am" }),
        StdTok::Tz => {
            if !t.zone_abbr.is_empty() {
                out.push_str(&t.zone_abbr);
            } else {
                emit_offset(out, t.offset_secs, false, false, false, false);
            }
        }
        StdTok::Iso8601Tz => emit_offset(out, t.offset_secs, true, false, false, false),
        StdTok::Iso8601SecondsTz => emit_offset(out, t.offset_secs, true, false, true, false),
        StdTok::Iso8601ShortTz => emit_offset(out, t.offset_secs, true, false, false, true),
        StdTok::Iso8601ColonTz => emit_offset(out, t.offset_secs, true, true, false, false),
        StdTok::Iso8601ColonSecondsTz => emit_offset(out, t.offset_secs, true, true, true, false),
        StdTok::NumTz => emit_offset(out, t.offset_secs, false, false, false, false),
        StdTok::NumSecondsTz => emit_offset(out, t.offset_secs, false, false, true, false),
        StdTok::NumShortTz => emit_offset(out, t.offset_secs, false, false, false, true),
        StdTok::NumColonTz => emit_offset(out, t.offset_secs, false, true, false, false),
        StdTok::NumColonSecondsTz => emit_offset(out, t.offset_secs, false, true, true, false),
        StdTok::FracSecond0(width, sep) => {
            let frac = format!("{:09}", t.nanosecond);
            out.push(sep as char);
            let w = width.min(9);
            out.push_str(&frac[..w]);
            for _ in 9..width {
                out.push('0');
            }
        }
        StdTok::FracSecond9(width, sep) => {
            if t.nanosecond == 0 {
                return;
            }
            let frac = format!("{:09}", t.nanosecond);
            let w = width.min(9);
            let trimmed = frac[..w].trim_end_matches('0');
            if !trimmed.is_empty() {
                out.push(sep as char);
                out.push_str(trimmed);
            }
        }
    }
}

fn emit_offset(
    out: &mut String,
    offset_secs: i32,
    iso_z: bool,
    colon: bool,
    with_secs: bool,
    short: bool,
) {
    use std::fmt::Write as _;
    if iso_z && offset_secs == 0 {
        out.push('Z');
        return;
    }
    let sign = if offset_secs < 0 { '-' } else { '+' };
    let abs = offset_secs.unsigned_abs();
    let h = abs / 3600;
    let m = (abs % 3600) / 60;
    let s = abs % 60;
    out.push(sign);
    let _ = write!(out, "{h:02}");
    if short {
        return;
    }
    if colon {
        out.push(':');
    }
    let _ = write!(out, "{m:02}");
    if with_secs {
        if colon {
            out.push(':');
        }
        let _ = write!(out, "{s:02}");
    }
}

/// Parses `value` against a Go `time.Parse` `layout` string.
pub fn parse_time_layout(layout: &str, value: &str) -> Result<ParsedTime, ParseTimeError> {
    let mk_err = |reason: &str| ParseTimeError {
        layout: layout.to_string(),
        value: value.to_string(),
        reason: reason.to_string(),
    };

    let mut year = 0i32;
    let mut month = 1u8;
    let mut day = 1u8;
    let mut month_set = false;
    let mut day_set = false;
    let mut year_day: Option<u16> = None;
    let mut hour = 0u8;
    let mut minute = 0u8;
    let mut second = 0u8;
    let mut nanosecond = 0u32;
    let mut am_set = false;
    let mut pm_set = false;
    let mut offset_secs: Option<i32> = None;
    let mut zone_abbr: Option<String> = None;

    let mut l = layout;
    let mut v = value;

    while !l.is_empty() {
        let (prefix, tok, next_l) = next_std_chunk(l);
        // Match literal prefix (Go collapses consecutive spaces in both layout and value)
        let mut p_chars = prefix.chars().peekable();
        while let Some(ch) = p_chars.next() {
            if ch == ' ' {
                while p_chars.peek() == Some(&' ') {
                    p_chars.next();
                }
                let trimmed = v.trim_start_matches(' ');
                if trimmed.len() == v.len() {
                    return Err(mk_err("expected space"));
                }
                v = trimmed;
            } else if let Some(rest) = v.strip_prefix(ch) {
                v = rest;
            } else {
                return Err(mk_err("literal mismatch"));
            }
        }
        l = next_l;
        let Some(tok) = tok else {
            break;
        };

        match tok {
            StdTok::LongYear => {
                let (n, rest) = read_fixed_digits(v, 4).ok_or_else(|| mk_err("invalid year"))?;
                year = n as i32;
                v = rest;
            }
            StdTok::Year => {
                let (n, rest) =
                    read_fixed_digits(v, 2).ok_or_else(|| mk_err("invalid 2-digit year"))?;
                year = if n >= 69 {
                    1900 + n as i32
                } else {
                    2000 + n as i32
                };
                v = rest;
            }
            StdTok::LongMonth => {
                let (idx, rest) =
                    match_name(v, &LONG_MONTHS).ok_or_else(|| mk_err("invalid month"))?;
                month = (idx + 1) as u8;
                month_set = true;
                v = rest;
            }
            StdTok::Month => {
                let (idx, rest) =
                    match_name(v, &SHORT_MONTHS).ok_or_else(|| mk_err("invalid month"))?;
                month = (idx + 1) as u8;
                month_set = true;
                v = rest;
            }
            StdTok::ZeroMonth => {
                let (n, rest) = read_fixed_digits(v, 2).ok_or_else(|| mk_err("invalid month"))?;
                if !(1..=12).contains(&n) {
                    return Err(mk_err("month out of range"));
                }
                month = n as u8;
                month_set = true;
                v = rest;
            }
            StdTok::NumMonth => {
                let (n, rest) = read_1_or_2_digits(v).ok_or_else(|| mk_err("invalid month"))?;
                if !(1..=12).contains(&n) {
                    return Err(mk_err("month out of range"));
                }
                month = n as u8;
                month_set = true;
                v = rest;
            }
            StdTok::LongWeekDay => {
                let (_, rest) =
                    match_name(v, &LONG_DAYS).ok_or_else(|| mk_err("invalid weekday"))?;
                v = rest;
            }
            StdTok::WeekDay => {
                let (_, rest) =
                    match_name(v, &SHORT_DAYS).ok_or_else(|| mk_err("invalid weekday"))?;
                v = rest;
            }
            StdTok::ZeroDay => {
                let (n, rest) = read_fixed_digits(v, 2).ok_or_else(|| mk_err("invalid day"))?;
                if !(1..=31).contains(&n) {
                    return Err(mk_err("day out of range"));
                }
                day = n as u8;
                day_set = true;
                v = rest;
            }
            StdTok::UnderDay => {
                let v2 = v.strip_prefix(' ').unwrap_or(v);
                let (n, rest) = read_1_or_2_digits(v2).ok_or_else(|| mk_err("invalid day"))?;
                if !(1..=31).contains(&n) {
                    return Err(mk_err("day out of range"));
                }
                day = n as u8;
                day_set = true;
                v = rest;
            }
            StdTok::Day => {
                let (n, rest) = read_1_or_2_digits(v).ok_or_else(|| mk_err("invalid day"))?;
                if !(1..=31).contains(&n) {
                    return Err(mk_err("day out of range"));
                }
                day = n as u8;
                day_set = true;
                v = rest;
            }
            StdTok::ZeroYearDay | StdTok::UnderYearDay => {
                let v2 = v.trim_start_matches(' ');
                let (n, rest) =
                    read_up_to_digits(v2, 3).ok_or_else(|| mk_err("invalid yearday"))?;
                if !(1..=366).contains(&n) {
                    return Err(mk_err("yearday out of range"));
                }
                year_day = Some(n as u16);
                v = rest;
            }
            StdTok::Hour => {
                let (n, rest) = read_fixed_digits(v, 2).ok_or_else(|| mk_err("invalid hour"))?;
                if n > 23 {
                    return Err(mk_err("hour out of range"));
                }
                hour = n as u8;
                v = rest;
            }
            StdTok::Hour12 => {
                let (n, rest) = read_1_or_2_digits(v).ok_or_else(|| mk_err("invalid hour"))?;
                if !(1..=12).contains(&n) {
                    return Err(mk_err("hour out of range"));
                }
                hour = n as u8;
                v = rest;
            }
            StdTok::ZeroHour12 => {
                let (n, rest) = read_fixed_digits(v, 2).ok_or_else(|| mk_err("invalid hour"))?;
                if !(1..=12).contains(&n) {
                    return Err(mk_err("hour out of range"));
                }
                hour = n as u8;
                v = rest;
            }
            StdTok::Minute => {
                let (n, rest) = read_1_or_2_digits(v).ok_or_else(|| mk_err("invalid minute"))?;
                if n > 59 {
                    return Err(mk_err("minute out of range"));
                }
                minute = n as u8;
                v = rest;
            }
            StdTok::ZeroMinute => {
                let (n, rest) = read_fixed_digits(v, 2).ok_or_else(|| mk_err("invalid minute"))?;
                if n > 59 {
                    return Err(mk_err("minute out of range"));
                }
                minute = n as u8;
                v = rest;
            }
            StdTok::Second => {
                let (n, rest) = read_1_or_2_digits(v).ok_or_else(|| mk_err("invalid second"))?;
                if n > 59 {
                    return Err(mk_err("second out of range"));
                }
                second = n as u8;
                v = rest;
                if !l.starts_with('.')
                    && !l.starts_with(',')
                    && let Some(after_sep) = v.strip_prefix('.').or_else(|| v.strip_prefix(','))
                    && after_sep.as_bytes().first().is_some_and(u8::is_ascii_digit)
                    && let Some((ns, rest2)) = parse_frac_var(after_sep)
                {
                    nanosecond = ns;
                    v = rest2;
                }
            }
            StdTok::ZeroSecond => {
                let (n, rest) = read_fixed_digits(v, 2).ok_or_else(|| mk_err("invalid second"))?;
                if n > 59 {
                    return Err(mk_err("second out of range"));
                }
                second = n as u8;
                v = rest;
                if !l.starts_with('.')
                    && !l.starts_with(',')
                    && let Some(after_sep) = v.strip_prefix('.').or_else(|| v.strip_prefix(','))
                    && after_sep.as_bytes().first().is_some_and(u8::is_ascii_digit)
                    && let Some((ns, rest2)) = parse_frac_var(after_sep)
                {
                    nanosecond = ns;
                    v = rest2;
                }
            }
            StdTok::Pm => {
                if let Some(rest) = v.strip_prefix("PM") {
                    pm_set = true;
                    v = rest;
                } else if let Some(rest) = v.strip_prefix("AM") {
                    am_set = true;
                    v = rest;
                } else {
                    return Err(mk_err("expected AM/PM"));
                }
            }
            StdTok::PmLower => {
                if let Some(rest) = v.strip_prefix("pm") {
                    pm_set = true;
                    v = rest;
                } else if let Some(rest) = v.strip_prefix("am") {
                    am_set = true;
                    v = rest;
                } else {
                    return Err(mk_err("expected am/pm"));
                }
            }
            StdTok::Tz => {
                let mut end = 0;
                for (idx, ch) in v.char_indices() {
                    if ch.is_ascii_uppercase() {
                        end = idx + 1;
                    } else {
                        break;
                    }
                }
                if end == 0 {
                    return Err(mk_err("invalid timezone abbreviation"));
                }
                zone_abbr = Some(v[..end].to_string());
                if &v[..end] == "UTC" || &v[..end] == "GMT" {
                    offset_secs = Some(0);
                }
                v = &v[end..];
            }
            StdTok::Iso8601Tz
            | StdTok::Iso8601SecondsTz
            | StdTok::Iso8601ShortTz
            | StdTok::Iso8601ColonTz
            | StdTok::Iso8601ColonSecondsTz
            | StdTok::NumTz
            | StdTok::NumSecondsTz
            | StdTok::NumShortTz
            | StdTok::NumColonTz
            | StdTok::NumColonSecondsTz => {
                let allow_z = matches!(
                    tok,
                    StdTok::Iso8601Tz
                        | StdTok::Iso8601SecondsTz
                        | StdTok::Iso8601ShortTz
                        | StdTok::Iso8601ColonTz
                        | StdTok::Iso8601ColonSecondsTz
                );
                if allow_z && let Some(rest) = v.strip_prefix('Z') {
                    offset_secs = Some(0);
                    zone_abbr = Some("UTC".to_string());
                    v = rest;
                } else {
                    let colon = matches!(
                        tok,
                        StdTok::Iso8601ColonTz
                            | StdTok::Iso8601ColonSecondsTz
                            | StdTok::NumColonTz
                            | StdTok::NumColonSecondsTz
                    );
                    let with_secs = matches!(
                        tok,
                        StdTok::Iso8601SecondsTz
                            | StdTok::Iso8601ColonSecondsTz
                            | StdTok::NumSecondsTz
                            | StdTok::NumColonSecondsTz
                    );
                    let short = matches!(tok, StdTok::Iso8601ShortTz | StdTok::NumShortTz);
                    let (off, rest) = parse_offset(v, colon, with_secs, short)
                        .ok_or_else(|| mk_err("invalid offset"))?;
                    offset_secs = Some(off);
                    v = rest;
                }
            }
            StdTok::FracSecond0(width, sep) => {
                let rest = v
                    .strip_prefix(sep as char)
                    .ok_or_else(|| mk_err("missing fractional separator"))?;
                let (ns, rest2) = parse_frac_fixed(rest, width)
                    .ok_or_else(|| mk_err("invalid fractional second"))?;
                nanosecond = ns;
                v = rest2;
            }
            StdTok::FracSecond9(_width, sep) => {
                if let Some(rest) = v.strip_prefix(sep as char) {
                    let (ns, rest2) =
                        parse_frac_var(rest).ok_or_else(|| mk_err("invalid fractional second"))?;
                    nanosecond = ns;
                    v = rest2;
                }
            }
        }
    }

    if !v.is_empty() {
        return Err(mk_err("extra text after parsed time"));
    }

    if let Some(yd) = year_day {
        let max_yd = if is_leap_year(year) { 366 } else { 365 };
        if yd < 1 || yd > max_yd {
            return Err(mk_err("day-of-year out of range"));
        }
        let jan1 = days_from_civil(year, 1, 1);
        let (_, yd_month, yd_day) = civil_from_days(jan1 + i64::from(yd) - 1);
        if month_set && month != yd_month {
            return Err(mk_err("day-of-year does not match month"));
        }
        if day_set && day != yd_day {
            return Err(mk_err("day-of-year does not match day"));
        }
        month = yd_month;
        day = yd_day;
    }

    if day < 1 || day > days_in_month(year, month) {
        return Err(mk_err("day out of range"));
    }

    if pm_set && hour < 12 {
        hour += 12;
    } else if am_set && hour == 12 {
        hour = 0;
    }

    Ok(ParsedTime {
        year,
        month,
        day,
        hour,
        minute,
        second,
        nanosecond,
        offset_secs,
        zone_abbr,
    })
}

fn read_fixed_digits(s: &str, count: usize) -> Option<(u32, &str)> {
    if s.len() < count || !s.as_bytes()[..count].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let val = s[..count].parse::<u32>().ok()?;
    Some((val, &s[count..]))
}

fn read_1_or_2_digits(s: &str) -> Option<(u32, &str)> {
    read_up_to_digits(s, 2)
}

fn read_up_to_digits(s: &str, max_digits: usize) -> Option<(u32, &str)> {
    let b = s.as_bytes();
    let mut n = 0;
    while n < b.len() && n < max_digits && b[n].is_ascii_digit() {
        n += 1;
    }
    if n == 0 {
        return None;
    }
    let val = s[..n].parse::<u32>().ok()?;
    Some((val, &s[n..]))
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn match_name<'a>(s: &'a str, table: &[&str]) -> Option<(usize, &'a str)> {
    let sb = s.as_bytes();
    for (idx, &name) in table.iter().enumerate() {
        let nb = name.as_bytes();
        if sb.len() >= nb.len() && sb[..nb.len()].eq_ignore_ascii_case(nb) {
            return Some((idx, &s[nb.len()..]));
        }
    }
    None
}

fn parse_offset(s: &str, colon: bool, with_secs: bool, short: bool) -> Option<(i32, &str)> {
    let (sign, rest) = if let Some(r) = s.strip_prefix('+') {
        (1i32, r)
    } else {
        (-1i32, s.strip_prefix('-')?)
    };
    let (h, mut rest) = read_fixed_digits(rest, 2)?;
    if h > 23 {
        return None;
    }
    let mut m = 0u32;
    let mut sec = 0u32;
    if !short {
        if colon {
            rest = rest.strip_prefix(':')?;
        }
        let (mv, r2) = read_fixed_digits(rest, 2)?;
        if mv > 59 {
            return None;
        }
        m = mv;
        rest = r2;
        if with_secs {
            if colon {
                rest = rest.strip_prefix(':')?;
            }
            let (sv, r3) = read_fixed_digits(rest, 2)?;
            if sv > 59 {
                return None;
            }
            sec = sv;
            rest = r3;
        }
    }
    Some((sign * ((h * 3600 + m * 60 + sec) as i32), rest))
}

fn parse_frac_fixed(s: &str, width: usize) -> Option<(u32, &str)> {
    if s.len() < width || !s.as_bytes()[..width].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut ns = 0u32;
    for i in 0..9 {
        let d = if i < width {
            (s.as_bytes()[i] - b'0') as u32
        } else {
            0
        };
        ns = ns * 10 + d;
    }
    Some((ns, &s[width..]))
}

fn parse_frac_var(s: &str) -> Option<(u32, &str)> {
    let b = s.as_bytes();
    let mut n = 0;
    while n < b.len() && b[n].is_ascii_digit() {
        n += 1;
    }
    if n == 0 {
        return None;
    }
    let used = n.min(9);
    let mut ns = 0u32;
    for &byte in &b[..used] {
        ns = ns * 10 + (byte - b'0') as u32;
    }
    for _ in used..9 {
        ns *= 10;
    }
    Some((ns, &s[n..]))
}
