// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Go 1.24 `time.ParseDuration` and `time.Duration.String` compatible primitives.

use std::fmt;

use crate::strconv;

/// Error returned when parsing a Go duration string fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseDurationError {
    pub input: String,
    pub reason: &'static str,
}

impl fmt::Display for ParseDurationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "time: {} {}", self.reason, strconv::quote(&self.input))
    }
}

impl std::error::Error for ParseDurationError {}

fn unit_nanos(u: &str) -> Option<u64> {
    match u {
        "ns" => Some(1),
        "us" | "µs" | "μs" => Some(1_000),
        "ms" => Some(1_000_000),
        "s" => Some(1_000_000_000),
        "m" => Some(60 * 1_000_000_000),
        "h" => Some(3600 * 1_000_000_000),
        _ => None,
    }
}

/// Parses a Go duration string (e.g. `"300ms"`, `"-1.5h"`, `"2h45m"`) into signed nanoseconds.
pub fn parse_duration(orig: &str) -> Result<i64, ParseDurationError> {
    let err = |reason: &'static str| ParseDurationError {
        input: orig.to_string(),
        reason,
    };

    let mut s = orig;
    let mut neg = false;
    if let Some(rest) = s.strip_prefix('-') {
        neg = true;
        s = rest;
    } else if let Some(rest) = s.strip_prefix('+') {
        s = rest;
    }

    if s == "0" {
        return Ok(0);
    }
    if s.is_empty() {
        return Err(err("invalid duration"));
    }

    let mut d: u64 = 0;
    while !s.is_empty() {
        let mut f: u64 = 0;
        let mut scale: f64 = 1.0;

        let b = s.as_bytes();
        if !(b[0] == b'.' || b[0].is_ascii_digit()) {
            return Err(err("invalid duration"));
        }
        let pl = s.len();
        let (v, rest) = leading_int(s).ok_or_else(|| err("invalid duration"))?;
        s = rest;
        let pre = pl != s.len();

        let mut post = false;
        if let Some(after_dot) = s.strip_prefix('.') {
            let pl2 = after_dot.len();
            let (fv, sc, rest2) = leading_fraction(after_dot);
            f = fv;
            scale = sc;
            s = rest2;
            post = pl2 != s.len();
        }
        if !pre && !post {
            return Err(err("invalid duration"));
        }

        // Consume unit until next digit or '.'
        let mut u_end = 0;
        for (idx, ch) in s.char_indices() {
            if ch == '.' || ch.is_ascii_digit() {
                break;
            }
            u_end = idx + ch.len_utf8();
        }
        if u_end == 0 {
            return Err(err("missing unit in duration"));
        }
        let u = &s[..u_end];
        s = &s[u_end..];
        let Some(unit) = unit_nanos(u) else {
            return Err(err("unknown unit in duration"));
        };
        if v > (1u64 << 63) / unit {
            return Err(err("invalid duration"));
        }
        let mut v_ns = v * unit;
        if f > 0 {
            v_ns = v_ns.saturating_add(((f as f64) * ((unit as f64) / scale)) as u64);
            if v_ns > (1u64 << 63) {
                return Err(err("invalid duration"));
            }
        }
        d = d.wrapping_add(v_ns);
        if d > (1u64 << 63) {
            return Err(err("invalid duration"));
        }
    }

    if neg {
        return Ok((d as i64).wrapping_neg());
    }
    if d > i64::MAX as u64 {
        return Err(err("invalid duration"));
    }
    Ok(d as i64)
}

fn leading_int(s: &str) -> Option<(u64, &str)> {
    let mut x: u64 = 0;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        if x > (1u64 << 63) / 10 {
            return None;
        }
        x = x * 10 + (bytes[i] - b'0') as u64;
        if x > (1u64 << 63) {
            return None;
        }
        i += 1;
    }
    Some((x, &s[i..]))
}

fn leading_fraction(s: &str) -> (u64, f64, &str) {
    let mut x: u64 = 0;
    let mut scale: f64 = 1.0;
    let mut overflow = false;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        if overflow {
            i += 1;
            continue;
        }
        if x > (1u64 << 63) / 10 {
            overflow = true;
            i += 1;
            continue;
        }
        let y = x * 10 + (bytes[i] - b'0') as u64;
        if y > (1u64 << 63) {
            overflow = true;
            i += 1;
            continue;
        }
        x = y;
        scale *= 10.0;
        i += 1;
    }
    (x, scale, &s[i..])
}

/// Formats a signed nanosecond duration matching Go `time.Duration.String()`.
pub fn format_duration(nanos: i64) -> String {
    if nanos == 0 {
        return "0s".to_string();
    }
    let neg = nanos < 0;
    let mut u = nanos.unsigned_abs();
    let mut buf = [0u8; 32];
    let mut w = buf.len();

    if u < 1_000_000_000 {
        w -= 1;
        buf[w] = b's';
        let prec = if u < 1_000 {
            w -= 1;
            buf[w] = b'n';
            0
        } else if u < 1_000_000 {
            // UTF-8 'µ' = [0xC2, 0xB5]
            w -= 1;
            buf[w] = 0xB5;
            w -= 1;
            buf[w] = 0xC2;
            3
        } else {
            w -= 1;
            buf[w] = b'm';
            6
        };
        let (nw, nu) = fmt_frac(&mut buf[..w], u, prec);
        w = nw;
        w = fmt_int(&mut buf[..w], nu);
    } else {
        w -= 1;
        buf[w] = b's';
        let (nw, nu) = fmt_frac(&mut buf[..w], u, 9);
        w = nw;
        u = nu;
        w = fmt_int(&mut buf[..w], u % 60);
        u /= 60;
        if u > 0 {
            w -= 1;
            buf[w] = b'm';
            w = fmt_int(&mut buf[..w], u % 60);
            u /= 60;
            if u > 0 {
                w -= 1;
                buf[w] = b'h';
                w = fmt_int(&mut buf[..w], u);
            }
        }
    }

    if neg {
        w -= 1;
        buf[w] = b'-';
    }
    String::from_utf8(buf[w..].to_vec()).expect("valid UTF-8 duration")
}

fn fmt_frac(buf: &mut [u8], mut v: u64, prec: usize) -> (usize, u64) {
    let mut w = buf.len();
    let mut print = false;
    for _ in 0..prec {
        let digit = v % 10;
        print = print || digit != 0;
        if print {
            w -= 1;
            buf[w] = b'0' + digit as u8;
        }
        v /= 10;
    }
    if print {
        w -= 1;
        buf[w] = b'.';
    }
    (w, v)
}

fn fmt_int(buf: &mut [u8], mut v: u64) -> usize {
    let mut w = buf.len();
    if v == 0 {
        w -= 1;
        buf[w] = b'0';
    } else {
        while v > 0 {
            w -= 1;
            buf[w] = b'0' + (v % 10) as u8;
            v /= 10;
        }
    }
    w
}
