// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Owned sans-IO byte-level JSON extractor matching `buger/jsonparser` v1.1.1
//! (as Loki 3.5.2's `| json` stage uses it) plus strict bounded Go `encoding/json`
//! value decoding (`plan4` Task 4.2, obligations `D8-2`, `R00-3`).

#![forbid(unsafe_code)]

mod escape;
mod value;

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt;

pub use escape::unescape;
pub use value::{JsonValue, parse_json_value};

/// Crate marker version for Wave 0 workspace wiring.
pub const CRATE_NAME: &str = "sp-gojson";

/// Default maximum container nesting depth for bounded extraction.
pub const DEFAULT_MAX_DEPTH: usize = 1000;

/// Default maximum input size in bytes (16 MiB) for bounded extraction.
pub const DEFAULT_MAX_BYTES: usize = 16 * 1024 * 1024;

/// Operational bounds for JSON scanning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Maximum nesting depth of objects/arrays.
    pub max_depth: usize,
    /// Maximum input slice length in bytes.
    pub max_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_MAX_DEPTH,
            max_bytes: DEFAULT_MAX_BYTES,
        }
    }
}

impl Limits {
    /// Effectively unbounded limits for trusted/differential test inputs.
    pub const fn unbounded() -> Self {
        Self {
            max_depth: usize::MAX,
            max_bytes: usize::MAX,
        }
    }
}

/// JSON value types matching `buger/jsonparser` v1.1.1 `ValueType`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ValueType {
    NotExist,
    String,
    Number,
    Object,
    Array,
    Boolean,
    Null,
    Unknown,
}

impl fmt::Display for ValueType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::NotExist => "non-existent",
            Self::String => "string",
            Self::Number => "number",
            Self::Object => "object",
            Self::Array => "array",
            Self::Boolean => "boolean",
            Self::Null => "null",
            Self::Unknown => "unknown",
        };
        f.write_str(s)
    }
}

/// Errors returned by JSON extraction, matching `buger/jsonparser` v1.1.1 error messages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonError {
    KeyPathNotFound,
    UnknownValueType,
    MalformedJson,
    MalformedString,
    MalformedArray,
    MalformedObject,
    MalformedValue,
    OverflowInteger,
    MalformedStringEscape,
    WrongType { expected: &'static str, raw: String },
    DepthLimitExceeded,
    InputLimitExceeded,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyPathNotFound => f.write_str("Key path not found"),
            Self::UnknownValueType => f.write_str("Unknown value type"),
            Self::MalformedJson => f.write_str("Malformed JSON error"),
            Self::MalformedString => {
                f.write_str("Value is string, but can't find closing '\"' symbol")
            }
            Self::MalformedArray => {
                f.write_str("Value is array, but can't find closing ']' symbol")
            }
            Self::MalformedObject => {
                f.write_str("Value looks like object, but can't find closing '}' symbol")
            }
            Self::MalformedValue => f.write_str(
                "Value looks like Number/Boolean/None, but can't find its end: ',' or '}' symbol",
            ),
            Self::OverflowInteger => f.write_str("Value is number, but overflowed while parsing"),
            Self::MalformedStringEscape => {
                f.write_str("Encountered an invalid escape sequence in a string")
            }
            Self::WrongType { expected, raw } => write!(f, "Value is not a {expected}: {raw}"),
            Self::DepthLimitExceeded => f.write_str("JSON nesting depth limit exceeded"),
            Self::InputLimitExceeded => f.write_str("JSON input byte limit exceeded"),
        }
    }
}

impl std::error::Error for JsonError {}

#[inline]
fn next_token(data: &[u8]) -> Option<usize> {
    for (i, &c) in data.iter().enumerate() {
        if !matches!(c, b' ' | b'\n' | b'\r' | b'\t') {
            return Some(i);
        }
    }
    None
}

#[inline]
fn token_end(data: &[u8]) -> usize {
    for (i, &c) in data.iter().enumerate() {
        if matches!(c, b' ' | b'\n' | b'\r' | b'\t' | b',' | b'}' | b']') {
            return i;
        }
    }
    data.len()
}

/// Finds the closing `"` of a JSON string starting right after the opening `"`.
/// Returns `(bytes_including_closing_quote, has_backslash)`.
fn string_end(data: &[u8]) -> (Option<usize>, bool) {
    let mut escaped = false;
    for (i, &c) in data.iter().enumerate() {
        if c == b'"' {
            if !escaped {
                return (Some(i + 1), false);
            }
            let mut backslashes = 0usize;
            let mut j = i;
            while j > 0 && data[j - 1] == b'\\' {
                backslashes += 1;
                j -= 1;
            }
            if backslashes.is_multiple_of(2) {
                return (Some(i + 1), true);
            }
        } else if c == b'\\' {
            escaped = true;
        }
    }
    (None, escaped)
}

/// Finds the end of a balanced `{...}` or `[...]` block starting at `data[0] == open_sym`.
/// Enforces `max_depth` nesting limit.
fn block_end(
    data: &[u8],
    open_sym: u8,
    close_sym: u8,
    max_depth: usize,
) -> Result<Option<usize>, JsonError> {
    let mut level = 0usize;
    let mut i = 0usize;
    let ln = data.len();

    while i < ln {
        let c = data[i];
        if c == b'"' {
            let (se, _) = string_end(&data[i + 1..]);
            let Some(se) = se else {
                return Ok(None);
            };
            i += se;
        } else if c == open_sym {
            level += 1;
            if level > max_depth {
                return Err(JsonError::DepthLimitExceeded);
            }
        } else if c == close_sym {
            level -= 1;
            if level == 0 {
                return Ok(Some(i + 1));
            }
        }
        i += 1;
    }
    Ok(None)
}

fn parse_array_index(segment: &str) -> Option<usize> {
    let b = segment.as_bytes();
    if b.len() < 3 || b[0] != b'[' || b[b.len() - 1] != b']' {
        return None;
    }
    let inner = &segment[1..segment.len() - 1];
    let idx: isize = inner.parse().ok()?;
    if idx < 0 {
        return None;
    }
    Some(idx as usize)
}

fn search_keys(
    data: &[u8],
    keys: &[&str],
    limits: Limits,
    depth: usize,
) -> Result<Option<usize>, JsonError> {
    if keys.is_empty() {
        return Ok(Some(0));
    }
    if depth > limits.max_depth {
        return Err(JsonError::DepthLimitExceeded);
    }

    let mut key_level = 0isize;
    let mut level = 0isize;
    let mut i = 0usize;
    let ln = data.len();
    let lk = keys.len();
    let mut last_matched = true;

    while i < ln {
        match data[i] {
            b'"' => {
                i += 1;
                let key_begin = i;
                let (str_end, key_escaped) = string_end(&data[i..]);
                let Some(str_end) = str_end else {
                    return Ok(None);
                };
                i += str_end;
                let key_end = i - 1;

                let Some(value_offset) = next_token(&data[i..]) else {
                    return Ok(None);
                };
                i += value_offset;

                if data[i] == b':' {
                    if level < 1 {
                        return Ok(None);
                    }
                    let raw_key = &data[key_begin..key_end];
                    let key_unesc: Cow<'_, [u8]> = if !key_escaped {
                        Cow::Borrowed(raw_key)
                    } else {
                        match unescape(raw_key) {
                            Ok(u) => u,
                            Err(_) => return Ok(None),
                        }
                    };
                    let lvl = level as usize;
                    if lvl <= lk {
                        if key_unesc.as_ref() == keys[lvl - 1].as_bytes() {
                            last_matched = true;
                            if key_level == level - 1 {
                                key_level += 1;
                                if key_level as usize == lk {
                                    return Ok(Some(i + 1));
                                }
                            }
                        } else {
                            last_matched = false;
                        }
                    } else {
                        return Ok(None);
                    }
                } else {
                    i -= 1;
                }
            }
            b'{' => {
                if !last_matched {
                    let Some(end) = block_end(&data[i..], b'{', b'}', limits.max_depth)? else {
                        return Ok(None);
                    };
                    i += end - 1;
                } else {
                    level += 1;
                    if level as usize > limits.max_depth {
                        return Err(JsonError::DepthLimitExceeded);
                    }
                }
            }
            b'}' => {
                level -= 1;
                if level == key_level {
                    key_level -= 1;
                }
            }
            b'[' => {
                let lvl = if level >= 0 {
                    Some(level as usize)
                } else {
                    None
                };
                let wants_index = lvl.is_some_and(|l| {
                    key_level == level && l < lk && keys[l].as_bytes().first() == Some(&b'[')
                });
                if wants_index {
                    let l = lvl.unwrap();
                    let Some(a_idx) = parse_array_index(keys[l]) else {
                        return Ok(None);
                    };
                    let mut cur_idx = 0usize;
                    let mut found: Option<(&[u8], usize)> = None;
                    let cur_i = i;
                    let _ = array_each_internal(
                        &data[i..],
                        &[],
                        limits,
                        depth + 1,
                        &mut |value, data_type, offset, _err| {
                            if cur_idx == a_idx {
                                let (adj_slice, adj_off) = if data_type == ValueType::String {
                                    let vo = offset.saturating_sub(2);
                                    let end = (cur_i + vo + value.len() + 2).min(data.len());
                                    (&data[cur_i + vo..end], vo)
                                } else {
                                    (value, offset)
                                };
                                found = Some((adj_slice, adj_off));
                            }
                            cur_idx += 1;
                        },
                    );
                    let Some((value_found, value_offset)) = found else {
                        return Ok(None);
                    };
                    let Some(sub_idx) =
                        search_keys(value_found, &keys[l + 1..], limits, depth + 1)?
                    else {
                        return Ok(None);
                    };
                    return Ok(Some(i + value_offset + sub_idx));
                } else {
                    let Some(array_skip) = block_end(&data[i..], b'[', b']', limits.max_depth)?
                    else {
                        return Ok(None);
                    };
                    i += array_skip - 1;
                }
            }
            b':' => return Ok(None),
            _ => {}
        }
        i += 1;
    }

    Ok(None)
}

fn get_type(
    data: &[u8],
    offset: usize,
    limits: Limits,
) -> Result<(&[u8], ValueType, usize), JsonError> {
    if offset >= data.len() {
        return Err(JsonError::MalformedJson);
    }
    let b = data[offset];
    if b == b'"' {
        let (idx, _) = string_end(&data[offset + 1..]);
        let Some(idx) = idx else {
            return Err(JsonError::MalformedString);
        };
        let end_offset = offset + idx + 1;
        Ok((&data[offset..end_offset], ValueType::String, end_offset))
    } else if b == b'[' {
        let Some(len) = block_end(&data[offset..], b'[', b']', limits.max_depth)? else {
            return Err(JsonError::MalformedArray);
        };
        let end_offset = offset + len;
        Ok((&data[offset..end_offset], ValueType::Array, end_offset))
    } else if b == b'{' {
        let Some(len) = block_end(&data[offset..], b'{', b'}', limits.max_depth)? else {
            return Err(JsonError::MalformedObject);
        };
        let end_offset = offset + len;
        Ok((&data[offset..end_offset], ValueType::Object, end_offset))
    } else {
        let end = token_end(&data[offset..]);
        let end_offset = offset + end;
        let value = &data[offset..end_offset];
        let vt = match b {
            b't' | b'f' => {
                if value == b"true" || value == b"false" {
                    ValueType::Boolean
                } else {
                    return Err(JsonError::UnknownValueType);
                }
            }
            b'u' | b'n' => {
                if value == b"null" {
                    ValueType::Null
                } else {
                    return Err(JsonError::UnknownValueType);
                }
            }
            b'0'..=b'9' | b'-' => ValueType::Number,
            _ => return Err(JsonError::UnknownValueType),
        };
        Ok((value, vt, end_offset))
    }
}

/// Extracts the value at `keys` from `data` using default limits.
///
/// Matches `buger/jsonparser.Get`:
/// - For [`ValueType::String`], strips surrounding quotes and returns raw (not unescaped) bytes.
/// - Returns `(value_bytes, value_type, end_offset)`.
pub fn get<'a>(data: &'a [u8], keys: &[&str]) -> Result<(&'a [u8], ValueType, usize), JsonError> {
    get_with_limits(data, keys, Limits::default())
}

/// Extracts the value at `keys` from `data` with explicit [`Limits`].
pub fn get_with_limits<'a>(
    data: &'a [u8],
    keys: &[&str],
    limits: Limits,
) -> Result<(&'a [u8], ValueType, usize), JsonError> {
    if data.len() > limits.max_bytes {
        return Err(JsonError::InputLimitExceeded);
    }
    let mut offset = 0usize;
    if !keys.is_empty() {
        let Some(off) = search_keys(data, keys, limits, 0)? else {
            return Err(JsonError::KeyPathNotFound);
        };
        offset = off;
    }
    let Some(no) = next_token(&data[offset..]) else {
        return Err(JsonError::MalformedJson);
    };
    offset += no;
    let (mut value, data_type, end_offset) = get_type(data, offset, limits)?;
    if data_type == ValueType::String {
        value = &value[1..value.len() - 1];
    }
    Ok((value, data_type, end_offset))
}

/// Extracts and unescapes a string value at `keys`.
pub fn get_string(data: &[u8], keys: &[&str]) -> Result<String, JsonError> {
    let (v, t, _) = get(data, keys)?;
    if t != ValueType::String {
        return Err(JsonError::WrongType {
            expected: "string",
            raw: String::from_utf8_lossy(v).into_owned(),
        });
    }
    if !v.contains(&b'\\') {
        return Ok(String::from_utf8_lossy(v).into_owned());
    }
    parse_string(v)
}

/// Extracts and parses a `f64` number value at `keys`.
pub fn get_float(data: &[u8], keys: &[&str]) -> Result<f64, JsonError> {
    let (v, t, _) = get(data, keys)?;
    if t != ValueType::Number {
        return Err(JsonError::WrongType {
            expected: "number",
            raw: String::from_utf8_lossy(v).into_owned(),
        });
    }
    parse_float(v)
}

/// Extracts and parses an `i64` integer value at `keys`.
pub fn get_int(data: &[u8], keys: &[&str]) -> Result<i64, JsonError> {
    let (v, t, _) = get(data, keys)?;
    if t != ValueType::Number {
        return Err(JsonError::WrongType {
            expected: "number",
            raw: String::from_utf8_lossy(v).into_owned(),
        });
    }
    parse_int(v)
}

/// Extracts and parses a `bool` value at `keys`.
pub fn get_bool(data: &[u8], keys: &[&str]) -> Result<bool, JsonError> {
    let (v, t, _) = get(data, keys)?;
    if t != ValueType::Boolean {
        return Err(JsonError::WrongType {
            expected: "boolean",
            raw: String::from_utf8_lossy(v).into_owned(),
        });
    }
    parse_bool(v)
}

/// Parses a JSON boolean byte slice.
pub fn parse_bool(b: &[u8]) -> Result<bool, JsonError> {
    if b == b"true" {
        Ok(true)
    } else if b == b"false" {
        Ok(false)
    } else {
        Err(JsonError::MalformedValue)
    }
}

/// Unescapes a raw JSON string payload into a UTF-8 `String`.
pub fn parse_string(b: &[u8]) -> Result<String, JsonError> {
    let u = unescape(b).map_err(|_| JsonError::MalformedValue)?;
    Ok(String::from_utf8_lossy(&u).into_owned())
}

/// Parses a JSON number byte slice into `f64` matching `buger/jsonparser.ParseFloat`
/// (which delegates to Go `strconv.ParseFloat(s, 64)`).
pub fn parse_float(b: &[u8]) -> Result<f64, JsonError> {
    let s = std::str::from_utf8(b).map_err(|_| JsonError::MalformedValue)?;
    parse_go_float64(s).ok_or(JsonError::MalformedValue)
}

fn parse_go_float64(s: &str) -> Option<f64> {
    if s.is_empty() {
        return None;
    }
    // Special values accepted by Go strconv.ParseFloat (case-insensitive)
    if s.eq_ignore_ascii_case("nan") {
        return Some(f64::from_bits(0x7ff8_0000_0000_0001));
    }
    if s.eq_ignore_ascii_case("inf")
        || s.eq_ignore_ascii_case("+inf")
        || s.eq_ignore_ascii_case("infinity")
        || s.eq_ignore_ascii_case("+infinity")
    {
        return Some(f64::INFINITY);
    }
    if s.eq_ignore_ascii_case("-inf") || s.eq_ignore_ascii_case("-infinity") {
        return Some(f64::NEG_INFINITY);
    }
    let (neg, rest) = if let Some(r) = s.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (false, r)
    } else {
        (false, s)
    };
    // Hexadecimal floats: 0x...p...
    if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        let f = parse_go_hex_float(hex)?;
        return Some(if neg { -f } else { f });
    }
    // Decimal float with optional Go '_' separators
    let cleaned = if s.contains('_') {
        strip_go_underscores(s, false)?
    } else {
        s.to_string()
    };
    let f: f64 = cleaned.parse().ok()?;
    if f.is_infinite() || f.is_nan() {
        // Finite decimal input overflowed to Inf -> Go strconv.ParseFloat returns ErrRange
        return None;
    }
    Some(f)
}

fn strip_go_underscores(s: &str, hex: bool) -> Option<String> {
    let bytes = s.as_bytes();
    let is_digit = |b: u8| {
        if hex {
            b.is_ascii_hexdigit()
        } else {
            b.is_ascii_digit()
        }
    };
    let mut out = String::with_capacity(s.len());
    let mut in_exp = false;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'_' {
            let prev_ok = i > 0
                && (if in_exp {
                    bytes[i - 1].is_ascii_digit()
                } else {
                    is_digit(bytes[i - 1])
                });
            let next_ok = i + 1 < bytes.len()
                && (if in_exp {
                    bytes[i + 1].is_ascii_digit()
                } else {
                    is_digit(bytes[i + 1])
                });
            if !prev_ok || !next_ok {
                return None;
            }
            continue;
        }
        if (!hex && matches!(b, b'e' | b'E')) || (hex && matches!(b, b'p' | b'P')) {
            in_exp = true;
        }
        out.push(b as char);
    }
    Some(out)
}

fn parse_go_hex_float(hex: &str) -> Option<f64> {
    let cleaned = if hex.contains('_') {
        let with_prefix = if let Some(r) = hex.strip_prefix('_') {
            r
        } else {
            hex
        };
        strip_go_underscores(with_prefix, true)?
    } else {
        hex.to_string()
    };
    let p_idx = cleaned.find(['p', 'P'])?;
    let mant_str = &cleaned[..p_idx];
    let exp_str = &cleaned[p_idx + 1..];
    if exp_str.is_empty() {
        return None;
    }
    let mut exp: i64 = exp_str.parse().ok()?;
    let mut mant: u64 = 0;
    let mut seen_digit = false;
    let mut seen_dot = false;
    let mut trunc = false;
    for b in mant_str.bytes() {
        if b == b'.' {
            if seen_dot {
                return None;
            }
            seen_dot = true;
            continue;
        }
        let d = (b as char).to_digit(16)? as u64;
        seen_digit = true;
        if mant >> 60 == 0 {
            mant = (mant << 4) | d;
            if seen_dot {
                exp -= 4;
            }
        } else {
            if d != 0 {
                trunc = true;
            }
            if !seen_dot {
                exp += 4;
            }
        }
    }
    if !seen_digit {
        return None;
    }
    if mant == 0 {
        return Some(0.0);
    }
    if trunc {
        mant |= 1;
    }
    // Scale mant * 2^exp into f64
    let mut f = mant as f64;
    if exp > 1024 {
        return None;
    }
    if exp < -1200 {
        return Some(0.0);
    }
    while exp > 0 {
        let step = exp.min(512) as i32;
        f *= f64::from_bits(((1023 + step) as u64) << 52);
        exp -= i64::from(step);
    }
    while exp < 0 {
        let step = (-exp).min(512) as i32;
        f *= f64::from_bits(((1023 - step) as u64) << 52);
        exp += i64::from(step);
    }
    if f.is_infinite() {
        return None;
    }
    Some(f)
}

/// Parses a base-10 JSON integer byte slice into `i64` matching `buger/jsonparser.ParseInt`.
pub fn parse_int(bytes: &[u8]) -> Result<i64, JsonError> {
    if bytes.is_empty() {
        return Err(JsonError::MalformedValue);
    }
    let (neg, digits) = if bytes[0] == b'-' {
        (true, &bytes[1..])
    } else {
        (false, bytes)
    };
    let mut v: i64 = 0;
    let mut overflow = false;
    for &c in digits {
        if !c.is_ascii_digit() {
            return Err(JsonError::MalformedValue);
        }
        let d = (c - b'0') as i64;
        let b = v.wrapping_mul(10).wrapping_add(d);
        if b < v {
            overflow = true;
            break;
        }
        v = b;
    }
    if overflow {
        if neg && digits == b"9223372036854775808" {
            return Ok(i64::MIN);
        }
        return Err(JsonError::OverflowInteger);
    }
    if neg { Ok(-v) } else { Ok(v) }
}

fn same_tree(p1: &[&str], p2: &[String]) -> bool {
    let min_len = p1.len().min(p2.len());
    for i in 0..min_len {
        if p1[i] != p2[i] {
            return false;
        }
    }
    true
}

/// Iterates multiple key paths in a single pass, matching `buger/jsonparser.EachKey`.
///
/// Callback arguments: `(path_index, raw_value, value_type, error)`.
/// If a key appears outside an object, calls `cb(-1, &[], ValueType::Unknown, Some(JsonError::MalformedJson))`
/// and returns `-1`.
pub fn each_key<'a, F>(data: &'a [u8], paths: &[&[&str]], cb: F) -> isize
where
    F: FnMut(isize, &'a [u8], ValueType, Option<JsonError>),
{
    each_key_with_limits(data, paths, Limits::default(), cb)
}

/// Bounded variant of [`each_key`].
pub fn each_key_with_limits<'a, F>(
    data: &'a [u8],
    paths: &[&[&str]],
    limits: Limits,
    mut cb: F,
) -> isize
where
    F: FnMut(isize, &'a [u8], ValueType, Option<JsonError>),
{
    if data.len() > limits.max_bytes {
        cb(
            -1,
            &[],
            ValueType::Unknown,
            Some(JsonError::InputLimitExceeded),
        );
        return -1;
    }
    let mut path_flags = vec![false; paths.len()];
    let mut level: isize = 0;
    let mut paths_matched = 0usize;
    let mut i = 0usize;
    let ln = data.len();

    let max_path = paths.iter().map(|p| p.len()).max().unwrap_or(0);
    let mut paths_buf: Vec<String> = vec![String::new(); max_path];

    while i < ln {
        match data[i] {
            b'"' => {
                i += 1;
                let key_begin = i;
                let (str_end, key_escaped) = string_end(&data[i..]);
                let Some(str_end) = str_end else {
                    return -1;
                };
                i += str_end;
                let key_end = i - 1;

                let Some(value_offset) = next_token(&data[i..]) else {
                    return -1;
                };
                i += value_offset;

                if data[i] == b':' {
                    let mut matched_any = false;
                    let raw_key = &data[key_begin..key_end];
                    let key_unesc: Cow<'_, [u8]> = if !key_escaped {
                        Cow::Borrowed(raw_key)
                    } else {
                        match unescape(raw_key) {
                            Ok(u) => u,
                            Err(_) => return -1,
                        }
                    };

                    if (max_path as isize) >= level {
                        if level < 1 {
                            cb(-1, &[], ValueType::Unknown, Some(JsonError::MalformedJson));
                            return -1;
                        }
                        let lvl = level as usize;
                        paths_buf[lvl - 1] = String::from_utf8_lossy(&key_unesc).into_owned();
                        for (pi, p) in paths.iter().enumerate() {
                            if p.len() != lvl
                                || path_flags[pi]
                                || key_unesc.as_ref() != p[lvl - 1].as_bytes()
                                || !same_tree(p, &paths_buf[..lvl])
                            {
                                continue;
                            }
                            matched_any = true;
                            paths_matched += 1;
                            path_flags[pi] = true;

                            match get_with_limits(&data[i + 1..], &[], limits) {
                                Ok((v, dt, _)) => cb(pi as isize, v, dt, None),
                                Err(e) => {
                                    let dt = error_value_type(&e);
                                    cb(pi as isize, &[], dt, Some(e));
                                }
                            }
                            if paths_matched == paths.len() {
                                break;
                            }
                        }
                        if paths_matched == paths.len() && !paths.is_empty() {
                            return i as isize;
                        }
                    }

                    if !matched_any {
                        if let Some(token_offset) = next_token(&data[i + 1..]) {
                            i += token_offset;
                            if i < ln && data[i] == b'{' {
                                match block_end(&data[i..], b'{', b'}', limits.max_depth) {
                                    Ok(Some(skip)) => i += skip + 1,
                                    Ok(None) => return -1,
                                    Err(e) => {
                                        cb(-1, &[], ValueType::Unknown, Some(e));
                                        return -1;
                                    }
                                }
                            }
                        } else {
                            return -1;
                        }
                    }

                    if i < ln && matches!(data[i], b'{' | b'}' | b'[' | b'"') {
                        i -= 1;
                    }
                } else {
                    i -= 1;
                }
            }
            b'{' => {
                level += 1;
                if level > 0 && (level as usize) > limits.max_depth {
                    cb(
                        -1,
                        &[],
                        ValueType::Unknown,
                        Some(JsonError::DepthLimitExceeded),
                    );
                    return -1;
                }
            }
            b'}' => {
                level -= 1;
            }
            b'[' => {
                if level < 0 {
                    cb(-1, &[], ValueType::Unknown, Some(JsonError::MalformedJson));
                    return -1;
                }
                let lvl = level as usize;
                let mut arr_idx_flags = BTreeSet::new();
                let mut p_idx_flags = vec![false; paths.len()];

                for (pi, p) in paths.iter().enumerate() {
                    if p.len() < lvl + 1
                        || path_flags[pi]
                        || p[lvl].as_bytes().first() != Some(&b'[')
                        || !same_tree(p, &paths_buf[..lvl])
                    {
                        continue;
                    }
                    let seg_bytes = p[lvl].as_bytes();
                    if seg_bytes.len() >= 2 {
                        let a_idx = std::str::from_utf8(&seg_bytes[1..seg_bytes.len() - 1])
                            .ok()
                            .and_then(|s| s.parse::<isize>().ok())
                            .unwrap_or(0);
                        arr_idx_flags.insert(a_idx);
                        p_idx_flags[pi] = true;
                    }
                }

                if !arr_idx_flags.is_empty() {
                    level += 1;
                    let lvl1 = level as usize;
                    let mut cur_idx: isize = 0;
                    let mut depth_err: Option<JsonError> = None;
                    let arr_res = array_each_internal(
                        &data[i..],
                        &[],
                        limits,
                        lvl1,
                        &mut |value, _data_type, _offset, _err| {
                            if depth_err.is_some() {
                                return;
                            }
                            if arr_idx_flags.contains(&cur_idx) {
                                for (pi, p) in paths.iter().enumerate() {
                                    if p_idx_flags[pi] {
                                        let seg_bytes = p[lvl1 - 1].as_bytes();
                                        let a_idx = seg_bytes
                                            .get(1..seg_bytes.len().saturating_sub(1))
                                            .and_then(|b| std::str::from_utf8(b).ok())
                                            .and_then(|s| s.parse::<isize>().ok())
                                            .unwrap_or(0);
                                        if cur_idx == a_idx {
                                            match search_keys(value, &p[lvl1..], limits, lvl1) {
                                                Ok(of) => {
                                                    paths_matched += 1;
                                                    path_flags[pi] = true;
                                                    if let Some(off) = of {
                                                        match get_with_limits(
                                                            &value[off..],
                                                            &[],
                                                            limits,
                                                        ) {
                                                            Ok((v, dt, _)) => {
                                                                cb(pi as isize, v, dt, None)
                                                            }
                                                            Err(e) => {
                                                                let dt = error_value_type(&e);
                                                                cb(pi as isize, &[], dt, Some(e));
                                                            }
                                                        }
                                                    }
                                                }
                                                Err(e) => {
                                                    depth_err = Some(e);
                                                    return;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            cur_idx += 1;
                        },
                    );
                    if let Some(e) = depth_err {
                        cb(-1, &[], ValueType::Unknown, Some(e));
                        return -1;
                    }
                    if paths_matched == paths.len() && !paths.is_empty() {
                        return i as isize;
                    }
                    match arr_res {
                        Ok(arr_off) => {
                            if arr_off == 0 {
                                return -1;
                            }
                            i += arr_off - 1;
                        }
                        Err(_) => return -1,
                    }
                } else {
                    match block_end(&data[i..], b'[', b']', limits.max_depth) {
                        Ok(Some(skip)) => i += skip - 1,
                        Ok(None) => return -1,
                        Err(e) => {
                            cb(-1, &[], ValueType::Unknown, Some(e));
                            return -1;
                        }
                    }
                }
            }
            b']' => {
                level -= 1;
            }
            _ => {}
        }
        i += 1;
    }

    -1
}

fn error_value_type(e: &JsonError) -> ValueType {
    match e {
        JsonError::MalformedString => ValueType::String,
        JsonError::MalformedArray => ValueType::Array,
        JsonError::MalformedObject => ValueType::Object,
        JsonError::KeyPathNotFound | JsonError::MalformedJson => ValueType::NotExist,
        _ => ValueType::Unknown,
    }
}

/// Iterates elements of a JSON array at `keys`, matching `buger/jsonparser.ArrayEach`.
pub fn array_each<'a, F>(data: &'a [u8], keys: &[&str], mut cb: F) -> Result<usize, JsonError>
where
    F: FnMut(&'a [u8], ValueType, usize, Option<JsonError>),
{
    array_each_with_limits(data, keys, Limits::default(), &mut cb)
}

/// Bounded variant of [`array_each`].
pub fn array_each_with_limits<'a, F>(
    data: &'a [u8],
    keys: &[&str],
    limits: Limits,
    mut cb: F,
) -> Result<usize, JsonError>
where
    F: FnMut(&'a [u8], ValueType, usize, Option<JsonError>),
{
    if data.len() > limits.max_bytes {
        return Err(JsonError::InputLimitExceeded);
    }
    array_each_internal(data, keys, limits, 0, &mut cb)
}

fn array_each_internal<'a>(
    data: &'a [u8],
    keys: &[&str],
    limits: Limits,
    depth: usize,
    cb: &mut dyn FnMut(&'a [u8], ValueType, usize, Option<JsonError>),
) -> Result<usize, JsonError> {
    if data.is_empty() {
        return Err(JsonError::MalformedObject);
    }
    if depth > limits.max_depth {
        return Err(JsonError::DepthLimitExceeded);
    }
    let Some(nt) = next_token(data) else {
        return Err(JsonError::MalformedJson);
    };
    let mut offset = nt + 1;

    if !keys.is_empty() {
        let Some(off) = search_keys(data, keys, limits, depth)? else {
            return Err(JsonError::KeyPathNotFound);
        };
        offset = off;
        let Some(no) = next_token(&data[offset..]) else {
            return Err(JsonError::MalformedJson);
        };
        offset += no;
        if data[offset] != b'[' {
            return Err(JsonError::MalformedArray);
        }
        offset += 1;
    }

    let Some(no) = next_token(&data[offset..]) else {
        return Err(JsonError::MalformedJson);
    };
    offset += no;

    if data[offset] == b']' {
        return Ok(offset);
    }

    loop {
        let (v, t, o) = get_with_limits(&data[offset..], &[], limits)?;
        if o == 0 {
            break;
        }
        if t != ValueType::NotExist {
            let elem_off = (offset + o).saturating_sub(v.len());
            cb(v, t, elem_off, None);
        }
        offset += o;
        let Some(skip) = next_token(&data[offset..]) else {
            return Err(JsonError::MalformedArray);
        };
        offset += skip;
        if data[offset] == b']' {
            break;
        }
        if data[offset] != b',' {
            return Err(JsonError::MalformedArray);
        }
        offset += 1;
    }

    Ok(offset)
}

/// Iterates key-value pairs of a JSON object at `keys`, matching `buger/jsonparser.ObjectEach`.
///
/// Key order and duplicate keys are preserved exactly as they appear in the source bytes.
/// Trailing commas (`{"a":1,}`) and trailing bytes after `}` are tolerated identically to
/// `buger/jsonparser` v1.1.1.
pub fn object_each<'a, F, E>(data: &'a [u8], keys: &[&str], cb: F) -> Result<(), ObjectEachError<E>>
where
    F: FnMut(&[u8], &'a [u8], ValueType, usize) -> Result<(), E>,
{
    object_each_with_limits(data, keys, Limits::default(), cb)
}

/// Error returned by [`object_each`]: either a JSON scanning error or a callback error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ObjectEachError<E> {
    Json(JsonError),
    Callback(E),
}

impl<E: fmt::Display> fmt::Display for ObjectEachError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(e) => e.fmt(f),
            Self::Callback(e) => e.fmt(f),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for ObjectEachError<E> {}

/// Bounded variant of [`object_each`].
pub fn object_each_with_limits<'a, F, E>(
    data: &'a [u8],
    keys: &[&str],
    limits: Limits,
    mut cb: F,
) -> Result<(), ObjectEachError<E>>
where
    F: FnMut(&[u8], &'a [u8], ValueType, usize) -> Result<(), E>,
{
    if data.len() > limits.max_bytes {
        return Err(ObjectEachError::Json(JsonError::InputLimitExceeded));
    }
    let mut offset = 0usize;
    if !keys.is_empty() {
        let off = search_keys(data, keys, limits, 0)
            .map_err(ObjectEachError::Json)?
            .ok_or(ObjectEachError::Json(JsonError::KeyPathNotFound))?;
        offset = off;
    }

    let Some(off) = next_token(&data[offset..]) else {
        return Err(ObjectEachError::Json(JsonError::MalformedObject));
    };
    offset += off;
    if data[offset] != b'{' {
        return Err(ObjectEachError::Json(JsonError::MalformedObject));
    }
    offset += 1;

    let Some(off) = next_token(&data[offset..]) else {
        return Err(ObjectEachError::Json(JsonError::MalformedJson));
    };
    offset += off;
    if data[offset] == b'}' {
        return Ok(());
    }

    while offset < data.len() {
        match data[offset] {
            b'"' => offset += 1,
            b'}' => return Ok(()),
            _ => return Err(ObjectEachError::Json(JsonError::MalformedObject)),
        }

        let (off, key_escaped) = string_end(&data[offset..]);
        let Some(off) = off else {
            return Err(ObjectEachError::Json(JsonError::MalformedJson));
        };
        let raw_key = &data[offset..offset + off - 1];
        offset += off;

        let key: Cow<'_, [u8]> = if key_escaped {
            unescape(raw_key)
                .map_err(|_| ObjectEachError::Json(JsonError::MalformedStringEscape))?
        } else {
            Cow::Borrowed(raw_key)
        };

        let Some(off) = next_token(&data[offset..]) else {
            return Err(ObjectEachError::Json(JsonError::MalformedJson));
        };
        offset += off;
        if data[offset] != b':' {
            return Err(ObjectEachError::Json(JsonError::MalformedJson));
        }
        offset += 1;

        let (value, value_type, off) =
            get_with_limits(&data[offset..], &[], limits).map_err(ObjectEachError::Json)?;
        cb(&key, value, value_type, offset + off).map_err(ObjectEachError::Callback)?;
        offset += off;

        let Some(off) = next_token(&data[offset..]) else {
            // Exact buger/jsonparser v1.1.1 behavior (parser.go line 1136):
            return Err(ObjectEachError::Json(JsonError::MalformedArray));
        };
        offset += off;
        match data[offset] {
            b'}' => return Ok(()),
            b',' => offset += 1,
            _ => return Err(ObjectEachError::Json(JsonError::MalformedObject)),
        }

        let Some(off) = next_token(&data[offset..]) else {
            // Exact buger/jsonparser v1.1.1 behavior (parser.go line 1151):
            return Err(ObjectEachError::Json(JsonError::MalformedArray));
        };
        offset += off;
    }

    Err(ObjectEachError::Json(JsonError::MalformedObject))
}

/// Converts a raw extracted JSON value into its LogQL string representation:
/// - `String`: unescaped UTF-8 string (or `""` if escape sequence is malformed).
/// - `Null` | `NotExist` | `Unknown`: `""`.
/// - `Number` | `Boolean` | `Object` | `Array`: verbatim raw bytes as UTF-8.
pub fn stringify_value(raw: &[u8], value_type: ValueType) -> String {
    match value_type {
        ValueType::String => match unescape(raw) {
            Ok(u) => String::from_utf8_lossy(&u).into_owned(),
            Err(_) => String::new(),
        },
        ValueType::Null | ValueType::NotExist | ValueType::Unknown => String::new(),
        ValueType::Number | ValueType::Boolean | ValueType::Object | ValueType::Array => {
            String::from_utf8_lossy(raw).into_owned()
        }
    }
}
