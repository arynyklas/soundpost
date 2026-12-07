// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! JSON string unescaping matching `buger/jsonparser` v1.1.1 semantics.

use std::borrow::Cow;

use crate::JsonError;

const SUPPLEMENTAL_PLANES_OFFSET: u32 = 0x10000;
const HIGH_SURROGATE_OFFSET: u32 = 0xD800;
const LOW_SURROGATE_OFFSET: u32 = 0xDC00;
const SURROGATE_END: u32 = 0xDFFF;
const BMP_END: u32 = 0xFFFF;

#[inline]
fn hex_to_u32(c: u8) -> Option<u32> {
    match c {
        b'0'..=b'9' => Some((c - b'0') as u32),
        b'A'..=b'F' => Some((c - b'A' + 10) as u32),
        b'a'..=b'f' => Some((c - b'a' + 10) as u32),
        _ => None,
    }
}

#[inline]
fn decode_single_unicode_escape(input: &[u8]) -> Option<u32> {
    if input.len() < 6 {
        return None;
    }
    let h1 = hex_to_u32(input[2])?;
    let h2 = hex_to_u32(input[3])?;
    let h3 = hex_to_u32(input[4])?;
    let h4 = hex_to_u32(input[5])?;
    Some((h1 << 12) | (h2 << 8) | (h3 << 4) | h4)
}

#[inline]
fn is_surrogate(r: u32) -> bool {
    (HIGH_SURROGATE_OFFSET..=SURROGATE_END).contains(&r)
}

fn decode_unicode_escape(input: &[u8]) -> Option<(char, usize)> {
    let r = decode_single_unicode_escape(input)?;
    if r <= BMP_END && !is_surrogate(r) {
        let ch = char::from_u32(r).unwrap_or('\u{FFFD}');
        return Some((ch, 6));
    }
    // Surrogate pair: match buger/jsonparser v1.1.1 escape.go line 69, which calls
    // decodeSingleUnicodeEscape(in[6:]) directly without inspecting bytes 6..8.
    if input.len() < 12 {
        return None;
    }
    let r2 = decode_single_unicode_escape(&input[6..])?;
    if r2 < LOW_SURROGATE_OFFSET {
        return None;
    }
    let combined = SUPPLEMENTAL_PLANES_OFFSET
        .wrapping_add((r.wrapping_sub(HIGH_SURROGATE_OFFSET)) << 10)
        .wrapping_add(r2.wrapping_sub(LOW_SURROGATE_OFFSET));
    // Go's utf8.EncodeRune writes U+FFFD for out-of-range code points (> 0x10FFFF or surrogates).
    let ch = char::from_u32(combined).unwrap_or('\u{FFFD}');
    Some((ch, 12))
}

/// Unescapes a JSON string payload (without surrounding double quotes) into UTF-8 bytes.
///
/// Matches `buger/jsonparser` v1.1.1 `Unescape`:
/// - Returns borrowed slice with zero allocation when no backslash is present.
/// - Handles `\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t`, and `\uXXXX` including UTF-16 surrogate pairs.
/// - Returns [`JsonError::MalformedStringEscape`] on invalid escape sequences.
pub fn unescape(input: &[u8]) -> Result<Cow<'_, [u8]>, JsonError> {
    let Some(first_bs) = input.iter().position(|&b| b == b'\\') else {
        return Ok(Cow::Borrowed(input));
    };

    let mut out = Vec::with_capacity(input.len());
    out.extend_from_slice(&input[..first_bs]);
    let mut rest = &input[first_bs..];

    while !rest.is_empty() {
        if rest.len() < 2 || rest[0] != b'\\' {
            return Err(JsonError::MalformedStringEscape);
        }
        let consumed = match rest[1] {
            b'"' => {
                out.push(b'"');
                2
            }
            b'\\' => {
                out.push(b'\\');
                2
            }
            b'/' => {
                out.push(b'/');
                2
            }
            b'b' => {
                out.push(0x08);
                2
            }
            b'f' => {
                out.push(0x0C);
                2
            }
            b'n' => {
                out.push(b'\n');
                2
            }
            b'r' => {
                out.push(b'\r');
                2
            }
            b't' => {
                out.push(b'\t');
                2
            }
            b'u' => {
                let Some((ch, in_len)) = decode_unicode_escape(rest) else {
                    return Err(JsonError::MalformedStringEscape);
                };
                let mut buf = [0u8; 4];
                let encoded = ch.encode_utf8(&mut buf);
                out.extend_from_slice(encoded.as_bytes());
                in_len
            }
            _ => return Err(JsonError::MalformedStringEscape),
        };

        rest = &rest[consumed..];
        if let Some(next_bs) = rest.iter().position(|&b| b == b'\\') {
            out.extend_from_slice(&rest[..next_bs]);
            rest = &rest[next_bs..];
        } else {
            out.extend_from_slice(rest);
            break;
        }
    }

    Ok(Cow::Owned(out))
}
