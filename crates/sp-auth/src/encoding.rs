// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Pure sans-IO encoding helpers: unpadded base64url, unpadded RFC 4648 base32, lowercase hex,
//! and query percent-encoding.

use subtle::ConstantTimeEq;

const B64URL_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const B32_TABLE: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const HEX_TABLE: &[u8; 16] = b"0123456789abcdef";

/// Encodes `input` as unpadded base64url (RFC 4648 §5).
pub(crate) fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(B64URL_TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64URL_TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(B64URL_TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(B64URL_TABLE[(n & 0x3f) as usize] as char);
    }
    match rem {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(B64URL_TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(B64URL_TABLE[((n >> 12) & 0x3f) as usize] as char);
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(B64URL_TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(B64URL_TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(B64URL_TABLE[((n >> 6) & 0x3f) as usize] as char);
        }
        _ => {}
    }
    out
}

fn b64url_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Decodes strict unpadded base64url (rejects padding, whitespace, and non-canonical trailing bits).
pub(crate) fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3 + 2);
    let (chunks, rem) = bytes.as_chunks::<4>();
    for chunk in chunks {
        let a = u32::from(b64url_val(chunk[0])?);
        let b = u32::from(b64url_val(chunk[1])?);
        let c = u32::from(b64url_val(chunk[2])?);
        let d = u32::from(b64url_val(chunk[3])?);
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
    }
    match rem {
        [] => {}
        [c0, c1] => {
            let a = u32::from(b64url_val(*c0)?);
            let b = u32::from(b64url_val(*c1)?);
            if (b & 0x0f) != 0 {
                return None;
            }
            let n = (a << 18) | (b << 12);
            out.push(((n >> 16) & 0xff) as u8);
        }
        [c0, c1, c2] => {
            let a = u32::from(b64url_val(*c0)?);
            let b = u32::from(b64url_val(*c1)?);
            let c = u32::from(b64url_val(*c2)?);
            if (c & 0x03) != 0 {
                return None;
            }
            let n = (a << 18) | (b << 12) | (c << 6);
            out.push(((n >> 16) & 0xff) as u8);
            out.push(((n >> 8) & 0xff) as u8);
        }
        _ => return None,
    }
    Some(out)
}

/// Encodes `input` as unpadded RFC 4648 uppercase base32.
pub(crate) fn base32_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 8).div_ceil(5));
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for &byte in input {
        buf = (buf << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32_TABLE[((buf >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32_TABLE[((buf << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

/// Decodes unpadded RFC 4648 base32 (case-insensitive ASCII letters, rejects non-canonical trailing bits).
pub(crate) fn base32_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::with_capacity((bytes.len() * 5) / 8);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for &b in bytes {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a',
            b'2'..=b'7' => b - b'2' + 26,
            _ => return None,
        };
        buf = (buf << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    if bits >= 5 {
        return None;
    }
    if bits > 0 && (buf & ((1u32 << bits) - 1)) != 0 {
        return None;
    }
    Some(out)
}

/// Encodes bytes as lowercase hexadecimal.
pub(crate) fn hex_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for &b in input {
        out.push(HEX_TABLE[(b >> 4) as usize] as char);
        out.push(HEX_TABLE[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes a lowercase or uppercase hex string of exact byte length.
pub(crate) fn hex_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Constant-time equality over arbitrary byte slices (returns false immediately only on length mismatch).
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Percent-encodes a query component per RFC 3986 unreserved characters.
pub(crate) fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(char::from(b"0123456789ABCDEF"[(b >> 4) as usize]));
            out.push(char::from(b"0123456789ABCDEF"[(b & 0x0f) as usize]));
        }
    }
    out
}

/// Validates a standard ASCII DNS hostname (no leading/trailing hyphen per label, 1..=63 per label,
/// max 253 bytes, at least one label). Does not accept trailing dots; callers should strip a single
/// optional root dot before calling if desired.
pub(crate) fn is_valid_dns_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    for label in host.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return false;
        }
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return false;
        }
    }
    true
}

/// Checks whether `origin` is an exact `https://host[:port]` origin (no wildcard, userinfo, path, query, or fragment).
pub(crate) fn is_exact_https_origin(origin: &str) -> bool {
    let Some(rest) = origin.strip_prefix("https://") else {
        return false;
    };
    if rest.is_empty()
        || rest.contains(['/', '?', '#', '@', '*', '\\', '%'])
        || rest.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return false;
    }
    let Some((host, _)) = parse_host_port(rest) else {
        return false;
    };
    if rest.starts_with('[') {
        true
    } else {
        host.parse::<core::net::Ipv4Addr>().is_ok() || is_valid_dns_hostname(host)
    }
}

/// Parses `host` or `host:port` (including bracketed IPv6 `[::1]:443`), returning `(host, optional_port)`.
///
/// Rejects stray brackets, IPv6 zone identifiers (`%`), non-IPv6 bracketed literals, whitespace,
/// control characters, and port `0` or leading-zero ports.
pub(crate) fn parse_host_port(authority: &str) -> Option<(&str, Option<u16>)> {
    if authority.is_empty() || authority.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return None;
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open.find(']')?;
        let host = &after_open[..close];
        if host.is_empty() || host.contains('%') || host.parse::<core::net::Ipv6Addr>().is_err() {
            return None;
        }
        let tail = &after_open[close + 1..];
        if tail.is_empty() {
            return Some((host, None));
        }
        let port_str = tail.strip_prefix(':')?;
        let port = parse_strict_port(port_str)?;
        return Some((host, Some(port)));
    }
    if authority.contains(['[', ']']) {
        return None;
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return None;
        }
        let port = parse_strict_port(port_str)?;
        return Some((host, Some(port)));
    }
    Some((authority, None))
}

fn parse_strict_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if port_str.len() > 1 && port_str.starts_with('0') {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    if port == 0 {
        return None;
    }
    Some(port)
}
