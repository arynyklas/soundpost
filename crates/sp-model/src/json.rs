//! Strict JSON and the canonical bytes of the batch hash, as `docs/protocol/ingestion-v1.md` ("Canonical bytes and the
//! batch hash") defines them. The rule is the SDKs' own canonical form, because the SDKs hash the bytes they send
//! (controller rulings R-4 and R-12): members sorted by the bytes of their unescaped keys, no whitespace, integers
//! minimal, and strings with the escapes the protocol lists (U+2028 and U+2029 escaped, everything else raw).
//!
//! The whole document is checked before any output exists: [`validate`] reads it to the end, refusing a duplicate key at
//! the key (before its value is read), invalid UTF-8, a lone surrogate escape, nesting beyond `MAX_DEPTH` and malformed
//! numbers. A well-formed number is never refused here, whatever its size or form: whether a declared field may hold
//! it is the typed layer's decision, and in a part the protocol does not type (an unknown extension) it is rendered
//! exactly as received. Only then does [`canonicalize`] write bytes.

use std::collections::BTreeMap;

use crate::fault::{Cause, Fault, InvalidReason};
use crate::sha256::sha256;

/// The most arrays and objects open at once.
const MAX_DEPTH: usize = 64;

fn invalid(reason: InvalidReason) -> Fault {
    Fault::from(Cause::Invalid(reason))
}

/// `Ok` when `raw` is exactly one strict JSON value; the same refusals as [`canonicalize`], without its output.
pub fn validate(raw: &[u8]) -> Result<(), Fault> {
    parse(raw, None)
}

/// The canonical bytes of the JSON value `raw`. Equal values give identical bytes whatever the spacing or member order
/// of the input; a document that is not strict JSON is refused whole.
pub fn canonicalize(raw: &[u8]) -> Result<Vec<u8>, Fault> {
    parse(raw, None)?;
    let mut out = Vec::with_capacity(raw.len());
    parse(raw, Some(&mut out))?;
    Ok(out)
}

/// SHA-256 of a hash input document, as the clients compute it: see [`hash_canonical`].
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct BatchHash([u8; 32]);

impl BatchHash {
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// A hash read back from storage or off the wire. A hash is **made** only by [`hash_canonical`], from the received
    /// document (ruling R-12); this reads the 32 bytes of one that was already made.
    pub const fn from_stored(bytes: [u8; 32]) -> BatchHash {
        BatchHash(bytes)
    }
}

impl core::fmt::Display for BatchHash {
    /// The 64 lowercase hex digits of the receipt `hash` and of `original_hash`.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for byte in &self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl core::fmt::Debug for BatchHash {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "BatchHash({self})")
    }
}

/// The batch hash (controller ruling R-12): SHA-256 of the canonical rendering of `received`, the JSON document exactly
/// as the server received it, as parsed and before any semantic normalization (defaults such as `complete: false`,
/// field reordering by type, unit conversion, dropping unknown extensions). The SDKs hash the bytes they send, so
/// normalization runs after this function and never changes its result; there is no function that hashes a normalized
/// batch. A document that is not strict JSON has no hash.
pub fn hash_canonical(received: &[u8]) -> Result<BatchHash, Fault> {
    Ok(BatchHash(sha256(&canonicalize(received)?)))
}

fn parse(raw: &[u8], out: Option<&mut Vec<u8>>) -> Result<(), Fault> {
    let text = core::str::from_utf8(raw).map_err(|_| invalid(InvalidReason::Utf8))?;
    let mut parser = Parser {
        text,
        bytes: raw,
        at: 0,
    };
    parser.skip_space();
    parser.value(0, out)?;
    parser.skip_space();
    if parser.at != raw.len() {
        return Err(invalid(InvalidReason::Json));
    }
    Ok(())
}

struct Parser<'a> {
    text: &'a str,
    bytes: &'a [u8],
    at: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn skip_space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.at += 1;
        }
    }

    /// One value; `depth` is the number of containers open around it. With `out`, writes its canonical form.
    fn value(&mut self, depth: usize, mut out: Option<&mut Vec<u8>>) -> Result<(), Fault> {
        match self.peek() {
            Some(b'{') => self.object(depth + 1, out),
            Some(b'[') => self.array(depth + 1, out),
            Some(b'"') => {
                let decoded = self.string()?;
                if let Some(o) = out.as_deref_mut() {
                    write_string(o, &decoded);
                }
                Ok(())
            }
            Some(b't') => self.literal(b"true", out),
            Some(b'f') => self.literal(b"false", out),
            Some(b'n') => self.literal(b"null", out),
            Some(b'-' | b'0'..=b'9') => self.number(out),
            _ => Err(invalid(InvalidReason::Json)),
        }
    }

    fn literal(&mut self, word: &[u8], out: Option<&mut Vec<u8>>) -> Result<(), Fault> {
        if !self.bytes[self.at..].starts_with(word) {
            return Err(invalid(InvalidReason::Json));
        }
        self.at += word.len();
        if let Some(o) = out {
            o.extend_from_slice(word);
        }
        Ok(())
    }

    fn array(&mut self, depth: usize, mut out: Option<&mut Vec<u8>>) -> Result<(), Fault> {
        if depth > MAX_DEPTH {
            return Err(invalid(InvalidReason::Depth));
        }
        self.at += 1; // [
        if let Some(o) = out.as_deref_mut() {
            o.push(b'[');
        }
        self.skip_space();
        if self.peek() == Some(b']') {
            self.at += 1;
            if let Some(o) = out {
                o.push(b']');
            }
            return Ok(());
        }
        loop {
            self.skip_space();
            self.value(depth, out.as_deref_mut())?;
            self.skip_space();
            match self.peek() {
                Some(b',') => {
                    self.at += 1;
                    if let Some(o) = out.as_deref_mut() {
                        o.push(b',');
                    }
                }
                Some(b']') => {
                    self.at += 1;
                    if let Some(o) = out {
                        o.push(b']');
                    }
                    return Ok(());
                }
                _ => return Err(invalid(InvalidReason::Json)),
            }
        }
    }

    fn object(&mut self, depth: usize, mut out: Option<&mut Vec<u8>>) -> Result<(), Fault> {
        if depth > MAX_DEPTH {
            return Err(invalid(InvalidReason::Depth));
        }
        self.at += 1; // {
        self.skip_space();
        if self.peek() == Some(b'}') {
            self.at += 1;
            if let Some(o) = out {
                o.extend_from_slice(b"{}");
            }
            return Ok(());
        }
        // Where each member's canonical text sits in `out`, relative to the first member, by unescaped key: the map is
        // the duplicate check and, in order, the canonical member order (strings compare by their UTF-8 bytes).
        let base = out.as_deref().map_or(0, Vec::len) + 1;
        if let Some(o) = out.as_deref_mut() {
            o.push(b'{');
        }
        let mut members: BTreeMap<String, (usize, usize)> = BTreeMap::new();
        let mut appearance = 0usize;
        loop {
            self.skip_space();
            if self.peek() != Some(b'"') {
                return Err(invalid(InvalidReason::Json));
            }
            let key = self.string()?;
            // the duplicate is refused here, at its key, before its value is read
            if members.contains_key(&key) {
                return Err(invalid(InvalidReason::DuplicateKey));
            }
            self.skip_space();
            if self.peek() != Some(b':') {
                return Err(invalid(InvalidReason::Json));
            }
            self.at += 1;
            self.skip_space();
            let mut range = (0, 0);
            if let Some(o) = out.as_deref_mut() {
                if appearance > 0 {
                    o.push(b',');
                }
                range.0 = o.len() - base;
                write_string(o, &key);
                o.push(b':');
            }
            self.value(depth, out.as_deref_mut())?;
            if let Some(o) = out.as_deref() {
                range.1 = o.len() - base;
            }
            members.insert(key, range);
            appearance += 1;
            self.skip_space();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b'}') => {
                    self.at += 1;
                    break;
                }
                _ => return Err(invalid(InvalidReason::Json)),
            }
        }
        if let Some(o) = out {
            // members written in key order already: the text is canonical; otherwise write them again in key order
            let in_order = members.values().map(|&(start, _)| start).is_sorted();
            if !in_order {
                let written = o.split_off(base);
                for (n, (start, end)) in members.values().enumerate() {
                    if n > 0 {
                        o.push(b',');
                    }
                    o.extend_from_slice(&written[*start..*end]);
                }
            }
            o.push(b'}');
        }
        Ok(())
    }

    /// A string token, unescaped. Raw control characters, unknown escapes and lone surrogate escapes are refused.
    fn string(&mut self) -> Result<String, Fault> {
        self.at += 1; // opening quote
        let mut s = String::new();
        loop {
            let start = self.at;
            while let Some(c) = self.peek() {
                if c == b'"' || c == b'\\' || c < 0x20 {
                    break;
                }
                self.at += 1;
            }
            // the stop bytes are ASCII, so `start..at` is on character boundaries of a valid UTF-8 text
            s.push_str(&self.text[start..self.at]);
            match self.peek() {
                Some(b'"') => {
                    self.at += 1;
                    return Ok(s);
                }
                Some(b'\\') => {
                    self.at += 1;
                    s.push(self.escape()?);
                }
                _ => return Err(invalid(InvalidReason::Json)),
            }
        }
    }

    /// The character of the escape after a backslash.
    fn escape(&mut self) -> Result<char, Fault> {
        let c = self.peek().ok_or_else(|| invalid(InvalidReason::Json))?;
        self.at += 1;
        Ok(match c {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let first = self.hex4()?;
                match first {
                    0xd800..=0xdbff => {
                        // a high surrogate must be followed by an escaped low one
                        if self.bytes[self.at..].starts_with(b"\\u") {
                            self.at += 2;
                            let second = self.hex4()?;
                            if !(0xdc00..=0xdfff).contains(&second) {
                                return Err(invalid(InvalidReason::Surrogate));
                            }
                            let code = 0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00);
                            char::from_u32(code).ok_or_else(|| invalid(InvalidReason::Surrogate))?
                        } else {
                            return Err(invalid(InvalidReason::Surrogate));
                        }
                    }
                    0xdc00..=0xdfff => return Err(invalid(InvalidReason::Surrogate)),
                    _ => char::from_u32(first).ok_or_else(|| invalid(InvalidReason::Json))?,
                }
            }
            _ => return Err(invalid(InvalidReason::Json)),
        })
    }

    fn hex4(&mut self) -> Result<u32, Fault> {
        let digits = self
            .bytes
            .get(self.at..self.at + 4)
            .ok_or_else(|| invalid(InvalidReason::Json))?;
        let mut n = 0u32;
        for &d in digits {
            let v = match d {
                b'0'..=b'9' => d - b'0',
                b'a'..=b'f' => d - b'a' + 10,
                b'A'..=b'F' => d - b'A' + 10,
                _ => return Err(invalid(InvalidReason::Json)),
            };
            n = (n << 4) | u32::from(v);
        }
        self.at += 4;
        Ok(n)
    }

    /// An integer token is written as its decimal text (`-0` is `0`), whatever its size; a number with a fraction or
    /// an exponent is written as it was received. No magnitude is checked: typed fields are ranged by the typed layer.
    fn number(&mut self, out: Option<&mut Vec<u8>>) -> Result<(), Fault> {
        let start = self.at;
        let negative = self.peek() == Some(b'-');
        if negative {
            self.at += 1;
        }
        let digits_at = self.at;
        match self.peek() {
            Some(b'0') => self.at += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.at += 1;
                }
            }
            _ => return Err(invalid(InvalidReason::Json)),
        }
        let digits_end = self.at;
        let mut integral = true;
        if self.peek() == Some(b'.') {
            integral = false;
            self.at += 1;
            self.digits()?;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            integral = false;
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            self.digits()?;
        }
        if !integral {
            if let Some(o) = out {
                o.extend_from_slice(&self.text.as_bytes()[start..self.at]);
            }
            return Ok(());
        }
        // no leading zeros: a digit after a lone `0` ends the number and is refused by the caller as unexpected input.
        // There is no magnitude bound: whether a declared field fits its integer type is the typed layer's rule, and a
        // token in a part the protocol does not type is preserved whatever its size, like `1.0`.
        let digits = &self.text[digits_at..digits_end];
        if let Some(o) = out {
            if negative && digits != "0" {
                o.push(b'-');
            }
            o.extend_from_slice(digits.as_bytes());
        }
        Ok(())
    }

    /// One or more digits.
    fn digits(&mut self) -> Result<(), Fault> {
        let from = self.at;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        if self.at == from {
            Err(invalid(InvalidReason::Json))
        } else {
            Ok(())
        }
    }
}

/// A string between quotes with exactly the escapes of the protocol rule.
pub(crate) fn write_string(out: &mut Vec<u8>, s: &str) {
    out.push(b'"');
    for c in s.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\u{2028}' => out.extend_from_slice(b"\\u2028"),
            '\u{2029}' => out.extend_from_slice(b"\\u2029"),
            c if u32::from(c) < 0x20 => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                let n = u32::from(c);
                out.extend_from_slice(b"\\u00");
                out.push(HEX[(n >> 4) as usize]);
                out.push(HEX[(n & 0xf) as usize]);
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}
