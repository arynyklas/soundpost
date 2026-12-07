// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Strict bounded JSON decoder matching Go `encoding/json.Unmarshal` into `any`
//! (used by `sp-gotemplate`'s `fromJson` with zero external dependencies).

use std::collections::BTreeMap;

use crate::JsonError;

/// Decoded JSON value matching Go `encoding/json` untyped decoding (`any`).
#[derive(Clone, Debug, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

/// Decodes a complete JSON document into a [`JsonValue`] with strict RFC 8259 / Go `encoding/json`
/// validation and bounded nesting depth.
pub fn parse_json_value(data: &[u8], max_depth: usize) -> Result<JsonValue, JsonError> {
    let mut dec = Decoder {
        data,
        pos: 0,
        max_depth,
    };
    dec.skip_ws();
    let val = dec.parse_value(0)?;
    dec.skip_ws();
    if dec.pos != dec.data.len() {
        return Err(JsonError::MalformedJson);
    }
    Ok(val)
}

struct Decoder<'a> {
    data: &'a [u8],
    pos: usize,
    max_depth: usize,
}

impl<'a> Decoder<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.data.len() {
            match self.data[self.pos] {
                b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        self.skip_ws();
        let b = self.peek().ok_or(JsonError::MalformedJson)?;
        match b {
            b'{' => self.parse_object(depth),
            b'[' => self.parse_array(depth),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self.expect_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.expect_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.expect_literal(b"null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number().map(JsonValue::Number),
            _ => Err(JsonError::MalformedJson),
        }
    }

    fn expect_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, JsonError> {
        if self.data[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(JsonError::MalformedJson)
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth >= self.max_depth {
            return Err(JsonError::DepthLimitExceeded);
        }
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(JsonError::MalformedObject);
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(JsonError::MalformedObject);
            }
            self.pos += 1;
            let val = self.parse_value(depth + 1)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => return Err(JsonError::MalformedObject),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth >= self.max_depth {
            return Err(JsonError::DepthLimitExceeded);
        }
        self.pos += 1; // '['
        self.skip_ws();
        let mut arr = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(arr));
        }
        loop {
            let val = self.parse_value(depth + 1)?;
            arr.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(arr));
                }
                _ => return Err(JsonError::MalformedArray),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, JsonError> {
        self.pos += 1; // opening '"'
        let mut out = String::new();
        while self.pos < self.data.len() {
            let b = self.data[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err(JsonError::MalformedString);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self.data.get(self.pos).ok_or(JsonError::MalformedString)?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.read_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            // High surrogate: Go encoding/json replaces unpaired surrogates with U+FFFD.
                            if self.pos + 6 <= self.data.len()
                                && self.data[self.pos] == b'\\'
                                && self.data[self.pos + 1] == b'u'
                            {
                                let saved = self.pos;
                                self.pos += 2;
                                if let Ok(low) = self.read_hex4()
                                    && (0xDC00..=0xDFFF).contains(&low)
                                {
                                    let cp = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                                    out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                                    continue;
                                }
                                self.pos = saved;
                            }
                            out.push('\u{FFFD}');
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            out.push('\u{FFFD}');
                        } else {
                            out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                        }
                    }
                    _ => return Err(JsonError::MalformedStringEscape),
                }
            } else if b < 0x80 {
                out.push(b as char);
                self.pos += 1;
            } else {
                // Decode UTF-8 rune, replacing invalid UTF-8 sequences with U+FFFD like Go encoding/json.
                let rest = &self.data[self.pos..];
                match std::str::from_utf8(rest) {
                    Ok(s) => {
                        let ch = s.chars().next().ok_or(JsonError::MalformedString)?;
                        out.push(ch);
                        self.pos += ch.len_utf8();
                    }
                    Err(e) => {
                        let valid = e.valid_up_to();
                        if valid > 0 {
                            let s = std::str::from_utf8(&rest[..valid])
                                .map_err(|_| JsonError::MalformedString)?;
                            let ch = s.chars().next().ok_or(JsonError::MalformedString)?;
                            out.push(ch);
                            self.pos += ch.len_utf8();
                        } else {
                            out.push('\u{FFFD}');
                            self.pos += e.error_len().unwrap_or(1);
                        }
                    }
                }
            }
        }
        Err(JsonError::MalformedString)
    }

    fn read_hex4(&mut self) -> Result<u32, JsonError> {
        if self.pos + 4 > self.data.len() {
            return Err(JsonError::MalformedStringEscape);
        }
        let mut v = 0u32;
        for i in 0..4 {
            let d = match self.data[self.pos + i] {
                b'0'..=b'9' => (self.data[self.pos + i] - b'0') as u32,
                b'a'..=b'f' => (self.data[self.pos + i] - b'a' + 10) as u32,
                b'A'..=b'F' => (self.data[self.pos + i] - b'A' + 10) as u32,
                _ => return Err(JsonError::MalformedStringEscape),
            };
            v = (v << 4) | d;
        }
        self.pos += 4;
        Ok(v)
    }

    fn parse_number(&mut self) -> Result<f64, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(JsonError::MalformedValue),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::MalformedValue);
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::MalformedValue);
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let s = std::str::from_utf8(&self.data[start..self.pos])
            .map_err(|_| JsonError::MalformedValue)?;
        let f: f64 = s.parse().map_err(|_| JsonError::MalformedValue)?;
        if !f.is_finite() {
            return Err(JsonError::MalformedValue);
        }
        Ok(f)
    }
}
