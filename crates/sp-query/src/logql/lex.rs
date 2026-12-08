// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Demand-driven LogQL 3.5.2 lexer (`D8-2`, `D8-4`, `R00-3`).

use sp_goregex::{Edition, is_digit, is_letter, to_lower};

use crate::logql::ast::language_error_code;
use crate::logql::filters::parse_byte_quantity;
use crate::logql::parse::{parse_query_duration, parse_range_duration};
use crate::logql::typecheck::{is_aggregate_name, is_range_name};
use crate::syntax::{LanguageError, SourceRange};

#[derive(Clone, Debug, Default)]
pub(crate) struct Token {
    pub kind: String,
    pub text: String,
    pub value: String,
    pub span: SourceRange,
    pub dur: i64,
}

const ALWAYS_KEYWORDS: &[&str] = &[
    "or",
    "and",
    "unless",
    "by",
    "without",
    "bool",
    "on",
    "ignoring",
    "group_left",
    "group_right",
    "offset",
    "json",
    "logfmt",
    "regexp",
    "pattern",
    "unpack",
    "decolorize",
    "line_format",
    "label_format",
    "unwrap",
    "drop",
    "keep",
    "of",
    "variants",
];

fn is_always_keyword(w: &str) -> bool {
    ALWAYS_KEYWORDS.contains(&w)
}

fn is_function_word(w: &str) -> bool {
    is_aggregate_name(w)
        || is_range_name(w)
        || matches!(
            w,
            "vector" | "label_replace" | "ip" | "bytes" | "duration" | "duration_seconds"
        )
}

pub(crate) struct Lexer<'a> {
    pub source: &'a str,
    pub pos: usize,
}

impl<'a> Lexer<'a> {
    pub fn new(source: &'a str) -> Self {
        Self { source, pos: 0 }
    }

    fn err(&self, code: &str, msg: &str, from: usize, to: usize) -> LanguageError {
        language_error_code(
            code,
            "syntax",
            msg,
            SourceRange::from_bytes(self.source, from, to),
        )
    }

    fn invalid_at(&self, i: usize) -> Result<(), LanguageError> {
        let bytes = self.source.as_bytes();
        if i >= bytes.len() {
            return Ok(());
        }
        if bytes[i] == 0 {
            return Err(self.err("syntax.nul", "invalid NUL character", i, i + 1));
        }
        Ok(())
    }

    pub fn next(&mut self) -> Result<Token, LanguageError> {
        let t = self.scan()?;
        self.invalid_at(self.pos)?;
        Ok(t)
    }

    fn scan(&mut self) -> Result<Token, LanguageError> {
        let source = self.source;
        loop {
            self.invalid_at(self.pos)?;
            if self.pos >= source.len() {
                return Ok(Token {
                    kind: "eof".to_string(),
                    span: SourceRange::from_bytes(source, source.len(), source.len()),
                    ..Token::default()
                });
            }
            let rest = &source[self.pos..];
            let ch = rest.chars().next().unwrap();
            let w = ch.len_utf8();
            if matches!(ch, ' ' | '\t' | '\n' | '\r') || (self.pos == 0 && ch == '\u{feff}') {
                self.pos += w;
                continue;
            }
            if ch == '#' || rest.starts_with("//") {
                let mut end = self.pos;
                let bytes = source.as_bytes();
                while end < bytes.len() && bytes[end] != b'\n' {
                    self.invalid_at(end)?;
                    end += 1;
                }
                self.pos = end;
                continue;
            }
            if let Some(after_open) = rest.strip_prefix("/*") {
                let Some(rel_end) = after_open.find("*/") else {
                    return Err(self.err(
                        "syntax.comment",
                        "unterminated comment",
                        self.pos,
                        source.len(),
                    ));
                };
                let stop = self.pos + rel_end + 4;
                for i in self.pos..stop {
                    self.invalid_at(i)?;
                }
                self.pos = stop;
                continue;
            }
            return self.token(ch, w);
        }
    }

    fn token(&mut self, ch: char, w: usize) -> Result<Token, LanguageError> {
        let source = self.source;
        let start = self.pos;
        if ch == '"' || ch == '`' {
            return self.string_token();
        }
        if ch == '[' {
            return self.range_token();
        }
        if ch == '_' || is_letter(Edition::Go124, ch as u32) {
            let mut pos = start + w;
            while pos < source.len() {
                let c = source[pos..].chars().next().unwrap();
                let cw = c.len_utf8();
                if c != '_'
                    && !is_letter(Edition::Go124, c as u32)
                    && !is_digit(Edition::Go124, c as u32)
                {
                    break;
                }
                pos += cw;
            }
            self.pos = pos;
            return Ok(self.word(start, pos));
        }
        let bytes = source.as_bytes();
        if ch.is_ascii_digit()
            || (ch == '.' && start + 1 < bytes.len() && bytes[start + 1].is_ascii_digit())
        {
            return self.number_token();
        }
        let rest = &source[start..];
        for op in [
            "--strict",
            "--keep-empty",
            "|=",
            "|~",
            "|>",
            "!=",
            "!~",
            "!>",
            "=~",
            "==",
            ">=",
            "<=",
        ] {
            if rest.starts_with(op) {
                self.pos = start + op.len();
                return Ok(Token {
                    kind: op.to_string(),
                    text: op.to_string(),
                    value: op.to_string(),
                    span: SourceRange::from_bytes(source, start, self.pos),
                    dur: 0,
                });
            }
        }
        if "{}()],|=<>+-*/%^.".contains(ch) {
            self.pos = start + w;
            let s = ch.to_string();
            return Ok(Token {
                kind: s.clone(),
                text: s.clone(),
                value: s,
                span: SourceRange::from_bytes(source, start, self.pos),
                dur: 0,
            });
        }
        self.pos = start + w;
        let s = source[start..self.pos].to_string();
        Ok(Token {
            kind: "ident".to_string(),
            text: s.clone(),
            value: s,
            span: SourceRange::from_bytes(source, start, self.pos),
            dur: 0,
        })
    }

    fn string_token(&mut self) -> Result<Token, LanguageError> {
        let source = self.source;
        let bytes = source.as_bytes();
        let start = self.pos;
        let quote = bytes[start];
        let mut pos = start + 1;
        let mut closed = false;
        while pos < bytes.len() {
            let c = bytes[pos];
            pos += 1;
            if c == quote {
                closed = true;
                break;
            }
            if quote == b'"' && c == b'\\' && pos < bytes.len() {
                let n = source[pos..].chars().next().map_or(1, char::len_utf8);
                pos += n;
            }
        }
        if !closed {
            return Err(self.err("syntax.string", "unterminated string", start, pos));
        }
        self.pos = pos;
        let raw = &source[start..pos];
        if raw.contains('\0') {
            return Err(self.err("syntax.encoding", "invalid string encoding", start, pos));
        }
        let value = unquote_go_string(raw)
            .ok_or_else(|| self.err("syntax.string-escape", "invalid string escape", start, pos))?;
        Ok(Token {
            kind: "string".to_string(),
            text: raw.to_string(),
            value,
            span: SourceRange::from_bytes(source, start, pos),
            dur: 0,
        })
    }

    fn range_token(&mut self) -> Result<Token, LanguageError> {
        let source = self.source;
        let start = self.pos;
        let (end, closed) = match source[start + 1..].find(']') {
            Some(rel) => (start + 1 + rel, true),
            None => (source.len(), false),
        };
        let mut i = start;
        while i < source.len() && i <= end {
            self.invalid_at(i)?;
            let w = source[i..].chars().next().map_or(1, char::len_utf8);
            i += w;
        }
        if !closed {
            return Err(self.range_error_at(start, end));
        }
        self.pos = end + 1;
        let inner = &source[start + 1..end];
        let d = parse_range_duration(inner).map_err(|_| self.range_error_at(start, end))?;
        Ok(Token {
            kind: "range".to_string(),
            text: source[start..end + 1].to_string(),
            value: inner.to_string(),
            span: SourceRange::from_bytes(source, start, end + 1),
            dur: d,
        })
    }

    fn range_error_at(&self, start: usize, end: usize) -> LanguageError {
        let line_start = self.source[..start].rfind('\n').map_or(0, |idx| idx + 1);
        let col = self.source[line_start..start].chars().count() + 1;
        let to = self.source[..end].chars().count();
        language_error_code(
            "syntax.duration",
            "syntax",
            "invalid duration",
            SourceRange {
                start_byte: col,
                end_byte: col.max(end),
                start_rune: col,
                end_rune: col.max(to),
            },
        )
    }

    fn word(&self, start: usize, end: usize) -> Token {
        let s = &self.source[start..end];
        let lower = to_lower(Edition::Go124, s);
        let span = SourceRange::from_bytes(self.source, start, end);
        if is_always_keyword(&lower) || (is_function_word(&lower) && self.reads_as_call(end)) {
            Token {
                kind: "kw".to_string(),
                text: lower,
                value: s.to_string(),
                span,
                dur: 0,
            }
        } else {
            Token {
                kind: "ident".to_string(),
                text: s.to_string(),
                value: s.to_string(),
                span,
                dur: 0,
            }
        }
    }

    fn reads_as_call(&self, from: usize) -> bool {
        let rest = self.source[from..].trim_start();
        if rest.starts_with('(') {
            return true;
        }
        let lower = rest.to_ascii_lowercase();
        for g in ["by", "without"] {
            if lower.starts_with(g) && rest[g.len()..].trim_start().starts_with('(') {
                return true;
            }
        }
        false
    }

    fn number_token(&mut self) -> Result<Token, LanguageError> {
        let source = self.source;
        let start = self.pos;
        let (end, bad) = scan_number_text(source, start);
        if let Some(msg) = bad {
            self.pos = end;
            return Err(language_error_code(
                "syntax.number",
                "syntax",
                msg,
                SourceRange::from_bytes(source, start, end),
            ));
        }
        self.pos = end;
        if let Some(to) = self.extend_number(start, end, is_duration_rune, |s| {
            parse_query_duration(s).is_ok()
        }) {
            self.pos = to;
            return Ok(self.number_kind("duration", start, to));
        }
        if let Some(to) = self.extend_number(start, end, is_byte_size_rune, |s| {
            parse_byte_quantity(s).is_ok()
        }) {
            self.pos = to;
            return Ok(self.number_kind("bytes", start, to));
        }
        Ok(self.number_kind("number", start, end))
    }

    fn number_kind(&self, kind: &str, start: usize, end: usize) -> Token {
        let s = &self.source[start..end];
        Token {
            kind: kind.to_string(),
            text: s.to_string(),
            value: s.to_string(),
            span: SourceRange::from_bytes(self.source, start, end),
            dur: 0,
        }
    }

    fn extend_number<U, V>(&self, start: usize, end: usize, unit: U, valid: V) -> Option<usize>
    where
        U: Fn(char) -> bool,
        V: Fn(&str) -> bool,
    {
        let mut pos = end;
        while pos < self.source.len() {
            let ch = self.source[pos..].chars().next().unwrap();
            if ch.is_whitespace() || (!ch.is_numeric() && !unit(ch) && ch != '.') {
                break;
            }
            pos += ch.len_utf8();
        }
        if pos == end || !valid(&self.source[start..pos]) {
            return None;
        }
        Some(pos)
    }
}

fn is_duration_rune(c: char) -> bool {
    "nuµmshdwy".contains(c)
}

fn is_byte_size_rune(c: char) -> bool {
    "BikKMGTP".contains(c)
}

fn scan_number_text(src: &str, start: usize) -> (usize, Option<&'static str>) {
    let bytes = src.as_bytes();
    let mut i = start;
    let at = |idx: usize| -> u8 { bytes.get(idx).copied().unwrap_or(0) };
    let lower = |c: u8| -> u8 { c | 0x20 };
    let is_dec = |c: u8| -> bool { c.is_ascii_digit() };
    let is_hex = |c: u8| -> bool { is_dec(c) || (lower(c) >= b'a' && lower(c) <= b'f') };

    let mut bad: Option<&'static str> = None;
    let mut invalid = 0u8;

    let digits = |i: &mut usize, base: i32, invalid: &mut u8| -> i32 {
        let mut ds = 0;
        loop {
            let c = at(*i);
            if c == b'_' {
                ds |= 2;
            } else if base <= 10 && is_dec(c) {
                if (c - b'0') as i32 >= base && *invalid == 0 {
                    *invalid = c;
                }
                ds |= 1;
            } else if base > 10 && is_hex(c) {
                ds |= 1;
            } else {
                return ds;
            }
            *i += 1;
        }
    };

    let mut prefix = 0u8;
    let mut base = 10i32;
    let mut digsep = 0i32;
    let mut is_float = false;
    let mut seen_dot = bytes[start] == b'.';
    if seen_dot {
        i += 1;
    } else if bytes[start] == b'0' {
        i += 1;
        match lower(at(i)) {
            b'x' => {
                i += 1;
                base = 16;
                prefix = b'x';
            }
            b'o' => {
                i += 1;
                base = 8;
                prefix = b'o';
            }
            b'b' => {
                i += 1;
                base = 2;
                prefix = b'b';
                if bad.is_none() {
                    bad = Some("binary literals are not supported");
                }
            }
            _ => {
                base = 8;
                prefix = b'0';
                digsep = 1;
            }
        }
    }
    if !seen_dot {
        digsep |= digits(&mut i, base, &mut invalid);
        if at(i) == b'.' {
            i += 1;
            seen_dot = true;
        }
    }
    if seen_dot {
        is_float = true;
        if (prefix == b'o' || prefix == b'b') && bad.is_none() {
            bad = Some("invalid radix point");
        }
        digsep |= digits(&mut i, base, &mut invalid);
    }
    if digsep & 1 == 0 && bad.is_none() {
        bad = Some("number has no digits");
    }
    let e = lower(at(i));
    if e == b'e' || e == b'p' {
        if e == b'e' && prefix != 0 && prefix != b'0' && bad.is_none() {
            bad = Some("exponent requires decimal mantissa");
        } else if e == b'p' && prefix != b'x' && bad.is_none() {
            bad = Some("exponent requires hexadecimal mantissa");
        }
        i += 1;
        is_float = true;
        if at(i) == b'+' || at(i) == b'-' {
            i += 1;
        }
        let ds = digits(&mut i, 10, &mut invalid);
        if ds & 1 == 0 {
            if bad.is_none() {
                bad = Some("exponent has no digits");
            }
        } else {
            digsep |= ds;
        }
    } else if prefix == b'x' && is_float && bad.is_none() {
        bad = Some("hexadecimal mantissa requires a 'p' exponent");
    }
    if !is_float && invalid != 0 && bad.is_none() {
        bad = Some("invalid digit in number");
    }
    if digsep & 2 != 0 && invalid_separator(&src[start..i]).is_some() && bad.is_none() {
        bad = Some("'_' must separate successive digits");
    }
    (i, bad)
}

fn invalid_separator(x: &str) -> Option<usize> {
    let bytes = x.as_bytes();
    let mut x1 = b' ';
    let mut d = b'.';
    let mut i = 0usize;
    if bytes.len() >= 2 && bytes[0] == b'0' {
        x1 = bytes[1] | 0x20;
        if x1 == b'x' || x1 == b'o' || x1 == b'b' {
            d = b'0';
            i = 2;
        }
    }
    while i < bytes.len() {
        let p = d;
        d = bytes[i];
        if d == b'_' {
            if p != b'0' {
                return Some(i);
            }
        } else if d.is_ascii_digit() || (x1 == b'x' && (d | 0x20) >= b'a' && (d | 0x20) <= b'f') {
            d = b'0';
        } else {
            if p == b'_' {
                return Some(i - 1);
            }
            d = b'.';
        }
        i += 1;
    }
    if d == b'_' {
        return Some(bytes.len() - 1);
    }
    None
}

/// Go `strconv.Unquote` for double-quoted and backtick-quoted LogQL string literals.
fn unquote_go_string(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    if bytes.len() < 2 {
        return None;
    }
    let quote = bytes[0];
    if bytes[bytes.len() - 1] != quote {
        return None;
    }
    let inner = &raw[1..raw.len() - 1];
    if quote == b'`' {
        if inner.contains('`') {
            return None;
        }
        // Go raw string literals strip '\r'.
        if inner.contains('\r') {
            return Some(inner.replace('\r', ""));
        }
        return Some(inner.to_string());
    }
    if quote != b'"' {
        return None;
    }
    // Newlines are illegal inside Go double-quoted string literals.
    if inner.contains('\n') {
        return None;
    }
    if !inner.contains('\\') {
        return Some(inner.to_string());
    }
    let mut out = Vec::with_capacity(inner.len());
    let ib = inner.as_bytes();
    let mut i = 0usize;
    while i < ib.len() {
        if ib[i] != b'\\' {
            out.push(ib[i]);
            i += 1;
            continue;
        }
        i += 1;
        if i >= ib.len() {
            return None;
        }
        match ib[i] {
            b'a' => {
                out.push(0x07);
                i += 1;
            }
            b'b' => {
                out.push(0x08);
                i += 1;
            }
            b'f' => {
                out.push(0x0c);
                i += 1;
            }
            b'n' => {
                out.push(b'\n');
                i += 1;
            }
            b'r' => {
                out.push(b'\r');
                i += 1;
            }
            b't' => {
                out.push(b'\t');
                i += 1;
            }
            b'v' => {
                out.push(0x0b);
                i += 1;
            }
            b'\\' => {
                out.push(b'\\');
                i += 1;
            }
            b'"' => {
                out.push(b'"');
                i += 1;
            }
            b'x' => {
                if i + 3 > ib.len() {
                    return None;
                }
                let hi = hex_val(ib[i + 1])?;
                let lo = hex_val(ib[i + 2])?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b'0'..=b'7' => {
                if i + 3 > ib.len() {
                    return None;
                }
                let d0 = oct_val(ib[i])?;
                let d1 = oct_val(ib[i + 1])?;
                let d2 = oct_val(ib[i + 2])?;
                let v = ((d0 as u32) << 6) | ((d1 as u32) << 3) | (d2 as u32);
                if v > 255 {
                    return None;
                }
                out.push(v as u8);
                i += 3;
            }
            b'u' => {
                if i + 5 > ib.len() {
                    return None;
                }
                let v = parse_hex_u32(&ib[i + 1..i + 5])?;
                let ch = char::from_u32(v)?;
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                i += 5;
            }
            b'U' => {
                if i + 9 > ib.len() {
                    return None;
                }
                let v = parse_hex_u32(&ib[i + 1..i + 9])?;
                let ch = char::from_u32(v)?;
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                i += 9;
            }
            _ => return None,
        }
    }
    String::from_utf8(out).ok()
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn oct_val(c: u8) -> Option<u8> {
    if (b'0'..=b'7').contains(&c) {
        Some(c - b'0')
    } else {
        None
    }
}

fn parse_hex_u32(bs: &[u8]) -> Option<u32> {
    let mut v = 0u32;
    for &b in bs {
        v = (v << 4) | (hex_val(b)? as u32);
    }
    Some(v)
}
