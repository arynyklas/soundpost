// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Owned PromQL lexer matching both `promql-prometheus-3.1.0` and `promql-prometheus-3.13.5`
//! (`plan4` Task 4.3, obligations `D8-1`, `D8-2`, `R00-1`).

use crate::profile::{PROFILE_PROMQL_3_1_0, Profile};
use crate::syntax::{LanguageError, SourceRange};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenKind {
    Ident,
    String,
    Number,
    Duration,
    Punct,
    Eof,
    LexErr,
}

#[derive(Clone, Debug)]
pub struct Token {
    /// Lowercased text for keywords, source slice otherwise.
    pub text: String,
    /// Decoded value (unescaped string for `String`, original casing for `Ident`).
    pub value: String,
    pub start: usize,
    pub end: usize,
    pub kind: TokenKind,
}

fn is_common_keyword(lower: &str) -> bool {
    matches!(
        lower,
        "and"
            | "or"
            | "unless"
            | "atan2"
            | "sum"
            | "avg"
            | "count"
            | "min"
            | "max"
            | "group"
            | "stddev"
            | "stdvar"
            | "topk"
            | "bottomk"
            | "count_values"
            | "quantile"
            | "limitk"
            | "limit_ratio"
            | "offset"
            | "by"
            | "without"
            | "on"
            | "ignoring"
            | "group_left"
            | "group_right"
            | "bool"
            | "start"
            | "end"
    )
}

fn is_extra_keyword_3135(lower: &str) -> bool {
    matches!(
        lower,
        "smoothed"
            | "anchored"
            | "fill"
            | "fill_left"
            | "fill_right"
            | "step"
            | "range"
            | "max_of"
            | "min_of"
    )
}

/// Lexes `s` lazily like the pinned PromQL lexer. A lexical error produces a final
/// `TokenKind::LexErr` token so earlier grammar errors win if the parser fails before reaching it.
pub fn lex(s: &str, profile: &Profile) -> (Vec<Token>, Option<LanguageError>) {
    let mut l = Lexer {
        s,
        v310: profile.id == PROFILE_PROMQL_3_1_0,
        out: Vec::new(),
    };
    if let Err(mut err) = l.run() {
        l.out.push(Token {
            text: String::new(),
            value: String::new(),
            start: err.range.start_byte,
            end: err.range.end_byte,
            kind: TokenKind::LexErr,
        });
        err.range = SourceRange::from_bytes(s, err.range.start_byte, s.len());
        return (l.out, Some(err));
    }
    l.out.push(Token {
        text: String::new(),
        value: String::new(),
        start: s.len(),
        end: s.len(),
        kind: TokenKind::Eof,
    });
    (l.out, None)
}

struct Lexer<'a> {
    s: &'a str,
    v310: bool,
    out: Vec<Token>,
}

impl<'a> Lexer<'a> {
    fn bad(&self, a: usize, b: usize, msg: &str) -> LanguageError {
        let end = b.min(self.s.len());
        let start = a.min(end);
        LanguageError::new(
            "",
            "syntax",
            SourceRange::from_bytes(self.s, start, end),
            msg,
        )
    }

    fn emit(&mut self, start: usize, end: usize, kind: TokenKind) {
        let slice = &self.s[start..end];
        self.out.push(Token {
            text: slice.to_owned(),
            value: slice.to_owned(),
            start,
            end,
            kind,
        });
    }

    fn emit_ident(&mut self, start: usize, end: usize) {
        let word = &self.s[start..end];
        let lower = word.to_ascii_lowercase();
        if is_common_keyword(&lower) || (!self.v310 && is_extra_keyword_3135(&lower)) {
            self.out.push(Token {
                text: lower,
                value: word.to_owned(),
                start,
                end,
                kind: TokenKind::Ident,
            });
        } else {
            self.emit(start, end, TokenKind::Ident);
        }
    }

    fn quoted(&mut self, start: usize) -> Result<usize, LanguageError> {
        let bytes = self.s.as_bytes();
        let q = bytes[start];
        let mut i = start + 1;
        let mut closed = false;
        while i < bytes.len() {
            if bytes[i] == q {
                i += 1;
                closed = true;
                break;
            }
            if bytes[i] == b'\\' && q != b'`' {
                i += 1;
            }
            if i < bytes.len() {
                let ch = self.s[i..].chars().next().unwrap_or('\u{FFFD}');
                if ch == '\u{FFFD}' {
                    return Err(self.bad(start, self.s.len(), "invalid UTF-8 rune"));
                }
                i += ch.len_utf8();
            }
        }
        if !closed {
            return Err(self.bad(start, self.s.len(), "unterminated string"));
        }
        let raw = &self.s[start..i];
        let inner = &raw[1..raw.len() - 1];
        let decoded = if q == b'`' {
            inner.to_owned()
        } else {
            unquote_go_string(inner, q).map_err(|_| self.bad(start, i, "invalid string escape"))?
        };
        self.out.push(Token {
            text: raw.to_owned(),
            value: decoded,
            start,
            end: i,
            kind: TokenKind::String,
        });
        Ok(i)
    }

    fn number(&mut self, start: usize) -> Result<usize, LanguageError> {
        let (pos, ok) = scan_number(self.s, start);
        if ok {
            self.emit(start, pos, TokenKind::Number);
            return Ok(pos);
        }
        let (end, ok) = accept_remaining_duration(self.s, pos);
        if ok {
            self.emit(start, end, TokenKind::Duration);
            return Ok(end);
        }
        let stop = if pos <= start { start + 1 } else { pos };
        Err(self.bad(start, stop, "bad number or duration syntax"))
    }

    fn run(&mut self) -> Result<(), LanguageError> {
        let bytes = self.s.as_bytes();
        let mut parens = 0isize;
        let mut brace = false;
        let mut bracket = false;
        let mut got_colon = false;
        let mut got_duration = false;
        let mut dmode = false;
        let mut i = 0usize;

        while i < bytes.len() {
            let start = i;
            let b = bytes[i];
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                i += 1;
                continue;
            }
            if b == b'#' && !(bracket && dmode && !self.v310) {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            let ch_len = self.s[i..].chars().next().map_or(1, char::len_utf8);

            if brace {
                match b {
                    b if is_alpha_byte(b) => {
                        while i < bytes.len() && is_alnum_byte(bytes[i]) {
                            i += 1;
                        }
                        self.emit(start, i, TokenKind::Ident);
                    }
                    b',' => {
                        i += 1;
                        self.emit(start, i, TokenKind::Punct);
                    }
                    b'"' | b'\'' | b'`' => {
                        i = self.quoted(i)?;
                    }
                    b'=' => {
                        i += 1;
                        if i < bytes.len() && bytes[i] == b'~' {
                            i += 1;
                        }
                        self.emit(start, i, TokenKind::Punct);
                    }
                    b'!' => {
                        if i + 1 < bytes.len() && matches!(bytes[i + 1], b'~' | b'=') {
                            i += 2;
                            self.emit(start, i, TokenKind::Punct);
                        } else {
                            return Err(self.bad(
                                start,
                                start + 1,
                                "unexpected character after '!' inside braces",
                            ));
                        }
                    }
                    b'{' => {
                        return Err(self.bad(start, start + 1, "unexpected left brace"));
                    }
                    b'}' => {
                        i += 1;
                        brace = false;
                        self.emit(start, i, TokenKind::Punct);
                    }
                    _ => {
                        return Err(self.bad(
                            start,
                            start + ch_len,
                            "unexpected character inside braces",
                        ));
                    }
                }
            } else if matches!(b, b'"' | b'\'' | b'`') {
                i = self.quoted(i)?;
            } else if bracket && !self.v310 && dmode {
                match b {
                    b']' => {
                        i += 1;
                        bracket = false;
                        got_colon = false;
                        dmode = false;
                        self.emit(start, i, TokenKind::Punct);
                    }
                    b':' => {
                        i += 1;
                        if !got_duration {
                            return Err(self.bad(
                                i,
                                i,
                                "unexpected colon before duration in duration expression",
                            ));
                        }
                        if got_colon {
                            return Err(self.bad(
                                i,
                                i,
                                "unexpected repeated colon in duration expression",
                            ));
                        }
                        self.emit(start, i, TokenKind::Punct);
                        got_colon = true;
                    }
                    b'(' => {
                        i += 1;
                        parens += 1;
                        self.emit(start, i, TokenKind::Punct);
                    }
                    b')' => {
                        i += 1;
                        parens -= 1;
                        if parens < 0 {
                            return Err(self.bad(i, i, "unexpected right parenthesis"));
                        }
                        self.emit(start, i, TokenKind::Punct);
                    }
                    b'+' | b'-' | b'*' | b'/' | b'%' | b'^' | b',' => {
                        i += 1;
                        self.emit(start, i, TokenKind::Punct);
                    }
                    b if is_alpha_byte(b)
                        && matches!(b, b's' | b'S' | b'r' | b'R' | b'm' | b'M') =>
                    {
                        let Some(end) = duration_keyword(self.s, i) else {
                            return Err(self.bad(
                                start,
                                start + 1,
                                "unexpected character in duration expression",
                            ));
                        };
                        i = end;
                        self.emit_ident(start, i);
                    }
                    b if b.is_ascii_digit()
                        || (b == b'.' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit()) =>
                    {
                        got_duration = true;
                        dmode = false;
                        i = self.number(i)?;
                    }
                    _ => {
                        return Err(self.bad(
                            start,
                            start + ch_len,
                            "unexpected character in duration expression",
                        ));
                    }
                }
            } else if b.is_ascii_digit()
                || (b == b'.' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit())
            {
                i = self.number(i)?;
            } else if bracket && !self.v310 && is_alpha_byte(b) {
                let Some(end) = duration_keyword(self.s, i) else {
                    return Err(self.bad(start, start + 1, "unexpected character, expected ':'"));
                };
                i = end;
                self.emit_ident(start, i);
            } else if is_alpha_byte(b) || (b == b':' && !bracket) {
                i += 1;
                while i < bytes.len() && (is_alnum_byte(bytes[i]) || bytes[i] == b':') {
                    i += 1;
                }
                self.emit_ident(start, i);
            } else if b == b':' && bracket {
                if got_colon {
                    return Err(self.bad(start, start + 1, "unexpected colon"));
                }
                got_colon = true;
                i += 1;
                self.emit(start, i, TokenKind::Punct);
            } else if b == b'(' {
                i += 1;
                parens += 1;
                self.emit(start, i, TokenKind::Punct);
            } else if b == b')' {
                i += 1;
                parens -= 1;
                if parens < 0 {
                    return Err(self.bad(i, i, "unexpected right parenthesis"));
                }
                self.emit(start, i, TokenKind::Punct);
            } else if b == b'{' {
                i += 1;
                brace = true;
                self.emit(start, i, TokenKind::Punct);
            } else if b == b'[' {
                if bracket {
                    return Err(self.bad(start, start + 1, "unexpected left bracket"));
                }
                got_colon = false;
                got_duration = false;
                i += 1;
                self.emit(start, i, TokenKind::Punct);
                while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r') {
                    i += 1;
                }
                bracket = true;
                dmode = !self.v310;
                if self.v310 {
                    if i >= bytes.len()
                        || !(bytes[i].is_ascii_digit()
                            || (bytes[i] == b'.'
                                && i + 1 < bytes.len()
                                && bytes[i + 1].is_ascii_digit()))
                    {
                        return Err(self.bad(i, i + 1, "bad number or duration syntax"));
                    }
                    i = self.number(i)?;
                }
            } else if b == b']' {
                if !bracket {
                    return Err(self.bad(start, start + 1, "unexpected right bracket"));
                }
                i += 1;
                bracket = false;
                got_colon = false;
                dmode = false;
                self.emit(start, i, TokenKind::Punct);
            } else if b == b'=' {
                i += 1;
                if i < bytes.len() && bytes[i] == b'=' {
                    i += 1;
                } else if i < bytes.len() && bytes[i] == b'~' {
                    return Err(self.bad(start, i + 1, "unexpected character after '='"));
                }
                self.emit(start, i, TokenKind::Punct);
            } else if b == b'!' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    i += 2;
                    self.emit(start, i, TokenKind::Punct);
                } else {
                    return Err(self.bad(start, start + 1, "unexpected character after '!'"));
                }
            } else if b == b'<' || b == b'>' {
                i += 1;
                if i < bytes.len() && matches!(bytes[i], b'=' | b'/') {
                    i += 1;
                }
                self.emit(start, i, TokenKind::Punct);
            } else if matches!(b, b',' | b'*' | b'/' | b'%' | b'+' | b'-' | b'^' | b'@') {
                i += 1;
                self.emit(start, i, TokenKind::Punct);
            } else {
                return Err(self.bad(start, start + ch_len, "unexpected character"));
            }
        }
        Ok(())
    }
}

fn duration_keyword(s: &str, start: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut j = start;
    while j < bytes.len() && is_alpha_byte(bytes[j]) {
        j += 1;
    }
    match s[start..j].to_ascii_lowercase().as_str() {
        "step" | "range" | "max_of" | "min_of" => Some(j),
        _ => None,
    }
}

fn is_alpha_byte(c: u8) -> bool {
    c == b'_' || c.is_ascii_alphabetic()
}

fn is_alnum_byte(c: u8) -> bool {
    is_alpha_byte(c) || c.is_ascii_digit()
}

struct NumScanner<'a> {
    s: &'a [u8],
    pos: usize,
}

impl<'a> NumScanner<'a> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.pos).copied()
    }
    fn is_in(&self, set: &[u8]) -> bool {
        self.peek().is_some_and(|b| set.contains(&b))
    }
    fn accept(&mut self, set: &[u8]) -> bool {
        if self.is_in(set) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    fn accept_run(&mut self, set: &[u8]) {
        while self.accept(set) {}
    }
}

fn scan_number(s: &str, start: usize) -> (usize, bool) {
    let mut n = NumScanner {
        s: s.as_bytes(),
        pos: start,
    };
    let initial = n.pos;
    let mut digits: &[u8] = b"0123456789";
    if n.accept(b"0") && n.accept(b"xX") {
        n.accept(b"_");
        digits = b"0123456789abcdefABCDEF";
    }
    n.accept(b".");
    n.accept(digits);
    let mut dot_consumed = false;
    let mut exp_consumed = false;
    while let Some(c) = n.peek() {
        if !(digits.contains(&c) || matches!(c, b'.' | b'_' | b'e' | b'E')) {
            break;
        }
        if c == b'.' && dot_consumed {
            n.accept(b".");
            return (n.pos, false);
        }
        if matches!(c, b'e' | b'E') && exp_consumed {
            n.accept(b"eE");
            return (n.pos, false);
        }
        if n.accept(b".") {
            dot_consumed = true;
            if n.accept(b"_.") {
                return (n.pos, false);
            }
            if digits.len() > 10 {
                return (n.pos, false);
            }
            continue;
        }
        if n.accept(b"eE") {
            exp_consumed = true;
            n.accept(b"+-");
            if n.accept(b"._eE") || n.peek().is_none() {
                return (n.pos, false);
            }
            continue;
        }
        if n.accept(b"_") {
            if n.accept(b"._eE") || n.peek().is_none() {
                return (n.pos, false);
            }
            continue;
        }
        n.accept_run(digits);
    }
    if n.pos == initial {
        return (n.pos, false);
    }
    let ok = !n.peek().is_some_and(is_alnum_byte);
    (n.pos, ok)
}

fn accept_remaining_duration(s: &str, start: usize) -> (usize, bool) {
    let mut n = NumScanner {
        s: s.as_bytes(),
        pos: start,
    };
    if !n.accept(b"smhdwy") {
        return (n.pos, false);
    }
    n.accept(b"s");
    while n.accept(b"0123456789") {
        n.accept_run(b"0123456789");
        if !n.accept(b"smhdw") {
            return (n.pos, false);
        }
        n.accept(b"s");
    }
    let ok = !n.peek().is_some_and(is_alnum_byte);
    (n.pos, ok)
}

/// Decodes a Go-style double- or single-quoted PromQL string literal.
/// Note: Go's `\xNN` / `\NNN` produce raw bytes (which in PromQL regex strings may be
/// non-UTF-8 bytes for `Go123`/`Go126` literal byte alternatives, though Rust `String`
/// requires valid UTF-8 — we check UTF-8 validity and map `\xNN` properly).
#[allow(clippy::result_unit_err)]
pub fn unquote_go_string(inner: &str, quote: u8) -> Result<String, ()> {
    let mut out = Vec::with_capacity(inner.len());
    let bytes = inner.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            return Err(());
        }
        if b != b'\\' {
            out.push(b);
            i += 1;
            continue;
        }
        i += 1;
        if i >= bytes.len() {
            return Err(());
        }
        match bytes[i] {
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
            b'"' if quote == b'"' => {
                out.push(b'"');
                i += 1;
            }
            b'\'' if quote == b'\'' => {
                out.push(b'\'');
                i += 1;
            }
            b'x' => {
                if i + 2 >= bytes.len() {
                    return Err(());
                }
                let hi = hex_val(bytes[i + 1]).ok_or(())?;
                let lo = hex_val(bytes[i + 2]).ok_or(())?;
                let byte = (hi << 4) | lo;
                if byte < 0x80 {
                    out.push(byte);
                } else {
                    // Store invalid-UTF-8 byte escapes as raw bytes if valid UTF-8 sequence,
                    // else encode as special marker? Wait: Go `strconv.Unquote` puts raw byte `byte`.
                    out.push(byte);
                }
                i += 3;
            }
            b'u' => {
                if i + 4 >= bytes.len() {
                    return Err(());
                }
                let cp = parse_hex_u32(&bytes[i + 1..i + 5]).ok_or(())?;
                let ch = char::from_u32(cp).ok_or(())?;
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                i += 5;
            }
            b'U' => {
                if i + 8 >= bytes.len() {
                    return Err(());
                }
                let cp = parse_hex_u32(&bytes[i + 1..i + 9]).ok_or(())?;
                let ch = char::from_u32(cp).ok_or(())?;
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                i += 9;
            }
            b'0'..=b'7' => {
                if i + 2 >= bytes.len() {
                    return Err(());
                }
                let d0 = bytes[i] - b'0';
                let d1 = bytes[i + 1]
                    .checked_sub(b'0')
                    .filter(|&d| d < 8)
                    .ok_or(())?;
                let d2 = bytes[i + 2]
                    .checked_sub(b'0')
                    .filter(|&d| d < 8)
                    .ok_or(())?;
                let val = (d0 as u32) * 64 + (d1 as u32) * 8 + (d2 as u32);
                if val > 255 {
                    return Err(());
                }
                out.push(val as u8);
                i += 3;
            }
            _ => return Err(()),
        }
    }
    // If valid UTF-8, return directly; if raw bytes came from `\x80..\xff`, keep as lossless
    // WTF-8-like or reject? Wait: PromQL wave6 regex cases use `m{v=~"\xff"}` where `\xff`
    // is a two-char escape inside a raw string OR single byte `0xff` in Go string!
    // In `m{v=~"\\xff"}` (JSON), the query string is `m{v=~"\xff"}` -> `\` followed by `x` `f` `f` -> byte 0xff!
    // Wait: let's check how Go's `parse.go` handles `m{v=~"\xff"}` vs `m{v=~"\\xff"}`!
    match String::from_utf8(out) {
        Ok(s) => Ok(s),
        Err(e) => {
            // Preserve invalid UTF-8 bytes in a private-use reversible sentinel so regex compilation
            // can recover the exact raw bytes for `sp-goregex::compile_label_bytes`!
            Ok(encode_raw_bytes_lossless(e.as_bytes()))
        }
    }
}

/// Private-use escape prefix for raw non-UTF-8 bytes produced by Go `\x80..\xff` string escapes.
const RAW_BYTE_BASE: u32 = 0xE000;
const RAW_BYTE_MARKER: char = '\u{E0FF}';

pub fn encode_raw_bytes_lossless(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() + 4);
    out.push(RAW_BYTE_MARKER);
    let mut i = 0;
    while i < bytes.len() {
        match core::str::from_utf8(&bytes[i..]) {
            Ok(valid) => {
                out.push_str(valid);
                break;
            }
            Err(err) => {
                let good = err.valid_up_to();
                if good > 0 {
                    out.push_str(core::str::from_utf8(&bytes[i..i + good]).unwrap_or(""));
                    i += good;
                }
                let bad_len = err.error_len().unwrap_or(bytes.len() - i);
                for &b in &bytes[i..i + bad_len] {
                    if let Some(ch) = char::from_u32(RAW_BYTE_BASE + (b as u32)) {
                        out.push(ch);
                    }
                }
                i += bad_len;
            }
        }
    }
    out
}

/// Recovers raw bytes from a string that may contain `RAW_BYTE_MARKER` raw-byte escapes.
pub fn decode_raw_bytes_lossless(s: &str) -> Vec<u8> {
    let Some(rest) = s.strip_prefix(RAW_BYTE_MARKER) else {
        return s.as_bytes().to_vec();
    };
    let mut out = Vec::with_capacity(rest.len());
    for ch in rest.chars() {
        let cp = ch as u32;
        if (RAW_BYTE_BASE..RAW_BYTE_BASE + 256).contains(&cp) {
            out.push((cp - RAW_BYTE_BASE) as u8);
        } else {
            let mut buf = [0u8; 4];
            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
        }
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_hex_u32(bytes: &[u8]) -> Option<u32> {
    let mut v = 0u32;
    for &b in bytes {
        v = (v << 4) | (hex_val(b)? as u32);
    }
    Some(v)
}
