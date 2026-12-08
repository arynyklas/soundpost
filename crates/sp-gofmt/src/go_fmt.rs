// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Go 1.24 `fmt.Sprintf`, `fmt.Sprint`, and `fmt.Sprintln` compatible formatting.

use std::collections::BTreeMap;

use crate::strconv;

const LDIGITS: &[u8; 17] = b"0123456789abcdefx";
const UDIGITS: &[u8; 17] = b"0123456789ABCDEFX";

/// Value domain accepted by Go-compatible `fmt` formatting functions.
#[derive(Clone, Debug, PartialEq)]
pub enum FmtValue {
    Nil,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    Complex(f64, f64),
    Str(String),
    Bytes(Vec<u8>),
    Slice(Vec<FmtValue>),
    Map(BTreeMap<String, FmtValue>),
    StringMap(BTreeMap<String, String>),
    /// Structured / named value (e.g. `time.Time`, `time.Duration`, `*time.Location`).
    Custom {
        type_name: String,
        string_val: String,
        go_string_val: String,
    },
}

impl FmtValue {
    /// Returns the Go `%T` type name string for this value.
    pub fn type_name(&self) -> &str {
        match self {
            Self::Nil => "<nil>",
            Self::Bool(_) => "bool",
            Self::Int(_) => "int",
            Self::Uint(_) => "uint64",
            Self::Float(_) => "float64",
            Self::Complex(_, _) => "complex128",
            Self::Str(_) => "string",
            Self::Bytes(_) => "[]uint8",
            Self::Slice(_) => "[]interface {}",
            Self::Map(_) => "map[string]interface {}",
            Self::StringMap(_) => "map[string]string",
            Self::Custom { type_name, .. } => type_name,
        }
    }

    fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(*v),
            Self::Uint(v) => i64::try_from(*v).ok(),
            _ => None,
        }
    }

    fn is_string_like(&self) -> bool {
        matches!(self, Self::Str(_))
    }
}

/// Formats values like Go `fmt.Sprint` (spaces added between operands when neither is a string).
pub fn sprint(args: &[FmtValue]) -> String {
    let mut p = Printer::new();
    p.do_print(args, false);
    p.into_string()
}

/// Formats values like Go `fmt.Sprintln` (spaces always added between operands, trailing `\n`).
pub fn sprintln(args: &[FmtValue]) -> String {
    let mut p = Printer::new();
    p.do_print(args, true);
    p.into_string()
}

/// Formats `format` with `args` matching Go 1.24 `fmt.Sprintf`.
pub fn sprintf(format: &str, args: &[FmtValue]) -> String {
    let mut p = Printer::new();
    p.do_printf(format, args);
    p.into_string()
}

#[derive(Default, Clone, Copy)]
struct FmtFlags {
    wid_present: bool,
    prec_present: bool,
    minus: bool,
    plus: bool,
    sharp: bool,
    space: bool,
    zero: bool,
    plus_v: bool,
    sharp_v: bool,
}

struct Printer {
    buf: Vec<u8>,
    flags: FmtFlags,
    wid: usize,
    prec: usize,
    reordered: bool,
    good_arg_num: bool,
}

impl Printer {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            flags: FmtFlags::default(),
            wid: 0,
            prec: 0,
            reordered: false,
            good_arg_num: true,
        }
    }

    fn into_string(self) -> String {
        String::from_utf8_lossy(&self.buf).into_owned()
    }

    fn clear_flags(&mut self) {
        self.flags = FmtFlags::default();
        self.wid = 0;
        self.prec = 0;
    }

    fn write_padding(&mut self, n: usize) {
        if n == 0 {
            return;
        }
        let pad_byte = if self.flags.zero && !self.flags.minus {
            b'0'
        } else {
            b' '
        };
        self.buf.resize(self.buf.len() + n, pad_byte);
    }

    fn pad_bytes(&mut self, b: &[u8]) {
        if !self.flags.wid_present || self.wid == 0 {
            self.buf.extend_from_slice(b);
            return;
        }
        let rune_count = String::from_utf8_lossy(b).chars().count();
        let pad = self.wid.saturating_sub(rune_count);
        if !self.flags.minus {
            self.write_padding(pad);
            self.buf.extend_from_slice(b);
        } else {
            self.buf.extend_from_slice(b);
            self.write_padding(pad);
        }
    }

    fn pad_str(&mut self, s: &str) {
        if !self.flags.wid_present || self.wid == 0 {
            self.buf.extend_from_slice(s.as_bytes());
            return;
        }
        let rune_count = s.chars().count();
        let pad = self.wid.saturating_sub(rune_count);
        if !self.flags.minus {
            self.write_padding(pad);
            self.buf.extend_from_slice(s.as_bytes());
        } else {
            self.buf.extend_from_slice(s.as_bytes());
            self.write_padding(pad);
        }
    }

    fn truncate_str<'a>(&self, s: &'a str) -> &'a str {
        if !self.flags.prec_present {
            return s;
        }
        let mut n = self.prec;
        for (i, _) in s.char_indices() {
            if n == 0 {
                return &s[..i];
            }
            n -= 1;
        }
        s
    }

    fn fmt_boolean(&mut self, v: bool) {
        self.pad_str(if v { "true" } else { "false" });
    }

    fn fmt_integer(
        &mut self,
        mut u: u64,
        base: u64,
        is_signed: bool,
        verb: char,
        digits: &[u8; 17],
    ) {
        let negative = is_signed && (u as i64) < 0;
        if negative {
            u = u.wrapping_neg();
        }

        let mut prec = 0usize;
        if self.flags.prec_present {
            prec = self.prec;
            if prec == 0 && u == 0 {
                let old_zero = self.flags.zero;
                self.flags.zero = false;
                self.write_padding(self.wid);
                self.flags.zero = old_zero;
                return;
            }
        } else if self.flags.zero && !self.flags.minus && self.flags.wid_present {
            prec = self.wid;
            if (negative || self.flags.plus || self.flags.space) && prec > 0 {
                prec -= 1;
            }
        }

        let cap = 68.max(3 + self.wid + prec);
        let mut buf = vec![0u8; cap];
        let mut i = buf.len();

        match base {
            10 => {
                while u >= 10 {
                    i -= 1;
                    let next = u / 10;
                    buf[i] = b'0' + (u - next * 10) as u8;
                    u = next;
                }
            }
            16 => {
                while u >= 16 {
                    i -= 1;
                    buf[i] = digits[(u & 0xF) as usize];
                    u >>= 4;
                }
            }
            8 => {
                while u >= 8 {
                    i -= 1;
                    buf[i] = b'0' + (u & 7) as u8;
                    u >>= 3;
                }
            }
            2 => {
                while u >= 2 {
                    i -= 1;
                    buf[i] = b'0' + (u & 1) as u8;
                    u >>= 1;
                }
            }
            _ => unreachable!("invalid base"),
        }
        i -= 1;
        buf[i] = digits[u as usize];
        while i > 0 && prec > buf.len() - i {
            i -= 1;
            buf[i] = b'0';
        }

        if self.flags.sharp {
            match base {
                2 => {
                    i -= 1;
                    buf[i] = b'b';
                    i -= 1;
                    buf[i] = b'0';
                }
                8 => {
                    if buf[i] != b'0' {
                        i -= 1;
                        buf[i] = b'0';
                    }
                }
                16 => {
                    i -= 1;
                    buf[i] = digits[16];
                    i -= 1;
                    buf[i] = b'0';
                }
                _ => {}
            }
        }
        if verb == 'O' {
            i -= 1;
            buf[i] = b'o';
            i -= 1;
            buf[i] = b'0';
        }

        if negative {
            i -= 1;
            buf[i] = b'-';
        } else if self.flags.plus {
            i -= 1;
            buf[i] = b'+';
        } else if self.flags.space {
            i -= 1;
            buf[i] = b' ';
        }

        let old_zero = self.flags.zero;
        self.flags.zero = false;
        self.pad_bytes(&buf[i..]);
        self.flags.zero = old_zero;
    }

    fn fmt_unicode(&mut self, mut u: u64) {
        let mut prec = 4usize;
        if self.flags.prec_present && self.prec > 4 {
            prec = self.prec;
        }
        let mut tmp = Vec::with_capacity(prec + 16);
        let mut hex = Vec::new();
        let orig_u = u;
        while u >= 16 {
            hex.push(UDIGITS[(u & 0xF) as usize]);
            u >>= 4;
        }
        hex.push(UDIGITS[u as usize]);
        while hex.len() < prec {
            hex.push(b'0');
        }
        hex.reverse();
        tmp.extend_from_slice(b"U+");
        tmp.extend_from_slice(&hex);

        if self.flags.sharp
            && orig_u <= 0x10_FFFF
            && let Some(ch) = char::from_u32(orig_u as u32)
            && strconv::is_print(ch)
        {
            tmp.extend_from_slice(b" '");
            let mut cbuf = [0u8; 4];
            tmp.extend_from_slice(ch.encode_utf8(&mut cbuf).as_bytes());
            tmp.push(b'\'');
        }
        let old_zero = self.flags.zero;
        self.flags.zero = false;
        self.pad_bytes(&tmp);
        self.flags.zero = old_zero;
    }

    fn fmt_c(&mut self, c: u64) {
        let ch = if c > 0x10_FFFF {
            '\u{FFFD}'
        } else {
            char::from_u32(c as u32).unwrap_or('\u{FFFD}')
        };
        let mut buf = [0u8; 4];
        self.pad_str(ch.encode_utf8(&mut buf));
    }

    fn fmt_qc(&mut self, c: u64) {
        let ch = if c > 0x10_FFFF {
            '\u{FFFD}'
        } else {
            char::from_u32(c as u32).unwrap_or('\u{FFFD}')
        };
        let s = if self.flags.plus {
            strconv::quote_rune_to_ascii(ch)
        } else {
            strconv::quote_rune(ch)
        };
        self.pad_str(&s);
    }

    fn fmt_s(&mut self, s: &str) {
        let s = self.truncate_str(s);
        self.pad_str(s);
    }

    fn fmt_q(&mut self, s: &str) {
        let s = self.truncate_str(s);
        if self.flags.sharp && strconv::can_backquote(s) {
            let mut out = String::with_capacity(s.len() + 2);
            out.push('`');
            out.push_str(s);
            out.push('`');
            self.pad_str(&out);
            return;
        }
        let q = if self.flags.plus {
            strconv::quote_to_ascii(s)
        } else {
            strconv::quote(s)
        };
        self.pad_str(&q);
    }

    fn fmt_q_bytes(&mut self, bytes: &[u8]) {
        let bytes = if self.flags.prec_present {
            strconv::truncate_bytes_runes(bytes, self.prec)
        } else {
            bytes
        };
        if self.flags.sharp
            && let Ok(s) = std::str::from_utf8(bytes)
            && strconv::can_backquote(s)
        {
            let mut out = String::with_capacity(s.len() + 2);
            out.push('`');
            out.push_str(s);
            out.push('`');
            self.pad_str(&out);
            return;
        }
        let q = strconv::quote_bytes(bytes, self.flags.plus);
        self.pad_str(&q);
    }

    fn fmt_sbx(&mut self, bytes: &[u8], digits: &[u8; 17]) {
        let length = if self.flags.prec_present && self.prec < bytes.len() {
            self.prec
        } else {
            bytes.len()
        };
        if length == 0 {
            if self.flags.wid_present {
                self.write_padding(self.wid);
            }
            return;
        }
        let mut width = 2 * length;
        if self.flags.space {
            if self.flags.sharp {
                width *= 2;
            }
            width += length - 1;
        } else if self.flags.sharp {
            width += 2;
        }
        if self.flags.wid_present && self.wid > width && !self.flags.minus {
            self.write_padding(self.wid - width);
        }
        if self.flags.sharp {
            self.buf.push(b'0');
            self.buf.push(digits[16]);
        }
        for (i, &c) in bytes[..length].iter().enumerate() {
            if self.flags.space && i > 0 {
                self.buf.push(b' ');
                if self.flags.sharp {
                    self.buf.push(b'0');
                    self.buf.push(digits[16]);
                }
            }
            self.buf.push(digits[(c >> 4) as usize]);
            self.buf.push(digits[(c & 0xF) as usize]);
        }
        if self.flags.wid_present && self.wid > width && self.flags.minus {
            self.write_padding(self.wid - width);
        }
    }

    fn fmt_float(&mut self, v: f64, verb: char, default_prec: i32) {
        let prec = if self.flags.prec_present {
            self.prec as i32
        } else {
            default_prec
        };
        let mut num = Vec::with_capacity(32);
        num.push(b'+');
        strconv::append_float(&mut num, v, verb as u8, prec, 64);
        if num.len() > 1 && (num[1] == b'-' || num[1] == b'+') {
            num.remove(0);
        }
        if self.flags.space && num[0] == b'+' && !self.flags.plus {
            num[0] = b' ';
        }
        if num.len() > 1 && (num[1] == b'I' || num[1] == b'N') {
            let old_zero = self.flags.zero;
            self.flags.zero = false;
            let slice = if num[1] == b'N' && !self.flags.space && !self.flags.plus {
                &num[1..]
            } else {
                &num[..]
            };
            self.pad_bytes(slice);
            self.flags.zero = old_zero;
            return;
        }
        if self.flags.sharp && verb != 'b' {
            let mut digits = match verb {
                'v' | 'g' | 'G' | 'x' => {
                    if prec == -1 {
                        6
                    } else {
                        prec
                    }
                }
                _ => 0,
            };
            let mut tail = Vec::new();
            let mut has_dot = false;
            let mut saw_nonzero = false;
            let mut i = 1usize;
            while i < num.len() {
                match num[i] {
                    b'.' => has_dot = true,
                    b'p' | b'P' => {
                        tail.extend_from_slice(&num[i..]);
                        num.truncate(i);
                        break;
                    }
                    b'e' | b'E' if verb != 'x' && verb != 'X' => {
                        tail.extend_from_slice(&num[i..]);
                        num.truncate(i);
                        break;
                    }
                    b => {
                        if b != b'0' {
                            saw_nonzero = true;
                        }
                        if saw_nonzero {
                            digits -= 1;
                        }
                    }
                }
                i += 1;
            }
            if !has_dot {
                if num.len() == 2 && num[1] == b'0' {
                    digits -= 1;
                }
                num.push(b'.');
            }
            while digits > 0 {
                num.push(b'0');
                digits -= 1;
            }
            num.extend_from_slice(&tail);
        }

        if self.flags.plus || num[0] != b'+' {
            if self.flags.zero
                && !self.flags.minus
                && self.flags.wid_present
                && self.wid > num.len()
            {
                self.buf.push(num[0]);
                self.write_padding(self.wid - num.len());
                self.buf.extend_from_slice(&num[1..]);
                return;
            }
            self.pad_bytes(&num);
            return;
        }
        self.pad_bytes(&num[1..]);
    }

    fn fmt_complex(&mut self, re: f64, im: f64, verb: char) {
        match verb {
            'v' | 'b' | 'g' | 'G' | 'x' | 'X' | 'f' | 'F' | 'e' | 'E' => {
                let old_plus = self.flags.plus;
                self.buf.push(b'(');
                self.fmt_float_verb(re, verb);
                self.flags.plus = true;
                self.fmt_float_verb(im, verb);
                self.buf.extend_from_slice(b"i)");
                self.flags.plus = old_plus;
            }
            _ => self.bad_verb(verb, &FmtValue::Complex(re, im)),
        }
    }

    fn fmt_float_verb(&mut self, v: f64, verb: char) {
        match verb {
            'v' => self.fmt_float(v, 'g', -1),
            'b' | 'g' | 'G' | 'x' | 'X' => self.fmt_float(v, verb, -1),
            'f' | 'e' | 'E' => self.fmt_float(v, verb, 6),
            'F' => self.fmt_float(v, 'f', 6),
            _ => self.bad_verb(verb, &FmtValue::Float(v)),
        }
    }

    fn bad_verb(&mut self, verb: char, arg: &FmtValue) {
        self.buf.extend_from_slice(b"%!");
        let mut cbuf = [0u8; 4];
        self.buf
            .extend_from_slice(verb.encode_utf8(&mut cbuf).as_bytes());
        self.buf.push(b'(');
        match arg {
            FmtValue::Nil => self.buf.extend_from_slice(b"<nil>"),
            _ => {
                self.buf.extend_from_slice(arg.type_name().as_bytes());
                self.buf.push(b'=');
                self.print_arg(arg, 'v');
            }
        }
        self.buf.push(b')');
    }

    fn print_uint8(&mut self, b: u8, verb: char) {
        let u = u64::from(b);
        match verb {
            'v' | 'd' => self.fmt_integer(u, 10, false, verb, LDIGITS),
            'b' => self.fmt_integer(u, 2, false, verb, LDIGITS),
            'o' | 'O' => self.fmt_integer(u, 8, false, verb, LDIGITS),
            'x' => self.fmt_integer(u, 16, false, verb, LDIGITS),
            'X' => self.fmt_integer(u, 16, false, verb, UDIGITS),
            'c' => self.fmt_c(u),
            'q' => self.fmt_qc(u),
            'U' => self.fmt_unicode(u),
            _ => {
                self.buf.extend_from_slice(b"%!");
                let mut cbuf = [0u8; 4];
                self.buf
                    .extend_from_slice(verb.encode_utf8(&mut cbuf).as_bytes());
                self.buf.extend_from_slice(b"(uint8=");
                self.fmt_integer(u, 10, false, 'v', LDIGITS);
                self.buf.push(b')');
            }
        }
    }

    fn print_arg(&mut self, arg: &FmtValue, verb: char) {
        if verb == 'T' {
            if matches!(arg, FmtValue::Nil) {
                self.pad_str("<nil>");
            } else {
                self.fmt_s(arg.type_name());
            }
            return;
        }
        match arg {
            FmtValue::Nil => {
                if verb == 'v' {
                    self.pad_str("<nil>");
                } else {
                    self.bad_verb(verb, arg);
                }
            }
            FmtValue::Bool(v) => match verb {
                't' | 'v' => self.fmt_boolean(*v),
                _ => self.bad_verb(verb, arg),
            },
            FmtValue::Int(v) => self.print_int(*v as u64, true, verb),
            FmtValue::Uint(v) => self.print_int(*v, false, verb),
            FmtValue::Float(v) => self.fmt_float_verb(*v, verb),
            FmtValue::Complex(re, im) => self.fmt_complex(*re, *im, verb),
            FmtValue::Str(s) => match verb {
                'v' => {
                    if self.flags.sharp_v {
                        self.fmt_q(s);
                    } else {
                        self.fmt_s(s);
                    }
                }
                's' => self.fmt_s(s),
                'x' => self.fmt_sbx(s.as_bytes(), LDIGITS),
                'X' => self.fmt_sbx(s.as_bytes(), UDIGITS),
                'q' => self.fmt_q(s),
                _ => self.bad_verb(verb, arg),
            },
            FmtValue::Bytes(b) => match verb {
                's' => {
                    let sliced = if self.flags.prec_present {
                        strconv::truncate_bytes_runes(b, self.prec)
                    } else {
                        b.as_slice()
                    };
                    let s = strconv::bytes_to_string_go(sliced);
                    self.pad_str(&s);
                }
                'q' => self.fmt_q_bytes(b),
                'x' => self.fmt_sbx(b, LDIGITS),
                'X' => self.fmt_sbx(b, UDIGITS),
                'v' if self.flags.sharp_v => {
                    self.buf.extend_from_slice(b"[]byte{");
                    for (i, &byte) in b.iter().enumerate() {
                        if i > 0 {
                            self.buf.extend_from_slice(b", ");
                        }
                        self.print_int(u64::from(byte), false, 'v');
                    }
                    self.buf.push(b'}');
                }
                _ => {
                    self.buf.push(b'[');
                    for (i, &byte) in b.iter().enumerate() {
                        if i > 0 {
                            self.buf.push(b' ');
                        }
                        self.print_uint8(byte, verb);
                    }
                    self.buf.push(b']');
                }
            },
            FmtValue::Slice(items) => {
                if self.flags.sharp_v {
                    self.buf.extend_from_slice(b"[]interface {}{");
                    for (i, item) in items.iter().enumerate() {
                        if i > 0 {
                            self.buf.extend_from_slice(b", ");
                        }
                        if matches!(item, FmtValue::Nil) {
                            self.buf.extend_from_slice(b"interface {}(nil)");
                        } else {
                            self.print_arg(item, verb);
                        }
                    }
                    self.buf.push(b'}');
                } else {
                    self.buf.push(b'[');
                    for (i, item) in items.iter().enumerate() {
                        if i > 0 {
                            self.buf.push(b' ');
                        }
                        if matches!(item, FmtValue::Nil) {
                            self.buf.extend_from_slice(b"<nil>");
                        } else {
                            self.print_arg(item, verb);
                        }
                    }
                    self.buf.push(b']');
                }
            }
            FmtValue::Map(m) => {
                if self.flags.sharp_v {
                    self.buf.extend_from_slice(b"map[string]interface {}{");
                    for (i, (k, v)) in m.iter().enumerate() {
                        if i > 0 {
                            self.buf.extend_from_slice(b", ");
                        }
                        self.fmt_q(k);
                        self.buf.push(b':');
                        if matches!(v, FmtValue::Nil) {
                            self.buf.extend_from_slice(b"interface {}(nil)");
                        } else {
                            self.print_arg(v, verb);
                        }
                    }
                    self.buf.push(b'}');
                } else {
                    self.buf.extend_from_slice(b"map[");
                    for (i, (k, v)) in m.iter().enumerate() {
                        if i > 0 {
                            self.buf.push(b' ');
                        }
                        self.print_arg(&FmtValue::Str(k.clone()), verb);
                        self.buf.push(b':');
                        if matches!(v, FmtValue::Nil) {
                            self.buf.extend_from_slice(b"<nil>");
                        } else {
                            self.print_arg(v, verb);
                        }
                    }
                    self.buf.push(b']');
                }
            }
            FmtValue::StringMap(m) => {
                if self.flags.sharp_v {
                    self.buf.extend_from_slice(b"map[string]string{");
                    for (i, (k, v)) in m.iter().enumerate() {
                        if i > 0 {
                            self.buf.extend_from_slice(b", ");
                        }
                        self.fmt_q(k);
                        self.buf.push(b':');
                        self.fmt_q(v);
                    }
                    self.buf.push(b'}');
                } else {
                    self.buf.extend_from_slice(b"map[");
                    for (i, (k, v)) in m.iter().enumerate() {
                        if i > 0 {
                            self.buf.push(b' ');
                        }
                        self.print_arg(&FmtValue::Str(k.clone()), verb);
                        self.buf.push(b':');
                        self.print_arg(&FmtValue::Str(v.clone()), verb);
                    }
                    self.buf.push(b']');
                }
            }
            FmtValue::Custom {
                string_val,
                go_string_val,
                ..
            } => match verb {
                'v' => {
                    if self.flags.sharp_v {
                        self.fmt_s(go_string_val);
                    } else {
                        self.fmt_s(string_val);
                    }
                }
                's' => self.fmt_s(string_val),
                'q' => self.fmt_q(string_val),
                'x' => self.fmt_sbx(string_val.as_bytes(), LDIGITS),
                'X' => self.fmt_sbx(string_val.as_bytes(), UDIGITS),
                _ => self.bad_verb(verb, arg),
            },
        }
    }

    fn print_int(&mut self, u: u64, is_signed: bool, verb: char) {
        if self.flags.sharp_v && verb == 'v' {
            if is_signed {
                self.fmt_integer(u, 10, true, 'd', LDIGITS);
            } else {
                let saved = self.flags.sharp;
                self.flags.sharp = true;
                self.fmt_integer(u, 16, false, 'x', LDIGITS);
                self.flags.sharp = saved;
            }
            return;
        }
        match verb {
            'v' | 'd' => self.fmt_integer(u, 10, is_signed, verb, LDIGITS),
            'b' => self.fmt_integer(u, 2, is_signed, verb, LDIGITS),
            'o' | 'O' => self.fmt_integer(u, 8, is_signed, verb, LDIGITS),
            'x' => self.fmt_integer(u, 16, is_signed, verb, LDIGITS),
            'X' => self.fmt_integer(u, 16, is_signed, verb, UDIGITS),
            'c' => self.fmt_c(u),
            'q' => self.fmt_qc(u),
            'U' => self.fmt_unicode(u),
            _ => {
                let val = if is_signed {
                    FmtValue::Int(u as i64)
                } else {
                    FmtValue::Uint(u)
                };
                self.bad_verb(verb, &val);
            }
        }
    }

    fn do_print(&mut self, args: &[FmtValue], add_spaces: bool) {
        let mut prev_string = false;
        for (idx, arg) in args.iter().enumerate() {
            let is_str = arg.is_string_like();
            if idx > 0 && (add_spaces || (!is_str && !prev_string)) {
                self.buf.push(b' ');
            }
            self.clear_flags();
            self.print_arg(arg, 'v');
            prev_string = is_str;
        }
        if add_spaces {
            self.buf.push(b'\n');
        }
    }

    fn parse_arg_number(format: &[u8]) -> (usize, usize, bool) {
        // format[0] == b'['
        if format.len() < 3 {
            return (0, 1, false);
        }
        for i in 1..format.len() {
            if format[i] == b']' {
                let (width, ok, newi) = parse_num(format, 1, i);
                if !ok || newi != i {
                    return (0, i + 1, false);
                }
                return (width.wrapping_sub(1), i + 1, width >= 1);
            }
        }
        (0, 1, false)
    }

    fn arg_number(
        &mut self,
        arg_num: usize,
        format: &[u8],
        i: usize,
        num_args: usize,
    ) -> (usize, usize, bool) {
        if i >= format.len() || format[i] != b'[' {
            return (arg_num, i, false);
        }
        self.reordered = true;
        let (index, wid, ok) = Self::parse_arg_number(&format[i..]);
        if ok && index < num_args {
            return (index, i + wid, true);
        }
        self.good_arg_num = false;
        (arg_num, i + wid, ok)
    }

    fn do_printf(&mut self, format: &str, args: &[FmtValue]) {
        let bytes = format.as_bytes();
        let end = bytes.len();
        let mut arg_num = 0usize;
        let mut after_index: bool;
        self.reordered = false;

        let mut i = 0usize;
        while i < end {
            self.good_arg_num = true;
            let last_i = i;
            while i < end && bytes[i] != b'%' {
                i += 1;
            }
            if i > last_i {
                self.buf.extend_from_slice(&bytes[last_i..i]);
            }
            if i >= end {
                break;
            }
            i += 1; // skip '%'

            self.clear_flags();
            while i < end {
                match bytes[i] {
                    b'#' => self.flags.sharp = true,
                    b'0' => self.flags.zero = !self.flags.minus,
                    b'+' => self.flags.plus = true,
                    b'-' => {
                        self.flags.minus = true;
                        self.flags.zero = false;
                    }
                    b' ' => self.flags.space = true,
                    _ => break,
                }
                i += 1;
            }

            let (new_arg, new_i, aidx) = self.arg_number(arg_num, bytes, i, args.len());
            arg_num = new_arg;
            i = new_i;
            after_index = aidx;

            // Width
            if i < end && bytes[i] == b'*' {
                i += 1;
                if arg_num >= args.len() {
                    self.buf.extend_from_slice(b"%!(BADWIDTH)");
                    self.flags.wid_present = false;
                } else if let Some(w) = args[arg_num].as_int()
                    && (-1_000_000..=1_000_000).contains(&w)
                {
                    self.flags.wid_present = true;
                    if w < 0 {
                        self.wid = w.unsigned_abs() as usize;
                        self.flags.minus = true;
                        self.flags.zero = false;
                    } else {
                        self.wid = w as usize;
                    }
                    arg_num += 1;
                } else {
                    self.buf.extend_from_slice(b"%!(BADWIDTH)");
                    self.flags.wid_present = false;
                    arg_num += 1;
                }
                after_index = false;
            } else {
                let (w, ok, ni) = parse_num(bytes, i, end);
                if ok {
                    self.wid = w;
                    self.flags.wid_present = true;
                    if after_index {
                        self.good_arg_num = false;
                    }
                }
                i = ni;
            }

            // Precision
            if i < end && bytes[i] == b'.' {
                if after_index {
                    self.good_arg_num = false;
                }
                i += 1;
                let (new_arg, new_i, aidx) = self.arg_number(arg_num, bytes, i, args.len());
                arg_num = new_arg;
                i = new_i;
                after_index = aidx;
                if i < end && bytes[i] == b'*' {
                    i += 1;
                    if arg_num >= args.len() {
                        self.buf.extend_from_slice(b"%!(BADPREC)");
                        self.flags.prec_present = false;
                    } else if let Some(p) = args[arg_num].as_int()
                        && (0..=1_000_000).contains(&p)
                    {
                        self.prec = p as usize;
                        self.flags.prec_present = true;
                        arg_num += 1;
                    } else {
                        self.buf.extend_from_slice(b"%!(BADPREC)");
                        self.flags.prec_present = false;
                        arg_num += 1;
                    }
                    after_index = false;
                } else {
                    let (p, ok, ni) = parse_num(bytes, i, end);
                    self.prec = if ok { p } else { 0 };
                    self.flags.prec_present = true;
                    i = ni;
                }
            }

            if !after_index {
                let (new_arg, new_i, _) = self.arg_number(arg_num, bytes, i, args.len());
                arg_num = new_arg;
                i = new_i;
            }

            if i >= end {
                self.buf.extend_from_slice(b"%!(NOVERB)");
                break;
            }

            let verb = format[i..].chars().next().unwrap();
            i += verb.len_utf8();

            if verb == '%' {
                self.buf.push(b'%');
            } else if !self.good_arg_num {
                self.buf.extend_from_slice(b"%!");
                let mut cbuf = [0u8; 4];
                self.buf
                    .extend_from_slice(verb.encode_utf8(&mut cbuf).as_bytes());
                self.buf.extend_from_slice(b"(BADINDEX)");
            } else if arg_num >= args.len() {
                self.buf.extend_from_slice(b"%!");
                let mut cbuf = [0u8; 4];
                self.buf
                    .extend_from_slice(verb.encode_utf8(&mut cbuf).as_bytes());
                self.buf.extend_from_slice(b"(MISSING)");
            } else {
                if verb == 'v' {
                    self.flags.sharp_v = self.flags.sharp;
                    self.flags.sharp = false;
                    self.flags.plus_v = self.flags.plus;
                    self.flags.plus = false;
                }
                self.print_arg(&args[arg_num], verb);
                arg_num += 1;
            }
        }

        if !self.reordered && arg_num < args.len() {
            self.clear_flags();
            self.buf.extend_from_slice(b"%!(EXTRA ");
            for (k, arg) in args[arg_num..].iter().enumerate() {
                if k > 0 {
                    self.buf.extend_from_slice(b", ");
                }
                if matches!(arg, FmtValue::Nil) {
                    self.buf.extend_from_slice(b"<nil>");
                } else {
                    self.buf.extend_from_slice(arg.type_name().as_bytes());
                    self.buf.push(b'=');
                    self.print_arg(arg, 'v');
                }
            }
            self.buf.push(b')');
        }
    }
}

fn parse_num(s: &[u8], mut start: usize, end: usize) -> (usize, bool, usize) {
    const TOO_LARGE: usize = 1_000_000;
    let mut num = 0usize;
    let mut isnum = false;
    while start < end && s[start].is_ascii_digit() {
        if num > TOO_LARGE {
            return (0, false, end);
        }
        num = num * 10 + (s[start] - b'0') as usize;
        isnum = true;
        start += 1;
    }
    (num, isnum, start)
}
