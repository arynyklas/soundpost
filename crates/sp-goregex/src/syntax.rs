// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Owned RE2 / Go `regexp/syntax` parser, AST, simplifier, and canonical pattern serializer.

use std::fmt;

use crate::unicode::{
    Edition, MAX_RUNE, append_folded_range, clean_ranges, negate_ranges, resolve_unicode_class,
};

/// Maximum repeat count allowed by Go `regexp/syntax` (`a{1000}` ok, `a{1001}` rejected).
pub const MAX_REPEAT: i32 = 1000;
/// Maximum AST nesting depth matching Go `regexp/syntax`.
pub const MAX_DEPTH: usize = 1000;

/// Exact Go `regexp/syntax.ErrorCode` strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    InvalidCharClass,
    InvalidCharRange,
    InvalidEscape,
    InvalidNamedCapture,
    InvalidPerlOp,
    InvalidRepeatOp,
    InvalidRepeatSize,
    InvalidUtf8,
    MissingBracket,
    MissingParen,
    MissingRepeatArgument,
    TrailingBackslash,
    UnexpectedParen,
    NestingDepth,
}

impl ErrorCode {
    /// Exact Go `regexp/syntax` error code string.
    pub const fn as_go_str(self) -> &'static str {
        match self {
            Self::InvalidCharClass => "invalid character class",
            Self::InvalidCharRange => "invalid character class range",
            Self::InvalidEscape => "invalid escape sequence",
            Self::InvalidNamedCapture => "invalid named capture",
            Self::InvalidPerlOp => "invalid or unsupported Perl syntax",
            Self::InvalidRepeatOp => "invalid nested repetition operator",
            Self::InvalidRepeatSize => "invalid repeat count",
            Self::InvalidUtf8 => "invalid UTF-8",
            Self::MissingBracket => "missing closing ]",
            Self::MissingParen => "missing closing )",
            Self::MissingRepeatArgument => "missing argument to repetition operator",
            Self::TrailingBackslash => "trailing backslash at end of expression",
            Self::UnexpectedParen => "unexpected )",
            Self::NestingDepth => "expression nests too deeply",
        }
    }
}

/// Regex syntax error matching Go `regexp/syntax.Error`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyntaxError {
    pub code: ErrorCode,
    pub expr: String,
}

impl fmt::Display for SyntaxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "error parsing regexp: {}: `{}`",
            self.code.as_go_str(),
            self.expr
        )
    }
}

impl std::error::Error for SyntaxError {}

/// Parser flags matching Go `regexp/syntax.Flags`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flags {
    pub fold_case: bool,
    pub dot_nl: bool,
    pub multiline: bool,
    pub non_greedy: bool,
    /// True for Go 1.26 `stdsyntax` (`Compile`), false for Grafana `forksyntax` (`CompileLabel`).
    pub allow_go126_aliases: bool,
}

impl Flags {
    /// Standard Go `regexp.Compile` (`syntax.Perl`: `^`/`$` are text-only, `.` excludes `\n`).
    pub const PERL: Self = Self {
        fold_case: false,
        dot_nl: false,
        multiline: false,
        non_greedy: false,
        allow_go126_aliases: true,
    };

    /// PromQL/LogQL label matcher flags (`forksyntax.Perl | forksyntax.DotNL`).
    pub const PERL_DOT_NL: Self = Self {
        fold_case: false,
        dot_nl: true,
        multiline: false,
        non_greedy: false,
        allow_go126_aliases: false,
    };
}

/// Empty-width assertion flags (matches Go `regexp/syntax.EmptyOp`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmptyOp {
    BeginLine,
    EndLine,
    BeginText,
    EndText,
    WordBoundary,
    NoWordBoundary,
}

/// RE2 abstract syntax tree node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    EmptyMatch,
    NoMatch,
    Literal {
        chars: Vec<u32>,
        fold_case: bool,
    },
    CharClass(Vec<(u32, u32)>),
    AnyCharNotNL,
    AnyChar,
    Empty(EmptyOp),
    Capture {
        cap: usize,
        name: Option<String>,
        sub: Box<Expr>,
    },
    Star {
        sub: Box<Expr>,
        non_greedy: bool,
    },
    Plus {
        sub: Box<Expr>,
        non_greedy: bool,
    },
    Quest {
        sub: Box<Expr>,
        non_greedy: bool,
    },
    Repeat {
        sub: Box<Expr>,
        min: i32,
        max: i32, // -1 means unbounded
        non_greedy: bool,
    },
    Concat(Vec<Expr>),
    Alternate(Vec<Expr>),
}

/// Parsed regex AST together with capture metadata.
#[derive(Clone, Debug)]
pub struct ParsedExpr {
    pub root: Expr,
    pub num_cap: usize,
    pub cap_names: Vec<String>,
}

/// Parses raw pattern bytes, rejecting invalid UTF-8 with [`ErrorCode::InvalidUtf8`].
pub fn parse_bytes(
    edition: Edition,
    pattern: &[u8],
    flags: Flags,
) -> Result<ParsedExpr, SyntaxError> {
    let s = std::str::from_utf8(pattern).map_err(|_| SyntaxError {
        code: ErrorCode::InvalidUtf8,
        expr: String::from_utf8_lossy(pattern).into_owned(),
    })?;
    parse(edition, s, flags)
}

/// Parses a UTF-8 regex pattern into an AST using `edition` and `flags`.
pub fn parse(edition: Edition, pattern: &str, flags: Flags) -> Result<ParsedExpr, SyntaxError> {
    let mut p = Parser {
        edition,
        src: pattern,
        pos: 0,
        flags,
        num_cap: 0,
        cap_names: vec![String::new()],
        depth: 0,
    };
    let root = p.parse_alternate()?;
    if p.pos < p.src.len() {
        return Err(SyntaxError {
            code: ErrorCode::UnexpectedParen,
            expr: p.src.to_string(),
        });
    }
    Ok(ParsedExpr {
        root,
        num_cap: p.num_cap,
        cap_names: p.cap_names,
    })
}

struct Parser<'a> {
    edition: Edition,
    src: &'a str,
    pos: usize,
    flags: Flags,
    num_cap: usize,
    cap_names: Vec<String>,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn next_char(&mut self) -> Option<char> {
        let ch = self.peek()?;
        self.pos += ch.len_utf8();
        Some(ch)
    }

    fn err(&self, code: ErrorCode, expr: &str) -> SyntaxError {
        SyntaxError {
            code,
            expr: expr.to_string(),
        }
    }

    fn parse_alternate(&mut self) -> Result<Expr, SyntaxError> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(self.err(ErrorCode::NestingDepth, self.src));
        }
        let saved_flags = self.flags;
        let mut branches = Vec::new();
        branches.push(self.parse_concat()?);
        while self.peek() == Some('|') {
            self.pos += 1;
            branches.push(self.parse_concat()?);
        }
        self.flags = saved_flags;
        self.depth -= 1;
        if branches.len() == 1 {
            Ok(branches.pop().unwrap())
        } else {
            Ok(Expr::Alternate(branches))
        }
    }

    fn parse_concat(&mut self) -> Result<Expr, SyntaxError> {
        let mut items: Vec<Expr> = Vec::new();
        let mut last_was_repeat = false;
        while let Some(ch) = self.peek() {
            match ch {
                '|' | ')' => break,
                '*' | '+' | '?' => {
                    let op_start = self.pos;
                    self.pos += 1;
                    let mut non_greedy = self.flags.non_greedy;
                    if self.peek() == Some('?') {
                        self.pos += 1;
                        non_greedy = !non_greedy;
                    }
                    let op_str = &self.src[op_start..self.pos];
                    let Some(mut prev) = items.pop() else {
                        return Err(self.err(ErrorCode::MissingRepeatArgument, op_str));
                    };
                    if last_was_repeat {
                        return Err(self.err(ErrorCode::InvalidRepeatOp, op_str));
                    }
                    if let Expr::Literal {
                        ref mut chars,
                        fold_case,
                    } = prev
                        && chars.len() > 1
                    {
                        let last = chars.pop().unwrap();
                        items.push(prev);
                        prev = Expr::Literal {
                            chars: vec![last],
                            fold_case,
                        };
                    }
                    let wrapped = match ch {
                        '*' => Expr::Star {
                            sub: Box::new(prev),
                            non_greedy,
                        },
                        '+' => Expr::Plus {
                            sub: Box::new(prev),
                            non_greedy,
                        },
                        '?' => Expr::Quest {
                            sub: Box::new(prev),
                            non_greedy,
                        },
                        _ => unreachable!(),
                    };
                    items.push(wrapped);
                    last_was_repeat = true;
                }
                '{' => {
                    if let Some((min, max, end_pos, _raw_span)) = self.try_parse_repeat_brace()? {
                        let op_start = self.pos;
                        self.pos = end_pos;
                        let mut non_greedy = self.flags.non_greedy;
                        if self.peek() == Some('?') {
                            self.pos += 1;
                            non_greedy = !non_greedy;
                        }
                        let op_str = &self.src[op_start..self.pos];
                        let Some(mut prev) = items.pop() else {
                            return Err(self.err(ErrorCode::MissingRepeatArgument, op_str));
                        };
                        if last_was_repeat {
                            return Err(self.err(ErrorCode::InvalidRepeatOp, op_str));
                        }
                        if let Expr::Literal {
                            ref mut chars,
                            fold_case,
                        } = prev
                            && chars.len() > 1
                        {
                            let last = chars.pop().unwrap();
                            items.push(prev);
                            prev = Expr::Literal {
                                chars: vec![last],
                                fold_case,
                            };
                        }
                        let repeat_expr = Expr::Repeat {
                            sub: Box::new(prev),
                            min,
                            max,
                            non_greedy,
                        };
                        if (min >= 2 || max >= 2) && !repeat_is_valid(&repeat_expr, MAX_REPEAT) {
                            return Err(self.err(ErrorCode::InvalidRepeatSize, op_str));
                        }
                        items.push(repeat_expr);
                        last_was_repeat = true;
                    } else {
                        self.pos += 1;
                        self.push_literal(&mut items, '{' as u32);
                        last_was_repeat = false;
                    }
                }
                '^' => {
                    self.pos += 1;
                    let op = if self.flags.multiline {
                        EmptyOp::BeginLine
                    } else {
                        EmptyOp::BeginText
                    };
                    items.push(Expr::Empty(op));
                    last_was_repeat = false;
                }
                '$' => {
                    self.pos += 1;
                    let op = if self.flags.multiline {
                        EmptyOp::EndLine
                    } else {
                        EmptyOp::EndText
                    };
                    items.push(Expr::Empty(op));
                    last_was_repeat = false;
                }
                '.' => {
                    self.pos += 1;
                    items.push(if self.flags.dot_nl {
                        Expr::AnyChar
                    } else {
                        Expr::AnyCharNotNL
                    });
                    last_was_repeat = false;
                }
                '(' => {
                    if let Some(expr) = self.parse_group()? {
                        items.push(expr);
                        last_was_repeat = false;
                    }
                }
                '[' => {
                    let cls = self.parse_char_class()?;
                    items.push(cls);
                    last_was_repeat = false;
                }
                '\\' => {
                    let atom = self.parse_backslash()?;
                    match atom {
                        BackslashAtom::Literal(c) => self.push_literal(&mut items, c),
                        BackslashAtom::LiteralSeq(cs) => {
                            for c in cs {
                                self.push_literal(&mut items, c);
                            }
                        }
                        BackslashAtom::Expr(e) => items.push(e),
                    }
                    last_was_repeat = false;
                }
                _ => {
                    self.next_char();
                    self.push_literal(&mut items, ch as u32);
                    last_was_repeat = false;
                }
            }
        }
        if items.is_empty() {
            Ok(Expr::EmptyMatch)
        } else if items.len() == 1 {
            Ok(items.pop().unwrap())
        } else {
            Ok(Expr::Concat(items))
        }
    }

    fn push_literal(&self, items: &mut Vec<Expr>, c: u32) {
        if let Some(Expr::Literal { chars, fold_case }) = items.last_mut()
            && *fold_case == self.flags.fold_case
        {
            chars.push(c);
            return;
        }
        items.push(Expr::Literal {
            chars: vec![c],
            fold_case: self.flags.fold_case,
        });
    }

    fn try_parse_repeat_brace(&self) -> Result<Option<(i32, i32, usize, &'a str)>, SyntaxError> {
        let start = self.pos;
        let bytes = self.src.as_bytes();
        let mut i = start + 1; // skip '{'
        let min_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == min_start {
            return Ok(None);
        }
        let min_str = &self.src[min_start..i];
        let mut max_str: Option<&str> = None;
        let mut has_comma = false;
        if i < bytes.len() && bytes[i] == b',' {
            has_comma = true;
            i += 1;
            let max_start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i > max_start {
                max_str = Some(&self.src[max_start..i]);
            }
        }
        if i >= bytes.len() || bytes[i] != b'}' {
            return Ok(None);
        }
        i += 1;
        let raw = &self.src[start..i];
        let min = parse_repeat_int(min_str);
        if !(0..=MAX_REPEAT).contains(&min) {
            return Err(self.err(ErrorCode::InvalidRepeatSize, raw));
        }
        let max = if !has_comma {
            min
        } else if let Some(ms) = max_str {
            let mv = parse_repeat_int(ms);
            if !(0..=MAX_REPEAT).contains(&mv) || mv < min {
                return Err(self.err(ErrorCode::InvalidRepeatSize, raw));
            }
            mv
        } else {
            -1
        };
        Ok(Some((min, max, i, raw)))
    }

    fn parse_group(&mut self) -> Result<Option<Expr>, SyntaxError> {
        let start = self.pos;
        self.pos += 1; // skip '('
        if self.rest().starts_with("?P<") {
            self.pos += 3;
            let name_start = self.pos;
            let Some(rel_end) = self.rest().find('>') else {
                return Err(self.err(ErrorCode::InvalidNamedCapture, &self.src[start..]));
            };
            let name = &self.src[name_start..name_start + rel_end];
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                return Err(self.err(
                    ErrorCode::InvalidNamedCapture,
                    &self.src[start..name_start + rel_end + 1],
                ));
            }
            self.pos = name_start + rel_end + 1;
            self.num_cap += 1;
            let cap = self.num_cap;
            self.cap_names.push(name.to_string());
            let sub = self.parse_alternate()?;
            if self.peek() != Some(')') {
                return Err(self.err(ErrorCode::MissingParen, self.src));
            }
            self.pos += 1;
            return Ok(Some(Expr::Capture {
                cap,
                name: Some(name.to_string()),
                sub: Box::new(sub),
            }));
        }
        if self.peek() == Some('?') {
            self.pos += 1; // skip '?'
            let mut new_flags = self.flags;
            let mut negate = false;
            let mut saw_flag = false;
            while let Some(c) = self.peek() {
                match c {
                    'i' => {
                        new_flags.fold_case = !negate;
                        saw_flag = true;
                        self.pos += 1;
                    }
                    'm' => {
                        new_flags.multiline = !negate;
                        saw_flag = true;
                        self.pos += 1;
                    }
                    's' => {
                        new_flags.dot_nl = !negate;
                        saw_flag = true;
                        self.pos += 1;
                    }
                    'U' => {
                        new_flags.non_greedy = !negate;
                        saw_flag = true;
                        self.pos += 1;
                    }
                    '-' if !negate => {
                        negate = true;
                        saw_flag = false;
                        self.pos += 1;
                    }
                    ':' => {
                        if negate && !saw_flag {
                            return Err(
                                self.err(ErrorCode::InvalidPerlOp, &self.src[start..self.pos + 1])
                            );
                        }
                        self.pos += 1;
                        let saved = self.flags;
                        self.flags = new_flags;
                        let sub = self.parse_alternate()?;
                        self.flags = saved;
                        if self.peek() != Some(')') {
                            return Err(self.err(ErrorCode::MissingParen, self.src));
                        }
                        self.pos += 1;
                        return Ok(Some(sub));
                    }
                    ')' => {
                        if !saw_flag {
                            return Err(
                                self.err(ErrorCode::InvalidPerlOp, &self.src[start..self.pos + 1])
                            );
                        }
                        self.pos += 1;
                        self.flags = new_flags;
                        return Ok(None);
                    }
                    _ => {
                        let end = (self.pos + c.len_utf8()).min(self.src.len());
                        return Err(self.err(ErrorCode::InvalidPerlOp, &self.src[start..end]));
                    }
                }
            }
            return Err(self.err(ErrorCode::InvalidPerlOp, &self.src[start..]));
        }

        // Plain capturing group
        self.num_cap += 1;
        let cap = self.num_cap;
        self.cap_names.push(String::new());
        let sub = self.parse_alternate()?;
        if self.peek() != Some(')') {
            return Err(self.err(ErrorCode::MissingParen, self.src));
        }
        self.pos += 1;
        Ok(Some(Expr::Capture {
            cap,
            name: None,
            sub: Box::new(sub),
        }))
    }

    fn parse_char_class(&mut self) -> Result<Expr, SyntaxError> {
        let start = self.pos;
        self.pos += 1; // skip '['
        let mut negated = false;
        if self.peek() == Some('^') {
            negated = true;
            self.pos += 1;
        }
        let mut ranges: Vec<(u32, u32)> = Vec::new();
        let mut first = true;

        loop {
            let Some(ch) = self.peek() else {
                return Err(self.err(ErrorCode::MissingBracket, &self.src[start..]));
            };
            if ch == ']' && !first {
                self.pos += 1;
                break;
            }
            first = false;

            // POSIX class [:name:] (try_parse_posix_class already applies fold_case before negation)
            if ch == '['
                && self.rest().starts_with("[:")
                && let Some(cls_ranges) = self.try_parse_posix_class()?
            {
                ranges.extend(cls_ranges);
                continue;
            }

            // Perl/Unicode class escapes inside [...]
            if ch == '\\'
                && let Some(cls_ranges) = self.try_parse_class_escape()?
            {
                ranges.extend(cls_ranges);
                continue;
            }

            let lo_pos = self.pos;
            let lo = self.parse_class_char(start)?;

            // Check for range lo-hi
            if self.peek() == Some('-') && !self.rest()[1..].starts_with(']') {
                let dash_pos = self.pos;
                self.pos += 1; // skip '-'
                if self.peek().is_none() {
                    return Err(self.err(ErrorCode::MissingBracket, &self.src[start..]));
                }
                // Check if hi is a class escape (invalid range)
                if self.peek() == Some('\\') && self.is_multi_class_escape() {
                    return Err(
                        self.err(ErrorCode::InvalidCharRange, &self.src[lo_pos..self.pos + 2])
                    );
                }
                let hi = self.parse_class_char(start)?;
                if lo > hi {
                    return Err(self.err(ErrorCode::InvalidCharRange, &self.src[lo_pos..self.pos]));
                }
                if self.flags.fold_case {
                    append_folded_range(self.edition, lo, hi, &mut ranges);
                } else {
                    ranges.push((lo, hi));
                }
                let _ = dash_pos;
            } else if self.flags.fold_case {
                append_folded_range(self.edition, lo, lo, &mut ranges);
            } else {
                ranges.push((lo, lo));
            }
        }

        clean_ranges(&mut ranges);
        if negated {
            ranges = negate_ranges(&ranges);
        }
        Ok(Expr::CharClass(ranges))
    }

    fn parse_class_char(&mut self, class_start: usize) -> Result<u32, SyntaxError> {
        let Some(ch) = self.peek() else {
            return Err(self.err(ErrorCode::MissingBracket, &self.src[class_start..]));
        };
        if ch == '\\' {
            self.parse_escape_rune()
        } else {
            self.pos += ch.len_utf8();
            Ok(ch as u32)
        }
    }

    fn is_multi_class_escape(&self) -> bool {
        let b = self.rest().as_bytes();
        b.len() >= 2
            && b[0] == b'\\'
            && matches!(b[1], b'd' | b'D' | b's' | b'S' | b'w' | b'W' | b'p' | b'P')
    }

    fn try_parse_class_escape(&mut self) -> Result<Option<Vec<(u32, u32)>>, SyntaxError> {
        let b = self.rest().as_bytes();
        if b.len() < 2 || b[0] != b'\\' {
            return Ok(None);
        }
        match b[1] {
            b'd' => {
                self.pos += 2;
                Ok(Some(vec![(b'0' as u32, b'9' as u32)]))
            }
            b'D' => {
                self.pos += 2;
                Ok(Some(negate_ranges(&[(b'0' as u32, b'9' as u32)])))
            }
            b's' => {
                self.pos += 2;
                Ok(Some(vec![(0x09, 0x0A), (0x0C, 0x0D), (0x20, 0x20)]))
            }
            b'S' => {
                self.pos += 2;
                Ok(Some(negate_ranges(&[
                    (0x09, 0x0A),
                    (0x0C, 0x0D),
                    (0x20, 0x20),
                ])))
            }
            b'w' | b'W' => {
                let neg = b[1] == b'W';
                self.pos += 2;
                let mut ranges = vec![
                    (b'0' as u32, b'9' as u32),
                    (b'A' as u32, b'Z' as u32),
                    (b'_' as u32, b'_' as u32),
                    (b'a' as u32, b'z' as u32),
                ];
                if self.flags.fold_case {
                    let mut folded = Vec::new();
                    for &(lo, hi) in &ranges {
                        append_folded_range(self.edition, lo, hi, &mut folded);
                    }
                    clean_ranges(&mut folded);
                    ranges = folded;
                }
                if neg {
                    ranges = negate_ranges(&ranges);
                }
                Ok(Some(ranges))
            }
            b'p' | b'P' => {
                let ranges = self.parse_unicode_class()?;
                Ok(Some(ranges))
            }
            _ => Ok(None),
        }
    }

    fn parse_unicode_class(&mut self) -> Result<Vec<(u32, u32)>, SyntaxError> {
        let start = self.pos;
        let mut sign = if self.src.as_bytes()[self.pos + 1] == b'P' {
            -1
        } else {
            1
        };
        self.pos += 2;
        let Some(c) = self.peek() else {
            return Err(self.err(ErrorCode::InvalidCharRange, &self.src[start..]));
        };
        let mut name = if c != '{' {
            let s_start = self.pos;
            self.pos += c.len_utf8();
            &self.src[s_start..self.pos]
        } else {
            let Some(rel_end) = self.rest().find('}') else {
                return Err(self.err(ErrorCode::InvalidCharRange, &self.src[start..]));
            };
            let n = &self.src[self.pos + 1..self.pos + rel_end];
            self.pos += rel_end + 1;
            n
        };
        let seq = &self.src[start..self.pos];
        if let Some(stripped) = name.strip_prefix('^') {
            sign = -sign;
            name = stripped;
        }
        let Some(uc) = resolve_unicode_class(self.edition, name, self.flags.allow_go126_aliases)
        else {
            return Err(self.err(ErrorCode::InvalidCharRange, seq));
        };
        if uc.inverted {
            sign = -sign;
        }
        let mut tmp = uc.ranges;
        if self.flags.fold_case
            && let Some(fold) = uc.fold_ranges
        {
            tmp.extend(fold);
        }
        clean_ranges(&mut tmp);
        if sign < 0 {
            tmp = negate_ranges(&tmp);
        }
        Ok(tmp)
    }

    fn try_parse_posix_class(&mut self) -> Result<Option<Vec<(u32, u32)>>, SyntaxError> {
        let start = self.pos;
        let rest = self.rest();
        let Some(end_rel) = rest[2..].find(":]") else {
            return Ok(None);
        };
        let inner = &rest[2..2 + end_rel];
        let raw = &rest[..2 + end_rel + 2];
        let (neg, name) = match inner.strip_prefix('^') {
            Some(n) => (true, n),
            None => (false, inner),
        };
        let mut ranges: Vec<(u32, u32)> = match name {
            "alnum" => vec![
                (b'0' as u32, b'9' as u32),
                (b'A' as u32, b'Z' as u32),
                (b'a' as u32, b'z' as u32),
            ],
            "alpha" => vec![(b'A' as u32, b'Z' as u32), (b'a' as u32, b'z' as u32)],
            "ascii" => vec![(0x00, 0x7F)],
            "blank" => vec![(b'\t' as u32, b'\t' as u32), (b' ' as u32, b' ' as u32)],
            "cntrl" => vec![(0x00, 0x1F), (0x7F, 0x7F)],
            "digit" => vec![(b'0' as u32, b'9' as u32)],
            "graph" => vec![(0x21, 0x7E)],
            "lower" => vec![(b'a' as u32, b'z' as u32)],
            "print" => vec![(0x20, 0x7E)],
            "punct" => vec![(0x21, 0x2F), (0x3A, 0x40), (0x5B, 0x60), (0x7B, 0x7E)],
            "space" => vec![(0x09, 0x0D), (0x20, 0x20)],
            "upper" => vec![(b'A' as u32, b'Z' as u32)],
            "word" => vec![
                (b'0' as u32, b'9' as u32),
                (b'A' as u32, b'Z' as u32),
                (b'_' as u32, b'_' as u32),
                (b'a' as u32, b'z' as u32),
            ],
            "xdigit" => vec![
                (b'0' as u32, b'9' as u32),
                (b'A' as u32, b'F' as u32),
                (b'a' as u32, b'f' as u32),
            ],
            _ => return Err(self.err(ErrorCode::InvalidCharRange, raw)),
        };
        self.pos = start + 2 + end_rel + 2;
        if self.flags.fold_case {
            let mut folded = Vec::new();
            for &(lo, hi) in &ranges {
                append_folded_range(self.edition, lo, hi, &mut folded);
            }
            clean_ranges(&mut folded);
            ranges = folded;
        }
        if neg {
            ranges = negate_ranges(&ranges);
        }
        Ok(Some(ranges))
    }

    fn parse_backslash(&mut self) -> Result<BackslashAtom, SyntaxError> {
        let start = self.pos;
        if self.pos + 1 >= self.src.len() {
            return Err(self.err(ErrorCode::TrailingBackslash, &self.src[start..]));
        }
        let next = self.src[self.pos + 1..].chars().next().unwrap();
        match next {
            'A' => {
                self.pos += 2;
                Ok(BackslashAtom::Expr(Expr::Empty(EmptyOp::BeginText)))
            }
            'z' => {
                self.pos += 2;
                Ok(BackslashAtom::Expr(Expr::Empty(EmptyOp::EndText)))
            }
            'b' => {
                self.pos += 2;
                Ok(BackslashAtom::Expr(Expr::Empty(EmptyOp::WordBoundary)))
            }
            'B' => {
                self.pos += 2;
                Ok(BackslashAtom::Expr(Expr::Empty(EmptyOp::NoWordBoundary)))
            }
            'Q' => {
                self.pos += 2;
                let lit_end = match self.rest().find("\\E") {
                    Some(rel) => {
                        let s = &self.src[self.pos..self.pos + rel];
                        self.pos += rel + 2;
                        s
                    }
                    None => {
                        let s = self.rest();
                        self.pos = self.src.len();
                        s
                    }
                };
                Ok(BackslashAtom::LiteralSeq(
                    lit_end.chars().map(|c| c as u32).collect(),
                ))
            }
            'd' | 'D' | 's' | 'S' | 'w' | 'W' | 'p' | 'P' => {
                let mut ranges = self.try_parse_class_escape()?.unwrap();
                clean_ranges(&mut ranges);
                Ok(BackslashAtom::Expr(Expr::CharClass(ranges)))
            }
            _ => {
                let r = self.parse_escape_rune()?;
                Ok(BackslashAtom::Literal(r))
            }
        }
    }

    fn parse_escape_rune(&mut self) -> Result<u32, SyntaxError> {
        let start = self.pos;
        self.pos += 1; // skip '\'
        let Some(c) = self.next_char() else {
            return Err(self.err(ErrorCode::TrailingBackslash, &self.src[start..]));
        };
        match c {
            'a' => Ok(0x07),
            'f' => Ok(0x0C),
            'n' => Ok(0x0A),
            'r' => Ok(0x0D),
            't' => Ok(0x09),
            'v' => Ok(0x0B),
            '1'..='7' => {
                // Single non-zero digit is a backreference; unsupported in RE2.
                if !matches!(self.peek(), Some('0'..='7')) {
                    return Err(self.err(ErrorCode::InvalidEscape, &self.src[start..self.pos]));
                }
                let mut val = (c as u32) - ('0' as u32);
                for _ in 0..2 {
                    if let Some(d @ '0'..='7') = self.peek() {
                        val = val * 8 + ((d as u32) - ('0' as u32));
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                Ok(val)
            }
            '0' => {
                let mut val = 0u32;
                for _ in 0..2 {
                    if let Some(d @ '0'..='7') = self.peek() {
                        val = val * 8 + ((d as u32) - ('0' as u32));
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                Ok(val)
            }
            'x' => {
                if self.peek() == Some('{') {
                    self.pos += 1;
                    let hex_start = self.pos;
                    let mut val: u32 = 0;
                    let mut digits = 0usize;
                    while let Some(h) = self.peek() {
                        if h == '}' {
                            self.pos += 1;
                            if digits == 0 || val > MAX_RUNE {
                                return Err(
                                    self.err(ErrorCode::InvalidEscape, &self.src[start..self.pos])
                                );
                            }
                            return Ok(val);
                        }
                        let Some(d) = h.to_digit(16) else {
                            return Err(self.err(
                                ErrorCode::InvalidEscape,
                                &self.src[start..self.pos + h.len_utf8()],
                            ));
                        };
                        digits += 1;
                        val = val.saturating_mul(16).saturating_add(d);
                        if val > MAX_RUNE {
                            return Err(
                                self.err(ErrorCode::InvalidEscape, &self.src[start..self.pos + 1])
                            );
                        }
                        self.pos += 1;
                    }
                    let _ = hex_start;
                    Err(self.err(ErrorCode::InvalidEscape, &self.src[start..]))
                } else {
                    let mut val = 0u32;
                    for _ in 0..2 {
                        let Some(h) = self.next_char() else {
                            return Err(self.err(ErrorCode::InvalidEscape, &self.src[start..]));
                        };
                        let Some(d) = h.to_digit(16) else {
                            return Err(
                                self.err(ErrorCode::InvalidEscape, &self.src[start..self.pos])
                            );
                        };
                        val = val * 16 + d;
                    }
                    Ok(val)
                }
            }
            _ if (c as u32) < 128 && !c.is_ascii_alphanumeric() => Ok(c as u32),
            _ => Err(self.err(ErrorCode::InvalidEscape, &self.src[start..self.pos])),
        }
    }
}

enum BackslashAtom {
    Literal(u32),
    LiteralSeq(Vec<u32>),
    Expr(Expr),
}

fn parse_repeat_int(s: &str) -> i32 {
    let mut n: i32 = 0;
    for b in s.bytes() {
        n = n.saturating_mul(10).saturating_add((b - b'0') as i32);
        if n > MAX_REPEAT + 1 {
            return -1;
        }
    }
    n
}

/// Reports whether the nested repetition product of `expr` does not exceed `n`,
/// matching Go `regexp/syntax.repeatIsValid`.
fn repeat_is_valid(expr: &Expr, mut n: i32) -> bool {
    match expr {
        Expr::Repeat { sub, min, max, .. } => {
            let mut m = *max;
            if m == 0 {
                return true;
            }
            if m < 0 {
                m = *min;
            }
            if m > n {
                return false;
            }
            if m > 0 {
                n /= m;
            }
            repeat_is_valid(sub, n)
        }
        Expr::Capture { sub, .. }
        | Expr::Star { sub, .. }
        | Expr::Plus { sub, .. }
        | Expr::Quest { sub, .. } => repeat_is_valid(sub, n),
        Expr::Concat(subs) | Expr::Alternate(subs) => subs.iter().all(|s| repeat_is_valid(s, n)),
        Expr::EmptyMatch
        | Expr::NoMatch
        | Expr::Literal { .. }
        | Expr::CharClass(_)
        | Expr::AnyCharNotNL
        | Expr::AnyChar
        | Expr::Empty(_) => true,
    }
}

// ---------------------------------------------------------------------------
// Simplifier (matches Go regexp/syntax.Regexp.Simplify)
// ---------------------------------------------------------------------------

impl Expr {
    /// Simplifies counted repetitions `{m,n}` into finite concatenations/optionals/stars/pluses,
    /// matching Go `regexp/syntax.Regexp.Simplify`.
    pub fn simplify(&self) -> Expr {
        match self {
            Expr::Capture { cap, name, sub } => Expr::Capture {
                cap: *cap,
                name: name.clone(),
                sub: Box::new(sub.simplify()),
            },
            Expr::Concat(subs) => Expr::Concat(subs.iter().map(Expr::simplify).collect()),
            Expr::Alternate(subs) => Expr::Alternate(subs.iter().map(Expr::simplify).collect()),
            Expr::Star { sub, non_greedy } => Expr::Star {
                sub: Box::new(sub.simplify()),
                non_greedy: *non_greedy,
            },
            Expr::Plus { sub, non_greedy } => Expr::Plus {
                sub: Box::new(sub.simplify()),
                non_greedy: *non_greedy,
            },
            Expr::Quest { sub, non_greedy } => Expr::Quest {
                sub: Box::new(sub.simplify()),
                non_greedy: *non_greedy,
            },
            Expr::Repeat {
                sub,
                min,
                max,
                non_greedy,
            } => {
                let s = sub.simplify();
                if *min == 0 && *max == 0 {
                    return Expr::EmptyMatch;
                }
                if *max == -1 {
                    if *min == 0 {
                        return Expr::Star {
                            sub: Box::new(s),
                            non_greedy: *non_greedy,
                        };
                    }
                    if *min == 1 {
                        return Expr::Plus {
                            sub: Box::new(s),
                            non_greedy: *non_greedy,
                        };
                    }
                    let mut parts = Vec::with_capacity(*min as usize);
                    for _ in 0..(*min - 1) {
                        parts.push(s.clone());
                    }
                    parts.push(Expr::Plus {
                        sub: Box::new(s),
                        non_greedy: *non_greedy,
                    });
                    return Expr::Concat(parts);
                }
                if *min == 1 && *max == 1 {
                    return s;
                }
                let mut prefix = Vec::new();
                for _ in 0..*min {
                    prefix.push(s.clone());
                }
                if *max > *min {
                    let opt_count = (*max - *min) as usize;
                    let mut suffix = Expr::Quest {
                        sub: Box::new(s.clone()),
                        non_greedy: *non_greedy,
                    };
                    for _ in 1..opt_count {
                        suffix = Expr::Quest {
                            sub: Box::new(Expr::Concat(vec![s.clone(), suffix])),
                            non_greedy: *non_greedy,
                        };
                    }
                    prefix.push(suffix);
                }
                if prefix.len() == 1 {
                    prefix.pop().unwrap()
                } else {
                    Expr::Concat(prefix)
                }
            }
            other => other.clone(),
        }
    }

    /// Serializes the AST back into a Go `regexp/syntax`-equivalent pattern string
    /// (used by `compile_label` to form `^(?s:<simplified>)$`).
    pub fn to_pattern_string(&self) -> String {
        let mut out = String::new();
        self.write_pattern(&mut out);
        out
    }

    fn write_pattern(&self, out: &mut String) {
        match self {
            Expr::EmptyMatch => out.push_str("(?:)"),
            Expr::NoMatch => out.push_str("[^\\x00-\\x{10FFFF}]"),
            Expr::Literal { chars, fold_case } => {
                if *fold_case {
                    out.push_str("(?i:");
                }
                for &c in chars {
                    escape_pattern_rune(out, c);
                }
                if *fold_case {
                    out.push(')');
                }
            }
            Expr::CharClass(ranges) => {
                if ranges.is_empty() {
                    out.push_str("[^\\x00-\\x{10FFFF}]");
                } else {
                    out.push('[');
                    for &(lo, hi) in ranges {
                        escape_class_rune(out, lo);
                        if lo != hi {
                            out.push('-');
                            escape_class_rune(out, hi);
                        }
                    }
                    out.push(']');
                }
            }
            Expr::AnyCharNotNL => out.push_str("(?-s:.)"),
            Expr::AnyChar => out.push_str("(?s:.)"),
            Expr::Empty(op) => match op {
                EmptyOp::BeginLine => out.push_str("(?m:^)"),
                EmptyOp::EndLine => out.push_str("(?m:$)"),
                EmptyOp::BeginText => out.push_str("\\A"),
                EmptyOp::EndText => out.push_str("\\z"),
                EmptyOp::WordBoundary => out.push_str("\\b"),
                EmptyOp::NoWordBoundary => out.push_str("\\B"),
            },
            Expr::Capture { name, sub, .. } => {
                out.push('(');
                if let Some(n) = name {
                    out.push_str("?P<");
                    out.push_str(n);
                    out.push('>');
                }
                sub.write_pattern(out);
                out.push(')');
            }
            Expr::Star { sub, non_greedy } => {
                write_repeat_sub(out, sub);
                out.push('*');
                if *non_greedy {
                    out.push('?');
                }
            }
            Expr::Plus { sub, non_greedy } => {
                write_repeat_sub(out, sub);
                out.push('+');
                if *non_greedy {
                    out.push('?');
                }
            }
            Expr::Quest { sub, non_greedy } => {
                write_repeat_sub(out, sub);
                out.push('?');
                if *non_greedy {
                    out.push('?');
                }
            }
            Expr::Repeat {
                sub,
                min,
                max,
                non_greedy,
            } => {
                write_repeat_sub(out, sub);
                if *max < 0 {
                    out.push_str(&format!("{{{min},}}"));
                } else if *min == *max {
                    out.push_str(&format!("{{{min}}}"));
                } else {
                    out.push_str(&format!("{{{min},{max}}}"));
                }
                if *non_greedy {
                    out.push('?');
                }
            }
            Expr::Concat(subs) => {
                for s in subs {
                    if matches!(s, Expr::Alternate(_)) {
                        out.push_str("(?:");
                        s.write_pattern(out);
                        out.push(')');
                    } else {
                        s.write_pattern(out);
                    }
                }
            }
            Expr::Alternate(subs) => {
                for (i, s) in subs.iter().enumerate() {
                    if i > 0 {
                        out.push('|');
                    }
                    s.write_pattern(out);
                }
            }
        }
    }
}

fn write_repeat_sub(out: &mut String, sub: &Expr) {
    let needs_wrap = matches!(
        sub,
        Expr::Concat(_)
            | Expr::Alternate(_)
            | Expr::Star { .. }
            | Expr::Plus { .. }
            | Expr::Quest { .. }
            | Expr::Repeat { .. }
    ) || matches!(sub, Expr::Literal { chars, .. } if chars.len() > 1);
    if needs_wrap {
        out.push_str("(?:");
        sub.write_pattern(out);
        out.push(')');
    } else {
        sub.write_pattern(out);
    }
}

fn escape_pattern_rune(out: &mut String, r: u32) {
    if let Some(ch) = char::from_u32(r) {
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
        ) {
            out.push('\\');
            out.push(ch);
            return;
        }
        if r >= 0x20 && r != 0x7F {
            out.push(ch);
            return;
        }
    }
    out.push_str(&format!("\\x{{{r:x}}}"));
}

fn escape_class_rune(out: &mut String, r: u32) {
    if let Some(ch) = char::from_u32(r) {
        if matches!(ch, '\\' | '-' | '[' | ']' | '^') {
            out.push('\\');
            out.push(ch);
            return;
        }
        if r >= 0x20 && r != 0x7F {
            out.push(ch);
            return;
        }
    }
    out.push_str(&format!("\\x{{{r:x}}}"));
}
