// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Owned Go `text/template` lexer supporting `{{ ... }}`, `{{- ... -}}`, comments,
//! quoted/raw/rune literals, numbers, variables, fields, and pipelines.

use crate::error::TemplateError;

#[derive(Clone, Debug, PartialEq)]
pub enum TokenKind {
    Text(String),
    LeftDelim,
    RightDelim,
    Pipe,
    Declare, // :=
    Assign,  // =
    Comma,
    LeftParen,
    RightParen,
    Dot,
    Field(String),    // .Ident (without leading '.')
    Variable(String), // $ or $name (with leading '$')
    Identifier(String),
    Bool(bool),
    Nil,
    String(String),
    Char(char),
    Number(String),
    // Keywords
    If,
    Else,
    End,
    Range,
    With,
    Define,
    Template,
    Block,
    Break,
    Continue,
    Eof,
}

#[derive(Clone, Debug)]
pub struct Token {
    pub kind: TokenKind,
    pub line: usize,
    pub col: usize,
    pub raw: String,
    pub space_before: bool,
}

#[inline]
fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

#[inline]
fn is_ident_start(ch: char) -> bool {
    ch == '_' || sp_goregex::unicode::is_letter(sp_goregex::Edition::Go124, ch as u32)
}

#[inline]
fn is_ident_continue(ch: char) -> bool {
    ch == '_'
        || sp_goregex::unicode::is_letter(sp_goregex::Edition::Go124, ch as u32)
        || sp_goregex::unicode::is_digit(sp_goregex::Edition::Go124, ch as u32)
}

/// Lexes a Go `text/template` source string into a flat token stream.
pub fn lex(template_name: &str, input: &str) -> Result<Vec<Token>, TemplateError> {
    let mut l = Lexer {
        name: template_name,
        src: input,
        pos: 0,
        line: 1,
        col: 0,
        paren_depth: 0,
        tokens: Vec::new(),
    };
    l.run()?;
    Ok(l.tokens)
}

struct Lexer<'a> {
    name: &'a str,
    src: &'a str,
    pos: usize,
    line: usize,
    col: usize,
    paren_depth: usize,
    tokens: Vec<Token>,
}

impl<'a> Lexer<'a> {
    fn rest(&self) -> &'a str {
        &self.src[self.pos..]
    }

    fn advance(&mut self, n: usize) {
        for ch in self.src[self.pos..self.pos + n].chars() {
            if ch == '\n' {
                self.line += 1;
                self.col = 0;
            } else {
                self.col += ch.len_utf8();
            }
        }
        self.pos += n;
    }

    fn err(&self, reason: impl Into<String>) -> TemplateError {
        TemplateError::parse(self.name, self.line, reason)
    }

    fn push_tok(
        &mut self,
        kind: TokenKind,
        line: usize,
        col: usize,
        raw: String,
        space_before: bool,
    ) {
        self.tokens.push(Token {
            kind,
            line,
            col,
            raw,
            space_before,
        });
    }

    fn run(&mut self) -> Result<(), TemplateError> {
        let mut trim_leading_ws = false;
        while self.pos < self.src.len() {
            let text_start = self.pos;
            let text_line = self.line;
            let text_col = self.col;

            if let Some(rel) = self.rest().find("{{") {
                let mut text_slice = &self.src[text_start..text_start + rel];
                if trim_leading_ws {
                    text_slice = text_slice.trim_start_matches([' ', '\t', '\r', '\n']);
                    trim_leading_ws = false;
                }
                self.advance(rel);

                // Check for left-trim marker `{{-` followed by space
                let left_trim = self.rest().len() >= 4
                    && self.rest().as_bytes()[2] == b'-'
                    && is_space(self.rest().as_bytes()[3]);
                if left_trim {
                    text_slice = text_slice.trim_end_matches([' ', '\t', '\r', '\n']);
                }

                if !text_slice.is_empty() {
                    self.push_tok(
                        TokenKind::Text(text_slice.to_string()),
                        text_line,
                        text_col,
                        text_slice.to_string(),
                        false,
                    );
                }

                let delim_line = self.line;
                let delim_col = self.col;
                self.advance(if left_trim { 3 } else { 2 });

                // Skip whitespace inside action before checking for comment
                self.skip_spaces();
                if self.rest().starts_with("/*") {
                    self.advance(2);
                    let Some(end_c) = self.rest().find("*/") else {
                        return Err(self.err("unclosed comment"));
                    };
                    self.advance(end_c + 2);
                    self.skip_spaces();
                    if self.rest().starts_with("-}}") {
                        self.advance(3);
                        trim_leading_ws = true;
                    } else if self.rest().starts_with("}}") {
                        self.advance(2);
                    } else {
                        return Err(self.err("comment ends before closing delimiter"));
                    }
                    continue;
                }

                self.push_tok(
                    TokenKind::LeftDelim,
                    delim_line,
                    delim_col,
                    "{{".to_string(),
                    false,
                );

                trim_leading_ws = self.lex_action()?;
            } else {
                let mut text_slice = self.rest();
                if trim_leading_ws {
                    text_slice = text_slice.trim_start_matches([' ', '\t', '\r', '\n']);
                }
                if !text_slice.is_empty() {
                    self.push_tok(
                        TokenKind::Text(text_slice.to_string()),
                        text_line,
                        text_col,
                        text_slice.to_string(),
                        false,
                    );
                }
                self.advance(self.rest().len());
                break;
            }
        }

        self.push_tok(TokenKind::Eof, self.line, self.col, String::new(), false);
        Ok(())
    }

    fn skip_spaces(&mut self) -> bool {
        let mut skipped = false;
        while self.pos < self.src.len() && is_space(self.src.as_bytes()[self.pos]) {
            self.advance(1);
            skipped = true;
        }
        skipped
    }

    fn lex_action(&mut self) -> Result<bool, TemplateError> {
        self.paren_depth = 0;
        let mut had_space = true;

        loop {
            if self.skip_spaces() {
                had_space = true;
            }
            if self.pos >= self.src.len() {
                return Err(self.err("unclosed action"));
            }

            // Check for right-trim `-}}` (must be preceded by space)
            if had_space && self.rest().starts_with("-}}") {
                if self.paren_depth != 0 {
                    return Err(self.err("unclosed left paren"));
                }
                let line = self.line;
                let col = self.col;
                self.advance(3);
                self.push_tok(
                    TokenKind::RightDelim,
                    line,
                    col,
                    "-}}".to_string(),
                    had_space,
                );
                return Ok(true);
            }
            if self.rest().starts_with("}}") {
                if self.paren_depth != 0 {
                    return Err(self.err("unclosed left paren"));
                }
                let line = self.line;
                let col = self.col;
                self.advance(2);
                self.push_tok(
                    TokenKind::RightDelim,
                    line,
                    col,
                    "}}".to_string(),
                    had_space,
                );
                return Ok(false);
            }

            let sb = had_space;
            had_space = false;
            let line = self.line;
            let col = self.col;
            let ch = self.rest().chars().next().unwrap();

            match ch {
                '|' => {
                    self.advance(1);
                    self.push_tok(TokenKind::Pipe, line, col, "|".to_string(), sb);
                }
                ',' => {
                    self.advance(1);
                    self.push_tok(TokenKind::Comma, line, col, ",".to_string(), sb);
                }
                '(' => {
                    self.paren_depth += 1;
                    self.advance(1);
                    self.push_tok(TokenKind::LeftParen, line, col, "(".to_string(), sb);
                }
                ')' => {
                    if self.paren_depth == 0 {
                        return Err(self.err("unexpected right paren"));
                    }
                    self.paren_depth -= 1;
                    self.advance(1);
                    self.push_tok(TokenKind::RightParen, line, col, ")".to_string(), sb);
                }
                ':' => {
                    if self.rest().starts_with(":=") {
                        self.advance(2);
                        self.push_tok(TokenKind::Declare, line, col, ":=".to_string(), sb);
                    } else {
                        return Err(self.err("expected :="));
                    }
                }
                '=' => {
                    self.advance(1);
                    self.push_tok(TokenKind::Assign, line, col, "=".to_string(), sb);
                }
                '"' => {
                    let (val, raw) = self.lex_quoted_string()?;
                    self.push_tok(TokenKind::String(val), line, col, raw, sb);
                }
                '`' => {
                    let (val, raw) = self.lex_raw_string()?;
                    self.push_tok(TokenKind::String(val), line, col, raw, sb);
                }
                '\'' => {
                    let (val, raw) = self.lex_char()?;
                    self.push_tok(TokenKind::Char(val), line, col, raw, sb);
                }
                '$' => {
                    let start = self.pos;
                    self.advance(1);
                    while let Some(c) = self.rest().chars().next() {
                        if is_ident_continue(c) {
                            self.advance(c.len_utf8());
                        } else {
                            break;
                        }
                    }
                    let raw = self.src[start..self.pos].to_string();
                    self.push_tok(TokenKind::Variable(raw.clone()), line, col, raw, sb);
                }
                '.' => {
                    let next = self.rest()[1..].chars().next();
                    if matches!(next, Some(c) if c.is_ascii_digit()) {
                        let raw = self.lex_number()?;
                        self.push_tok(TokenKind::Number(raw.clone()), line, col, raw, sb);
                    } else if matches!(next, Some(c) if is_ident_start(c)) {
                        let start = self.pos;
                        self.advance(1);
                        let name_start = self.pos;
                        while let Some(c) = self.rest().chars().next() {
                            if is_ident_continue(c) {
                                self.advance(c.len_utf8());
                            } else {
                                break;
                            }
                        }
                        let field = self.src[name_start..self.pos].to_string();
                        let raw = self.src[start..self.pos].to_string();
                        self.push_tok(TokenKind::Field(field), line, col, raw, sb);
                    } else {
                        self.advance(1);
                        self.push_tok(TokenKind::Dot, line, col, ".".to_string(), sb);
                    }
                }
                '+' | '-' | '0'..='9' => {
                    let raw = self.lex_number()?;
                    self.push_tok(TokenKind::Number(raw.clone()), line, col, raw, sb);
                }
                _ if is_ident_start(ch) => {
                    let start = self.pos;
                    while let Some(c) = self.rest().chars().next() {
                        if is_ident_continue(c) {
                            self.advance(c.len_utf8());
                        } else {
                            break;
                        }
                    }
                    let word = &self.src[start..self.pos];
                    let kind = match word {
                        "if" => TokenKind::If,
                        "else" => TokenKind::Else,
                        "end" => TokenKind::End,
                        "range" => TokenKind::Range,
                        "with" => TokenKind::With,
                        "define" => TokenKind::Define,
                        "template" => TokenKind::Template,
                        "block" => TokenKind::Block,
                        "break" => TokenKind::Break,
                        "continue" => TokenKind::Continue,
                        "true" => TokenKind::Bool(true),
                        "false" => TokenKind::Bool(false),
                        "nil" => TokenKind::Nil,
                        _ => TokenKind::Identifier(word.to_string()),
                    };
                    self.push_tok(kind, line, col, word.to_string(), sb);
                }
                _ => {
                    return Err(self.err(format!("unrecognized character in action: {ch:?}")));
                }
            }
        }
    }

    fn lex_quoted_string(&mut self) -> Result<(String, String), TemplateError> {
        let start = self.pos;
        self.advance(1); // opening '"'
        let mut out = String::new();
        while let Some(ch) = self.rest().chars().next() {
            if ch == '"' {
                self.advance(1);
                return Ok((out, self.src[start..self.pos].to_string()));
            }
            if ch == '\n' {
                return Err(self.err("unterminated quoted string"));
            }
            if ch == '\\' {
                self.advance(1);
                let esc = self.lex_escape('"')?;
                out.push(esc);
            } else {
                out.push(ch);
                self.advance(ch.len_utf8());
            }
        }
        Err(self.err("unterminated quoted string"))
    }

    fn lex_raw_string(&mut self) -> Result<(String, String), TemplateError> {
        let start = self.pos;
        self.advance(1); // opening '`'
        let body_start = self.pos;
        let Some(rel) = self.rest().find('`') else {
            return Err(self.err("unterminated raw quoted string"));
        };
        let body = self.src[body_start..body_start + rel].replace('\r', "");
        self.advance(rel + 1);
        Ok((body, self.src[start..self.pos].to_string()))
    }

    fn lex_char(&mut self) -> Result<(char, String), TemplateError> {
        let start = self.pos;
        self.advance(1); // opening '\''
        let Some(ch) = self.rest().chars().next() else {
            return Err(self.err("unterminated character constant"));
        };
        if ch == '\'' || ch == '\n' {
            return Err(self.err("invalid character constant"));
        }
        let val = if ch == '\\' {
            self.advance(1);
            self.lex_escape('\'')?
        } else {
            self.advance(ch.len_utf8());
            ch
        };
        if !self.rest().starts_with('\'') {
            return Err(self.err("unterminated character constant"));
        }
        self.advance(1);
        Ok((val, self.src[start..self.pos].to_string()))
    }

    fn lex_escape(&mut self, quote: char) -> Result<char, TemplateError> {
        let Some(ch) = self.rest().chars().next() else {
            return Err(self.err("unterminated escape sequence"));
        };
        self.advance(ch.len_utf8());
        match ch {
            'a' => Ok('\u{0007}'),
            'b' => Ok('\u{0008}'),
            'f' => Ok('\u{000C}'),
            'n' => Ok('\n'),
            'r' => Ok('\r'),
            't' => Ok('\t'),
            'v' => Ok('\u{000B}'),
            '\\' => Ok('\\'),
            c if c == quote => Ok(c),
            'x' => self.read_hex_char(2),
            'u' => self.read_hex_char(4),
            'U' => self.read_hex_char(8),
            '0'..='7' => {
                let mut val = (ch as u32) - ('0' as u32);
                for _ in 0..2 {
                    let Some(d) = self.rest().chars().next() else {
                        return Err(self.err("invalid octal escape"));
                    };
                    if !('0'..='7').contains(&d) {
                        return Err(self.err("invalid octal escape"));
                    }
                    self.advance(1);
                    val = val * 8 + (d as u32 - '0' as u32);
                }
                if val > 255 {
                    return Err(self.err("octal escape out of range"));
                }
                Ok(char::from(val as u8))
            }
            _ => Err(self.err(format!("unknown escape sequence \\{ch}"))),
        }
    }

    fn read_hex_char(&mut self, count: usize) -> Result<char, TemplateError> {
        if self.rest().len() < count {
            return Err(self.err("truncated hex escape"));
        }
        let hex_str = &self.rest()[..count];
        let val = u32::from_str_radix(hex_str, 16).map_err(|_| self.err("invalid hex escape"))?;
        self.advance(count);
        char::from_u32(val).ok_or_else(|| self.err("invalid Unicode code point"))
    }

    fn lex_number(&mut self) -> Result<String, TemplateError> {
        let start = self.pos;
        if self.rest().starts_with('+') || self.rest().starts_with('-') {
            self.advance(1);
        }
        let mut hex = false;
        if self.rest().starts_with("0x") || self.rest().starts_with("0X") {
            hex = true;
            self.advance(2);
        } else if self.rest().starts_with("0b")
            || self.rest().starts_with("0B")
            || self.rest().starts_with("0o")
            || self.rest().starts_with("0O")
        {
            self.advance(2);
        }
        while let Some(c) = self.rest().chars().next() {
            if c.is_ascii_digit() || c == '_' || (hex && c.is_ascii_hexdigit()) {
                self.advance(1);
            } else {
                break;
            }
        }
        if self.rest().starts_with('.') {
            self.advance(1);
            while let Some(c) = self.rest().chars().next() {
                if c.is_ascii_digit() || c == '_' || (hex && c.is_ascii_hexdigit()) {
                    self.advance(1);
                } else {
                    break;
                }
            }
        }
        let exp_ch = if hex { ['p', 'P'] } else { ['e', 'E'] };
        if let Some(c) = self.rest().chars().next()
            && exp_ch.contains(&c)
        {
            self.advance(1);
            if self.rest().starts_with('+') || self.rest().starts_with('-') {
                self.advance(1);
            }
            while let Some(d) = self.rest().chars().next() {
                if d.is_ascii_digit() || d == '_' {
                    self.advance(1);
                } else {
                    break;
                }
            }
        }
        // Optional imaginary suffix 'i'
        if self.rest().starts_with('i') {
            self.advance(1);
        }
        // Check for complex literal like 1+2i
        if (self.rest().starts_with('+') || self.rest().starts_with('-'))
            && self.rest()[1..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_digit() || c == '.')
        {
            // Keep lexing second half of complex literal if it ends in 'i'
            let saved_pos = self.pos;
            let saved_line = self.line;
            let saved_col = self.col;
            self.advance(1);
            while let Some(c) = self.rest().chars().next() {
                if c.is_ascii_digit() || c == '.' || c == '_' || c == 'e' || c == 'E' {
                    self.advance(1);
                } else {
                    break;
                }
            }
            if self.rest().starts_with('i') {
                self.advance(1);
            } else {
                self.pos = saved_pos;
                self.line = saved_line;
                self.col = saved_col;
            }
        }

        let raw = self.src[start..self.pos].to_string();
        if raw.is_empty() || raw == "+" || raw == "-" || raw == "." {
            return Err(self.err(format!("bad number syntax: {raw:?}")));
        }
        // Ensure number is not glued to an identifier character
        if let Some(next) = self.rest().chars().next()
            && is_ident_continue(next)
        {
            return Err(self.err(format!("bad number syntax: {raw}{next}")));
        }
        Ok(raw)
    }
}
