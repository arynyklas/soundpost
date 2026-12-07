// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Owned Go `text/template` recursive-descent parser and AST.

use std::collections::BTreeMap;

use crate::error::TemplateError;
use crate::lexer::{Token, TokenKind, lex};

const MAX_AST_NODES: usize = 100_000;
const MAX_PARSE_DEPTH: usize = 128;

#[derive(Clone, Debug)]
pub struct NumberLit {
    pub raw: String,
    pub int_val: Option<i64>,
    pub uint_val: Option<u64>,
    pub float_val: Option<f64>,
    pub imag_val: Option<(f64, f64)>,
}

impl NumberLit {
    pub fn parse(raw: &str) -> Result<Self, String> {
        if let Some(body) = raw.strip_suffix('i') {
            // Check complex a+bi or pure bi
            if let Some(split) = find_complex_split(body) {
                let re_s = &body[..split];
                let im_s = &body[split..];
                let re = sp_gofmt::parse_float(re_s)
                    .map_err(|_| format!("bad number syntax: {raw:?}"))?;
                let im = sp_gofmt::parse_float(im_s)
                    .map_err(|_| format!("bad number syntax: {raw:?}"))?;
                return Ok(Self {
                    raw: raw.to_string(),
                    int_val: None,
                    uint_val: None,
                    float_val: None,
                    imag_val: Some((re, im)),
                });
            }
            let im =
                sp_gofmt::parse_float(body).map_err(|_| format!("bad number syntax: {raw:?}"))?;
            return Ok(Self {
                raw: raw.to_string(),
                int_val: None,
                uint_val: None,
                float_val: None,
                imag_val: Some((0.0, im)),
            });
        }

        let int_val = sp_gofmt::parse_int(raw, 0, 64).ok();
        let uint_val = sp_gofmt::parse_uint(raw, 0, 64).ok();
        let float_val = if let Some(i) = int_val {
            Some(i as f64)
        } else if let Some(u) = uint_val {
            Some(u as f64)
        } else {
            sp_gofmt::parse_float(raw).ok()
        };

        if int_val.is_none() && uint_val.is_none() && float_val.is_none() {
            return Err(format!("bad number syntax: {raw:?}"));
        }
        Ok(Self {
            raw: raw.to_string(),
            int_val,
            uint_val,
            float_val,
            imag_val: None,
        })
    }

    pub fn is_float_syntax(&self) -> bool {
        self.raw
            .bytes()
            .any(|b| matches!(b, b'.' | b'e' | b'E' | b'p' | b'P'))
    }
}

fn find_complex_split(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    for i in 1..b.len() {
        if (b[i] == b'+' || b[i] == b'-') && !matches!(b[i - 1], b'e' | b'E' | b'p' | b'P') {
            return Some(i);
        }
    }
    None
}

#[derive(Clone, Debug)]
pub struct Span {
    pub line: usize,
    pub col: usize,
}

#[derive(Clone, Debug)]
pub enum Arg {
    Identifier {
        name: String,
        span: Span,
    },
    Dot {
        span: Span,
    },
    Field {
        idents: Vec<String>,
        span: Span,
    },
    Variable {
        idents: Vec<String>,
        span: Span,
    },
    Chain {
        node: Box<Arg>,
        fields: Vec<String>,
        span: Span,
    },
    Pipe {
        pipe: Box<Pipe>,
        span: Span,
    },
    String {
        val: String,
        raw: String,
        span: Span,
    },
    Bool {
        val: bool,
        span: Span,
    },
    Number {
        lit: NumberLit,
        span: Span,
    },
    Nil {
        span: Span,
    },
}

impl Arg {
    pub fn span(&self) -> &Span {
        match self {
            Self::Identifier { span, .. }
            | Self::Dot { span }
            | Self::Field { span, .. }
            | Self::Variable { span, .. }
            | Self::Chain { span, .. }
            | Self::Pipe { span, .. }
            | Self::String { span, .. }
            | Self::Bool { span, .. }
            | Self::Number { span, .. }
            | Self::Nil { span } => span,
        }
    }

    pub fn display_expr(&self) -> String {
        match self {
            Self::Identifier { name, .. } => name.clone(),
            Self::Dot { .. } => ".".to_string(),
            Self::Field { idents, .. } => format!(".{}", idents.join(".")),
            Self::Variable { idents, .. } => {
                if idents.len() == 1 {
                    idents[0].clone()
                } else {
                    format!("{}.{}", idents[0], idents[1..].join("."))
                }
            }
            Self::Chain { node, fields, .. } => {
                format!("{}.{}", node.display_expr(), fields.join("."))
            }
            Self::Pipe { pipe, .. } => format!("({})", pipe.display_expr()),
            Self::String { raw, .. } => raw.clone(),
            Self::Bool { val, .. } => val.to_string(),
            Self::Number { lit, .. } => lit.raw.clone(),
            Self::Nil { .. } => "nil".to_string(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Command {
    pub args: Vec<Arg>,
    pub span: Span,
}

impl Command {
    pub fn display_expr(&self) -> String {
        self.args
            .iter()
            .map(Arg::display_expr)
            .collect::<Vec<_>>()
            .join(" ")
    }
}

#[derive(Clone, Debug)]
pub struct Pipe {
    pub is_assign: bool,
    pub decls: Vec<String>,
    pub cmds: Vec<Command>,
    pub span: Span,
}

impl Pipe {
    pub fn display_expr(&self) -> String {
        let mut out = String::new();
        if !self.decls.is_empty() {
            out.push_str(&self.decls.join(", "));
            out.push_str(if self.is_assign { " = " } else { " := " });
        }
        let cmds: Vec<String> = self.cmds.iter().map(Command::display_expr).collect();
        out.push_str(&cmds.join(" | "));
        out
    }
}

#[derive(Clone, Debug)]
pub enum Node {
    Text(String),
    Action(Pipe),
    If {
        pipe: Pipe,
        list: Vec<Node>,
        else_list: Vec<Node>,
        span: Span,
    },
    Range {
        pipe: Pipe,
        list: Vec<Node>,
        else_list: Vec<Node>,
        span: Span,
    },
    With {
        pipe: Pipe,
        list: Vec<Node>,
        else_list: Vec<Node>,
        span: Span,
    },
    Template {
        name: String,
        pipe: Option<Pipe>,
        span: Span,
    },
    Break(Span),
    Continue(Span),
}

/// Parsed template collection (root template + any `define`/`block` sub-templates).
#[derive(Clone, Debug)]
pub struct ParsedTemplate {
    pub root_name: String,
    pub trees: BTreeMap<String, Vec<Node>>,
}

/// Parses `source` into a [`ParsedTemplate`], validating every function identifier against `has_func`.
pub fn parse<F>(root_name: &str, source: &str, has_func: F) -> Result<ParsedTemplate, TemplateError>
where
    F: Fn(&str) -> bool,
{
    let tokens = lex(root_name, source)?;
    let mut p = Parser {
        cur_name: root_name.to_string(),
        tokens,
        pos: 0,
        trees: BTreeMap::new(),
        has_func: &has_func,
        vars: vec!["$".to_string()],
        range_depth: 0,
        node_count: 0,
        depth: 0,
    };
    let root_nodes = p.parse_top_level()?;
    p.trees.insert(root_name.to_string(), root_nodes);
    Ok(ParsedTemplate {
        root_name: root_name.to_string(),
        trees: p.trees,
    })
}

struct Parser<'a> {
    cur_name: String,
    tokens: Vec<Token>,
    pos: usize,
    trees: BTreeMap<String, Vec<Node>>,
    has_func: &'a dyn Fn(&str) -> bool,
    vars: Vec<String>,
    range_depth: usize,
    node_count: usize,
    depth: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StopReason {
    Eof,
    End,
    Else,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> &Token {
        self.tokens
            .get(self.pos)
            .unwrap_or_else(|| self.tokens.last().unwrap())
    }

    fn peek_at(&self, offset: usize) -> &Token {
        self.tokens
            .get(self.pos + offset)
            .unwrap_or_else(|| self.tokens.last().unwrap())
    }

    fn next_tok(&mut self) -> Token {
        let t = self.peek().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        t
    }

    fn bump_node(&mut self) -> Result<(), TemplateError> {
        self.node_count += 1;
        if self.node_count > MAX_AST_NODES {
            return Err(TemplateError::limit("ast"));
        }
        Ok(())
    }

    fn err(&self, line: usize, reason: impl Into<String>) -> TemplateError {
        TemplateError::parse(&self.cur_name, line, reason)
    }

    fn parse_top_level(&mut self) -> Result<Vec<Node>, TemplateError> {
        let (nodes, stop) = self.parse_list(false)?;
        match stop {
            StopReason::Eof => Ok(nodes),
            StopReason::End => Err(self.err(self.peek().line, "unexpected {{end}}")),
            StopReason::Else => Err(self.err(self.peek().line, "unexpected {{else}}")),
        }
    }

    fn parse_list(&mut self, allow_stop: bool) -> Result<(Vec<Node>, StopReason), TemplateError> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            return Err(TemplateError::limit("depth"));
        }
        let mut nodes = Vec::new();
        loop {
            match self.peek().kind.clone() {
                TokenKind::Eof => {
                    self.depth -= 1;
                    return Ok((nodes, StopReason::Eof));
                }
                TokenKind::Text(s) => {
                    self.next_tok();
                    self.bump_node()?;
                    nodes.push(Node::Text(s));
                }
                TokenKind::LeftDelim => {
                    let delim = self.next_tok();
                    match self.peek().kind.clone() {
                        TokenKind::End => {
                            if !allow_stop {
                                return Err(self.err(delim.line, "unexpected {{end}}"));
                            }
                            self.next_tok();
                            self.expect_right_delim()?;
                            self.depth -= 1;
                            return Ok((nodes, StopReason::End));
                        }
                        TokenKind::Else => {
                            if !allow_stop {
                                return Err(self.err(delim.line, "unexpected {{else}}"));
                            }
                            // Leave `Else` token for caller (to handle `else`, `else if`, `else with`)
                            self.depth -= 1;
                            return Ok((nodes, StopReason::Else));
                        }
                        TokenKind::Define => {
                            self.parse_define()?;
                        }
                        TokenKind::Block => {
                            let node = self.parse_block()?;
                            nodes.push(node);
                        }
                        TokenKind::If => {
                            let node = self.parse_if()?;
                            nodes.push(node);
                        }
                        TokenKind::Range => {
                            let node = self.parse_range()?;
                            nodes.push(node);
                        }
                        TokenKind::With => {
                            let node = self.parse_with()?;
                            nodes.push(node);
                        }
                        TokenKind::Template => {
                            let node = self.parse_template_call()?;
                            nodes.push(node);
                        }
                        TokenKind::Break => {
                            let tok = self.next_tok();
                            if self.range_depth == 0 {
                                return Err(self.err(tok.line, "{{break}} outside {{range}}"));
                            }
                            self.expect_right_delim()?;
                            self.bump_node()?;
                            nodes.push(Node::Break(Span {
                                line: tok.line,
                                col: tok.col,
                            }));
                        }
                        TokenKind::Continue => {
                            let tok = self.next_tok();
                            if self.range_depth == 0 {
                                return Err(self.err(tok.line, "{{continue}} outside {{range}}"));
                            }
                            self.expect_right_delim()?;
                            self.bump_node()?;
                            nodes.push(Node::Continue(Span {
                                line: tok.line,
                                col: tok.col,
                            }));
                        }
                        _ => {
                            let pipe = self.parse_pipeline(false)?;
                            self.expect_right_delim()?;
                            self.bump_node()?;
                            nodes.push(Node::Action(pipe));
                        }
                    }
                }
                _ => {
                    let t = self.peek().clone();
                    return Err(self.err(t.line, format!("unexpected {:?} in input", t.raw)));
                }
            }
        }
    }

    fn expect_right_delim(&mut self) -> Result<(), TemplateError> {
        let t = self.next_tok();
        if t.kind != TokenKind::RightDelim {
            return Err(self.err(t.line, format!("unexpected {:?} in command", t.raw)));
        }
        Ok(())
    }

    fn is_empty_tree(nodes: &[Node]) -> bool {
        nodes.iter().all(|n| match n {
            Node::Text(s) => s.trim().is_empty(),
            _ => false,
        })
    }

    fn register_tree(
        &mut self,
        name: String,
        body: Vec<Node>,
        line: usize,
    ) -> Result<(), TemplateError> {
        if let Some(existing) = self.trees.get(&name) {
            let existing_empty = Self::is_empty_tree(existing);
            let new_empty = Self::is_empty_tree(&body);
            if !existing_empty && !new_empty {
                return Err(self.err(
                    line,
                    format!("template: multiple definition of template {name:?}"),
                ));
            }
            if new_empty {
                return Ok(());
            }
        }
        self.trees.insert(name, body);
        Ok(())
    }

    fn parse_define(&mut self) -> Result<(), TemplateError> {
        let def_tok = self.next_tok(); // 'define'
        let name_tok = self.next_tok();
        let TokenKind::String(name) = name_tok.kind else {
            return Err(self.err(def_tok.line, "expected string in define clause"));
        };
        self.expect_right_delim()?;

        let saved_name = std::mem::replace(&mut self.cur_name, name.clone());
        let saved_vars = std::mem::replace(&mut self.vars, vec!["$".to_string()]);
        let saved_range = std::mem::replace(&mut self.range_depth, 0);

        let (body, stop) = self.parse_list(true)?;

        self.cur_name = saved_name;
        self.vars = saved_vars;
        self.range_depth = saved_range;

        if stop != StopReason::End {
            return Err(self.err(def_tok.line, "unexpected EOF in define"));
        }
        self.register_tree(name, body, def_tok.line)?;
        Ok(())
    }

    fn parse_block(&mut self) -> Result<Node, TemplateError> {
        let blk_tok = self.next_tok(); // 'block'
        let name_tok = self.next_tok();
        let TokenKind::String(name) = name_tok.kind else {
            return Err(self.err(blk_tok.line, "expected string in block clause"));
        };
        let pipe = self.parse_pipeline(false)?;
        self.expect_right_delim()?;

        let saved_name = std::mem::replace(&mut self.cur_name, name.clone());
        let saved_vars = std::mem::replace(&mut self.vars, vec!["$".to_string()]);
        let saved_range = std::mem::replace(&mut self.range_depth, 0);

        let (body, stop) = self.parse_list(true)?;

        self.cur_name = saved_name;
        self.vars = saved_vars;
        self.range_depth = saved_range;

        if stop != StopReason::End {
            return Err(self.err(blk_tok.line, "unexpected EOF in block"));
        }
        self.register_tree(name.clone(), body, blk_tok.line)?;
        self.bump_node()?;
        Ok(Node::Template {
            name,
            pipe: Some(pipe),
            span: Span {
                line: blk_tok.line,
                col: blk_tok.col,
            },
        })
    }

    fn parse_template_call(&mut self) -> Result<Node, TemplateError> {
        let tok = self.next_tok(); // 'template'
        let name_tok = self.next_tok();
        let TokenKind::String(name) = name_tok.kind else {
            return Err(self.err(tok.line, "expected string in template clause"));
        };
        let pipe = if self.peek().kind == TokenKind::RightDelim {
            None
        } else {
            Some(self.parse_pipeline(false)?)
        };
        self.expect_right_delim()?;
        self.bump_node()?;
        Ok(Node::Template {
            name,
            pipe,
            span: Span {
                line: tok.line,
                col: tok.col,
            },
        })
    }

    fn parse_if(&mut self) -> Result<Node, TemplateError> {
        let tok = self.next_tok(); // 'if'
        let vars_mark = self.vars.len();
        let pipe = self.parse_pipeline(false)?;
        self.expect_right_delim()?;
        let (list, stop) = self.parse_list(true)?;
        let else_list = match stop {
            StopReason::End => Vec::new(),
            StopReason::Else => {
                self.next_tok(); // consume 'else'
                if self.peek().kind == TokenKind::If {
                    let nested = self.parse_if()?;
                    vec![nested]
                } else {
                    self.expect_right_delim()?;
                    let (el, s2) = self.parse_list(true)?;
                    if s2 != StopReason::End {
                        return Err(self.err(tok.line, "expected {{end}}"));
                    }
                    el
                }
            }
            StopReason::Eof => return Err(self.err(tok.line, "unexpected EOF; expected {{end}}")),
        };
        self.vars.truncate(vars_mark);
        self.bump_node()?;
        Ok(Node::If {
            pipe,
            list,
            else_list,
            span: Span {
                line: tok.line,
                col: tok.col,
            },
        })
    }

    fn parse_with(&mut self) -> Result<Node, TemplateError> {
        let tok = self.next_tok(); // 'with'
        let vars_mark = self.vars.len();
        let pipe = self.parse_pipeline(false)?;
        self.expect_right_delim()?;
        let (list, stop) = self.parse_list(true)?;
        let else_list = match stop {
            StopReason::End => Vec::new(),
            StopReason::Else => {
                self.next_tok(); // consume 'else'
                if self.peek().kind == TokenKind::With {
                    let nested = self.parse_with()?;
                    vec![nested]
                } else {
                    self.expect_right_delim()?;
                    let (el, s2) = self.parse_list(true)?;
                    if s2 != StopReason::End {
                        return Err(self.err(tok.line, "expected {{end}}"));
                    }
                    el
                }
            }
            StopReason::Eof => return Err(self.err(tok.line, "unexpected EOF; expected {{end}}")),
        };
        self.vars.truncate(vars_mark);
        self.bump_node()?;
        Ok(Node::With {
            pipe,
            list,
            else_list,
            span: Span {
                line: tok.line,
                col: tok.col,
            },
        })
    }

    fn parse_range(&mut self) -> Result<Node, TemplateError> {
        let tok = self.next_tok(); // 'range'
        let vars_mark = self.vars.len();
        let pipe = self.parse_pipeline(true)?;
        self.expect_right_delim()?;
        self.range_depth += 1;
        let (list, stop) = self.parse_list(true)?;
        self.range_depth -= 1;
        let else_list = match stop {
            StopReason::End => Vec::new(),
            StopReason::Else => {
                self.next_tok(); // consume 'else'
                self.expect_right_delim()?;
                let (el, s2) = self.parse_list(true)?;
                if s2 != StopReason::End {
                    return Err(self.err(tok.line, "expected {{end}}"));
                }
                el
            }
            StopReason::Eof => return Err(self.err(tok.line, "unexpected EOF; expected {{end}}")),
        };
        self.vars.truncate(vars_mark);
        self.bump_node()?;
        Ok(Node::Range {
            pipe,
            list,
            else_list,
            span: Span {
                line: tok.line,
                col: tok.col,
            },
        })
    }

    fn parse_pipeline(&mut self, allow_two_decls: bool) -> Result<Pipe, TemplateError> {
        let start = self.peek().clone();
        let mut decls = Vec::new();
        let mut is_assign = false;

        // Check for `$v := ...`, `$v = ...`, or `$k, $v := ...` / `$k, $v = ...`
        if let TokenKind::Variable(v1) = self.peek().kind.clone() {
            let next_kind = self.peek_at(1).kind.clone();
            if matches!(next_kind, TokenKind::Declare | TokenKind::Assign) {
                self.next_tok(); // $v1
                let op = self.next_tok();
                is_assign = op.kind == TokenKind::Assign;
                if is_assign && !self.vars.contains(&v1) {
                    return Err(self.err(start.line, format!("undefined variable {v1:?}")));
                }
                decls.push(v1);
            } else if next_kind == TokenKind::Comma {
                if !allow_two_decls {
                    return Err(self.err(start.line, "too many declarations in pipeline"));
                }
                self.next_tok(); // $v1
                self.next_tok(); // ','
                let t2 = self.next_tok();
                let TokenKind::Variable(v2) = t2.kind else {
                    return Err(self.err(t2.line, "expected variable after comma"));
                };
                let op = self.next_tok();
                if !matches!(op.kind, TokenKind::Declare | TokenKind::Assign) {
                    return Err(self.err(op.line, "expected := or = after variables"));
                }
                is_assign = op.kind == TokenKind::Assign;
                if is_assign {
                    if !self.vars.contains(&v1) {
                        return Err(self.err(start.line, format!("undefined variable {v1:?}")));
                    }
                    if !self.vars.contains(&v2) {
                        return Err(self.err(t2.line, format!("undefined variable {v2:?}")));
                    }
                }
                decls.push(v1);
                decls.push(v2);
            }
        }

        let mut cmds = Vec::new();
        loop {
            let cmd = self.parse_command()?;
            cmds.push(cmd);
            if self.peek().kind == TokenKind::Pipe {
                self.next_tok();
            } else {
                break;
            }
        }

        if !is_assign {
            for d in &decls {
                self.vars.push(d.clone());
            }
        }

        Ok(Pipe {
            is_assign,
            decls,
            cmds,
            span: Span {
                line: start.line,
                col: start.col,
            },
        })
    }

    fn parse_command(&mut self) -> Result<Command, TemplateError> {
        let start = self.peek().clone();
        let mut args = Vec::new();
        loop {
            match self.peek().kind {
                TokenKind::RightDelim
                | TokenKind::RightParen
                | TokenKind::Pipe
                | TokenKind::Eof => {
                    break;
                }
                _ => {
                    let arg = self.parse_operand()?;
                    args.push(arg);
                }
            }
        }
        if args.is_empty() {
            return Err(self.err(start.line, "missing value for command"));
        }
        Ok(Command {
            args,
            span: Span {
                line: start.line,
                col: start.col,
            },
        })
    }

    fn parse_operand(&mut self) -> Result<Arg, TemplateError> {
        let base = self.parse_term()?;
        // Only chain `.Field` tokens that immediately follow with no intervening whitespace.
        let mut fields = Vec::new();
        while !self.peek().space_before
            && let TokenKind::Field(f) = self.peek().kind.clone()
        {
            self.next_tok();
            fields.push(f);
        }
        if fields.is_empty() {
            return Ok(base);
        }
        match base {
            Arg::Field { mut idents, span } => {
                idents.extend(fields);
                Ok(Arg::Field { idents, span })
            }
            Arg::Variable { mut idents, span } => {
                idents.extend(fields);
                Ok(Arg::Variable { idents, span })
            }
            other => {
                let span = other.span().clone();
                Ok(Arg::Chain {
                    node: Box::new(other),
                    fields,
                    span,
                })
            }
        }
    }

    fn parse_term(&mut self) -> Result<Arg, TemplateError> {
        let tok = self.next_tok();
        let span = Span {
            line: tok.line,
            col: tok.col,
        };
        match tok.kind {
            TokenKind::Identifier(name) => {
                if !(self.has_func)(&name) {
                    return Err(self.err(tok.line, format!("function {name:?} not defined")));
                }
                Ok(Arg::Identifier { name, span })
            }
            TokenKind::Dot => Ok(Arg::Dot { span }),
            TokenKind::Field(f) => Ok(Arg::Field {
                idents: vec![f],
                span,
            }),
            TokenKind::Variable(v) => {
                if !self.vars.contains(&v) {
                    return Err(self.err(tok.line, format!("undefined variable {v:?}")));
                }
                Ok(Arg::Variable {
                    idents: vec![v],
                    span,
                })
            }
            TokenKind::Bool(val) => Ok(Arg::Bool { val, span }),
            TokenKind::Nil => Ok(Arg::Nil { span }),
            TokenKind::String(val) => Ok(Arg::String {
                val,
                raw: tok.raw,
                span,
            }),
            TokenKind::Char(ch) => {
                let cp = ch as i64;
                Ok(Arg::Number {
                    lit: NumberLit {
                        raw: tok.raw,
                        int_val: Some(cp),
                        uint_val: Some(cp as u64),
                        float_val: Some(cp as f64),
                        imag_val: None,
                    },
                    span,
                })
            }
            TokenKind::Number(raw) => {
                let lit = NumberLit::parse(&raw).map_err(|e| self.err(tok.line, e))?;
                Ok(Arg::Number { lit, span })
            }
            TokenKind::LeftParen => {
                self.depth += 1;
                if self.depth > MAX_PARSE_DEPTH {
                    return Err(TemplateError::limit("depth"));
                }
                let pipe = self.parse_pipeline(false)?;
                let close = self.next_tok();
                self.depth -= 1;
                if close.kind != TokenKind::RightParen {
                    return Err(self.err(close.line, "unclosed left paren"));
                }
                Ok(Arg::Pipe {
                    pipe: Box::new(pipe),
                    span,
                })
            }
            _ => Err(self.err(tok.line, format!("unexpected {:?} in operand", tok.raw))),
        }
    }
}

impl ParsedTemplate {
    pub fn root_nodes(&self) -> &[Node] {
        self.trees
            .get(&self.root_name)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
}
