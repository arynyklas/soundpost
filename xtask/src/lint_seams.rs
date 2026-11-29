//! `cargo xtask lint-seams`: no core reaches the ambient world.
//!
//! A core is a crate whose logic consumes events and emits actions (plan, Global Constraints, "Determinism"): it never
//! reads the clock, draws ambient randomness, touches the file system or opens a socket, so that the simulator can run
//! it under a virtual clock, a seeded generator, a simulated disk and a simulated network. The command fails on
//! `std::time`, `rand::thread_rng`, `std::fs` and `std::net` anywhere in the `src` tree of a listed core crate, in any
//! spelling that names the path: `std::fs::read`, `::std::fs`, `std :: fs`, `use std::{io, fs}`,
//! `use std::fs as disk` and a bare `thread_rng` import. Comments, doc comments, string literals, raw strings and
//! character literals are not code and are skipped.
//!
//! The pure value type `core::time::Duration` is not a clock and is allowed; so are a core's `tests` and `benches`
//! targets and every crate that is not listed here (drivers and adapters own the production I/O).
//!
//! Each core task adds its crate to [`CORES`]. `sp-sim` is listed from the start: its simulated paths are the whole
//! `src` tree; its seeded stand-ins (`SimClock`, `SimRng`, `SimDisk`, `SimNet`) are what cores run against.

use std::fs;
use std::path::{Path, PathBuf};

/// The crates whose `src` tree must stay free of ambient I/O.
const CORES: [&str; 1] = ["sp-sim"];

const USAGE: &str = "usage: cargo xtask lint-seams [--root DIR]";

/// Standard-library modules a core must not use.
const FORBIDDEN_STD: [&str; 3] = ["time", "fs", "net"];

/// Identifiers that are not path roots when they precede `::std`.
const KEYWORDS: [&str; 5] = ["use", "pub", "as", "in", "return"];

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Ident(String),
    PathSep,
    Open,
    Close,
    Comma,
    Other,
}

#[derive(Debug)]
struct Token {
    tok: Tok,
    line: usize,
}

fn is_ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Skips a quoted literal whose opening quote is at `i`; returns the index after the closing quote.
fn skip_quoted(chars: &[char], mut i: usize, line: &mut usize) -> usize {
    i += 1;
    while i < chars.len() {
        match chars[i] {
            '\\' => {
                if chars.get(i + 1) == Some(&'\n') {
                    *line += 1;
                }
                i += 2;
            }
            '"' => return i + 1,
            c => {
                if c == '\n' {
                    *line += 1;
                }
                i += 1;
            }
        }
    }
    i
}

/// Skips a raw string whose `r` prefix ended at `i` (the index of the first `#` or the quote); `None` when what
/// follows is not a raw string (a raw identifier such as `r#type`).
fn skip_raw(chars: &[char], i: usize, line: &mut usize) -> Option<usize> {
    let mut hashes = 0;
    while chars.get(i + hashes) == Some(&'#') {
        hashes += 1;
    }
    if chars.get(i + hashes) != Some(&'"') {
        return None;
    }
    let mut j = i + hashes + 1;
    while j < chars.len() {
        if chars[j] == '\n' {
            *line += 1;
        }
        if chars[j] == '"' && (1..=hashes).all(|k| chars.get(j + k) == Some(&'#')) {
            return Some(j + hashes + 1);
        }
        j += 1;
    }
    Some(j)
}

/// Splits Rust source into the tokens the check needs: identifiers, `::`, braces, commas and everything else as one
/// opaque token. Comments and literals produce no tokens.
fn tokenize(text: &str) -> Vec<Token> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut line = 1usize;
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        if c == '\n' {
            line += 1;
            i += 1;
        } else if c.is_whitespace() {
            i += 1;
        } else if c == '/' && next == Some('/') {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
        } else if c == '/' && next == Some('*') {
            let mut depth = 1usize;
            i += 2;
            while i < chars.len() && depth > 0 {
                if chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    if chars[i] == '\n' {
                        line += 1;
                    }
                    i += 1;
                }
            }
        } else if c == '"' {
            i = skip_quoted(&chars, i, &mut line);
        } else if c == '\'' {
            // A character literal (`'x'`, `'\n'`, `'"'`) or a lifetime (`'a`, `'static`).
            if next == Some('\\') {
                i += 3;
                while i < chars.len() && chars[i] != '\'' {
                    i += 1;
                }
                i += 1;
            } else if chars.get(i + 2) == Some(&'\'') {
                i += 3;
            } else {
                i += 1;
            }
        } else if is_ident_char(c) {
            let start = i;
            while i < chars.len() && is_ident_char(chars[i]) {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            match (word.as_str(), chars.get(i)) {
                ("r" | "br" | "cr", Some('#' | '"')) => {
                    if let Some(end) = skip_raw(&chars, i, &mut line) {
                        i = end;
                        continue;
                    }
                }
                ("b" | "c", Some('"')) => {
                    i = skip_quoted(&chars, i, &mut line);
                    continue;
                }
                _ => {}
            }
            out.push(Token {
                tok: Tok::Ident(word),
                line,
            });
        } else {
            let (tok, width) = match c {
                ':' if next == Some(':') => (Tok::PathSep, 2),
                '{' => (Tok::Open, 1),
                '}' => (Tok::Close, 1),
                ',' => (Tok::Comma, 1),
                _ => (Tok::Other, 1),
            };
            out.push(Token { tok, line });
            i += width;
        }
    }
    out
}

fn ident(tokens: &[Token], at: usize) -> Option<&str> {
    match tokens.get(at) {
        Some(Token {
            tok: Tok::Ident(name),
            ..
        }) => Some(name.as_str()),
        _ => None,
    }
}

fn forbidden_std(name: &str) -> bool {
    FORBIDDEN_STD.contains(&name)
}

/// Every violation of one source text: `(line, pattern)`.
fn violations(text: &str) -> Vec<(usize, String)> {
    let tokens = tokenize(text);
    let mut found: Vec<(usize, String)> = Vec::new();
    for (k, token) in tokens.iter().enumerate() {
        let Tok::Ident(name) = &token.tok else {
            continue;
        };
        if name == "thread_rng" {
            found.push((token.line, "rand::thread_rng".to_owned()));
            continue;
        }
        if name != "std" || tokens.get(k + 1).map(|t| &t.tok) != Some(&Tok::PathSep) {
            continue;
        }
        // `std` starts a path unless it follows `something::`.
        let follows_path = k >= 2
            && tokens[k - 1].tok == Tok::PathSep
            && ident(&tokens, k - 2).is_some_and(|prev| !KEYWORDS.contains(&prev));
        if follows_path {
            continue;
        }
        match tokens.get(k + 2).map(|t| &t.tok) {
            Some(Tok::Ident(module)) if forbidden_std(module) => {
                found.push((tokens[k + 2].line, format!("std::{module}")));
            }
            Some(Tok::Open) => {
                // `std::{a, b::{c}, d}`: the first segment of each top-level item of the group.
                let mut depth = 1usize;
                let mut item_start = true;
                let mut j = k + 3;
                while j < tokens.len() && depth > 0 {
                    match &tokens[j].tok {
                        Tok::Open => depth += 1,
                        Tok::Close => depth -= 1,
                        Tok::Comma if depth == 1 => item_start = true,
                        Tok::Ident(module) if depth == 1 && item_start => {
                            item_start = false;
                            if forbidden_std(module) {
                                found.push((tokens[j].line, format!("std::{module}")));
                            }
                        }
                        _ => {}
                    }
                    j += 1;
                }
            }
            _ => {}
        }
    }
    found.sort();
    found.dedup();
    found
}

/// The `.rs` files below `dir`, as paths relative to `root` with `/` separators, in a stable order.
fn rust_files(root: &Path, rel: &str, out: &mut Vec<String>) -> Result<(), String> {
    let dir = root.join(rel);
    let mut names: Vec<(String, bool)> = fs::read_dir(&dir)
        .map_err(|e| format!("cannot read {}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .map(|entry| {
            let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
            (entry.file_name().to_string_lossy().into_owned(), is_dir)
        })
        .collect();
    names.sort();
    for (name, is_dir) in names {
        let child = format!("{rel}/{name}");
        if is_dir {
            rust_files(root, &child, out)?;
        } else if name.ends_with(".rs") {
            out.push(child);
        }
    }
    Ok(())
}

fn lint(root: &Path) -> Result<String, String> {
    let mut errors = Vec::new();
    let mut scanned = 0usize;
    for core in CORES {
        let src = format!("crates/{core}/src");
        if !root.join(&src).is_dir() {
            errors.push(format!(
                "core crate {core} has no source directory {src}: fix CORES in xtask/src/lint_seams.rs"
            ));
            continue;
        }
        let mut files = Vec::new();
        if let Err(e) = rust_files(root, &src, &mut files) {
            errors.push(e);
            continue;
        }
        for file in files {
            let text = match fs::read_to_string(root.join(&file)) {
                Ok(t) => t,
                Err(e) => {
                    errors.push(format!("cannot read {file}: {e}"));
                    continue;
                }
            };
            scanned += 1;
            for (line, pattern) in violations(&text) {
                errors.push(format!(
                    "{file}:{line}: {pattern} in core crate {core}: a core consumes events and emits actions; the driver owns the clock, randomness, files and sockets"
                ));
            }
        }
    }
    if errors.is_empty() {
        Ok(format!(
            "ok {} core crate(s), {scanned} source file(s) free of std::time, rand::thread_rng, std::fs and std::net",
            CORES.len()
        ))
    } else {
        Err(errors.join("\n"))
    }
}

pub fn run(root: &Path, args: &[String]) -> Result<String, String> {
    let mut root: PathBuf = root.to_path_buf();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if arg == "--root" {
            root = PathBuf::from(it.next().ok_or_else(|| USAGE.to_owned())?);
        } else {
            return Err(USAGE.to_owned());
        }
    }
    lint(&root)
}
