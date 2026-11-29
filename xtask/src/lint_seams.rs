//! `cargo xtask lint-seams`: no core reaches the ambient world.
//!
//! A core is a crate whose logic consumes events and emits actions (plan, Global Constraints, "Determinism"): it never
//! reads the clock, draws ambient randomness, touches the file system, opens a socket, spawns a thread or a process,
//! so that the simulator can run it under a virtual clock, a seeded generator, a simulated disk and a simulated
//! network. The command fails on `std::time`, `rand::thread_rng`, `std::fs` and `std::net` (the plan's four) and on
//! `std::thread` and `std::process` anywhere in the `src` tree of a listed core crate, in any spelling that names the
//! path: `std::fs::read`, `::std::fs`, `std :: fs`, `use std::{io, fs}`, `use std::fs as disk` and a bare
//! `thread_rng` import. Comments, doc comments, string literals, raw strings and character literals are not code and
//! are skipped.
//!
//! It is a scan of the spelling, not a proof of the dependency boundary, so it also refuses what would let a seam
//! hide from it, instead of skipping it: an alias or a glob of the whole of `std` (`use std as a`,
//! `extern crate std as a`, `use std::*`), a `#[path]` attribute, `include!`, `include_str!` and `include_bytes!`
//! (sources outside the scanned tree), a symbolic link below `src`, a build script, and a Cargo target with a custom
//! `path`. Code a macro generates is not scanned; cores stay free of macros that expand to I/O.
//!
//! The pure value type `core::time::Duration` is not a clock and is allowed; so are a core's `tests` and `benches`
//! targets and every crate that is not listed here (drivers and adapters own the production I/O). A core may name
//! host-side files, which are exempt and not part of its simulated paths: `sp-sim`'s `harness.rs` writes the
//! campaign evidence records the phase gate reads.
//!
//! Each core task adds its crate to [`CORES`]. `sp-sim` is listed from the start: its simulated paths are its `src`
//! tree; its seeded stand-ins (`SimClock`, `SimRng`, `SimDisk`, `SimNet`) are what cores run against.

use std::fs;
use std::path::{Path, PathBuf};

/// The crates whose `src` tree must stay free of ambient I/O, with the host-side files (relative to `src`) that are
/// exempt.
const CORES: [(&str, &[&str]); 1] = [("sp-sim", &["harness.rs"])];

const USAGE: &str = "usage: cargo xtask lint-seams [--root DIR]";

/// Standard-library modules a core must not use.
const FORBIDDEN_STD: [&str; 5] = ["time", "fs", "net", "thread", "process"];

/// Identifiers that are not path roots when they precede `::std`.
const KEYWORDS: [&str; 5] = ["use", "pub", "as", "in", "return"];

/// Macros that pull in source or data from outside the scanned tree.
const INCLUDES: [&str; 3] = ["include", "include_str", "include_bytes"];

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Ident(String),
    PathSep,
    Open,
    Close,
    Comma,
    Other(char),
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

/// Splits Rust source into the tokens the check needs: identifiers, `::`, braces, commas and every other character as
/// one token. Comments and literals produce no tokens.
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
                other => (Tok::Other(other), 1),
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

fn is(tokens: &[Token], at: usize, tok: &Tok) -> bool {
    tokens.get(at).is_some_and(|t| &t.tok == tok)
}

fn forbidden_std(name: &str) -> bool {
    FORBIDDEN_STD.contains(&name)
}

/// Every violation of one source text: `(line, what)`.
fn violations(text: &str) -> Vec<(usize, String)> {
    let tokens = tokenize(text);
    let mut found: Vec<(usize, String)> = Vec::new();
    for (k, token) in tokens.iter().enumerate() {
        let Tok::Ident(name) = &token.tok else {
            if token.tok == Tok::Other('#')
                && is(&tokens, k + 1, &Tok::Other('['))
                && ident(&tokens, k + 2) == Some("path")
            {
                found.push((
                    token.line,
                    "#[path] (a source outside the scanned tree)".to_owned(),
                ));
            }
            continue;
        };
        if name == "thread_rng" {
            found.push((token.line, "rand::thread_rng".to_owned()));
            continue;
        }
        if INCLUDES.contains(&name.as_str()) && is(&tokens, k + 1, &Tok::Other('!')) {
            found.push((
                token.line,
                format!("{name}! (a source outside the scanned tree)"),
            ));
            continue;
        }
        if name != "std" {
            continue;
        }
        // `std` starts a path unless it follows `something::`.
        let follows_path = k >= 2
            && tokens[k - 1].tok == Tok::PathSep
            && ident(&tokens, k - 2).is_some_and(|prev| !KEYWORDS.contains(&prev));
        if follows_path {
            continue;
        }
        if ident(&tokens, k + 1) == Some("as") {
            found.push((
                token.line,
                "alias of std (it would hide std::time, std::fs and std::net)".to_owned(),
            ));
            continue;
        }
        if !is(&tokens, k + 1, &Tok::PathSep) {
            continue;
        }
        match tokens.get(k + 2).map(|t| &t.tok) {
            Some(Tok::Ident(module)) if forbidden_std(module) => {
                found.push((tokens[k + 2].line, format!("std::{module}")));
            }
            Some(Tok::Other('*')) => {
                found.push((
                    tokens[k + 2].line,
                    "glob import of std (it would hide std::time, std::fs and std::net)".to_owned(),
                ));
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
                        Tok::Other('*') if depth == 1 && item_start => {
                            item_start = false;
                            found.push((
                                tokens[j].line,
                                "glob import of std (it would hide std::time, std::fs and std::net)"
                                    .to_owned(),
                            ));
                        }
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

/// The `.rs` files below `rel`, as paths relative to `root` with `/` separators, in a stable order. A symbolic link
/// and an unreadable entry are errors: what cannot be scanned must not pass.
fn rust_files(
    root: &Path,
    rel: &str,
    out: &mut Vec<String>,
    errors: &mut Vec<String>,
) -> Result<(), String> {
    let dir = root.join(rel);
    let mut names: Vec<(String, bool)> = Vec::new();
    for entry in fs::read_dir(&dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| format!("cannot read an entry of {}: {e}", dir.display()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let kind = fs::symlink_metadata(entry.path())
            .map_err(|e| format!("cannot stat {rel}/{name}: {e}"))?
            .file_type();
        if kind.is_symlink() {
            errors.push(format!(
                "{rel}/{name} is a symbolic link: a core's sources must be in its own tree, not behind a link"
            ));
            continue;
        }
        names.push((name, kind.is_dir()));
    }
    names.sort();
    for (name, is_dir) in names {
        let child = format!("{rel}/{name}");
        if is_dir {
            rust_files(root, &child, out, errors)?;
        } else if name.ends_with(".rs") {
            out.push(child);
        }
    }
    Ok(())
}

/// What the manifest of a core must not say: a build script, or a target with a custom `path`. Both put sources
/// where the scan of `src` does not look.
fn manifest_problems(core: &str, root: &Path) -> Vec<String> {
    let mut problems = Vec::new();
    let krate = format!("crates/{core}");
    if root.join(&krate).join("build.rs").exists() {
        problems.push(format!(
            "{krate} has a build script: generated code is not scanned"
        ));
    }
    let Ok(text) = fs::read_to_string(root.join(&krate).join("Cargo.toml")) else {
        return problems;
    };
    let mut table = String::new();
    for (i, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.starts_with('[') {
            table = t.trim_matches(|c| c == '[' || c == ']').trim().to_owned();
            continue;
        }
        let key = t.split('=').next().unwrap_or("").trim();
        let target_table = ["lib", "bin", "example", "test", "bench"].contains(&table.as_str());
        if target_table && key == "path" {
            problems.push(format!(
                "{krate}/Cargo.toml:{}: a target with a custom path: its sources may lie outside `src`",
                i + 1
            ));
        }
        if table == "package" && key == "build" && !t.replace(' ', "").ends_with("=false") {
            problems.push(format!(
                "{krate}/Cargo.toml:{}: a build script: generated code is not scanned",
                i + 1
            ));
        }
    }
    problems
}

fn lint(root: &Path) -> Result<String, String> {
    let mut errors = Vec::new();
    let mut scanned = 0usize;
    for (core, exempt) in CORES {
        let src = format!("crates/{core}/src");
        if !root.join(&src).is_dir() {
            errors.push(format!(
                "core crate {core} has no source directory {src}: fix CORES in xtask/src/lint_seams.rs"
            ));
            continue;
        }
        errors.extend(manifest_problems(core, root));
        let mut files = Vec::new();
        if let Err(e) = rust_files(root, &src, &mut files, &mut errors) {
            errors.push(e);
            continue;
        }
        for file in files {
            if exempt.iter().any(|name| file == format!("{src}/{name}")) {
                continue;
            }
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
                    "{file}:{line}: {pattern} in core crate {core}: a core consumes events and emits actions; the driver owns the clock, randomness, files, sockets, threads and processes"
                ));
            }
        }
    }
    if errors.is_empty() {
        Ok(format!(
            "ok {} core crate(s), {scanned} source file(s) free of std::time, rand::thread_rng, std::fs, std::net, std::thread and std::process",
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
