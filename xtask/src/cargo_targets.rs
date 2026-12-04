//! Cargo targets of the workspace, from `cargo metadata`, and the compiled module path of every source file reachable
//! from a target root by following its `mod name;` declarations. A cited test file resolves to exactly one target and
//! one module path, or it does not resolve: a file that no target compiles, a file two targets compile (a shared
//! `tests/common/mod.rs`), a missing module file and a `#[path]` attribute are all errors, never guesses.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::rustmods;

/// A minimal JSON value, enough for `cargo metadata` (no number is read, so numbers are kept as text).
#[derive(Debug)]
enum Json {
    Null,
    Bool,
    Number,
    Text(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn text(&self) -> Option<&str> {
        match self {
            Json::Text(t) => Some(t),
            _ => None,
        }
    }

    fn items(&self) -> &[Json] {
        match self {
            Json::Array(items) => items,
            _ => &[],
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Parser<'_> {
    fn space(&mut self) {
        while self.bytes.get(self.at).is_some_and(u8::is_ascii_whitespace) {
            self.at += 1;
        }
    }

    fn eat(&mut self, byte: u8) -> Result<(), String> {
        self.space();
        if self.bytes.get(self.at) == Some(&byte) {
            self.at += 1;
            Ok(())
        } else {
            Err(format!("expected `{}` at byte {}", byte as char, self.at))
        }
    }

    fn word(&mut self, word: &str, value: Json) -> Result<Json, String> {
        if self.bytes[self.at..].starts_with(word.as_bytes()) {
            self.at += word.len();
            Ok(value)
        } else {
            Err(format!("unexpected input at byte {}", self.at))
        }
    }

    fn value(&mut self) -> Result<Json, String> {
        self.space();
        match self.bytes.get(self.at) {
            Some(b'{') => {
                self.at += 1;
                let mut members = Vec::new();
                self.space();
                if self.bytes.get(self.at) == Some(&b'}') {
                    self.at += 1;
                    return Ok(Json::Object(members));
                }
                loop {
                    self.space();
                    let key = self.string()?;
                    self.eat(b':')?;
                    members.push((key, self.value()?));
                    self.space();
                    match self.bytes.get(self.at) {
                        Some(b',') => self.at += 1,
                        Some(b'}') => {
                            self.at += 1;
                            return Ok(Json::Object(members));
                        }
                        _ => return Err(format!("expected `,` or `}}` at byte {}", self.at)),
                    }
                }
            }
            Some(b'[') => {
                self.at += 1;
                let mut items = Vec::new();
                self.space();
                if self.bytes.get(self.at) == Some(&b']') {
                    self.at += 1;
                    return Ok(Json::Array(items));
                }
                loop {
                    items.push(self.value()?);
                    self.space();
                    match self.bytes.get(self.at) {
                        Some(b',') => self.at += 1,
                        Some(b']') => {
                            self.at += 1;
                            return Ok(Json::Array(items));
                        }
                        _ => return Err(format!("expected `,` or `]` at byte {}", self.at)),
                    }
                }
            }
            Some(b'"') => Ok(Json::Text(self.string()?)),
            Some(b't') => self.word("true", Json::Bool),
            Some(b'f') => self.word("false", Json::Bool),
            Some(b'n') => self.word("null", Json::Null),
            Some(b'-' | b'0'..=b'9') => {
                while self
                    .bytes
                    .get(self.at)
                    .is_some_and(|b| b.is_ascii_digit() || b"+-.eE".contains(b))
                {
                    self.at += 1;
                }
                Ok(Json::Number)
            }
            _ => Err(format!("unexpected input at byte {}", self.at)),
        }
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let digits = self
            .bytes
            .get(self.at..self.at + 4)
            .and_then(|b| std::str::from_utf8(b).ok())
            .and_then(|s| u32::from_str_radix(s, 16).ok())
            .ok_or_else(|| format!("bad \\u escape at byte {}", self.at))?;
        self.at += 4;
        Ok(digits)
    }

    fn string(&mut self) -> Result<String, String> {
        if self.bytes.get(self.at) != Some(&b'"') {
            return Err(format!("expected a string at byte {}", self.at));
        }
        self.at += 1;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let b = *self
                .bytes
                .get(self.at)
                .ok_or("unterminated string".to_owned())?;
            self.at += 1;
            match b {
                b'"' => break,
                b'\\' => {
                    let e = *self
                        .bytes
                        .get(self.at)
                        .ok_or("unterminated escape".to_owned())?;
                    self.at += 1;
                    let ch = match e {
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
                            let code = if (0xD800..0xDC00).contains(&first)
                                && self.bytes[self.at..].starts_with(b"\\u")
                            {
                                self.at += 2;
                                let second = self.hex4()?;
                                0x10000 + ((first - 0xD800) << 10) + (second.wrapping_sub(0xDC00))
                            } else {
                                first
                            };
                            char::from_u32(code).unwrap_or('\u{fffd}')
                        }
                        _ => return Err(format!("bad escape at byte {}", self.at)),
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
                _ => out.push(b),
            }
        }
        String::from_utf8(out).map_err(|e| e.to_string())
    }
}

fn parse_json(text: &str) -> Result<Json, String> {
    let mut parser = Parser {
        bytes: text.as_bytes(),
        at: 0,
    };
    let value = parser.value()?;
    parser.space();
    if parser.at == text.len() {
        Ok(value)
    } else {
        Err(format!("trailing input at byte {}", parser.at))
    }
}

/// How `cargo test` selects a target.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Select {
    Lib,
    Bin(String),
    Test(String),
}

/// The target and module path a source file compiles as.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    pub package: String,
    /// `cargo test` arguments selecting the target: `--lib`, `--bin NAME` or `--test NAME`.
    pub selector: Vec<String>,
    /// The module path of the file inside its target (empty for a target root).
    pub modules: Vec<String>,
    describe: String,
}

#[derive(Default)]
pub struct Targets {
    packages: BTreeSet<String>,
    by_file: BTreeMap<String, Vec<Resolved>>,
    /// Layout problems found while following `mod` declarations; reported by the check.
    pub errors: Vec<String>,
    loaded: bool,
}

struct Walk<'a> {
    root: &'a Path,
    package: &'a str,
    select: &'a Select,
    seen: BTreeSet<String>,
    /// Every `#[test]` function found in the target by its full lexical path, with the file it was found in.
    tests: BTreeMap<String, String>,
    out: &'a mut BTreeMap<String, Vec<Resolved>>,
    errors: &'a mut Vec<String>,
}

impl Walk<'_> {
    fn file(&mut self, rel: &str, modules: Vec<String>, is_root: bool) {
        if !self.seen.insert(rel.to_owned()) {
            self.errors.push(format!(
                "{rel} is declared twice inside one Cargo target; the ledger cannot name its module path"
            ));
            return;
        }
        let selector = match self.select {
            Select::Lib => vec!["--lib".to_owned()],
            Select::Bin(n) => vec!["--bin".to_owned(), n.clone()],
            Select::Test(n) => vec!["--test".to_owned(), n.clone()],
        };
        self.out.entry(rel.to_owned()).or_default().push(Resolved {
            package: self.package.to_owned(),
            describe: format!("{} {}", self.package, selector.join(" ")),
            selector,
            modules: modules.clone(),
        });
        let text = match fs::read_to_string(self.root.join(rel)) {
            Ok(t) => t,
            Err(e) => {
                self.errors.push(format!("cannot read {rel}: {e}"));
                return;
            }
        };
        let lexed = rustmods::lex(&text);
        if lexed.path_attribute {
            self.errors.push(format!(
                "{rel} uses #[path = \"..\"], which the ledger does not resolve; declare the module by its file name"
            ));
        }
        let path = Path::new(rel);
        let parent = path.parent().unwrap_or(Path::new(""));
        let base = if is_root || path.file_name().is_some_and(|n| n == "mod.rs") {
            parent.to_path_buf()
        } else {
            parent.join(path.file_stem().unwrap_or_default())
        };
        // Two `#[test]` declarations with one full path (one in a cfg-disabled item, one active) would let the
        // compiled-test listing credit a different declaration than the one cited, so the target is refused.
        for (chain, name) in &lexed.test_functions {
            let mut full = modules.clone();
            full.extend(chain.iter().cloned());
            full.push(name.clone());
            let full = full.join("::");
            if let Some(first) = self.tests.insert(full.clone(), rel.to_owned()) {
                self.errors.push(format!(
                    "two #[test] functions resolve to `{full}` in {} (in {first} and {rel}); cfg is not evaluated, so the ledger cannot tell which one is compiled",
                    self.package
                ));
            }
        }
        // `#[cfg(..)] mod x;` beside an inline `mod x { .. }` (or two declarations of one name) is legal Rust when the
        // cfgs are exclusive, but the lexer does not evaluate cfg: refuse rather than guess which one is compiled.
        let mut declared: BTreeSet<(Vec<String>, String)> = BTreeSet::new();
        for item in lexed.declarations.iter().chain(lexed.inline_modules.iter()) {
            if !declared.insert(item.clone()) {
                self.errors.push(format!(
                    "`mod {}` is declared more than once in {rel} (inline and as a file, or twice); the ledger cannot tell which one is compiled",
                    item.1
                ));
            }
        }
        for (chain, name) in lexed.declarations {
            let mut dir = base.clone();
            for c in &chain {
                dir.push(c);
            }
            let flat = dir.join(format!("{name}.rs"));
            let nested = dir.join(&name).join("mod.rs");
            let found: Vec<String> = [flat, nested]
                .into_iter()
                .filter(|p| self.root.join(p).is_file())
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .collect();
            match found.as_slice() {
                [one] => {
                    let mut child = modules.clone();
                    child.extend(chain.iter().cloned());
                    child.push(name);
                    self.file(one, child, false);
                }
                [] => self.errors.push(format!(
                    "`mod {name};` in {rel} has no file {name}.rs or {name}/mod.rs"
                )),
                _ => self.errors.push(format!(
                    "`mod {name};` in {rel} is ambiguous: both {name}.rs and {name}/mod.rs exist"
                )),
            }
        }
    }
}

/// `cargo metadata --no-deps` of the workspace at `root`.
fn metadata(root: &Path, cargo: &OsStr) -> Result<Json, String> {
    let output = Command::new(cargo)
        .current_dir(root)
        .args([
            "metadata",
            "--no-deps",
            "--offline",
            "--format-version",
            "1",
        ])
        .arg("--manifest-path")
        .arg(root.join("Cargo.toml"))
        .output()
        .map_err(|e| format!("cannot run cargo metadata: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr)
                .lines()
                .last()
                .unwrap_or("")
        ));
    }
    parse_json(&String::from_utf8_lossy(&output.stdout))
        .map_err(|e| format!("cargo metadata output is not JSON: {e}"))
}

/// The binary targets of the workspace and where cargo puts its build output.
pub struct Bins {
    pub target_directory: PathBuf,
    /// `(package, binary name)` of every `bin` target, ordered by package, then name.
    pub bins: Vec<(String, String)>,
}

/// The bin targets of the workspace at `root`, from `cargo metadata --no-deps`.
pub fn bins(root: &Path, cargo: &OsStr) -> Result<Bins, String> {
    let json = metadata(root, cargo)?;
    let target_directory = json
        .get("target_directory")
        .and_then(Json::text)
        .map(PathBuf::from)
        .ok_or("cargo metadata names no target_directory")?;
    let mut bins = BTreeSet::new();
    for package in json.get("packages").map(Json::items).unwrap_or(&[]) {
        let Some(name) = package.get("name").and_then(Json::text) else {
            continue;
        };
        for target in package.get("targets").map(Json::items).unwrap_or(&[]) {
            let is_bin = target
                .get("kind")
                .map(Json::items)
                .unwrap_or(&[])
                .iter()
                .any(|k| k.text() == Some("bin"));
            if let (true, Some(bin)) = (is_bin, target.get("name").and_then(Json::text)) {
                bins.insert((name.to_owned(), bin.to_owned()));
            }
        }
    }
    Ok(Bins {
        target_directory,
        bins: bins.into_iter().collect(),
    })
}

/// The workspace's targets from `cargo metadata --no-deps`. A root without `Cargo.toml` has no targets.
pub fn load(root: &Path, cargo: &OsStr) -> Result<Targets, String> {
    if !root.join("Cargo.toml").is_file() {
        return Ok(Targets::default());
    }
    let json = metadata(root, cargo)?;
    let canonical_root = root
        .canonicalize()
        .map_err(|e| format!("cannot resolve {}: {e}", root.display()))?;
    let mut targets = Targets {
        loaded: true,
        ..Targets::default()
    };
    for package in json.get("packages").map(Json::items).unwrap_or(&[]) {
        let Some(name) = package.get("name").and_then(Json::text) else {
            continue;
        };
        targets.packages.insert(name.to_owned());
        for target in package.get("targets").map(Json::items).unwrap_or(&[]) {
            let kinds: Vec<&str> = target
                .get("kind")
                .map(Json::items)
                .unwrap_or(&[])
                .iter()
                .filter_map(Json::text)
                .collect();
            let target_name = target.get("name").and_then(Json::text).unwrap_or(name);
            let select = if kinds.contains(&"bin") {
                Select::Bin(target_name.to_owned())
            } else if kinds.contains(&"test") {
                Select::Test(target_name.to_owned())
            } else if kinds.iter().any(|k| {
                matches!(
                    *k,
                    "lib" | "rlib" | "proc-macro" | "dylib" | "cdylib" | "staticlib"
                )
            }) {
                Select::Lib
            } else {
                continue;
            };
            let Some(src) = target.get("src_path").and_then(Json::text) else {
                continue;
            };
            let Ok(src) = Path::new(src).canonicalize() else {
                targets
                    .errors
                    .push(format!("target source {src} of {name} does not exist"));
                continue;
            };
            let Ok(rel) = src.strip_prefix(&canonical_root) else {
                continue;
            };
            let rel = rel.to_string_lossy().replace('\\', "/");
            let mut walk = Walk {
                root: &canonical_root,
                package: name,
                select: &select,
                seen: BTreeSet::new(),
                tests: BTreeMap::new(),
                out: &mut targets.by_file,
                errors: &mut targets.errors,
            };
            walk.file(&rel, Vec::new(), true);
        }
    }
    Ok(targets)
}

impl Targets {
    /// True when `cargo metadata` named a package of this name.
    pub fn has_package(&self, name: &str) -> bool {
        self.packages.contains(name)
    }

    /// The one target and module path `file` compiles as.
    pub fn resolve(&self, file: &str) -> Result<&Resolved, String> {
        match self.by_file.get(file).map(Vec::as_slice) {
            Some([one]) => Ok(one),
            Some([]) | None if !self.loaded => Err(format!(
                "{file}: the root has no Cargo workspace, so the test cannot be resolved to a target"
            )),
            Some([]) | None => Err(format!(
                "{file} is not reachable from any Cargo target root (lib, bin or test) through `mod` declarations"
            )),
            Some(many) => Err(format!(
                "{file} is compiled into several targets ({}); the ledger cannot name one",
                many.iter()
                    .map(|r| r.describe.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        }
    }
}
