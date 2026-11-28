//! `cargo xtask obligations check` and `cargo xtask obligations run --phase N`: the obligation ledger.
//!
//! The ledger is the set of tables in `docs/obligations/*.md`. Every row names one testable statement taken from a
//! source (a spec section or line, a protocol document, an owner decision), the kind of evidence that proves it, the
//! task that owns it and the tests that cite it:
//!
//! ```text
//! | ID | source | testable statement | evidence kind | owning task | tests |
//! ```
//!
//! - **ID**: stable and unique across the whole ledger and `discrepancies.md`; the first letter names the file
//!   (`R` requirements, `D` design, `C` contracts, `P` protocol, `I` infrastructure, `O` owner decisions).
//! - **source**: one or more references separated by `;`. `alias#§token` names a heading or table row of the document
//!   the README's alias table maps; `alias#L<n>"snippet"` names a line that must still contain the snippet;
//!   `decision:D<n>` names an owner decision (a private ledger: cited by ID only). A reference that no longer
//!   resolves fails the check.
//! - **evidence kind**: `model` (TLC), `sim` (the deterministic simulator), `process-kill`, `production test`,
//!   `qualification` (drills and lab runs), joined by `+` when a row needs several; or `inventory` (a section or
//!   decision not yet itemized; owned by a later phase `P<n>`, which itemizes it before it starts); or `retired`
//!   (superseded by a named decision; the statement starts `Retired by`).
//! - **owning task**: `<phase>.<task>` (for example `1.4`) or `P<n>` for a later phase's rows.
//! - **tests**: `path::name` of every citing test, exactly the set the citations produce.
//!
//! A test cites a row with a line `// obligation: <ID>[, <ID>...] [kind=<kind>]` directly above its `#[test]`
//! function (kind defaults to `production`; `sim`, `process-kill` and `qualification` must be named). A TLA+ invariant
//! cites with a `\* obligation: <ID>` comment directly above its definition; its kind is `model`.
//!
//! `check` runs on every commit and covers the rows of landed tasks (README: `Landed tasks`). `run --phase N` is the
//! phase gate: every row owned by phase N or earlier must be itemized and cited, and every cited test is executed
//! through the runner registered for its evidence kind. A kind without a registered runner fails with
//! `runner not available`; task 0.10 registers the `model` runner and task 1.9 the `qualification` runner.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The ledger directory, relative to the repository root.
pub const DIR: &str = "docs/obligations";

const USAGE: &str = "usage: cargo xtask obligations check [--root DIR]\n       cargo xtask obligations run --phase N [--build-digest HEX] [--root DIR]";

/// Directories searched for citations, relative to the repository root.
const CITATION_ROOTS: [&str; 3] = ["crates", "xtask", "models"];

/// Directory names never searched (build output, vendored sources, test fixtures).
const SKIPPED_DIRS: [&str; 4] = ["target", "vendor", "fixtures", ".git"];

const RUST_CITE: &str = "// obligation:";
const TLA_CITE: &str = "\\* obligation:";

/// The kind of evidence a row asks for and a test provides.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Model,
    Sim,
    ProcessKill,
    Production,
    Qualification,
}

impl Kind {
    fn cell(self) -> &'static str {
        match self {
            Kind::Model => "model",
            Kind::Sim => "sim",
            Kind::ProcessKill => "process-kill",
            Kind::Production => "production test",
            Kind::Qualification => "qualification",
        }
    }

    fn from_cell(text: &str) -> Option<Kind> {
        [
            Kind::Model,
            Kind::Sim,
            Kind::ProcessKill,
            Kind::Production,
            Kind::Qualification,
        ]
        .into_iter()
        .find(|k| k.cell() == text)
    }

    /// The word a citation uses: `production` for `production test`, the cell text otherwise.
    fn from_citation(text: &str) -> Option<Kind> {
        if text == "production" {
            Some(Kind::Production)
        } else {
            Kind::from_cell(text)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Evidence {
    Kinds(BTreeSet<Kind>),
    Inventory,
    Retired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Owner {
    Task(u8, u8),
    Phase(u8),
    Nobody,
}

impl Owner {
    fn phase(self) -> Option<u8> {
        match self {
            Owner::Task(p, _) | Owner::Phase(p) => Some(p),
            Owner::Nobody => None,
        }
    }
}

/// Phase 0 has tasks 0.1 to 0.10, phase 1 has tasks 1.1 to 1.9 (the plan's task list).
fn valid_task(phase: u8, task: u8) -> bool {
    match phase {
        0 => (1..=10).contains(&task),
        1 => (1..=9).contains(&task),
        _ => false,
    }
}

fn parse_task(text: &str) -> Option<(u8, u8)> {
    let (p, t) = text.split_once('.')?;
    let (p, t) = (p.parse::<u8>().ok()?, t.parse::<u8>().ok()?);
    valid_task(p, t).then_some((p, t))
}

fn parse_owner(text: &str) -> Option<Owner> {
    if text == "—" || text == "-" {
        return Some(Owner::Nobody);
    }
    if let Some(n) = text.strip_prefix('P') {
        let n = n.parse::<u8>().ok()?;
        return (n <= 8).then_some(Owner::Phase(n));
    }
    parse_task(text).map(|(p, t)| Owner::Task(p, t))
}

#[derive(Debug)]
struct Row {
    id: String,
    file: String,
    line: usize,
    source: String,
    statement: String,
    evidence: Evidence,
    owner: Owner,
    tests: BTreeSet<String>,
}

impl Row {
    fn at(&self) -> String {
        format!("{}:{}", self.file, self.line)
    }
}

/// One record of `discrepancies.md`: a difference found against the Go reference and what was ruled.
#[derive(Debug)]
struct Discrepancy {
    id: String,
    line: usize,
    observation: String,
    spec_text: String,
    ruling: String,
    regression: String,
}

/// A test (or TLA+ invariant) citing one or more rows.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Citation {
    ids: Vec<String>,
    file: String,
    name: String,
    kind: Kind,
    line: usize,
}

impl Citation {
    fn key(&self) -> String {
        format!("{}::{}", self.file, self.name)
    }
}

#[derive(Default)]
struct Scan {
    citations: Vec<Citation>,
    /// Every `#[test]` function: `(file, name)`.
    tests: BTreeSet<(String, String)>,
    errors: Vec<String>,
}

struct Ledger {
    rows: Vec<Row>,
    discrepancies: Vec<Discrepancy>,
    landed: BTreeSet<(u8, u8)>,
    phase: u8,
    aliases: BTreeMap<String, String>,
}

// ---------------------------------------------------------------------------------------------------------------
// Parsing the tables

fn cells(line: &str) -> Option<Vec<String>> {
    let line = line.trim();
    let inner = line.strip_prefix('|')?.strip_suffix('|')?;
    Some(inner.split('|').map(|c| c.trim().to_owned()).collect())
}

fn is_separator(cells: &[String]) -> bool {
    cells
        .iter()
        .all(|c| !c.is_empty() && c.chars().all(|ch| ch == '-' || ch == ':'))
}

/// `R11-2`, `D7.1-4`, `C12-3`, `P-ingest-7`, `I-sim-3`: an uppercase letter, then dot-separated alphanumerics, then
/// lowercase alphanumeric words, and a decimal serial last.
fn valid_id(id: &str) -> bool {
    let parts: Vec<&str> = id.split('-').collect();
    let [first, middle @ .., last] = parts.as_slice() else {
        return false;
    };
    let mut chars = first.chars();
    let head_ok = chars.next().is_some_and(|c| c.is_ascii_uppercase())
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '.');
    head_ok
        && middle.iter().all(|m| {
            !m.is_empty()
                && m.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        })
        && !last.is_empty()
        && last.chars().all(|c| c.is_ascii_digit())
}

fn ledger_prefix(stem: &str) -> Option<char> {
    match stem {
        "requirements" => Some('R'),
        "design" => Some('D'),
        "contracts" => Some('C'),
        "protocol" => Some('P'),
        "infrastructure" => Some('I'),
        "decisions" => Some('O'),
        _ => None,
    }
}

fn parse_evidence(text: &str) -> Result<Evidence, String> {
    match text {
        "inventory" => Ok(Evidence::Inventory),
        "retired" => Ok(Evidence::Retired),
        _ => {
            let mut kinds = BTreeSet::new();
            for part in text.split('+') {
                let part = part.trim();
                let kind = Kind::from_cell(part).ok_or_else(|| {
                    format!(
                        "unknown evidence kind `{part}` (model, sim, process-kill, production test, qualification, inventory, retired)"
                    )
                })?;
                kinds.insert(kind);
            }
            Ok(Evidence::Kinds(kinds))
        }
    }
}

fn parse_tests(cell: &str) -> Result<BTreeSet<String>, String> {
    let mut out = BTreeSet::new();
    if cell.is_empty() || cell == "—" || cell == "-" {
        return Ok(out);
    }
    for entry in cell.split(',') {
        let entry = entry.trim();
        if !entry.contains("::") {
            return Err(format!("test entry `{entry}` is not path::name"));
        }
        out.insert(entry.to_owned());
    }
    Ok(out)
}

fn parse_row(file: &str, line: usize, cells: &[String], errors: &mut Vec<String>) -> Option<Row> {
    let at = format!("{file}:{line}");
    let [id, source, statement, evidence, owner, tests] = cells else {
        errors.push(format!(
            "{at}: a row has {} cells, expected 6 (ID, source, statement, evidence kind, owning task, tests)",
            cells.len()
        ));
        return None;
    };
    if !valid_id(id) {
        errors.push(format!("{at}: `{id}` is not a valid obligation ID"));
        return None;
    }
    let evidence = match parse_evidence(evidence) {
        Ok(e) => e,
        Err(e) => {
            errors.push(format!("{at}: {id}: {e}"));
            return None;
        }
    };
    let Some(owner) = parse_owner(owner) else {
        errors.push(format!(
            "{at}: {id}: `{owner}` is not an owning task (`<phase>.<task>` of the plan, `P<n>`, or `—`)"
        ));
        return None;
    };
    let tests = match parse_tests(tests) {
        Ok(t) => t,
        Err(e) => {
            errors.push(format!("{at}: {id}: {e}"));
            return None;
        }
    };
    if statement.is_empty() {
        errors.push(format!("{at}: {id}: the statement is empty"));
    }
    Some(Row {
        id: id.clone(),
        file: file.to_owned(),
        line,
        source: source.clone(),
        statement: statement.clone(),
        evidence,
        owner,
        tests,
    })
}

fn parse_readme(
    text: &str,
    errors: &mut Vec<String>,
) -> (BTreeSet<(u8, u8)>, u8, BTreeMap<String, String>) {
    let mut landed = BTreeSet::new();
    let mut phase = None;
    let mut aliases = BTreeMap::new();
    let mut saw_landed = false;
    for line in text.lines() {
        let line = line.trim();
        if let Some(list) = line.strip_prefix("Landed tasks:") {
            saw_landed = true;
            for item in list.split(',') {
                let item = item.trim().trim_end_matches('.');
                if item.is_empty() {
                    continue;
                }
                match parse_task(item) {
                    Some(t) => {
                        landed.insert(t);
                    }
                    None => errors.push(format!(
                        "{DIR}/README.md: `{item}` is not a task of the plan"
                    )),
                }
            }
        } else if let Some(n) = line.strip_prefix("Current phase:") {
            match n.trim().trim_end_matches('.').parse::<u8>() {
                Ok(n) if n <= 8 => phase = Some(n),
                _ => errors.push(format!(
                    "{DIR}/README.md: `Current phase:` must be a number 0 to 8"
                )),
            }
        } else if let Some(c) = cells(line)
            && let [alias, path] = c.as_slice()
        {
            let alias = alias.trim_matches('`');
            if !alias.is_empty() && alias != "alias" && !is_separator(&c) {
                aliases.insert(alias.to_owned(), path.trim_matches('`').to_owned());
            }
        }
    }
    if !saw_landed {
        errors.push(format!("{DIR}/README.md: no `Landed tasks:` line"));
    }
    if phase.is_none() {
        errors.push(format!("{DIR}/README.md: no `Current phase:` line"));
    }
    (landed, phase.unwrap_or(0), aliases)
}

fn parse_discrepancy(
    line: usize,
    cells: &[String],
    errors: &mut Vec<String>,
) -> Option<Discrepancy> {
    let at = format!("{DIR}/discrepancies.md:{line}");
    let [id, observation, spec_text, ruling, regression] = cells else {
        errors.push(format!(
            "{at}: a discrepancy has {} cells, expected 5 (ID, observation, spec text, ruling, regression test)",
            cells.len()
        ));
        return None;
    };
    if !valid_id(id) {
        errors.push(format!("{at}: `{id}` is not a valid ID"));
        return None;
    }
    Some(Discrepancy {
        id: id.clone(),
        line,
        observation: observation.clone(),
        spec_text: spec_text.clone(),
        ruling: ruling.clone(),
        regression: regression.clone(),
    })
}

fn read(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
}

fn load(root: &Path, errors: &mut Vec<String>) -> Ledger {
    let dir = root.join(DIR);
    let (landed, phase, aliases) = match read(&dir.join("README.md")) {
        Ok(text) => parse_readme(&text, errors),
        Err(e) => {
            errors.push(e);
            (BTreeSet::new(), 0, BTreeMap::new())
        }
    };
    let mut rows = Vec::new();
    let mut discrepancies = Vec::new();
    let mut files: Vec<PathBuf> = match fs::read_dir(&dir) {
        Ok(entries) => entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "md"))
            .collect(),
        Err(e) => {
            errors.push(format!("cannot read {}: {e}", dir.display()));
            Vec::new()
        }
    };
    files.sort();
    for path in files {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let stem = name.trim_end_matches(".md").to_owned();
        if name == "README.md" {
            continue;
        }
        let rel = format!("{DIR}/{name}");
        let text = match read(&path) {
            Ok(t) => t,
            Err(e) => {
                errors.push(e);
                continue;
            }
        };
        let is_disc = name == "discrepancies.md";
        let prefix = ledger_prefix(&stem);
        if !is_disc && prefix.is_none() {
            errors.push(format!(
                "{rel}: not a ledger file (requirements, design, contracts, protocol, infrastructure, decisions, discrepancies)"
            ));
            continue;
        }
        for (i, line) in text.lines().enumerate() {
            let line_no = i + 1;
            let Some(c) = cells(line) else { continue };
            if is_separator(&c) || c.first().is_some_and(|f| f == "ID") {
                continue;
            }
            if is_disc {
                if let Some(d) = parse_discrepancy(line_no, &c, errors) {
                    discrepancies.push(d);
                }
            } else if let Some(row) = parse_row(&rel, line_no, &c, errors) {
                if Some(row.id.chars().next().unwrap_or(' ')) != prefix {
                    errors.push(format!(
                        "{}: {} belongs in the ledger file of its prefix, not {name}",
                        row.at(),
                        row.id
                    ));
                }
                rows.push(row);
            }
        }
    }
    Ledger {
        rows,
        discrepancies,
        landed,
        phase,
        aliases,
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Source references

struct Docs<'a> {
    root: &'a Path,
    cache: BTreeMap<String, Result<Vec<String>, String>>,
}

impl<'a> Docs<'a> {
    fn new(root: &'a Path) -> Docs<'a> {
        Docs {
            root,
            cache: BTreeMap::new(),
        }
    }

    fn lines(&mut self, rel: &str) -> Result<&[String], String> {
        if !self.cache.contains_key(rel) {
            let loaded = fs::read_to_string(self.root.join(rel))
                .map(|t| t.lines().map(str::to_owned).collect())
                .map_err(|e| format!("cannot read {rel}: {e}"));
            self.cache.insert(rel.to_owned(), loaded);
        }
        match &self.cache[rel] {
            Ok(lines) => Ok(lines),
            Err(e) => Err(e.clone()),
        }
    }

    /// Resolves one source reference against the committed documents.
    fn resolve(
        &mut self,
        aliases: &BTreeMap<String, String>,
        reference: &str,
    ) -> Result<(), String> {
        if let Some(d) = reference.strip_prefix("decision:") {
            let ok = d
                .strip_prefix('D')
                .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()));
            return if ok {
                Ok(())
            } else {
                Err(format!("`{reference}` is not decision:D<number>"))
            };
        }
        if let Some(r) = reference.strip_prefix("ruling:") {
            let ok = r
                .strip_prefix("R-")
                .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()));
            if !ok {
                return Err(format!("`{reference}` is not ruling:R-<number>"));
            }
            let marker = format!("- {r}:");
            let lines = self
                .lines(&format!("{DIR}/README.md"))
                .map_err(|e| format!("`{reference}`: {e}"))?;
            return if lines.iter().any(|l| l.trim_start().starts_with(&marker)) {
                Ok(())
            } else {
                Err(format!("`{reference}`: the README lists no ruling `{r}`"))
            };
        }
        let (alias, anchor) = reference
            .split_once('#')
            .ok_or_else(|| format!("`{reference}` has no #anchor"))?;
        let path = aliases
            .get(alias)
            .ok_or_else(|| format!("`{reference}`: `{alias}` is not in the README alias table"))?;
        let lines = self
            .lines(path)
            .map_err(|e| format!("`{reference}`: {e}"))?;
        if let Some(task) = anchor.strip_prefix("task-") {
            let token = format!("Task {task}");
            if has_section(lines, &token) {
                Ok(())
            } else {
                Err(format!("`{reference}`: no heading `{token}` in {path}"))
            }
        } else if let Some(token) = anchor.strip_prefix('§') {
            if has_section(lines, token) {
                Ok(())
            } else {
                Err(format!(
                    "`{reference}`: no heading or table row `{token}` in {path}"
                ))
            }
        } else if let Some(rest) = anchor.strip_prefix('L') {
            line_ref(lines, rest).map_err(|e| format!("`{reference}`: {e} in {path}"))
        } else {
            Err(format!(
                "`{reference}`: the anchor is task-<n.m>, §<section> or L<line>\"<snippet>\""
            ))
        }
    }
}

/// True when `text` starts with `token` at a word boundary (`7` matches `7. Durable`, not `7.1 Stable`).
fn boundary(text: &str, token: &str) -> bool {
    let Some(rest) = text.strip_prefix(token) else {
        return false;
    };
    match rest.chars().next() {
        None | Some(' ' | ':') => true,
        Some('.') => rest[1..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_alphanumeric()),
        Some(_) => false,
    }
}

fn has_section(lines: &[String], token: &str) -> bool {
    lines.iter().any(|l| {
        let t = l.trim_start();
        if t.starts_with('#') {
            boundary(t.trim_start_matches('#').trim_start(), token)
        } else if t.starts_with('|') {
            let first = t
                .trim_start_matches('|')
                .split('|')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches(|c| c == '*' || c == '`');
            first == token
        } else {
            false
        }
    })
}

/// `L<n>"snippet"`: the snippet must appear in the document. The line number is a hint: a line that moved still
/// resolves, a line whose text was edited or removed does not.
fn line_ref(lines: &[String], rest: &str) -> Result<(), String> {
    let (num, snippet) = rest
        .split_once('"')
        .ok_or("a line reference needs a quoted snippet: L<n>\"text\"")?;
    let snippet = snippet
        .strip_suffix('"')
        .ok_or("the snippet needs a closing quote")?;
    let n: usize = num
        .parse()
        .map_err(|_| format!("`{num}` is not a line number"))?;
    if snippet.is_empty() {
        return Err("the snippet is empty".to_owned());
    }
    if lines.iter().any(|l| l.contains(snippet)) {
        return Ok(());
    }
    match n.checked_sub(1).and_then(|i| lines.get(i)) {
        Some(_) => Err(format!(
            "line {n} no longer contains `{snippet}`, and the text is nowhere else"
        )),
        None => Err(format!(
            "there is no line {n}, and `{snippet}` is nowhere in the document"
        )),
    }
}

/// Splits a source cell into its references.
fn references(cell: &str) -> Vec<&str> {
    cell.split(';')
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .collect()
}

// ---------------------------------------------------------------------------------------------------------------
// Finding citations

fn skipped(name: &str) -> bool {
    name.starts_with('.') || SKIPPED_DIRS.contains(&name)
}

fn walk(root: &Path, rel: &str, out: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(root.join(rel)) else {
        return;
    };
    let mut names: Vec<(String, bool)> = entries
        .filter_map(Result::ok)
        .map(|e| {
            (
                e.file_name().to_string_lossy().into_owned(),
                e.path().is_dir(),
            )
        })
        .collect();
    names.sort();
    for (name, is_dir) in names {
        if skipped(&name) {
            continue;
        }
        let child = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        if is_dir {
            walk(root, &child, out);
        } else if name.ends_with(".rs") || name.ends_with(".tla") {
            out.push(child);
        }
    }
}

fn is_test_attribute(attr: &str) -> bool {
    let inner = attr.trim_start_matches("#[").trim_end_matches(']');
    let name = inner.split('(').next().unwrap_or("").trim();
    name == "test" || name.ends_with("::test")
}

/// The name of the function a line declares, if it declares one.
fn fn_name(line: &str) -> Option<&str> {
    let mut s = line.trim_start();
    while let Some(rest) = [
        "pub(crate) ",
        "pub(super) ",
        "pub ",
        "async ",
        "const ",
        "unsafe ",
    ]
    .iter()
    .find_map(|p| s.strip_prefix(p))
    {
        s = rest.trim_start();
    }
    let rest = s.strip_prefix("fn ")?.trim_start();
    let end = rest
        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    (end > 0).then(|| &rest[..end])
}

/// From `start`, skips comment and attribute lines and returns the function declared next, with whether an attribute
/// marked it a test. `None` when anything else (a blank line, an item that is not a function) comes first.
fn next_function(lines: &[&str], start: usize) -> Option<(String, bool)> {
    let mut is_test = false;
    let mut i = start;
    while let Some(line) = lines.get(i) {
        let t = line.trim();
        if t.starts_with("#[") {
            if is_test_attribute(t) {
                is_test = true;
            }
            while !lines.get(i).is_some_and(|l| l.trim_end().ends_with(']')) {
                i += 1;
                if i >= lines.len() {
                    return None;
                }
            }
        } else if t.starts_with("//") {
            // another comment (or citation) above the same function
        } else {
            return fn_name(t).map(|n| (n.to_owned(), is_test));
        }
        i += 1;
    }
    None
}

fn parse_citation(rest: &str, tla: bool, at: &str) -> Result<(Vec<String>, Kind), String> {
    let mut ids = Vec::new();
    let mut kind = if tla { Kind::Model } else { Kind::Production };
    for token in rest
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|t| !t.is_empty())
    {
        if let Some(k) = token.strip_prefix("kind=") {
            let parsed = Kind::from_citation(k)
                .ok_or_else(|| format!("{at}: unknown citation kind `{k}`"))?;
            if tla && parsed != Kind::Model {
                return Err(format!("{at}: a TLA+ citation has kind model"));
            }
            if !tla && parsed == Kind::Model {
                return Err(format!("{at}: only a TLA+ invariant has kind model"));
            }
            kind = parsed;
        } else if valid_id(token) {
            ids.push(token.to_owned());
        } else {
            return Err(format!("{at}: `{token}` is not an obligation ID"));
        }
    }
    if ids.is_empty() {
        return Err(format!("{at}: a citation names no obligation ID"));
    }
    Ok((ids, kind))
}

fn scan_rust(file: &str, text: &str, scan: &mut Scan) {
    let lines: Vec<&str> = text.lines().collect();
    for (i, raw) in lines.iter().enumerate() {
        let t = raw.trim();
        let at = format!("{file}:{}", i + 1);
        if let Some(rest) = t.strip_prefix(RUST_CITE) {
            match parse_citation(rest, false, &at) {
                Err(e) => scan.errors.push(e),
                Ok((ids, kind)) => match next_function(&lines, i + 1) {
                    Some((name, true)) => scan.citations.push(Citation {
                        ids,
                        file: file.to_owned(),
                        name,
                        kind,
                        line: i + 1,
                    }),
                    Some((name, false)) => scan.errors.push(format!(
                        "{at}: the citation sits above `{name}`, which is not a #[test] function"
                    )),
                    None => scan.errors.push(format!(
                        "{at}: a citation must sit immediately above a #[test] function"
                    )),
                },
            }
        }
        if t.starts_with("#[")
            && is_test_attribute(t)
            && let Some((name, true)) = next_function(&lines, i)
        {
            scan.tests.insert((file.to_owned(), name));
        }
    }
}

fn scan_tla(file: &str, text: &str, scan: &mut Scan) {
    let lines: Vec<&str> = text.lines().collect();
    for (i, raw) in lines.iter().enumerate() {
        let Some(rest) = raw.trim().strip_prefix(TLA_CITE) else {
            continue;
        };
        let at = format!("{file}:{}", i + 1);
        let (ids, kind) = match parse_citation(rest, true, &at) {
            Ok(v) => v,
            Err(e) => {
                scan.errors.push(e);
                continue;
            }
        };
        let definition = lines[i + 1..]
            .iter()
            .map(|l| l.trim())
            .find(|l| !l.starts_with("\\*") && !l.starts_with("(*"));
        let name = definition
            .and_then(|l| l.split_once("=="))
            .map(|(head, _)| head.split('(').next().unwrap_or("").trim().to_owned())
            .filter(|n| !n.is_empty() && n.chars().all(|c| c.is_alphanumeric() || c == '_'));
        match name {
            Some(name) => scan.citations.push(Citation {
                ids,
                file: file.to_owned(),
                name,
                kind,
                line: i + 1,
            }),
            None => scan.errors.push(format!(
                "{at}: a TLA+ citation must sit directly above an invariant definition `Name ==`"
            )),
        }
    }
}

fn scan(root: &Path) -> Scan {
    let mut out = Scan::default();
    let mut files = Vec::new();
    for dir in CITATION_ROOTS {
        walk(root, dir, &mut files);
    }
    for file in files {
        let Ok(text) = fs::read_to_string(root.join(&file)) else {
            continue;
        };
        if file.ends_with(".tla") {
            scan_tla(&file, &text, &mut out);
        } else {
            scan_rust(&file, &text, &mut out);
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------------------------
// The check

fn is_landed(ledger: &Ledger, owner: Owner) -> bool {
    matches!(owner, Owner::Task(p, t) if ledger.landed.contains(&(p, t)))
}

fn validate(root: &Path, ledger: &Ledger, scan: &Scan) -> Vec<String> {
    let mut errors = Vec::new();
    let mut docs = Docs::new(root);

    let mut by_id: BTreeMap<&str, &Row> = BTreeMap::new();
    for row in &ledger.rows {
        if let Some(first) = by_id.insert(row.id.as_str(), row) {
            errors.push(format!(
                "{}: duplicate ID {} (first at {})",
                row.at(),
                row.id,
                first.at()
            ));
        }
    }
    for d in &ledger.discrepancies {
        if by_id.contains_key(d.id.as_str()) {
            errors.push(format!(
                "{DIR}/discrepancies.md:{}: duplicate ID {}",
                d.line, d.id
            ));
        }
    }

    let mut cited_by: BTreeMap<&str, Vec<&Citation>> = BTreeMap::new();
    for c in &scan.citations {
        for id in &c.ids {
            cited_by.entry(id.as_str()).or_default().push(c);
        }
    }

    for row in &ledger.rows {
        validate_row(ledger, row, &cited_by, &mut docs, &mut errors);
    }

    for c in &scan.citations {
        for id in &c.ids {
            let at = format!("{}:{}", c.file, c.line);
            let Some(row) = by_id.get(id.as_str()) else {
                errors.push(format!("{at}: {} cites unknown obligation {id}", c.key()));
                continue;
            };
            match &row.evidence {
                Evidence::Inventory | Evidence::Retired => errors.push(format!(
                    "{at}: {} cites {id}, which is an inventory or retired row and takes no tests",
                    c.key()
                )),
                Evidence::Kinds(kinds) => {
                    if !is_landed(ledger, row.owner) {
                        errors.push(format!(
                            "{at}: {} cites {id}, whose owning task has not landed",
                            c.key()
                        ));
                    } else if !kinds.contains(&c.kind) {
                        let wanted: Vec<&str> = kinds.iter().map(|k| k.cell()).collect();
                        errors.push(format!(
                            "{at}: {} is {} evidence but {id} asks for {} evidence",
                            c.key(),
                            c.kind.cell(),
                            wanted.join(" + ")
                        ));
                    }
                }
            }
        }
    }

    for d in &ledger.discrepancies {
        validate_discrepancy(ledger, d, scan, &mut docs, &mut errors);
    }
    errors
}

fn validate_row(
    ledger: &Ledger,
    row: &Row,
    cited_by: &BTreeMap<&str, Vec<&Citation>>,
    docs: &mut Docs,
    errors: &mut Vec<String>,
) {
    let at = row.at();
    let refs = references(&row.source);
    if refs.is_empty() {
        errors.push(format!("{at}: {} has no source reference", row.id));
    }
    for r in refs {
        if let Err(e) = docs.resolve(&ledger.aliases, r) {
            errors.push(format!("{at}: {}: stale source reference: {e}", row.id));
        }
    }
    let cites = cited_by
        .get(row.id.as_str())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    match &row.evidence {
        Evidence::Retired => {
            if !row.statement.starts_with("Retired by ") {
                errors.push(format!("{at}: {} is retired, so its statement must start `Retired by <decision or section>:`", row.id));
            }
            if row.owner != Owner::Nobody || !row.tests.is_empty() {
                errors.push(format!(
                    "{at}: {} is retired and takes no owning task or tests",
                    row.id
                ));
            }
        }
        Evidence::Inventory => {
            match row.owner {
                Owner::Phase(p) if p > ledger.phase => {}
                Owner::Phase(p) => errors.push(format!(
                    "{at}: {} is an inventory row of phase {p}, which has started (current phase {}); itemize it",
                    row.id, ledger.phase
                )),
                _ => errors.push(format!("{at}: {} is an inventory row and must be owned by a later phase `P<n>`", row.id)),
            }
            if !row.tests.is_empty() {
                errors.push(format!(
                    "{at}: {} is an inventory row and takes no tests",
                    row.id
                ));
            }
        }
        Evidence::Kinds(kinds) => {
            if row.owner == Owner::Nobody {
                errors.push(format!("{at}: {} has evidence but no owning task", row.id));
            }
            let actual: BTreeSet<String> = cites.iter().map(|c| c.key()).collect();
            if actual != row.tests {
                errors.push(format!(
                    "{at}: the tests column of {} lists [{}] but the citations are [{}]",
                    row.id,
                    row.tests.iter().cloned().collect::<Vec<_>>().join(", "),
                    actual.iter().cloned().collect::<Vec<_>>().join(", ")
                ));
            }
            if is_landed(ledger, row.owner) {
                if cites.is_empty() {
                    errors.push(format!(
                        "{at}: {} is owned by a landed task but no test cites it",
                        row.id
                    ));
                }
                for kind in kinds {
                    if !cites.is_empty() && !cites.iter().any(|c| c.kind == *kind) {
                        errors.push(format!(
                            "{at}: {} has no {} evidence cited",
                            row.id,
                            kind.cell()
                        ));
                    }
                }
            }
        }
    }
}

fn validate_discrepancy(
    ledger: &Ledger,
    d: &Discrepancy,
    scan: &Scan,
    docs: &mut Docs,
    errors: &mut Vec<String>,
) {
    let at = format!("{DIR}/discrepancies.md:{}", d.line);
    if d.observation.is_empty() {
        errors.push(format!("{at}: {} has no observation", d.id));
    }
    let ruling = d.ruling.to_lowercase();
    let ruled = ruling == "rust matches spec"
        || ruling == "go matches spec"
        || (ruling.starts_with("spec silent")
            && ruling.contains(" d")
            && ruling.chars().any(|c| c.is_ascii_digit()));
    if !ruled {
        errors.push(format!(
            "{at}: {} has no ruling (`Rust matches spec`, `Go matches spec`, or `spec silent: owner D<n>`)",
            d.id
        ));
    }
    let refs = references(&d.spec_text);
    if refs.is_empty() {
        errors.push(format!("{at}: {} has no spec text reference", d.id));
    }
    for r in refs {
        if let Err(e) = docs.resolve(&ledger.aliases, r) {
            errors.push(format!("{at}: {}: stale spec text reference: {e}", d.id));
        }
    }
    let regression = d.regression.trim();
    let exists = regression
        .split_once("::")
        .is_some_and(|(file, name)| scan.tests.contains(&(file.to_owned(), name.to_owned())));
    if !exists {
        errors.push(format!(
            "{at}: {} names no existing regression test (`path::name` of a #[test] function; found `{regression}`)",
            d.id
        ));
    }
}

fn check_all(root: &Path) -> (Ledger, Scan, Vec<String>) {
    let mut errors = Vec::new();
    let ledger = load(root, &mut errors);
    let scan = scan(root);
    errors.extend(scan.errors.iter().cloned());
    errors.extend(validate(root, &ledger, &scan));
    (ledger, scan, errors)
}

fn fail(errors: Vec<String>) -> String {
    errors.join("\n")
}

fn check(root: &Path) -> Result<String, String> {
    let (ledger, scan, errors) = check_all(root);
    if !errors.is_empty() {
        return Err(fail(errors));
    }
    let evidence = ledger
        .rows
        .iter()
        .filter(|r| matches!(r.evidence, Evidence::Kinds(_)))
        .count();
    let inventory = ledger
        .rows
        .iter()
        .filter(|r| r.evidence == Evidence::Inventory)
        .count();
    let retired = ledger.rows.len() - evidence - inventory;
    let landed = ledger
        .rows
        .iter()
        .filter(|r| matches!(r.evidence, Evidence::Kinds(_)) && is_landed(&ledger, r.owner))
        .count();
    Ok(format!(
        "ok {} rows ({evidence} itemized, {inventory} inventory, {retired} retired), {landed} landed rows cited by {} tests",
        ledger.rows.len(),
        scan.citations.len()
    ))
}

// ---------------------------------------------------------------------------------------------------------------
// The phase gate

/// One execution of one cited test.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Job {
    kind: Kind,
    file: String,
    name: String,
}

#[derive(Clone, Debug)]
struct Outcome {
    result: String,
    pass: bool,
    detail: String,
}

impl Outcome {
    fn pass() -> Outcome {
        Outcome {
            result: "pass".to_owned(),
            pass: true,
            detail: String::new(),
        }
    }

    fn fail(result: &str, detail: String) -> Outcome {
        Outcome {
            result: result.to_owned(),
            pass: false,
            detail,
        }
    }
}

/// Runs the cited tests of one evidence kind.
trait Runner {
    fn run(&self, root: &Path, jobs: &[Job]) -> Vec<Outcome>;
}

/// The runners by evidence kind. A kind without a runner fails the gate with `runner not available`: task 0.10
/// registers `model` (TLC through `xtask models check`), task 1.9 registers `qualification` (drills by result file).
fn registry() -> BTreeMap<Kind, Box<dyn Runner>> {
    let mut runners: BTreeMap<Kind, Box<dyn Runner>> = BTreeMap::new();
    for kind in [Kind::Sim, Kind::ProcessKill, Kind::Production] {
        runners.insert(kind, Box::new(CargoRunner));
    }
    runners
}

/// Runs cited Rust tests with `cargo test`, one invocation per test target.
struct CargoRunner;

/// The package and `cargo test` target selector of the test target a file belongs to.
fn cargo_target(root: &Path, file: &str) -> Result<(String, Vec<String>), String> {
    for ancestor in Path::new(file).ancestors().skip(1) {
        let manifest = root.join(ancestor).join("Cargo.toml");
        if !manifest.is_file() {
            continue;
        }
        let table: toml::Table = read(&manifest)?
            .parse()
            .map_err(|e| format!("{} is not valid TOML: {e}", manifest.display()))?;
        let Some(package) = table
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(toml::Value::as_str)
        else {
            continue;
        };
        let rel = Path::new(file)
            .strip_prefix(ancestor)
            .map_err(|e| e.to_string())?;
        let parts: Vec<String> = rel
            .iter()
            .map(|c| c.to_string_lossy().into_owned())
            .collect();
        let stem = |s: &str| s.trim_end_matches(".rs").to_owned();
        let selector = match parts.as_slice() {
            [first, second, ..] if first == "tests" => vec!["--test".to_owned(), stem(second)],
            [first, second, third, ..] if first == "src" && second == "bin" => {
                vec!["--bin".to_owned(), stem(third)]
            }
            [first, ..] if first == "src" => {
                if root.join(ancestor).join("src").join("lib.rs").is_file() {
                    vec!["--lib".to_owned()]
                } else {
                    vec!["--bin".to_owned(), package.to_owned()]
                }
            }
            _ => {
                return Err(format!(
                    "{file} is not under src/ or tests/ of package {package}"
                ));
            }
        };
        return Ok((package.to_owned(), selector));
    }
    Err(format!("no Cargo package contains {file}"))
}

fn tail(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(5)..].join(" | ")
}

impl Runner for CargoRunner {
    fn run(&self, root: &Path, jobs: &[Job]) -> Vec<Outcome> {
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let mut outcomes: Vec<Option<Outcome>> = vec![None; jobs.len()];
        let mut groups: BTreeMap<(String, Vec<String>), Vec<usize>> = BTreeMap::new();
        for (i, job) in jobs.iter().enumerate() {
            match cargo_target(root, &job.file) {
                Ok(target) => groups.entry(target).or_default().push(i),
                Err(e) => outcomes[i] = Some(Outcome::fail("fail", e)),
            }
        }
        for ((package, selector), indices) in groups {
            let names: BTreeSet<&str> = indices.iter().map(|&i| jobs[i].name.as_str()).collect();
            let mut command = Command::new(&cargo);
            command
                .current_dir(root)
                .args(["test", "--locked", "--offline", "-p", package.as_str()])
                .args(&selector)
                .arg("--")
                .args(&names);
            let output = match command.output() {
                Ok(o) => o,
                Err(e) => {
                    for &i in &indices {
                        outcomes[i] = Some(Outcome::fail("fail", format!("cannot run cargo: {e}")));
                    }
                    continue;
                }
            };
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            let mut results: Vec<(&str, &str)> = Vec::new();
            for line in stdout.lines() {
                if let Some(rest) = line.strip_prefix("test ")
                    && let Some((path, status)) = rest.split_once(" ... ")
                {
                    let status = status.split_whitespace().next().unwrap_or("");
                    results.push((path.trim(), status.trim_end_matches(',')));
                }
            }
            for &i in &indices {
                let name = jobs[i].name.as_str();
                let matched: Vec<&str> = results
                    .iter()
                    .filter(|(path, _)| *path == name || path.ends_with(&format!("::{name}")))
                    .map(|(_, status)| *status)
                    .collect();
                outcomes[i] = Some(if matched.is_empty() {
                    if output.status.success() {
                        Outcome::fail(
                            "not run",
                            format!(
                                "the filter `{name}` matched zero tests in {package} {}",
                                selector.join(" ")
                            ),
                        )
                    } else {
                        Outcome::fail(
                            "fail",
                            format!(
                                "cargo test failed before running `{name}`: {}",
                                tail(&stderr)
                            ),
                        )
                    }
                } else if matched.iter().all(|s| *s == "ok") {
                    Outcome::pass()
                } else if matched.contains(&"ignored")
                    && matched.iter().all(|s| *s == "ok" || *s == "ignored")
                {
                    Outcome::fail("not run", format!("`{name}` is ignored"))
                } else {
                    Outcome::fail("fail", format!("`{name}` reported {}", matched.join(", ")))
                });
            }
        }
        outcomes
            .into_iter()
            .map(|o| o.unwrap_or_else(|| Outcome::fail("fail", "not executed".to_owned())))
            .collect()
    }
}

fn json_str(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

struct Entry {
    row: String,
    test: Option<String>,
    kind: Option<Kind>,
    result: String,
    detail: String,
}

fn write_result(
    root: &Path,
    phase: u8,
    digest: Option<&str>,
    entries: &[Entry],
) -> Result<PathBuf, String> {
    let mut json = format!("{{\n  \"phase\": {phase},\n  \"build_digest\": ");
    json.push_str(&digest.map_or_else(|| "null".to_owned(), json_str));
    json.push_str(",\n  \"entries\": [");
    for (i, e) in entries.iter().enumerate() {
        json.push_str(if i == 0 { "\n    " } else { ",\n    " });
        json.push_str(&format!(
            "{{\"row\": {}, \"test\": {}, \"kind\": {}, \"result\": {}, \"detail\": {}}}",
            json_str(&e.row),
            e.test
                .as_deref()
                .map_or_else(|| "null".to_owned(), json_str),
            e.kind
                .map_or_else(|| "null".to_owned(), |k| json_str(k.cell())),
            json_str(&e.result),
            json_str(&e.detail)
        ));
    }
    json.push_str("\n  ]\n}\n");
    let dir = root.join("target");
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    let path = dir.join(format!("obligations-phase-{phase}.json"));
    fs::write(&path, json).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok(path)
}

fn run_phase(root: &Path, args: &[String]) -> Result<String, String> {
    let mut phase = None;
    let mut digest = std::env::var("SP_BUILD_DIGEST")
        .ok()
        .filter(|d| !d.is_empty());
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--phase" => {
                phase = it
                    .next()
                    .and_then(|n| n.parse::<u8>().ok())
                    .filter(|n| *n <= 8);
                if phase.is_none() {
                    return Err(format!("--phase needs a number 0 to 8\n{USAGE}"));
                }
            }
            "--build-digest" => {
                digest = Some(
                    it.next()
                        .cloned()
                        .ok_or_else(|| format!("--build-digest needs a value\n{USAGE}"))?,
                );
            }
            _ => return Err(USAGE.to_owned()),
        }
    }
    let phase = phase.ok_or_else(|| USAGE.to_owned())?;

    let (ledger, scan, mut errors) = check_all(root);
    if !errors.is_empty() {
        return Err(fail(errors));
    }

    let mut entries: Vec<Entry> = Vec::new();
    let mut jobs: BTreeSet<Job> = BTreeSet::new();
    for row in &ledger.rows {
        if row.owner.phase().is_none_or(|p| p > phase) {
            continue;
        }
        match &row.evidence {
            Evidence::Retired => {}
            Evidence::Inventory => {
                let msg = format!(
                    "{} is an inventory row of phase {phase} or earlier; itemize it before the gate",
                    row.id
                );
                errors.push(msg.clone());
                entries.push(Entry {
                    row: row.id.clone(),
                    test: None,
                    kind: None,
                    result: "unitemized".to_owned(),
                    detail: msg,
                });
            }
            Evidence::Kinds(kinds) => {
                let cites: Vec<&Citation> = scan
                    .citations
                    .iter()
                    .filter(|c| c.ids.contains(&row.id))
                    .collect();
                if cites.is_empty() {
                    let msg = format!("{} is uncited", row.id);
                    errors.push(msg.clone());
                    entries.push(Entry {
                        row: row.id.clone(),
                        test: None,
                        kind: None,
                        result: "uncited".to_owned(),
                        detail: msg,
                    });
                }
                for kind in kinds {
                    if !cites.is_empty() && !cites.iter().any(|c| c.kind == *kind) {
                        let msg = format!("{} has no {} evidence cited", row.id, kind.cell());
                        errors.push(msg.clone());
                        entries.push(Entry {
                            row: row.id.clone(),
                            test: None,
                            kind: Some(*kind),
                            result: "uncited".to_owned(),
                            detail: msg,
                        });
                    }
                }
                for c in cites {
                    jobs.insert(Job {
                        kind: c.kind,
                        file: c.file.clone(),
                        name: c.name.clone(),
                    });
                }
            }
        }
    }

    let runners = registry();
    let mut outcomes: BTreeMap<Job, Outcome> = BTreeMap::new();
    for kind in [
        Kind::Model,
        Kind::Sim,
        Kind::ProcessKill,
        Kind::Production,
        Kind::Qualification,
    ] {
        let batch: Vec<Job> = jobs.iter().filter(|j| j.kind == kind).cloned().collect();
        if batch.is_empty() {
            continue;
        }
        let results = match runners.get(&kind) {
            Some(runner) => runner.run(root, &batch),
            None => batch
                .iter()
                .map(|_| {
                    Outcome::fail(
                        "runner not available",
                        format!("no runner is registered for {} evidence", kind.cell()),
                    )
                })
                .collect(),
        };
        for (job, outcome) in batch.into_iter().zip(results) {
            outcomes.insert(job, outcome);
        }
    }

    let mut passed = 0usize;
    for row in &ledger.rows {
        if row.owner.phase().is_none_or(|p| p > phase)
            || !matches!(row.evidence, Evidence::Kinds(_))
        {
            continue;
        }
        for c in scan.citations.iter().filter(|c| c.ids.contains(&row.id)) {
            let job = Job {
                kind: c.kind,
                file: c.file.clone(),
                name: c.name.clone(),
            };
            let outcome = outcomes
                .get(&job)
                .cloned()
                .unwrap_or_else(|| Outcome::fail("fail", "not executed".to_owned()));
            if outcome.pass {
                passed += 1;
            } else {
                errors.push(format!(
                    "{}: {} ({}): {}{}",
                    row.id,
                    c.key(),
                    c.kind.cell(),
                    outcome.result,
                    if outcome.detail.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", outcome.detail)
                    }
                ));
            }
            entries.push(Entry {
                row: row.id.clone(),
                test: Some(c.key()),
                kind: Some(c.kind),
                result: outcome.result,
                detail: outcome.detail,
            });
        }
    }

    let path = write_result(root, phase, digest.as_deref(), &entries)?;
    if errors.is_empty() {
        let note = if digest.is_none() {
            " (no build digest recorded)"
        } else {
            ""
        };
        Ok(format!(
            "ok phase {phase}: {passed} cited tests passed, written to {}{note}",
            path.display()
        ))
    } else {
        errors.push(format!(
            "phase {phase} gate failed; results in {}",
            path.display()
        ));
        Err(fail(errors))
    }
}

/// `cargo xtask obligations <args>`; returns the line to print on success.
pub fn run(root: &Path, args: &[String]) -> Result<String, String> {
    let mut root = root.to_path_buf();
    let mut rest: Vec<String> = Vec::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if arg == "--root" {
            root = PathBuf::from(it.next().ok_or_else(|| USAGE.to_owned())?);
        } else {
            rest.push(arg.clone());
        }
    }
    match rest.split_first() {
        Some((cmd, more)) if cmd == "check" && more.is_empty() => check(&root),
        Some((cmd, more)) if cmd == "run" => run_phase(&root, more),
        _ => Err(USAGE.to_owned()),
    }
}
