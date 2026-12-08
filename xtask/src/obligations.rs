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
//! `runner not available`; the `model` runner (task 0.10) judges the record `cargo xtask models check` left, and
//! task 1.9 registers the `qualification` runner.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::cargo_targets::{self, Targets};
use crate::digest::source_digest;
use crate::rustmods;
use crate::sha256;

/// The ledger directory, relative to the repository root.
pub const DIR: &str = "docs/obligations";

const USAGE: &str = "usage: cargo xtask obligations check [--root DIR]\n       cargo xtask obligations run --phase N [--build-digest <64 lowercase hex>] [--root DIR]\n       cargo xtask obligations campaign [--suite NAME]... [--jobs N] [--root DIR]";

/// Directories searched for citations, relative to the repository root.
const CITATION_ROOTS: [&str; 3] = ["crates", "xtask", "models"];

/// Directory names never searched (build output, vendored sources, test fixtures).
const SKIPPED_DIRS: [&str; 4] = ["target", "vendor-rust", "fixtures", ".git"];

/// The ledger files that must exist and carry rows: every source inventory.
const REQUIRED_FILES: [&str; 6] = [
    "requirements",
    "design",
    "contracts",
    "protocol",
    "infrastructure",
    "decisions",
];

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
    Task(u8, u8, u8),
    Phase(u8),
    Nobody,
}

impl Owner {
    fn phase(self) -> Option<u8> {
        match self {
            Owner::Task(p, _, _) | Owner::Phase(p) => Some(p),
            Owner::Nobody => None,
        }
    }
}

/// Phase 0 has tasks 0.1 to 0.10, phase 1 has tasks 1.1 to 1.9 and the tasks 1.6b and 1.8b the plan added after the Task 1.6
/// and Task 1.8 reviews (the plan's task list), phase 2 has tasks 2.1 to 2.23 (`plan2`), phase 3 has tasks 3.1 to 3.10
/// (`plan3`), phase 4 has tasks 4.1 to 4.9 (`plan4`), phase 5 has tasks 5.1 to 5.8 (`plan5`), phase 6 has tasks 6.1 to 6.5
/// (`plan6`), phase 7 has tasks 7.1 to 7.4, and phase 8 has tasks 8.1 to 8.7; `suffix` is 0 for a task of the numbered list
/// and the letter of a task added between two.
fn valid_task(phase: u8, task: u8, suffix: u8) -> bool {
    match (phase, suffix) {
        (0, 0) => (1..=10).contains(&task),
        (1, 0) => (1..=9).contains(&task),
        (1, b'b') => matches!(task, 6 | 8),
        (2, 0) => (1..=23).contains(&task),
        (3, 0) => (1..=10).contains(&task),
        (4, 0) => (1..=9).contains(&task),
        (5, 0) => (1..=8).contains(&task),
        (6, 0) => (1..=5).contains(&task),
        (7, 0) => (1..=4).contains(&task),
        (8, 0) => (1..=7).contains(&task),
        _ => false,
    }
}

fn parse_task(text: &str) -> Option<(u8, u8, u8)> {
    let (p, t) = text.split_once('.')?;
    let (t, suffix) = match t.strip_suffix(|c: char| c.is_ascii_lowercase()) {
        Some(digits) => (digits, t.as_bytes()[t.len() - 1]),
        None => (t, 0),
    };
    let (p, t) = (p.parse::<u8>().ok()?, t.parse::<u8>().ok()?);
    valid_task(p, t, suffix).then_some((p, t, suffix))
}

fn parse_owner(text: &str) -> Option<Owner> {
    if text == "—" || text == "-" {
        return Some(Owner::Nobody);
    }
    if let Some(n) = text.strip_prefix('P') {
        let n = n.parse::<u8>().ok()?;
        return (n <= 8).then_some(Owner::Phase(n));
    }
    parse_task(text).map(|(p, t, s)| Owner::Task(p, t, s))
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

/// One record of `discrepancies.md`: a difference found against the Go reference, the ruling against spec text, the
/// obligation that owns it and the regression test (a cited test of that obligation) that the gate runs.
#[derive(Debug)]
struct Discrepancy {
    id: String,
    line: usize,
    observation: String,
    spec_text: String,
    ruling: String,
    obligation: String,
    regression: String,
}

/// A test (or TLA+ invariant) citing one or more rows. A Rust test is identified by its file, the inline modules
/// around it and its name; the runnable path adds the modules its file stands for.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Citation {
    ids: Vec<String>,
    file: String,
    modules: Vec<String>,
    name: String,
    kind: Kind,
    suite: Option<String>,
    line: usize,
}

impl Citation {
    /// The path of the test inside its file: `gate::the_test`.
    fn path(&self) -> String {
        let mut parts = self.modules.clone();
        parts.push(self.name.clone());
        parts.join("::")
    }

    fn key(&self) -> String {
        format!("{}::{}", self.file, self.path())
    }
}

#[derive(Default)]
struct Scan {
    citations: Vec<Citation>,
    errors: Vec<String>,
}

struct Ledger {
    rows: Vec<Row>,
    discrepancies: Vec<Discrepancy>,
    landed: BTreeSet<(u8, u8, u8)>,
    phase: u8,
    aliases: BTreeMap<String, String>,
    /// The controller rulings the README lists (`- R-<n>:`).
    rulings: BTreeSet<u32>,
    /// Registered simulator and crash-point suites (`suites.md`): name to evidence kind and owning crate.
    suites: BTreeMap<String, SuiteRow>,
    /// The tests each suite lists (`suites.md`, second table): the registry that decides membership.
    registrations: Vec<Registration>,
}

/// One row of the suite registry: a test (`path/to/file.rs::name`) that belongs to a suite.
#[derive(Debug)]
struct Registration {
    suite: String,
    test: String,
    line: usize,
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

struct Readme {
    landed: BTreeSet<(u8, u8, u8)>,
    phase: u8,
    aliases: BTreeMap<String, String>,
    rulings: BTreeSet<u32>,
}

fn parse_readme(text: &str, errors: &mut Vec<String>) -> Readme {
    let mut landed = BTreeSet::new();
    let mut phase = None;
    let mut aliases = BTreeMap::new();
    let mut rulings = BTreeSet::new();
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
        } else if let Some(r) = line.strip_prefix("- R-")
            && let Some((n, _)) = r.split_once(':')
            && let Ok(n) = n.parse::<u32>()
        {
            rulings.insert(n);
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
    Readme {
        landed,
        phase: phase.unwrap_or(0),
        aliases,
        rulings,
    }
}

fn parse_discrepancy(
    line: usize,
    cells: &[String],
    errors: &mut Vec<String>,
) -> Option<Discrepancy> {
    let at = format!("{DIR}/discrepancies.md:{line}");
    let [id, observation, spec_text, ruling, obligation, regression] = cells else {
        errors.push(format!(
            "{at}: a discrepancy has {} cells, expected 6 (ID, observation, spec text, ruling, obligation, regression test)",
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
        obligation: obligation.clone(),
        regression: regression.clone(),
    })
}

/// A registered suite: evidence kind, owning crate, the seed budget of its per-commit runs and the gate, and the
/// seed budget of its campaign (Task 1.9).
#[derive(Debug)]
struct SuiteRow {
    kind: Kind,
    package: String,
    seeds: Option<u64>,
    campaign: Option<u64>,
}

/// `suites.md` row: `| suite | evidence kind | owning crate | seeds | campaign |`, kind `sim` or `process-kill`;
/// `seeds` is the least number of seeds a run of the suite records for the gate (required for `sim`, `—` for
/// `process-kill`); `campaign` is the number of seeds of the suite's seed campaign, measured per suite and never
/// below `seeds` (`—` or absent for `process-kill`; `cargo xtask obligations campaign` refuses a `sim` suite
/// without one).
fn parse_suite(
    file: &str,
    line: usize,
    cells: &[String],
    errors: &mut Vec<String>,
) -> Option<(String, SuiteRow)> {
    let at = format!("{file}:{line}");
    let (name, kind, package, budget, campaign) = match cells {
        [name, kind, package] => (name, kind, package, "", ""),
        [name, kind, package, budget] => (name, kind, package, budget.as_str(), ""),
        [name, kind, package, budget, campaign] => {
            (name, kind, package, budget.as_str(), campaign.as_str())
        }
        _ => {
            errors.push(format!(
                "{at}: a suite row has {} cells, expected 4 or 5 (suite, evidence kind, owning crate, seeds, campaign)",
                cells.len()
            ));
            return None;
        }
    };
    let name_ok = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    let package = package.trim_matches('`');
    let package_ok = !package.is_empty()
        && package
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    let kind = Kind::from_cell(kind).filter(|k| matches!(k, Kind::Sim | Kind::ProcessKill));
    let budget = match budget {
        "" | "—" | "-" => None,
        n => n.parse::<u64>().ok().filter(|n| *n > 0),
    };
    let campaign = match campaign {
        "" | "—" | "-" => Ok(None),
        n => n.parse::<u64>().ok().filter(|n| *n > 0).map(Some).ok_or(()),
    };
    match (name_ok, kind, package_ok) {
        (true, Some(Kind::Sim), true) if budget.is_none() => {
            errors.push(format!(
                "{at}: a sim suite names a positive seed budget (the `seeds` column): the least number of seeds a campaign of it runs"
            ));
            None
        }
        (true, Some(kind), true) => match campaign {
            Ok(campaign) if campaign.is_none() || kind == Kind::Sim => {
                if let (Some(campaign), Some(seeds)) = (campaign, budget)
                    && campaign < seeds
                {
                    errors.push(format!(
                        "{at}: the campaign budget of suite {name} ({campaign}) is below its seeds ({seeds}): a campaign covers at least the seeds of a run"
                    ));
                    return None;
                }
                Some((
                    name.clone(),
                    SuiteRow {
                        kind,
                        package: package.to_owned(),
                        seeds: budget,
                        campaign,
                    },
                ))
            }
            _ => {
                errors.push(format!(
                    "{at}: the `campaign` column of a sim suite is a positive number of seeds, and `—` or absent for a process-kill suite"
                ));
                None
            }
        },
        _ => {
            errors.push(format!(
                "{at}: a suite is a lowercase name, kind `sim` or `process-kill` and an owning crate"
            ));
            None
        }
    }
}

/// `suites.md` registry row: `| suite | test |`, the test as `path/to/file.rs::module::name`.
fn parse_registration(
    file: &str,
    line: usize,
    cells: &[String],
    errors: &mut Vec<String>,
) -> Option<Registration> {
    let [suite, test] = cells else { return None };
    let test = test.trim_matches('`');
    let shaped = test
        .split_once(".rs::")
        .is_some_and(|(path, name)| !path.is_empty() && !name.is_empty());
    if !shaped {
        errors.push(format!(
            "{file}:{line}: `{test}` is not a test path (`path/to/file.rs::name`)"
        ));
        return None;
    }
    Some(Registration {
        suite: suite.clone(),
        test: test.to_owned(),
        line,
    })
}

fn read(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
}

fn load(root: &Path, errors: &mut Vec<String>) -> Ledger {
    let dir = root.join(DIR);
    let readme = match read(&dir.join("README.md")) {
        Ok(text) => parse_readme(&text, errors),
        Err(e) => {
            errors.push(e);
            Readme {
                landed: BTreeSet::new(),
                phase: 0,
                aliases: BTreeMap::new(),
                rulings: BTreeSet::new(),
            }
        }
    };
    let mut rows = Vec::new();
    let mut discrepancies = Vec::new();
    let mut suites = BTreeMap::new();
    let mut registrations = Vec::new();
    let mut rows_per_file: BTreeMap<String, usize> = BTreeMap::new();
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
        let is_suites = name == "suites.md";
        let prefix = ledger_prefix(&stem);
        if !is_disc && !is_suites && prefix.is_none() {
            errors.push(format!(
                "{rel}: not a ledger file (requirements, design, contracts, protocol, infrastructure, decisions, discrepancies, suites)"
            ));
            continue;
        }
        for (i, line) in text.lines().enumerate() {
            let line_no = i + 1;
            let Some(c) = cells(line) else { continue };
            if is_separator(&c) || c.first().is_some_and(|f| f == "ID" || f == "suite") {
                continue;
            }
            if is_suites && c.len() == 2 {
                registrations.extend(parse_registration(&rel, line_no, &c, errors));
            } else if is_suites {
                if let Some((suite, kind)) = parse_suite(&rel, line_no, &c, errors)
                    && suites.insert(suite.clone(), kind).is_some()
                {
                    errors.push(format!("{rel}:{line_no}: duplicate suite {suite}"));
                }
            } else if is_disc {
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
                *rows_per_file.entry(stem.clone()).or_default() += 1;
                rows.push(row);
            }
        }
    }
    for required in REQUIRED_FILES {
        if rows_per_file.get(required).copied().unwrap_or(0) == 0 {
            errors.push(format!(
                "{DIR}/{required}.md: no rows; every source inventory is required"
            ));
        }
    }
    Ledger {
        rows,
        discrepancies,
        landed: readme.landed,
        phase: readme.phase,
        aliases: readme.aliases,
        rulings: readme.rulings,
        suites,
        registrations,
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Source references

struct Docs<'a> {
    root: &'a Path,
    cache: BTreeMap<String, Result<Vec<String>, String>>,
    /// The decisions the inventory (`decisions.md`) covers.
    decisions: BTreeSet<u32>,
    /// The rulings the README lists.
    rulings: BTreeSet<u32>,
}

impl<'a> Docs<'a> {
    fn new(root: &'a Path, decisions: BTreeSet<u32>, rulings: BTreeSet<u32>) -> Docs<'a> {
        Docs {
            root,
            cache: BTreeMap::new(),
            decisions,
            rulings,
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
            return match d.strip_prefix('D').and_then(|n| n.parse::<u32>().ok()) {
                Some(n) if self.decisions.contains(&n) => Ok(()),
                Some(n) => Err(format!(
                    "`{reference}`: D{n} is not in the decision inventory (decisions.md)"
                )),
                None => Err(format!("`{reference}` is not decision:D<number>")),
            };
        }
        if let Some(r) = reference.strip_prefix("ruling:") {
            return match r.strip_prefix("R-").and_then(|n| n.parse::<u32>().ok()) {
                Some(n) if self.rulings.contains(&n) => Ok(()),
                Some(n) => Err(format!("`{reference}`: the README lists no ruling `R-{n}`")),
                None => Err(format!("`{reference}` is not ruling:R-<number>")),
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

/// How far from its hint line a quoted snippet may sit.
const LINE_WINDOW: usize = 60;

/// The heading line at or above `index`.
fn heading_of(lines: &[String], index: usize) -> Option<&str> {
    lines[..=index.min(lines.len().saturating_sub(1))]
        .iter()
        .rev()
        .find(|l| l.trim_start().starts_with('#'))
        .map(|l| l.trim())
}

/// `L<n>"snippet"`: the snippet must appear within `LINE_WINDOW` lines of line `n` and under the same heading as
/// line `n`. The number is a hint, so a line that moved a little still resolves; a line whose text was edited or
/// removed, or that moved to another section, does not.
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
    if n == 0 || n > lines.len() {
        return Err(format!("there is no line {n}"));
    }
    let hint = n - 1;
    let section = heading_of(lines, hint);
    let low = hint.saturating_sub(LINE_WINDOW);
    let high = (hint + LINE_WINDOW).min(lines.len() - 1);
    if (low..=high).any(|i| lines[i].contains(snippet) && heading_of(lines, i) == section) {
        Ok(())
    } else {
        Err(format!(
            "`{snippet}` is not within {LINE_WINDOW} lines of line {n} under its heading"
        ))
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

fn walk(
    root: &Path,
    rel: &str,
    allow_missing: bool,
    out: &mut Vec<String>,
    errors: &mut Vec<String>,
) {
    let entries = match fs::read_dir(root.join(rel)) {
        Ok(entries) => entries,
        Err(e) if allow_missing && e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            errors.push(format!("cannot read {rel}: {e}"));
            return;
        }
    };
    let mut names: Vec<(String, bool)> = Vec::new();
    for entry in entries {
        match entry {
            Ok(e) => names.push((
                e.file_name().to_string_lossy().into_owned(),
                e.path().is_dir(),
            )),
            Err(e) => errors.push(format!("cannot read {rel}: {e}")),
        }
    }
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
            walk(root, &child, false, out, errors);
        } else if name.ends_with(".rs") || name.ends_with(".tla") {
            out.push(child);
        }
    }
}

/// From `start`, skips comment and attribute lines (including multiline and nested `/* ... */` block comments) and
/// returns the function declared next, with whether an attribute marked it a test. `None` when anything else (a blank
/// line outside a block comment, an item that is not a function) comes first.
fn next_function(lines: &[&str], start: usize) -> Option<(String, bool)> {
    let mut is_test = false;
    let mut i = start;
    let mut col = 0usize;
    let mut block_comment = 0usize;
    while let Some(line) = lines.get(i) {
        if col == 0 && block_comment == 0 && line.trim().is_empty() {
            return None;
        }
        let bytes = line.as_bytes();
        while col < bytes.len() {
            if block_comment > 0 {
                if bytes[col] == b'/' && bytes.get(col + 1) == Some(&b'*') {
                    block_comment += 1;
                    col += 2;
                } else if bytes[col] == b'*' && bytes.get(col + 1) == Some(&b'/') {
                    block_comment -= 1;
                    col += 2;
                } else {
                    col += 1;
                }
                continue;
            }
            if bytes[col].is_ascii_whitespace() {
                col += 1;
                continue;
            }
            if bytes[col] == b'/' && bytes.get(col + 1) == Some(&b'/') {
                col = bytes.len();
                break;
            }
            if bytes[col] == b'/' && bytes.get(col + 1) == Some(&b'*') {
                block_comment = 1;
                col += 2;
                continue;
            }
            break;
        }
        if col >= bytes.len() {
            i += 1;
            col = 0;
            continue;
        }
        let tail = &line[col..];
        if tail.starts_with("#[") {
            let (end_line, after_bracket, inner) = rustmods::consume_attribute(lines, i, col + 1)?;
            if rustmods::is_test_attribute_inner(&inner) {
                is_test = true;
            }
            i = end_line;
            col = after_bracket;
            continue;
        }
        return rustmods::fn_name(tail).map(|n| (n.to_owned(), is_test));
    }
    None
}

type ParsedCitation = (Vec<String>, Kind, Option<String>);

fn parse_citation(rest: &str, tla: bool, at: &str) -> Result<ParsedCitation, String> {
    let mut ids = Vec::new();
    let mut kind = if tla { Kind::Model } else { Kind::Production };
    let mut suite = None;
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
        } else if let Some(s) = token.strip_prefix("suite=") {
            suite = Some(s.to_owned());
        } else if valid_id(token) {
            ids.push(token.to_owned());
        } else {
            return Err(format!("{at}: `{token}` is not an obligation ID"));
        }
    }
    if ids.is_empty() {
        return Err(format!("{at}: a citation names no obligation ID"));
    }
    Ok((ids, kind, suite))
}

fn scan_rust(file: &str, text: &str, scan: &mut Scan) {
    let lines: Vec<&str> = text.lines().collect();
    let lexed = rustmods::lex(text);
    let chains = lexed.chains;
    for (i, raw) in lines.iter().enumerate() {
        let t = raw.trim();
        let at = format!("{file}:{}", i + 1);
        if lexed.literal_start.get(i).copied() != Some(true)
            && let Some(rest) = t.strip_prefix(RUST_CITE)
        {
            match parse_citation(rest, false, &at) {
                Err(e) => scan.errors.push(e),
                Ok((ids, kind, suite)) => match next_function(&lines, i + 1) {
                    Some((name, true)) => scan.citations.push(Citation {
                        ids,
                        file: file.to_owned(),
                        modules: chains[i].clone(),
                        name,
                        kind,
                        suite,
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
    }
}

fn scan_tla(file: &str, text: &str, scan: &mut Scan) {
    let lines: Vec<&str> = text.lines().collect();
    for (i, raw) in lines.iter().enumerate() {
        let Some(rest) = raw.trim().strip_prefix(TLA_CITE) else {
            continue;
        };
        let at = format!("{file}:{}", i + 1);
        let (ids, kind, suite) = match parse_citation(rest, true, &at) {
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
            Some(name) if suite.is_none() => scan.citations.push(Citation {
                ids,
                file: file.to_owned(),
                modules: Vec::new(),
                name,
                kind,
                suite,
                line: i + 1,
            }),
            Some(_) => scan.errors.push(format!(
                "{at}: `suite=` belongs to sim and process-kill citations only"
            )),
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
        walk(root, dir, true, &mut files, &mut out.errors);
    }
    for file in files {
        let text = match fs::read_to_string(root.join(&file)) {
            Ok(t) => t,
            Err(e) => {
                out.errors.push(format!("cannot read {file}: {e}"));
                continue;
            }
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
    matches!(owner, Owner::Task(p, t, s) if ledger.landed.contains(&(p, t, s)))
}

/// The decisions the inventory covers: every `decision:D<n>` in a source cell of `decisions.md`.
fn known_decisions(ledger: &Ledger) -> BTreeSet<u32> {
    let mut out = BTreeSet::new();
    for row in ledger
        .rows
        .iter()
        .filter(|r| r.file.ends_with("/decisions.md"))
    {
        for r in references(&row.source) {
            if let Some(n) = r
                .strip_prefix("decision:D")
                .and_then(|n| n.parse::<u32>().ok())
            {
                out.insert(n);
            }
        }
    }
    out
}

/// A sim or process-kill citation must name a suite registered with its kind and be listed in that suite's registry
/// (row `I-sim-11`): membership is by registration, so the runner executes exactly the registered tests of a suite.
fn validate_suite(
    ledger: &Ledger,
    registered: &BTreeSet<(&str, &str)>,
    c: &Citation,
    errors: &mut Vec<String>,
) {
    let at = format!("{}:{}", c.file, c.line);
    match (c.kind, &c.suite) {
        (Kind::Sim | Kind::ProcessKill, None) => errors.push(format!(
            "{at}: {} is {} evidence and must name a registered suite (`suite=<name>`, see suites.md)",
            c.key(),
            c.kind.cell()
        )),
        (Kind::Sim | Kind::ProcessKill, Some(s)) => match ledger.suites.get(s) {
            Some(row) if row.kind == c.kind => {
                if !registered.contains(&(s.as_str(), c.key().as_str())) {
                    errors.push(format!(
                        "{at}: {} is not registered in suite {s} (suites.md)",
                        c.key()
                    ));
                }
            }
            Some(row) => errors.push(format!(
                "{at}: suite {s} is registered as {} evidence, not {}",
                row.kind.cell(),
                c.kind.cell()
            )),
            None => errors.push(format!("{at}: suite {s} is not registered in suites.md")),
        },
        (_, Some(s)) => errors.push(format!(
            "{at}: `suite={s}` belongs to sim and process-kill citations only"
        )),
        (_, None) => {}
    }
}

/// The registry itself: every row names a suite of the table and is listed once, and every listed test is cited
/// into that suite by a test of the tree.
fn validate_registry(ledger: &Ledger, scan: &Scan, errors: &mut Vec<String>) {
    let mut seen: BTreeSet<(&str, &str)> = BTreeSet::new();
    let cited: BTreeSet<(&str, String)> = scan
        .citations
        .iter()
        .filter_map(|c| c.suite.as_deref().map(|s| (s, c.key())))
        .collect();
    for r in &ledger.registrations {
        let at = format!("{DIR}/suites.md:{}", r.line);
        if !ledger.suites.contains_key(&r.suite) {
            errors.push(format!(
                "{at}: registers a test in suite {}, which is not a suite of the table above",
                r.suite
            ));
            continue;
        }
        if !seen.insert((r.suite.as_str(), r.test.as_str())) {
            errors.push(format!(
                "{at}: {} is registered twice in suite {}",
                r.test, r.suite
            ));
            continue;
        }
        if !cited.contains(&(r.suite.as_str(), r.test.clone())) {
            errors.push(format!(
                "{at}: {} is registered in suite {} but no test cites that suite",
                r.test, r.suite
            ));
        }
    }
}

fn validate(root: &Path, ledger: &Ledger, scan: &Scan, targets: &Targets) -> Vec<String> {
    let mut errors = targets.errors.clone();
    for (suite, SuiteRow { package, .. }) in &ledger.suites {
        if !targets.has_package(package) {
            errors.push(format!(
                "{DIR}/suites.md: suite {suite} names crate {package}, which is not a package of the workspace"
            ));
        }
    }
    for c in scan.citations.iter().filter(|c| c.file.ends_with(".rs")) {
        if let Err(e) = targets.resolve(&c.file) {
            errors.push(format!("{}:{}: {e}", c.file, c.line));
        }
    }
    let decisions = known_decisions(ledger);
    if let Some(max) = decisions.last() {
        let missing: Vec<String> = (1..=*max)
            .filter(|n| !decisions.contains(n))
            .map(|n| format!("D{n}"))
            .collect();
        if !missing.is_empty() {
            errors.push(format!(
                "{DIR}/decisions.md: no row for {}",
                missing.join(", ")
            ));
        }
    }
    let mut docs = Docs::new(root, decisions, ledger.rulings.clone());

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
    let mut seen_discrepancies: BTreeSet<&str> = BTreeSet::new();
    for d in &ledger.discrepancies {
        if by_id.contains_key(d.id.as_str()) || !seen_discrepancies.insert(d.id.as_str()) {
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

    validate_registry(ledger, scan, &mut errors);
    let registered: BTreeSet<(&str, &str)> = ledger
        .registrations
        .iter()
        .map(|r| (r.suite.as_str(), r.test.as_str()))
        .collect();
    for c in &scan.citations {
        validate_suite(ledger, &registered, c, &mut errors);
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
        validate_discrepancy(ledger, d, &cited_by, &mut docs, &mut errors);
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
    if row.file.ends_with("/decisions.md") {
        let number = row.id[1..].split('-').next().unwrap_or("");
        let wanted = format!("decision:D{number}");
        if !references(&row.source).contains(&wanted.as_str()) {
            errors.push(format!("{at}: {} must cite {wanted}", row.id));
        }
    }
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
    cited_by: &BTreeMap<&str, Vec<&Citation>>,
    docs: &mut Docs,
    errors: &mut Vec<String>,
) {
    let at = format!("{DIR}/discrepancies.md:{}", d.line);
    if d.observation.is_empty() {
        errors.push(format!("{at}: {} has no observation", d.id));
    }
    let refs = references(&d.spec_text);
    // The ruling decides what the record must cite: a spec passage for a plain match, the amendment itself (the
    // decision or the controller ruling) when the spec is silent.
    let needs: Option<Option<String>> =
        if d.ruling == "Rust matches spec" || d.ruling == "Go matches spec" {
            Some(None)
        } else if let Some(n) = d
            .ruling
            .strip_prefix("spec silent: owner D")
            .and_then(|n| n.parse::<u32>().ok())
            .filter(|n| docs.decisions.contains(n))
        {
            Some(Some(format!("decision:D{n}")))
        } else {
            d.ruling
                .strip_prefix("controller ruling R-")
                .and_then(|n| n.parse::<u32>().ok())
                .filter(|n| ledger.rulings.contains(n))
                .map(|n| Some(format!("ruling:R-{n}")))
        };
    match needs {
        None => errors.push(format!(
            "{at}: {} has no ruling (exactly `Rust matches spec`, `Go matches spec`, `spec silent: owner D<n>` with a decision of the inventory, or `controller ruling R-<n>` with a ruling of the README)",
            d.id
        )),
        Some(None) => {
            if !refs
                .iter()
                .any(|r| !r.starts_with("decision:") && !r.starts_with("ruling:"))
            {
                errors.push(format!(
                    "{at}: {} is ruled by the spec, so its spec text must cite a spec passage",
                    d.id
                ));
            }
        }
        Some(Some(resolver)) => {
            if !refs.contains(&resolver.as_str()) {
                errors.push(format!(
                    "{at}: {} is ruled `{}`, so its spec text must cite `{resolver}`",
                    d.id, d.ruling
                ));
            }
        }
    }
    if refs.is_empty() {
        errors.push(format!("{at}: {} has no spec text reference", d.id));
    }
    for r in refs {
        if let Err(e) = docs.resolve(&ledger.aliases, r) {
            errors.push(format!("{at}: {}: stale spec text reference: {e}", d.id));
        }
    }
    match ledger.rows.iter().find(|r| r.id == d.obligation) {
        Some(row)
            if matches!(row.evidence, Evidence::Kinds(_))
                && matches!(row.owner, Owner::Task(..)) =>
        {
            let cited = cited_by
                .get(row.id.as_str())
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            if !cited.iter().any(|c| c.key() == d.regression.trim()) {
                errors.push(format!(
                    "{at}: {} regression test `{}` is not a test citing obligation {}",
                    d.id, d.regression, d.obligation
                ));
            }
        }
        _ => errors.push(format!(
            "{at}: {} names no evidence obligation owned by a task (found `{}`)",
            d.id, d.obligation
        )),
    }
}

/// The cargo executable: `CARGO` as cargo sets it for build scripts and tests, else the one on the path.
pub(crate) fn cargo_program() -> std::ffi::OsString {
    std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into())
}

fn check_all(root: &Path) -> (Ledger, Scan, Vec<String>) {
    let mut errors = Vec::new();
    let ledger = load(root, &mut errors);
    let scan = scan(root);
    errors.extend(scan.errors.iter().cloned());
    let targets = match cargo_targets::load(root, &cargo_program()) {
        Ok(t) => t,
        Err(e) => {
            if scan.citations.iter().any(|c| c.file.ends_with(".rs")) {
                errors.push(e);
            }
            Targets::default()
        }
    };
    errors.extend(validate(root, &ledger, &scan, &targets));
    (ledger, scan, errors)
}

fn fail(errors: Vec<String>) -> String {
    errors.join("\n")
}

/// A registered `sim` test and the campaign budget of its suite: what `cargo xtask obligations campaign` runs.
pub(crate) struct SimTest {
    pub suite: String,
    /// The seeds of the suite's campaign (`suites.md`, `campaign`); every test of the suite runs all of them.
    pub campaign: u64,
    /// The source file of the test (`crates/<package>/tests/<file>.rs`).
    pub file: String,
    /// The path of the test inside its file (`module::name`).
    pub path: String,
}

/// The registered tests of every `sim` suite, or of the suites named in `only`, once the ledger check passes. A `sim`
/// suite without a campaign budget is an error: the budget is part of the registration.
pub(crate) fn sim_tests(root: &Path, only: &[String]) -> Result<Vec<SimTest>, String> {
    let (ledger, _, errors) = check_all(root);
    if !errors.is_empty() {
        return Err(fail(errors));
    }
    if let Some(unknown) = only.iter().find(|s| {
        ledger
            .suites
            .get(*s)
            .is_none_or(|row| row.kind != Kind::Sim)
    }) {
        return Err(format!("`{unknown}` is not a registered sim suite"));
    }
    let mut out = Vec::new();
    for (name, row) in &ledger.suites {
        if row.kind != Kind::Sim || (!only.is_empty() && !only.contains(name)) {
            continue;
        }
        let campaign = row.campaign.ok_or_else(|| {
            format!(
                "{DIR}/suites.md: sim suite {name} has no campaign budget (the `campaign` column)"
            )
        })?;
        for r in ledger.registrations.iter().filter(|r| &r.suite == name) {
            let (file, path) = r
                .test
                .split_once(".rs::")
                .ok_or_else(|| format!("{DIR}/suites.md:{}: not a test path", r.line))?;
            out.push(SimTest {
                suite: name.clone(),
                campaign,
                file: format!("{file}.rs"),
                path: path.to_owned(),
            });
        }
    }
    Ok(out)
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

/// One execution of one cited test: its file and its path inside the file (`gate::the_test`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Job {
    kind: Kind,
    file: String,
    path: String,
    /// The suite the citation names (`suite=`), for `sim` and `process-kill` tests.
    suite: Option<String>,
    /// The least number of seeds a campaign of that suite runs (`suites.md`, `seeds`).
    budget: Option<u64>,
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
    fn name(&self) -> &'static str;
    fn run(&self, root: &Path, jobs: &[Job], digest: &str) -> Vec<Outcome>;
}

/// The runners by evidence kind. A kind without a runner fails the gate with `runner not available`. `qualification`
/// is judged by the committed evidence files of a lab run (`qualification.rs`, ruling R-36). `model` evidence is the
/// record of `xtask models check` (TLC on a lab VM with the pinned tools), judged per invariant.
fn registry() -> BTreeMap<Kind, Box<dyn Runner>> {
    let mut runners: BTreeMap<Kind, Box<dyn Runner>> = BTreeMap::new();
    for kind in [Kind::Sim, Kind::ProcessKill, Kind::Production] {
        runners.insert(kind, Box::new(CargoRunner));
    }
    runners.insert(Kind::Model, Box::new(ModelRunner));
    runners.insert(Kind::Qualification, Box::new(QualificationRunner));
    runners
}

/// Judges each cited qualification test by its evidence file (`qualification/evidence/phase{1..6}/<test>.json`).
struct QualificationRunner;

impl Runner for QualificationRunner {
    fn name(&self) -> &'static str {
        "evidence"
    }

    fn run(&self, root: &Path, jobs: &[Job], digest: &str) -> Vec<Outcome> {
        jobs.iter()
            .map(
                |job| match crate::qualification::judge(root, &job.path, digest) {
                    Ok(()) => Outcome::pass(),
                    Err((result, detail)) => Outcome::fail(result, detail),
                },
            )
            .collect()
    }
}

/// Judges each cited TLA+ invariant by the recorded TLC run (`target/models/result.json`): the run must be complete,
/// bound to the gate's build digest and to the model files as they are, match every expectation of every
/// configuration, and its `correct` configuration must have checked the invariant.
struct ModelRunner;

impl Runner for ModelRunner {
    fn name(&self) -> &'static str {
        "tlc"
    }

    fn run(&self, root: &Path, jobs: &[Job], digest: &str) -> Vec<Outcome> {
        jobs.iter()
            .map(
                |job| match crate::models::judge(root, &job.file, &job.path, digest) {
                    Ok(()) => Outcome::pass(),
                    Err((result, detail)) => Outcome::fail(result, detail),
                },
            )
            .collect()
    }
}

/// Runs cited Rust tests with `cargo test`, one invocation per test target, each test by its exact libtest path.
struct CargoRunner;

fn tail(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(5)..].join(" | ")
}

/// The outcome of one test given the libtest lines of its invocation.
fn judge(full: &str, results: &[(&str, &str)], cargo_succeeded: bool, stderr: &str) -> Outcome {
    let matched: Vec<&str> = results
        .iter()
        .filter(|(path, _)| *path == full)
        .map(|(_, status)| *status)
        .collect();
    if matched.is_empty() {
        if cargo_succeeded {
            Outcome::fail(
                "not run",
                format!("no libtest line for the exact path `{full}`"),
            )
        } else {
            Outcome::fail(
                "fail",
                format!(
                    "cargo test failed before running `{full}`: {}",
                    tail(stderr)
                ),
            )
        }
    } else if matched.iter().all(|s| *s == "ok") {
        Outcome::pass()
    } else if matched.contains(&"ignored") && matched.iter().all(|s| *s == "ok" || *s == "ignored")
    {
        Outcome::fail("not run", format!("`{full}` is ignored"))
    } else {
        Outcome::fail("fail", format!("`{full}` reported {}", matched.join(", ")))
    }
}

/// One campaign a test recorded (`sp_sim::sim::evidence` appends `suite=<name> runs=<n> seeds=<a>..<b>
/// digest=<build digest>` per campaign to the evidence file).
struct Campaign {
    suite: String,
    runs: u64,
    digest: String,
}

fn campaign_records(records: &str) -> Vec<Campaign> {
    let mut out = Vec::new();
    for line in records.lines() {
        let (mut suite, mut runs, mut digest) = (None, 0u64, String::new());
        for field in line.split_whitespace() {
            if let Some(name) = field.strip_prefix("suite=") {
                suite = Some(name.to_owned());
            } else if let Some(n) = field.strip_prefix("runs=") {
                runs = n.parse().unwrap_or(0);
            } else if let Some(d) = field.strip_prefix("digest=") {
                d.clone_into(&mut digest);
            }
        }
        if let Some(suite) = suite {
            out.push(Campaign {
                suite,
                runs,
                digest,
            });
        }
    }
    out
}

/// A `sim` test that passed is credited only if that test itself ran the suite its citation names, over at least the
/// suite's seed budget, under the build digest the gate evaluates. Each `sim` test runs in its own Cargo invocation
/// with its own evidence file, so a record is never a sibling's. A registered test that runs nothing, another suite,
/// too few seeds, or ran unbound or under another build proves nothing.
fn require_campaign(
    job: &Job,
    full: &str,
    outcome: Outcome,
    records: &[Campaign],
    digest: &str,
) -> Outcome {
    let (Some(suite), Kind::Sim) = (&job.suite, job.kind) else {
        return outcome;
    };
    if !outcome.pass {
        return outcome;
    }
    let budget = job.budget.unwrap_or(1);
    let mine: Vec<&Campaign> = records.iter().filter(|c| &c.suite == suite).collect();
    let fail = |detail: String| Outcome::fail("fail", detail);
    if mine.is_empty() {
        return fail(format!(
            "`{full}` passed but recorded no campaign of suite {suite}: a sim test must run its registered suite through `sp_sim::sim::evidence` over the suite's seed budget"
        ));
    }
    let bound: Vec<&&Campaign> = mine.iter().filter(|c| c.digest == digest).collect();
    if bound.is_empty() {
        let other = &mine[0].digest;
        return fail(format!(
            "`{full}` ran suite {suite}, but its campaign is bound to build digest {other}, not {digest}: evidence is bound to the build the gate evaluates"
        ));
    }
    let most = bound.iter().map(|c| c.runs).max().unwrap_or(0);
    if most < budget {
        return fail(format!(
            "`{full}` ran {most} seeds of suite {suite}, below the suite's budget of {budget} seeds"
        ));
    }
    outcome
}

/// One SIGKILL a `process-kill` test recorded (`sp_durablefs::KillHarness` appends `kill=1 point=<name>
/// digest=<build digest>` per killed child to the evidence file).
struct KillRecord {
    kills: u64,
    digest: String,
}

fn kill_records(records: &str) -> Vec<KillRecord> {
    let mut out = Vec::new();
    for line in records.lines() {
        let (mut kills, mut digest) = (None, String::new());
        for field in line.split_whitespace() {
            if let Some(n) = field.strip_prefix("kill=") {
                kills = n.parse().ok();
            } else if let Some(d) = field.strip_prefix("digest=") {
                d.clone_into(&mut digest);
            }
        }
        if let Some(kills) = kills {
            out.push(KillRecord { kills, digest });
        }
    }
    out
}

/// A `process-kill` test that passed is credited only if that test itself killed at least one child process through
/// `KillHarness` under the build digest the gate evaluates. Each `process-kill` test runs in its own Cargo
/// invocation with its own evidence file, so a record is never a sibling's.
fn require_kill(
    job: &Job,
    full: &str,
    outcome: Outcome,
    records: &[KillRecord],
    digest: &str,
) -> Outcome {
    if job.kind != Kind::ProcessKill || !outcome.pass {
        return outcome;
    }
    let fail = |detail: String| Outcome::fail("fail", detail);
    if records.is_empty() {
        return fail(format!(
            "`{full}` passed but recorded no SIGKILL through `KillHarness`: a process-kill test must kill a child process through `KillHarness`"
        ));
    }
    let bound: Vec<&KillRecord> = records.iter().filter(|r| r.digest == digest).collect();
    if bound.is_empty() {
        let other = &records[0].digest;
        return fail(format!(
            "`{full}` ran `KillHarness`, but its kill record is bound to build digest {other}, not {digest}: evidence is bound to the build the gate evaluates"
        ));
    }
    let total: u64 = bound.iter().map(|r| r.kills).sum();
    if total == 0 {
        return fail(format!(
            "`{full}` recorded 0 SIGKILLs through `KillHarness`: a process-kill test must kill at least one child process"
        ));
    }
    outcome
}

/// The tests a target compiles: `cargo test -- --list` prints `path: test` for each.
fn list_tests(
    cargo: &std::ffi::OsStr,
    root: &Path,
    package: &str,
    selector: &[String],
) -> Result<BTreeSet<String>, String> {
    let output = Command::new(cargo)
        .current_dir(root)
        .args(["test", "--locked", "--offline", "-p", package])
        .args(selector)
        .args(["--", "--list"])
        .output()
        .map_err(|e| format!("cannot run cargo: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo test -- --list failed for {package} {}: {}",
            selector.join(" "),
            tail(&String::from_utf8_lossy(&output.stderr))
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|l| l.strip_suffix(": test"))
        .map(|n| n.trim().to_owned())
        .collect())
}

impl Runner for CargoRunner {
    fn name(&self) -> &'static str {
        "cargo"
    }

    fn run(&self, root: &Path, jobs: &[Job], digest: &str) -> Vec<Outcome> {
        let cargo = cargo_program();
        let mut outcomes: Vec<Option<Outcome>> = vec![None; jobs.len()];
        let targets = match cargo_targets::load(root, &cargo) {
            Ok(t) => t,
            Err(e) => {
                return jobs
                    .iter()
                    .map(|_| Outcome::fail("fail", e.clone()))
                    .collect();
            }
        };
        type Members = Vec<(usize, String)>;
        let mut groups: BTreeMap<(String, Vec<String>), Members> = BTreeMap::new();
        for (i, job) in jobs.iter().enumerate() {
            match targets.resolve(&job.file) {
                Ok(target) => {
                    let mut parts = target.modules.clone();
                    parts.push(job.path.clone());
                    groups
                        .entry((target.package.clone(), target.selector.clone()))
                        .or_default()
                        .push((i, parts.join("::")));
                }
                Err(e) => outcomes[i] = Some(Outcome::fail("fail", e)),
            }
        }
        for (group_index, ((package, selector), members)) in groups.into_iter().enumerate() {
            // Only a test that the target really compiled is credited: `-- --list` names every compiled test, so a
            // cfg-disabled item or a test of another source file with the same path never matches.
            let listed = match list_tests(&cargo, root, &package, &selector) {
                Ok(l) => l,
                Err(e) => {
                    for (i, _) in &members {
                        outcomes[*i] = Some(Outcome::fail("fail", e.clone()));
                    }
                    continue;
                }
            };
            let (members, unlisted): (Vec<_>, Vec<_>) = members
                .into_iter()
                .partition(|(_, full)| listed.contains(full));
            for (i, full) in unlisted {
                outcomes[i] = Some(Outcome::fail(
                    "not run",
                    format!(
                        "`{full}` is not in the compiled test list of {package} {} (`-- --list`): it is compiled out or does not exist",
                        selector.join(" ")
                    ),
                ));
            }
            if members.is_empty() {
                continue;
            }
            // `sim` and `process-kill` tests run one per Cargo invocation, so that a campaign or kill record is the
            // test's own; the others share one.
            let (isolated, other): (Vec<_>, Vec<_>) = members
                .into_iter()
                .partition(|(i, _)| matches!(jobs[*i].kind, Kind::Sim | Kind::ProcessKill));
            let mut batches = Vec::new();
            if !other.is_empty() {
                batches.push(other);
            }
            for member in isolated {
                batches.push(vec![member]);
            }
            for (batch_index, members) in batches.into_iter().enumerate() {
                let paths: BTreeSet<&str> = members.iter().map(|(_, p)| p.as_str()).collect();
                // The evidence run is not a replay: the digest of the evaluated build is exported, a developer's
                // `SP_SIM_SEED`, `SP_SIM_SUITE` and `SP_SIM_CAMPAIGN` are removed, and the campaigns that run are recorded in a file.
                let evidence_dir = std::path::absolute(root)
                    .unwrap_or_else(|_| root.to_path_buf())
                    .join("target");
                let evidence_file = evidence_dir.join(format!(
                    "sp-sim-evidence-{}-{group_index}-{batch_index}.txt",
                    std::process::id()
                ));
                let _ = fs::create_dir_all(&evidence_dir);
                let _ = fs::remove_file(&evidence_file);
                let mut command = Command::new(&cargo);
                command
                    .current_dir(root)
                    .args(["test", "--locked", "--offline", "-p", package.as_str()])
                    .args(&selector)
                    .args(["--", "--exact"])
                    .args(&paths)
                    .env("SP_BUILD_DIGEST", digest)
                    .env("SP_SIM_EVIDENCE", &evidence_file)
                    .env_remove("SP_SIM_SEED")
                    .env_remove("SP_SIM_SUITE")
                    .env_remove("SP_SIM_CAMPAIGN");
                let output = match command.output() {
                    Ok(o) => o,
                    Err(e) => {
                        for (i, _) in &members {
                            outcomes[*i] =
                                Some(Outcome::fail("fail", format!("cannot run cargo: {e}")));
                        }
                        continue;
                    }
                };
                let stdout = String::from_utf8_lossy(&output.stdout);
                let stderr = String::from_utf8_lossy(&output.stderr);
                let results = libtest_results(&stdout);
                let succeeded = output.status.success();
                let evidence_text = fs::read_to_string(&evidence_file).unwrap_or_default();
                let records = campaign_records(&evidence_text);
                let kills = kill_records(&evidence_text);
                let _ = fs::remove_file(&evidence_file);
                let judged: Vec<(usize, Outcome)> = members
                    .iter()
                    .map(|(i, full)| {
                        let outcome = judge(full, &results, succeeded, &stderr);
                        let outcome = require_campaign(&jobs[*i], full, outcome, &records, digest);
                        let outcome = require_kill(&jobs[*i], full, outcome, &kills, digest);
                        (*i, outcome)
                    })
                    .collect();
                // A non-zero exit that no judged test explains (a failing sibling, a missing line) is itself a failure.
                let explained = judged.iter().any(|(_, o)| !o.pass);
                for (i, outcome) in judged {
                    outcomes[i] = Some(if outcome.pass && !succeeded && !explained {
                        Outcome::fail(
                            "fail",
                            format!(
                                "cargo test exited with {} although the test reported ok: {}",
                                output.status,
                                tail(&stderr)
                            ),
                        )
                    } else {
                        outcome
                    });
                }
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
    runner: String,
    result: String,
    detail: String,
}

impl Entry {
    /// An entry for a gate finding that has no test behind it.
    fn finding(row: &str, kind: Option<Kind>, result: &str, detail: String) -> Entry {
        Entry {
            row: row.to_owned(),
            test: None,
            kind,
            runner: "none".to_owned(),
            result: result.to_owned(),
            detail,
        }
    }
}

fn write_result(
    root: &Path,
    phase: u8,
    digest: &str,
    entries: &[Entry],
) -> Result<PathBuf, String> {
    let mut json = format!(
        "{{\n  \"phase\": {phase},\n  \"build_digest\": {},\n  \"entries\": [",
        json_str(digest)
    );
    for (i, e) in entries.iter().enumerate() {
        json.push_str(if i == 0 { "\n    " } else { ",\n    " });
        json.push_str(&format!(
            "{{\"row\": {}, \"test\": {}, \"kind\": {}, \"runner\": {}, \"result\": {}, \"detail\": {}}}",
            json_str(&e.row),
            e.test
                .as_deref()
                .map_or_else(|| "null".to_owned(), json_str),
            e.kind
                .map_or_else(|| "null".to_owned(), |k| json_str(k.cell())),
            json_str(&e.runner),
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
    let mut supplied = std::env::var("SP_BUILD_DIGEST")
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
                supplied = Some(
                    it.next()
                        .cloned()
                        .ok_or_else(|| format!("--build-digest needs a value\n{USAGE}"))?,
                );
            }
            _ => return Err(USAGE.to_owned()),
        }
    }
    let phase = phase.ok_or_else(|| USAGE.to_owned())?;
    // The evidence identity is the digest of the tree this gate evaluates, computed here; a digest that is passed
    // in must be that digest (the format check comes first).
    if let Some(given) = &supplied
        && (given.len() != 64
            || !given
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    {
        return Err(format!(
            "the build digest must be the source digest: 64 lowercase hex digits, got `{given}`"
        ));
    }
    let digest = sha256::to_hex(&source_digest(root).map_err(|e| e.to_string())?);
    if let Some(given) = supplied
        && given != digest
    {
        return Err(format!(
            "the build digest {given} is not the source digest of the evaluated tree, {digest}: evidence is bound to the tree it ran on (`cargo xtask source-digest`)"
        ));
    }

    let (ledger, scan, mut errors) = check_all(root);
    if !errors.is_empty() {
        return Err(fail(errors));
    }

    let runners = registry();
    let runner_of = |kind: Kind| runners.get(&kind).map_or("none", |r| r.name()).to_owned();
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
                entries.push(Entry::finding(&row.id, None, "unitemized", msg));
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
                    entries.push(Entry::finding(&row.id, None, "uncited", msg));
                }
                for kind in kinds {
                    if !cites.is_empty() && !cites.iter().any(|c| c.kind == *kind) {
                        let msg = format!("{} has no {} evidence cited", row.id, kind.cell());
                        errors.push(msg.clone());
                        entries.push(Entry::finding(&row.id, Some(*kind), "uncited", msg));
                    }
                }
                for c in cites {
                    jobs.insert(Job {
                        kind: c.kind,
                        file: c.file.clone(),
                        path: c.path(),
                        suite: c.suite.clone(),
                        budget: c
                            .suite
                            .as_ref()
                            .and_then(|s| ledger.suites.get(s))
                            .and_then(|row| row.seeds),
                    });
                }
            }
        }
    }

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
            Some(runner) => runner.run(root, &batch, &digest),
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
                path: c.path(),
                suite: c.suite.clone(),
                budget: c
                    .suite
                    .as_ref()
                    .and_then(|s| ledger.suites.get(s))
                    .and_then(|row| row.seeds),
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
                runner: runner_of(c.kind),
                result: outcome.result,
                detail: outcome.detail,
            });
        }
    }

    let after = sha256::to_hex(&source_digest(root).map_err(|e| e.to_string())?);
    if after != digest {
        return Err(format!(
            "the source tree changed while the gate ran (digest {digest} before, {after} after): the results are bound to neither; rerun on a stable tree"
        ));
    }
    let path = write_result(root, phase, &digest, &entries)?;
    if errors.is_empty() {
        Ok(format!(
            "ok phase {phase}: {passed} cited tests passed, written to {}",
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
        Some((cmd, more)) if cmd == "campaign" => crate::campaign::run(&root, more),
        _ => Err(USAGE.to_owned()),
    }
}

/// The annotations libtest appends to the name of a test in its result line (`test a::b - should panic ... ok`).
const LIBTEST_SUFFIXES: [&str; 2] = [" - should panic", " - compile fail"];

/// The `(path, status)` of every `test <path> ... <status>` line of libtest output; the path is the exact test path,
/// without the annotation libtest appends.
fn libtest_results(stdout: &str) -> Vec<(&str, &str)> {
    let mut results: Vec<(&str, &str)> = Vec::new();
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix("test ")
            && let Some((path, status)) = rest.split_once(" ... ")
        {
            let status = status.split_whitespace().next().unwrap_or("");
            let mut path = path.trim();
            while let Some(bare) = LIBTEST_SUFFIXES
                .iter()
                .find_map(|suffix| path.strip_suffix(suffix))
            {
                path = bare.trim_end();
            }
            results.push((path, status.trim_end_matches(',')));
        }
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    // obligation: I-oblig-16
    #[test]
    fn a_libtest_line_with_a_suffix_matches_the_exact_test_path() {
        let stdout = "running 3 tests\n\
            test a::plain ... ok\n\
            test a::guarded - should panic ... ok\n\
            test a::broken - compile fail ... ok\n\
            test result: ok. 3 passed\n";
        let results = libtest_results(stdout);
        for path in ["a::plain", "a::guarded", "a::broken"] {
            assert!(
                judge(path, &results, true, "").pass,
                "`{path}` must be matched: {results:?}"
            );
        }
    }
}
