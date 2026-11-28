//! `cargo xtask deps check`: the dependency ledger, the vendored licenses and the `testing` feature rule.
//!
//! Three things are enforced, all offline, all against committed files and the vendored sources:
//!
//! - every third-party package in `Cargo.lock` has a `locked` row (name and exact version) in
//!   `docs/support/rust-dependencies.md`, and every `locked` row is in `Cargo.lock`; a `candidate` row (proposed, not
//!   yet in the lock) must not be in `Cargo.lock`;
//! - the license of each `locked` row equals the `license` the crate's own vendored `Cargo.toml` declares;
//! - no feature named `testing` is enabled in the resolved, non-dev feature graph of any product package for any
//!   product target, directly, by forwarding from another feature or by default. The graph is what
//!   `cargo tree -e features,no-dev -i <package>` resolves for every package of the product's graph (see
//!   `inverted_args`); a dev-dependency edge never counts.
//!
//! Workspace members (packages without a `source` in `Cargo.lock`) are first-party Apache-2.0 code and need no row.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use crate::toolchain;

/// The dependency ledger, relative to the repository root.
pub const LEDGER: &str = "docs/support/rust-dependencies.md";

/// The workspace package that is a build tool and never ships.
const TOOL_PACKAGE: &str = "xtask";

/// One edge of a resolved feature graph, as printed by `cargo tree -e features`. Nodes are the tree labels:
/// `name vX.Y.Z (path)` for a package and `name feature "f"` for an enabled feature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edge {
    pub from: String,
    pub to: String,
    /// True for an edge that exists only through a dev-dependency (tests, examples, benches).
    pub dev: bool,
}

impl Edge {
    pub fn new(from: &str, to: &str, dev: bool) -> Edge {
        Edge {
            from: from.to_owned(),
            to: to.to_owned(),
            dev,
        }
    }
}

/// A package of `Cargo.lock`.
#[derive(Debug, PartialEq, Eq)]
struct LockPackage {
    name: String,
    version: String,
    /// Registry or git source; `None` for a workspace member.
    source: Option<String>,
}

fn lock_packages(lock: &str) -> Result<Vec<LockPackage>, String> {
    let table: toml::Table = lock
        .parse()
        .map_err(|e| format!("Cargo.lock is not valid TOML: {e}"))?;
    let packages = table
        .get("package")
        .and_then(toml::Value::as_array)
        .ok_or("Cargo.lock has no [[package]] entries")?;
    packages
        .iter()
        .map(|p| {
            let field = |key: &str| p.get(key).and_then(toml::Value::as_str).map(str::to_owned);
            Ok(LockPackage {
                name: field("name").ok_or("Cargo.lock package without a name")?,
                version: field("version").ok_or("Cargo.lock package without a version")?,
                source: field("source"),
            })
        })
        .collect()
}

/// Names of the first-party packages that ship: workspace members other than the build tool.
pub fn product_packages(lock: &str) -> Result<Vec<String>, String> {
    Ok(lock_packages(lock)?
        .into_iter()
        .filter(|p| p.source.is_none() && p.name != TOOL_PACKAGE)
        .map(|p| p.name)
        .collect())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Locked,
    Candidate,
}

#[derive(Debug)]
struct Row {
    name: String,
    version: String,
    license: String,
    status: Status,
}

const HEADER: [&str; 5] = ["Crate", "Version", "License", "Status", "Purpose"];

fn cells(line: &str) -> Vec<String> {
    let inner = line.trim().trim_start_matches('|').trim_end_matches('|');
    inner.split('|').map(|c| c.trim().to_owned()).collect()
}

/// The rows of every ledger table (a table whose header is `Crate | Version | License | Status | Purpose`).
fn ledger_rows(ledger: &str) -> Result<Vec<Row>, String> {
    let mut rows = Vec::new();
    let mut in_table = false;
    for (n, line) in ledger.lines().enumerate() {
        let n = n + 1;
        if !line.trim_start().starts_with('|') {
            in_table = false;
            continue;
        }
        let c = cells(line);
        if !in_table {
            in_table = c == HEADER;
            continue;
        }
        if c.iter()
            .all(|x| x.chars().all(|ch| matches!(ch, '-' | ':' | ' ')))
        {
            continue;
        }
        let [name, version, license, status, _purpose] = <[String; 5]>::try_from(c)
            .map_err(|c| format!("{LEDGER}:{n}: ledger row has {} cells, expected 5", c.len()))?;
        let status = match status.as_str() {
            "locked" => Status::Locked,
            "candidate, not locked" => Status::Candidate,
            other => {
                return Err(format!(
                    "{LEDGER}:{n}: status `{other}` is neither `locked` nor `candidate, not locked`"
                ));
            }
        };
        rows.push(Row {
            name: name.trim_matches('`').to_owned(),
            version: version.trim_matches('`').to_owned(),
            license,
            status,
        });
    }
    Ok(rows)
}

/// `{name} feature "{feature}"` → `(name, feature)`.
fn feature_node(label: &str) -> Option<(&str, &str)> {
    let (name, rest) = label.split_once(" feature \"")?;
    Some((name, rest.strip_suffix('"')?))
}

/// The enabled `testing` feature nodes of the non-dev graph, each as `parent -> node`, followed by what enables it
/// when the tree lists that (an inverted tree lists the features that enable a feature as its children). A node that
/// only a dev edge reaches does not count.
fn testing_features(edges: &[Edge]) -> Vec<String> {
    let mut children: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut found: BTreeMap<&str, &str> = BTreeMap::new();
    for e in edges.iter().filter(|e| !e.dev) {
        children.entry(&e.from).or_default().push(&e.to);
        if feature_node(&e.to).is_some_and(|(_, f)| f == "testing") {
            found.entry(&e.to).or_insert(&e.from);
        }
    }
    found
        .into_iter()
        .map(|(node, parent)| {
            let mut message = format!("{parent} -> {node}");
            let mut seen = BTreeSet::from([node]);
            let mut at = node;
            let mut enablers = Vec::new();
            while let Some(next) = children
                .get(at)
                .into_iter()
                .flatten()
                .copied()
                .find(|c| feature_node(c).is_some() && seen.insert(*c))
            {
                enablers.push(next);
                at = next;
            }
            if !enablers.is_empty() {
                message.push_str(&format!(" (enabled by {})", enablers.join(" <- ")));
            }
            message
        })
        .collect()
}

/// Checks `Cargo.lock` against the ledger and the resolved non-dev feature graph (`edges`).
pub fn check(lock: &str, ledger: &str, edges: &[Edge]) -> Result<(), Vec<String>> {
    let packages = lock_packages(lock).map_err(|e| vec![e])?;
    let rows = ledger_rows(ledger).map_err(|e| vec![e])?;
    let mut errors = Vec::new();
    let mut seen: BTreeSet<(&str, &str)> = BTreeSet::new();
    for row in &rows {
        if !seen.insert((row.name.as_str(), row.version.as_str())) {
            errors.push(format!(
                "duplicate ledger row for {} {} in {LEDGER}",
                row.name, row.version
            ));
        }
    }

    let third_party: BTreeSet<(&str, &str)> = packages
        .iter()
        .filter(|p| p.source.is_some())
        .map(|p| (p.name.as_str(), p.version.as_str()))
        .collect();
    for (name, version) in &third_party {
        let row = rows
            .iter()
            .find(|r| r.name == *name && r.version == *version && r.status == Status::Locked);
        if row.is_none() {
            let hint = if rows
                .iter()
                .any(|r| r.name == *name && r.status == Status::Candidate)
            {
                " (its row says candidate, not locked)"
            } else {
                ""
            };
            errors.push(format!(
                "Cargo.lock package {name} {version} has no locked row in {LEDGER}{hint}"
            ));
        }
    }
    for row in rows.iter().filter(|r| r.status == Status::Locked) {
        if !third_party.contains(&(row.name.as_str(), row.version.as_str())) {
            errors.push(format!(
                "{LEDGER} has a locked row for {} {} that is not in Cargo.lock",
                row.name, row.version
            ));
        }
    }
    for row in rows.iter().filter(|r| r.status == Status::Candidate) {
        if packages
            .iter()
            .any(|p| p.source.is_some() && p.name == row.name)
        {
            errors.push(format!(
                "{} is in Cargo.lock but its {LEDGER} row says candidate, not locked",
                row.name
            ));
        }
    }
    for path in testing_features(edges) {
        errors.push(format!(
            "a `testing` feature is enabled in the non-dev feature graph: {path}"
        ));
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Canonical form of an SPDX license expression, so that equal expressions compare equal whatever the order of the
/// operands of `OR` and `AND`, the case, the spacing and the legacy `/` separator (read as `OR`). An expression that
/// does not parse is compared as its lower-cased tokens.
fn normalize_license(license: &str) -> String {
    let spaced = license
        .trim()
        .trim_matches('`')
        .replace('/', " OR ")
        .replace('(', " ( ")
        .replace(')', " ) ");
    let tokens: Vec<String> = spaced.split_whitespace().map(str::to_lowercase).collect();
    let mut at = 0;
    match license_or(&tokens, &mut at) {
        Some(expr) if at == tokens.len() => expr,
        _ => tokens.join(" "),
    }
}

fn license_group(operator: &str, operands: BTreeSet<String>) -> String {
    let mut operands: Vec<String> = operands.into_iter().collect();
    if operands.len() == 1 {
        return operands.remove(0);
    }
    format!("({})", operands.join(&format!(" {operator} ")))
}

fn license_or(tokens: &[String], at: &mut usize) -> Option<String> {
    let mut operands = BTreeSet::from([license_and(tokens, at)?]);
    while tokens.get(*at).is_some_and(|t| t == "or") {
        *at += 1;
        operands.insert(license_and(tokens, at)?);
    }
    Some(license_group("or", operands))
}

fn license_and(tokens: &[String], at: &mut usize) -> Option<String> {
    let mut operands = BTreeSet::from([license_atom(tokens, at)?]);
    while tokens.get(*at).is_some_and(|t| t == "and") {
        *at += 1;
        operands.insert(license_atom(tokens, at)?);
    }
    Some(license_group("and", operands))
}

fn license_atom(tokens: &[String], at: &mut usize) -> Option<String> {
    let token = tokens.get(*at)?;
    *at += 1;
    match token.as_str() {
        "(" => {
            let inner = license_or(tokens, at)?;
            (tokens.get(*at)? == ")").then(|| *at += 1)?;
            Some(inner)
        }
        ")" | "or" | "and" | "with" => None,
        id => {
            if tokens.get(*at).is_some_and(|t| t == "with") {
                let exception = tokens.get(*at + 1)?;
                *at += 2;
                return Some(format!("{id} with {exception}"));
            }
            Some(id.to_owned())
        }
    }
}

/// Fails for every `locked` row whose license differs from the license the crate's manifest declares. `declared`
/// maps `(name, version)` to the `license` of the vendored `Cargo.toml` (`None` when it has no `license` field).
pub fn check_licenses(
    ledger: &str,
    declared: &BTreeMap<(String, String), Option<String>>,
) -> Result<(), Vec<String>> {
    let rows = ledger_rows(ledger).map_err(|e| vec![e])?;
    let mut errors = Vec::new();
    for row in rows.iter().filter(|r| r.status == Status::Locked) {
        match declared.get(&(row.name.clone(), row.version.clone())) {
            None => errors.push(format!(
                "no vendored manifest for {} {}: cannot verify its license",
                row.name, row.version
            )),
            Some(None) => errors.push(format!(
                "{} {} declares no SPDX `license` in its manifest; the ledger cannot be verified",
                row.name, row.version
            )),
            Some(Some(found)) if normalize_license(found) != normalize_license(&row.license) => {
                errors.push(format!(
                    "{} {}: ledger license `{}` differs from the manifest license `{found}`",
                    row.name, row.version, row.license
                ));
            }
            Some(Some(_)) => {}
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// The `license` of every vendored crate, from `vendor/*/Cargo.toml`.
pub fn vendored_licenses(
    root: &Path,
) -> Result<BTreeMap<(String, String), Option<String>>, String> {
    let mut out = BTreeMap::new();
    let dir = root.join("vendor");
    let entries = fs::read_dir(&dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
    for entry in entries {
        let path = entry.map_err(|e| e.to_string())?.path().join("Cargo.toml");
        if !path.is_file() {
            continue;
        }
        let text = fs::read_to_string(&path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let manifest: toml::Table = text
            .parse()
            .map_err(|e| format!("{} is not valid TOML: {e}", path.display()))?;
        let package = manifest
            .get("package")
            .and_then(toml::Value::as_table)
            .ok_or_else(|| format!("{} has no [package]", path.display()))?;
        let field = |key: &str| package.get(key).and_then(toml::Value::as_str);
        let (Some(name), Some(version)) = (field("name"), field("version")) else {
            return Err(format!("{} has no package name or version", path.display()));
        };
        out.insert(
            (name.to_owned(), version.to_owned()),
            field("license").map(str::to_owned),
        );
    }
    Ok(out)
}

/// Edges of `cargo tree --prefix depth` output (a depth number followed by the node label on each line).
/// Line suffixes `(*)` (repeated subtree), `(command-line)` and `(proc-macro)` are not part of the node.
pub fn tree_edges(output: &str, dev: bool) -> Result<Vec<Edge>, String> {
    let mut stack: Vec<String> = Vec::new();
    let mut edges = Vec::new();
    for line in output.lines().filter(|l| !l.trim().is_empty()) {
        let digits = line.bytes().take_while(u8::is_ascii_digit).count();
        let depth: usize = line[..digits]
            .parse()
            .map_err(|_| format!("cargo tree line without a depth prefix: {line}"))?;
        let mut label = line[digits..].trim();
        for suffix in [" (*)", " (command-line)", " (proc-macro)"] {
            label = label.strip_suffix(suffix).unwrap_or(label);
        }
        if depth > stack.len() {
            return Err(format!("cargo tree line skips a depth level: {line}"));
        }
        stack.truncate(depth);
        if let Some(parent) = stack.last() {
            edges.push(Edge::new(parent, label, dev));
        }
        stack.push(label.to_owned());
    }
    Ok(edges)
}

/// The `cargo tree` arguments listing the packages (`name vX`, with the dependency side of every feature) of the
/// non-dev graph of `package` for `target`.
pub fn forward_args(package: &str, target: &str) -> Vec<String> {
    [
        "tree",
        "--locked",
        "--offline",
        "-e",
        "features,no-dev",
        "--prefix",
        "depth",
        "--charset",
        "ascii",
        "--target",
        target,
        "-p",
        package,
    ]
    .map(str::to_owned)
    .to_vec()
}

/// The `package@version` specs of the packages in `forward` output (`forward_args`).
pub fn package_specs(forward: &str) -> Vec<String> {
    let mut specs: BTreeSet<String> = BTreeSet::new();
    for line in forward.lines() {
        let label = line.trim_start_matches(|c: char| c.is_ascii_digit());
        if label.contains(" feature \"") {
            continue;
        }
        let mut words = label.split_whitespace();
        if let (Some(name), Some(version)) = (words.next(), words.next())
            && let Some(version) = version.strip_prefix('v')
        {
            specs.insert(format!("{name}@{version}"));
        }
    }
    specs.into_iter().collect()
}

/// The `cargo tree` arguments whose inverted trees list every enabled feature of each of `specs`. `cargo tree` never
/// shows the features of the selected root package, nor the features of a dependency that a root feature enables,
/// in the forward tree; the inverted tree of a package shows them all, with the features that enable each.
pub fn inverted_args(package: &str, target: &str, specs: &[String]) -> Vec<String> {
    let mut args = forward_args(package, target);
    for spec in specs {
        args.extend(["-i".to_owned(), spec.clone()]);
    }
    args
}

/// The arguments of an `xtask release` build for the product packages, or the reason it is refused. A release
/// builds default features only: `--all-features` and any `testing` feature on the command line are refused.
pub fn release_args(args: &[String]) -> Result<Vec<String>, String> {
    let mut features = false;
    for arg in args {
        let list = if features {
            features = false;
            Some(arg.as_str())
        } else if matches!(arg.as_str(), "--features" | "-F") {
            features = true;
            None
        } else {
            arg.strip_prefix("--features=").or(arg.strip_prefix("-F"))
        };
        if arg == "--all-features" {
            return Err(
                "xtask release refuses --all-features: it would enable `testing` features".into(),
            );
        }
        let testing = list
            .into_iter()
            .flat_map(|l| l.split([',', ' ']))
            .any(|f| f.rsplit('/').next() == Some("testing"));
        if testing {
            return Err(format!("xtask release refuses a `testing` feature: {arg}"));
        }
    }
    Ok(args.to_vec())
}

fn cargo_tree(root: &Path, args: &[String]) -> Result<String, String> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let out = Command::new(&cargo)
        .args(args)
        .current_dir(root)
        .output()
        .map_err(|e| format!("cannot run {cargo}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "`cargo {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    String::from_utf8(out.stdout).map_err(|_| "cargo tree printed non-UTF-8".to_owned())
}

/// Fails when there is no product package: the `testing` rule would then verify nothing.
pub fn require_products(packages: &[String]) -> Result<(), String> {
    if packages.is_empty() {
        return Err(
            "Cargo.lock has no product package (a workspace member other than xtask): the testing-feature rule would verify nothing"
                .into(),
        );
    }
    Ok(())
}

/// The resolved non-dev feature graphs of every product package for every product target of
/// `rust-toolchain.toml`.
pub fn product_edges(root: &Path, lock: &str) -> Result<(Vec<Edge>, usize), String> {
    let read = |name: &str| {
        fs::read_to_string(root.join(name)).map_err(|e| format!("cannot read {name}: {e}"))
    };
    let targets = toolchain::pinned_targets(&read("rust-toolchain.toml")?)?;
    let packages = product_packages(lock)?;
    require_products(&packages)?;
    let mut edges = Vec::new();
    let mut graphs = 0;
    for package in &packages {
        for target in &targets {
            let forward = cargo_tree(root, &forward_args(package, target))?;
            let inverted = inverted_args(package, target, &package_specs(&forward));
            edges.extend(tree_edges(&cargo_tree(root, &inverted)?, false)?);
            graphs += 1;
        }
    }
    Ok((edges, graphs))
}

/// `cargo xtask deps check`.
pub fn run(root: &Path, args: &[String]) -> Result<String, String> {
    if args != ["check"] {
        return Err("usage: cargo xtask deps check".into());
    }
    let read = |name: &str| {
        fs::read_to_string(root.join(name)).map_err(|e| format!("cannot read {name}: {e}"))
    };
    let lock = read("Cargo.lock")?;
    let ledger = read(LEDGER)?;
    let (edges, graphs) = product_edges(root, &lock)?;
    let mut errors = Vec::new();
    if let Err(e) = check(&lock, &ledger, &edges) {
        errors.extend(e);
    }
    if let Err(e) = check_licenses(&ledger, &vendored_licenses(root)?) {
        errors.extend(e);
    }
    if errors.is_empty() {
        let locked = lock_packages(&lock)?
            .iter()
            .filter(|p| p.source.is_some())
            .count();
        Ok(format!(
            "ok {locked} locked packages in the ledger, {graphs} feature graphs without a testing feature"
        ))
    } else {
        Err(errors.join("\nerror: "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TWO_PACKAGE_LOCK: &str = include_str!("../tests/fixtures/deps/two-package.lock");
    const ONE_ROW_LEDGER: &str = include_str!("../tests/fixtures/deps/one-row-ledger.md");
    const ONE_PACKAGE_LOCK: &str = include_str!("../tests/fixtures/deps/one-package.lock");
    // Real `cargo tree -e features,no-dev --prefix depth` output for a product `app` whose dependency `mid` forwards
    // `full = ["lib/testing"]` (the dependency side), and the inverted tree of `app`, whose own `default` enables
    // its own `testing` (the root side).
    const FORWARDED: &str = include_str!("../tests/fixtures/deps/forwarded.tree");
    const DEFAULT_ENABLED: &str = include_str!("../tests/fixtures/deps/default-enabled.tree");
    const CLEAN: &str = include_str!("../tests/fixtures/deps/clean.tree");

    fn graph(trees: &[&str]) -> Vec<Edge> {
        trees
            .iter()
            .flat_map(|t| tree_edges(t, false).expect("fixture parses"))
            .collect()
    }

    #[test]
    fn a_lockfile_package_without_a_ledger_row_fails() {
        let errors = check(TWO_PACKAGE_LOCK, ONE_ROW_LEDGER, &[]).expect_err("beta has no row");
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("beta 2.0.0"), "{errors:?}");
        assert!(!errors[0].contains("alpha"), "{errors:?}");
    }

    #[test]
    fn a_complete_ledger_passes_and_first_party_packages_need_no_row() {
        // `one-package.lock` also lists the workspace member `app`, which has no row.
        check(ONE_PACKAGE_LOCK, ONE_ROW_LEDGER, &graph(&[CLEAN])).expect("complete");
    }

    #[test]
    fn a_stale_or_mismatched_row_fails() {
        let moved = ONE_PACKAGE_LOCK.replace("1.0.0", "1.0.1");
        let errors = check(&moved, ONE_ROW_LEDGER, &[]).expect_err("version moved");
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(errors[0].contains("alpha 1.0.1"), "{errors:?}");
        assert!(errors[1].contains("alpha 1.0.0") && errors[1].contains("not in Cargo.lock"));
    }

    #[test]
    fn a_candidate_row_must_not_be_in_the_lockfile() {
        let ledger = format!(
            "{ONE_ROW_LEDGER}| `gamma` | 3.0.0 | MIT | candidate, not locked | proposed |\n"
        );
        check(ONE_PACKAGE_LOCK, &ledger, &[]).expect("a candidate beside the lock is fine");
        let locked = format!(
            "{ONE_PACKAGE_LOCK}\n[[package]]\nname = \"gamma\"\nversion = \"3.0.0\"\nsource = \"registry+x\"\n"
        );
        let errors = check(&locked, &ledger, &[]).expect_err("gamma is locked");
        assert!(errors[0].contains("gamma 3.0.0") && errors[0].contains("candidate"));
    }

    #[test]
    fn a_license_that_differs_from_the_manifest_fails() {
        let mut declared = BTreeMap::new();
        declared.insert(
            ("alpha".to_owned(), "1.0.0".to_owned()),
            Some("MIT".to_owned()),
        );
        check_licenses(ONE_ROW_LEDGER, &declared).expect("same license");
        declared.insert(
            ("alpha".to_owned(), "1.0.0".to_owned()),
            Some("MIT/Apache-2.0".to_owned()),
        );
        let errors = check_licenses(ONE_ROW_LEDGER, &declared).expect_err("different license");
        assert!(errors[0].contains("alpha 1.0.0") && errors[0].contains("MIT/Apache-2.0"));
        declared.insert(("alpha".to_owned(), "1.0.0".to_owned()), None);
        assert!(check_licenses(ONE_ROW_LEDGER, &declared).is_err());
        assert!(check_licenses(ONE_ROW_LEDGER, &BTreeMap::new()).is_err());
    }

    #[test]
    fn the_legacy_slash_separator_is_the_same_license_as_or() {
        assert_eq!(
            normalize_license("MIT/Apache-2.0"),
            normalize_license("MIT OR Apache-2.0")
        );
        assert_eq!(
            normalize_license("MIT  OR   Apache-2.0"),
            normalize_license("MIT OR Apache-2.0")
        );
    }

    #[test]
    fn a_testing_feature_reached_through_a_forwarded_or_default_feature_fails() {
        let forwarded = check(ONE_PACKAGE_LOCK, ONE_ROW_LEDGER, &graph(&[FORWARDED]))
            .expect_err("mid forwards lib/testing");
        assert_eq!(forwarded.len(), 1, "{forwarded:?}");
        assert!(
            forwarded[0].contains("mid feature \"full\"")
                && forwarded[0].contains("lib feature \"testing\""),
            "{forwarded:?}"
        );
        let default = check(ONE_PACKAGE_LOCK, ONE_ROW_LEDGER, &graph(&[DEFAULT_ENABLED]))
            .expect_err("app enables its own testing by default");
        assert_eq!(default.len(), 1, "{default:?}");
        assert!(
            default[0].contains("app feature \"testing\""),
            "{default:?}"
        );
    }

    #[test]
    fn a_testing_feature_a_root_feature_forwards_to_a_dependency_is_found_and_its_enabler_named() {
        // `cargo tree -p sp-x -i sp-model`: the forward tree of sp-x does not list `sp-model feature "testing"`
        // when sp-x's own `default = ["fwd"]`, `fwd = ["sp-model/testing"]` enables it; this inverted tree does.
        let tree = include_str!("../tests/fixtures/deps/root-forwarded.tree");
        let errors =
            check(ONE_PACKAGE_LOCK, ONE_ROW_LEDGER, &graph(&[tree])).expect_err("forwarded");
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(
            errors[0].contains("sp-model feature \"testing\"")
                && errors[0]
                    .contains("enabled by sp-x feature \"fwd\" <- sp-x feature \"default\""),
            "{errors:?}"
        );
    }

    #[test]
    fn a_testing_feature_on_a_dev_edge_passes() {
        let app = "app v0.1.0 (/w/app)";
        let edges = [
            Edge::new(app, "lib feature \"std\"", false),
            Edge::new("lib feature \"std\"", "lib v0.1.0 (/w/lib)", false),
            // `[dev-dependencies] lib = { features = ["testing"] }`
            Edge::new(app, "lib feature \"testing\"", true),
            Edge::new("lib feature \"testing\"", "lib v0.1.0 (/w/lib)", true),
        ];
        check(ONE_PACKAGE_LOCK, ONE_ROW_LEDGER, &edges).expect("a dev edge does not count");
        // the same node reached by a non-dev edge as well fails
        let mut both = edges.to_vec();
        both.push(Edge::new(
            "lib feature \"std\"",
            "lib feature \"testing\"",
            false,
        ));
        assert!(check(ONE_PACKAGE_LOCK, ONE_ROW_LEDGER, &both).is_err());
    }

    #[test]
    fn a_clean_graph_passes() {
        assert!(
            graph(&[CLEAN])
                .iter()
                .any(|e| e.to.contains("feature \"std\""))
        );
        check(ONE_PACKAGE_LOCK, ONE_ROW_LEDGER, &graph(&[CLEAN])).expect("no testing feature");
    }

    #[test]
    fn tree_output_becomes_edges_without_suffixes() {
        let edges = tree_edges(
            "0app v0.1.0 (/w/app)\n1mid feature \"default\" (command-line)\n2mid v0.1.0 (/w/mid) (*)\n1b v1.0.0 (proc-macro)\n\n",
            false,
        )
        .expect("parses");
        assert_eq!(
            edges,
            [
                Edge::new("app v0.1.0 (/w/app)", "mid feature \"default\"", false),
                Edge::new("mid feature \"default\"", "mid v0.1.0 (/w/mid)", false),
                Edge::new("app v0.1.0 (/w/app)", "b v1.0.0", false),
            ]
        );
        assert!(tree_edges("2lonely v1\n", false).is_err());
        assert!(tree_edges("not a tree\n", false).is_err());
    }

    #[test]
    fn the_product_tree_commands_exclude_dev_edges_and_list_every_packages_features() {
        let specs = package_specs(FORWARDED);
        assert_eq!(specs, ["app@0.1.0", "lib@0.1.0", "mid@0.1.0"]);
        let forward = forward_args("sp-model", "x86_64-unknown-linux-musl");
        let inverted = inverted_args("sp-model", "x86_64-unknown-linux-musl", &specs);
        for args in [&forward, &inverted] {
            let joined = args.join(" ");
            assert!(joined.contains("-e features,no-dev"), "{joined}");
            assert!(
                joined.contains("--target x86_64-unknown-linux-musl"),
                "{joined}"
            );
            assert!(joined.contains("--locked --offline"), "{joined}");
            assert!(
                !joined.contains("all-features") && !joined.contains("dev,"),
                "{joined}"
            );
        }
        assert!(!forward.contains(&"-i".to_owned()));
        assert!(
            inverted
                .join(" ")
                .ends_with("-i app@0.1.0 -i lib@0.1.0 -i mid@0.1.0")
        );
    }

    #[test]
    fn release_refuses_all_features_and_testing_features() {
        let args =
            |a: &[&str]| release_args(&a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());
        assert!(args(&["--all-features"]).is_err());
        assert!(args(&["--release", "--all-features"]).is_err());
        assert!(args(&["--features", "sp-storage/testing"]).is_err());
        assert!(args(&["-F", "a,testing"]).is_err());
        assert!(args(&["--features=testing"]).is_err());
        assert!(args(&["--features", "tls,metrics"]).is_ok());
        assert!(args(&["--release", "--locked"]).is_ok());
    }

    #[test]
    fn product_packages_are_the_workspace_members_but_the_tool() {
        let lock = "version = 4\n[[package]]\nname = \"sp-model\"\nversion = \"0.0.0\"\n\
                    [[package]]\nname = \"xtask\"\nversion = \"0.0.0\"\n\
                    [[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"registry+x\"\n";
        assert_eq!(product_packages(lock).expect("parses"), ["sp-model"]);
    }

    #[test]
    fn a_workspace_without_product_packages_fails_instead_of_passing_vacuously() {
        assert!(require_products(&[]).is_err());
        assert!(require_products(&["sp-model".to_owned()]).is_ok());
    }

    #[test]
    fn license_expressions_compare_as_normalised_expressions() {
        let declared = |license: &str| {
            BTreeMap::from([(
                ("alpha".to_owned(), "1.0.0".to_owned()),
                Some(license.to_owned()),
            )])
        };
        let ledger = |license: &str| ONE_ROW_LEDGER.replace("| MIT |", &format!("| {license} |"));
        let same = [
            ("MIT OR Apache-2.0", "Apache-2.0 OR MIT"),
            ("mit or apache-2.0", "MIT OR Apache-2.0"),
            ("`MIT`", "MIT"),
            (
                "(MIT OR Apache-2.0) AND Unicode-3.0",
                "Unicode-3.0 AND (Apache-2.0 OR MIT)",
            ),
            ("MIT/Apache-2.0", "Apache-2.0 OR MIT"),
            (
                "Apache-2.0 WITH LLVM-exception",
                "apache-2.0 with llvm-exception",
            ),
        ];
        for (row, manifest) in same {
            check_licenses(&ledger(row), &declared(manifest))
                .unwrap_or_else(|e| panic!("{row} vs {manifest}: {e:?}"));
        }
        let different = [
            ("MIT", "MIT OR Apache-2.0"),
            ("MIT AND Apache-2.0", "MIT OR Apache-2.0"),
            ("MIT OR Apache-2.0", "MIT"),
            ("Apache-2.0 WITH LLVM-exception", "Apache-2.0"),
        ];
        for (row, manifest) in different {
            assert!(
                check_licenses(&ledger(row), &declared(manifest)).is_err(),
                "{row} vs {manifest}"
            );
        }
    }

    #[test]
    fn a_duplicate_ledger_row_fails() {
        let twice = format!("{ONE_ROW_LEDGER}| `alpha` | 1.0.0 | MIT | locked | copy |\n");
        let errors = check(ONE_PACKAGE_LOCK, &twice, &[]).expect_err("duplicate");
        assert!(
            errors
                .iter()
                .any(|e| e.contains("duplicate") && e.contains("alpha 1.0.0")),
            "{errors:?}"
        );
        let cand = "| `gamma` | 3.0.0 | MIT | candidate, not locked | x |\n";
        let twice = format!("{ONE_ROW_LEDGER}{cand}{cand}");
        assert!(check(ONE_PACKAGE_LOCK, &twice, &[]).is_err());
    }
}
