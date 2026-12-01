//! The `qualification` evidence runner of the phase gate (Task 1.9, ruling R-36).
//!
//! A qualification test (a drill, a campaign, a mutation or fuzz pass, a latency measurement, the scenario inventory)
//! is not something `cargo test` can run; its evidence is the record a lab run left in
//! `qualification/evidence/phase1/<test name>.json`, committed beside the code. A row cites a placeholder test whose
//! name is the file's, and this runner judges the file, never a flag in it:
//!
//! ```text
//! { "version": 1, "tools": { "rustc": "1.100.1", ... },
//!   "records": [ { "id": "...", "kind": "campaign", "verdict": "PASS", "digest": "<source digest>",
//!                  "commit": "<git commit>", "packages": ["sp-storage"], "counts": { "seeds": 1000, ... } } ] }
//! ```
//!
//! Every record must have the verdict `PASS`, counts that meet the floors and the zeros its kind demands (a missing
//! count fails), and must be about the tree the gate evaluates: its `digest` is the gate's source digest, or the
//! files that differ between its `commit` and the gated tree lie outside the closure of the record's `packages` (the
//! workspace packages they depend on by path, transitively, and the build inputs of the whole workspace: `Cargo.toml`,
//! `Cargo.lock`, `rust-toolchain.toml`, `.cargo/`, `vendor-rust/`). The files that differ are the ones the source
//! digest covers: the tracked files `git diff --name-only <commit>` lists (staged and unstaged edits, deletions) and the
//! untracked files that no `.gitignore` of the tree ignores, which no `git diff` lists (a gate on a dirty tree is
//! judged the same way as on a committed one, so a new file in a tested crate cannot be credited with the evidence of a
//! commit that never ran it). The closure is computed here from the manifests of the gated tree, never from a list the
//! evidence carries.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::digest::{commit_source_digest, git, untracked_paths};
use crate::models::{Value, parse_json};
use crate::sha256;

/// The directory of the evidence files, from the repository root.
pub const EVIDENCE_DIR: &str = "qualification/evidence/phase1";

/// Build inputs of every package: a change to one invalidates all evidence.
const WORKSPACE_INPUTS: [&str; 5] = [
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    ".cargo/",
    "vendor-rust/",
];

/// What a kind of record must show: counts that are at least a floor, counts strictly below a ceiling, and counts
/// that are zero.
struct Rule {
    floors: &'static [(&'static str, i64)],
    ceilings: &'static [(&'static str, i64)],
    zeros: &'static [&'static str],
}

fn rule(kind: &str) -> Option<Rule> {
    Some(match kind {
        // R-37: at least 10^3 seeds per suite on the final tree.
        "campaign" => Rule {
            floors: &[("seeds", 1000)],
            ceilings: &[],
            zeros: &["failures"],
        },
        "drill" => Rule {
            floors: &[("cycles", 10), ("acked", 1)],
            ceilings: &[],
            zeros: &["missing_acks", "failed_slots", "failed_cycles"],
        },
        "mutation" => Rule {
            floors: &[("mutants", 1)],
            ceilings: &[],
            zeros: &["unexplained_survivors", "unclassified_timeouts", "hung"],
        },
        "fuzz" => Rule {
            floors: &[("targets", 6), ("seconds_per_target", 600)],
            ceilings: &[],
            zeros: &["crashes"],
        },
        "repeat" => Rule {
            floors: &[("runs", 3)],
            ceilings: &[],
            zeros: &["failures"],
        },
        "sanitizer" => Rule {
            floors: &[("runs", 1), ("tests_passed", 1)],
            ceilings: &[],
            zeros: &["failures", "sanitizer_reports"],
        },
        // Design §13 single-host gate: p95 durable ACK < 250 ms (250_000 us).
        "latency" => Rule {
            floors: &[
                ("samples", 1000),
                ("p95_us_with_frontier", 1),
                ("p95_us_without_frontier", 1),
            ],
            ceilings: &[
                ("p95_us_with_frontier", 250_000),
                ("p95_us_without_frontier", 250_000),
            ],
            zeros: &[],
        },
        "inventory" => Rule {
            floors: &[("families", 83)],
            ceilings: &[],
            zeros: &["unmapped"],
        },
        _ => return None,
    })
}

type Verdict = Result<(), (&'static str, String)>;

fn fail<T>(detail: String) -> Result<T, (&'static str, String)> {
    Err(("fail", detail))
}

/// Judges the evidence file of one qualification test (`name` is the test function) against the gate's `digest`.
pub fn judge(root: &Path, name: &str, digest: &str) -> Verdict {
    let rel = format!("{EVIDENCE_DIR}/{name}.json");
    let text = fs::read_to_string(root.join(&rel)).map_err(|e| {
        (
            "not run",
            format!("no evidence file ({rel}: {e}): run the lab pass and commit its record"),
        )
    })?;
    let doc = parse_json(&text).map_err(|e| ("fail", format!("{rel} is not evidence: {e}")))?;
    if doc.get("version").and_then(Value::as_int) != Some(1) {
        return fail(format!("{rel} has another format version"));
    }
    match doc.get("tools") {
        Some(Value::Rec(tools)) if !tools.is_empty() => {}
        _ => return fail(format!("{rel} records no tool versions")),
    }
    let Some(Value::Seq(records)) = doc.get("records") else {
        return fail(format!("{rel} has no records"));
    };
    if records.is_empty() {
        return fail(format!("{rel} has no records"));
    }
    let mut closures: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut commit_digests: BTreeMap<String, String> = BTreeMap::new();
    for record in records {
        let id = record
            .get("id")
            .and_then(Value::as_str)
            .ok_or(("fail", format!("a record of {rel} has no id")))?;
        judge_record(root, record, digest, &mut closures, &mut commit_digests)
            .map_err(|(r, detail)| (r, format!("{rel}: record `{id}`: {detail}")))?;
    }
    Ok(())
}

fn judge_record(
    root: &Path,
    record: &Value,
    digest: &str,
    closures: &mut BTreeMap<String, BTreeSet<String>>,
    commit_digests: &mut BTreeMap<String, String>,
) -> Verdict {
    let kind = record
        .get("kind")
        .and_then(Value::as_str)
        .ok_or(("fail", "no kind".to_owned()))?;
    let Some(rule) = rule(kind) else {
        return fail(format!("unknown kind `{kind}`"));
    };
    match record.get("verdict").and_then(Value::as_str) {
        Some("PASS") => {}
        other => {
            return fail(format!(
                "the verdict is {}, not PASS",
                other.unwrap_or("absent")
            ));
        }
    }
    let Some(counts) = record.get("counts") else {
        return fail("no counts".to_owned());
    };
    for (key, floor) in rule.floors {
        match counts.get(key).and_then(Value::as_int) {
            Some(n) if n >= *floor => {}
            Some(n) => return fail(format!("{key} is {n}, below the budget {floor}")),
            None => return fail(format!("the count `{key}` is missing")),
        }
    }
    for (key, ceiling) in rule.ceilings {
        match counts.get(key).and_then(Value::as_int) {
            Some(n) if n < *ceiling => {}
            Some(n) => return fail(format!("{key} is {n}, at or above the ceiling {ceiling}")),
            None => return fail(format!("the count `{key}` is missing")),
        }
    }
    for key in rule.zeros {
        match counts.get(key).and_then(Value::as_int) {
            Some(0) => {}
            Some(n) => return fail(format!("{key} is {n}, not 0")),
            None => return fail(format!("the count `{key}` is missing")),
        }
    }
    let recorded = record.get("digest").and_then(Value::as_str).unwrap_or("");
    if !recorded.is_empty() && recorded == digest {
        return Ok(());
    }
    // Another tree: allowed only when the recorded digest matches the recorded commit's source digest and nothing the
    // evidence exercises changed since that commit.
    let Some(commit) = record
        .get("commit")
        .and_then(Value::as_str)
        .filter(|c| !c.is_empty())
    else {
        return fail(format!(
            "the digest {recorded} is not the gated tree's {digest} and no commit is recorded"
        ));
    };
    if recorded.is_empty() {
        return fail(format!(
            "the evidence records no source digest for commit {commit}"
        ));
    }
    if !commit_digests.contains_key(commit) {
        let computed = commit_source_digest(root, commit).map_err(|e| {
            (
                "fail",
                format!("cannot compute source digest of commit {commit}: {e}"),
            )
        })?;
        commit_digests.insert(commit.to_owned(), sha256::to_hex(&computed));
    }
    let expected_digest = &commit_digests[commit];
    if recorded != expected_digest {
        return fail(format!(
            "the recorded digest {recorded} does not match the source digest {expected_digest} of commit {commit}"
        ));
    }
    let Some(Value::Seq(packages)) = record.get("packages") else {
        return fail("the evidence is of another tree and names no packages".to_owned());
    };
    let mut names = Vec::new();
    for p in packages {
        let Some(p) = p.as_str() else {
            return fail("a package name is not a string".to_owned());
        };
        names.push(p.to_owned());
    }
    if names.is_empty() {
        return fail("the evidence is of another tree and names no packages".to_owned());
    }
    let key = names.join(",");
    if !closures.contains_key(&key) {
        let closure = closure(root, &names).map_err(|e| ("fail", e))?;
        closures.insert(key.clone(), closure);
    }
    let dirs = &closures[&key];
    // What differs from the commit is what the source digest covers: the tracked files that differ (`git diff` compares
    // the work tree with the commit, staged and unstaged edits alike) and the untracked files no `.gitignore` of the tree
    // ignores, which the digest includes and no `git diff` lists. A new source file in a closure package is a change of
    // what the evidence exercised.
    let diff = git(root, &["diff", "--name-only", "-z", commit, "--"])
        .map_err(|e| ("fail", format!("cannot compare with commit {commit}: {e}")))?;
    let diff_paths: Vec<String> = diff
        .split(|b| *b == 0)
        .filter(|p| !p.is_empty())
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .collect();
    let untracked = untracked_paths(root).map_err(|e| {
        (
            "fail",
            format!("cannot list the untracked files of the gated tree: {e}"),
        )
    })?;
    let changed: Vec<&str> = diff_paths
        .iter()
        .map(String::as_str)
        .chain(untracked.iter().map(String::as_str))
        .filter(|f| {
            dirs.iter().any(|d| f.starts_with(d.as_str()))
                || WORKSPACE_INPUTS
                    .iter()
                    .any(|i| f == i || (i.ends_with('/') && f.starts_with(i)))
        })
        .collect();
    if changed.is_empty() {
        Ok(())
    } else {
        fail(format!(
            "the evidence ran on digest {recorded} (commit {commit}), not the gated tree {digest}, and {} file(s) it exercises changed since, e.g. {}",
            changed.len(),
            changed[0]
        ))
    }
}

/// Resolves `rel` against directory `base` (both relative to the repository root) into a clean `/`-separated relative
/// path without `.` or `..`, rejecting absolute paths and paths that escape the repository root.
fn resolve_rel(base: &str, rel: &str) -> Result<String, String> {
    if rel.starts_with(['/', '\\']) || rel.contains(':') {
        return Err(format!("path dependency `{rel}` escapes the repository"));
    }
    let mut parts: Vec<&str> = base.split('/').filter(|p| !p.is_empty()).collect();
    for seg in rel.split(['/', '\\']) {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return Err(format!(
                        "path dependency `{rel}` from `{base}` escapes the repository"
                    ));
                }
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        return Err(format!(
            "path dependency `{rel}` from `{base}` resolves to the repository root"
        ));
    }
    Ok(parts.join("/"))
}

/// `[workspace.dependencies]` entries of the root `Cargo.toml` that declare a `path`: dependency key -> normalized
/// directory relative to the repository root.
fn workspace_dep_paths(root: &Path) -> Result<BTreeMap<String, String>, String> {
    let manifest_path = root.join("Cargo.toml");
    let text = match fs::read_to_string(&manifest_path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(format!("cannot read Cargo.toml: {e}")),
    };
    let table: toml::Table = text.parse().map_err(|e| format!("Cargo.toml: {e}"))?;
    let mut out = BTreeMap::new();
    if let Some(deps) = table
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(toml::Value::as_table)
    {
        for (dep, spec) in deps {
            if let Some(path) = spec.get("path").and_then(toml::Value::as_str) {
                out.insert(dep.clone(), resolve_rel("", path)?);
            }
        }
    }
    Ok(out)
}

/// The directories (with a trailing `/`) of the packages named and of every package they depend on by path
/// (including external path crates such as `third_party/*` and `[workspace.dependencies]` path entries),
/// transitively, read from the manifests of the gated tree.
fn closure(root: &Path, names: &[String]) -> Result<BTreeSet<String>, String> {
    let ws_deps = workspace_dep_paths(root)?;
    let mut dirs = vec!["xtask".to_owned()];
    let entries =
        fs::read_dir(root.join("crates")).map_err(|e| format!("cannot list crates/: {e}"))?;
    for entry in entries.flatten() {
        if entry.path().join("Cargo.toml").is_file() {
            dirs.push(format!("crates/{}", entry.file_name().to_string_lossy()));
        }
    }
    // workspace package name -> directory relative to root
    let mut packages: BTreeMap<String, String> = BTreeMap::new();
    for dir in dirs {
        let manifest = fs::read_to_string(root.join(&dir).join("Cargo.toml"))
            .map_err(|e| format!("cannot read {dir}/Cargo.toml: {e}"))?;
        let table: toml::Table = manifest
            .parse()
            .map_err(|e| format!("{dir}/Cargo.toml: {e}"))?;
        if let Some(name) = table
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(toml::Value::as_str)
        {
            packages.insert(name.to_owned(), dir);
        }
    }
    let mut roots: BTreeSet<String> = BTreeSet::new();
    let mut queue: Vec<String> = Vec::with_capacity(names.len());
    for name in names {
        let Some(dir) = packages.get(name) else {
            return Err(format!("package `{name}` is not a workspace package"));
        };
        roots.insert(dir.clone());
        queue.push(dir.clone());
    }
    let mut out = BTreeSet::new();
    while let Some(dir) = queue.pop() {
        if !out.insert(format!("{dir}/")) {
            continue;
        }
        let sections: &[&str] = if roots.contains(&dir) {
            &["dependencies", "dev-dependencies", "build-dependencies"]
        } else {
            &["dependencies", "build-dependencies"]
        };
        let manifest = fs::read_to_string(root.join(&dir).join("Cargo.toml"))
            .map_err(|e| format!("cannot read {dir}/Cargo.toml: {e}"))?;
        let table: toml::Table = manifest
            .parse()
            .map_err(|e| format!("{dir}/Cargo.toml: {e}"))?;
        let mut collect = |t: &toml::Table| -> Result<(), String> {
            for section in sections {
                if let Some(toml::Value::Table(d)) = t.get(*section) {
                    for (dep, spec) in d {
                        if let Some(rel) = spec.get("path").and_then(toml::Value::as_str) {
                            queue.push(resolve_rel(&dir, rel)?);
                        } else if spec.get("workspace").and_then(toml::Value::as_bool) == Some(true)
                            && let Some(ws_dir) = ws_deps.get(dep)
                        {
                            queue.push(ws_dir.clone());
                        }
                    }
                }
            }
            Ok(())
        };
        collect(&table)?;
        if let Some(toml::Value::Table(targets)) = table.get("target") {
            for t in targets.values() {
                if let toml::Value::Table(t) = t {
                    collect(t)?;
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    const DIGEST: &str = "aa";

    struct Tree(PathBuf);

    impl Tree {
        fn new() -> Tree {
            static N: AtomicU32 = AtomicU32::new(0);
            let dir = std::env::temp_dir().join(format!(
                "qual-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(dir.join(EVIDENCE_DIR)).unwrap();
            let tree = Tree(dir);
            tree.put(
                "crates/sp-a/Cargo.toml",
                "[package]\nname = \"sp-a\"\n[dependencies]\nsp-b = { path = \"../sp-b\" }\n",
            );
            tree.put("crates/sp-a/src/lib.rs", "// a\n");
            tree.put("crates/sp-b/Cargo.toml", "[package]\nname = \"sp-b\"\n");
            tree.put("crates/sp-b/src/lib.rs", "// b\n");
            tree.put("crates/sp-c/Cargo.toml", "[package]\nname = \"sp-c\"\n");
            tree.put("crates/sp-c/src/lib.rs", "// c\n");
            tree.put("xtask/Cargo.toml", "[package]\nname = \"xtask\"\n");
            tree
        }

        fn put(&self, rel: &str, text: &str) {
            let path = self.0.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }

        fn git(&self, args: &[&str]) -> String {
            let mut all = vec![
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "-c",
                "commit.gpgsign=false",
            ];
            all.extend_from_slice(args);
            String::from_utf8(git(&self.0, &all).unwrap())
                .unwrap()
                .trim()
                .to_owned()
        }

        fn commit(&self) -> String {
            if !self.0.join(".git").exists() {
                self.git(&["init", "-q"]);
            }
            self.git(&["add", "-A"]);
            self.git(&["commit", "-q", "-m", "x"]);
            self.git(&["rev-parse", "HEAD"])
        }

        fn commit_digest(&self, commit: &str) -> String {
            sha256::to_hex(&commit_source_digest(&self.0, commit).unwrap())
        }

        fn evidence(&self, name: &str, record: &str) {
            self.put(
                &format!("{EVIDENCE_DIR}/{name}.json"),
                &format!(
                    "{{\"version\": 1, \"tools\": {{\"rustc\": \"1.100.1\"}}, \"records\": [{record}]}}"
                ),
            );
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn campaign(seeds: i64, verdict: &str, digest: &str, commit: &str, packages: &str) -> String {
        format!(
            "{{\"id\": \"s\", \"kind\": \"campaign\", \"verdict\": \"{verdict}\", \"digest\": \"{digest}\", \"commit\": \"{commit}\", \"packages\": [{packages}], \"counts\": {{\"seeds\": {seeds}, \"failures\": 0}}}}"
        )
    }

    fn err(v: Verdict) -> String {
        v.expect_err("must fail").1
    }

    // obligation: I-camp-8
    #[test]
    fn a_missing_evidence_file_is_not_run() {
        let tree = Tree::new();
        let (result, detail) = judge(&tree.0, "nothing", DIGEST).expect_err("no file");
        assert_eq!(result, "not run");
        assert!(detail.contains("no evidence file"), "{detail}");
    }

    // obligation: I-camp-8
    #[test]
    fn a_fail_verdict_or_a_failure_count_fails() {
        let tree = Tree::new();
        tree.evidence("v", &campaign(5000, "FAIL", DIGEST, "", ""));
        assert!(err(judge(&tree.0, "v", DIGEST)).contains("not PASS"));
        tree.evidence(
            "z",
            &campaign(5000, "PASS", DIGEST, "", "").replace("\"failures\": 0", "\"failures\": 1"),
        );
        assert!(err(judge(&tree.0, "z", DIGEST)).contains("failures is 1"));
        tree.evidence(
            "m",
            &campaign(5000, "PASS", DIGEST, "", "").replace(", \"failures\": 0", ""),
        );
        assert!(err(judge(&tree.0, "m", DIGEST)).contains("`failures` is missing"));
    }

    // obligation: I-camp-8
    #[test]
    fn a_short_budget_fails() {
        let tree = Tree::new();
        tree.evidence("b", &campaign(999, "PASS", DIGEST, "", ""));
        assert!(err(judge(&tree.0, "b", DIGEST)).contains("seeds is 999, below the budget 1000"));
        tree.evidence("ok", &campaign(1000, "PASS", DIGEST, "", ""));
        judge(&tree.0, "ok", DIGEST).expect("the digest matches and the budget is met");
    }

    // obligation: I-camp-8
    #[test]
    fn another_digest_needs_a_commit_and_nothing_exercised_changed() {
        let tree = Tree::new();
        // Without a commit another tree's evidence proves nothing.
        tree.evidence("n", &campaign(5000, "PASS", "bb", "", "\"sp-a\""));
        assert!(err(judge(&tree.0, "n", DIGEST)).contains("no commit"));

        tree.put("Cargo.lock", "# lock\n");
        let commit = tree.commit();
        let commit_digest = tree.commit_digest(&commit);
        tree.evidence(
            "e",
            &campaign(5000, "PASS", &commit_digest, &commit, "\"sp-a\""),
        );
        // A change outside the closure (a crate sp-a does not depend on, the evidence directory) is allowed.
        tree.put("crates/sp-c/src/lib.rs", "// c changed\n");
        judge(&tree.0, "e", DIGEST).expect("sp-c is outside the closure of sp-a");

        // A change in a dependency of the package invalidates it (the closure is transitive).
        tree.put("crates/sp-b/src/lib.rs", "// b changed\n");
        let detail = err(judge(&tree.0, "e", DIGEST));
        assert!(detail.contains("crates/sp-b/src/lib.rs"), "{detail}");

        // So does a build input of the workspace.
        tree.git(&["checkout", "--", "crates/sp-b/src/lib.rs"]);
        judge(&tree.0, "e", DIGEST).expect("restored");
        tree.put("Cargo.lock", "# changed\n");
        assert!(err(judge(&tree.0, "e", DIGEST)).contains("Cargo.lock"));
    }

    // obligation: I-camp-8
    #[test]
    fn a_change_to_a_storage_source_invalidates_the_evidence_of_a_storage_suite() {
        let tree = Tree::new();
        let commit = tree.commit();
        let commit_digest = tree.commit_digest(&commit);
        tree.evidence(
            "s",
            &campaign(5000, "PASS", &commit_digest, &commit, "\"sp-b\""),
        );
        judge(&tree.0, "s", DIGEST).expect("untouched");
        tree.put("crates/sp-b/src/lib.rs", "// fix\n");
        assert!(err(judge(&tree.0, "s", DIGEST)).contains("crates/sp-b/src/lib.rs"));
    }

    // obligation: I-camp-8
    #[test]
    fn an_untracked_source_file_in_a_tested_crate_invalidates_the_evidence() {
        let tree = Tree::new();
        let commit = tree.commit();
        let commit_digest = tree.commit_digest(&commit);
        tree.evidence(
            "u",
            &campaign(5000, "PASS", &commit_digest, &commit, "\"sp-a\""),
        );
        judge(&tree.0, "u", DIGEST).expect("untouched");

        // A new file that is not in the index changes the source digest, but is in no `git diff` against the commit: the
        // comparison with the commit must see it all the same, in the package and in its dependency (the closure).
        tree.put("crates/sp-b/src/new_module.rs", "// untracked\n");
        let detail = err(judge(&tree.0, "u", DIGEST));
        assert!(detail.contains("crates/sp-b/src/new_module.rs"), "{detail}");
        fs::remove_file(tree.0.join("crates/sp-b/src/new_module.rs")).unwrap();
        judge(&tree.0, "u", DIGEST).expect("removed again");

        // An untracked file outside the closure, and one the tree's own `.gitignore` ignores, change nothing the
        // evidence exercises (the `.gitignore` and the evidence file are untracked files outside every closure too).
        tree.put("crates/sp-c/src/new_module.rs", "// outside the closure\n");
        tree.put(".gitignore", "crates/sp-a/target/\n");
        tree.put("crates/sp-a/target/out.rs", "// ignored\n");
        judge(&tree.0, "u", DIGEST).expect("only files outside the closure, or ignored, are new");
    }

    #[test]
    fn pkg2_closure_follows_external_path_deps_and_workspace_deps() {
        let tree = Tree::new();
        tree.put(
            "Cargo.toml",
            "[workspace]\nmembers = [\"xtask\", \"crates/*\"]\n[workspace.dependencies]\nsp-c = { path = \"crates/sp-c\" }\n",
        );
        tree.put(
            "crates/sp-a/Cargo.toml",
            "[package]\nname = \"sp-a\"\n[dependencies]\nsp-b = { path = \"../sp-b\" }\nsp-c = { workspace = true }\next-dep = { path = \"../../third_party/ext/dep\" }\n",
        );
        tree.put(
            "third_party/ext/dep/Cargo.toml",
            "[package]\nname = \"ext-dep\"\n[dependencies]\next-proto = { path = \"../proto\" }\n",
        );
        tree.put(
            "third_party/ext/proto/Cargo.toml",
            "[package]\nname = \"ext-proto\"\n",
        );
        let dirs = closure(&tree.0, &["sp-a".to_owned()]).expect("closure succeeds");
        for expected in [
            "crates/sp-a/",
            "crates/sp-b/",
            "crates/sp-c/",
            "third_party/ext/dep/",
            "third_party/ext/proto/",
        ] {
            assert!(
                dirs.contains(expected),
                "expected {expected} in closure {dirs:?}"
            );
        }
    }

    #[test]
    fn pkg2_another_digest_must_match_the_recorded_commits_source_digest() {
        let tree = Tree::new();
        let commit = tree.commit();
        // Record claims an arbitrary unrelated digest "deadbeef" while pointing at the current commit.
        tree.evidence(
            "spoof",
            &campaign(5000, "PASS", "deadbeef", &commit, "\"sp-a\""),
        );
        let detail = err(judge(&tree.0, "spoof", DIGEST));
        assert!(
            detail.contains("does not match") || detail.contains("digest"),
            "spoofed digest with current commit must fail: {detail}"
        );
        // Empty digest with a commit must also be refused.
        tree.evidence("empty", &campaign(5000, "PASS", "", &commit, "\"sp-a\""));
        assert!(judge(&tree.0, "empty", DIGEST).is_err());
    }

    #[test]
    fn pkg2_latency_ceilings_reject_over_budget_p95() {
        let tree = Tree::new();
        let latency = |with_f: i64, without_f: i64| {
            format!(
                "{{\"id\": \"lat\", \"kind\": \"latency\", \"verdict\": \"PASS\", \"digest\": \"{DIGEST}\", \"commit\": \"\", \"packages\": [\"sp-a\"], \"counts\": {{\"samples\": 1000, \"p95_us_with_frontier\": {with_f}, \"p95_us_without_frontier\": {without_f}}}}}"
            )
        };
        tree.evidence("ok-lat", &latency(11040, 9540));
        judge(&tree.0, "ok-lat", DIGEST).expect("within ceiling passes");
        tree.evidence("edge-lat", &latency(249_999, 249_999));
        judge(&tree.0, "edge-lat", DIGEST).expect("strictly below 250ms passes");
        tree.evidence("slow-with", &latency(250_000, 9540));
        assert!(
            judge(&tree.0, "slow-with", DIGEST).is_err(),
            "p95_us_with_frontier >= 250ms must fail"
        );
        tree.evidence("slow-without", &latency(11040, 250_000));
        assert!(
            judge(&tree.0, "slow-without", DIGEST).is_err(),
            "p95_us_without_frontier >= 250ms must fail"
        );
    }

    #[test]
    #[cfg(unix)]
    fn pkg2_commit_source_digest_matches_worktree_source_digest() {
        use std::os::unix::fs::PermissionsExt;
        let tree = Tree::new();
        tree.put("scripts/tool.sh", "#!/bin/sh\necho hi\n");
        fs::set_permissions(
            tree.0.join("scripts/tool.sh"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let commit = tree.commit();
        let from_commit = sha256::to_hex(&commit_source_digest(&tree.0, &commit).unwrap());
        let from_worktree = sha256::to_hex(&crate::digest::source_digest(&tree.0).unwrap());
        assert_eq!(from_commit, from_worktree);
    }

    #[test]
    fn pkg2_review_closure_ignores_transitive_dev_deps_and_handles_special_paths() {
        let tree = Tree::new();
        tree.put(
            "crates/sp-a/Cargo.toml",
            "[package]\nname = \"sp-a\"\n[dependencies]\next-dep = { path = \"../../third_party/ext/dep\" }\n",
        );
        // External crate has a dev-dependency pointing to an unvendored path; Cargo never compiles it for sp-a.
        tree.put(
            "third_party/ext/dep/Cargo.toml",
            "[package]\nname = \"ext-dep\"\n[dev-dependencies]\nunvendored = { path = \"../does-not-exist\" }\n",
        );
        tree.put("third_party/ext/dep/src/lib.rs", "// dep\n");
        let dirs = closure(&tree.0, &["sp-a".to_owned()])
            .expect("transitive dev-dependencies must not fail closure");
        assert!(dirs.contains("crates/sp-a/"));
        assert!(dirs.contains("third_party/ext/dep/"));

        // Non-ASCII filename inside closure modified after commit must not be missed due to git C-quoting.
        tree.put("crates/sp-a/src/файл.rs", "// v1\n");
        let commit = tree.commit();
        let commit_digest = tree.commit_digest(&commit);
        tree.evidence(
            "non-ascii",
            &campaign(5000, "PASS", &commit_digest, &commit, "\"sp-a\""),
        );
        judge(&tree.0, "non-ascii", DIGEST).expect("untouched");
        tree.put("crates/sp-a/src/файл.rs", "// v2\n");
        let detail = err(judge(&tree.0, "non-ascii", DIGEST));
        assert!(
            detail.contains("crates/sp-a/src/файл.rs"),
            "expected unquoted path in failure: {detail}"
        );
    }
}
