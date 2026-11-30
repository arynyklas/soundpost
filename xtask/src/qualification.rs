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

use crate::digest::{git, untracked_paths};
use crate::models::{Value, parse_json};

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

/// What a kind of record must show: counts that are at least a floor, and counts that are zero.
struct Rule {
    floors: &'static [(&'static str, i64)],
    zeros: &'static [&'static str],
}

fn rule(kind: &str) -> Option<Rule> {
    Some(match kind {
        // R-37: at least 10^3 seeds per suite on the final tree.
        "campaign" => Rule {
            floors: &[("seeds", 1000)],
            zeros: &["failures"],
        },
        "drill" => Rule {
            floors: &[("cycles", 10), ("acked", 1)],
            zeros: &["missing_acks", "failed_slots", "failed_cycles"],
        },
        "mutation" => Rule {
            floors: &[("mutants", 1)],
            zeros: &["unexplained_survivors", "unclassified_timeouts", "hung"],
        },
        "fuzz" => Rule {
            floors: &[("targets", 6), ("seconds_per_target", 600)],
            zeros: &["crashes"],
        },
        "repeat" => Rule {
            floors: &[("runs", 3)],
            zeros: &["failures"],
        },
        "sanitizer" => Rule {
            floors: &[("runs", 1), ("tests_passed", 1)],
            zeros: &["failures", "sanitizer_reports"],
        },
        "latency" => Rule {
            floors: &[
                ("samples", 1000),
                ("p95_us_with_frontier", 1),
                ("p95_us_without_frontier", 1),
            ],
            zeros: &[],
        },
        "inventory" => Rule {
            floors: &[("families", 83)],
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
    for record in records {
        let id = record
            .get("id")
            .and_then(Value::as_str)
            .ok_or(("fail", format!("a record of {rel} has no id")))?;
        judge_record(root, record, digest, &mut closures)
            .map_err(|(r, detail)| (r, format!("{rel}: record `{id}`: {detail}")))?;
    }
    Ok(())
}

fn judge_record(
    root: &Path,
    record: &Value,
    digest: &str,
    closures: &mut BTreeMap<String, BTreeSet<String>>,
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
    // Another tree: allowed only when nothing the evidence exercises changed since its commit.
    let Some(commit) = record
        .get("commit")
        .and_then(Value::as_str)
        .filter(|c| !c.is_empty())
    else {
        return fail(format!(
            "the digest {recorded} is not the gated tree's {digest} and no commit is recorded"
        ));
    };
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
    let diff = git(root, &["diff", "--name-only", commit])
        .map_err(|e| ("fail", format!("cannot compare with commit {commit}: {e}")))?;
    let diff = String::from_utf8_lossy(&diff);
    let untracked = untracked_paths(root).map_err(|e| {
        (
            "fail",
            format!("cannot list the untracked files of the gated tree: {e}"),
        )
    })?;
    let changed: Vec<&str> = diff
        .lines()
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

/// The directories (with a trailing `/`) of the packages named and of every workspace package they depend on by
/// path, transitively, read from the manifests of the workspace members (`xtask` and `crates/*`).
fn closure(root: &Path, names: &[String]) -> Result<BTreeSet<String>, String> {
    let mut dirs = vec!["xtask".to_owned()];
    let entries =
        fs::read_dir(root.join("crates")).map_err(|e| format!("cannot list crates/: {e}"))?;
    for entry in entries.flatten() {
        if entry.path().join("Cargo.toml").is_file() {
            dirs.push(format!("crates/{}", entry.file_name().to_string_lossy()));
        }
    }
    // package name -> (directory, names of its path dependencies)
    let mut packages: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
    for dir in dirs {
        let manifest = fs::read_to_string(root.join(&dir).join("Cargo.toml"))
            .map_err(|e| format!("cannot read {dir}/Cargo.toml: {e}"))?;
        let table: toml::Table = manifest
            .parse()
            .map_err(|e| format!("{dir}/Cargo.toml: {e}"))?;
        let Some(name) = table
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(toml::Value::as_str)
        else {
            continue;
        };
        let mut deps = Vec::new();
        let mut collect = |t: &toml::Table| {
            for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
                if let Some(toml::Value::Table(d)) = t.get(section) {
                    for (dep, spec) in d {
                        if spec.get("path").is_some() {
                            let real = spec
                                .get("package")
                                .and_then(toml::Value::as_str)
                                .unwrap_or(dep);
                            deps.push(real.to_owned());
                        }
                    }
                }
            }
        };
        collect(&table);
        if let Some(toml::Value::Table(targets)) = table.get("target") {
            for t in targets.values() {
                if let toml::Value::Table(t) = t {
                    collect(t);
                }
            }
        }
        packages.insert(name.to_owned(), (dir, deps));
    }
    let mut out = BTreeSet::new();
    let mut queue: Vec<String> = names.to_vec();
    while let Some(name) = queue.pop() {
        let Some((dir, deps)) = packages.get(&name) else {
            return Err(format!("package `{name}` is not a workspace package"));
        };
        if out.insert(format!("{dir}/")) {
            queue.extend(deps.iter().cloned());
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
        tree.evidence("e", &campaign(5000, "PASS", "bb", &commit, "\"sp-a\""));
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
        tree.evidence("s", &campaign(5000, "PASS", "bb", &commit, "\"sp-b\""));
        judge(&tree.0, "s", DIGEST).expect("untouched");
        tree.put("crates/sp-b/src/lib.rs", "// fix\n");
        assert!(err(judge(&tree.0, "s", DIGEST)).contains("crates/sp-b/src/lib.rs"));
    }

    // obligation: I-camp-8
    #[test]
    fn an_untracked_source_file_in_a_tested_crate_invalidates_the_evidence() {
        let tree = Tree::new();
        let commit = tree.commit();
        tree.evidence("u", &campaign(5000, "PASS", "bb", &commit, "\"sp-a\""));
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
}
