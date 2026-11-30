//! Audit row `I-rep-3` of Task 2.1: the library decision and its patches are recorded, the lock hygiene holds (no
//! `protobuf`, no `protoc` in any build step, no `rand`), the vendored tree is upstream plus exactly the listed patches,
//! the generated code equals its regeneration, and no audited feature profile resolves the protobuf codec.
//!
//! Evidence kind: production test.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn tree() -> PathBuf {
    root().join("third_party/raft-rs")
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Every file of the vendored tree, as a path relative to it with `/`.
fn tree_files() -> Vec<String> {
    fn walk(dir: &Path, base: &Path, out: &mut Vec<String>) {
        for entry in fs::read_dir(dir).expect("read dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                assert_ne!(
                    path.file_name().and_then(|n| n.to_str()),
                    Some("target"),
                    "a build directory in the tree"
                );
                walk(&path, base, out);
            } else {
                let rel = path.strip_prefix(base).expect("under base");
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    let mut out = Vec::new();
    walk(&tree(), &tree(), &mut out);
    out.sort();
    out
}

/// The files the hash lists do not cover: the lists themselves and the patch document.
const META: [&str; 4] = ["UPSTREAM", "UPSTREAM.sha256", "TREE.sha256", "PATCHES.md"];

fn hash_list(name: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in read(&tree().join(name))
        .lines()
        .filter(|l| !l.trim().is_empty())
    {
        let (hash, path) = line
            .split_once("  ")
            .unwrap_or_else(|| panic!("bad line in {name}: {line}"));
        assert_eq!(hash.len(), 64, "{name}: {line}");
        assert!(
            map.insert(path.to_owned(), hash.to_owned()).is_none(),
            "{name}: duplicate {path}"
        );
    }
    map
}

/// `(path, tests)` of the bullets under one `## ` heading of `PATCHES.md`.
fn patch_section(heading: &str) -> Vec<(String, Vec<String>)> {
    let text = read(&tree().join("PATCHES.md"));
    let mut entries: Vec<(String, Vec<String>)> = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        if let Some(h) = line.strip_prefix("## ") {
            inside = h.trim() == heading;
            continue;
        }
        if !inside {
            continue;
        }
        if let Some(rest) = line.strip_prefix("- `") {
            let path = rest.split('`').next().expect("path").to_owned();
            entries.push((path, Vec::new()));
        }
        if let Some(last) = entries.last_mut() {
            for token in line.split('`').skip(1).step_by(2) {
                if token.starts_with("crates/") && token.contains("::") {
                    last.1.push(token.to_owned());
                }
            }
        }
    }
    entries
}

fn lock_names(lock: &Path) -> BTreeSet<String> {
    read(lock)
        .lines()
        .filter_map(|l| l.strip_prefix("name = \""))
        .map(|l| l.trim_end_matches('"').to_owned())
        .collect()
}

// obligation: I-rep-3
#[test]
fn the_product_lock_has_no_protobuf_no_prost_build_no_rand_and_no_protoc_crate() {
    let product = lock_names(&root().join("Cargo.lock"));
    let lab = lock_names(&tree().join("Cargo.lock"));
    let regen = lock_names(&tree().join("regen/Cargo.lock"));
    for forbidden in [
        "protobuf",
        "protobuf-build",
        "protobuf-src",
        "protobuf-codegen",
        "prost-build",
        "prost-types",
        "rand",
    ] {
        assert!(
            !product.contains(forbidden),
            "the product Cargo.lock has {forbidden}"
        );
    }
    for forbidden in [
        "protobuf",
        "protobuf-build",
        "protobuf-src",
        "protobuf-codegen",
        "prost-build",
        "prost-types",
    ] {
        assert!(
            !lab.contains(forbidden),
            "the lab lock (raft, proto, harness, datadriven) has {forbidden}"
        );
    }
    // The product graph has the two path crates and the one prost.
    for needed in ["raft", "raft-proto", "prost", "sp-replica"] {
        assert!(product.contains(needed), "{needed} is in the product lock");
    }
    // Only the regeneration tool's own lock has the generator, and nothing else locks it.
    assert!(regen.contains("protobuf-build") && regen.contains("prost-build"));
    assert!(
        !regen.contains("protobuf"),
        "the generator runs prost: even it locks no `protobuf`"
    );
}

// obligation: I-rep-3
#[test]
fn no_build_script_and_no_protoc_reach_any_build_of_the_vendored_crates() {
    for file in tree_files() {
        let name = file.rsplit('/').next().expect("name");
        assert_ne!(name, "build.rs", "{file}: a build script");
    }
    assert!(!root().join("crates/sp-replica/build.rs").exists());
    for member in ["raft", "proto", "harness", "datadriven"] {
        let manifest = read(&tree().join(member).join("Cargo.toml"));
        let code: String = manifest
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        for forbidden in [
            "build =",
            "[build-dependencies]",
            "protobuf",
            "protoc",
            "protobuf-build",
            "protobuf-codec",
        ] {
            assert!(
                !code.contains(forbidden),
                "{member}/Cargo.toml mentions {forbidden}"
            );
        }
    }
    // The regeneration tool is a binary with no build script of its own.
    let regen = read(&tree().join("regen/Cargo.toml"));
    assert!(
        !regen.contains("[build-dependencies]") && !regen.lines().any(|l| l.starts_with("build ="))
    );
    // No CI workflow installs or runs `protoc`.
    for entry in fs::read_dir(root().join(".github/workflows")).expect("workflows") {
        let path = entry.expect("entry").path();
        let text = read(&path).to_ascii_lowercase();
        assert!(
            !text.contains("protoc") && !text.contains("protobuf-compiler"),
            "{} installs protoc",
            path.display()
        );
    }
    // The checked-in module includes generated code, not `OUT_DIR`.
    let lib = read(&tree().join("proto/src/lib.rs"));
    assert!(lib.contains("generated/mod.rs") && !lib.contains("OUT_DIR"));
}

// obligation: I-rep-3, O112-1
#[test]
fn the_vendored_tree_equals_upstream_plus_the_listed_patches() {
    let upstream = hash_list("UPSTREAM.sha256");
    let changed = patch_section("Changed files");
    let added = patch_section("Added files");
    let removed = patch_section("Removed files");
    let names =
        |v: &[(String, Vec<String>)]| v.iter().map(|e| e.0.clone()).collect::<BTreeSet<_>>();
    let (changed_set, added_set, removed_set) = (names(&changed), names(&added), names(&removed));
    assert!(
        changed.len() == changed_set.len() && added.len() == added_set.len(),
        "a file is listed twice"
    );

    let on_disk: BTreeSet<String> = tree_files()
        .into_iter()
        .filter(|f| !META.contains(&f.as_str()))
        .collect();
    for file in &on_disk {
        let hash = sha256_hex(&fs::read(tree().join(file)).expect("read"));
        match upstream.get(file) {
            Some(up) if *up == hash => {
                assert!(
                    !changed_set.contains(file) && !added_set.contains(file),
                    "{file} is upstream's byte for byte but PATCHES.md lists it"
                );
            }
            Some(_) => assert!(
                changed_set.contains(file),
                "{file} differs from upstream and PATCHES.md does not list it"
            ),
            None => assert!(
                added_set.contains(file),
                "{file} is not upstream's and PATCHES.md does not list it as added"
            ),
        }
    }
    for file in &changed_set {
        assert!(
            upstream.contains_key(file) && on_disk.contains(file),
            "{file} listed as changed is not an upstream file here"
        );
    }
    for file in &added_set {
        assert!(
            !upstream.contains_key(file) && on_disk.contains(file),
            "{file} listed as added is missing or upstream's"
        );
    }
    for file in upstream.keys() {
        if !on_disk.contains(file) {
            assert!(
                removed_set.contains(file),
                "{file} is upstream's and is gone without a PATCHES.md entry"
            );
        }
    }
    for file in &removed_set {
        assert!(
            upstream.contains_key(file) && !on_disk.contains(file),
            "{file} listed as removed is still here"
        );
    }

    // Every entry names a test that exists.
    for (path, tests) in changed.iter().chain(&added).chain(&removed) {
        assert!(!tests.is_empty(), "{path} names no test");
        for test in tests {
            let (file, name) = test.split_once("::").expect("file::name");
            let text = read(&root().join(file));
            assert!(
                text.contains(&format!("fn {name}(")),
                "{path}: {test} does not exist"
            );
        }
    }
    let unpatched = read(&tree().join("UPSTREAM"));
    assert!(unpatched.contains("9f7274caaed6a9c6e85fe3637eaadca43a81b8b0"));
    assert!(unpatched.contains("2026-11-26"));
    let patches = read(&tree().join("PATCHES.md"));
    assert!(patches.contains("## P1") && patches.contains("## P2"));
}

// obligation: I-rep-3
#[test]
fn the_tree_hash_list_matches_the_tree() {
    let listed = hash_list("TREE.sha256");
    let on_disk: BTreeSet<String> = tree_files()
        .into_iter()
        .filter(|f| !META.contains(&f.as_str()))
        .collect();
    assert_eq!(
        listed.keys().cloned().collect::<BTreeSet<_>>(),
        on_disk,
        "TREE.sha256 lists the files of the tree"
    );
    for (file, hash) in &listed {
        assert_eq!(
            &sha256_hex(&fs::read(tree().join(file)).expect("read")),
            hash,
            "{file} changed after the audit"
        );
    }
}

// obligation: I-rep-3
#[test]
fn the_regeneration_pins_are_recorded_and_the_lab_evidence_describes_this_tree() {
    // This test regenerates nothing: regeneration needs the pinned `protoc` and a registry, so it is the lab gate
    // `cargo xtask raft regen-check --protoc <binary>` (xtask/src/raft.rs), which fails without a protoc and is never
    // skipped. What runs here is the pins and the record of that gate's last passing run.
    let check = read(&tree().join("regen/check.sh"));
    assert!(check.contains("libprotoc 36.2"), "the script pins protoc");
    let regen = read(&tree().join("regen/Cargo.toml"));
    assert!(regen.contains("\"=0.15.1\""), "the generator is pinned");
    let toolchain = read(&root().join("docs/support/rust-toolchain.md"));
    assert!(
        toolchain.contains("121f6c7afe1d4d0e3ea6aab9432038599250134cbf4474cb1167d2c7decd4278"),
        "the protoc archive and its sha256 are recorded"
    );
    assert!(toolchain.contains("protoc-36.2-linux-x86_64.zip"));

    // The record the gate wrote on the lab VM, bound to the checked-in tree: a record of another tree (the generated
    // code or the tree hash list changed since) is stale and fails here until the gate is run again.
    let record_path = root().join("qualification/evidence/phase2/raft-regen-check.json");
    let record = read(&record_path);
    assert!(record.contains("\"verdict\": \"PASS\""), "{record}");
    assert!(
        record.contains("\"protoc\": \"libprotoc 36.2\""),
        "{record}"
    );
    let tree_hash = sha256_hex(&fs::read(tree().join("TREE.sha256")).expect("TREE.sha256"));
    assert!(
        record.contains(&format!("\"tree_sha256\": \"{tree_hash}\"")),
        "the regeneration evidence is of another tree: rerun `cargo xtask raft regen-check` on the lab VM"
    );
    for file in ["eraftpb.rs", "wrapper_eraftpb.rs", "mod.rs"] {
        let bytes = fs::read(tree().join("proto/src/generated").join(file)).expect("generated");
        assert!(
            record.contains(&format!("\"{file}\": \"{}\"", sha256_hex(&bytes))),
            "the regeneration evidence does not describe {file}: rerun `cargo xtask raft regen-check`"
        );
    }
}

// obligation: I-rep-3
#[test]
fn no_audited_profile_resolves_the_protobuf_codec() {
    // Harness and dev profiles of the vendored crates: no manifest offers the codec, so no feature set can enable it.
    for member in ["raft", "proto", "harness", "datadriven"] {
        let manifest = read(&tree().join(member).join("Cargo.toml"));
        let code: String = manifest
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !code.contains("protobuf-codec"),
            "{member} offers protobuf-codec"
        );
    }
    // The adapter profile, resolved by cargo for the repository workspace: every edge kind, no `protobuf` package.
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let tree_out = |args: &[&str]| {
        Command::new(&cargo)
            .current_dir(root())
            .args(["tree", "--locked", "--offline"])
            .args(args)
            .output()
            .expect("cargo tree")
    };
    let inverse = tree_out(&[
        "-p",
        "sp-replica",
        "-e",
        "normal,build,dev",
        "-i",
        "protobuf",
    ]);
    assert!(
        !inverse.status.success(),
        "a package named protobuf is in the graph"
    );
    assert!(
        String::from_utf8_lossy(&inverse.stderr).contains("did not match any packages"),
        "{}",
        String::from_utf8_lossy(&inverse.stderr)
    );
    // The features cargo enables on `raft-proto` in the adapter's graph: the inverted tree shows them (the forward tree
    // of a root package never does).
    let features = tree_out(&["-p", "sp-replica", "-e", "features", "-i", "raft-proto"]);
    let text = String::from_utf8_lossy(&features.stdout);
    assert!(
        features.status.success(),
        "{}",
        String::from_utf8_lossy(&features.stderr)
    );
    assert!(
        text.contains("raft-proto feature \"prost-codec\"") && !text.contains("protobuf-codec"),
        "{text}"
    );
    let raft = tree_out(&["-p", "sp-replica", "-e", "features"]);
    let raft_text = String::from_utf8_lossy(&raft.stdout);
    assert!(
        !raft_text.contains("default-logger"),
        "the adapter does not enable the default logger: {raft_text}"
    );
    assert!(!raft_text.contains("protobuf"), "{raft_text}");
}

/// The `file.rs::name` citations of a table cell: every backticked token of that shape.
fn cited(cell: &str) -> Vec<(String, String)> {
    cell.split('`')
        .skip(1)
        .step_by(2)
        .filter_map(|token| token.split_once("::"))
        .filter(|(file, _)| file.ends_with(".rs") && !file.contains('/'))
        .map(|(file, name)| (file.to_owned(), name.to_owned()))
        .collect()
}

// obligation: I-rep-3, O112-1
#[test]
fn the_decision_follows_from_the_criteria_and_every_cited_test_exists() {
    let doc = read(&root().join("docs/support/raft-audit.md"));
    let decision = doc
        .split("## Decision")
        .nth(1)
        .and_then(|rest| rest.lines().find(|l| !l.trim().is_empty()))
        .expect("a Decision section with a verdict line");

    let mut ids = Vec::new();
    let mut failed = Vec::new();
    for line in doc.lines().filter(|l| l.starts_with("| G")) {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        assert!(cells.len() >= 6 && !cells[4].is_empty(), "{line}");
        ids.push(cells[1].to_owned());
        assert!(
            cells[3].starts_with("pass") || cells[3].starts_with("fail"),
            "{line}"
        );
        if cells[3].starts_with("fail") {
            failed.push(cells[1].to_owned());
        }
        // Every test the evidence cell cites exists in the named test file.
        for (file, name) in cited(cells[4]) {
            let path = root().join("crates/sp-replica/tests").join(&file);
            assert!(path.is_file(), "{} cites a missing file {file}", cells[1]);
            assert!(
                read(&path).contains(&format!("fn {name}(")),
                "{} cites {file}::{name}, which does not exist",
                cells[1]
            );
        }
    }
    let want: Vec<String> = (1..=12).map(|n| format!("G{n}")).collect();
    assert_eq!(ids, want, "every go/no-go criterion has exactly one row");

    // The verdict is the one the criteria give: GO only when every criterion passes, NO-GO as soon as one fails.
    if failed.is_empty() {
        assert!(
            decision.starts_with("**GO"),
            "all criteria pass: {decision}"
        );
    } else {
        assert!(
            decision.starts_with("**NO-GO"),
            "{failed:?} fail: {decision}"
        );
    }
}
