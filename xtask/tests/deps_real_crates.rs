//! `cargo xtask deps check` on the real `sp-auth` crate (Task 1.2): the unit tests of `xtask/src/deps.rs` run on
//! recorded `cargo tree` output; these run the built `xtask` binary, which runs the real `cargo tree`, on a copy of the
//! repository's workspace manifests, lockfile, ledger and the real `sp-auth`, `sp-model` and `sp-sim` crates, plus a
//! probe crate that depends on `sp-auth` the way a consumer would.
//!
//! The copy resolves offline against the vendored sources of the repository (a symbolic link), like every build.
#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn real_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn copy_tree(from: &Path, to: &Path) {
    fs::create_dir_all(to).expect("create dir");
    for entry in fs::read_dir(from).expect("read dir") {
        let entry = entry.expect("entry");
        let name = entry.file_name();
        if name == "target" {
            continue;
        }
        let target = to.join(&name);
        if entry.file_type().expect("file type").is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).expect("copy file");
        }
    }
}

struct Repo {
    dir: PathBuf,
}

impl Repo {
    /// The workspace of the repository with the real `sp-auth` and, when `probe` is given, the manifest of a crate
    /// `sp-probe` (an empty library) that is a member of it.
    fn new(name: &str, probe: Option<&str>) -> Repo {
        let dir =
            std::env::temp_dir().join(format!("xtask-deps-real-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let repo = Repo { dir };
        let root = real_root();
        for file in [
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            ".cargo/config.toml",
            "docs/support/rust-dependencies.md",
            "xtask/Cargo.toml",
        ] {
            repo.write_bytes(
                file,
                &fs::read(root.join(file)).expect("read a repository file"),
            );
        }
        repo.write("xtask/src/main.rs", "fn main() {}\n");
        for entry in fs::read_dir(root.join("crates")).expect("read crates/") {
            let entry = entry.expect("crates entry");
            if entry.file_type().expect("crates entry type").is_dir()
                && entry.path().join("Cargo.toml").is_file()
            {
                copy_tree(
                    &entry.path(),
                    &repo.dir.join("crates").join(entry.file_name()),
                );
            }
        }
        // the path crates of the vendored raft-rs (`sp-replica` depends on them)
        for krate in ["raft", "proto"] {
            copy_tree(
                &root.join("third_party/raft-rs").join(krate),
                &repo.dir.join("third_party/raft-rs").join(krate),
            );
        }
        std::os::unix::fs::symlink(root.join("vendor-rust"), repo.dir.join("vendor-rust"))
            .expect("link the vendored sources");
        if let Some(manifest) = probe {
            repo.write("crates/sp-probe/Cargo.toml", manifest);
            repo.write("crates/sp-probe/src/lib.rs", "// a consumer of sp-auth\n");
            // the lockfile learns the probe (resolved offline, from the vendored sources)
            let out = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
                .args(["metadata", "--offline", "--format-version", "1"])
                .current_dir(&repo.dir)
                .output()
                .expect("run cargo metadata");
            assert!(
                out.status.success(),
                "cargo metadata failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        repo
    }

    fn write(&self, rel: &str, text: &str) {
        self.write_bytes(rel, text.as_bytes());
    }

    fn write_bytes(&self, rel: &str, bytes: &[u8]) {
        let path = self.dir.join(rel);
        fs::create_dir_all(path.parent().expect("parent")).expect("create dir");
        fs::write(path, bytes).expect("write file");
    }

    fn deps_check(&self) -> (bool, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_xtask"))
            .args(["deps", "check"])
            .current_dir(&self.dir)
            .output()
            .expect("run xtask");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.success(), text)
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

const PROBE_HEAD: &str = "[package]\nname = \"sp-probe\"\nversion = \"0.0.0\"\nedition.workspace = true\nlicense.workspace = true\npublish.workspace = true\n\n[lints]\nworkspace = true\n\n";

// obligation: O109-10
#[test]
fn the_real_sp_auth_with_its_own_dev_edge_passes_deps_check() {
    // `sp-auth` enables its own `testing` feature through a dev-dependency on itself; that is no release edge.
    let repo = Repo::new("clean", None);
    let (ok, text) = repo.deps_check();
    assert!(ok, "deps check failed on the real sp-auth: {text}");
    assert!(text.starts_with("ok "), "{text}");
}

// obligation: O109-10
#[test]
fn a_consumer_that_enables_sp_auth_testing_only_as_a_dev_dependency_passes() {
    let manifest = format!(
        "{PROBE_HEAD}[dependencies]\nsp-auth = {{ path = \"../sp-auth\" }}\n\n[dev-dependencies]\nsp-auth = {{ path = \"../sp-auth\", features = [\"testing\"] }}\n"
    );
    let repo = Repo::new("dev-edge", Some(&manifest));
    let (ok, text) = repo.deps_check();
    assert!(ok, "a dev-dependency edge must pass: {text}");
}

// obligation: O109-10
#[test]
fn a_consumer_that_enables_sp_auth_testing_as_a_normal_dependency_fails() {
    let manifest = format!(
        "{PROBE_HEAD}[dependencies]\nsp-auth = {{ path = \"../sp-auth\", features = [\"testing\"] }}\n"
    );
    let repo = Repo::new("normal-edge", Some(&manifest));
    let (ok, text) = repo.deps_check();
    assert!(!ok, "a normal edge enabling testing must fail: {text}");
    assert!(text.contains("sp-auth feature \"testing\""), "{text}");
}

// obligation: O109-10
#[test]
fn a_consumer_whose_default_feature_forwards_sp_auth_testing_fails() {
    let manifest = format!(
        "{PROBE_HEAD}[features]\ndefault = [\"sp-auth/testing\"]\n\n[dependencies]\nsp-auth = {{ path = \"../sp-auth\" }}\n"
    );
    let repo = Repo::new("default-forward", Some(&manifest));
    let (ok, text) = repo.deps_check();
    assert!(
        !ok,
        "a default feature forwarding testing must fail: {text}"
    );
    assert!(text.contains("sp-auth feature \"testing\""), "{text}");
    assert!(text.contains("sp-probe"), "the enabler is named: {text}");
}

#[test]
fn pkg2_third_party_path_crate_must_have_ledger_row_and_verified_license() {
    // An unapproved path crate under third_party/ must not silently bypass deps check.
    let manifest = format!(
        "{PROBE_HEAD}[dependencies]\next-unlisted = {{ path = \"../../third_party/ext-unlisted\" }}\n"
    );
    let repo = Repo::new("third-party-unlisted", None);
    repo.write(
        "third_party/ext-unlisted/Cargo.toml",
        "[package]\nname = \"ext-unlisted\"\nversion = \"0.1.0\"\nedition = \"2024\"\nlicense = \"MIT\"\n",
    );
    repo.write("third_party/ext-unlisted/src/lib.rs", "");
    repo.write("crates/sp-probe/Cargo.toml", &manifest);
    repo.write("crates/sp-probe/src/lib.rs", "");
    let out = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .args(["metadata", "--offline", "--format-version", "1"])
        .current_dir(&repo.dir)
        .output()
        .expect("run cargo metadata");
    assert!(
        out.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (ok, text) = repo.deps_check();
    assert!(
        !ok,
        "an unlisted third_party path crate must fail deps check: {text}"
    );
    assert!(
        text.contains("ext-unlisted 0.1.0"),
        "expected missing ledger row for ext-unlisted 0.1.0: {text}"
    );

    // Adding a locked row with the WRONG license must still fail license verification.
    let ledger = fs::read_to_string(repo.dir.join("docs/support/rust-dependencies.md")).unwrap();
    let with_wrong_license = ledger.replace(
        "| `thiserror-impl` | 1.0.69 | MIT OR Apache-2.0 | locked | `#[derive(Error)]` of `thiserror` (proc macro) | owner decision D112, Task 2.1 |",
        "| `thiserror-impl` | 1.0.69 | MIT OR Apache-2.0 | locked | `#[derive(Error)]` of `thiserror` (proc macro) | owner decision D112, Task 2.1 |\n| `ext-unlisted` | 0.1.0 | Apache-2.0 | locked | test path crate | test approver |",
    );
    repo.write("docs/support/rust-dependencies.md", &with_wrong_license);
    let (ok, text) = repo.deps_check();
    assert!(
        !ok,
        "a third_party path crate with mismatched license must fail deps check: {text}"
    );
    assert!(
        text.contains("ext-unlisted 0.1.0") && text.contains("MIT"),
        "expected license mismatch for ext-unlisted 0.1.0: {text}"
    );
}

#[test]
fn pkg2_review_path_crate_outside_third_party_cannot_bypass_deps_check() {
    let manifest =
        format!("{PROBE_HEAD}[dependencies]\nsneaky-ext = {{ path = \"../../ext/sneaky-ext\" }}\n");
    let repo = Repo::new("outside-third-party", None);
    repo.write(
        "ext/sneaky-ext/Cargo.toml",
        "[package]\nname = \"sneaky-ext\"\nversion = \"0.1.0\"\nedition = \"2024\"\nlicense = \"MIT\"\n",
    );
    repo.write("ext/sneaky-ext/src/lib.rs", "");
    repo.write("crates/sp-probe/Cargo.toml", &manifest);
    repo.write("crates/sp-probe/src/lib.rs", "");
    let out = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .args(["metadata", "--offline", "--format-version", "1"])
        .current_dir(&repo.dir)
        .output()
        .expect("run cargo metadata");
    assert!(
        out.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (ok, text) = repo.deps_check();
    assert!(
        !ok,
        "a non-workspace path crate outside third_party/ must fail deps check: {text}"
    );
    assert!(
        text.contains("sneaky-ext 0.1.0"),
        "expected missing ledger row for sneaky-ext 0.1.0: {text}"
    );
}
