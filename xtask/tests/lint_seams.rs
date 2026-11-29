//! Black-box tests of `cargo xtask lint-seams`: each test builds a small repository tree in a temporary directory and
//! runs the built `xtask` binary on it with `--root`.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

struct Tree {
    dir: PathBuf,
}

impl Tree {
    /// A repository whose core crate `sp-sim` has the given `src/lib.rs`.
    fn new(name: &str, lib: &str) -> Tree {
        let dir = std::env::temp_dir().join(format!("xtask-seams-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let tree = Tree { dir };
        tree.write("crates/sp-sim/src/lib.rs", lib);
        tree
    }

    fn write(&self, rel: &str, text: &str) {
        let path = self.dir.join(rel);
        fs::create_dir_all(path.parent().expect("parent")).expect("create dir");
        fs::write(path, text).expect("write file");
    }

    fn lint(&self) -> (bool, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_xtask"))
            .arg("lint-seams")
            .arg("--root")
            .arg(&self.dir)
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

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn assert_fails(result: (bool, String), needle: &str) {
    let (ok, text) = result;
    assert!(
        !ok,
        "expected a failure mentioning `{needle}`, got success: {text}"
    );
    assert!(text.contains(needle), "expected `{needle}` in: {text}");
}

fn assert_passes(result: (bool, String)) {
    let (ok, text) = result;
    assert!(ok, "expected success, got: {text}");
}

// obligation: I-lint-1
#[test]
fn a_core_that_touches_no_ambient_source_passes() {
    let tree = Tree::new(
        "clean",
        "use core::time::Duration;\n\npub fn wait() -> Duration {\n    Duration::from_millis(1)\n}\n",
    );
    assert_passes(tree.lint());
}

// obligation: I-lint-1
#[test]
fn each_forbidden_seam_in_a_core_fails_with_file_and_line() {
    for (name, code, needle) in [
        (
            "time",
            "pub fn t() { let _ = std::time::Instant::now(); }\n",
            "crates/sp-sim/src/lib.rs:1: std::time",
        ),
        (
            "fs",
            "\npub fn f() { let _ = std::fs::read(\"x\"); }\n",
            "crates/sp-sim/src/lib.rs:2: std::fs",
        ),
        (
            "net",
            "use std::net::TcpStream;\n",
            "crates/sp-sim/src/lib.rs:1: std::net",
        ),
        (
            "rng",
            "pub fn r() { let _ = rand::thread_rng(); }\n",
            "crates/sp-sim/src/lib.rs:1: rand::thread_rng",
        ),
        (
            "rooted",
            "pub fn t() { let _ = ::std::time::SystemTime::now(); }\n",
            "crates/sp-sim/src/lib.rs:1: std::time",
        ),
        (
            "spaced",
            "pub fn t() { let _ = std :: fs :: read(\"x\"); }\n",
            "crates/sp-sim/src/lib.rs:1: std::fs",
        ),
    ] {
        let tree = Tree::new(&format!("forbidden-{name}"), code);
        assert_fails(tree.lint(), needle);
    }
}

// obligation: I-lint-1
#[test]
fn a_grouped_import_cannot_hide_a_seam() {
    for (name, code, needle) in [
        ("fs", "use std::{io, fs};\n", "std::fs"),
        (
            "time",
            "use std::{\n    collections::BTreeMap,\n    time::Duration,\n};\n",
            "std::time",
        ),
        (
            "nested",
            "use std::{io::{self, Read}, net::{IpAddr}};\n",
            "std::net",
        ),
        ("rand", "use rand::{thread_rng, Rng};\n", "thread_rng"),
        ("aliased", "use std::fs as disk;\n", "std::fs"),
    ] {
        let tree = Tree::new(&format!("grouped-{name}"), code);
        assert_fails(tree.lint(), needle);
    }
    // An import group of other std modules is fine.
    let tree = Tree::new("grouped-ok", "use std::{collections::BTreeMap, fmt, io};\n");
    assert_passes(tree.lint());
}

// obligation: I-lint-1
#[test]
fn a_mention_in_a_comment_a_string_or_a_raw_string_is_not_a_use() {
    let tree = Tree::new(
        "mentions",
        concat!(
            "//! The simulator never calls std::time or std::fs.\n",
            "/// Not rand::thread_rng either.\n",
            "pub fn a() {}\n",
            "/* std::net\n   /* nested std::fs */ std::time */\n",
            "pub fn b() -> &'static str { \"std::time::Instant\" }\n",
            "pub fn c() -> &'static str { r#\"std::fs \"quoted\" rand::thread_rng\"# }\n",
            "pub fn d() -> char { '\"' }\n",
            "pub fn e() -> &'static str { \"escaped \\\" std::net\" }\n",
            "pub fn f() -> &'static str { b\"std::fs\" as &[u8] ; \"x\" }\n",
        ),
    );
    assert_passes(tree.lint());
}

// obligation: I-lint-1
#[test]
fn a_use_after_a_literal_or_a_comment_on_the_same_line_is_still_found() {
    let tree = Tree::new(
        "after-literal",
        "pub fn a() -> &'static str { \"x\" } /* c */ pub fn b() { std::fs::remove_file(\"y\"); }\n",
    );
    assert_fails(tree.lint(), "crates/sp-sim/src/lib.rs:1: std::fs");
}

// obligation: I-lint-1
#[test]
fn every_source_file_of_a_core_is_scanned_but_not_its_tests_or_other_crates() {
    let tree = Tree::new("scope", "pub mod sub;\n");
    tree.write("crates/sp-sim/src/sub/mod.rs", "// fine\npub fn x() {}\n");
    // A test target and a crate that is not a core may touch the ambient world.
    tree.write(
        "crates/sp-sim/tests/t.rs",
        "#[test]\nfn t() { let _ = std::fs::read(\"x\"); }\n",
    );
    tree.write(
        "crates/sp-store/src/lib.rs",
        "pub fn s() { let _ = std::fs::read(\"x\"); let _ = std::time::Instant::now(); }\n",
    );
    assert_passes(tree.lint());
    // A nested module file of the core is part of its simulated paths.
    tree.write(
        "crates/sp-sim/src/sub/mod.rs",
        "pub fn x() { let _ = std::net::TcpListener::bind(\"0:0\"); }\n",
    );
    assert_fails(tree.lint(), "crates/sp-sim/src/sub/mod.rs:1: std::net");
}

// obligation: I-lint-1
#[test]
fn a_listed_core_without_a_source_directory_is_an_error() {
    let tree = Tree::new("missing", "");
    tree.write("crates/sp-sim/src/lib.rs", "");
    fs::remove_dir_all(tree.dir.join("crates/sp-sim")).expect("remove");
    assert_fails(
        tree.lint(),
        "core crate sp-sim has no source directory crates/sp-sim/src",
    );
}
