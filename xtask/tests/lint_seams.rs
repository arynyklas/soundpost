//! Black-box tests of `cargo xtask lint-seams`: each test builds a small repository tree in a temporary directory and
//! runs the built `xtask` binary on it with `--root`.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

struct Tree {
    dir: PathBuf,
}

impl Tree {
    /// A repository whose core crate `sp-sim` has the given `src/lib.rs` (and whose other cores, `sp-model`,
    /// `sp-auth` and `sp-storage`, are clean).
    fn new(name: &str, lib: &str) -> Tree {
        let dir = std::env::temp_dir().join(format!("xtask-seams-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let tree = Tree { dir };
        tree.write("crates/sp-sim/src/lib.rs", lib);
        tree.write("crates/sp-model/src/lib.rs", "pub fn model() {}\n");
        tree.write("crates/sp-auth/src/lib.rs", "pub fn auth() {}\n");
        tree.write("crates/sp-storage/src/lib.rs", "pub fn storage() {}\n");
        tree.write("crates/sp-replica/src/lib.rs", "pub fn replica() {}\n");
        tree.write("crates/sp-control/src/lib.rs", "pub fn control() {}\n");
        tree.write("crates/sp-gofmt/src/lib.rs", "pub fn gofmt() {}\n");
        tree.write("crates/sp-goregex/src/lib.rs", "pub fn goregex() {}\n");
        tree.write(
            "crates/sp-gotemplate/src/lib.rs",
            "pub fn gotemplate() {}\n",
        );
        tree.write("crates/sp-gojson/src/lib.rs", "pub fn gojson() {}\n");
        tree.write("crates/sp-query/src/lib.rs", "pub fn query() {}\n");
        tree.write("crates/sp-rules/src/lib.rs", "pub fn rules() {}\n");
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

// obligation: I-lint-1
#[test]
fn an_alias_or_a_glob_of_std_cannot_hide_a_seam() {
    for (name, code, needle) in [
        (
            "use-alias",
            "use std as ambient;\npub fn f() { let _ = ambient::fs::read(\"x\"); }\n",
            "crates/sp-sim/src/lib.rs:1: alias of std",
        ),
        (
            "extern-alias",
            "extern crate std as ambient;\n",
            "crates/sp-sim/src/lib.rs:1: alias of std",
        ),
        (
            "glob",
            "use std::*;\npub fn f() { let _ = fs::read(\"x\"); }\n",
            "crates/sp-sim/src/lib.rs:1: glob import of std",
        ),
        (
            "glob-group",
            "use std::{collections::BTreeMap, *};\n",
            "crates/sp-sim/src/lib.rs:1: glob import of std",
        ),
    ] {
        let tree = Tree::new(&format!("alias-{name}"), code);
        assert_fails(tree.lint(), needle);
    }
    // Importing std modules that are not seams, by name or through a group, is fine.
    let tree = Tree::new(
        "alias-ok",
        "use std::{fmt, collections::*};\nuse core as c;\n",
    );
    assert_passes(tree.lint());
}

// obligation: I-lint-1
#[test]
fn threads_and_processes_are_ambient_too() {
    for (name, code, needle) in [
        (
            "thread",
            "pub fn f() { std::thread::spawn(|| ()); }\n",
            "crates/sp-sim/src/lib.rs:1: std::thread",
        ),
        (
            "process",
            "use std::process::Command;\n",
            "crates/sp-sim/src/lib.rs:1: std::process",
        ),
    ] {
        let tree = Tree::new(&format!("ambient-{name}"), code);
        assert_fails(tree.lint(), needle);
    }
}

// obligation: I-lint-1
#[test]
fn sources_from_outside_the_scanned_tree_are_rejected_not_skipped() {
    for (name, code, needle) in [
        (
            "path-attribute",
            "#[path = \"../../elsewhere.rs\"]\nmod elsewhere;\n",
            "crates/sp-sim/src/lib.rs:1: #[path]",
        ),
        (
            "include",
            "pub const X: &str = include_str!(\"../../x.txt\");\n",
            "crates/sp-sim/src/lib.rs:1: include_str!",
        ),
        (
            "include-code",
            "include!(concat!(env!(\"OUT_DIR\"), \"/gen.rs\"));\n",
            "crates/sp-sim/src/lib.rs:1: include!",
        ),
    ] {
        let tree = Tree::new(&format!("outside-{name}"), code);
        assert_fails(tree.lint(), needle);
    }

    // A build script generates code the scan cannot see; a custom target path hides a source tree.
    let tree = Tree::new("outside-build", "");
    tree.write("crates/sp-sim/build.rs", "fn main() {}\n");
    assert_fails(tree.lint(), "crates/sp-sim has a build script");

    let tree = Tree::new("outside-target", "");
    tree.write(
        "crates/sp-sim/Cargo.toml",
        "[package]\nname = \"sp-sim\"\n\n[lib]\npath = \"other/lib.rs\"\n",
    );
    assert_fails(
        tree.lint(),
        "crates/sp-sim/Cargo.toml: a target with a custom path",
    );
    // A dependency on a path is not a target path.
    let tree = Tree::new("outside-dependency", "");
    tree.write(
        "crates/sp-sim/Cargo.toml",
        "[package]\nname = \"sp-sim\"\n\n[dependencies]\nsp-model = { path = \"../sp-model\" }\n",
    );
    assert_passes(tree.lint());
}

// obligation: I-lint-1
#[cfg(unix)]
#[test]
fn a_symlink_below_a_core_is_rejected_not_followed() {
    let tree = Tree::new("symlink", "pub mod sub;\n");
    tree.write(
        "elsewhere/mod.rs",
        "pub fn x() { let _ = std::fs::read(\"x\"); }\n",
    );
    std::os::unix::fs::symlink(
        tree.dir.join("elsewhere"),
        tree.dir.join("crates/sp-sim/src/sub"),
    )
    .expect("symlink");
    assert_fails(tree.lint(), "crates/sp-sim/src/sub is a symbolic link");
}

// obligation: I-lint-1
#[test]
fn the_host_side_harness_file_is_the_one_exemption_and_a_named_one() {
    let tree = Tree::new("harness", "mod harness;\n");
    tree.write(
        "crates/sp-sim/src/harness.rs",
        "pub fn record() { let _ = std::fs::OpenOptions::new(); }\n",
    );
    assert_passes(tree.lint());
    // Any other file is still scanned.
    tree.write(
        "crates/sp-sim/src/other.rs",
        "pub fn record() { let _ = std::fs::OpenOptions::new(); }\n",
    );
    assert_fails(tree.lint(), "crates/sp-sim/src/other.rs:1: std::fs");
}

// obligation: I-lint-1
#[test]
fn a_conditional_path_attribute_is_rejected_like_a_plain_one() {
    for (name, code) in [
        (
            "outer",
            "#[cfg_attr(all(), path = \"../../outside.rs\")]\nmod outside;\n",
        ),
        (
            "inner-split",
            "#[cfg_attr(\n    not(any()),\n    path = \"x.rs\"\n)]\nmod outside;\n",
        ),
        (
            "nested",
            "#[cfg_attr(unix, cfg_attr(all(), path = \"x.rs\"))]\nmod outside;\n",
        ),
    ] {
        let tree = Tree::new(&format!("cfg-attr-{name}"), code);
        assert_fails(
            tree.lint(),
            "crates/sp-sim/src/lib.rs:1: #[cfg_attr(.. path ..)]",
        );
    }
    // A cfg_attr that sets something else is fine.
    let tree = Tree::new(
        "cfg-attr-ok",
        "#[cfg_attr(test, derive(Debug))]\npub struct S;\n",
    );
    assert_passes(tree.lint());
}

// obligation: I-lint-1
#[test]
fn a_custom_target_path_is_found_whatever_its_toml_spelling() {
    for (name, manifest) in [
        (
            "quoted-key",
            "[package]\nname = \"sp-sim\"\n\n[lib]\n\"path\" = \"other.rs\"\n",
        ),
        (
            "single-quoted",
            "[package]\nname = \"sp-sim\"\n\n[[bin]]\nname = \"b\"\n'path' = \"b.rs\"\n",
        ),
        (
            "spaced",
            "[package]\nname = \"sp-sim\"\n\n[ lib ]\npath=\"other.rs\"\n",
        ),
        (
            "quoted-table",
            "[package]\nname = \"sp-sim\"\n\n[\"lib\"]\npath = \"other.rs\"\n",
        ),
        (
            "inline",
            "lib = { path = \"other.rs\" }\n\n[package]\nname = \"sp-sim\"\n",
        ),
        (
            "dotted",
            "lib.path = \"other.rs\"\n\n[package]\nname = \"sp-sim\"\n",
        ),
        (
            "clean",
            "[package]\nname = \"sp-sim\"\n[lib]\nname = \"x\"\n[test]\n",
        ),
        (
            "bin-array",
            "[package]\nname = \"sp-sim\"\n\n[[bin]]\nname = \"a\"\npath = \"a.rs\"\n\n[[bin]]\nname = \"b\"\n",
        ),
        (
            "test-target",
            "[package]\nname = \"sp-sim\"\n\n[[test]]\nname = \"t\"\npath = \"../t.rs\"\n",
        ),
    ] {
        let tree = Tree::new(&format!("manifest-{name}"), "");
        tree.write("crates/sp-sim/Cargo.toml", manifest);
        if name == "clean" {
            // No path anywhere: this one is clean.
            assert_passes(tree.lint());
        } else {
            assert_fails(
                tree.lint(),
                "crates/sp-sim/Cargo.toml: a target with a custom path",
            );
        }
    }
    // A build script named in the manifest, in any spelling.
    let tree = Tree::new("manifest-build", "");
    tree.write(
        "crates/sp-sim/Cargo.toml",
        "[package]\nname = \"sp-sim\"\n\"build\" = \"gen.rs\"\n",
    );
    assert_fails(tree.lint(), "crates/sp-sim/Cargo.toml: a build script");
    // A manifest that does not parse cannot be checked, so it fails.
    let tree = Tree::new("manifest-broken", "");
    tree.write("crates/sp-sim/Cargo.toml", "[package\nname =\n");
    assert_fails(tree.lint(), "crates/sp-sim/Cargo.toml: cannot parse");
}

// obligation: I-lint-1
#[cfg(unix)]
#[test]
fn a_core_directory_or_its_src_root_that_is_a_symlink_is_rejected() {
    let tree = Tree::new("root-link", "");
    tree.write(
        "elsewhere/src/lib.rs",
        "pub fn x() { let _ = std::fs::read(\"x\"); }\n",
    );
    fs::remove_dir_all(tree.dir.join("crates/sp-sim")).expect("remove");
    std::os::unix::fs::symlink(tree.dir.join("elsewhere"), tree.dir.join("crates/sp-sim"))
        .expect("symlink");
    assert_fails(tree.lint(), "crates/sp-sim is a symbolic link");

    let tree = Tree::new("src-link", "");
    tree.write(
        "elsewhere/lib.rs",
        "pub fn x() { let _ = std::fs::read(\"x\"); }\n",
    );
    fs::remove_dir_all(tree.dir.join("crates/sp-sim/src")).expect("remove");
    std::os::unix::fs::symlink(
        tree.dir.join("elsewhere"),
        tree.dir.join("crates/sp-sim/src"),
    )
    .expect("symlink");
    assert_fails(tree.lint(), "crates/sp-sim/src is a symbolic link");
}

// obligation: I-lint-1
#[test]
fn a_raw_identifier_cannot_hide_a_seam() {
    for (name, code, needle) in [
        (
            "module",
            "pub fn f() { let _ = std::r#fs::read(\"x\"); }\n",
            "crates/sp-sim/src/lib.rs:1: std::fs",
        ),
        (
            "root",
            "pub fn f() { let _ = r#std::time::Instant::now(); }\n",
            "crates/sp-sim/src/lib.rs:1: std::time",
        ),
        (
            "grouped",
            "use std::{io, r#net::TcpStream};\n",
            "crates/sp-sim/src/lib.rs:1: std::net",
        ),
        (
            "alias",
            "use r#std as ambient;\n",
            "crates/sp-sim/src/lib.rs:1: alias of std",
        ),
        (
            "rng",
            "use rand::r#thread_rng;\n",
            "crates/sp-sim/src/lib.rs:1: rand::thread_rng",
        ),
    ] {
        let tree = Tree::new(&format!("raw-{name}"), code);
        assert_fails(tree.lint(), needle);
    }
    // A raw identifier that is not a seam is fine, and `r#"..."#` is still a raw string.
    let tree = Tree::new(
        "raw-ok",
        "pub fn r#match() {}\npub const S: &str = r#\"std::fs\"#;\n",
    );
    assert_passes(tree.lint());
}

// obligation: I-lint-1
#[test]
fn a_self_import_or_an_alias_inside_a_group_of_std_is_rejected() {
    for (name, code, needle) in [
        (
            "self-alias",
            "use std::{self as x};\n",
            "crates/sp-sim/src/lib.rs:1: alias of std",
        ),
        (
            "self-alias-later",
            "use std::{fmt, self as x};\n",
            "crates/sp-sim/src/lib.rs:1: alias of std",
        ),
        (
            "seam-alias",
            "use std::{fs as f, io};\n",
            "crates/sp-sim/src/lib.rs:1: std::fs",
        ),
        (
            "raw-self-alias",
            "use std::{r#self as x};\n",
            "crates/sp-sim/src/lib.rs:1: alias of std",
        ),
    ] {
        let tree = Tree::new(&format!("group-{name}"), code);
        assert_fails(tree.lint(), needle);
    }
    // Plain `self` and a renamed non-seam module are fine.
    let tree = Tree::new("group-ok", "use std::{self, io as stdio};\n");
    assert_passes(tree.lint());
}

// obligation: I-lint-1
#[test]
fn sp_auth_is_a_core_whose_scope_seam_does_no_io() {
    let tree = Tree::new("auth-core", "");
    assert_passes(tree.lint());
    for (name, code, needle) in [
        (
            "fs",
            "pub fn read() { let _ = std::fs::read(\"x\"); }\n",
            "crates/sp-auth/src/lib.rs:1: std::fs in core crate sp-auth",
        ),
        (
            "time",
            "pub fn now() { let _ = std::time::Instant::now(); }\n",
            "crates/sp-auth/src/lib.rs:1: std::time in core crate sp-auth",
        ),
    ] {
        let tree = Tree::new(&format!("auth-{name}"), "");
        tree.write("crates/sp-auth/src/lib.rs", code);
        assert_fails(tree.lint(), needle);
    }
}

#[test]
fn pkg2_rand_09_and_os_rng_and_getrandom_are_forbidden() {
    for (name, code, needle) in [
        (
            "rand-rng",
            "pub fn r() { let _ = rand::rng(); }\n",
            "crates/sp-sim/src/lib.rs:1: rand::rng",
        ),
        (
            "rand-random",
            "pub fn r() -> u64 { rand::random() }\n",
            "crates/sp-sim/src/lib.rs:1: rand::random",
        ),
        (
            "rand-grouped",
            "use rand::{Rng, rng};\n",
            "crates/sp-sim/src/lib.rs:1: rand::rng",
        ),
        (
            "rand-alias",
            "use rand as r;\n",
            "crates/sp-sim/src/lib.rs:1: alias of rand",
        ),
        (
            "rand-glob",
            "use rand::*;\n",
            "crates/sp-sim/src/lib.rs:1: glob import of rand",
        ),
        (
            "os-rng",
            "use rand_core::OsRng;\n",
            "crates/sp-sim/src/lib.rs:1: OsRng",
        ),
        (
            "getrandom",
            "pub fn f(b: &mut [u8]) { let _ = getrandom::fill(b); }\n",
            "crates/sp-sim/src/lib.rs:1: getrandom",
        ),
    ] {
        let tree = Tree::new(&format!("rand09-{name}"), code);
        assert_fails(tree.lint(), needle);
    }
}

#[test]
fn pkg2_sp_replica_is_scanned_as_a_core_crate() {
    let tree = Tree::new("replica-core", "");
    tree.write(
        "crates/sp-replica/src/lib.rs",
        "pub fn bad() { let _ = std::time::Instant::now(); }\n",
    );
    assert_fails(
        tree.lint(),
        "crates/sp-replica/src/lib.rs:1: std::time in core crate sp-replica",
    );
}

#[test]
fn pkg2_review_rand_prelude_rngs_seedable_and_grouped_rand_core_are_forbidden() {
    for (name, code, needle) in [
        (
            "rand-prelude-glob",
            "use rand::prelude::*;\n",
            "crates/sp-sim/src/lib.rs:1:",
        ),
        (
            "rand-prelude-alias",
            "use rand::prelude as p;\n",
            "crates/sp-sim/src/lib.rs:1:",
        ),
        (
            "rand-rngs-glob",
            "use rand::rngs::*;\n",
            "crates/sp-sim/src/lib.rs:1:",
        ),
        (
            "rand-sys-rng",
            "pub fn f() { let _ = rand::rngs::SysRng; }\n",
            "crates/sp-sim/src/lib.rs:1:",
        ),
        (
            "rand-core-grouped-glob",
            "use rand_core::{*};\n",
            "crates/sp-sim/src/lib.rs:1:",
        ),
        (
            "rand-core-grouped-alias",
            "use rand_core::{self as rc};\n",
            "crates/sp-sim/src/lib.rs:1:",
        ),
        (
            "from-os-rng",
            "pub fn f() { let _ = StdRng::from_os_rng(); }\n",
            "crates/sp-sim/src/lib.rs:1:",
        ),
        (
            "from-entropy",
            "pub fn f() { let _ = StdRng::from_entropy(); }\n",
            "crates/sp-sim/src/lib.rs:1:",
        ),
    ] {
        let tree = Tree::new(&format!("rand09-rev-{name}"), code);
        assert_fails(tree.lint(), needle);
    }
}

#[test]
fn raft_f12_forbids_bare_rawnode_raft_and_light_ready_outside_seam() {
    // Allowed inside `crates/sp-replica/src/seam.rs`.
    let ok_tree = Tree::new("f12-seam-ok", "");
    ok_tree.write(
        "crates/sp-replica/src/seam.rs",
        "pub fn ok() { let _ = RawNode::with_timeout_source; let _ = LightReady; }\n",
    );
    assert_passes(ok_tree.lint());

    // Forbidden everywhere else in core `src/` (including turbofish spellings and `LightReady`).
    for (name, code, needle) in [
        (
            "rawnode-new",
            "pub fn bad() { let _ = RawNode::new(); }\n",
            "RawNode::new bypasses SeamedNode::new",
        ),
        (
            "rawnode-turbofish",
            "pub fn bad() { let _ = RawNode::<MyStore>::new(); }\n",
            "RawNode::new bypasses SeamedNode::new",
        ),
        (
            "rawnode-timeout-source",
            "pub fn bad() { let _ = RawNode::<S>::with_timeout_source(); }\n",
            "RawNode::with_timeout_source bypasses SeamedNode::new",
        ),
        (
            "raft-new",
            "pub fn bad() { let _ = Raft::new(); }\n",
            "Raft::new bypasses SeamedNode::new",
        ),
        (
            "raft-turbofish",
            "pub fn bad() { let _ = Raft::<S>::with_timeout_source(); }\n",
            "Raft::with_timeout_source bypasses SeamedNode::new",
        ),
        (
            "light-ready",
            "pub fn bad(_lr: LightReady) {}\n",
            "LightReady is forbidden",
        ),
    ] {
        let tree = Tree::new(&format!("f12-{name}"), "");
        tree.write("crates/sp-replica/src/node.rs", code);
        assert_fails(tree.lint(), needle);
    }
}

// obligation: I-rep-5
#[test]
fn sp_replica_and_sp_control_are_scanned_cores_and_pass_cleanly() {
    // 1. Negative checks: ambient clock/fs/net/thread/rand in sp-replica or sp-control MUST fail.
    for (krate, path, code, needle) in [
        (
            "replica-time",
            "crates/sp-replica/src/lib.rs",
            "pub fn bad() { let _ = std::time::Instant::now(); }\n",
            "crates/sp-replica/src/lib.rs:1: std::time",
        ),
        (
            "control-time",
            "crates/sp-control/src/lib.rs",
            "pub fn bad() { let _ = std::time::SystemTime::now(); }\n",
            "crates/sp-control/src/lib.rs:1: std::time",
        ),
        (
            "control-fs",
            "crates/sp-control/src/apply.rs",
            "pub fn bad() { let _ = std::fs::read(\"x\"); }\n",
            "crates/sp-control/src/apply.rs:1: std::fs",
        ),
        (
            "control-net",
            "crates/sp-control/src/state.rs",
            "pub fn bad() { let _ = std::net::TcpStream::connect(\"127.0.0.1:1\"); }\n",
            "crates/sp-control/src/state.rs:1: std::net",
        ),
        (
            "control-rand",
            "crates/sp-control/src/retry.rs",
            "pub fn bad() { let _ = rand::thread_rng(); }\n",
            "crates/sp-control/src/retry.rs:1: rand::thread_rng",
        ),
        (
            "control-thread",
            "crates/sp-control/src/store.rs",
            "pub fn bad() { let _ = std::thread::spawn(|| {}); }\n",
            "crates/sp-control/src/store.rs:1: std::thread",
        ),
    ] {
        let tree = Tree::new(&format!("rep5-{krate}"), "");
        tree.write(path, code);
        assert_fails(tree.lint(), needle);
    }

    // 2. Positive check: the real repository's sp-replica and sp-control cores pass lint-seams.
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
    let out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .arg("lint-seams")
        .arg("--root")
        .arg(&repo_root)
        .output()
        .expect("run xtask lint-seams on repo");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "real repo lint-seams failed: {text}");
    assert!(
        text.starts_with("ok 12 core crate(s)"),
        "unexpected output: {text}"
    );
}

// obligation: I-lint-1
#[test]
fn phase4_primitive_crates_are_scanned_as_sans_io_cores() {
    for (krate, path, code, needle) in [
        (
            "gofmt-time",
            "crates/sp-gofmt/src/lib.rs",
            "pub fn bad() { let _ = std::time::Instant::now(); }\n",
            "crates/sp-gofmt/src/lib.rs:1: std::time in core crate sp-gofmt",
        ),
        (
            "goregex-fs",
            "crates/sp-goregex/src/lib.rs",
            "pub fn bad() { let _ = std::fs::read(\"x\"); }\n",
            "crates/sp-goregex/src/lib.rs:1: std::fs in core crate sp-goregex",
        ),
        (
            "gotemplate-net",
            "crates/sp-gotemplate/src/lib.rs",
            "pub fn bad() { let _ = std::net::TcpStream::connect(\"127.0.0.1:1\"); }\n",
            "crates/sp-gotemplate/src/lib.rs:1: std::net in core crate sp-gotemplate",
        ),
        (
            "gojson-rand",
            "crates/sp-gojson/src/lib.rs",
            "pub fn bad() { let _ = rand::thread_rng(); }\n",
            "crates/sp-gojson/src/lib.rs:1: rand::thread_rng in core crate sp-gojson",
        ),
        (
            "query-time",
            "crates/sp-query/src/lib.rs",
            "pub fn bad() { let _ = std::time::SystemTime::now(); }\n",
            "crates/sp-query/src/lib.rs:1: std::time in core crate sp-query",
        ),
        (
            "rules-fs",
            "crates/sp-rules/src/lib.rs",
            "pub fn bad() { let _ = std::fs::read(\"x\"); }\n",
            "crates/sp-rules/src/lib.rs:1: std::fs in core crate sp-rules",
        ),
    ] {
        let tree = Tree::new(&format!("p4-prim-{krate}"), "");
        tree.write(path, code);
        assert_fails(tree.lint(), needle);
    }
}
