//! The crate's own lint table and the absence of `unsafe` blocks.

use std::fs;
use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read a source directory") {
        let path = entry.expect("a directory entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

// obligation: I-fs-7
#[test]
fn sp_durablefs_denies_unsafe_in_its_own_lints_and_contains_no_unsafe_block() {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let text = fs::read_to_string(manifest.join("Cargo.toml")).expect("read Cargo.toml");

    let mut table = String::new();
    let (mut denies, mut inherits) = (false, false);
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            table = line.to_owned();
            continue;
        }
        let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
        if table == "[lints.rust]" && compact == "unsafe_code=\"deny\"" {
            denies = true;
        }
        if table == "[lints]" && compact == "workspace=true" {
            inherits = true;
        }
    }
    assert!(
        denies,
        "[lints.rust] must set unsafe_code = \"deny\" in this crate's own manifest"
    );
    assert!(
        !inherits,
        "the crate must not inherit the workspace's forbid: it sets its own lints"
    );

    // No `unsafe` token in code: not in the library, the child binary or the tests.
    let mut files = Vec::new();
    rust_files(&manifest.join("src"), &mut files);
    for file in files {
        let source = fs::read_to_string(&file).expect("read a source file");
        for (number, line) in source.lines().enumerate() {
            let code = line.split("//").next().unwrap_or_default();
            let has_unsafe = code
                .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .any(|word| word == "unsafe");
            assert!(
                !has_unsafe,
                "{}:{}: `unsafe` in code: {line}",
                file.display(),
                number + 1
            );
        }
    }
}
