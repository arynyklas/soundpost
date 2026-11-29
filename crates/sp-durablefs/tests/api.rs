//! The shape of the generation-root API: a domain is opened once, the object owns the disk and the owner lock, and
//! every operation is a method of it. Nothing takes a disk or a path for the domain next to a root, so no call can act
//! on another disk or domain, bypass the owner lock (R-13) or bypass the store-wide latch (R-14).

mod common;

use std::fs;
use std::path::Path;

use common::Shared;
use sp_durablefs::GenerationRoot;
use sp_sim::SimDisk;

/// `T: Clone` makes `T::some_item` ambiguous, which is a compile error: the owner lock cannot be duplicated.
trait AmbiguousIfClone<A> {
    fn some_item() {}
}
impl<T> AmbiguousIfClone<()> for T {}
impl<T: Clone> AmbiguousIfClone<u8> for T {}

/// The signature of every `pub fn` of a source file: (name, text from `pub fn` up to its body or `;`).
fn public_signatures(source: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = source;
    while let Some(at) = rest.find("pub fn ") {
        let after = &rest[at + "pub fn ".len()..];
        let end = after.find(['{', ';']).unwrap_or(after.len());
        let signature = &after[..end];
        let name: String = signature
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect();
        out.push((name, signature.to_owned()));
        rest = &after[end..];
    }
    out
}

fn words(text: &str) -> Vec<&str> {
    text.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
        .collect()
}

// obligation: I-fs-15
#[test]
fn no_public_function_takes_a_root_together_with_a_disk_or_a_path_for_its_domain() {
    let source =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/generation.rs"))
            .expect("read generation.rs");
    let signatures = public_signatures(&source);

    // Every public function is known: adding one means reviewing it against the rule below.
    let mut names: Vec<&str> = signatures.iter().map(|(n, _)| n.as_str()).collect();
    names.sort_unstable();
    let mut expected = vec![
        "acknowledge_uncertain",
        "background_pass",
        "commit",
        "current",
        "decode",
        "discard",
        "encode",
        "into_disk",
        "open",
        "open_with_crash",
        "pass_due",
        "pass_step",
        "sealed_path",
        "stage_file",
    ];
    expected.sort_unstable();
    assert_eq!(names, expected, "a public function was added or removed");

    for (name, signature) in &signatures {
        let w = words(signature);
        let takes_self = w.contains(&"self");
        let mentions_disk = w.iter().any(|w| {
            matches!(
                *w,
                "disk" | "Disk" | "DurableDisk" | "Path" | "PathBuf" | "dir"
            )
        });
        if takes_self {
            assert!(
                !mentions_disk,
                "`{name}` takes a disk or a path next to the root: {signature}"
            );
        } else if mentions_disk {
            // Only the constructors take a disk, and they take no root.
            assert!(
                matches!(name.as_str(), "open" | "open_with_crash"),
                "`{name}` takes a disk or a path and no root: {signature}"
            );
            assert!(
                !w.contains(&"GenerationRoot") || w.contains(&"Result"),
                "`{name}` mixes a root and a disk: {signature}"
            );
        }
    }
}

// obligation: I-fs-15
#[test]
fn a_root_cannot_be_cloned_so_the_owner_lock_cannot_be_duplicated() {
    // Does not compile if `GenerationRoot` is `Clone`.
    let _ = <GenerationRoot<Shared<SimDisk>> as AmbiguousIfClone<_>>::some_item;
}
