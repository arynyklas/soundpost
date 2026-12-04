//! Black-box tests of `cargo xtask source-digest` and `cargo xtask release` (Task 0.5). Each test builds a scripted git
//! repository in a temporary directory, with a controlled index, and runs the built `xtask` binary on it with `--root`.
//! The rule under test is `docs/support/source-digest.md`.
#![cfg(unix)]

use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

/// The digest of the D60 fixture (`d60`), computed by hand from `docs/support/source-digest.md`, not by `xtask`.
///
/// The included paths are the index (`git ls-files --cached`) and the untracked files no `.gitignore` of the tree
/// ignores, minus the paths absent on disk. In the fixture: tracked `.gitignore`, `Cargo.toml`, `docs/read me.md`,
/// `link` (a symbolic link), `scripts/run.sh` (owner-executable), `src/lib.rs` (empty), `src/main.rs`; tracked although
/// ignored (`git add -f`) `web/dist/keep.txt`; untracked and not ignored `notes.txt` and `docs/é.txt`. Left out:
/// `gone.txt` (tracked, deleted from the disk), the ignored `target/debug/app`, `web/dist/index.html` and `build.log`,
/// and `.git`.
///
/// Step 1, the sha256 of each included file's bytes (`sha256sum FILE`; of a link, `printf %s src/main.rs | sha256sum`),
/// in ascending byte order of the path, with the kind (`f` regular, `x` owner-executable, `l` link):
///
/// ```text
/// f 56e33c21380739f7898074f07c11dc5eba25c127b563e333478fd414a3e475ec .gitignore
/// f 01682718dc81bf6ca83b17e5a4b7fd755dc44c08357e0c817c20d66e5f474a78 Cargo.toml
/// f a35ebe878970aa15d724b54d9df659b0d6f19f91a8337ecf50450d16b32e86e4 docs/read me.md
/// f 8f8df9963c9628741bfeeac7efb739164d0858fd03eb1950f385bb26512cef55 docs/é.txt
/// l 42cb6807ad74b3e201c5a7ca98b911c5fa08380e942be6e4ac5807f8377f87fc link
/// f 528eee7ba2c0adea12842fd3eab1088d4d8402d115182154b0baef559f2164f2 notes.txt
/// x 299001868fb8c02fd431c336c6d058f5558c5dff5b5af5e6fe04b870a6a9cbba scripts/run.sh
/// f e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 src/lib.rs
/// f 536e506bb90914c243a12b397b9a998f85ae2cbd9ba02dfd03a9e155ca5ca0f4 src/main.rs
/// f 7e3b822bbdabebed4f2c9623d6cd4b3b8197a19a26d33b4ef9c2b9aad56929be web/dist/keep.txt
/// ```
///
/// Step 2, the stream: `soundpost-source-digest v1\n`, then for each line above `<kind> <sha256> <path>` followed by
/// one NUL byte (`printf '%s %s %s\0' kind sha path`). Step 3, `sha256sum` of the stream. Byte order puts `.gitignore`
/// before `Cargo.toml` (0x2e < 0x43), `docs/read me.md` before `docs/é.txt` (0x72 < 0xc3) and `scripts/run.sh` before
/// `src/lib.rs` (`c` < `r`).
const D60_DIGEST: &str = "e04373ed6d08741ae9acd4194a0d953e2164c141bb174372efe2f9b98a439748";

/// `sha256sum` of the header alone, `soundpost-source-digest v1\n`: the digest of a tree with no included file.
const EMPTY_TREE_DIGEST: &str = "752e13d6fe7dd5b8d1671b0fe558e59a3bec4f063f584949cf3a8ddc1052fec4";

struct Repo {
    dir: PathBuf,
}

/// A change made to a fixture tree.
type Edit = dyn Fn(&Repo);

impl Repo {
    /// An empty git work tree in a fresh temporary directory.
    fn new(name: &str) -> Repo {
        let dir = std::env::temp_dir().join(format!("xtask-digest-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create the work tree");
        let repo = Repo { dir };
        repo.git(&["init", "-q"]);
        repo
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.dir.join(rel)
    }

    fn write(&self, rel: &str, bytes: &[u8]) {
        let path = self.path(rel);
        fs::create_dir_all(path.parent().expect("parent")).expect("create dir");
        fs::write(&path, bytes).expect("write file");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod");
    }

    fn make_executable(&self, rel: &str) {
        fs::set_permissions(self.path(rel), fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    fn git(&self, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.dir)
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// A commit of everything the index holds, with a fixed identity and dates: the same tree always gives the same
    /// commit.
    fn commit(&self, message: &str) {
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args(["-c", "commit.gpgsign=false", "commit", "-q", "-m", message])
            .env("GIT_AUTHOR_DATE", "2026-01-01T00:00:00Z")
            .env("GIT_COMMITTER_DATE", "2026-01-01T00:00:00Z")
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git commit: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// `xtask <args> --root <this tree>`.
    fn xtask(&self, args: &[&str], envs: &[(&str, &Path)]) -> (bool, String) {
        let mut command = Command::new(env!("CARGO_BIN_EXE_xtask"));
        command.args(args).arg("--root").arg(&self.dir);
        for (key, value) in envs {
            command.env(key, value);
        }
        let out = command.output().expect("run xtask");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.success(), text)
    }

    fn try_digest(&self) -> Result<String, String> {
        match self.xtask(&["source-digest"], &[]) {
            (true, text) => Ok(text.trim().to_owned()),
            (false, text) => Err(text),
        }
    }

    fn digest(&self) -> String {
        self.try_digest().expect("source-digest")
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// The files of the D60 fixture in creation order: tracked, tracked although ignored, untracked, ignored and (for
/// `gone.txt`) tracked then deleted.
const D60_FILES: [(&str, &[u8]); 13] = [
    (".gitignore", b"target/\nweb/dist/\n*.log\n"),
    ("Cargo.toml", b"[workspace]\nmembers = []\n"),
    ("docs/read me.md", b"# Read me\r\nCRLF kept\r\n"),
    ("gone.txt", b"deleted from the disk\n"),
    ("scripts/run.sh", b"#!/bin/sh\necho hi\n"),
    ("src/lib.rs", b""),
    ("src/main.rs", b"fn main() {}\n"),
    ("web/dist/keep.txt", b"forced\n"),
    ("docs/\u{e9}.txt", b"accent\n"),
    ("notes.txt", b"untracked\n"),
    ("target/debug/app", b"binary\n"),
    ("web/dist/index.html", b"<html>\n"),
    ("build.log", b"log\n"),
];

/// The D60 fixture: the files above, a symbolic link `link` to `src/main.rs`, an index that holds the tracked ones, and
/// `gone.txt` removed from the disk. `reverse` creates everything in the opposite order.
fn d60(name: &str, reverse: bool) -> Repo {
    let repo = Repo::new(name);
    let mut files = D60_FILES.to_vec();
    if reverse {
        files.reverse();
    }
    for (rel, bytes) in files {
        // the link is created in the middle of the other files, wherever that is in the order
        if rel == "src/lib.rs" {
            symlink("src/main.rs", repo.path("link")).expect("symlink");
        }
        repo.write(rel, bytes);
    }
    repo.make_executable("scripts/run.sh");
    repo.git(&[
        "add",
        ".gitignore",
        "Cargo.toml",
        "docs/read me.md",
        "gone.txt",
        "link",
        "scripts/run.sh",
        "src/lib.rs",
        "src/main.rs",
    ]);
    repo.git(&["add", "-f", "web/dist/keep.txt"]);
    fs::remove_file(repo.path("gone.txt")).expect("delete gone.txt");
    repo
}

// obligation: I-digest-1
#[test]
fn digest_of_the_d60_fixture_equals_the_documented_value() {
    let repo = d60("d60", false);
    assert_eq!(repo.digest(), D60_DIGEST);
    // the value is a pure function of the tree: asking again gives it again, and so does committing the index (the
    // digest reads the disk, not git's objects)
    assert_eq!(repo.digest(), D60_DIGEST);
    repo.commit("fixture");
    assert_eq!(repo.digest(), D60_DIGEST);
}

// obligation: I-digest-1
#[test]
fn a_tree_without_an_included_file_hashes_the_header_alone() {
    let repo = Repo::new("empty");
    assert_eq!(repo.digest(), EMPTY_TREE_DIGEST);
}

// obligation: I-digest-2
#[test]
fn digest_is_independent_of_file_creation_order() {
    let forward = d60("order-forward", false);
    // another creation order, another directory name length and other modification times
    let backward = d60("order-backward-in-a-longer-directory-name", true);
    let later = std::time::SystemTime::now() + std::time::Duration::from_secs(3600);
    for (rel, _) in D60_FILES {
        let path = backward.path(rel);
        if path.exists() {
            fs::File::options()
                .write(true)
                .open(&path)
                .and_then(|f| f.set_modified(later))
                .expect("set the modification time");
        }
    }
    assert_eq!(forward.digest(), D60_DIGEST);
    assert_eq!(backward.digest(), D60_DIGEST);
}

// obligation: I-digest-3
#[test]
fn digest_excludes_the_documented_paths() {
    let repo = d60("excluded", false);
    // ignored files: changed, added in a new ignored directory and added next to the tracked ones
    repo.write("target/debug/app", b"another binary\n");
    repo.write("target/release/new", b"x\n");
    repo.write("web/dist/index.html", b"<html>changed\n");
    repo.write("web/dist/assets/app.js", b"js\n");
    repo.write("src/trace.log", b"a log inside the tree\n");
    // git's own directory: a commit and a local exclude file
    repo.commit("fixture");
    repo.write(".git/info/exclude", b"notes.txt\n");
    // an empty directory (git does not record it)
    fs::create_dir_all(repo.path("empty/dir")).expect("create empty dir");
    assert_eq!(repo.digest(), D60_DIGEST);
}

// obligation: I-digest-3
#[test]
fn settings_of_the_machine_do_not_decide_what_is_ignored() {
    let repo = d60("machine-settings", false);
    // a global ignore file that would hide the untracked `notes.txt`, a global configuration that points at it, and
    // the variables that point git at another repository
    let ignore = repo.dir.with_extension("global-ignore");
    fs::write(&ignore, "notes.txt\n*.md\n").expect("write the global ignore");
    let config = repo.dir.with_extension("global-config");
    fs::write(
        &config,
        format!(
            "[core]\n\texcludesFile = {}\n\tautocrlf = true\n",
            ignore.display()
        ),
    )
    .expect("write the global config");
    let elsewhere = Repo::new("machine-settings-elsewhere");
    let (ok, text) = repo.xtask(
        &["source-digest"],
        &[
            ("GIT_CONFIG_GLOBAL", &config),
            ("GIT_DIR", &elsewhere.path(".git")),
            ("GIT_WORK_TREE", &elsewhere.dir),
            ("GIT_INDEX_FILE", &elsewhere.path("index")),
        ],
    );
    let _ = fs::remove_file(&ignore);
    let _ = fs::remove_file(&config);
    assert!(ok, "{text}");
    assert_eq!(text.trim(), D60_DIGEST);
}

// obligation: I-digest-3
#[test]
fn a_tracked_file_that_is_missing_is_left_out_and_present_it_is_included() {
    let repo = d60("deleted", false);
    assert_eq!(repo.digest(), D60_DIGEST);
    repo.write("gone.txt", b"deleted from the disk\n");
    assert_ne!(
        repo.digest(),
        D60_DIGEST,
        "the file is in the index and on the disk again"
    );
    fs::remove_file(repo.path("gone.txt")).expect("delete again");
    assert_eq!(repo.digest(), D60_DIGEST);
}

// obligation: I-digest-3
#[test]
fn an_untracked_file_is_included_unless_a_gitignore_of_the_tree_ignores_it() {
    let repo = d60("untracked", false);
    // a new, never added file is part of the evaluated tree
    repo.write("src/new.rs", b"fn new() {}\n");
    let with_new = repo.digest();
    assert_ne!(with_new, D60_DIGEST);
    // ignoring it by a `.gitignore` in the tree takes it out again, but the edited `.gitignore` is itself part of the
    // tree: the digest is neither of the two before
    repo.write("src/.gitignore", b"new.rs\n");
    let ignored = repo.digest();
    assert_ne!(ignored, with_new);
    assert_ne!(ignored, D60_DIGEST);
    // the same untracked file under another name is again included
    repo.write("src/other.rs", b"fn new() {}\n");
    assert_ne!(repo.digest(), ignored);
}

// obligation: I-digest-4
#[test]
fn digest_changes_when_one_byte_of_a_tracked_file_changes() {
    let repo = d60("one-byte", false);
    repo.write("src/main.rs", b"fn main() { }\n");
    let edited = repo.digest();
    assert_ne!(edited, D60_DIGEST);
    // the bytes on disk count, staged or not: staging the edit changes nothing, and so does a commit
    repo.git(&["add", "src/main.rs"]);
    assert_eq!(repo.digest(), edited);
    repo.write("src/main.rs", b"fn main() {}\n");
    assert_eq!(
        repo.digest(),
        D60_DIGEST,
        "restored on disk, staged edit or not"
    );
}

// obligation: I-digest-4
#[test]
fn digest_changes_for_every_kind_of_difference_a_tree_can_have() {
    let base = |name: &str| d60(name, false);
    let changed = |name: &str, edit: &Edit| {
        let repo = base(name);
        edit(&repo);
        let digest = repo.digest();
        assert_ne!(digest, D60_DIGEST, "{name}");
        digest
    };
    let mut seen = vec![
        changed("untracked-byte", &|r| r.write("notes.txt", b"untrackeD\n")),
        changed("empty-file-gains-a-byte", &|r| r.write("src/lib.rs", b"\n")),
        changed("forced-ignored-byte", &|r| {
            r.write("web/dist/keep.txt", b"forceD\n")
        }),
        // line endings are bytes: the CRLF file converted to LF is another file
        changed("line-ending", &|r| {
            r.write("docs/read me.md", b"# Read me\nCRLF kept\n");
        }),
        // the owner-execute bit is part of the identity ...
        changed("exec-bit-set", &|r| r.make_executable("src/main.rs")),
        changed("exec-bit-cleared", &|r| {
            fs::set_permissions(r.path("scripts/run.sh"), fs::Permissions::from_mode(0o644))
                .expect("chmod");
        }),
        // ... other permission bits are not (checked below)
        // a link is identified by its target, not followed
        changed("link-target", &|r| {
            fs::remove_file(r.path("link")).expect("remove link");
            symlink("src/lib.rs", r.path("link")).expect("symlink");
        }),
        changed("link-replaced-by-its-target-file", &|r| {
            fs::remove_file(r.path("link")).expect("remove link");
            r.write("link", b"fn main() {}\n");
        }),
        // the path is part of the record: the same bytes under another name
        changed("renamed", &|r| {
            fs::rename(r.path("notes.txt"), r.path("notes2.txt")).expect("rename");
        }),
        changed("removed-untracked", &|r| {
            fs::remove_file(r.path("notes.txt")).expect("remove");
        }),
    ];
    seen.sort();
    let all = seen.len();
    seen.dedup();
    assert_eq!(seen.len(), all, "every difference gives its own digest");

    // permission bits other than the owner-execute bit do not matter
    let repo = base("other-permissions");
    fs::set_permissions(repo.path("src/main.rs"), fs::Permissions::from_mode(0o664))
        .expect("chmod");
    fs::set_permissions(
        repo.path("scripts/run.sh"),
        fs::Permissions::from_mode(0o700),
    )
    .expect("chmod");
    assert_eq!(repo.digest(), D60_DIGEST);
    fs::remove_file(repo.path("src/main.rs")).expect("remove the link target");
    assert_ne!(
        repo.digest(),
        D60_DIGEST,
        "src/main.rs is tracked and now missing"
    );
}

// obligation: I-digest-1
#[test]
fn a_nested_repository_a_special_file_and_a_subdirectory_are_refused() {
    // a nested repository (and so a submodule): a directory where a file is expected
    let repo = d60("refused", false);
    let nested = repo.path("vendor/inner");
    fs::create_dir_all(&nested).expect("create nested");
    let out = Command::new("git")
        .arg("-C")
        .arg(&nested)
        .args(["init", "-q"])
        .output()
        .expect("run git");
    assert!(out.status.success());
    fs::write(nested.join("f.txt"), b"x\n").expect("write");
    let err = repo.try_digest().expect_err("a nested repository");
    assert!(
        err.contains("vendor/inner") && err.contains("nested repository"),
        "{err}"
    );
    fs::remove_dir_all(&nested).expect("remove nested");
    assert_eq!(repo.digest(), D60_DIGEST);

    // git does not list an untracked fifo or socket: it is not part of the tree
    let mkfifo = |rel: &str| {
        let out = Command::new("mkfifo")
            .arg(repo.path(rel))
            .output()
            .expect("run mkfifo");
        assert!(out.status.success());
    };
    mkfifo("pipe");
    assert_eq!(repo.digest(), D60_DIGEST);
    fs::remove_file(repo.path("pipe")).expect("remove fifo");
    // a tracked path that has become a fifo is neither a regular file nor a link
    fs::remove_file(repo.path("src/lib.rs")).expect("remove src/lib.rs");
    mkfifo("src/lib.rs");
    let err = repo.try_digest().expect_err("a fifo");
    assert!(
        err.contains("src/lib.rs") && err.contains("neither a regular file"),
        "{err}"
    );
    fs::remove_file(repo.path("src/lib.rs")).expect("remove fifo");
    repo.write("src/lib.rs", b"");
    assert_eq!(repo.digest(), D60_DIGEST);

    // a directory inside a work tree (its ignore rules and index would come from outside) and a plain directory
    let subdirectory = repo.path("src");
    let out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["source-digest", "--root"])
        .arg(&subdirectory)
        .output()
        .expect("run xtask");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("is not the top directory of a git work tree"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let plain = std::env::temp_dir().join(format!("xtask-digest-plain-{}", std::process::id()));
    fs::create_dir_all(&plain).expect("create plain dir");
    let out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["source-digest", "--root"])
        .arg(&plain)
        .output()
        .expect("run xtask");
    let _ = fs::remove_dir_all(&plain);
    assert!(!out.status.success());
}

// obligation: I-digest-1
#[test]
fn the_command_prints_the_digest_alone_and_refuses_other_arguments() {
    let repo = d60("cli", false);
    let out = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .arg("source-digest")
        .arg("--root")
        .arg(&repo.dir)
        .output()
        .expect("run xtask");
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("{D60_DIGEST}\n")
    );
    assert!(out.stderr.is_empty());
    for bad in [&["--bogus"][..], &["extra"], &["--root"]] {
        let out = Command::new(env!("CARGO_BIN_EXE_xtask"))
            .arg("source-digest")
            .args(bad)
            .output()
            .expect("run xtask");
        assert!(!out.status.success(), "{bad:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("usage: cargo xtask source-digest"),
            "{bad:?}"
        );
    }
}

/// A committed repository that is enough for `xtask release` to get past its plan: a lock file with one product package
/// and the toolchain pin. There is no workspace manifest, so a release that is not refused stops at `cargo metadata`.
fn release_repo(name: &str) -> Repo {
    let repo = Repo::new(name);
    repo.write(
        "Cargo.lock",
        b"version = 4\n\n[[package]]\nname = \"sp-model\"\nversion = \"0.0.0\"\n",
    );
    repo.write(
        "rust-toolchain.toml",
        b"[toolchain]\nchannel = \"1.100.1\"\ntargets = [\"x86_64-unknown-linux-musl\"]\n",
    );
    repo.write(".gitignore", b"target/\n");
    repo.write("src/lib.rs", b"");
    repo.git(&["add", "-A"]);
    repo.commit("release fixture");
    repo
}

fn release(repo: &Repo) -> (bool, String) {
    let out = repo.path("out");
    repo.xtask(
        &[
            "release",
            "--version",
            "0.0.1",
            "--out",
            out.to_str().expect("utf-8"),
        ],
        &[],
    )
}

// obligation: I-digest-7
#[test]
fn release_refuses_a_tree_that_is_not_clean() {
    let dirty: [(&str, &Edit); 7] = [
        ("modified", &|r| r.write("src/lib.rs", b"// edit\n")),
        ("staged", &|r| {
            r.write("src/new.rs", b"");
            r.git(&["add", "src/new.rs"]);
        }),
        ("deleted", &|r| {
            fs::remove_file(r.path("src/lib.rs")).expect("remove");
        }),
        ("untracked", &|r| r.write("src/untracked.rs", b"")),
        ("mode", &|r| r.make_executable("src/lib.rs")),
        ("gitignore-edit", &|r| {
            r.write(".gitignore", b"target/\n*.tmp\n")
        }),
        ("untracked-in-new-dir", &|r| r.write("docs/a/b.md", b"x\n")),
    ];
    for (name, edit) in dirty {
        let repo = release_repo(&format!("dirty-{name}"));
        edit(&repo);
        let (ok, text) = release(&repo);
        assert!(
            !ok && text.contains("the work tree is not clean"),
            "{name}: {text}"
        );
        assert!(!repo.path("out").exists(), "{name}: nothing was written");
    }
    // an ignored file is not part of the tree: the release gets past the clean check (and stops later, at
    // `cargo metadata`, because this fixture has no workspace)
    let repo = release_repo("clean-with-ignored");
    repo.write("target/debug/app", b"binary\n");
    let (ok, text) = release(&repo);
    assert!(!ok && !text.contains("not clean"), "{text}");
}

// obligation: I-digest-7
#[test]
fn release_needs_a_commit_and_still_refuses_feature_overrides() {
    let repo = Repo::new("no-commit");
    repo.write(
        "Cargo.lock",
        b"version = 4\n\n[[package]]\nname = \"sp-model\"\nversion = \"0.0.0\"\n",
    );
    repo.write(
        "rust-toolchain.toml",
        b"[toolchain]\nchannel = \"1.100.1\"\ntargets = [\"x86_64-unknown-linux-musl\"]\n",
    );
    repo.git(&["add", "-A"]);
    let (ok, text) = release(&repo);
    assert!(!ok && text.contains("no commit"), "{text}");
    let (ok, text) = repo.xtask(
        &[
            "release",
            "--version",
            "1",
            "--out",
            "o",
            "--features",
            "testing",
        ],
        &[],
    );
    assert!(!ok && text.contains("--features"), "{text}");
}

fn sha256sum(path: &Path) -> String {
    let out = Command::new("sha256sum")
        .arg(path)
        .output()
        .expect("run sha256sum");
    assert!(out.status.success());
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .next()
        .expect("a digest")
        .to_owned()
}

/// A committed copy of the files of this repository (the digest rule's file set) at `dest`, with a fixed identity and
/// dates, so that two copies are the same commit.
fn commit_copy_of_this_repository(dest: &Path) -> Repo {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("repository root");
    let listed = Command::new("git")
        .arg("-C")
        .arg(root)
        .args([
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-per-directory=.gitignore",
        ])
        .output()
        .expect("run git");
    assert!(listed.status.success());
    let _ = fs::remove_dir_all(dest);
    fs::create_dir_all(dest).expect("create the copy");
    for rel in listed.stdout.split(|b| *b == 0).filter(|p| !p.is_empty()) {
        let rel = Path::new(std::ffi::OsStr::from_bytes(rel));
        let from = root.join(rel);
        if !from.is_file() {
            continue;
        }
        let to = dest.join(rel);
        fs::create_dir_all(to.parent().expect("parent")).expect("create dir");
        fs::copy(&from, &to).unwrap_or_else(|e| panic!("copy {}: {e}", from.display()));
    }
    let copy = Repo {
        dir: dest.to_path_buf(),
    };
    copy.git(&["init", "-q"]);
    copy.git(&["add", "-A"]);
    copy.commit("copy of the tree under test");
    copy
}

/// A byte-for-byte copy of the checkout at `from` (working tree and `.git`) at `dest`: the same commit and the same
/// files at another path.
fn clone_checkout(from: &Path, dest: &Path) -> Repo {
    let _ = fs::remove_dir_all(dest);
    fs::create_dir_all(dest.parent().expect("parent")).expect("create the parent");
    let copied = Command::new("cp")
        .arg("-a")
        .arg(from)
        .arg(dest)
        .output()
        .expect("run cp");
    assert!(copied.status.success(), "{copied:?}");
    Repo {
        dir: dest.to_path_buf(),
    }
}

// obligation: I-digest-5, I-release-2
#[test]
fn two_release_builds_of_one_commit_from_two_checkouts_are_identical() {
    let base = std::env::temp_dir().join(format!("xtask-release-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let mut results = Vec::new();
    // one snapshot of the live tree only: the second checkout is a clone of the first (the same commit by
    // construction), both made before either is built, so a file that changes in the working tree meanwhile cannot
    // make two commits
    let names = ["a", "a-checkout-with-a-much-longer-name"];
    let first_copy = commit_copy_of_this_repository(&base.join(names[0]).join("src"));
    let second_copy = clone_checkout(&first_copy.dir, &base.join(names[1]).join("src"));
    // two checkout paths of different length, and nothing shared between the two builds (own target directory)
    for (name, copy) in names.into_iter().zip([first_copy, second_copy]) {
        let src = base.join(name).join("src");
        let out = base.join(name).join("out");
        let target = base.join(name).join("target");
        let (ok, text) = copy.xtask(
            &[
                "release",
                "--version",
                "0.0.0-test",
                "--out",
                out.to_str().expect("utf-8"),
            ],
            &[("CARGO_TARGET_DIR", &target)],
        );
        assert!(ok, "{name}: {text}");
        let digest = copy.digest();
        // an output directory that holds a release is not overwritten
        let (ok, text) = copy.xtask(
            &[
                "release",
                "--version",
                "0.0.0-test",
                "--out",
                out.to_str().expect("utf-8"),
            ],
            &[("CARGO_TARGET_DIR", &target)],
        );
        assert!(
            !ok && text.contains("already holds a release"),
            "{name}: {text}"
        );
        results.push((src.clone(), out, digest));
    }
    let (first, second) = (&results[0], &results[1]);
    let build_a = fs::read_to_string(first.1.join("BUILD.txt")).expect("BUILD.txt");
    let build_b = fs::read_to_string(second.1.join("BUILD.txt")).expect("BUILD.txt");
    assert_eq!(build_a, build_b, "one commit, one toolchain, one BUILD.txt");
    let mut bins: Vec<String> = fs::read_dir(first.1.join("bin"))
        .expect("read bin dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    bins.sort();
    assert!(!bins.is_empty(), "at least one released binary");
    for bin in &bins {
        let h_a = sha256sum(&first.1.join("bin").join(bin));
        let h_b = sha256sum(&second.1.join("bin").join(bin));
        assert_eq!(h_a, h_b, "the {bin} binary is identical");
        let want = format!("{h_a}  bin/{bin}\n");
        assert!(build_a.contains(&want), "{want} in {build_a}");
    }
    assert!(
        build_a.contains(&format!("source-digest: {}\n", first.2)),
        "BUILD.txt names the digest of the tree it was built from: {build_a}"
    );
    for line in [
        "version: 0.0.0-test\n",
        "target: x86_64-unknown-linux-musl\n",
        "rustflags: -C target-feature=+crt-static --remap-path-prefix=<checkout>=/build\n",
    ] {
        assert!(build_a.contains(line), "{line} in {build_a}");
    }
    assert!(build_a.contains("\nrustc: rustc 1.100.1 "), "{build_a}");
    // every released binary is static (the release itself refuses a dynamic one) and runs
    for bin in &bins {
        let ran = Command::new(first.1.join("bin").join(bin))
            .output()
            .unwrap_or_else(|e| panic!("run the released {bin}: {e}"));
        assert!(
            !ran.stdout.is_empty() || !ran.stderr.is_empty() || ran.status.success(),
            "released {bin} produced no output and failed: {ran:?}"
        );
    }
    let _ = fs::remove_dir_all(&base);
}
