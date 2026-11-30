//! `cargo xtask source-digest`: the digest of the source tree (decision D60), exactly as `docs/support/source-digest.md`
//! defines it: SHA-256 over a header and one `kind sha256(content) path NUL` record for every included path, in
//! ascending byte order. The included paths are the git index plus the untracked files that the tree's own
//! `.gitignore` files do not ignore, minus the paths absent on disk; the content is what is on disk.
//!
//! Git is asked only for the list of paths. It is run without `GIT_DIR`-style variables and without the user's or the
//! system's configuration, and without `--exclude-standard`, so `info/exclude` and `core.excludesFile` (settings of
//! one machine) never decide what the digest covers.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::sha256::{self, Sha256};

/// The first bytes of every hashed stream: a domain separator and the version of the rule.
const HEADER: &[u8] = b"soundpost-source-digest v1\n";

const USAGE: &str = "usage: cargo xtask source-digest [--root DIR]";

/// The environment variables that point git at a repository other than the one under `root`.
const GIT_LOCATION: [&str; 7] = [
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_PREFIX",
];

#[cfg(windows)]
const NULL_DEVICE: &str = "NUL";
#[cfg(not(windows))]
const NULL_DEVICE: &str = "/dev/null";

fn other(message: String) -> io::Error {
    io::Error::other(message)
}

/// Runs `git -C root args` with a clean environment and returns its stdout.
pub fn git(root: &Path, args: &[&str]) -> io::Result<Vec<u8>> {
    let mut command = Command::new("git");
    command
        .arg("-C")
        .arg(root)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", NULL_DEVICE)
        .env("GIT_OPTIONAL_LOCKS", "0");
    for name in GIT_LOCATION {
        command.env_remove(name);
    }
    let output = command
        .output()
        .map_err(|e| other(format!("cannot run git: {e}")))?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(other(format!(
            "`git {}` failed in {}: {}",
            args.join(" "),
            root.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

/// Fails unless `root` is the top directory of a git work tree: in a subdirectory the `.gitignore` files above it
/// would decide, and the digest would describe a part of a tree.
fn require_top_of_work_tree(root: &Path) -> io::Result<()> {
    let out = git(
        root,
        &["rev-parse", "--is-inside-work-tree", "--show-prefix"],
    )?;
    let text = String::from_utf8_lossy(&out);
    let mut lines = text.lines();
    if lines.next() != Some("true") || lines.next().is_none_or(|prefix| !prefix.is_empty()) {
        return Err(other(format!(
            "{} is not the top directory of a git work tree: the source digest is defined on one",
            root.display()
        )));
    }
    Ok(())
}

/// The NUL-separated paths in git's `-z` output.
fn nul_separated(out: &[u8]) -> impl Iterator<Item = &[u8]> {
    out.split(|b| *b == 0).filter(|path| !path.is_empty())
}

/// How the tree's own `.gitignore` files are applied: the digest's rule, and the rule of every other question about
/// "the files of this tree" (never `--exclude-standard`, which adds one machine's `info/exclude` and `core.excludesFile`).
const EXCLUDE_PER_DIRECTORY: &str = "--exclude-per-directory=.gitignore";

/// The paths of the digest, as git spells them, in ascending byte order: the index and the untracked files that no
/// `.gitignore` of the tree ignores.
fn listed_paths(root: &Path) -> io::Result<BTreeSet<Vec<u8>>> {
    let out = git(
        root,
        &[
            "ls-files",
            "-z",
            "--cached",
            "--others",
            EXCLUDE_PER_DIRECTORY,
        ],
    )?;
    Ok(nul_separated(&out).map(<[u8]>::to_vec).collect())
}

/// The untracked files of the work tree that no `.gitignore` of the tree ignores, as git spells them: exactly the paths
/// the digest includes that the index does not hold. A file in this list changes the digest without appearing in any
/// `git diff` against a commit, so a comparison with a commit must add it.
pub fn untracked_paths(root: &Path) -> io::Result<Vec<String>> {
    let out = git(root, &["ls-files", "-z", "--others", EXCLUDE_PER_DIRECTORY])?;
    Ok(nul_separated(&out)
        .map(|path| String::from_utf8_lossy(path).into_owned())
        .collect())
}

#[cfg(unix)]
fn os_path(bytes: &[u8]) -> io::Result<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    Ok(PathBuf::from(std::ffi::OsStr::from_bytes(bytes)))
}

#[cfg(not(unix))]
fn os_path(bytes: &[u8]) -> io::Result<PathBuf> {
    std::str::from_utf8(bytes)
        .map(PathBuf::from)
        .map_err(|_| other("a non-UTF-8 path needs a unix host".to_owned()))
}

#[cfg(unix)]
fn link_bytes(target: PathBuf) -> io::Result<Vec<u8>> {
    use std::os::unix::ffi::OsStringExt;
    Ok(target.into_os_string().into_vec())
}

#[cfg(not(unix))]
fn link_bytes(_target: PathBuf) -> io::Result<Vec<u8>> {
    Err(other(
        "the source digest is defined on unix hosts only".to_owned(),
    ))
}

#[cfg(unix)]
fn owner_executable(meta: &fs::Metadata) -> io::Result<bool> {
    use std::os::unix::fs::PermissionsExt;
    Ok(meta.permissions().mode() & 0o100 != 0)
}

#[cfg(not(unix))]
fn owner_executable(_meta: &fs::Metadata) -> io::Result<bool> {
    Err(other(
        "the source digest is defined on unix hosts only".to_owned(),
    ))
}

/// SHA-256 of the file at `path`, streamed.
pub fn file_sha256(path: &Path) -> io::Result<[u8; 32]> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::default();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            return Ok(hasher.finish());
        }
        hasher.update(&buffer[..n]);
    }
}

/// Adds the record of `path` to `hasher`; a path that is absent on disk (a deletion) has none.
fn record(root: &Path, path: &[u8], hasher: &mut Sha256) -> io::Result<()> {
    let full = root.join(os_path(path)?);
    let shown = || String::from_utf8_lossy(path).into_owned();
    let meta = match fs::symlink_metadata(&full) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(other(format!("cannot read {}: {e}", shown()))),
    };
    let kind = meta.file_type();
    let (tag, sum) = if kind.is_symlink() {
        let target = fs::read_link(&full)
            .map_err(|e| other(format!("cannot read the link {}: {e}", shown())))?;
        ("l", sha256::digest(&link_bytes(target)?))
    } else if kind.is_file() {
        let tag = if owner_executable(&meta)? { "x" } else { "f" };
        let sum = file_sha256(&full).map_err(|e| other(format!("cannot read {}: {e}", shown())))?;
        (tag, sum)
    } else if kind.is_dir() {
        return Err(other(format!(
            "{} is a directory that git lists (a submodule or a nested repository): the source digest cannot hash it",
            shown()
        )));
    } else {
        return Err(other(format!(
            "{} is neither a regular file nor a symbolic link",
            shown()
        )));
    };
    hasher.update(tag.as_bytes());
    hasher.update(b" ");
    hasher.update(sha256::to_hex(&sum).as_bytes());
    hasher.update(b" ");
    hasher.update(path);
    hasher.update(&[0]);
    Ok(())
}

/// The source digest of the work tree whose top directory is `root`.
pub fn source_digest(root: &Path) -> io::Result<[u8; 32]> {
    require_top_of_work_tree(root)?;
    let mut hasher = Sha256::default();
    hasher.update(HEADER);
    for path in listed_paths(root)? {
        record(root, &path, &mut hasher)?;
    }
    Ok(hasher.finish())
}

/// Fails, naming the paths, unless the work tree is exactly the tree of `HEAD`: no modified, staged, deleted or
/// mode-changed tracked file, and no untracked file that the tree's `.gitignore` files do not ignore. Then the
/// digest of the work tree is the digest of the commit.
pub fn require_clean(root: &Path) -> Result<(), String> {
    let text = |e: io::Error| e.to_string();
    require_top_of_work_tree(root).map_err(text)?;
    git(root, &["rev-parse", "--verify", "--quiet", "HEAD^{commit}"])
        .map_err(|_| "the repository has no commit to release".to_owned())?;
    let mut dirty: Vec<String> = Vec::new();
    // `status` entries are `XY path` (a rename adds its source path as a field of its own)
    let status = git(
        root,
        &["status", "--porcelain=v1", "-z", "--untracked-files=no"],
    )
    .map_err(text)?;
    for entry in nul_separated(&status) {
        dirty.push(String::from_utf8_lossy(entry).into_owned());
    }
    let untracked = git(
        root,
        &[
            "ls-files",
            "-z",
            "--others",
            "--exclude-per-directory=.gitignore",
        ],
    )
    .map_err(text)?;
    for path in nul_separated(&untracked) {
        dirty.push(format!("?? {}", String::from_utf8_lossy(path)));
    }
    if dirty.is_empty() {
        return Ok(());
    }
    const SHOWN: usize = 10;
    let more = dirty.len().saturating_sub(SHOWN);
    dirty.truncate(SHOWN);
    let more = if more > 0 {
        format!(", and {more} more")
    } else {
        String::new()
    };
    Err(format!(
        "the work tree is not clean, so its digest is not the digest of HEAD ({}{more}); commit or discard first",
        dirty.join(", "),
    ))
}

/// The commit `HEAD` names.
pub fn head_commit(root: &Path) -> Result<String, String> {
    let out = git(root, &["rev-parse", "--verify", "HEAD^{commit}"]).map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&out).trim().to_owned())
}

/// `cargo xtask source-digest [--root DIR]`: prints the digest.
pub fn run(root: &Path, args: &[String]) -> Result<String, String> {
    let mut root = root.to_path_buf();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--root" => root = PathBuf::from(it.next().ok_or_else(|| USAGE.to_owned())?),
            _ => return Err(USAGE.to_owned()),
        }
    }
    let digest = source_digest(&root).map_err(|e| e.to_string())?;
    Ok(sha256::to_hex(&digest))
}
