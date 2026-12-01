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
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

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

/// A `git -C root ...` command with a clean environment (no system/global config, no inherited GIT_* location).
fn git_command(root: &Path, args: &[&str]) -> Command {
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
    command
}

/// Runs `git -C root args` with a clean environment and returns its stdout.
pub fn git(root: &Path, args: &[&str]) -> io::Result<Vec<u8>> {
    let output = git_command(root, args)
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

/// The source digest of the tree recorded by `commit`, computed directly from git's object store using the exact
/// `soundpost-source-digest v1` record format (`f`/`x`/`l` tag, SHA-256 of raw blob bytes, path, NUL, sorted by path
/// byte order).
pub fn commit_source_digest(root: &Path, commit: &str) -> io::Result<[u8; 32]> {
    if commit.is_empty() || commit.starts_with('-') {
        return Err(other(format!("invalid git commit `{commit}`")));
    }
    let spec = format!("{commit}^{{commit}}");
    let resolved = git(root, &["rev-parse", "--verify", "--quiet", &spec])?;
    let resolved = std::str::from_utf8(&resolved)
        .map_err(|_| other(format!("non-UTF-8 commit hash for {commit}")))?
        .trim()
        .to_owned();
    let tree_out = git(root, &["ls-tree", "-r", "-z", &resolved])?;
    struct Entry {
        path: Vec<u8>,
        tag: &'static str,
        oid: String,
    }
    let mut entries = Vec::new();
    for rec in nul_separated(&tree_out) {
        let Some(tab) = rec.iter().position(|b| *b == b'\t') else {
            return Err(other(format!(
                "unexpected `git ls-tree` record for commit {commit}"
            )));
        };
        let meta = std::str::from_utf8(&rec[..tab])
            .map_err(|_| other(format!("non-UTF-8 ls-tree metadata for commit {commit}")))?;
        let path = rec[tab + 1..].to_vec();
        let parts: Vec<&str> = meta.split(' ').collect();
        let [mode, kind, oid] = parts.as_slice() else {
            return Err(other(format!(
                "unexpected `git ls-tree` metadata `{meta}` for commit {commit}"
            )));
        };
        let tag = match (*mode, *kind) {
            ("100644", "blob") => "f",
            ("100755", "blob") => "x",
            ("120000", "blob") => "l",
            ("160000", _) => {
                return Err(other(format!(
                    "{} is a submodule in commit {commit}: the source digest cannot hash it",
                    String::from_utf8_lossy(&path)
                )));
            }
            _ => {
                return Err(other(format!(
                    "{} has unsupported git mode {mode} ({kind}) in commit {commit}",
                    String::from_utf8_lossy(&path)
                )));
            }
        };
        entries.push(Entry {
            path,
            tag,
            oid: (*oid).to_owned(),
        });
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));

    let mut outer = Sha256::default();
    outer.update(HEADER);
    if entries.is_empty() {
        return Ok(outer.finish());
    }

    let mut child = git_command(root, &["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| other(format!("cannot run git cat-file: {e}")))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| other("git cat-file has no stdin".to_owned()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| other("git cat-file has no stdout".to_owned()))?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| other("git cat-file has no stderr".to_owned()))?;

    let oids: Vec<String> = entries.iter().map(|e| e.oid.clone()).collect();
    let read_result = std::thread::scope(|scope| -> io::Result<()> {
        let writer = scope.spawn(move || -> io::Result<()> {
            for oid in oids {
                writeln!(stdin, "{oid}")?;
            }
            drop(stdin);
            Ok(())
        });
        let mut reader = BufReader::new(stdout);
        let mut header = String::new();
        let mut buffer = [0u8; 64 * 1024];
        for entry in &entries {
            header.clear();
            let n = reader.read_line(&mut header)?;
            if n == 0 {
                return Err(other(format!(
                    "unexpected EOF from git cat-file reading {}",
                    entry.oid
                )));
            }
            let parts: Vec<&str> = header.trim_end_matches(['\r', '\n']).split(' ').collect();
            let [_, kind, size_str] = parts.as_slice() else {
                return Err(other(format!(
                    "unexpected git cat-file header `{}` for {}",
                    header.trim(),
                    entry.oid
                )));
            };
            if *kind != "blob" {
                return Err(other(format!(
                    "git object {} is {kind}, expected blob",
                    entry.oid
                )));
            }
            let mut left: u64 = size_str
                .parse()
                .map_err(|_| other(format!("invalid blob size `{size_str}` for {}", entry.oid)))?;
            let mut inner = Sha256::default();
            while left > 0 {
                let want = (left as usize).min(buffer.len());
                reader.read_exact(&mut buffer[..want])?;
                inner.update(&buffer[..want]);
                left -= want as u64;
            }
            let mut newline = [0u8; 1];
            reader.read_exact(&mut newline)?;
            if newline[0] != b'\n' {
                return Err(other(format!(
                    "missing trailing newline after blob {}",
                    entry.oid
                )));
            }
            let sum = inner.finish();
            outer.update(entry.tag.as_bytes());
            outer.update(b" ");
            outer.update(sha256::to_hex(&sum).as_bytes());
            outer.update(b" ");
            outer.update(&entry.path);
            outer.update(&[0]);
        }
        writer
            .join()
            .map_err(|_| other("git cat-file writer panicked".to_owned()))??;
        Ok(())
    });
    let mut err_buf = String::new();
    let _ = stderr.read_to_string(&mut err_buf);
    let status = child.wait()?;
    read_result?;
    if !status.success() {
        return Err(other(format!(
            "`git cat-file --batch` failed in {}: {}",
            root.display(),
            err_buf.trim()
        )));
    }
    Ok(outer.finish())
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
