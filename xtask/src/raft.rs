//! `cargo xtask raft regen-check`: the lab gate of patch P1 of the vendored raft-rs (`third_party/raft-rs/PATCHES.md`).
//!
//! The eraftpb code under `third_party/raft-rs/proto/src/generated/` is checked in so that no build runs `protoc`. This
//! gate regenerates it with the pinned `protoc` (36.2, `docs/support/rust-toolchain.md`) and the pinned generator
//! (`third_party/raft-rs/regen/Cargo.lock`) and requires the result to equal the checked-in files byte for byte. It
//! fails closed: without a `protoc` binary it is an error, never a skip (the ordinary `cargo test` only checks that the
//! pins are recorded, and says so). It needs a registry for the generator's own dependencies, so it runs on the lab VM
//! with egress, not in the hosted CI.
//!
//! With `--evidence <file>` a passing run writes a record bound to the checked-in tree: the sha256 of `TREE.sha256` and
//! of each generated file. `crates/sp-replica/tests/audit_lock.rs` compares that record with the tree on every run, so
//! evidence of a tree that has since changed fails the suite instead of being trusted.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::sha256;

const USAGE: &str = "usage: cargo xtask raft regen-check --protoc <protoc 36.2 binary> [--archive <protoc-36.2-linux-x86_64.zip>] [--evidence <file>]\n  (the binary may also be named by SP_PROTOC; without one the gate fails: it is never skipped)";

/// The protoc release archive the support document pins.
const ARCHIVE_NAME: &str = "protoc-36.2-linux-x86_64.zip";

/// The files the generator writes, as the regeneration script names them.
const GENERATED: [&str; 3] = ["eraftpb.rs", "wrapper_eraftpb.rs", "mod.rs"];

const TREE_HASHES: &str = "third_party/raft-rs/TREE.sha256";
const GENERATED_DIR: &str = "third_party/raft-rs/proto/src/generated";
const SCRIPT: &str = "third_party/raft-rs/regen/check.sh";
const SUPPORT_DOC: &str = "docs/support/rust-toolchain.md";

#[derive(Debug, Default, PartialEq, Eq)]
struct Options {
    protoc: Option<PathBuf>,
    archive: Option<PathBuf>,
    evidence: Option<PathBuf>,
}

fn parse(args: &[String]) -> Result<Options, String> {
    let mut options = Options::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let slot = match arg.as_str() {
            "--protoc" => &mut options.protoc,
            "--archive" => &mut options.archive,
            "--evidence" => &mut options.evidence,
            _ => return Err(USAGE.to_owned()),
        };
        *slot = Some(PathBuf::from(it.next().ok_or_else(|| USAGE.to_owned())?));
    }
    Ok(options)
}

/// The sha256 the support document records for the protoc archive: the 64-digit lowercase hex token of the line that
/// names it.
fn recorded_archive_sha256(doc: &str) -> Option<String> {
    doc.lines()
        .filter(|l| l.contains(ARCHIVE_NAME))
        .flat_map(|l| l.split(|c: char| !c.is_ascii_hexdigit()))
        .find(|t| t.len() == 64 && t.bytes().all(|b| !b.is_ascii_uppercase()))
        .map(str::to_owned)
}

fn read(root: &Path, relative: &str) -> Result<Vec<u8>, String> {
    fs::read(root.join(relative)).map_err(|e| format!("cannot read {relative}: {e}"))
}

/// The record a passing run writes.
fn render_evidence(
    protoc_version: &str,
    archive_verified: Option<&str>,
    tree_sha256: &str,
    generated: &[(&str, String)],
) -> String {
    let protoc = crate::models::json_string(protoc_version);
    let archive = archive_verified.map_or_else(
        || crate::models::json_string("not given: only the binary's version was checked"),
        |sha| crate::models::json_string(&format!("{sha} (equals the support document)")),
    );
    let tree = crate::models::json_string(tree_sha256);
    let files = generated
        .iter()
        .map(|(name, hex)| {
            format!(
                "        {}: {}",
                crate::models::json_string(name),
                crate::models::json_string(hex)
            )
        })
        .collect::<Vec<_>>()
        .join(",\n");
    format!(
        "{{\n  \"version\": 1,\n  \"tools\": {{\n    \"protoc\": {protoc},\n    \"archive\": {archive},\n    \"generator\": \"protobuf-build, locked by third_party/raft-rs/regen/Cargo.lock\",\n    \"command\": \"cargo xtask raft regen-check\"\n  }},\n  \"records\": [\n    {{\n      \"id\": \"raft-regen-check\",\n      \"kind\": \"regen\",\n      \"verdict\": \"PASS\",\n      \"tree_sha256\": {tree},\n      \"generated\": {{\n{files}\n      }}\n    }}\n  ]\n}}\n"
    )
}

fn regen_check(
    root: &Path,
    options: &Options,
    from_env: Option<PathBuf>,
) -> Result<String, String> {
    let protoc = options
        .protoc
        .clone()
        .or(from_env)
        .ok_or_else(|| {
            format!(
                "the regeneration check needs the pinned protoc (pass --protoc <binary> or set SP_PROTOC): it is a lab gate and is never skipped; the archive is recorded in {SUPPORT_DOC}"
            )
        })?;
    if !protoc.is_file() {
        return Err(format!(
            "the protoc binary {} does not exist: unpack {ARCHIVE_NAME} (recorded in {SUPPORT_DOC}) and pass its bin/protoc",
            protoc.display()
        ));
    }
    let archive_verified = match &options.archive {
        None => None,
        Some(path) => {
            let want = recorded_archive_sha256(&String::from_utf8_lossy(&read(root, SUPPORT_DOC)?))
                .ok_or_else(|| format!("{SUPPORT_DOC} records no sha256 for {ARCHIVE_NAME}"))?;
            let bytes = fs::read(path)
                .map_err(|e| format!("cannot read the archive {}: {e}", path.display()))?;
            let got = sha256::hex(&bytes);
            if got != want {
                return Err(format!(
                    "{} has sha256 {got}, {SUPPORT_DOC} records {want}",
                    path.display()
                ));
            }
            Some(got)
        }
    };
    if !root.join(SCRIPT).is_file() {
        return Err(format!("{SCRIPT} is missing"));
    }

    let version = Command::new(&protoc)
        .arg("--version")
        .output()
        .map_err(|e| format!("cannot run {}: {e}", protoc.display()))?;
    if !version.status.success() {
        return Err(format!(
            "`{} --version` failed (exit {:?}): {}",
            protoc.display(),
            version.status.code(),
            String::from_utf8_lossy(&version.stderr).trim()
        ));
    }
    let version = String::from_utf8_lossy(&version.stdout).trim().to_owned();

    let out = Command::new("sh")
        .arg(root.join(SCRIPT))
        .env("PROTOC", &protoc)
        .current_dir(root)
        .output()
        .map_err(|e| format!("cannot run {SCRIPT}: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let all_same = GENERATED
        .iter()
        .all(|f| stdout.lines().any(|l| l == format!("same {f}")));
    if !out.status.success() || !all_same {
        return Err(format!(
            "the regeneration differs from the checked-in code or did not complete (exit {:?}):\n{stdout}{stderr}",
            out.status.code()
        ));
    }

    let tree_sha256 = sha256::hex(&read(root, TREE_HASHES)?);
    let mut generated = Vec::new();
    for name in GENERATED {
        generated.push((
            name,
            sha256::hex(&read(root, &format!("{GENERATED_DIR}/{name}"))?),
        ));
    }
    if let Some(path) = &options.evidence {
        let record = render_evidence(
            &version,
            archive_verified.as_deref(),
            &tree_sha256,
            &generated,
        );
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        }
        fs::write(path, record).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    }
    Ok(format!(
        "ok the regeneration with {version} equals {GENERATED_DIR} ({}); tree sha256 {tree_sha256}",
        GENERATED.join(", ")
    ))
}

/// `cargo xtask raft regen-check ...`.
pub fn run(root: &Path, args: &[String]) -> Result<String, String> {
    match args.split_first() {
        Some((cmd, rest)) if cmd == "regen-check" => regen_check(
            root,
            &parse(rest)?,
            std::env::var_os("SP_PROTOC").map(PathBuf::from),
        ),
        _ => Err(USAGE.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|a| (*a).to_owned()).collect()
    }

    /// A scratch repository: the files `regen_check` reads, and a stub regeneration script that prints `script_output`
    /// and exits with `status`.
    fn scratch(name: &str, script_output: &str, status: i32) -> PathBuf {
        let root = std::env::temp_dir().join(format!("xtask-raft-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for dir in ["third_party/raft-rs/regen", GENERATED_DIR, "docs/support"] {
            fs::create_dir_all(root.join(dir)).expect("mkdir");
        }
        fs::write(root.join(TREE_HASHES), "tree\n").expect("tree");
        for f in GENERATED {
            fs::write(root.join(GENERATED_DIR).join(f), f).expect("generated");
        }
        fs::write(
            root.join(SCRIPT),
            format!("printf '%s' '{script_output}'\nexit {status}\n"),
        )
        .expect("script");
        fs::write(
            root.join(SUPPORT_DOC),
            format!(
                "| protoc | 36.2 | https://x/{ARCHIVE_NAME} | `{}` |\n",
                "a".repeat(64)
            ),
        )
        .expect("doc");
        let protoc = root.join("protoc");
        fs::write(&protoc, "#!/bin/sh\necho 'libprotoc 36.2'\n").expect("protoc");
        root
    }

    #[cfg(unix)]
    fn executable(path: &Path) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    const SAME: &str = "same eraftpb.rs\nsame wrapper_eraftpb.rs\nsame mod.rs\n";

    // obligation: I-rep-3
    #[test]
    fn without_a_protoc_the_gate_fails_and_never_skips() {
        let err = regen_check(Path::new("."), &Options::default(), None).expect_err("must fail");
        assert!(
            err.contains("--protoc") && err.contains("never skipped"),
            "{err}"
        );
        let err = run(Path::new("."), &args(&["regen-check"]));
        // SP_PROTOC may be set where the suite runs; the gate then goes on and fails for another reason or passes.
        if std::env::var_os("SP_PROTOC").is_none() {
            assert!(err.expect_err("must fail").contains("--protoc"));
        }
        let missing = Options {
            protoc: Some(PathBuf::from("/no/such/protoc")),
            ..Options::default()
        };
        let err = regen_check(Path::new("."), &missing, None).expect_err("must fail");
        assert!(err.contains("does not exist"), "{err}");
    }

    // obligation: I-rep-3
    #[test]
    #[cfg(unix)]
    fn a_regeneration_that_equals_the_checked_in_code_passes_and_writes_the_record() {
        let root = scratch("same", SAME, 0);
        executable(&root.join("protoc"));
        let evidence = root.join("out/evidence.json");
        let options = Options {
            protoc: Some(root.join("protoc")),
            evidence: Some(evidence.clone()),
            ..Options::default()
        };
        let line = regen_check(&root, &options, None).expect("passes");
        assert!(
            line.starts_with("ok the regeneration with libprotoc 36.2"),
            "{line}"
        );
        let record = fs::read_to_string(&evidence).expect("record");
        assert!(record.contains("\"verdict\": \"PASS\""), "{record}");
        assert!(record.contains(&format!("\"tree_sha256\": \"{}\"", sha256::hex(b"tree\n"))));
        for f in GENERATED {
            assert!(
                record.contains(&format!("\"{f}\": \"{}\"", sha256::hex(f.as_bytes()))),
                "{record}"
            );
        }
        fs::remove_dir_all(&root).expect("cleanup");
    }

    // obligation: I-rep-3
    #[test]
    #[cfg(unix)]
    fn a_difference_or_an_unfinished_run_fails_the_gate() {
        let root = scratch("differs", "same eraftpb.rs\nDIFFERENT mod.rs\n", 1);
        executable(&root.join("protoc"));
        let options = Options {
            protoc: Some(root.join("protoc")),
            ..Options::default()
        };
        let err = regen_check(&root, &options, None).expect_err("must fail");
        assert!(err.contains("differs"), "{err}");
        fs::remove_dir_all(&root).expect("cleanup");

        // A script that exits 0 without reporting every file as the same is not a pass either.
        let root = scratch("silent", "same eraftpb.rs\n", 0);
        executable(&root.join("protoc"));
        let options = Options {
            protoc: Some(root.join("protoc")),
            ..Options::default()
        };
        assert!(regen_check(&root, &options, None).is_err());
        fs::remove_dir_all(&root).expect("cleanup");
    }

    // obligation: I-rep-3
    #[test]
    #[cfg(unix)]
    fn the_archive_must_equal_the_digest_the_support_document_records() {
        let root = scratch("archive", SAME, 0);
        executable(&root.join("protoc"));
        let zip = root.join("protoc.zip");
        fs::write(&zip, "not the archive").expect("zip");
        let options = Options {
            protoc: Some(root.join("protoc")),
            archive: Some(zip),
            ..Options::default()
        };
        let err = regen_check(&root, &options, None).expect_err("must fail");
        assert!(err.contains("records"), "{err}");
        fs::remove_dir_all(&root).expect("cleanup");
    }

    // obligation: I-rep-3
    #[test]
    fn the_recorded_archive_digest_is_read_from_the_line_that_names_the_archive() {
        let doc = format!(
            "| other | {} |\n| protoc | https://x/{ARCHIVE_NAME} | `{}` |\n",
            "b".repeat(64),
            "c".repeat(64)
        );
        assert_eq!(recorded_archive_sha256(&doc), Some("c".repeat(64)));
        assert_eq!(recorded_archive_sha256("nothing"), None);
        assert!(parse(&args(&["--bogus"])).is_err());
        assert!(parse(&args(&["--protoc"])).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn pkg2_failing_protoc_version_fails_regen_check() {
        let root = scratch("bad-protoc", SAME, 0);
        fs::write(root.join("protoc"), "#!/bin/sh\necho boom >&2\nexit 1\n").expect("protoc");
        executable(&root.join("protoc"));
        let options = Options {
            protoc: Some(root.join("protoc")),
            ..Options::default()
        };
        let err =
            regen_check(&root, &options, None).expect_err("failing protoc --version must fail");
        assert!(err.contains("--version"), "{err}");
        fs::remove_dir_all(&root).expect("cleanup");
    }

    #[test]
    fn pkg2_render_evidence_escapes_json_in_protoc_version() {
        let rendered = render_evidence(
            "libprotoc \"36.2\"\\beta\nline2",
            None,
            &"a".repeat(64),
            &[("eraftpb.rs", "b".repeat(64))],
        );
        let parsed = crate::models::parse_json(&rendered)
            .unwrap_or_else(|e| panic!("invalid JSON: {e}\n{rendered}"));
        let got = parsed
            .get("tools")
            .and_then(|t| t.get("protoc"))
            .and_then(crate::models::Value::as_str);
        assert_eq!(got, Some("libprotoc \"36.2\"\\beta\nline2"));
    }
}
