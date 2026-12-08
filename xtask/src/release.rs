//! `cargo xtask release --version V --out DIR`: static musl binaries of every bin target, built by the canonical
//! `ReleasePlan` (every product package, every target of `rust-toolchain.toml`, default features only), and
//! `BUILD.txt`, which records what they were built from: the commit, the source digest of the tree (the rule in
//! `docs/support/source-digest.md`), the toolchain and the sha256 of each binary.
//!
//! - The tree must be clean (D60): its digest is then the digest of `HEAD`. The digest is taken before the build and
//!   again after it; a build that changed the tree is refused.
//! - The compiler flags are set here and nowhere else (`CARGO_ENCODED_RUSTFLAGS`, which outranks `RUSTFLAGS` and every
//!   `rustflags` of a Cargo configuration): `-C target-feature=+crt-static` and `--remap-path-prefix` of the checkout
//!   to `/build`, so the binary does not carry the path it was built in.
//! - Until a product package has a bin target (Phase 0), the tool `xtask` stands in as the only bin target, so the
//!   reproducibility check has a binary to compare. `BUILD.txt` says so.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::cargo_targets;
use crate::deps::{self, ReleasePlan, TOOL_PACKAGE};
use crate::digest;
use crate::sha256;
use crate::toolchain;

const USAGE: &str = "usage: cargo xtask release --version V --out DIR [--root DIR]";

/// The one release target: the release is linux/amd64 only (D10), linked statically against musl.
pub const TARGET: &str = "x86_64-unknown-linux-musl";

const CODEGEN_FLAGS: [&str; 2] = ["-C", "target-feature=+crt-static"];

/// The prefix the checkout path is mapped to in the binary.
const REMAP_TO: &str = "/build";

/// A version that is safe to write into `BUILD.txt` and a file name: ASCII letters, digits and `.+-_`, starting with a
/// letter or a digit.
fn valid_version(version: &str) -> bool {
    version.starts_with(|c: char| c.is_ascii_alphanumeric())
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-' | '_'))
}

struct Args {
    version: String,
    out: PathBuf,
    root: Option<PathBuf>,
}

fn parse(args: &[String]) -> Result<Args, String> {
    deps::release_args(args)?;
    let (mut version, mut out, mut root) = (None, None, None);
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = || it.next().cloned().ok_or_else(|| USAGE.to_owned());
        match arg.as_str() {
            "--version" => version = Some(value()?),
            "--out" => out = Some(PathBuf::from(value()?)),
            "--root" => root = Some(PathBuf::from(value()?)),
            _ => return Err(USAGE.to_owned()),
        }
    }
    let version = version.ok_or_else(|| USAGE.to_owned())?;
    if !valid_version(&version) {
        return Err(format!(
            "version `{version}` is not letters, digits and . + - _ starting with a letter or digit"
        ));
    }
    Ok(Args {
        version,
        out: out.ok_or_else(|| USAGE.to_owned())?,
        root,
    })
}

/// What the build runs: the cargo arguments and the `(package, binary)` pairs it produces.
#[derive(Debug, PartialEq, Eq)]
struct Build {
    args: Vec<String>,
    bins: Vec<(String, String)>,
    /// True when the tool stands in because no product package has a bin target.
    smoke: bool,
}

/// The canonical plan, and the bin targets of its product packages; with none, the tool's own bin targets.
fn build_plan(plan: &ReleasePlan, workspace_bins: &[(String, String)]) -> Result<Build, String> {
    if let Some(other) = plan.targets.iter().find(|t| t.as_str() != TARGET) {
        return Err(format!(
            "rust-toolchain.toml lists the target {other}: the release is {TARGET} only (decision D10)"
        ));
    }
    let mut args = plan.build_args();
    let mut bins: Vec<(String, String)> = workspace_bins
        .iter()
        .filter(|(package, _)| plan.packages.contains(package))
        .cloned()
        .collect();
    let smoke = bins.is_empty();
    if smoke {
        bins = workspace_bins
            .iter()
            .filter(|(package, _)| package == TOOL_PACKAGE)
            .cloned()
            .collect();
        args.extend(["-p".to_owned(), TOOL_PACKAGE.to_owned()]);
    }
    if bins.is_empty() {
        return Err("the workspace has no bin target to release".to_owned());
    }
    Ok(Build { args, bins, smoke })
}

/// `CARGO_ENCODED_RUSTFLAGS` for a build of the checkout at `root`: flags separated by U+001F.
fn encoded_rustflags(root: &Path) -> String {
    let mut flags: Vec<String> = CODEGEN_FLAGS.map(str::to_owned).to_vec();
    flags.push(format!("--remap-path-prefix={}={REMAP_TO}", root.display()));
    flags.join("\u{1f}")
}

/// Fails unless `elf` is a statically linked 64-bit little-endian ELF executable: it names no program interpreter.
fn require_static(name: &str, elf: &[u8]) -> Result<(), String> {
    let bad = |why: &str| format!("{name} is not a static x86-64 executable: {why}");
    let field = |at: usize, len: usize| at.checked_add(len).and_then(|end| elf.get(at..end));
    let u16_at =
        |at: usize| field(at, 2).and_then(|b| Some(u16::from_le_bytes(b.try_into().ok()?)));
    let u32_at =
        |at: usize| field(at, 4).and_then(|b| Some(u32::from_le_bytes(b.try_into().ok()?)));
    let u64_at =
        |at: usize| field(at, 8).and_then(|b| Some(u64::from_le_bytes(b.try_into().ok()?)));
    // EI_CLASS 2 (64-bit), EI_DATA 1 (little endian), e_machine 62 (x86-64)
    if elf.get(..4) != Some(b"\x7fELF") || elf.get(4) != Some(&2) || elf.get(5) != Some(&1) {
        return Err(bad("not a 64-bit little-endian ELF file"));
    }
    if u16_at(18) != Some(62) {
        return Err(bad("another machine"));
    }
    let (Some(phoff), Some(phentsize), Some(phnum)) = (u64_at(32), u16_at(54), u16_at(56)) else {
        return Err(bad("truncated header"));
    };
    for index in 0..u64::from(phnum) {
        let at = usize::try_from(phoff.saturating_add(index * u64::from(phentsize)))
            .map_err(|_| bad("program header out of range"))?;
        let Some(kind) = u32_at(at) else {
            return Err(bad("truncated program headers"));
        };
        const PT_INTERP: u32 = 3;
        if kind == PT_INTERP {
            return Err(bad("it names a program interpreter (dynamic linking)"));
        }
    }
    Ok(())
}

/// The facts `BUILD.txt` records.
struct Record<'a> {
    version: &'a str,
    commit: &'a str,
    digest: &'a str,
    /// The lines of `rustc -vV`.
    rustc: &'a str,
    cargo: &'a str,
    cargo_args: &'a [String],
    smoke: bool,
    /// `(file name, sha256 hex)`, in the order written.
    binaries: &'a [(String, String)],
}

/// The text of `BUILD.txt`. It names no path of the machine and no time: two builds of one commit with one toolchain
/// write the same file.
fn build_txt(record: &Record) -> String {
    let mut text = format!(
        "soundpost release build\nversion: {}\ncommit: {}\nsource-digest: {}\ntarget: {TARGET}\n",
        record.version, record.commit, record.digest
    );
    for (n, line) in record.rustc.lines().enumerate() {
        if n == 0 {
            text.push_str(&format!("rustc: {line}\n"));
        } else if let Some((key, value)) = line.split_once(": ") {
            text.push_str(&format!(
                "rustc-{}: {value}\n",
                key.to_ascii_lowercase().replace(' ', "-")
            ));
        }
    }
    text.push_str(&format!("cargo: {}\n", record.cargo.trim()));
    text.push_str(&format!(
        "rustflags: {} --remap-path-prefix=<checkout>={REMAP_TO}\n",
        CODEGEN_FLAGS.join(" ")
    ));
    text.push_str(&format!("cargo-args: {}\n", record.cargo_args.join(" ")));
    if record.smoke {
        text.push_str("note: no product package has a bin target yet; the tool binary stands in\n");
    }
    text.push_str("sha256:\n");
    for (name, sum) in record.binaries {
        text.push_str(&format!("{sum}  bin/{name}\n"));
    }
    text
}

fn cargo_program() -> OsString {
    std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into())
}

fn rustc_program() -> PathBuf {
    PathBuf::from(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
}

/// `cargo xtask release --version V --out DIR [--root DIR]`.
pub fn run(default_root: &Path, args: &[String]) -> Result<String, String> {
    let parsed = parse(args)?;
    let root = parsed.root.unwrap_or_else(|| default_root.to_path_buf());
    let read = |name: &str| {
        fs::read_to_string(root.join(name)).map_err(|e| format!("cannot read {name}: {e}"))
    };
    let (lock, toolchain_toml) = (read("Cargo.lock")?, read("rust-toolchain.toml")?);
    let plan = ReleasePlan::new_for_root(&root, &lock, &toolchain_toml)?;

    digest::require_clean(&root)?;
    let commit = digest::head_commit(&root)?;
    let before = digest::source_digest(&root).map_err(|e| e.to_string())?;

    let rustc = rustc_program();
    toolchain::verify(&rustc, &toolchain::pinned_channel(&toolchain_toml)?)?;
    let rustc_text = toolchain::output(&rustc, &["-vV"])?;
    let cargo = cargo_program();
    let cargo_text = toolchain::output(Path::new(&cargo), &["-V"])?;

    if parsed.out.join("BUILD.txt").exists() {
        return Err(format!(
            "{} already holds a release; choose an empty directory",
            parsed.out.display()
        ));
    }
    let workspace = cargo_targets::bins(&root, &cargo)?;
    let build = build_plan(&plan, &workspace.bins)?;
    let canonical_root = root
        .canonicalize()
        .map_err(|e| format!("cannot resolve {}: {e}", root.display()))?;
    let status = Command::new(&cargo)
        .current_dir(&root)
        .args(&build.args)
        .env(
            "CARGO_ENCODED_RUSTFLAGS",
            encoded_rustflags(&canonical_root),
        )
        .env("CARGO_INCREMENTAL", "0")
        .status()
        .map_err(|e| format!("cannot run cargo: {e}"))?;
    if !status.success() {
        return Err(format!("`cargo {}` failed: {status}", build.args.join(" ")));
    }

    let after = digest::source_digest(&root).map_err(|e| e.to_string())?;
    if after != before {
        return Err(
            "the source tree changed while the release was built; its digest no longer names what was built"
                .to_owned(),
        );
    }

    let built_dir = workspace.target_directory.join(TARGET).join("release");
    let bin_dir = parsed.out.join("bin");
    fs::create_dir_all(&bin_dir)
        .map_err(|e| format!("cannot create {}: {e}", bin_dir.display()))?;
    let mut binaries = Vec::new();
    for (_, name) in &build.bins {
        let built = built_dir.join(name);
        let bytes =
            fs::read(&built).map_err(|e| format!("cannot read {}: {e}", built.display()))?;
        require_static(name, &bytes)?;
        let placed = bin_dir.join(name);
        fs::write(&placed, &bytes)
            .map_err(|e| format!("cannot write {}: {e}", placed.display()))?;
        set_executable(&placed)?;
        binaries.push((name.clone(), sha256::hex(&bytes)));
    }
    binaries.sort();
    let digest_hex = sha256::to_hex(&after);
    let text = build_txt(&Record {
        version: &parsed.version,
        commit: &commit,
        digest: &digest_hex,
        rustc: &rustc_text,
        cargo: &cargo_text,
        cargo_args: &build.args,
        smoke: build.smoke,
        binaries: &binaries,
    });
    let build_txt_path = parsed.out.join("BUILD.txt");
    fs::write(&build_txt_path, text)
        .map_err(|e| format!("cannot write {}: {e}", build_txt_path.display()))?;
    Ok(format!(
        "released {} binaries to {} (source digest {digest_hex})",
        binaries.len(),
        parsed.out.display()
    ))
}

#[cfg(unix)]
fn set_executable(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("cannot chmod {}: {e}", path.display()))
}

#[cfg(not(unix))]
fn set_executable(_path: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    fn plan(packages: &[&str], targets: &[&str]) -> ReleasePlan {
        ReleasePlan {
            packages: strings(packages),
            targets: strings(targets),
        }
    }

    fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
        items
            .iter()
            .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
            .collect()
    }

    // obligation: I-digest-5
    #[test]
    fn the_release_arguments_need_a_safe_version_and_an_output_directory() {
        let ok = parse(&strings(&["--version", "1.2.3-rc.1+b5", "--out", "o"])).expect("parses");
        assert_eq!(ok.version, "1.2.3-rc.1+b5");
        for bad in [
            &["--out", "o"][..],
            &["--version", "1"],
            &["--version", "", "--out", "o"],
            &["--version", "-1", "--out", "o"],
            &["--version", "1 2", "--out", "o"],
            &["--version", "1\n2", "--out", "o"],
            &["--version", "../1", "--out", "o"],
            &["--version", "1", "--out", "o", "extra"],
        ] {
            assert!(parse(&strings(bad)).is_err(), "{bad:?} must be refused");
        }
    }

    // obligation: I-digest-5
    #[test]
    fn the_release_builds_the_canonical_plan_and_the_product_binaries() {
        let plan = plan(&["sp-core", "sp-server"], &[TARGET]);
        let bins = pairs(&[
            ("sp-server", "soundpost"),
            ("sp-core", "helper"),
            ("xtask", "xtask"),
        ]);
        let build = build_plan(&plan, &bins).expect("plan");
        assert_eq!(build.args, plan.build_args());
        assert!(!build.smoke);
        assert_eq!(
            build.bins,
            pairs(&[("sp-server", "soundpost"), ("sp-core", "helper")])
        );
        assert!(
            build
                .args
                .join(" ")
                .contains("--release --locked --offline"),
            "{:?}",
            build.args
        );
    }

    // obligation: I-digest-5
    #[test]
    fn without_a_product_binary_the_tool_stands_in_and_the_record_says_so() {
        let plan = plan(&["sp-model"], &[TARGET]);
        let build = build_plan(&plan, &pairs(&[("xtask", "xtask")])).expect("smoke plan");
        assert!(build.smoke);
        assert_eq!(build.bins, pairs(&[("xtask", "xtask")]));
        assert!(
            build.args.join(" ").ends_with("-p xtask"),
            "{:?}",
            build.args
        );
        // nothing to release at all, and a target that is not the release target, are errors
        assert!(build_plan(&plan, &[]).is_err());
        let other = self::plan(&["sp-model"], &["x86_64-unknown-linux-gnu"]);
        assert!(build_plan(&other, &pairs(&[("xtask", "xtask")])).is_err());
    }

    // obligation: I-digest-5
    #[test]
    fn the_flags_make_a_static_build_without_the_checkout_path() {
        let flags = encoded_rustflags(Path::new("/home/sp/src/lane"));
        let parts: Vec<&str> = flags.split('\u{1f}').collect();
        assert_eq!(
            parts,
            [
                "-C",
                "target-feature=+crt-static",
                "--remap-path-prefix=/home/sp/src/lane=/build"
            ]
        );
    }

    // obligation: I-digest-5
    #[test]
    fn build_txt_records_toolchain_digest_and_binary_hashes_and_no_machine_path() {
        let args = strings(&["build", "--release", "--target", TARGET]);
        let binaries = pairs(&[("xtask", "aa")]);
        let text = build_txt(&Record {
            version: "0.0.1",
            commit: "c0ffee",
            digest: "d1",
            rustc: "rustc 1.100.1 (20ddd0171 2026-11-25)\nbinary: rustc\nhost: x86_64-unknown-linux-gnu\nLLVM version: 23.1.5\n",
            cargo: "cargo 1.100.1 (abc 2026-11-01)\n",
            cargo_args: &args,
            smoke: true,
            binaries: &binaries,
        });
        let want = "soundpost release build\n\
            version: 0.0.1\n\
            commit: c0ffee\n\
            source-digest: d1\n\
            target: x86_64-unknown-linux-musl\n\
            rustc: rustc 1.100.1 (20ddd0171 2026-11-25)\n\
            rustc-binary: rustc\n\
            rustc-host: x86_64-unknown-linux-gnu\n\
            rustc-llvm-version: 23.1.5\n\
            cargo: cargo 1.100.1 (abc 2026-11-01)\n\
            rustflags: -C target-feature=+crt-static --remap-path-prefix=<checkout>=/build\n\
            cargo-args: build --release --target x86_64-unknown-linux-musl\n\
            note: no product package has a bin target yet; the tool binary stands in\n\
            sha256:\n\
            aa  bin/xtask\n";
        assert_eq!(text, want);
    }

    /// A minimal ELF64 header with the given program header types.
    fn elf(machine: u16, kinds: &[u32]) -> Vec<u8> {
        let mut bytes = vec![0u8; 64];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 2;
        bytes[5] = 1;
        bytes[18..20].copy_from_slice(&machine.to_le_bytes());
        bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
        bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&(kinds.len() as u16).to_le_bytes());
        for kind in kinds {
            let mut header = vec![0u8; 56];
            header[..4].copy_from_slice(&kind.to_le_bytes());
            bytes.extend(header);
        }
        bytes
    }

    // obligation: I-digest-5
    #[test]
    fn a_binary_that_names_a_program_interpreter_is_not_static() {
        assert!(require_static("a", &elf(62, &[1, 2, 6])).is_ok());
        for (why, bytes) in [
            ("interpreter", elf(62, &[1, 3, 1])),
            ("machine", elf(183, &[1])),
            ("not elf", b"#!/bin/sh\n".to_vec()),
            ("truncated", elf(62, &[1, 1])[..70].to_vec()),
        ] {
            assert!(require_static("a", &bytes).is_err(), "{why}");
        }
    }
}
