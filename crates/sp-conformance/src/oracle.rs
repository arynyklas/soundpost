// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Isolated OCI oracle runner (`oracle`, `compare`, `release`, `smoke`, `normalize`,
//! `adapter`, `source-audit`) enforcing digest-locked images (or byte-for-byte verified
//! `content_identity` rebuilt images), strict container sandboxing, bounded I/O, and
//! fail-closed release-gate provenance (`O63-1`, `C06-4`, `D8-9`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::compare::{OrderingFreedom, SemanticResult, compare};
use crate::manifest::{
    ContentIdentity, ReleasePolicy, SourceLock, SourceProfile, expected_commit, load_inventory,
    read_locked_json, sha256_hex, validate_source_lock,
};
pub use crate::normalize::{NormalizeReport, NormalizeRow, run_normalize};
pub use crate::smoke::{SmokeReport, run_smoke, run_smoke_with_root};

pub(crate) const MAX_ORACLE_OUTPUT_BYTES: usize = 16 << 20;
pub const IDENTITY_BASIS_CONTENT: &str = "content-identity";
static ORACLE_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug)]
struct ResolvedImage {
    image_ref: String,
    rebuilt: bool,
}

static IMAGE_RESOLUTION_CACHE: LazyLock<Mutex<BTreeMap<String, ResolvedImage>>> =
    LazyLock::new(|| Mutex::new(BTreeMap::new()));

/// Provenance tag distinguishing digest-locked OCI oracle observations from offline
/// recorded native observations (`O63-1`).
///
/// The release gate REQUIRES `OciOracle` for every release-blocking row and refuses
/// `NativeRecorded` as a substitute.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationProvenance {
    OciOracle,
    NativeRecorded,
}

/// Request to invoke one digest-locked isolated OCI oracle container.
#[derive(Clone, Debug)]
pub struct OracleRun {
    pub profile: SourceProfile,
    pub input: Vec<u8>,
    pub configuration: Vec<u8>,
    pub runtime: String,
}

/// Builds the hardened OCI container command-line arguments matching `internal/conformance/query/oracle.go`.
pub fn build_oci_run_args(
    fixture_dir: &Path,
    cidfile: &Path,
    image: &str,
    extra_args: &[String],
) -> Vec<String> {
    let mut args = vec![
        "run".to_owned(),
        "--rm".to_owned(),
        format!("--cidfile={}", cidfile.display()),
        "--network=none".to_owned(),
        "--read-only".to_owned(),
        "--cap-drop=ALL".to_owned(),
        "--security-opt=no-new-privileges".to_owned(),
        "--pids-limit=128".to_owned(),
        "--memory=512m".to_owned(),
        "--cpus=1".to_owned(),
        "--user=65534:65534".to_owned(),
        "--tmpfs=/tmp:rw,noexec,nosuid,size=268435456".to_owned(),
        format!(
            "--mount=type=bind,src={},dst=/fixture,readonly",
            fixture_dir.display()
        ),
        "-i".to_owned(),
        image.to_owned(),
    ];
    args.extend(extra_args.iter().cloned());
    args
}

pub(crate) fn read_bounded(mut reader: impl Read, limit: usize) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let take_limit = (limit as u64).saturating_add(1);
    reader
        .by_ref()
        .take(take_limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read oracle stream: {e}"))?;
    if buf.len() > limit {
        return Err(format!("oracle output exceeded {limit} byte bound"));
    }
    Ok(buf)
}

pub(crate) fn cleanup_container(runtime: &str, cidfile: &Path) {
    let Ok(raw) = fs::read_to_string(cidfile) else {
        return;
    };
    let cid = raw.trim();
    if cid.len() != 64 || !cid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return;
    }
    let _ = Command::new(runtime)
        .args(["rm", "--force", cid])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn runtime_output(runtime: &str, args: &[&str]) -> Result<(Vec<u8>, String, bool), String> {
    let out = Command::new(runtime)
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("exec {runtime} {}: {e}", args.join(" ")))?;
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    Ok((out.stdout, stderr, out.status.success()))
}

fn image_absent(stderr: &str) -> bool {
    let s = stderr.to_ascii_lowercase();
    s.contains("no such image") || s.contains("no such object") || s.contains("image not known")
}

fn validate_content_identity(want: &ContentIdentity) -> Result<(), String> {
    if want.architecture != "linux/amd64" || want.entrypoint.is_empty() || want.files.is_empty() {
        return Err("content identity needs linux/amd64, an entrypoint, and files".to_owned());
    }
    let mut seen = BTreeSet::new();
    for f in &want.files {
        let valid_sha = f.sha256.len() == 64
            && f.sha256
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !f.path.starts_with('/')
            || f.path.contains("//")
            || f.path.contains("/../")
            || f.path.ends_with("/..")
            || !valid_sha
            || !seen.insert(f.path.as_str())
        {
            return Err(format!(
                "content identity file {:?} is not an absolute clean unique path with a sha256",
                f.path
            ));
        }
    }
    Ok(())
}

fn parse_tar_octal(field: &[u8]) -> Result<u64, String> {
    if !field.is_empty() && (field[0] & 0x80) != 0 {
        // GNU/POSIX base-256 positive integer extension
        let mut val = 0u64;
        for (i, &b) in field.iter().enumerate() {
            let byte = if i == 0 { b & 0x7f } else { b };
            val = val
                .checked_shl(8)
                .and_then(|v| v.checked_add(u64::from(byte)))
                .ok_or_else(|| "tar size overflow".to_owned())?;
        }
        return Ok(val);
    }
    let trimmed = field
        .iter()
        .copied()
        .take_while(|&b| b != 0)
        .collect::<Vec<u8>>();
    let s = std::str::from_utf8(&trimmed)
        .map_err(|_| "non-utf8 tar octal".to_owned())?
        .trim();
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).map_err(|e| format!("bad tar octal {s:?}: {e}"))
}

const MAX_TAR_META_BYTES: u64 = 1 << 20;

fn hash_single_tar_file(mut r: impl Read, expected_name: &str) -> Result<String, String> {
    let mut header = [0u8; 512];
    let mut pax_path: Option<String> = None;
    let mut pax_size: Option<u64> = None;
    let mut gnu_longname: Option<String> = None;
    let mut hashed: Option<String> = None;

    loop {
        match r.read_exact(&mut header) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(format!("read tar header: {e}")),
        }
        if header.iter().all(|&b| b == 0) {
            break;
        }
        let typeflag = header[156];
        let raw_size = parse_tar_octal(&header[124..136])?;
        let pad = (512 - (raw_size % 512)) % 512;

        if typeflag == b'x' || typeflag == b'g' || typeflag == b'L' {
            if raw_size > MAX_TAR_META_BYTES {
                return Err(format!(
                    "tar metadata header ({}) exceeds {} byte bound",
                    typeflag as char, MAX_TAR_META_BYTES
                ));
            }
            let mut meta_buf = vec![0u8; raw_size as usize];
            r.read_exact(&mut meta_buf)
                .map_err(|e| format!("read tar metadata header: {e}"))?;
            if pad > 0 {
                let mut skip = [0u8; 512];
                r.read_exact(&mut skip[..pad as usize])
                    .map_err(|e| format!("read tar metadata pad: {e}"))?;
            }
            if typeflag == b'x' {
                let txt = String::from_utf8_lossy(&meta_buf);
                for line in txt.lines() {
                    if let Some((_, kv)) = line.split_once(' ') {
                        if let Some(p) = kv.strip_prefix("path=") {
                            pax_path = Some(p.to_owned());
                        } else if let Some(sz) = kv.strip_prefix("size=")
                            && let Ok(n) = sz.parse::<u64>()
                        {
                            pax_size = Some(n);
                        }
                    }
                }
            } else if typeflag == b'L' {
                let trimmed = meta_buf
                    .iter()
                    .copied()
                    .take_while(|&b| b != 0)
                    .collect::<Vec<u8>>();
                gnu_longname = Some(String::from_utf8_lossy(&trimmed).into_owned());
            }
            continue;
        }

        if hashed.is_some() {
            return Err(format!("copied archive holds more than {expected_name:?}"));
        }

        let name = if let Some(p) = pax_path.take() {
            let _ = gnu_longname.take();
            p
        } else if let Some(g) = gnu_longname.take() {
            g
        } else {
            let raw_name = header[0..100]
                .iter()
                .copied()
                .take_while(|&b| b != 0)
                .collect::<Vec<u8>>();
            let raw_prefix = header[345..500]
                .iter()
                .copied()
                .take_while(|&b| b != 0)
                .collect::<Vec<u8>>();
            let n = String::from_utf8_lossy(&raw_name);
            let p = String::from_utf8_lossy(&raw_prefix);
            if p.is_empty() {
                n.into_owned()
            } else {
                format!("{p}/{n}")
            }
        };
        let size = pax_size.take().unwrap_or(raw_size);

        if (typeflag != b'0' && typeflag != 0) || name != expected_name {
            return Err(format!(
                "copied archive entry {name:?} (type {}) is not regular file {expected_name:?}",
                typeflag as char
            ));
        }

        let mut hasher = Sha256::new();
        let mut remaining = size;
        let mut chunk = [0u8; 16384];
        while remaining > 0 {
            let want = (remaining as usize).min(chunk.len());
            r.read_exact(&mut chunk[..want])
                .map_err(|e| format!("read tar file payload: {e}"))?;
            hasher.update(&chunk[..want]);
            remaining -= want as u64;
        }
        let actual_pad = (512 - (size % 512)) % 512;
        if actual_pad > 0 {
            let mut skip = [0u8; 512];
            r.read_exact(&mut skip[..actual_pad as usize])
                .map_err(|e| format!("read tar file pad: {e}"))?;
        }
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for b in digest {
            use core::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        hashed = Some(hex);
    }

    hashed.ok_or_else(|| format!("copied archive missing regular file {expected_name:?}"))
}

fn copied_file_sha256(runtime: &str, cid: &str, file_path: &str) -> Result<String, String> {
    let src = format!("{cid}:{file_path}");
    let mut child = Command::new(runtime)
        .args(["cp", "-L", &src, "-"])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn {runtime} cp: {e}"))?;

    let expected_name = file_path.rsplit('/').next().unwrap_or(file_path);
    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();

    let (hash_res, stderr_res) = std::thread::scope(|s| {
        let err_h = s.spawn(move || match child_stderr {
            Some(ep) => read_bounded(ep, 64 << 10),
            None => Ok(Vec::new()),
        });
        let h_res = match child_stdout {
            Some(mut op) => {
                let res = hash_single_tar_file(&mut op, expected_name);
                let _ = std::io::copy(&mut op, &mut std::io::sink());
                res
            }
            None => Err("missing cp stdout".to_owned()),
        };
        let e_res = err_h
            .join()
            .unwrap_or_else(|_| Err("cp stderr thread panicked".to_owned()));
        (h_res, e_res)
    });

    let status = child.wait().map_err(|e| format!("wait cp: {e}"))?;
    if !status.success() {
        let stderr = stderr_res.unwrap_or_default();
        return Err(format!(
            "cp {file_path} failed ({status}): {}",
            String::from_utf8_lossy(&stderr).trim()
        ));
    }
    hash_res
}

fn prove_image_files(
    runtime: &str,
    image_id: &str,
    files: &[crate::manifest::ContentFileHash],
) -> Result<(), String> {
    let (out, stderr, ok) = runtime_output(runtime, &["create", "--network=none", image_id])?;
    if !ok {
        return Err(format!("create {image_id}: {}", stderr.trim()));
    }
    let cid = String::from_utf8_lossy(&out).trim().to_owned();
    if cid.len() != 64 || !cid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("create: unexpected container id {cid:?}"));
    }
    let res = (|| -> Result<(), String> {
        for f in files {
            let sum = copied_file_sha256(runtime, &cid, &f.path)
                .map_err(|e| format!("{}: {e}", f.path))?;
            if sum != f.sha256 {
                return Err(format!(
                    "{} is sha256:{sum}, lock pins sha256:{}",
                    f.path, f.sha256
                ));
            }
        }
        Ok(())
    })();
    let _ = runtime_output(runtime, &["rm", "--force", &cid]);
    res
}

/// Resolves the OCI image reference to execute for `locked_id`, matching
/// `internal/conformance/query/oracle_image.go`.
///
/// - If the daemon already holds `locked_id`, returns `(locked_id, false)`.
/// - If the daemon positively reports `locked_id` absent and `want` is present,
///   inspects `tag`, verifies `linux/amd64`, exact `entrypoint`, and the SHA-256
///   of every file in `want.files` byte-for-byte via `docker create` + `docker cp -L`,
///   and returns `(resolved_id, true)`.
/// - Otherwise leaves `locked_id` in place so downstream `run` fails or succeeds directly.
pub fn resolve_oracle_image(
    runtime: &str,
    locked_id: &str,
    tag: &str,
    want: Option<&ContentIdentity>,
) -> Result<(String, bool), String> {
    let key = format!("{runtime}\0{locked_id}\0{tag}");
    if let Ok(cache) = IMAGE_RESOLUTION_CACHE.lock()
        && let Some(hit) = cache.get(&key)
    {
        return Ok((hit.image_ref.clone(), hit.rebuilt));
    }

    let (_, stderr, ok) = runtime_output(
        runtime,
        &["image", "inspect", "--format", "{{.Id}}", locked_id],
    )?;
    if ok {
        let resolved = ResolvedImage {
            image_ref: locked_id.to_owned(),
            rebuilt: false,
        };
        if let Ok(mut cache) = IMAGE_RESOLUTION_CACHE.lock() {
            cache.insert(key, resolved.clone());
        }
        return Ok((resolved.image_ref, resolved.rebuilt));
    }

    let Some(want) = want else {
        return Ok((locked_id.to_owned(), false));
    };
    if !image_absent(&stderr) {
        return Ok((locked_id.to_owned(), false));
    }

    validate_content_identity(want).map_err(|e| format!("oracle image {tag}: {e}"))?;

    let (raw, stderr2, ok2) = runtime_output(runtime, &["image", "inspect", tag])?;
    if !ok2 {
        if image_absent(&stderr2) {
            return Err(format!(
                "locked oracle image {locked_id} is not on this daemon and no image {tag} was built from the pinned inputs"
            ));
        }
        return Err(format!("inspect {tag}: {}", stderr2.trim()));
    }

    #[derive(Deserialize)]
    struct InspectedConfig {
        #[serde(rename = "Entrypoint", default)]
        entrypoint: Vec<String>,
    }
    #[derive(Deserialize)]
    struct InspectedImage {
        #[serde(rename = "Id")]
        id: String,
        #[serde(rename = "Os")]
        os: String,
        #[serde(rename = "Architecture")]
        architecture: String,
        #[serde(rename = "Config")]
        config: InspectedConfig,
    }

    let inspected: Vec<InspectedImage> = serde_json::from_slice(&raw)
        .map_err(|e| format!("inspect {tag}: unreadable runtime JSON: {e}"))?;
    if inspected.len() != 1 || !inspected[0].id.starts_with("sha256:") {
        return Err(format!("inspect {tag}: unexpected image list"));
    }
    let got = &inspected[0];
    let got_platform = format!("{}/{}", got.os, got.architecture);
    if got_platform != want.architecture {
        return Err(format!(
            "oracle image {tag} is {got_platform}, lock pins {}",
            want.architecture
        ));
    }
    if got.config.entrypoint != want.entrypoint {
        return Err(format!(
            "oracle image {tag} has entrypoint {:?}, lock pins {:?}",
            got.config.entrypoint, want.entrypoint
        ));
    }
    prove_image_files(runtime, &got.id, &want.files).map_err(|e| {
        format!(
            "oracle image {tag} ({}) is not the pinned oracle: {e}",
            got.id
        )
    })?;

    let resolved = ResolvedImage {
        image_ref: got.id.clone(),
        rebuilt: true,
    };
    if let Ok(mut cache) = IMAGE_RESOLUTION_CACHE.lock() {
        cache.insert(key, resolved.clone());
    }
    Ok((resolved.image_ref, resolved.rebuilt))
}

/// Resolves a profile's configuration file path against both CWD and `query_dir`.
pub(crate) fn read_profile_configuration(
    profile: &SourceProfile,
    query_dir: &Path,
) -> Result<Vec<u8>, String> {
    let direct = Path::new(&profile.configuration_path);
    if direct.is_file() {
        return fs::read(direct).map_err(|e| format!("read {}: {e}", direct.display()));
    }
    let stripped = profile
        .configuration_path
        .strip_prefix("conformance/query/")
        .unwrap_or(&profile.configuration_path);
    let rel = query_dir.join(stripped);
    fs::read(&rel).map_err(|e| format!("read {}: {e}", rel.display()))
}

/// Invokes a digest-locked (or content-identity verified) OCI oracle container via `run.runtime`.
/// Fails closed if the profile, image digest, configuration SHA-256, runtime path, output bound,
/// or returned upstream revision/profile identity does not match the source lock.
pub fn run_oracle(run: &OracleRun) -> Result<SemanticResult, String> {
    if expected_commit(&run.profile.id) != Some(run.profile.commit.as_str()) {
        return Err(format!(
            "unknown oracle profile identity {}",
            run.profile.id
        ));
    }
    let art = run
        .profile
        .artifact
        .as_ref()
        .ok_or_else(|| "missing digest-locked isolated oracle artifact".to_owned())?;
    if art.adapter != "oci-semantic-json-v1"
        || art.architecture != "linux/amd64"
        || art.path != format!("sha256:{}", art.sha256)
        || art.sha256.len() != 64
        || !art
            .sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("invalid digest-locked OCI artifact metadata".to_owned());
    }
    let runtime_path = Path::new(&run.runtime);
    if !runtime_path.is_absolute() {
        return Err("absolute OCI runtime path required".to_owned());
    }
    let cfg_sha = sha256_hex(&run.configuration);
    if cfg_sha != art.configuration_sha256 {
        return Err(format!(
            "oracle configuration digest mismatch: got {cfg_sha}, want {}",
            art.configuration_sha256
        ));
    }
    if run.input.is_empty() || serde_json::from_slice::<serde_json::Value>(&run.input).is_err() {
        return Err("valid authored JSON oracle input required".to_owned());
    }

    let tag = format!("soundpost-oracle-{}:current", run.profile.id);
    let (image_ref, rebuilt) =
        resolve_oracle_image(&run.runtime, &art.path, &tag, art.content_identity.as_ref())?;

    let seq = ORACLE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_dir = std::env::temp_dir().join(format!(
        "sp-oracle-{}-{seq}-{}",
        std::process::id(),
        &sha256_hex(&run.input)[..12]
    ));
    fs::create_dir_all(&tmp_dir).map_err(|e| format!("create tmp fixture dir: {e}"))?;
    let cfg_file = tmp_dir.join("configuration");
    fs::write(&cfg_file, &run.configuration)
        .map_err(|e| format!("write oracle configuration: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o755));
        let _ = fs::set_permissions(&cfg_file, fs::Permissions::from_mode(0o444));
    }
    let cidfile = tmp_dir.join("container-id");

    let args = build_oci_run_args(&tmp_dir, &cidfile, &image_ref, &art.args);
    let mut child = Command::new(&run.runtime)
        .args(&args)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            let _ = fs::remove_dir_all(&tmp_dir);
            format!("spawn OCI runtime {}: {e}", run.runtime)
        })?;

    let child_stdin = child.stdin.take();
    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();
    let input_ref = run.input.as_slice();

    let (stdout_res, stderr_res) = std::thread::scope(|s| {
        let stdin_handle = s.spawn(move || {
            if let Some(mut stdin) = child_stdin {
                let _ = stdin.write_all(input_ref);
            }
        });
        let stderr_handle = s.spawn(move || match child_stderr {
            Some(err_pipe) => read_bounded(err_pipe, MAX_ORACLE_OUTPUT_BYTES),
            None => Ok(Vec::new()),
        });
        let out_res = match child_stdout {
            Some(out_pipe) => read_bounded(out_pipe, MAX_ORACLE_OUTPUT_BYTES),
            None => Ok(Vec::new()),
        };
        let _ = stdin_handle.join();
        let err_res = stderr_handle
            .join()
            .unwrap_or_else(|_| Err("oracle stderr thread panicked".to_owned()));
        (out_res, err_res)
    });

    let status_res = child.wait().map_err(|e| format!("wait OCI runtime: {e}"));
    cleanup_container(&run.runtime, &cidfile);
    let _ = fs::remove_dir_all(&tmp_dir);

    let status = status_res?;
    let stdout_bytes = stdout_res?;
    let stderr_bytes = stderr_res?;
    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        return Err(format!("isolated oracle failed ({status}): {stderr}"));
    }
    let mut res: SemanticResult = serde_json::from_slice(&stdout_bytes)
        .map_err(|e| format!("invalid oracle SemanticResult JSON: {e}"))?;
    let Some(ref mut oracle) = res.oracle else {
        return Err("oracle returned no verified build identity".to_owned());
    };
    if res.kind.is_empty()
        || oracle.profile != run.profile.id
        || oracle.revision.len() < 7
        || !run.profile.commit.starts_with(&oracle.revision)
    {
        return Err(format!(
            "oracle identity mismatch: got {}/{}",
            oracle.profile, oracle.revision
        ));
    }
    oracle.image_sha256 = art.sha256.clone();
    oracle.configuration_sha256 = art.configuration_sha256.clone();
    if rebuilt {
        oracle.resolved_image_id = image_ref;
        oracle.identity_basis = IDENTITY_BASIS_CONTENT.to_owned();
    }
    Ok(res)
}

/// Result of executing a locked OCI oracle sanity suite across all pinned profiles.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleSuiteReport {
    pub provenance: ObservationProvenance,
    pub total: usize,
    pub matched: usize,
    pub mismatched: usize,
    pub unrun: usize,
    pub results: Vec<SemanticResult>,
    pub failures: Vec<String>,
}

/// Runs the content-locked `cases/oracle-sanity.json` suite against every pinned profile
/// using the supplied absolute OCI `runtime` executable.
pub fn run_oracle_sanity_suite(
    lock: &SourceLock,
    cases_path: impl AsRef<Path>,
    runtime: &str,
) -> Result<OracleSuiteReport, String> {
    validate_source_lock(lock)?;
    if runtime.is_empty() || !Path::new(runtime).is_absolute() {
        return Err("absolute OCI runtime path required".to_owned());
    }
    #[derive(Deserialize)]
    struct SanityCase {
        id: String,
        profiles: Vec<String>,
        input: serde_json::Value,
        expected: SemanticResult,
    }
    #[derive(Deserialize)]
    struct SanitySuite {
        cases: Vec<SanityCase>,
    }
    let query_dir = cases_path
        .as_ref()
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| Path::new("."));
    let suite: SanitySuite =
        read_locked_json(lock, "cases/oracle-sanity.json", cases_path.as_ref())?;
    if suite.cases.is_empty() {
        return Err("no oracle cases".to_owned());
    }

    let mut report = OracleSuiteReport {
        provenance: ObservationProvenance::OciOracle,
        total: 0,
        matched: 0,
        mismatched: 0,
        unrun: 0,
        results: Vec::new(),
        failures: Vec::new(),
    };

    for p in &lock.profiles {
        let cfg = read_profile_configuration(p, query_dir)?;
        let mut applicable = 0usize;
        for c in &suite.cases {
            if !c.profiles.iter().any(|id| id == &p.id) {
                continue;
            }
            applicable += 1;
            report.total += 1;
            let input_bytes = serde_json::to_vec(&c.input).map_err(|e| e.to_string())?;
            match run_oracle(&OracleRun {
                profile: p.clone(),
                input: input_bytes,
                configuration: cfg.clone(),
                runtime: runtime.to_owned(),
            }) {
                Err(e) => {
                    report.unrun += 1;
                    report.failures.push(format!("{}/{}: {e}", p.id, c.id));
                }
                Ok(got) => {
                    let diffs = compare(&c.expected, &got, OrderingFreedom::default());
                    if diffs.is_empty() {
                        report.matched += 1;
                    } else {
                        report.mismatched += 1;
                        report
                            .failures
                            .push(format!("{}/{}: semantic mismatch: {diffs:?}", p.id, c.id));
                    }
                    report.results.push(got);
                }
            }
        }
        if applicable == 0 {
            return Err(format!("profile {} has no applicable oracle case", p.id));
        }
    }

    Ok(report)
}

/// Wire payload accepted by `soundpost-querycheck adapter <profile-id>` on stdin.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AdapterInput {
    #[serde(default)]
    pub expression: String,
    #[serde(default)]
    pub time_ns: String,
    #[serde(default)]
    pub start_ns: String,
    #[serde(default)]
    pub end_ns: String,
    #[serde(default)]
    pub phase: String,
    #[serde(default)]
    pub enabled_features: Vec<String>,
}

/// Handles the `adapter <profile-id>` wire protocol on stdin/stdout.
/// Validates exact pinned profile ID and JSON payload; inside the disposable OCI sandbox
/// this delegates to the pinned upstream binary (refuses production fallback).
pub fn serve_adapter(
    profile_id: &str,
    mut input: impl Read,
    mut _output: impl Write,
) -> Result<(), String> {
    let Some(_commit) = expected_commit(profile_id) else {
        return Err(format!("unknown pinned profile {profile_id}"));
    };
    let mut raw = Vec::new();
    input
        .read_to_end(&mut raw)
        .map_err(|e| format!("read adapter input: {e}"))?;
    let parsed: AdapterInput =
        serde_json::from_slice(&raw).map_err(|e| format!("decode adapter input: {e}"))?;
    if !parsed.phase.is_empty()
        && !matches!(parsed.phase.as_str(), "syntax" | "evaluation" | "logql")
    {
        return Err(format!("unknown oracle phase {}", parsed.phase));
    }
    Err(format!(
        "adapter for {profile_id} must run inside the disposable OCI sandbox containing the pinned upstream binary; owned fallback is forbidden"
    ))
}

/// Report produced by `source-audit`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceAuditReport {
    pub profile: String,
    pub commit: String,
    pub license: String,
    pub expected_sha256: String,
    pub actual_sha256: String,
    pub verified: bool,
}

/// Verifies a locally acquired upstream source archive against the pinned SHA-256 in `SourceProfile`.
pub fn audit_source_archive(
    profile: &SourceProfile,
    archive_path: impl AsRef<Path>,
) -> Result<SourceAuditReport, String> {
    let bytes = fs::read(archive_path.as_ref())
        .map_err(|e| format!("read archive {}: {e}", archive_path.as_ref().display()))?;
    let actual = sha256_hex(&bytes);
    let verified = actual == profile.source_sha256;
    let report = SourceAuditReport {
        profile: profile.id.clone(),
        commit: profile.commit.clone(),
        license: profile.license.clone(),
        expected_sha256: profile.source_sha256.clone(),
        actual_sha256: actual,
        verified,
    };
    if !verified {
        return Err(format!(
            "source archive digest mismatch for {}: got {}, want {}",
            profile.id, report.actual_sha256, report.expected_sha256
        ));
    }
    Ok(report)
}

/// Configuration for the persisted-path release gate (`O63-1`, `C06-4`).
#[derive(Clone, Debug)]
pub struct ReleaseConfig {
    pub policy: ReleasePolicy,
    pub lock: SourceLock,
    pub query_dir: String,
    pub smoke: Option<SmokeReport>,
    pub oracle_provenance: Option<ObservationProvenance>,
    pub mismatches: usize,
    pub skips: usize,
    pub unrun: usize,
}

/// Machine-readable release gate report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseReport {
    pub passed: bool,
    pub provenance: Option<ObservationProvenance>,
    pub obligations: usize,
    pub mismatches: usize,
    pub skips: usize,
    pub unrun: usize,
    pub reasons: Vec<String>,
}

/// Evaluates the strict release gate fail-closed (`O63-1`, `C06-4`).
///
/// Crucially (`O63-1`): if `policy.require_oracle_observation` is true, native-only observations
/// (`ObservationProvenance::NativeRecorded`) are explicitly REFUSED and can NEVER pass the gate!
pub fn evaluate_release_gate(cfg: &ReleaseConfig) -> ReleaseReport {
    let mut reasons = Vec::new();
    let mut obligations = 0usize;

    if let Err(e) = validate_source_lock(&cfg.lock) {
        reasons.push(format!("source-lock: {e}"));
    }

    let ledger_path = Path::new(&cfg.query_dir).join("obligations.json");
    match load_inventory(&cfg.lock, &ledger_path, &cfg.query_dir) {
        Ok(ledger) => {
            obligations = ledger.obligations.len();
        }
        Err(e) => {
            reasons.push(format!("inventory: {e}"));
        }
    }

    if cfg.policy.require_oracle_observation {
        match cfg.oracle_provenance {
            Some(ObservationProvenance::OciOracle) => {}
            Some(ObservationProvenance::NativeRecorded) => {
                reasons.push(
                    "O63-1 violation: native recorded observations cannot replace digest-locked OCI oracle rows in release gate"
                        .to_owned(),
                );
            }
            None => {
                reasons.push("missing digest-locked OCI oracle observations".to_owned());
            }
        }
    }

    if cfg.policy.require_zero_mismatches && cfg.mismatches > 0 {
        reasons.push(format!("mismatches={} > 0", cfg.mismatches));
    }
    if cfg.policy.require_zero_skips && cfg.skips > 0 {
        reasons.push(format!("skips={} > 0", cfg.skips));
    }
    if cfg.policy.require_zero_unrun && cfg.unrun > 0 {
        reasons.push(format!("unrun={} > 0", cfg.unrun));
    }

    match &cfg.smoke {
        None => reasons.push("missing smoke report".to_owned()),
        Some(smoke) => {
            if !smoke.passed {
                reasons.push("smoke report did not pass".to_owned());
            }
            if smoke.storage != "real" {
                reasons.push(format!(
                    "smoke report ran with storage {:?}, not \"real\"",
                    smoke.storage
                ));
            }
            if smoke.control != "real" {
                reasons.push(format!(
                    "smoke report ran with control {:?}, not \"real\"",
                    smoke.control
                ));
            }
            if !smoke.not_satisfied.is_empty() {
                reasons.push(format!(
                    "smoke report has {} unsatisfied requirement(s)",
                    smoke.not_satisfied.len()
                ));
            }
            for req in &cfg.policy.required_persistence {
                if !smoke.persistence.get(req).copied().unwrap_or(false) {
                    reasons.push(format!("missing required persistence proof: {req}"));
                }
            }
            for req in &cfg.policy.required_isolation {
                if !smoke.isolation.get(req).copied().unwrap_or(false) {
                    reasons.push(format!("missing required isolation proof: {req}"));
                }
            }
        }
    }

    ReleaseReport {
        passed: reasons.is_empty(),
        provenance: cfg.oracle_provenance,
        obligations,
        mismatches: cfg.mismatches,
        skips: cfg.skips,
        unrun: cfg.unrun,
        reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn append_tar_entry(dst: &mut Vec<u8>, name: &str, typeflag: u8, payload: &[u8]) {
        let mut hdr = [0u8; 512];
        let nb = name.as_bytes();
        let nlen = nb.len().min(100);
        hdr[..nlen].copy_from_slice(&nb[..nlen]);
        let sz = format!("{:011o}\0", payload.len());
        hdr[124..136].copy_from_slice(sz.as_bytes());
        hdr[156] = typeflag;
        hdr[257..263].copy_from_slice(b"ustar\0");
        dst.extend_from_slice(&hdr);
        dst.extend_from_slice(payload);
        let pad = (512 - (payload.len() % 512)) % 512;
        dst.resize(dst.len() + pad, 0);
    }

    #[test]
    fn hash_single_tar_file_handles_ustar_pax_gnu_longname_and_rejects_extras() {
        let payload = b"oracle-binary-bytes";
        let want = sha256_hex(payload);

        // 1. Plain ustar regular file
        let mut tar = Vec::new();
        append_tar_entry(&mut tar, "prometheus", b'0', payload);
        tar.extend_from_slice(&[0u8; 1024]);
        assert_eq!(
            hash_single_tar_file(tar.as_slice(), "prometheus").unwrap(),
            want
        );

        // 2. PAX extended header overriding long path & size
        let long_name = "a".repeat(120);
        let pax_rec = format!("{} path={long_name}\n", 6 + long_name.len() + 1);
        let mut pax_tar = Vec::new();
        append_tar_entry(&mut pax_tar, "PaxHeaders", b'x', pax_rec.as_bytes());
        append_tar_entry(&mut pax_tar, "truncated", b'0', payload);
        pax_tar.extend_from_slice(&[0u8; 1024]);
        assert_eq!(
            hash_single_tar_file(pax_tar.as_slice(), &long_name).unwrap(),
            want
        );

        // 3. GNU 'L' longname header
        let mut gnu_tar = Vec::new();
        let mut gnu_name = long_name.as_bytes().to_vec();
        gnu_name.push(0);
        append_tar_entry(&mut gnu_tar, "././@LongLink", b'L', &gnu_name);
        append_tar_entry(&mut gnu_tar, "truncated", b'0', payload);
        gnu_tar.extend_from_slice(&[0u8; 1024]);
        assert_eq!(
            hash_single_tar_file(gnu_tar.as_slice(), &long_name).unwrap(),
            want
        );

        // 4. Rejects multiple entries, wrong name, and non-regular typeflag
        let mut two = Vec::new();
        append_tar_entry(&mut two, "prometheus", b'0', payload);
        append_tar_entry(&mut two, "extra", b'0', b"x");
        two.extend_from_slice(&[0u8; 1024]);
        assert!(hash_single_tar_file(two.as_slice(), "prometheus").is_err());

        let mut sym = Vec::new();
        append_tar_entry(&mut sym, "prometheus", b'2', b"");
        sym.extend_from_slice(&[0u8; 1024]);
        assert!(hash_single_tar_file(sym.as_slice(), "prometheus").is_err());

        assert!(hash_single_tar_file(tar.as_slice(), "other").is_err());
    }
}
