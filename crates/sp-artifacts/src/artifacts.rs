// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Protected private artifacts v1: multipart upload validation, `sourcesContent` stripping,
//! 256 KiB fragment storage in the root owner's slot, durable quota reservations, terminal
//! cancel fences without refund, GC no-use fences, closed JSON reads with per-chunk release
//! revalidation, and shared effective retention (`C07-1`, `C07-2`, `C11-3`, `O34-1`,
//! `P-artifacts-1..4`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sp_auth::{Permission, Scope, SourceName};
use sp_model::{
    Cause, Code, Cursor, Fault, Id, InvalidReason, Refusal, RouteSlot, Signal,
    format_canonical_i64, format_canonical_u64, format_hash_hex, parse_canonical_i64,
    parse_canonical_u64, parse_hash_hex, sha256,
};
use sp_sim::{Disk, DiskError};
use std::path::{Path, PathBuf};

use crate::sourcemap::{clean_posix_path, is_safe_text, transform_map};

/// Maximum strict JSON manifest part size (16 KiB, `P-artifacts-2`).
pub const MAX_MANIFEST_BYTES: usize = 16 << 10;
/// Maximum expanded retained bundle size (32 MiB, `C07-1`, `P-artifacts-2`).
pub const ARTIFACT_BUNDLE_LIMIT: u64 = 32 << 20;
/// Maximum multipart framing overhead above bundle limit (64 KiB).
pub const MAX_MULTIPART_OVERHEAD: usize = 64 << 10;
/// Maximum fragment size appended to the root owner's slot (256 KiB, `C07-2`, `P-artifacts-4`).
pub const FRAGMENT_SIZE: usize = 256 << 10;
/// Default global in-flight upload memory budget (256 MiB).
pub const DEFAULT_UPLOAD_GLOBAL_BYTES: u64 = 256 << 20;
/// Default per-principal in-flight upload memory budget (128 MiB).
pub const DEFAULT_UPLOAD_PRINCIPAL_BYTES: u64 = 128 << 20;
/// Peak memory multiplier charged while buffering, parsing, and sanitizing an upload.
pub const UPLOAD_PEAK_FACTOR: u64 = 4;
/// Maximum reference entries per artifact reference ledger.
pub const MAX_REFERENCE_ENTRIES: usize = 1024;

// ------------------------------------------------------------------------------------------------
// Authentication Channel & HTTP Request Parsing (`C11-3`, `P-artifacts-1..3`)
// ------------------------------------------------------------------------------------------------

/// Authentication channel presented on `POST /api/v1/artifacts` (`P-artifacts-1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArtifactAuthChannel {
    /// Private server bearer token (requires explicit `artifacts.write` or `artifacts.read`).
    ServerToken,
    /// Browser session cookie (requires BOTH same-origin check AND CSRF header).
    BrowserSession { same_origin_ok: bool, csrf_ok: bool },
    /// Source-ingest bearer credential (write-only in `/ingest/v1/*`, NEVER valid for artifacts).
    SourceIngestCredential,
    /// Credential or selector supplied in a query parameter (ALWAYS rejected).
    QueryParamCredential,
}

/// Validates that the caller's transport channel is allowed for `/api/v1/artifacts` (`P-artifacts-1`).
pub fn validate_auth_channel(
    channel: &ArtifactAuthChannel,
    has_query_params: bool,
) -> Result<(), Fault> {
    if has_query_params {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    match channel {
        ArtifactAuthChannel::ServerToken => Ok(()),
        ArtifactAuthChannel::BrowserSession {
            same_origin_ok,
            csrf_ok,
        } => {
            if *same_origin_ok && *csrf_ok {
                Ok(())
            } else {
                Err(Fault::from(Cause::Forbidden))
            }
        }
        ArtifactAuthChannel::SourceIngestCredential => Err(Fault::from(Cause::Forbidden)),
        ArtifactAuthChannel::QueryParamCredential => Err(Fault::from(Cause::Unauthenticated)),
    }
}

/// Closed upload manifest (`docs/protocol/artifacts-v1.md`, `P-artifacts-2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactManifest {
    pub version: u16,
    pub org: Id,
    pub project: Id,
    pub source: Id,
    pub build: Id,
    pub debug_id: String,
    pub generated_sha256: [u8; 32],
    pub map_sha256: [u8; 32],
    pub path: String,
    pub source_content: bool,
    pub size: u64,
    pub retain_until_ns: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireArtifactManifest {
    version: u16,
    org: String,
    project: String,
    source: String,
    build: String,
    debug_id: String,
    generated_sha256: String,
    map_sha256: String,
    path: String,
    source_content: bool,
    size: String,
    retain_until_ns: String,
}

impl ArtifactManifest {
    /// Strictly decodes a manifest JSON buffer (`<= 16 KiB`, closed fields, no duplicate keys).
    pub fn from_strict_json(raw: &[u8]) -> Result<Self, Fault> {
        if raw.len() > MAX_MANIFEST_BYTES {
            return Err(Fault::from(Cause::TooLarge));
        }
        sp_model::validate(raw)?;
        let wire: WireArtifactManifest = serde_json::from_slice(raw)
            .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
        let m = ArtifactManifest {
            version: wire.version,
            org: wire.org.parse()?,
            project: wire.project.parse()?,
            source: wire.source.parse()?,
            build: wire.build.parse()?,
            debug_id: wire.debug_id,
            generated_sha256: parse_hash_hex(&wire.generated_sha256)?,
            map_sha256: parse_hash_hex(&wire.map_sha256)?,
            path: wire.path,
            source_content: wire.source_content,
            size: parse_canonical_u64(&wire.size)?,
            retain_until_ns: parse_canonical_i64(&wire.retain_until_ns)?,
        };
        validate_manifest(&m)?;
        Ok(m)
    }

    /// Serializes the manifest into canonical JSON bytes.
    pub fn to_canonical_json(&self) -> Result<Vec<u8>, Fault> {
        let val = serde_json::json!({
            "version": self.version,
            "org": self.org.to_string(),
            "project": self.project.to_string(),
            "source": self.source.to_string(),
            "build": self.build.to_string(),
            "debug_id": self.debug_id,
            "generated_sha256": format_hash_hex(&self.generated_sha256),
            "map_sha256": format_hash_hex(&self.map_sha256),
            "path": self.path,
            "source_content": self.source_content,
            "size": format_canonical_u64(self.size),
            "retain_until_ns": format_canonical_i64(self.retain_until_ns),
        });
        let raw = serde_json::to_vec(&val)
            .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
        sp_model::canonicalize(&raw)
    }

    /// Deterministically derives the immutable artifact root [`Id`] from the manifest identity.
    pub fn derive_id(&self) -> Id {
        let val = serde_json::json!({
            "Build": self.build.to_string(),
            "DebugID": self.debug_id,
            "Generated": format_hash_hex(&self.generated_sha256),
            "Map": format_hash_hex(&self.map_sha256),
            "Org": self.org.to_string(),
            "Path": self.path,
            "Private": self.source_content,
            "Project": self.project.to_string(),
            "Source": self.source.to_string(),
        });
        let raw = serde_json::to_vec(&val).unwrap_or_default();
        let canonical = sp_model::canonicalize(&raw).unwrap_or(raw);
        let digest = sha256(&canonical);
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&digest[..16]);
        if bytes == [0u8; 16] {
            bytes[15] = 1;
        }
        Id::from_bytes(bytes).expect("nonzero derived artifact ID")
    }
}

/// Validates manifest invariants (safe inert `debug_id` and `path`, nonzero hashes, bounded size).
pub fn validate_manifest(m: &ArtifactManifest) -> Result<(), Fault> {
    let zero = [0u8; 32];
    if m.version != 1
        || m.generated_sha256 == zero
        || m.map_sha256 == zero
        || m.size == 0
        || m.size > ARTIFACT_BUNDLE_LIMIT
        || m.retain_until_ns <= 0
    {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    if m.debug_id.is_empty()
        || !is_safe_text(&m.debug_id, 256)
        || m.debug_id.contains(['/', '\\', ':', '%', '?', '#'])
    {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    if m.path.is_empty()
        || !is_safe_text(&m.path, 4096)
        || m.path.contains(['\\', ':', '%', '?', '#'])
        || m.path.starts_with('/')
        || clean_posix_path(&m.path) != m.path
        || m.path == ".."
        || m.path.starts_with("../")
    {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    Ok(())
}

/// Derives the immutable root owner slot (`0..64`) for `(org, project, root)` (`C07-2`, `P-artifacts-4`).
/// Both sanitized map fragments and private source fragments use this exact slot.
pub fn artifact_owner_slot(org: Id, project: Id, root: Id) -> RouteSlot {
    RouteSlot::owner(&org, &project, Signal::Error, root.as_bytes())
}

/// Parses a `multipart/form-data` artifact upload containing EXACTLY two ordered parts:
/// 1. `manifest` (`<= 16 KiB` strict JSON)
/// 2. `file` (exact `manifest.size` bytes; filename ignored)
///
/// Rejects non-multipart requests (no JSON upload arm!), unknown/extra/reordered parts,
/// oversized payloads, or size mismatches before any reservation (`P-artifacts-2`).
pub fn parse_multipart_upload(
    content_type: &str,
    body: &[u8],
) -> Result<(ArtifactManifest, Vec<u8>), Fault> {
    if body.len() as u64 > ARTIFACT_BUNDLE_LIMIT + MAX_MULTIPART_OVERHEAD as u64 {
        return Err(Fault::from(Cause::TooLarge));
    }
    let boundary = extract_multipart_boundary(content_type)?;
    let parts = split_multipart_parts(body, &boundary)?;
    if parts.len() != 2 {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    if parts[0].name != "manifest" || parts[1].name != "file" {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    let manifest = ArtifactManifest::from_strict_json(parts[0].body)?;
    if (parts[1].body.len() as u64) < manifest.size {
        return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
    }
    if (parts[1].body.len() as u64) > manifest.size {
        return Err(Fault::from(Cause::TooLarge));
    }
    Ok((manifest, parts[1].body.to_vec()))
}

struct MultipartPart<'a> {
    name: String,
    body: &'a [u8],
}

fn extract_multipart_boundary(content_type: &str) -> Result<String, Fault> {
    let mut parts = content_type.split(';');
    let media = parts
        .next()
        .map(str::trim)
        .ok_or_else(|| Fault::from(Cause::Unsupported))?;
    if !media.eq_ignore_ascii_case("multipart/form-data") {
        return Err(Fault::from(Cause::Unsupported));
    }
    for param in parts {
        let p = param.trim();
        if let Some((k, v)) = p.split_once('=')
            && k.trim().eq_ignore_ascii_case("boundary")
        {
            let boundary = v.trim().trim_matches('"');
            if boundary.is_empty() || boundary.len() > 70 {
                return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
            }
            return Ok(boundary.to_owned());
        }
    }
    Err(Fault::from(Cause::Invalid(InvalidReason::Batch)))
}

fn split_multipart_parts<'a>(
    body: &'a [u8],
    boundary: &str,
) -> Result<Vec<MultipartPart<'a>>, Fault> {
    let delim = format!("--{boundary}");
    let delim_bytes = delim.as_bytes();
    let mut parts = Vec::new();
    let mut pos = find_subslice(body, delim_bytes)
        .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
    pos += delim_bytes.len();

    loop {
        if body[pos..].starts_with(b"--") {
            // Closing delimiter; allow only optional trailing CRLF/LF.
            let tail = &body[pos + 2..];
            if tail.is_empty() || tail == b"\r\n" || tail == b"\n" {
                break;
            }
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        if body[pos..].starts_with(b"\r\n") {
            pos += 2;
        } else if body[pos..].starts_with(b"\n") {
            pos += 1;
        } else {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }

        // Locate earliest header/body separator (`\r\n\r\n` vs `\n\n`).
        let (hdr_end, sep_len) = match (
            find_subslice(&body[pos..], b"\r\n\r\n"),
            find_subslice(&body[pos..], b"\n\n"),
        ) {
            (Some(a), Some(b)) if a <= b => (pos + a, 4),
            (Some(_), Some(b)) => (pos + b, 2),
            (Some(a), None) => (pos + a, 4),
            (None, Some(b)) => (pos + b, 2),
            (None, None) => return Err(Fault::from(Cause::Invalid(InvalidReason::Batch))),
        };
        let headers = std::str::from_utf8(&body[pos..hdr_end])
            .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Utf8)))?;
        let name = extract_disposition_name(headers)?;
        let content_start = hdr_end + sep_len;

        // Find earliest exact boundary line (`\r\n--boundary` or `\n--boundary`) terminated by
        // `--`, `\r\n`, or `\n` so boundary prefixes inside file bytes do not split prematurely.
        let (content_end, next_after_delim) =
            find_next_boundary(body, content_start, boundary.as_bytes())
                .ok_or_else(|| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;

        parts.push(MultipartPart {
            name,
            body: &body[content_start..content_end],
        });
        if parts.len() > 2 {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        pos = next_after_delim;
    }
    Ok(parts)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn find_next_boundary(body: &[u8], start: usize, boundary: &[u8]) -> Option<(usize, usize)> {
    let mut delim = Vec::with_capacity(2 + boundary.len());
    delim.extend_from_slice(b"--");
    delim.extend_from_slice(boundary);

    let mut search = start;
    while search < body.len() {
        let rel = find_subslice(&body[search..], &delim)?;
        let delim_pos = search + rel;
        let after = delim_pos + delim.len();
        let valid_terminator = body[after..].starts_with(b"--")
            || body[after..].starts_with(b"\r\n")
            || body[after..].starts_with(b"\n");
        if valid_terminator && delim_pos > start {
            if delim_pos >= start + 2 && &body[delim_pos - 2..delim_pos] == b"\r\n" {
                return Some((delim_pos - 2, after));
            }
            if body[delim_pos - 1] == b'\n' {
                return Some((delim_pos - 1, after));
            }
        }
        search = delim_pos + 1;
    }
    None
}

fn extract_disposition_name(headers: &str) -> Result<String, Fault> {
    for line in headers.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-disposition")
        {
            for param in v.split(';') {
                let p = param.trim();
                if let Some((pk, pv)) = p.split_once('=')
                    && pk.trim().eq_ignore_ascii_case("name")
                {
                    let name = pv.trim().trim_matches('"');
                    if !name.is_empty() {
                        return Ok(name.to_owned());
                    }
                }
            }
        }
    }
    Err(Fault::from(Cause::Invalid(InvalidReason::Batch)))
}

/// Closed JSON read operation (`read` or `sources`, `C11-3`, `P-artifacts-3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactReadOperation {
    Read,
    Sources,
}

/// Closed JSON read request (`C11-3`, `P-artifacts-3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactReadRequest {
    pub operation: ArtifactReadOperation,
    pub org: Id,
    pub project: Id,
    pub id: Id,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireArtifactReadRequest {
    operation: ArtifactReadOperation,
    org: String,
    project: String,
    id: String,
}

/// Parses a closed JSON read request (`Content-Type: application/json`, `P-artifacts-3`).
pub fn parse_read_request(content_type: &str, body: &[u8]) -> Result<ArtifactReadRequest, Fault> {
    let media = content_type.split(';').next().map(str::trim).unwrap_or("");
    if !media.eq_ignore_ascii_case("application/json") {
        return Err(Fault::from(Cause::Unsupported));
    }
    if body.len() > MAX_MANIFEST_BYTES {
        return Err(Fault::from(Cause::TooLarge));
    }
    sp_model::validate(body)?;
    let wire: WireArtifactReadRequest = serde_json::from_slice(body)
        .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Json)))?;
    Ok(ArtifactReadRequest {
        operation: wire.operation,
        org: wire.org.parse()?,
        project: wire.project.parse()?,
        id: wire.id.parse()?,
    })
}

/// Canonical response headers for artifact downloads (`P-artifacts-3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactDownloadHeaders {
    pub content_type: String,
    pub cache_control: String,
    pub x_content_type_options: String,
    pub content_length: u64,
    pub etag: String,
    pub content_disposition: String,
}

impl ArtifactDownloadHeaders {
    /// Builds download headers using the immutable artifact ID (never uploaded path!) and receipt hash.
    pub fn for_receipt(artifact_id: Id, receipt: &BlobReceipt) -> Self {
        Self {
            content_type: "application/json".to_owned(),
            cache_control: "no-store".to_owned(),
            x_content_type_options: "nosniff".to_owned(),
            content_length: receipt.manifest.size,
            etag: format!("\"{}\"", format_hash_hex(&receipt.hash)),
            content_disposition: format!("attachment; filename=\"{artifact_id}.json\""),
        }
    }
}

// ------------------------------------------------------------------------------------------------
// Blob Manifests, Fragment Receipts, Control Intents, Cancellation & GC (`C07-2`, `P-artifacts-4`)
// ------------------------------------------------------------------------------------------------

/// Scoped blob manifest for either the sanitized map or the separate private-sources blob.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobManifest {
    pub org: IdWrapper,
    pub project: IdWrapper,
    pub source: IdWrapper,
    pub root: IdWrapper,
    pub build: IdWrapper,
    pub debug_id: String,
    pub path: String,
    pub generated_sha256: [u8; 32],
    pub map_sha256: [u8; 32],
    pub hash: [u8; 32],
    pub size: u64,
    pub private_sources: bool,
    pub policy_epoch: u64,
    pub policy_revision: u64,
    pub retain_until_ns: i64,
}

/// Serde-friendly wrapper around [`Id`] encoding as canonical 32-char lowercase hex.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IdWrapper(pub Id);

impl Serialize for IdWrapper {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0.to_string())
    }
}

impl<'de> Deserialize<'de> for IdWrapper {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        let id = text.parse::<Id>().map_err(serde::de::Error::custom)?;
        Ok(IdWrapper(id))
    }
}

/// Durable receipt of one `<= 256 KiB` fragment stored in the root owner's slot (`C07-2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FragmentReceipt {
    pub ordinal: u32,
    pub size: u32,
    pub sha256: [u8; 32],
    pub slot: u16,
    pub cursor_index: u64,
}

/// Durable receipt covering every fragment of one stored blob.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobReceipt {
    pub manifest: BlobManifest,
    pub hash: [u8; 32],
    pub owner_slot: u16,
    pub final_cursor: u64,
    pub fragments: Vec<FragmentReceipt>,
}

/// State of a control artifact reference intent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentState {
    Published,
    Retired,
}

/// Published control reference intent returned by `Put` ONLY after all fragments verify (`C07-2`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactReferenceIntent {
    pub id: IdWrapper,
    pub command_id: IdWrapper,
    pub control_revision: u64,
    pub state: IntentState,
    pub manifest_retain_until_ns: i64,
    pub source_name: String,
    pub map: BlobReceipt,
    pub sources: Option<BlobReceipt>,
}

/// Durable quota reservation returned before fragments are appended (`C07-2`, `P-artifacts-4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactQuotaReservation {
    pub reservation_id: Id,
    pub org: Id,
    pub project: Id,
    pub source: Id,
    pub root: Id,
    pub charged_bytes: u64,
    pub manifest: BlobManifest,
}

/// Authoritative terminal cancellation proof required for orphan GC (`P-artifacts-4`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactCancelProof {
    pub org: IdWrapper,
    pub project: IdWrapper,
    pub root: IdWrapper,
    pub command_id: IdWrapper,
    pub control_revision: u64,
    pub reservation_id: IdWrapper,
    pub manifest_hash: [u8; 32],
}

// ------------------------------------------------------------------------------------------------
// Reference Ledger & Shared Effective Retention (`O34-1`)
// ------------------------------------------------------------------------------------------------

/// Closed usage kind keeping an artifact retained (`O34-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReferenceKind {
    Error,
    Profile,
    Build,
    Issue,
}

/// Typed durable origin cursor keeping an artifact referenced (never a user string).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct OriginCursor {
    pub kind: ReferenceKind,
    pub cursor: Cursor,
}

/// One entry in an artifact's reference ledger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReferenceEntry {
    pub origin: OriginCursor,
    pub retain_until_ns: i64,
    pub released: bool,
}

/// Per-artifact reference ledger computing effective retention identically for reads AND deletion (`O34-1`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReferenceLedger {
    pub seq: u64,
    pub retired: bool,
    pub entries: Vec<ReferenceEntry>,
}

impl ReferenceLedger {
    /// Returns the latest deadline of any unreleased reference entry (`0` if none).
    pub fn latest_unreleased_ns(&self) -> i64 {
        self.entries
            .iter()
            .filter(|e| !e.released)
            .map(|e| e.retain_until_ns)
            .max()
            .unwrap_or(0)
    }

    /// Computes the SINGLE shared effective retention deadline used by BOTH reads and deletion (`O34-1`):
    /// `max(manifest_retain_until_ns, latest_unreleased_reference_ns)`.
    /// If `retired` is true, returns `0` (already fenced for retirement).
    pub fn effective_retention_ns(&self, manifest_retain_until_ns: i64) -> i64 {
        if self.retired {
            return 0;
        }
        manifest_retain_until_ns.max(self.latest_unreleased_ns())
    }

    /// Adds or extends a reference; refuses if retired or already expired or previously released.
    pub fn add_reference(
        &mut self,
        manifest_retain_until_ns: i64,
        origin: OriginCursor,
        retain_until_ns: i64,
        now_ns: i64,
    ) -> Result<bool, Fault> {
        if self.retired {
            return Err(Fault::from(Cause::Conflict));
        }
        if self.effective_retention_ns(manifest_retain_until_ns) <= now_ns {
            return Err(Fault::from(Cause::Conflict));
        }
        if retain_until_ns <= now_ns {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        if let Some(existing) = self.entries.iter_mut().find(|e| e.origin == origin) {
            if existing.released {
                return Err(Fault::from(Cause::Conflict));
            }
            if retain_until_ns <= existing.retain_until_ns {
                return Ok(false);
            }
            existing.retain_until_ns = retain_until_ns;
            self.seq += 1;
            return Ok(true);
        }
        if self.entries.len() >= MAX_REFERENCE_ENTRIES {
            return Err(Fault::from(Cause::TooLarge));
        }
        self.entries.push(ReferenceEntry {
            origin,
            retain_until_ns,
            released: false,
        });
        self.seq += 1;
        Ok(true)
    }

    /// Releases a reference origin (tombstoning unseen origins so late references cannot revive them).
    pub fn release_reference(
        &mut self,
        origin: OriginCursor,
        expected_seq: Option<u64>,
    ) -> Result<bool, Fault> {
        if let Some(exp) = expected_seq
            && exp != self.seq
        {
            return Err(Fault::from(Cause::Conflict));
        }
        if self.retired {
            return Ok(false);
        }
        if let Some(existing) = self.entries.iter_mut().find(|e| e.origin == origin) {
            if existing.released {
                return Ok(false);
            }
            existing.released = true;
            self.seq += 1;
            return Ok(true);
        }
        if self.entries.len() >= MAX_REFERENCE_ENTRIES {
            return Err(Fault::from(Cause::TooLarge));
        }
        self.entries.push(ReferenceEntry {
            origin,
            retain_until_ns: 0,
            released: true,
        });
        self.seq += 1;
        Ok(true)
    }
}

/// Evaluates whether an artifact is still kept at `now_ns` using the single shared effective
/// retention rule (`O34-1`). Both reads AND deletion call this exact function.
pub fn is_retained_at(
    manifest_retain_until_ns: i64,
    ledger: &ReferenceLedger,
    now_ns: i64,
) -> bool {
    ledger.effective_retention_ns(manifest_retain_until_ns) > now_ns
}

// ------------------------------------------------------------------------------------------------
// In-Flight Upload Memory Budget
// ------------------------------------------------------------------------------------------------

struct UploadBudget {
    global_max: u64,
    principal_max: u64,
    used: u64,
    per_principal: BTreeMap<Id, u64>,
}

impl UploadBudget {
    fn new(global_max: u64, principal_max: u64) -> Self {
        Self {
            global_max,
            principal_max,
            used: 0,
            per_principal: BTreeMap::new(),
        }
    }

    fn try_acquire(&mut self, principal: Id, cost: u64) -> Result<(), Fault> {
        let cur = *self.per_principal.get(&principal).unwrap_or(&0);
        if cost > self.global_max
            || cost > self.principal_max
            || self.used.saturating_add(cost) > self.global_max
            || cur.saturating_add(cost) > self.principal_max
        {
            return Err(Fault::from(Cause::RetryableRefusal(Refusal::RateLimited)));
        }
        self.used += cost;
        self.per_principal.insert(principal, cur + cost);
        Ok(())
    }

    fn release(&mut self, principal: Id, cost: u64) {
        self.used = self.used.saturating_sub(cost);
        if let Some(cur) = self.per_principal.get_mut(&principal) {
            *cur = cur.saturating_sub(cost);
            if *cur == 0 {
                self.per_principal.remove(&principal);
            }
        }
    }
}

struct BudgetGuard<'a> {
    budget: &'a Mutex<UploadBudget>,
    principal: Id,
    cost: u64,
}

impl Drop for BudgetGuard<'_> {
    fn drop(&mut self) {
        self.budget
            .lock()
            .expect("budget lock")
            .release(self.principal, self.cost);
    }
}

// ------------------------------------------------------------------------------------------------
// Seams: Policy, Blob Storage (Replicated/Durable), Control Metadata, Authorizer
// ------------------------------------------------------------------------------------------------

/// Resolved source policy for an artifact upload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArtifactSourcePolicy {
    pub source_name: SourceName,
    pub max_bytes: u64,
    pub policy_revision: u64,
    pub allow_source_content: bool,
    pub closed_or_revoked: bool,
}

pub trait ArtifactAuthorizer: Send + Sync {
    fn revalidate(&self, scope: &Scope) -> Result<(), Fault>;
    fn source_policy(
        &self,
        scope: &Scope,
        project: Id,
        source: Id,
        build: Id,
        require_source_content: bool,
    ) -> Result<ArtifactSourcePolicy, Fault>;
}

impl<T: ArtifactAuthorizer> ArtifactAuthorizer for Arc<T> {
    fn revalidate(&self, scope: &Scope) -> Result<(), Fault> {
        (**self).revalidate(scope)
    }

    fn source_policy(
        &self,
        scope: &Scope,
        project: Id,
        source: Id,
        build: Id,
        require_source_content: bool,
    ) -> Result<ArtifactSourcePolicy, Fault> {
        (**self).source_policy(scope, project, source, build, require_source_content)
    }
}

pub trait ArtifactBlobStore: Send + Sync {
    /// Splits `bytes` into `<= 256 KiB` fragments, appends them durably to the root owner's slot,
    /// verifies all fragments, and returns the [`BlobReceipt`].
    fn write_blob(&self, manifest: &BlobManifest, bytes: &[u8]) -> Result<BlobReceipt, Fault>;

    /// Verifies that every fragment of `receipt` is present, intact, and matches its SHA-256.
    fn verify_blob(&self, receipt: &BlobReceipt) -> Result<(), Fault>;

    /// Reads one verified fragment by ordinal.
    fn read_blob_fragment(&self, receipt: &BlobReceipt, ordinal: u32) -> Result<Vec<u8>, Fault>;

    /// Commits a permanent no-use GC fence in the root owner's slot BEFORE deleting orphan
    /// fragments (`P-artifacts-4`). Idempotent on repeated calls with valid proof.
    fn gc_unreferenced_blob(&self, proof: &ArtifactCancelProof) -> Result<bool, Fault>;
}

pub trait ArtifactControlStore: Send + Sync {
    fn reserve_artifact(
        &self,
        manifest: &BlobManifest,
        source_name: &str,
    ) -> Result<ArtifactQuotaReservation, Fault>;

    fn publish_artifact(
        &self,
        intent: ArtifactReferenceIntent,
    ) -> Result<ArtifactReferenceIntent, Fault>;

    fn lookup_artifact(
        &self,
        org: Id,
        project: Id,
        id: Id,
    ) -> Result<Option<ArtifactReferenceIntent>, Fault>;

    fn cancel_artifact(
        &self,
        org: Id,
        project: Id,
        root: Id,
        command_id: Id,
    ) -> Result<ArtifactCancelProof, Fault>;

    fn verify_cancel_proof(&self, proof: &ArtifactCancelProof) -> Result<(), Fault>;

    fn delete_generation(&self, org: Id) -> Result<u64, Fault>;

    fn is_deleted(&self, org: Id, project: Id, root: Id) -> Result<bool, Fault>;

    fn ledger(&self, org: Id, project: Id, root: Id) -> Result<ReferenceLedger, Fault>;

    fn update_ledger<T>(
        &self,
        org: Id,
        project: Id,
        root: Id,
        f: impl FnOnce(&mut ReferenceLedger) -> Result<T, Fault>,
    ) -> Result<T, Fault>;
}

// ------------------------------------------------------------------------------------------------
// Durable Disk-Backed Fragment Store (compatible with `sp_sim::SimDisk` crash testing!)
// ------------------------------------------------------------------------------------------------

/// Durable WAL-framed fragment blob store running over [`sp_sim::Disk`] (`C07-2`, `P-artifacts-4`).
///
/// Every fragment (`<= 256 KiB`) is written and `fsync`ed into its root owner slot's WAL file
/// before a receipt is returned. A permanent GC no-use fence is appended and synced BEFORE orphan
/// fragments are removed.
pub struct DiskBackedBlobStore<D: Disk> {
    disk: Arc<Mutex<D>>,
    state: Mutex<DiskBlobState>,
}

type FragmentKey = (u16, Id, bool, u32);
type StoredFragment = ([u8; 32], Vec<u8>, u64);

#[derive(Default)]
struct DiskBlobState {
    slot_cursors: BTreeMap<u16, u64>,
    /// `(owner_slot, root, private_sources, ordinal)` -> `(sha256, bytes, cursor_index)`
    fragments: BTreeMap<FragmentKey, StoredFragment>,
    /// Permanent no-use GC fences keyed by `(owner_slot, root)`
    gc_fences: BTreeSet<(u16, Id)>,
}

#[derive(Serialize, Deserialize)]
enum WalRecord {
    Fragment {
        org: IdWrapper,
        project: IdWrapper,
        root: IdWrapper,
        private_sources: bool,
        ordinal: u32,
        cursor_index: u64,
        sha256: [u8; 32],
        bytes: Vec<u8>,
    },
    GcFence {
        org: IdWrapper,
        project: IdWrapper,
        root: IdWrapper,
        cursor_index: u64,
        command_id: IdWrapper,
        control_revision: u64,
    },
}

impl<D: Disk + Send> DiskBackedBlobStore<D> {
    /// Opens or recovers the fragment store from `disk`, replaying synced WAL frames.
    pub fn open(disk: Arc<Mutex<D>>) -> Result<Self, Fault> {
        let mut st = DiskBlobState::default();
        {
            let mut d = disk.lock().expect("disk lock");
            for slot in 0u16..64 {
                let path = Self::wal_path(slot);
                let file = match d.open(&path) {
                    Ok(f) => f,
                    Err(DiskError::NotFound) => continue,
                    Err(_) => return Err(Fault::from(Cause::FailedClosed)),
                };
                let len = d.len(file).map_err(|_| Fault::from(Cause::FailedClosed))? as usize;
                let mut raw = vec![0u8; len];
                if len > 0 {
                    d.read_exact_at(file, 0, &mut raw)
                        .map_err(|_| Fault::from(Cause::FailedClosed))?;
                }
                let mut pos = 0usize;
                while pos + 4 <= raw.len() {
                    let flen =
                        u32::from_le_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]])
                            as usize;
                    pos += 4;
                    if pos + flen > raw.len() {
                        // Torn trailing frame after crash: stop replay at last complete frame.
                        break;
                    }
                    let frame = &raw[pos..pos + flen];
                    pos += flen;
                    let rec = serde_json::from_slice::<WalRecord>(frame)
                        .map_err(|_| Fault::from(Cause::Corrupt))?;
                    match rec {
                        WalRecord::Fragment {
                            root,
                            private_sources,
                            ordinal,
                            cursor_index,
                            sha256: digest,
                            bytes,
                            ..
                        } => {
                            if bytes.len() > FRAGMENT_SIZE || sha256(&bytes) != digest {
                                return Err(Fault::from(Cause::Corrupt));
                            }
                            let cur = st.slot_cursors.entry(slot).or_insert(0);
                            *cur = (*cur).max(cursor_index);
                            if !st.gc_fences.contains(&(slot, root.0)) {
                                st.fragments.insert(
                                    (slot, root.0, private_sources, ordinal),
                                    (digest, bytes, cursor_index),
                                );
                            }
                        }
                        WalRecord::GcFence {
                            root, cursor_index, ..
                        } => {
                            let cur = st.slot_cursors.entry(slot).or_insert(0);
                            *cur = (*cur).max(cursor_index);
                            st.gc_fences.insert((slot, root.0));
                            st.fragments
                                .retain(|&(s, r, _, _), _| !(s == slot && r == root.0));
                        }
                    }
                }
            }
        }
        Ok(Self {
            disk,
            state: Mutex::new(st),
        })
    }

    fn wal_path(slot: u16) -> PathBuf {
        PathBuf::from(format!("artifacts/slot-{slot:02}.wal"))
    }

    fn append_wal_frame(&self, slot: u16, rec: &WalRecord) -> Result<(), Fault> {
        let encoded = serde_json::to_vec(rec).map_err(|_| Fault::from(Cause::FailedClosed))?;
        let mut frame = Vec::with_capacity(4 + encoded.len());
        frame.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
        frame.extend_from_slice(&encoded);

        let path = Self::wal_path(slot);
        let mut d = self.disk.lock().expect("disk lock");
        let (file, created) = match d.open(&path) {
            Ok(f) => (f, false),
            Err(DiskError::NotFound) => {
                let f = d
                    .create(&path)
                    .map_err(|_| Fault::from(Cause::FailedClosed))?;
                (f, true)
            }
            Err(_) => return Err(Fault::from(Cause::FailedClosed)),
        };
        let offset = d.len(file).map_err(|_| Fault::from(Cause::FailedClosed))?;
        d.write_all_at(file, offset, &frame)
            .map_err(|_| Fault::from(Cause::FailedClosed))?;
        d.sync_data(file)
            .map_err(|_| Fault::from(Cause::FailedClosed))?;
        if created {
            d.sync_dir(Path::new("artifacts"))
                .map_err(|_| Fault::from(Cause::FailedClosed))?;
        }
        Ok(())
    }

    /// Returns how many fragments are currently stored for `(slot, root)`.
    pub fn fragment_count_for_root(&self, org: Id, project: Id, root: Id) -> usize {
        let slot = artifact_owner_slot(org, project, root).get();
        let guard = self.state.lock().expect("blob lock");
        guard
            .fragments
            .keys()
            .filter(|&&(s, r, _, _)| s == slot && r == root)
            .count()
    }

    /// Reports whether the permanent no-use GC fence is recorded for `root`.
    pub fn has_gc_fence(&self, org: Id, project: Id, root: Id) -> bool {
        let slot = artifact_owner_slot(org, project, root).get();
        self.state
            .lock()
            .expect("blob lock")
            .gc_fences
            .contains(&(slot, root))
    }

    /// Corrupts one stored fragment's bytes in memory (for corruption-handling tests).
    pub fn corrupt_fragment(
        &self,
        org: Id,
        project: Id,
        root: Id,
        private_sources: bool,
        ordinal: u32,
    ) {
        let slot = artifact_owner_slot(org, project, root).get();
        let mut guard = self.state.lock().expect("blob lock");
        if let Some((_, bytes, _)) =
            guard
                .fragments
                .get_mut(&(slot, root, private_sources, ordinal))
            && let Some(first) = bytes.first_mut()
        {
            *first ^= 0xff;
        }
    }
}

impl<D: Disk + Send> ArtifactBlobStore for DiskBackedBlobStore<D> {
    fn write_blob(&self, manifest: &BlobManifest, bytes: &[u8]) -> Result<BlobReceipt, Fault> {
        if bytes.is_empty()
            || bytes.len() as u64 != manifest.size
            || manifest.size > ARTIFACT_BUNDLE_LIMIT
        {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        if sha256(bytes) != manifest.hash {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        let slot = artifact_owner_slot(manifest.org.0, manifest.project.0, manifest.root.0).get();
        let mut guard = self.state.lock().expect("blob lock");
        if guard.gc_fences.contains(&(slot, manifest.root.0)) {
            return Err(Fault::from(Cause::Conflict));
        }

        let mut fragments = Vec::new();
        let mut final_cursor = 0u64;
        for (idx, chunk) in bytes.chunks(FRAGMENT_SIZE).enumerate() {
            let ordinal = idx as u32;
            let digest = sha256(chunk);
            let key = (slot, manifest.root.0, manifest.private_sources, ordinal);
            // Resume existing identical fragment idempotently on retry (P-artifacts-4).
            if let Some((existing_hash, existing_bytes, existing_cursor)) =
                guard.fragments.get(&key)
            {
                if *existing_hash != digest || existing_bytes.as_slice() != chunk {
                    return Err(Fault::from(Cause::Conflict));
                }
                final_cursor = final_cursor.max(*existing_cursor);
                fragments.push(FragmentReceipt {
                    ordinal,
                    size: chunk.len() as u32,
                    sha256: digest,
                    slot,
                    cursor_index: *existing_cursor,
                });
                continue;
            }
            let next_cursor = {
                let c = guard.slot_cursors.entry(slot).or_insert(0);
                *c += 1;
                *c
            };
            let wal_rec = WalRecord::Fragment {
                org: manifest.org,
                project: manifest.project,
                root: manifest.root,
                private_sources: manifest.private_sources,
                ordinal,
                cursor_index: next_cursor,
                sha256: digest,
                bytes: chunk.to_vec(),
            };
            self.append_wal_frame(slot, &wal_rec)?;
            guard
                .fragments
                .insert(key, (digest, chunk.to_vec(), next_cursor));
            final_cursor = final_cursor.max(next_cursor);
            fragments.push(FragmentReceipt {
                ordinal,
                size: chunk.len() as u32,
                sha256: digest,
                slot,
                cursor_index: next_cursor,
            });
        }
        let receipt = BlobReceipt {
            manifest: manifest.clone(),
            hash: manifest.hash,
            owner_slot: slot,
            final_cursor,
            fragments,
        };
        drop(guard);
        // Put returns ONLY after all fragments are durable and verified (C07-2).
        self.verify_blob(&receipt)?;
        Ok(receipt)
    }

    fn verify_blob(&self, receipt: &BlobReceipt) -> Result<(), Fault> {
        let guard = self.state.lock().expect("blob lock");
        let slot = receipt.owner_slot;
        let root = receipt.manifest.root.0;
        if receipt.hash != receipt.manifest.hash || receipt.fragments.is_empty() {
            return Err(Fault::from(Cause::Corrupt));
        }
        if guard.gc_fences.contains(&(slot, root)) {
            return Err(Fault::from(Cause::FailedClosed));
        }
        let mut total = 0u64;
        let mut full_hasher = Sha256::new();
        for (idx, f) in receipt.fragments.iter().enumerate() {
            if f.ordinal != idx as u32 || f.slot != slot || f.size as usize > FRAGMENT_SIZE {
                return Err(Fault::from(Cause::Corrupt));
            }
            let key = (slot, root, receipt.manifest.private_sources, f.ordinal);
            let Some((stored_hash, stored_bytes, stored_cursor)) = guard.fragments.get(&key) else {
                return Err(Fault::from(Cause::FailedClosed));
            };
            if *stored_hash != f.sha256
                || *stored_cursor != f.cursor_index
                || stored_bytes.len() != f.size as usize
                || sha256(stored_bytes) != f.sha256
            {
                return Err(Fault::from(Cause::Corrupt));
            }
            full_hasher.update(stored_bytes);
            total += u64::from(f.size);
        }
        let actual_full: [u8; 32] = full_hasher.finalize().into();
        if total != receipt.manifest.size || actual_full != receipt.hash {
            return Err(Fault::from(Cause::Corrupt));
        }
        Ok(())
    }

    fn read_blob_fragment(&self, receipt: &BlobReceipt, ordinal: u32) -> Result<Vec<u8>, Fault> {
        let guard = self.state.lock().expect("blob lock");
        let slot = receipt.owner_slot;
        let root = receipt.manifest.root.0;
        if guard.gc_fences.contains(&(slot, root)) {
            return Err(Fault::from(Cause::NotFound));
        }
        let frag = receipt
            .fragments
            .get(ordinal as usize)
            .ok_or_else(|| Fault::from(Cause::Corrupt))?;
        let key = (slot, root, receipt.manifest.private_sources, ordinal);
        let Some((_, bytes, _)) = guard.fragments.get(&key) else {
            return Err(Fault::from(Cause::FailedClosed));
        };
        if bytes.len() != frag.size as usize || sha256(bytes) != frag.sha256 {
            return Err(Fault::from(Cause::Corrupt));
        }
        Ok(bytes.clone())
    }

    fn gc_unreferenced_blob(&self, proof: &ArtifactCancelProof) -> Result<bool, Fault> {
        let slot = artifact_owner_slot(proof.org.0, proof.project.0, proof.root.0).get();
        let mut guard = self.state.lock().expect("blob lock");
        // Permanent no-use fence makes repeated GC idempotent (P-artifacts-4).
        if guard.gc_fences.contains(&(slot, proof.root.0)) {
            return Ok(false);
        }
        let next_cursor = {
            let c = guard.slot_cursors.entry(slot).or_insert(0);
            *c += 1;
            *c
        };
        let fence_rec = WalRecord::GcFence {
            org: proof.org,
            project: proof.project,
            root: proof.root,
            cursor_index: next_cursor,
            command_id: proof.command_id,
            control_revision: proof.control_revision,
        };
        // Commit permanent no-use GC fence BEFORE deleting orphan fragments (P-artifacts-4).
        self.append_wal_frame(slot, &fence_rec)?;
        guard.gc_fences.insert((slot, proof.root.0));
        guard
            .fragments
            .retain(|&(s, r, _, _), _| !(s == slot && r == proof.root.0));
        Ok(true)
    }
}

// ------------------------------------------------------------------------------------------------
// Control Metadata Store for Artifacts (Reservations, Bindings, Intents, Cancellations, Ledgers)
// ------------------------------------------------------------------------------------------------

/// Durable control state for private artifacts (quota charges, reservations, bindings, intents,
/// cancellations, deletions, and reference ledgers).
#[derive(Clone, Default)]
pub struct MemoryArtifactControl {
    inner: Arc<Mutex<ArtifactControlState>>,
}

type ArtifactBindingKey = (Id, Id, Id, String, String);
type ArtifactBindingValue = (Id, [u8; 32], [u8; 32], Id);

#[derive(Default)]
struct ArtifactControlState {
    control_revision: u64,
    /// `(org, project, root, private_sources)` -> reservation
    reservations: BTreeMap<(Id, Id, Id, bool), ArtifactQuotaReservation>,
    /// Immutable binding: `(org, project, build, debug_id, path)` -> `(source, generated_sha256, map_sha256, root)`
    bindings: BTreeMap<ArtifactBindingKey, ArtifactBindingValue>,
    /// Published or retired control intents: `(org, project, root)` -> intent
    intents: BTreeMap<(Id, Id, Id), ArtifactReferenceIntent>,
    /// Terminal cancellations: `(org, project, root)` -> proof
    cancellations: BTreeMap<(Id, Id, Id), ArtifactCancelProof>,
    /// Durable quota charges (org -> total charged bytes; NEVER refunded on cancel!)
    org_quota_charged: BTreeMap<Id, u64>,
    project_quota_charged: BTreeMap<(Id, Id), u64>,
    source_quota_charged: BTreeMap<(Id, Id, Id), u64>,
    /// Per-org quota ceiling (0 = unlimited unless set)
    org_quota_limit: BTreeMap<Id, u64>,
    /// Delete generations per org
    delete_generations: BTreeMap<Id, u64>,
    /// Deleted artifact roots
    deleted_roots: BTreeSet<(Id, Id, Id)>,
    /// Per-artifact reference ledgers
    ledgers: BTreeMap<(Id, Id, Id), ReferenceLedger>,
    /// Optional fault injection: fail `publish_artifact` (to simulate crash before control commit!)
    fail_publish: bool,
}

impl MemoryArtifactControl {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_org_quota_limit(&self, org: Id, limit_bytes: u64) {
        self.inner
            .lock()
            .expect("ctl lock")
            .org_quota_limit
            .insert(org, limit_bytes);
    }

    pub fn org_quota_charged(&self, org: Id) -> u64 {
        *self
            .inner
            .lock()
            .expect("ctl lock")
            .org_quota_charged
            .get(&org)
            .unwrap_or(&0)
    }

    pub fn project_quota_charged(&self, org: Id, project: Id) -> u64 {
        *self
            .inner
            .lock()
            .expect("ctl lock")
            .project_quota_charged
            .get(&(org, project))
            .unwrap_or(&0)
    }

    pub fn source_quota_charged(&self, org: Id, project: Id, source: Id) -> u64 {
        *self
            .inner
            .lock()
            .expect("ctl lock")
            .source_quota_charged
            .get(&(org, project, source))
            .unwrap_or(&0)
    }

    pub fn set_fail_publish(&self, fail: bool) {
        self.inner.lock().expect("ctl lock").fail_publish = fail;
    }

    pub fn mark_deleted(&self, org: Id, project: Id, root: Id) {
        let mut g = self.inner.lock().expect("ctl lock");
        g.deleted_roots.insert((org, project, root));
        *g.delete_generations.entry(org).or_insert(0) += 1;
    }

    pub fn bump_delete_generation(&self, org: Id) {
        let mut g = self.inner.lock().expect("ctl lock");
        *g.delete_generations.entry(org).or_insert(0) += 1;
    }
}

impl ArtifactControlStore for MemoryArtifactControl {
    fn reserve_artifact(
        &self,
        manifest: &BlobManifest,
        _source_name: &str,
    ) -> Result<ArtifactQuotaReservation, Fault> {
        let mut g = self.inner.lock().expect("ctl lock");
        let root_key = (manifest.org.0, manifest.project.0, manifest.root.0);
        if g.cancellations.contains_key(&root_key) {
            return Err(Fault::from(Cause::Conflict));
        }

        // Enforce immutable (build, debug_id, path) binding (artifacts-v1.md).
        let bind_key = (
            manifest.org.0,
            manifest.project.0,
            manifest.build.0,
            manifest.debug_id.clone(),
            manifest.path.clone(),
        );
        if let Some(&(src, gen_h, map_h, existing_root)) = g.bindings.get(&bind_key)
            && (src != manifest.source.0
                || gen_h != manifest.generated_sha256
                || map_h != manifest.map_sha256
                || existing_root != manifest.root.0)
        {
            return Err(Fault::from(Cause::Conflict));
        }

        let res_key = (
            manifest.org.0,
            manifest.project.0,
            manifest.root.0,
            manifest.private_sources,
        );
        if let Some(existing) = g.reservations.get(&res_key) {
            // Exact retry resumes existing reservation; mismatched hash/size is conflict.
            if existing.manifest.hash != manifest.hash
                || existing.manifest.size != manifest.size
                || existing.manifest.generated_sha256 != manifest.generated_sha256
                || existing.manifest.map_sha256 != manifest.map_sha256
            {
                return Err(Fault::from(Cause::Conflict));
            }
            return Ok(existing.clone());
        }

        let current_org = *g.org_quota_charged.get(&manifest.org.0).unwrap_or(&0);
        if let Some(&limit) = g.org_quota_limit.get(&manifest.org.0)
            && current_org.saturating_add(manifest.size) > limit
        {
            return Err(Fault::from(Cause::QuotaExceeded));
        }

        g.control_revision += 1;
        *g.org_quota_charged.entry(manifest.org.0).or_insert(0) += manifest.size;
        *g.project_quota_charged
            .entry((manifest.org.0, manifest.project.0))
            .or_insert(0) += manifest.size;
        *g.source_quota_charged
            .entry((manifest.org.0, manifest.project.0, manifest.source.0))
            .or_insert(0) += manifest.size;

        g.bindings.insert(
            bind_key,
            (
                manifest.source.0,
                manifest.generated_sha256,
                manifest.map_sha256,
                manifest.root.0,
            ),
        );

        let mut rid_bytes = [0u8; 16];
        rid_bytes.copy_from_slice(
            &sha256(
                &[
                    manifest.root.0.as_bytes().as_slice(),
                    &[u8::from(manifest.private_sources)],
                ]
                .concat(),
            )[..16],
        );
        if rid_bytes == [0u8; 16] {
            rid_bytes[15] = 1;
        }
        let reservation = ArtifactQuotaReservation {
            reservation_id: Id::from_bytes(rid_bytes).expect("nonzero"),
            org: manifest.org.0,
            project: manifest.project.0,
            source: manifest.source.0,
            root: manifest.root.0,
            charged_bytes: manifest.size,
            manifest: manifest.clone(),
        };
        g.reservations.insert(res_key, reservation.clone());
        Ok(reservation)
    }

    fn publish_artifact(
        &self,
        mut intent: ArtifactReferenceIntent,
    ) -> Result<ArtifactReferenceIntent, Fault> {
        let mut g = self.inner.lock().expect("ctl lock");
        if g.fail_publish {
            return Err(Fault::from(Cause::NoLeader));
        }
        let org = intent.map.manifest.org.0;
        let project = intent.map.manifest.project.0;
        let root = intent.id.0;
        let key = (org, project, root);
        if g.cancellations.contains_key(&key) {
            return Err(Fault::from(Cause::Conflict));
        }
        if let Some(existing) = g.intents.get(&key) {
            if existing.map.hash == intent.map.hash && existing.sources == intent.sources {
                return Ok(existing.clone());
            }
            return Err(Fault::from(Cause::Conflict));
        }
        g.control_revision += 1;
        intent.control_revision = g.control_revision;
        intent.state = IntentState::Published;
        g.intents.insert(key, intent.clone());
        Ok(intent)
    }

    fn lookup_artifact(
        &self,
        org: Id,
        project: Id,
        id: Id,
    ) -> Result<Option<ArtifactReferenceIntent>, Fault> {
        let g = self.inner.lock().expect("ctl lock");
        Ok(g.intents.get(&(org, project, id)).cloned())
    }

    fn cancel_artifact(
        &self,
        org: Id,
        project: Id,
        root: Id,
        command_id: Id,
    ) -> Result<ArtifactCancelProof, Fault> {
        let mut g = self.inner.lock().expect("ctl lock");
        let key = (org, project, root);
        // Cancellation is allowed ONLY when no published reference exists (P-artifacts-4).
        if g.intents.contains_key(&key) {
            return Err(Fault::from(Cause::Conflict));
        }
        if let Some(existing) = g.cancellations.get(&key) {
            return Ok(existing.clone());
        }
        let Some(res) = g.reservations.get(&(org, project, root, false)).cloned() else {
            return Err(Fault::from(Cause::NotFound));
        };
        // Terminal control cancellation fence; quota charges are NOT refunded!
        g.control_revision += 1;
        let proof = ArtifactCancelProof {
            org: IdWrapper(org),
            project: IdWrapper(project),
            root: IdWrapper(root),
            command_id: IdWrapper(command_id),
            control_revision: g.control_revision,
            reservation_id: IdWrapper(res.reservation_id),
            manifest_hash: res.manifest.hash,
        };
        g.cancellations.insert(key, proof.clone());
        Ok(proof)
    }

    fn verify_cancel_proof(&self, proof: &ArtifactCancelProof) -> Result<(), Fault> {
        let g = self.inner.lock().expect("ctl lock");
        let key = (proof.org.0, proof.project.0, proof.root.0);
        if g.intents.contains_key(&key) {
            return Err(Fault::from(Cause::Conflict));
        }
        let Some(stored) = g.cancellations.get(&key) else {
            return Err(Fault::from(Cause::Forbidden));
        };
        if stored != proof {
            return Err(Fault::from(Cause::Forbidden));
        }
        Ok(())
    }

    fn delete_generation(&self, org: Id) -> Result<u64, Fault> {
        Ok(*self
            .inner
            .lock()
            .expect("ctl lock")
            .delete_generations
            .get(&org)
            .unwrap_or(&0))
    }

    fn is_deleted(&self, org: Id, project: Id, root: Id) -> Result<bool, Fault> {
        Ok(self
            .inner
            .lock()
            .expect("ctl lock")
            .deleted_roots
            .contains(&(org, project, root)))
    }

    fn ledger(&self, org: Id, project: Id, root: Id) -> Result<ReferenceLedger, Fault> {
        Ok(self
            .inner
            .lock()
            .expect("ctl lock")
            .ledgers
            .get(&(org, project, root))
            .cloned()
            .unwrap_or_default())
    }

    fn update_ledger<T>(
        &self,
        org: Id,
        project: Id,
        root: Id,
        f: impl FnOnce(&mut ReferenceLedger) -> Result<T, Fault>,
    ) -> Result<T, Fault> {
        let mut g = self.inner.lock().expect("ctl lock");
        let entry = g.ledgers.entry((org, project, root)).or_default();
        f(entry)
    }
}

// ------------------------------------------------------------------------------------------------
// ArtifactService: Upload, Cancel, GC, Effective Retention & Revalidating Stream Read
// ------------------------------------------------------------------------------------------------

/// Protected artifact service implementing `C07-1`, `C07-2`, `C11-3`, `O34-1`, `P-artifacts-1..4`.
pub struct ArtifactService<B, C, A> {
    blobs: B,
    control: C,
    authorizer: A,
    uploads: Mutex<UploadBudget>,
}

impl<B, C, A> ArtifactService<B, C, A>
where
    B: ArtifactBlobStore,
    C: ArtifactControlStore,
    A: ArtifactAuthorizer,
{
    pub fn new(blobs: B, control: C, authorizer: A) -> Self {
        Self {
            blobs,
            control,
            authorizer,
            uploads: Mutex::new(UploadBudget::new(
                DEFAULT_UPLOAD_GLOBAL_BYTES,
                DEFAULT_UPLOAD_PRINCIPAL_BYTES,
            )),
        }
    }

    pub fn set_upload_budget(&self, global_bytes: u64, principal_bytes: u64) {
        *self.uploads.lock().expect("budget lock") =
            UploadBudget::new(global_bytes, principal_bytes);
    }

    /// Handles a canonical multipart upload (`P-artifacts-1`, `P-artifacts-2`, `P-artifacts-4`).
    pub fn put_multipart(
        &self,
        channel: &ArtifactAuthChannel,
        has_query_params: bool,
        scope: &Scope,
        content_type: &str,
        body: &[u8],
        now_ns: i64,
    ) -> Result<ArtifactReferenceIntent, Fault> {
        validate_auth_channel(channel, has_query_params)?;
        let (manifest, file_bytes) = parse_multipart_upload(content_type, body)?;
        self.put(scope, manifest, &file_bytes, now_ns)
    }

    /// Validates, transforms, reserves quota, appends `<= 256 KiB` fragments to the root owner's
    /// slot, verifies durability, and publishes the control reference intent (`C07-1`, `C07-2`).
    pub fn put(
        &self,
        scope: &Scope,
        manifest: ArtifactManifest,
        raw_bytes: &[u8],
        now_ns: i64,
    ) -> Result<ArtifactReferenceIntent, Fault> {
        self.authorizer.revalidate(scope)?;
        if scope.org() != manifest.org
            || !scope.allows(manifest.project, Permission::ArtifactsWrite)
        {
            return Err(Fault::from(Cause::NotFound));
        }
        validate_manifest(&manifest)?;
        if manifest.retain_until_ns <= now_ns {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }

        let policy = self.authorizer.source_policy(
            scope,
            manifest.project,
            manifest.source,
            manifest.build,
            manifest.source_content,
        )?;
        if policy.closed_or_revoked {
            return Err(Fault::from(Cause::Forbidden));
        }
        if manifest.size > policy.max_bytes {
            return Err(Fault::from(Cause::TooLarge));
        }
        if manifest.source_content {
            // Explicit `source_content: true` additionally requires `raw.read` + named source-reader grant!
            if !policy.allow_source_content
                || !scope.allows_source(manifest.project, &policy.source_name)
            {
                return Err(Fault::from(Cause::Forbidden));
            }
        }

        let cost = manifest.size.saturating_mul(UPLOAD_PEAK_FACTOR);
        self.uploads
            .lock()
            .expect("budget lock")
            .try_acquire(scope.principal(), cost)?;
        let _guard = BudgetGuard {
            budget: &self.uploads,
            principal: scope.principal(),
            cost,
        };

        // Verify exact byte count AND SHA-256 BEFORE any durable quota reservation (P-artifacts-2).
        if (raw_bytes.len() as u64) < manifest.size {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        if (raw_bytes.len() as u64) > manifest.size {
            return Err(Fault::from(Cause::TooLarge));
        }
        if sha256(raw_bytes) != manifest.map_sha256 {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }

        // Decode, bound-check, strip `sourcesContent` by default, and extract separate private blob.
        let (public_bytes, private_bytes) = transform_map(raw_bytes, manifest.source_content)?;
        let total_retained =
            public_bytes.len() as u64 + private_bytes.as_ref().map_or(0, |b| b.len() as u64);
        if total_retained > ARTIFACT_BUNDLE_LIMIT {
            return Err(Fault::from(Cause::TooLarge));
        }

        let root_id = manifest.derive_id();
        let mut blob_manifest = BlobManifest {
            org: IdWrapper(manifest.org),
            project: IdWrapper(manifest.project),
            source: IdWrapper(manifest.source),
            root: IdWrapper(root_id),
            build: IdWrapper(manifest.build),
            debug_id: manifest.debug_id.clone(),
            path: manifest.path.clone(),
            generated_sha256: manifest.generated_sha256,
            map_sha256: manifest.map_sha256,
            hash: sha256(&public_bytes),
            size: public_bytes.len() as u64,
            private_sources: false,
            policy_epoch: scope.policy_epoch().get(),
            policy_revision: policy.policy_revision,
            retain_until_ns: manifest.retain_until_ns,
        };

        let reservation = self
            .control
            .reserve_artifact(&blob_manifest, policy.source_name.as_str())?;
        let map_receipt = self
            .blobs
            .write_blob(&reservation.manifest, &public_bytes)?;

        let mut sources_receipt = None;
        if let Some(priv_bytes) = private_bytes {
            blob_manifest.private_sources = true;
            blob_manifest.hash = sha256(&priv_bytes);
            blob_manifest.size = priv_bytes.len() as u64;
            let priv_res = self
                .control
                .reserve_artifact(&blob_manifest, policy.source_name.as_str())?;
            let receipt = self.blobs.write_blob(&priv_res.manifest, &priv_bytes)?;
            sources_receipt = Some(receipt);
        }

        // Control reference intent commits ONLY AFTER all fragments are durable & verified (C07-2).
        let intent = ArtifactReferenceIntent {
            id: IdWrapper(root_id),
            command_id: IdWrapper(root_id),
            control_revision: 0,
            state: IntentState::Published,
            manifest_retain_until_ns: manifest.retain_until_ns,
            source_name: policy.source_name.as_str().to_owned(),
            map: map_receipt,
            sources: sources_receipt,
        };
        self.control.publish_artifact(intent)
    }

    /// Writes a terminal control cancellation fence for an unpublished root (NO quota refund!).
    pub fn cancel_artifact(
        &self,
        scope: &Scope,
        project: Id,
        root: Id,
        command_id: Id,
    ) -> Result<ArtifactCancelProof, Fault> {
        self.authorizer.revalidate(scope)?;
        if !scope.allows(project, Permission::ArtifactsWrite) {
            return Err(Fault::from(Cause::NotFound));
        }
        self.control
            .cancel_artifact(scope.org(), project, root, command_id)
    }

    /// Garbage-collects orphan fragments ONLY with an authoritative cancel proof, committing a
    /// permanent no-use fence in the root's owner slot before deletion (`P-artifacts-4`).
    pub fn gc_unreferenced_blob(&self, proof: &ArtifactCancelProof) -> Result<bool, Fault> {
        self.control.verify_cancel_proof(proof)?;
        self.blobs.gc_unreferenced_blob(proof)
    }

    /// Looks up a published artifact after verifying scope, source policy (closing/revocation),
    /// effective retention, and deletion fences (`P-artifacts-1`, `O34-1`).
    pub fn lookup(
        &self,
        scope: &Scope,
        project: Id,
        id: Id,
        now_ns: i64,
    ) -> Result<ArtifactReferenceIntent, Fault> {
        self.validate_read_fence(scope, project, id, false, now_ns)
    }

    /// Deletion/expiry check sharing the EXACT SAME effective retention as [`Self::lookup`] and
    /// [`Self::open_read_stream`] (`O34-1`).
    pub fn is_due_for_deletion(
        &self,
        org: Id,
        project: Id,
        id: Id,
        now_ns: i64,
    ) -> Result<bool, Fault> {
        let Some(intent) = self.control.lookup_artifact(org, project, id)? else {
            return Ok(true);
        };
        if self.control.is_deleted(org, project, id)? {
            return Ok(true);
        }
        let ledger = self.control.ledger(org, project, id)?;
        Ok(!is_retained_at(
            intent.manifest_retain_until_ns,
            &ledger,
            now_ns,
        ))
    }

    /// Records a reference keeping the artifact retained until at least `retain_until_ns` (`O34-1`).
    pub fn add_reference(
        &self,
        scope: &Scope,
        project: Id,
        id: Id,
        origin: OriginCursor,
        retain_until_ns: i64,
        now_ns: i64,
    ) -> Result<bool, Fault> {
        self.authorizer.revalidate(scope)?;
        if !scope.allows(project, Permission::ArtifactsWrite) {
            return Err(Fault::from(Cause::NotFound));
        }
        let Some(intent) = self.control.lookup_artifact(scope.org(), project, id)? else {
            return Err(Fault::from(Cause::NotFound));
        };
        self.control.update_ledger(scope.org(), project, id, |led| {
            led.add_reference(
                intent.manifest_retain_until_ns,
                origin,
                retain_until_ns,
                now_ns,
            )
        })
    }

    /// Releases a reference origin (`O34-1`).
    pub fn release_reference(
        &self,
        scope: &Scope,
        project: Id,
        id: Id,
        origin: OriginCursor,
        expected_seq: Option<u64>,
    ) -> Result<bool, Fault> {
        self.authorizer.revalidate(scope)?;
        if !scope.allows(project, Permission::ArtifactsWrite) {
            return Err(Fault::from(Cause::NotFound));
        }
        self.control.update_ledger(scope.org(), project, id, |led| {
            led.release_reference(origin, expected_seq)
        })
    }

    /// Handles a closed JSON read request (`read | sources`) and returns download headers +
    /// per-chunk revalidating stream (`C11-3`, `P-artifacts-1`, `P-artifacts-3`, `O34-1`).
    pub fn read_json<'a>(
        &'a self,
        channel: &ArtifactAuthChannel,
        has_query_params: bool,
        scope: Scope,
        content_type: &str,
        body: &[u8],
        now_ns: i64,
    ) -> Result<(ArtifactDownloadHeaders, ArtifactByteStream<'a, B, C, A>), Fault> {
        validate_auth_channel(channel, has_query_params)?;
        let req = parse_read_request(content_type, body)?;
        if scope.org() != req.org {
            return Err(Fault::from(Cause::NotFound));
        }
        let private = req.operation == ArtifactReadOperation::Sources;
        self.open_read_stream(scope, req.project, req.id, private, now_ns)
    }

    /// Opens a per-chunk revalidating stream for either the sanitized map (`private = false`)
    /// or the separate private-sources blob (`private = true`).
    pub fn open_read_stream<'a>(
        &'a self,
        scope: Scope,
        project: Id,
        id: Id,
        private: bool,
        now_ns: i64,
    ) -> Result<(ArtifactDownloadHeaders, ArtifactByteStream<'a, B, C, A>), Fault> {
        let intent = self.validate_read_fence(&scope, project, id, private, now_ns)?;
        let receipt = if private {
            intent
                .sources
                .clone()
                .ok_or_else(|| Fault::from(Cause::NotFound))?
        } else {
            intent.map.clone()
        };
        self.blobs
            .verify_blob(&receipt)
            .map_err(|_| Fault::from(Cause::FailedClosed))?;
        let generation = self.control.delete_generation(scope.org())?;
        let headers = ArtifactDownloadHeaders::for_receipt(id, &receipt);
        let stream = ArtifactByteStream {
            svc: self,
            scope,
            project,
            id,
            private,
            receipt,
            generation,
            next_ordinal: 0,
            aborted: false,
        };
        Ok((headers, stream))
    }

    fn validate_read_fence(
        &self,
        scope: &Scope,
        project: Id,
        id: Id,
        private: bool,
        now_ns: i64,
    ) -> Result<ArtifactReferenceIntent, Fault> {
        self.authorizer.revalidate(scope)?;
        if !scope.allows(project, Permission::ArtifactsRead) {
            return Err(Fault::from(Cause::NotFound));
        }
        let Some(intent) = self.control.lookup_artifact(scope.org(), project, id)? else {
            return Err(Fault::from(Cause::NotFound));
        };
        if intent.state != IntentState::Published
            || self.control.is_deleted(scope.org(), project, id)?
        {
            return Err(Fault::from(Cause::NotFound));
        }
        // Check source closing/revocation policy state.
        let policy = self.authorizer.source_policy(
            scope,
            project,
            intent.map.manifest.source.0,
            intent.map.manifest.build.0,
            private,
        )?;
        if policy.closed_or_revoked {
            return Err(Fault::from(Cause::NotFound));
        }
        if private {
            let source_name =
                SourceName::new(&intent.source_name).map_err(|_| Fault::from(Cause::Corrupt))?;
            if !scope.allows_source(project, &source_name) {
                return Err(Fault::from(Cause::Forbidden));
            }
        }
        // Shared effective retention check (O34-1).
        let ledger = self.control.ledger(scope.org(), project, id)?;
        if !is_retained_at(intent.manifest_retain_until_ns, &ledger, now_ns) {
            return Err(Fault::from(Cause::NotFound));
        }
        Ok(intent)
    }
}

/// Chunk-by-chunk artifact download stream revalidating authority, reference identity, effective
/// retention, and delete generation BEFORE EVERY chunk release and AFTER every fragment fetch
/// (`C11-3`, `P-artifacts-1`, `P-artifacts-3`, `O34-1`).
///
/// Lost authority mid-stream aborts cleanly with `Err(Fault)` — NEVER ends as `Ok(None)`!
pub struct ArtifactByteStream<'a, B, C, A> {
    svc: &'a ArtifactService<B, C, A>,
    scope: Scope,
    project: Id,
    id: Id,
    private: bool,
    receipt: BlobReceipt,
    generation: u64,
    next_ordinal: u32,
    aborted: bool,
}

impl<B, C, A> ArtifactByteStream<'_, B, C, A>
where
    B: ArtifactBlobStore,
    C: ArtifactControlStore,
    A: ArtifactAuthorizer,
{
    pub fn total_bytes(&self) -> u64 {
        self.receipt.manifest.size
    }

    pub fn fragment_count(&self) -> usize {
        self.receipt.fragments.len()
    }

    fn check_fence(&self, now_ns: i64) -> Result<(), Fault> {
        let current = self.svc.validate_read_fence(
            &self.scope,
            self.project,
            self.id,
            self.private,
            now_ns,
        )?;
        let current_receipt = if self.private {
            current
                .sources
                .as_ref()
                .ok_or_else(|| Fault::from(Cause::NotFound))?
        } else {
            &current.map
        };
        if current_receipt != &self.receipt {
            return Err(Fault::from(Cause::NotFound));
        }
        let current_gen = self.svc.control.delete_generation(self.scope.org())?;
        if current_gen != self.generation {
            return Err(Fault::from(Cause::NotFound));
        }
        Ok(())
    }

    /// Reads the next verified fragment (`<= 256 KiB`).
    /// - `Ok(Some(bytes))`: verified and authorized chunk.
    /// - `Ok(None)`: all fragments released cleanly.
    /// - `Err(fault)`: stream aborted (lost auth/retention/deletion/corruption); NEVER ends as success!
    pub fn next_chunk(&mut self, now_ns: i64) -> Result<Option<Vec<u8>>, Fault> {
        if self.aborted {
            return Err(Fault::from(Cause::Cancelled));
        }
        if (self.next_ordinal as usize) >= self.receipt.fragments.len() {
            return Ok(None);
        }
        // Pre-release revalidation fence before fetching/releasing chunk.
        if let Err(e) = self.check_fence(now_ns) {
            self.aborted = true;
            return Err(e);
        }
        let data = match self
            .svc
            .blobs
            .read_blob_fragment(&self.receipt, self.next_ordinal)
        {
            Ok(d) => d,
            Err(e) => {
                self.aborted = true;
                return Err(e);
            }
        };
        // Post-fetch revalidation fence: bytes fetched while revocation landed are discarded!
        if let Err(e) = self.check_fence(now_ns) {
            self.aborted = true;
            return Err(e);
        }
        self.next_ordinal += 1;
        Ok(Some(data))
    }

    /// Drains the entire stream into bytes, aborting on any mid-stream fence failure.
    pub fn read_all(&mut self, now_ns: i64) -> Result<Vec<u8>, Fault> {
        let mut out = Vec::with_capacity(self.receipt.manifest.size as usize);
        while let Some(chunk) = self.next_chunk(now_ns)? {
            out.extend_from_slice(&chunk);
        }
        if out.len() as u64 != self.receipt.manifest.size || sha256(&out) != self.receipt.hash {
            return Err(Fault::from(Cause::Corrupt));
        }
        Ok(out)
    }

    /// Returns whether the stream was aborted mid-transfer due to lost auth/reference/corruption.
    pub fn is_aborted(&self) -> bool {
        self.aborted
    }
}

/// Helper to build a valid `multipart/form-data` body for callers and tests.
pub fn build_multipart_body(boundary: &str, manifest_json: &[u8], file_bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    out.extend_from_slice(b"Content-Disposition: form-data; name=\"manifest\"\r\n");
    out.extend_from_slice(b"Content-Type: application/json\r\n\r\n");
    out.extend_from_slice(manifest_json);
    out.extend_from_slice(format!("\r\n--{boundary}\r\n").as_bytes());
    out.extend_from_slice(
        b"Content-Disposition: form-data; name=\"file\"; filename=\"../../ignored.js.map\"\r\n",
    );
    out.extend_from_slice(b"Content-Type: application/octet-stream\r\n\r\n");
    out.extend_from_slice(file_bytes);
    out.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    out
}

/// Checks whether a `Fault` code is `NotFound` (useful for callers masking missing/denied).
pub fn is_not_found(err: &Fault) -> bool {
    err.code() == Code::NotFound
}
