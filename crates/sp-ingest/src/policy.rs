// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Ed25519-signed capture policy envelopes, fail-closed policy evaluation, source descriptors,
//! and joint control/data-group source grant resolution (`C09-2`, `D5-4`, `P-ingest-3`).
//!
//! Pure sans-IO core: wall time is injected via `&dyn sp_sim::Clock`.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use sp_control::registry::{
    MAX_KEY_ID_BYTES, MAX_RESTRICTED_RAW_BYTES, MAX_RESTRICTED_RAW_RETENTION_DAYS, SourceKind,
    SourceRecord, TypedSourcePolicyRecord,
};
use sp_model::{
    Cause, Fault, Id, InvalidReason, ROUTE_SLOTS, SIGNALS, Signal, SourceClass, canonicalize,
    format_canonical_u64, parse_canonical_u64, sha256, validate,
};
use sp_sim::Clock;

/// Protocol version of [`CapturePolicyEnvelope`] and [`CapturePolicyPayload`].
pub const CAPTURE_POLICY_VERSION: u16 = 1;

/// Required signature algorithm identifier (`C09-2`, `ingestion-v1.md`).
pub const CAPTURE_POLICY_ALGORITHM: &str = "Ed25519";

/// Routing protocol version advertised in [`SourceDescriptor`].
pub const ROUTING_VERSION: u16 = 1;

/// Maximum serialized size of a capture policy envelope JSON document (64 KiB).
pub const MAX_POLICY_ENVELOPE_BYTES: usize = 64 * 1024;

/// Typed fail-closed error returned when verifying or resolving a capture policy (`C09-2`, `D5-4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyError {
    /// Envelope or payload JSON is malformed, non-canonical, or contains unknown/duplicate keys.
    Malformed(&'static str),
    /// Envelope version or algorithm is unsupported.
    Unsupported(&'static str),
    /// Signing `key_id` is not in the pinned installation trust map.
    UnknownKey,
    /// Ed25519 signature verification failed.
    InvalidSignature,
    /// Policy `(org, project, source)` does not match the expected binding.
    ScopeMismatch,
    /// Policy revision is zero or older than the required floor.
    StaleRevision,
    /// Policy expiry (`expires_ns`) has elapsed at the injected clock's wall time.
    Expired,
    /// Policy attempted to enable a forbidden capture capability (`bodies`, heap dumps, arbitrary
    /// getters, or unmasked replay — `D5-4`).
    ForbiddenCapability(&'static str),
    /// Policy is unavailable (missing / fetch failed -> fail closed).
    Unavailable,
}

impl PolicyError {
    /// Maps this policy failure to a bounded [`Fault`] carrying no sensitive content.
    pub fn to_fault(&self) -> Fault {
        match self {
            PolicyError::Malformed(_) => Fault::from(Cause::Invalid(InvalidReason::Batch)),
            PolicyError::Unsupported(_) => Fault::from(Cause::Unsupported),
            PolicyError::UnknownKey
            | PolicyError::InvalidSignature
            | PolicyError::ScopeMismatch
            | PolicyError::ForbiddenCapability(_) => Fault::from(Cause::Forbidden),
            PolicyError::StaleRevision | PolicyError::Expired => {
                Fault::from(Cause::Invalid(InvalidReason::Batch))
            }
            PolicyError::Unavailable => Fault::from(Cause::FailedClosed),
        }
    }
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyError::Malformed(detail) => write!(f, "malformed capture policy: {detail}"),
            PolicyError::Unsupported(detail) => write!(f, "unsupported capture policy: {detail}"),
            PolicyError::UnknownKey => f.write_str("unknown policy signing key_id"),
            PolicyError::InvalidSignature => f.write_str("invalid Ed25519 policy signature"),
            PolicyError::ScopeMismatch => f.write_str("capture policy scope/source mismatch"),
            PolicyError::StaleRevision => f.write_str("capture policy revision is stale"),
            PolicyError::Expired => f.write_str("capture policy expired"),
            PolicyError::ForbiddenCapability(cap) => {
                write!(
                    f,
                    "capture policy cannot enable forbidden capability: {cap}"
                )
            }
            PolicyError::Unavailable => f.write_str("capture policy unavailable"),
        }
    }
}

impl std::error::Error for PolicyError {}

/// Pinned installation trust map of `key_id -> 32-byte Ed25519 public key` (`C09-2`).
///
/// Public keys MUST be pinned out of band at onboarding/deployment; a later source response cannot
/// silently replace this trust root (`ingestion-v1.md`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustedPolicyKeys {
    keys: BTreeMap<String, [u8; 32]>,
}

impl TrustedPolicyKeys {
    pub fn new() -> TrustedPolicyKeys {
        TrustedPolicyKeys {
            keys: BTreeMap::new(),
        }
    }

    /// Registers a pinned 32-byte Ed25519 public key under `key_id`.
    pub fn insert(&mut self, key_id: impl Into<String>, public_key: [u8; 32]) -> Result<(), Fault> {
        let key_id = key_id.into();
        if key_id.is_empty() || key_id.len() > MAX_KEY_ID_BYTES || public_key == [0u8; 32] {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
        self.keys.insert(key_id, public_key);
        Ok(())
    }

    /// Registers the public key of `key_pair` under its canonical fingerprint [`key_id_for_public_key`].
    pub fn insert_keypair(&mut self, key_pair: &Ed25519KeyPair) -> Result<String, Fault> {
        let pk_slice = key_pair.public_key().as_ref();
        let pk: [u8; 32] = pk_slice
            .try_into()
            .map_err(|_| Fault::from(Cause::Invalid(InvalidReason::Batch)))?;
        let id = key_id_for_public_key(&pk);
        self.insert(id.clone(), pk)?;
        Ok(id)
    }

    pub fn get(&self, key_id: &str) -> Option<&[u8; 32]> {
        self.keys.get(key_id)
    }
}

/// Owned Ed25519 installation policy signer (`C09-2`), keeping `ring` encapsulated in `sp-ingest`.
pub struct CapturePolicySigner {
    key_pair: Ed25519KeyPair,
    public_key: [u8; 32],
    key_id: String,
}

impl CapturePolicySigner {
    /// Builds a signer deterministically from a 32-byte Ed25519 seed.
    pub fn from_seed(seed: &[u8; 32]) -> Result<CapturePolicySigner, PolicyError> {
        let key_pair = Ed25519KeyPair::from_seed_unchecked(seed)
            .map_err(|_| PolicyError::Malformed("ed25519_seed"))?;
        let public_key: [u8; 32] = key_pair
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| PolicyError::Malformed("ed25519_pubkey"))?;
        let key_id = key_id_for_public_key(&public_key);
        Ok(CapturePolicySigner {
            key_pair,
            public_key,
            key_id,
        })
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.public_key
    }

    /// Signs a canonical [`CapturePolicyPayload`] into a [`CapturePolicyEnvelope`].
    pub fn sign_payload(
        &self,
        payload: &CapturePolicyPayload,
    ) -> Result<CapturePolicyEnvelope, PolicyError> {
        CapturePolicyEnvelope::sign(payload, self.key_id.clone(), &self.key_pair)
    }

    /// Signs arbitrary canonical bytes (e.g. `TypedSourcePolicyRecord` hash) with Ed25519.
    pub fn sign_bytes(&self, message: &[u8]) -> [u8; 64] {
        let sig = self.key_pair.sign(message);
        let mut out = [0u8; 64];
        out.copy_from_slice(sig.as_ref());
        out
    }

    /// Returns a [`TrustedPolicyKeys`] map containing this signer's pinned public key.
    pub fn trusted_keys(&self) -> TrustedPolicyKeys {
        let mut keys = TrustedPolicyKeys::new();
        let _ = keys.insert(self.key_id.clone(), self.public_key);
        keys
    }
}

/// Computes the canonical installation key-ID fingerprint (32 lowercase hex chars = first 16 bytes
/// of SHA-256 over the 32-byte Ed25519 public key).
pub fn key_id_for_public_key(public_key: &[u8; 32]) -> String {
    let digest = sha256(public_key);
    let mut out = String::with_capacity(32);
    for byte in &digest[..16] {
        use core::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Expected identity binding checked during [`CapturePolicyEnvelope::verify`] (`C09-2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyBinding {
    pub org: Id,
    pub project: Id,
    pub source: Id,
    pub min_revision: Option<u64>,
}

/// Canonical payload inside a [`CapturePolicyEnvelope`] (`ingestion-v1.md`, `C09-2`, `D5-4`).
///
/// Every capture boolean is independent; `bodies` is ALWAYS `false`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapturePolicyPayload {
    pub version: u16,
    pub org: Id,
    pub project: Id,
    pub source: Id,
    pub revision: u64,
    pub expires_ns: u64,
    pub errors: bool,
    pub logs: bool,
    pub traces: bool,
    pub jobs: bool,
    pub loss: bool,
    pub replay: bool,
    /// Must always remain `false` (`D5-4`).
    pub bodies: bool,
}

impl CapturePolicyPayload {
    /// Builds a capture policy payload via the single canonical builder (`ingestion-v1.md` §Onboarding).
    ///
    /// Each capture boolean is independent and requires active admission authorization, enabled
    /// non-closing policy, and explicit signal enablement; `replay` additionally requires explicit
    /// `replay_enabled`; `bodies` is unconditionally `false`.
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        org: Id,
        project: Id,
        source: Id,
        revision: u64,
        expires_ns: u64,
        admission_authorized: bool,
        policy_enabled: bool,
        policy_closing: bool,
        allowed_signals: &BTreeSet<Signal>,
        replay_enabled: bool,
    ) -> Result<CapturePolicyPayload, PolicyError> {
        if revision == 0 {
            return Err(PolicyError::StaleRevision);
        }
        if expires_ns == 0 {
            return Err(PolicyError::Expired);
        }
        let active = admission_authorized && policy_enabled && !policy_closing;
        Ok(CapturePolicyPayload {
            version: CAPTURE_POLICY_VERSION,
            org,
            project,
            source,
            revision,
            expires_ns,
            errors: active && allowed_signals.contains(&Signal::Error),
            logs: active && allowed_signals.contains(&Signal::Log),
            traces: active && allowed_signals.contains(&Signal::Span),
            jobs: active && allowed_signals.contains(&Signal::JobAttempt),
            loss: active && allowed_signals.contains(&Signal::Loss),
            replay: active && replay_enabled && allowed_signals.contains(&Signal::ReplayChunk),
            bodies: false,
        })
    }

    /// Validates structural and safety invariants (refuses `bodies: true`, `version != 1`,
    /// `revision == 0`, `expires_ns == 0`).
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.version != CAPTURE_POLICY_VERSION {
            return Err(PolicyError::Unsupported("version"));
        }
        if self.revision == 0 {
            return Err(PolicyError::StaleRevision);
        }
        if self.expires_ns == 0 {
            return Err(PolicyError::Expired);
        }
        if self.bodies {
            return Err(PolicyError::ForbiddenCapability("bodies"));
        }
        Ok(())
    }

    /// Encodes `self` as canonical UTF-8 JSON bytes (`sp_model::canonicalize`) suitable for Ed25519
    /// signing and verification (`C09-2`).
    pub fn to_canonical_json(&self) -> Result<Vec<u8>, PolicyError> {
        self.validate()?;
        // Keys in UTF-8 byte order; passed through `sp_model::canonicalize` to guarantee exact
        // agreement with the protocol canonicalizer.
        let raw = format!(
            "{{\"bodies\":{},\"errors\":{},\"expires_ns\":\"{}\",\"jobs\":{},\"logs\":{},\"loss\":{},\"org\":\"{}\",\"project\":\"{}\",\"replay\":{},\"revision\":\"{}\",\"source\":\"{}\",\"traces\":{},\"version\":{}}}",
            self.bodies,
            self.errors,
            format_canonical_u64(self.expires_ns),
            self.jobs,
            self.logs,
            self.loss,
            self.org,
            self.project,
            self.replay,
            format_canonical_u64(self.revision),
            self.source,
            self.traces,
            self.version,
        );
        canonicalize(raw.as_bytes()).map_err(|_| PolicyError::Malformed("canonicalize"))
    }

    /// Strictly parses canonical UTF-8 JSON bytes into a [`CapturePolicyPayload`].
    ///
    /// Rejects non-canonical bytes, duplicate keys, unknown keys (including forbidden remote
    /// capability fields like `heap_dumps`, `js_getters`, `unmasked_replay`), floating/nonfinite
    /// numbers, non-canonical decimal strings, missing booleans, and `bodies: true`.
    pub fn from_canonical_json(bytes: &[u8]) -> Result<CapturePolicyPayload, PolicyError> {
        let canon = canonicalize(bytes).map_err(|_| PolicyError::Malformed("strict_json"))?;
        if canon != bytes {
            return Err(PolicyError::Malformed("non_canonical_payload"));
        }
        let val: serde_json::Value =
            serde_json::from_slice(bytes).map_err(|_| PolicyError::Malformed("json_parse"))?;
        let obj = val
            .as_object()
            .ok_or(PolicyError::Malformed("payload_not_object"))?;

        const ALLOWED: [&str; 13] = [
            "version",
            "org",
            "project",
            "source",
            "revision",
            "expires_ns",
            "errors",
            "logs",
            "traces",
            "jobs",
            "loss",
            "replay",
            "bodies",
        ];

        for key in obj.keys() {
            if !ALLOWED.contains(&key.as_str()) {
                if is_forbidden_policy_key(key) {
                    return Err(PolicyError::ForbiddenCapability("forbidden_policy_key"));
                }
                return Err(PolicyError::Malformed("unknown_payload_key"));
            }
        }
        if obj.len() != ALLOWED.len() {
            return Err(PolicyError::Malformed("missing_payload_key"));
        }

        let version_val = obj
            .get("version")
            .ok_or(PolicyError::Malformed("version"))?;
        let version_u64 = match version_val {
            serde_json::Value::Number(n) if n.is_u64() => n
                .as_u64()
                .ok_or(PolicyError::Malformed("version_not_integer"))?,
            _ => return Err(PolicyError::Malformed("version_type")),
        };
        if version_u64 != u64::from(CAPTURE_POLICY_VERSION) {
            return Err(PolicyError::Unsupported("version"));
        }

        let req_id = |k: &'static str| -> Result<Id, PolicyError> {
            let s = obj
                .get(k)
                .and_then(serde_json::Value::as_str)
                .ok_or(PolicyError::Malformed(k))?;
            Id::from_str(s).map_err(|_| PolicyError::Malformed(k))
        };
        let req_dec_u64 = |k: &'static str| -> Result<u64, PolicyError> {
            let s = obj
                .get(k)
                .and_then(serde_json::Value::as_str)
                .ok_or(PolicyError::Malformed(k))?;
            parse_canonical_u64(s).map_err(|_| PolicyError::Malformed(k))
        };
        let req_bool = |k: &'static str| -> Result<bool, PolicyError> {
            obj.get(k)
                .and_then(serde_json::Value::as_bool)
                .ok_or(PolicyError::Malformed(k))
        };

        let payload = CapturePolicyPayload {
            version: CAPTURE_POLICY_VERSION,
            org: req_id("org")?,
            project: req_id("project")?,
            source: req_id("source")?,
            revision: req_dec_u64("revision")?,
            expires_ns: req_dec_u64("expires_ns")?,
            errors: req_bool("errors")?,
            logs: req_bool("logs")?,
            traces: req_bool("traces")?,
            jobs: req_bool("jobs")?,
            loss: req_bool("loss")?,
            replay: req_bool("replay")?,
            bodies: req_bool("bodies")?,
        };
        payload.validate()?;
        Ok(payload)
    }
}

fn is_forbidden_policy_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "request_bodies"
            | "response_bodies"
            | "raw_bodies"
            | "heap_dumps"
            | "heap_dump"
            | "heap"
            | "arbitrary_getters"
            | "js_getters"
            | "getters"
            | "unmasked_replay"
            | "raw_dom"
            | "locals"
    )
}

/// Ed25519-signed capture policy envelope (`C09-2`, `ingestion-v1.md` §Onboarding).
///
/// Exact fields: `version`, `algorithm`, `key_id`, `payload` (unpadded base64url of canonical
/// UTF-8 policy JSON), `signature` (unpadded base64url of 64-byte Ed25519 signature).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturePolicyEnvelope {
    pub version: u16,
    pub algorithm: String,
    pub key_id: String,
    pub payload: String,
    pub signature: String,
}

impl CapturePolicyEnvelope {
    /// Signs `payload` over its canonical UTF-8 JSON bytes with `key_pair` (`C09-2`).
    pub fn sign(
        payload: &CapturePolicyPayload,
        key_id: impl Into<String>,
        key_pair: &Ed25519KeyPair,
    ) -> Result<CapturePolicyEnvelope, PolicyError> {
        let key_id = key_id.into();
        if key_id.is_empty() || key_id.len() > MAX_KEY_ID_BYTES {
            return Err(PolicyError::Malformed("key_id"));
        }
        let canonical_bytes = payload.to_canonical_json()?;
        let sig = key_pair.sign(&canonical_bytes);
        Ok(CapturePolicyEnvelope {
            version: CAPTURE_POLICY_VERSION,
            algorithm: CAPTURE_POLICY_ALGORITHM.to_owned(),
            key_id,
            payload: base64url_encode(&canonical_bytes),
            signature: base64url_encode(sig.as_ref()),
        })
    }

    /// Encodes the envelope as canonical JSON bytes.
    pub fn encode_canonical_json(&self) -> Result<Vec<u8>, PolicyError> {
        let mut map = serde_json::Map::new();
        map.insert(
            "algorithm".to_owned(),
            serde_json::Value::String(self.algorithm.clone()),
        );
        map.insert(
            "key_id".to_owned(),
            serde_json::Value::String(self.key_id.clone()),
        );
        map.insert(
            "payload".to_owned(),
            serde_json::Value::String(self.payload.clone()),
        );
        map.insert(
            "signature".to_owned(),
            serde_json::Value::String(self.signature.clone()),
        );
        map.insert(
            "version".to_owned(),
            serde_json::Value::Number(serde_json::Number::from(self.version)),
        );
        let raw = serde_json::to_vec(&serde_json::Value::Object(map))
            .map_err(|_| PolicyError::Malformed("encode_envelope"))?;
        canonicalize(&raw).map_err(|_| PolicyError::Malformed("canonicalize_envelope"))
    }

    /// Strictly decodes a [`CapturePolicyEnvelope`] from raw JSON bytes.
    ///
    /// Rejects duplicate keys, unknown keys, missing fields, oversized bodies, invalid UTF-8, and
    /// non-integer version values.
    pub fn decode_json(raw: &[u8]) -> Result<CapturePolicyEnvelope, PolicyError> {
        if raw.len() > MAX_POLICY_ENVELOPE_BYTES {
            return Err(PolicyError::Malformed("envelope_too_large"));
        }
        validate(raw).map_err(|_| PolicyError::Malformed("strict_json"))?;
        let val: serde_json::Value =
            serde_json::from_slice(raw).map_err(|_| PolicyError::Malformed("json_parse"))?;
        let obj = val
            .as_object()
            .ok_or(PolicyError::Malformed("envelope_not_object"))?;
        const ALLOWED: [&str; 5] = ["version", "algorithm", "key_id", "payload", "signature"];
        for k in obj.keys() {
            if !ALLOWED.contains(&k.as_str()) {
                return Err(PolicyError::Malformed("unknown_envelope_key"));
            }
        }
        if obj.len() != ALLOWED.len() {
            return Err(PolicyError::Malformed("missing_envelope_key"));
        }
        let version_u64 = match obj.get("version") {
            Some(serde_json::Value::Number(n)) if n.is_u64() => n
                .as_u64()
                .ok_or(PolicyError::Malformed("version_not_integer"))?,
            _ => return Err(PolicyError::Malformed("version_type")),
        };
        let version =
            u16::try_from(version_u64).map_err(|_| PolicyError::Unsupported("version"))?;
        let req_str = |k: &'static str| -> Result<String, PolicyError> {
            obj.get(k)
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
                .ok_or(PolicyError::Malformed(k))
        };
        Ok(CapturePolicyEnvelope {
            version,
            algorithm: req_str("algorithm")?,
            key_id: req_str("key_id")?,
            payload: req_str("payload")?,
            signature: req_str("signature")?,
        })
    }

    /// Verifies the Ed25519 signature over canonical payload JSON BEFORE interpreting policy
    /// fields, then checks binding `(org, project, source, min_revision)`, forbidden capabilities,
    /// and expiration against `clock` (`C09-2`, `D5-4`).
    pub fn verify(
        &self,
        trusted_keys: &TrustedPolicyKeys,
        binding: &PolicyBinding,
        clock: &dyn Clock,
    ) -> Result<CapturePolicyPayload, PolicyError> {
        if self.version != CAPTURE_POLICY_VERSION {
            return Err(PolicyError::Unsupported("envelope_version"));
        }
        if self.algorithm != CAPTURE_POLICY_ALGORITHM {
            return Err(PolicyError::Unsupported("algorithm"));
        }
        if self.key_id.is_empty() || self.key_id.len() > MAX_KEY_ID_BYTES {
            return Err(PolicyError::Malformed("key_id"));
        }
        if self.payload.len() > MAX_POLICY_ENVELOPE_BYTES {
            return Err(PolicyError::Malformed("payload_too_large"));
        }
        let pub_key = trusted_keys
            .get(&self.key_id)
            .ok_or(PolicyError::UnknownKey)?;

        let payload_bytes =
            base64url_decode(&self.payload).ok_or(PolicyError::Malformed("payload_base64url"))?;
        let sig_bytes = base64url_decode(&self.signature)
            .ok_or(PolicyError::Malformed("signature_base64url"))?;
        if sig_bytes.len() != 64 {
            return Err(PolicyError::InvalidSignature);
        }

        // Verify signature over the exact raw UTF-8 payload bytes BEFORE parsing/interpreting.
        let verifier = UnparsedPublicKey::new(&ED25519, pub_key);
        verifier
            .verify(&payload_bytes, &sig_bytes)
            .map_err(|_| PolicyError::InvalidSignature)?;

        // Strictly verify canonical JSON and decode closed payload.
        let payload = CapturePolicyPayload::from_canonical_json(&payload_bytes)?;

        if payload.org != binding.org
            || payload.project != binding.project
            || payload.source != binding.source
        {
            return Err(PolicyError::ScopeMismatch);
        }
        if let Some(min_rev) = binding.min_revision
            && payload.revision < min_rev
        {
            return Err(PolicyError::StaleRevision);
        }
        let now_ns = clock.now_wall().as_nanos();
        if now_ns >= payload.expires_ns {
            return Err(PolicyError::Expired);
        }
        Ok(payload)
    }
}

/// Local deployment baseline that can ONLY narrow (never widen) a signed remote capture policy
/// (`C09-2`, `D5-4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalCaptureBaseline {
    pub allow_errors: bool,
    pub allow_logs: bool,
    pub allow_traces: bool,
    pub allow_jobs: bool,
    pub allow_loss: bool,
    /// Replay requires BOTH explicit server policy enablement AND local deployment opt-in (`D10.1`).
    pub allow_masked_replay: bool,
}

impl Default for LocalCaptureBaseline {
    /// Restrictive built-in baseline (`D5-4`): replay off by default, core signals allowed only
    /// when also authorized by signed server policy.
    fn default() -> Self {
        LocalCaptureBaseline {
            allow_errors: true,
            allow_logs: true,
            allow_traces: true,
            allow_jobs: true,
            allow_loss: true,
            allow_masked_replay: false,
        }
    }
}

/// Effective client capture flags after fail-closed verification and local narrowing (`D5-4`).
///
/// Forbidden capabilities (`bodies`, `heap_dumps`, `arbitrary_getters`, `unmasked_replay`) are
/// non-existent / permanently `false` by construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EffectiveCapturePolicy {
    pub revision: u64,
    pub errors: bool,
    pub logs: bool,
    pub traces: bool,
    pub jobs: bool,
    pub loss: bool,
    /// Only masked structural replay is ever representable; unmasked replay is impossible (`D5-4`).
    pub masked_replay: bool,
    /// Always `false` (`D5-4`).
    pub bodies: bool,
    /// Always `false` (`D5-4`).
    pub heap_dumps: bool,
    /// Always `false` (`D5-4`).
    pub arbitrary_getters: bool,
    /// Always `false` (`D5-4`).
    pub unmasked_replay: bool,
}

impl EffectiveCapturePolicy {
    /// Fail-closed state: all optional capture disabled (`D5-4`, `C09-2`).
    pub const fn disabled() -> EffectiveCapturePolicy {
        EffectiveCapturePolicy {
            revision: 0,
            errors: false,
            logs: false,
            traces: false,
            jobs: false,
            loss: false,
            masked_replay: false,
            bodies: false,
            heap_dumps: false,
            arbitrary_getters: false,
            unmasked_replay: false,
        }
    }
}

/// Evaluates an optional signed [`CapturePolicyEnvelope`] fail-closed against `trusted_keys`,
/// `binding`, `local_baseline`, and `clock` (`C09-2`, `D5-4`).
///
/// When the envelope is `None` (unavailable) or fails any verification check (unknown key, bad
/// signature, scope mismatch, stale revision, expired, or forbidden capability), returns
/// `(EffectiveCapturePolicy::disabled(), Some(err))`.
pub fn evaluate_capture_policy(
    envelope: Option<&CapturePolicyEnvelope>,
    trusted_keys: &TrustedPolicyKeys,
    binding: &PolicyBinding,
    local_baseline: &LocalCaptureBaseline,
    clock: &dyn Clock,
) -> (EffectiveCapturePolicy, Option<PolicyError>) {
    let Some(env) = envelope else {
        return (
            EffectiveCapturePolicy::disabled(),
            Some(PolicyError::Unavailable),
        );
    };
    match env.verify(trusted_keys, binding, clock) {
        Ok(payload) => (
            EffectiveCapturePolicy {
                revision: payload.revision,
                errors: payload.errors && local_baseline.allow_errors,
                logs: payload.logs && local_baseline.allow_logs,
                traces: payload.traces && local_baseline.allow_traces,
                jobs: payload.jobs && local_baseline.allow_jobs,
                loss: payload.loss && local_baseline.allow_loss,
                masked_replay: payload.replay && local_baseline.allow_masked_replay,
                bodies: false,
                heap_dumps: false,
                arbitrary_getters: false,
                unmasked_replay: false,
            },
            None,
        ),
        Err(err) => (EffectiveCapturePolicy::disabled(), Some(err)),
    }
}

// ------------------------------------------------------------------------------------------------
// Source Descriptor, Closed Resource Registry, Log Templates & SourceGrant (`P-ingest-3`, `C03-2`)
// ------------------------------------------------------------------------------------------------

/// Public routing descriptor exposed for an authenticated source (`P-ingest-3`, `ingestion-v1.md`).
///
/// Exposes version, org/project/source, routing version 1, 64 slots, and policy revision — NEVER
/// credentials or read permissions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceDescriptor {
    pub version: u16,
    pub org: Id,
    pub project: Id,
    pub source: Id,
    pub routing_version: u16,
    pub route_slots: u16,
    pub policy_revision: u64,
}

impl SourceDescriptor {
    pub fn from_grant(grant: &SourceGrant) -> SourceDescriptor {
        SourceDescriptor {
            version: CAPTURE_POLICY_VERSION,
            org: grant.org,
            project: grant.project,
            source: grant.source,
            routing_version: ROUTING_VERSION,
            route_slots: ROUTE_SLOTS,
            policy_revision: grant.policy_revision,
        }
    }
}

/// Closed project-bound resource identity registry (`P-ingest-5`, `ingestion-v1.md`).
///
/// Missing, zero, uppercase, malformed, or unregistered identities are rejected on admission.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResourceRegistry {
    pub service_ids: BTreeSet<Id>,
    pub environment_ids: BTreeSet<Id>,
    pub build_ids: BTreeSet<Id>,
    pub instance_pseudonyms: BTreeSet<String>,
}

impl ResourceRegistry {
    pub fn contains_resource(
        &self,
        service_id: Id,
        environment_id: Id,
        build_id: Id,
        instance_pseudonym: &str,
    ) -> bool {
        self.service_ids.contains(&service_id)
            && self.environment_ids.contains(&environment_id)
            && self.build_ids.contains(&build_id)
            && self.instance_pseudonyms.contains(instance_pseudonym)
    }
}

/// Declared type of a log template placeholder (`D5-1`, `P-ingest-3`, `R15-1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TemplateFieldType {
    /// Finite allowlisted enum string.
    Enum,
    /// Bounded safe string (must match allowlist when non-empty; never free-form raw text unless
    /// `restricted_raw` is set under a `restricted_raw` source policy).
    String,
    /// Canonical signed 64-bit decimal integer string.
    Int,
    /// Canonical unsigned 64-bit decimal integer string.
    Uint,
    /// `"true"` or `"false"`.
    Bool,
    /// Must match a registered origin alias in `SourceGrant::approved_origin_aliases` (`D5-3`).
    OriginAlias,
    /// Must match a registered path template in `SourceGrant::approved_path_templates` (`D5-3`).
    PathTemplate,
    /// Explicitly bounded raw text field permitted ONLY on a `restricted_raw` source (`D5-2`).
    RestrictedRaw,
}

impl TemplateFieldType {
    pub fn parse(s: &str) -> Option<TemplateFieldType> {
        match s {
            "enum" => Some(TemplateFieldType::Enum),
            "string" => Some(TemplateFieldType::String),
            "int" => Some(TemplateFieldType::Int),
            "uint" => Some(TemplateFieldType::Uint),
            "bool" => Some(TemplateFieldType::Bool),
            "origin_alias" => Some(TemplateFieldType::OriginAlias),
            "path_template" => Some(TemplateFieldType::PathTemplate),
            "restricted_raw" => Some(TemplateFieldType::RestrictedRaw),
            _ => None,
        }
    }
}

/// One typed field registered inside a [`RegisteredLogTemplate`] (`D5-1`, `D5-2`, `P-ingest-6`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisteredTemplateField {
    pub name: String,
    pub field_type: TemplateFieldType,
    pub max_bytes: usize,
    pub allowed_values: BTreeSet<String>,
    pub restricted_raw: bool,
    pub required: bool,
}

/// An immutable registered log template revision (`D5-1`, `P-ingest-6`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisteredLogTemplate {
    pub template_id: Id,
    pub revision: u64,
    /// Safe message pattern with `{field_name}` placeholders rendered once at admission.
    pub pattern: String,
    pub fields: BTreeMap<String, RegisteredTemplateField>,
}

/// Active administrative `restricted_raw` source policy metadata (`D5-2`, `P-ingest-3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveRestrictedRawPolicy {
    /// Organization member or admin owning this restricted-raw policy.
    pub owner: Id,
    /// Verified membership/admin status of `owner` in the organization.
    pub owner_is_org_member: bool,
    /// Bounded non-empty rationale.
    pub rationale: String,
    /// Hard expiration wall timestamp in Unix nanoseconds.
    pub expires_at_ns: u64,
    /// Maximum raw field size in bytes (`1..=65536`).
    pub max_bytes: u32,
    /// Effective retention days (`1..=7`, never exceeding 7 days).
    pub retention_days: u16,
    /// Whether at least one named reader holds a restricted reader grant for this source.
    pub has_named_reader_grant: bool,
}

impl ActiveRestrictedRawPolicy {
    /// Checks every `D5-2` / `P-ingest-3` requirement against `clock`.
    pub fn validate_active(&self, clock: &dyn Clock) -> Result<(), Fault> {
        if !self.owner_is_org_member {
            return Err(Fault::from(Cause::Forbidden));
        }
        if self.rationale.trim().is_empty() || self.rationale.len() > 256 {
            return Err(Fault::from(Cause::Forbidden));
        }
        if !self.has_named_reader_grant {
            return Err(Fault::from(Cause::Forbidden));
        }
        if self.max_bytes == 0 || self.max_bytes > MAX_RESTRICTED_RAW_BYTES {
            return Err(Fault::from(Cause::Forbidden));
        }
        if self.retention_days == 0 || self.retention_days > MAX_RESTRICTED_RAW_RETENTION_DAYS {
            return Err(Fault::from(Cause::Forbidden));
        }
        let now_ns = clock.now_wall().as_nanos();
        if self.expires_at_ns == 0 || now_ns >= self.expires_at_ns {
            return Err(Fault::from(Cause::Forbidden));
        }
        Ok(())
    }
}

/// Joint control-plane + data-group fence state required to resolve a [`SourceGrant`] (`C03-2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceFenceState {
    /// Policy epoch currently published in the control group.
    pub control_policy_epoch: u64,
    /// Minimum epoch fenced across all 64 data slots.
    pub data_group_fenced_epoch: u64,
    /// True while a restrictive policy change / revocation barrier is still draining.
    pub closing: bool,
}

impl SourceFenceState {
    pub const fn is_settled(&self) -> bool {
        !self.closing && self.data_group_fenced_epoch >= self.control_policy_epoch
    }
}

/// Validated, credential-bound admission grant for one source (`C03-1`, `C03-2`, `D5-4`, `P-ingest-3`).
///
/// Project and source identities come exclusively from this validated grant, never from request
/// bodies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceGrant {
    pub org: Id,
    pub project: Id,
    pub source: Id,
    pub source_name: String,
    pub kind: SourceKind,
    pub class: SourceClass,
    pub policy_epoch: u64,
    pub policy_revision: u64,
    pub policy_hash: [u8; 32],
    pub enabled: bool,
    pub fence: SourceFenceState,
    pub credential_active: bool,
    pub scope_retired: bool,
    pub allowed_signals: BTreeSet<Signal>,
    pub replay_enabled: bool,
    pub resource_registry: ResourceRegistry,
    /// Optional per-label-name allowlist (when non-empty, only listed label names — and when a
    /// name's value list is non-empty, only listed values — are admitted).
    pub approved_labels: BTreeMap<String, BTreeSet<String>>,
    /// Approved origin aliases for URL collection (`D5-3`, e.g. `"app-web"`, `"api-eu"`).
    pub approved_origin_aliases: BTreeSet<String>,
    /// Approved route/path templates for URL collection (`D5-3`, e.g. `"/api/v1/orders/:id"`).
    pub approved_path_templates: BTreeSet<String>,
    /// Optional allowlist of approved span operation names.
    pub approved_operations: BTreeSet<String>,
    /// Optional allowlist of approved span dependency aliases.
    pub approved_dependencies: BTreeSet<String>,
    /// Optional allowlist of approved error codes.
    pub approved_error_codes: BTreeSet<String>,
    /// Immutable registered log templates keyed by `(template_id, revision)`.
    pub templates: BTreeMap<(Id, u64), RegisteredLogTemplate>,
    /// Required active administrative policy when `class == SourceClass::RestrictedRaw`.
    pub restricted_raw: Option<ActiveRestrictedRawPolicy>,
    /// Effective org/project-resolved retention days per signal (`O21-1`: never from source policy).
    pub signal_retention_days: [u16; SIGNALS],
    /// Effective org/project-resolved retention days for `restricted_raw` logs (`1..=7`).
    pub restricted_raw_retention_days: u16,
    pub byte_cap: u64,
    pub series_cap: u64,
    pub field_cap: u64,
}

impl SourceGrant {
    /// Checks whether this grant currently authorizes new admissions (`C03-2`, `D5-4`, `P-ingest-3`).
    pub fn check_admission_allowed(&self, clock: &dyn Clock) -> Result<(), Fault> {
        if !self.credential_active || self.scope_retired {
            return Err(Fault::from(Cause::Forbidden));
        }
        if !self.enabled {
            return Err(Fault::from(Cause::Forbidden));
        }
        if !self.fence.is_settled() {
            return Err(Fault::from(Cause::Closing));
        }
        if self.class == SourceClass::RestrictedRaw {
            if self.kind == SourceKind::Browser {
                return Err(Fault::from(Cause::Forbidden));
            }
            let Some(ref raw_policy) = self.restricted_raw else {
                return Err(Fault::from(Cause::Forbidden));
            };
            raw_policy.validate_active(clock)?;
        }
        Ok(())
    }

    /// Checks whether `signal` is authorized by this source grant (`O62-1`, `D5-4`).
    pub fn check_signal_allowed(&self, signal: Signal) -> Result<(), Fault> {
        if !self.allowed_signals.contains(&signal) {
            return Err(Fault::from(Cause::Forbidden));
        }
        if signal == Signal::ReplayChunk && !self.replay_enabled {
            return Err(Fault::from(Cause::Forbidden));
        }
        Ok(())
    }

    /// Builds the public [`SourceDescriptor`] for this grant.
    pub fn descriptor(&self) -> SourceDescriptor {
        SourceDescriptor::from_grant(self)
    }

    /// Builds a signed [`CapturePolicyEnvelope`] using the single canonical payload builder
    /// (`ingestion-v1.md`, `P-ingest-3`).
    pub fn sign_capture_policy(
        &self,
        expires_ns: u64,
        key_id: impl Into<String>,
        key_pair: &Ed25519KeyPair,
    ) -> Result<CapturePolicyEnvelope, PolicyError> {
        let payload = CapturePolicyPayload::build(
            self.org,
            self.project,
            self.source,
            self.policy_revision,
            expires_ns,
            self.credential_active && !self.scope_retired,
            self.enabled,
            !self.fence.is_settled(),
            &self.allowed_signals,
            self.replay_enabled,
        )?;
        CapturePolicyEnvelope::sign(&payload, key_id, key_pair)
    }
}

/// Resolves a [`SourceGrant`] from a control-plane [`SourceRecord`] + [`TypedSourcePolicyRecord`]
/// under a joint control and data-group fence ([`SourceFenceState`], `C03-2`, `P-ingest-3`).
#[allow(clippy::too_many_arguments)]
pub fn resolve_source_grant(
    source_record: &SourceRecord,
    typed_policy: &TypedSourcePolicyRecord,
    fence: SourceFenceState,
    scope_retired: bool,
    replay_enabled: bool,
    resource_registry: ResourceRegistry,
    templates: BTreeMap<(Id, u64), RegisteredLogTemplate>,
    restricted_raw: Option<ActiveRestrictedRawPolicy>,
    signal_retention_days: [u16; SIGNALS],
    restricted_raw_retention_days: u16,
    clock: &dyn Clock,
) -> Result<SourceGrant, Fault> {
    if !source_record.credential_active() || scope_retired {
        return Err(Fault::from(Cause::Forbidden));
    }
    if source_record.org != typed_policy.org
        || source_record.project != typed_policy.project
        || source_record.source != typed_policy.source
        || source_record.class != typed_policy.class
    {
        return Err(Fault::from(Cause::Forbidden));
    }
    if source_record.active_policy_revision != typed_policy.policy_revision {
        return Err(Fault::from(Cause::Closing));
    }
    if !fence.is_settled() {
        return Err(Fault::from(Cause::Closing));
    }
    let class = match typed_policy.class {
        sp_control::registry::SourceClassPolicy::Structured => SourceClass::Structured,
        sp_control::registry::SourceClassPolicy::RestrictedRaw => SourceClass::RestrictedRaw,
    };
    if class == SourceClass::RestrictedRaw {
        let Some(ref spec) = typed_policy.restricted_raw else {
            return Err(Fault::from(Cause::Forbidden));
        };
        let Some(ref active) = restricted_raw else {
            return Err(Fault::from(Cause::Forbidden));
        };
        if active.owner != spec.owner
            || active.max_bytes != spec.max_bytes
            || active.retention_days != spec.retention_days
            || spec.expires_at_ns <= 0
            || active.expires_at_ns != spec.expires_at_ns as u64
        {
            return Err(Fault::from(Cause::Forbidden));
        }
        if restricted_raw_retention_days == 0
            || restricted_raw_retention_days > MAX_RESTRICTED_RAW_RETENTION_DAYS
        {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
    }
    for &sig in &typed_policy.allowed_signals {
        if signal_retention_days[usize::from(sig.code())] == 0 {
            return Err(Fault::from(Cause::Invalid(InvalidReason::Batch)));
        }
    }
    let grant = SourceGrant {
        org: source_record.org,
        project: source_record.project,
        source: source_record.source,
        source_name: source_record.name.clone(),
        kind: source_record.kind,
        class,
        policy_epoch: fence.control_policy_epoch,
        policy_revision: typed_policy.policy_revision,
        policy_hash: typed_policy.policy_hash,
        enabled: true,
        fence,
        credential_active: source_record.credential_active(),
        scope_retired,
        allowed_signals: typed_policy.allowed_signals.iter().copied().collect(),
        replay_enabled,
        resource_registry,
        approved_labels: BTreeMap::new(),
        approved_origin_aliases: BTreeSet::new(),
        approved_path_templates: BTreeSet::new(),
        approved_operations: BTreeSet::new(),
        approved_dependencies: BTreeSet::new(),
        approved_error_codes: BTreeSet::new(),
        templates,
        restricted_raw,
        signal_retention_days,
        restricted_raw_retention_days,
        byte_cap: typed_policy.byte_cap,
        series_cap: typed_policy.series_cap,
        field_cap: typed_policy.field_cap,
    };
    grant.check_admission_allowed(clock)?;
    Ok(grant)
}

// ------------------------------------------------------------------------------------------------
// Strict unpadded base64url (RFC 4648 §5)
// ------------------------------------------------------------------------------------------------

const B64URL_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub(crate) fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(B64URL_TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64URL_TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(B64URL_TABLE[((n >> 6) & 0x3f) as usize] as char);
        out.push(B64URL_TABLE[(n & 0x3f) as usize] as char);
    }
    match rem {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(B64URL_TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(B64URL_TABLE[((n >> 12) & 0x3f) as usize] as char);
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(B64URL_TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(B64URL_TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(B64URL_TABLE[((n >> 6) & 0x3f) as usize] as char);
        }
        _ => {}
    }
    out
}

fn b64url_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

pub(crate) fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3 + 2);
    let (chunks, rem) = bytes.as_chunks::<4>();
    for chunk in chunks {
        let a = u32::from(b64url_val(chunk[0])?);
        let b = u32::from(b64url_val(chunk[1])?);
        let c = u32::from(b64url_val(chunk[2])?);
        let d = u32::from(b64url_val(chunk[3])?);
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
    }
    match rem {
        [] => {}
        [c0, c1] => {
            let a = u32::from(b64url_val(*c0)?);
            let b = u32::from(b64url_val(*c1)?);
            if (b & 0x0f) != 0 {
                return None;
            }
            let n = (a << 18) | (b << 12);
            out.push(((n >> 16) & 0xff) as u8);
        }
        [c0, c1, c2] => {
            let a = u32::from(b64url_val(*c0)?);
            let b = u32::from(b64url_val(*c1)?);
            let c = u32::from(b64url_val(*c2)?);
            if (c & 0x03) != 0 {
                return None;
            }
            let n = (a << 18) | (b << 12) | (c << 6);
            out.push(((n >> 16) & 0xff) as u8);
            out.push(((n >> 8) & 0xff) as u8);
        }
        _ => return None,
    }
    Some(out)
}
