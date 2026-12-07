// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Encrypted immutable backup bundles (`ring` AES-256-GCM + Ed25519 signed hash manifests +
//! S3 SigV4 / local filesystem destinations), separately durable hash-chained `RestoreAuthority`
//! journal with power-of-2 checkpoints, pinned post-cut transfer sets, pre-intake exact-1-charge
//! quota reconciliation certificates, and fresh bootstrap-only auth generation on disaster
//! restore (`C12-4`, `C12-5`, `C12-6`, `C12-7`, `D7.2-5`, `D7.3-6`, `D12-8`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use bytes::Bytes;
use http::Method;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf;
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::notify::{EgressDialer, EgressHttpError, format_host_header};
use crate::retention::{
    DeletePredicate, DurableEvidenceGap, MAX_BACKUP_RETENTION_DAYS, NS_PER_DAY,
};
use crate::{WorkflowError, WorkflowResult, hex_encode, sha256_parts};

// ---------------------------------------------------------------------------
// Constants & Key Material (AES-256-GCM chunked STREAM + HKDF-SHA256)

/// Default STREAM chunk size: 1 MiB.
pub const DEFAULT_CHUNK_SIZE: usize = 1 << 20;
/// Minimum allowed STREAM chunk size: 4 KiB.
pub const MIN_CHUNK_SIZE: usize = 4 << 10;
/// Maximum allowed STREAM chunk size: 16 MiB.
pub const MAX_CHUNK_SIZE: usize = 16 << 20;

const STREAM_MAGIC: &[u8; 4] = b"SPB1";
const WRAP_MAGIC: &[u8; 4] = b"SPW2";
const SALT_SIZE: usize = 16;
const TAG_SIZE: usize = 16;
const KEY_CONTEXT: &[u8] = b"soundpost/backup/object/v1\0";
const WRAP_CONTEXT: &[u8] = b"soundpost/backup/keywrap/v2";

/// 256-bit backup KEK or sealing key. Zeroized on drop; `Debug`/`Display` NEVER expose secret
/// bytes, and it does not implement `Serialize`.
#[derive(Clone)]
pub struct BackupKey {
    id: String,
    bytes: Zeroizing<[u8; 32]>,
}

impl BackupKey {
    /// Creates a `BackupKey` from a validated ID and 32 secret bytes (non-zero).
    pub fn new(id: &str, material: [u8; 32]) -> WorkflowResult<Self> {
        if !valid_key_id(id) || material == [0u8; 32] {
            return Err(WorkflowError::Invalid("backup_key_invalid"));
        }
        Ok(Self {
            id: id.to_owned(),
            bytes: Zeroizing::new(material),
        })
    }

    /// Generates a fresh 256-bit random key using `ring::rand::SystemRandom`.
    pub fn generate(id: &str) -> WorkflowResult<Self> {
        if !valid_key_id(id) {
            return Err(WorkflowError::Invalid("backup_key_id_invalid"));
        }
        let rng = SystemRandom::new();
        let mut raw = [0u8; 32];
        rng.fill(&mut raw)
            .map_err(|_| WorkflowError::Unavailable("rng_failed"))?;
        Self::new(id, raw)
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

impl fmt::Debug for BackupKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BackupKey({})", self.id)
    }
}

impl fmt::Display for BackupKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "key:{}", self.id)
    }
}

fn valid_key_id(id: &str) -> bool {
    if id.is_empty() || id.len() > 64 {
        return false;
    }
    let bytes = id.as_bytes();
    bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

struct HkdfLen32;
impl hkdf::KeyType for HkdfLen32 {
    fn len(&self) -> usize {
        32
    }
}

fn derive_subkey(ikm: &[u8], salt: &[u8], info: &[&[u8]]) -> WorkflowResult<Zeroizing<[u8; 32]>> {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, salt);
    let prk = salt.extract(ikm);
    let okm = prk
        .expand(info, HkdfLen32)
        .map_err(|_| WorkflowError::Corrupt("hkdf_expand_failed"))?;
    let mut out = Zeroizing::new([0u8; 32]);
    okm.fill(&mut *out)
        .map_err(|_| WorkflowError::Corrupt("hkdf_fill_failed"))?;
    Ok(out)
}

fn aead_key(raw: &[u8; 32]) -> WorkflowResult<LessSafeKey> {
    let unbound = UnboundKey::new(&AES_256_GCM, raw)
        .map_err(|_| WorkflowError::Corrupt("aes_key_init_failed"))?;
    Ok(LessSafeKey::new(unbound))
}

/// Wraps a 32-byte bundle data encryption key (DEK) under a KEK using HKDF-SHA256 + AES-256-GCM
/// with a fresh 16-byte random salt (`SPW2 || salt || ciphertext+tag`).
pub fn wrap_data_key(kek: &BackupKey, dek: &[u8; 32], aad: &[u8]) -> WorkflowResult<Vec<u8>> {
    let rng = SystemRandom::new();
    let mut salt = [0u8; SALT_SIZE];
    rng.fill(&mut salt)
        .map_err(|_| WorkflowError::Unavailable("rng_failed"))?;
    let sub = derive_subkey(kek.as_bytes(), &salt, &[WRAP_CONTEXT])?;
    let key = aead_key(&sub)?;
    let nonce = Nonce::assume_unique_for_key([0u8; 12]);
    let mut in_out = dek.to_vec();
    key.seal_in_place_append_tag(nonce, Aad::from(aad), &mut in_out)
        .map_err(|_| WorkflowError::Corrupt("key_wrap_failed"))?;
    let mut out = Vec::with_capacity(WRAP_MAGIC.len() + SALT_SIZE + in_out.len());
    out.extend_from_slice(WRAP_MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&in_out);
    Ok(out)
}

/// Unwraps a `SPW2`-wrapped 32-byte bundle DEK under `kek`.
pub fn unwrap_data_key(
    kek: &BackupKey,
    wrapped: &[u8],
    aad: &[u8],
) -> WorkflowResult<Zeroizing<[u8; 32]>> {
    if wrapped.len() < WRAP_MAGIC.len() + SALT_SIZE + 32 + TAG_SIZE || &wrapped[..4] != WRAP_MAGIC {
        return Err(WorkflowError::Corrupt("wrapped_key_corrupt"));
    }
    let salt = &wrapped[4..4 + SALT_SIZE];
    let mut ct = wrapped[4 + SALT_SIZE..].to_vec();
    let sub = derive_subkey(kek.as_bytes(), salt, &[WRAP_CONTEXT])?;
    let key = aead_key(&sub)?;
    let nonce = Nonce::assume_unique_for_key([0u8; 12]);
    let pt = key
        .open_in_place(nonce, Aad::from(aad), &mut ct)
        .map_err(|_| WorkflowError::Corrupt("key_unwrap_auth_failed"))?;
    if pt.len() != 32 {
        return Err(WorkflowError::Corrupt("unwrapped_key_length_invalid"));
    }
    let mut dek = Zeroizing::new([0u8; 32]);
    dek.copy_from_slice(pt);
    ct.zeroize();
    Ok(dek)
}

/// Chunked AES-256-GCM STREAM encryption output + digests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedStream {
    pub ciphertext: Vec<u8>,
    pub plain_len: u64,
    pub cipher_len: u64,
    pub plain_sha256: [u8; 32],
    pub cipher_sha256: [u8; 32],
}

fn stream_chunk_nonce(chunk_index: u64, is_final: bool) -> Nonce {
    let mut raw = [0u8; 12];
    raw[..8].copy_from_slice(&chunk_index.to_be_bytes());
    raw[11] = u8::from(is_final);
    Nonce::assume_unique_for_key(raw)
}

/// Encrypts `plaintext` using chunked AES-256-GCM STREAM with HKDF-SHA256 per-object subkey.
/// Chunk nonces bind `(chunk_index, is_final)` so chunks cannot be reordered, dropped, duplicated,
/// or truncated at a chunk boundary without failing authentication (`D7.3-6`).
pub fn encrypt_stream(
    dek: &[u8; 32],
    object_context: &[u8],
    plaintext: &[u8],
    chunk_size: usize,
) -> WorkflowResult<EncryptedStream> {
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) || !chunk_size.is_power_of_two() {
        return Err(WorkflowError::Invalid("backup_chunk_size_invalid"));
    }
    let rng = SystemRandom::new();
    let mut salt = [0u8; SALT_SIZE];
    rng.fill(&mut salt)
        .map_err(|_| WorkflowError::Unavailable("rng_failed"))?;
    let sub = derive_subkey(dek, &salt, &[KEY_CONTEXT, object_context])?;
    let key = aead_key(&sub)?;

    let mut ciphertext = Vec::with_capacity(STREAM_MAGIC.len() + SALT_SIZE + plaintext.len() + 64);
    ciphertext.extend_from_slice(STREAM_MAGIC);
    ciphertext.extend_from_slice(&salt);

    if plaintext.is_empty() {
        let mut buf = Vec::new();
        let nonce = stream_chunk_nonce(0, true);
        key.seal_in_place_append_tag(nonce, Aad::from(object_context), &mut buf)
            .map_err(|_| WorkflowError::Corrupt("stream_seal_failed"))?;
        ciphertext.extend_from_slice(&(buf.len() as u32).to_be_bytes());
        ciphertext.extend_from_slice(&buf);
    } else {
        let total_chunks = plaintext.len().div_ceil(chunk_size);
        for (idx, chunk) in plaintext.chunks(chunk_size).enumerate() {
            let is_final = idx + 1 == total_chunks;
            let mut buf = chunk.to_vec();
            let nonce = stream_chunk_nonce(idx as u64, is_final);
            key.seal_in_place_append_tag(nonce, Aad::from(object_context), &mut buf)
                .map_err(|_| WorkflowError::Corrupt("stream_seal_failed"))?;
            ciphertext.extend_from_slice(&(buf.len() as u32).to_be_bytes());
            ciphertext.extend_from_slice(&buf);
        }
    }

    let plain_sha256 = sha256_parts(&[plaintext]);
    let cipher_sha256 = sha256_parts(&[&ciphertext]);
    Ok(EncryptedStream {
        plain_len: plaintext.len() as u64,
        cipher_len: ciphertext.len() as u64,
        ciphertext,
        plain_sha256,
        cipher_sha256,
    })
}

/// Decrypts and verifies a chunked AES-256-GCM STREAM payload, failing closed on any tamper,
/// truncation, reordering, or trailing bytes (`D7.3-6`).
pub fn decrypt_stream(
    dek: &[u8; 32],
    object_context: &[u8],
    ciphertext: &[u8],
    chunk_size: usize,
) -> WorkflowResult<Vec<u8>> {
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) || !chunk_size.is_power_of_two() {
        return Err(WorkflowError::Invalid("backup_chunk_size_invalid"));
    }
    if ciphertext.len() < STREAM_MAGIC.len() + SALT_SIZE + 4 + TAG_SIZE
        || &ciphertext[..4] != STREAM_MAGIC
    {
        return Err(WorkflowError::Corrupt("stream_header_corrupt"));
    }
    let salt = &ciphertext[4..4 + SALT_SIZE];
    let sub = derive_subkey(dek, salt, &[KEY_CONTEXT, object_context])?;
    let key = aead_key(&sub)?;

    let mut pos = 4 + SALT_SIZE;
    let mut chunk_idx = 0u64;
    let mut plain = Vec::new();
    let mut saw_final = false;

    while pos < ciphertext.len() {
        if pos + 4 > ciphertext.len() {
            return Err(WorkflowError::Corrupt("stream_truncated_length"));
        }
        let frame_len = u32::from_be_bytes(ciphertext[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if frame_len < TAG_SIZE
            || frame_len > chunk_size + TAG_SIZE
            || pos + frame_len > ciphertext.len()
        {
            return Err(WorkflowError::Corrupt("stream_frame_bounds_invalid"));
        }
        let is_last_frame = pos + frame_len == ciphertext.len();
        let mut buf = ciphertext[pos..pos + frame_len].to_vec();
        pos += frame_len;

        let nonce = stream_chunk_nonce(chunk_idx, is_last_frame);
        let pt = key
            .open_in_place(nonce, Aad::from(object_context), &mut buf)
            .map_err(|_| WorkflowError::Corrupt("stream_auth_failed"))?;
        plain.extend_from_slice(pt);
        if is_last_frame {
            saw_final = true;
        }
        chunk_idx += 1;
    }

    if !saw_final {
        return Err(WorkflowError::Corrupt("stream_missing_final_chunk"));
    }
    Ok(plain)
}

// ---------------------------------------------------------------------------
// Ed25519 Signed Backup Manifest & Immutable Destination Abstraction (D7.3-6)

/// Object entry inside a signed backup manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestObject {
    pub name: String,
    pub class: String,
    pub plain_len: u64,
    pub cipher_len: u64,
    pub plain_sha256: [u8; 32],
    pub cipher_sha256: [u8; 32],
}

/// Attestation binding a declared replay gap in a backup to a committed control-plane fact (`C12-4`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GapAttestation {
    pub fact_id: String,
    pub group_id: String,
    pub after_index: u64,
    pub through_index: u64,
    pub reason: String,
    pub control_revision: u64,
    pub digest: [u8; 32],
}

/// Immutable Ed25519-signed backup manifest (`C12-4`, `D7.3-6`, `D12-8`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifest {
    pub version: u16,
    pub backup_id: String,
    pub installation_id: String,
    pub control_revision: u64,
    pub authority_id: String,
    pub authority_head_seq: u64,
    pub authority_head_digest: [u8; 32],
    pub created_at_ns: i64,
    pub expires_at_ns: i64,
    pub kek_id: String,
    pub wrapped_dek: Vec<u8>,
    pub chunk_size: usize,
    pub expected_groups: Vec<String>,
    pub objects: Vec<ManifestObject>,
    pub gaps: Vec<GapAttestation>,
    /// Always FALSE: local replicas are NEVER evicted upon backup upload success (`D7.3-6`).
    pub evicts_local_replicas: bool,
    pub signature: Vec<u8>,
}

impl BackupManifest {
    fn unsigned_bytes(&self) -> WorkflowResult<Vec<u8>> {
        let mut copy = self.clone();
        copy.signature.clear();
        serde_json::to_vec(&copy).map_err(|_| WorkflowError::Corrupt("manifest_encode_failed"))
    }

    /// Signs the manifest with an Ed25519 key pair (`D7.3-6`).
    pub fn sign(&mut self, keypair: &Ed25519KeyPair) -> WorkflowResult<()> {
        if self.evicts_local_replicas {
            return Err(WorkflowError::Invalid("backup_never_evicts_local_replicas"));
        }
        let max_expiry = self
            .created_at_ns
            .saturating_add(i64::from(MAX_BACKUP_RETENTION_DAYS).saturating_mul(NS_PER_DAY));
        if self.expires_at_ns <= self.created_at_ns || self.expires_at_ns > max_expiry {
            return Err(WorkflowError::Invalid("backup_retention_exceeds_30d"));
        }
        let raw = self.unsigned_bytes()?;
        self.signature = keypair.sign(&raw).as_ref().to_vec();
        Ok(())
    }

    /// Verifies the Ed25519 signature and invariants of the manifest (`D7.3-6`).
    pub fn verify(&self, public_key_bytes: &[u8]) -> WorkflowResult<()> {
        if self.evicts_local_replicas || self.signature.len() != 64 {
            return Err(WorkflowError::Corrupt("manifest_invalid"));
        }
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&self.chunk_size)
            || !self.chunk_size.is_power_of_two()
        {
            return Err(WorkflowError::Corrupt("manifest_chunk_size_invalid"));
        }
        let max_expiry = self
            .created_at_ns
            .saturating_add(i64::from(MAX_BACKUP_RETENTION_DAYS).saturating_mul(NS_PER_DAY));
        if self.expires_at_ns <= self.created_at_ns || self.expires_at_ns > max_expiry {
            return Err(WorkflowError::Corrupt("manifest_retention_invalid"));
        }
        let raw = self.unsigned_bytes()?;
        let pubkey = UnparsedPublicKey::new(&ED25519, public_key_bytes);
        pubkey
            .verify(&raw, &self.signature)
            .map_err(|_| WorkflowError::Corrupt("manifest_signature_invalid"))
    }
}

/// Immutable object destination interface with conditional create (`put_exclusive` = `If-None-Match: *`).
pub trait BackupDestination {
    /// Creates an immutable object ONLY if absent; returns `Conflict` if it already exists.
    fn put_exclusive(&self, key: &str, data: &[u8]) -> WorkflowResult<()>;
    /// Reads an object byte-for-byte.
    fn get(&self, key: &str) -> WorkflowResult<Vec<u8>>;
    /// Lists object keys starting with `prefix` in lexicographical order.
    fn list(&self, prefix: &str) -> WorkflowResult<Vec<String>>;
}

/// In-memory immutable destination (ideal for deterministic `sp-sim` tests).
#[derive(Clone, Debug, Default)]
pub struct MemoryDestination {
    objects: std::sync::Arc<std::sync::Mutex<BTreeMap<String, Vec<u8>>>>,
}

impl MemoryDestination {
    pub fn new() -> Self {
        Self::default()
    }

    /// Test-only corruption/tamper hook for negative verification tests.
    pub fn overwrite_raw(&self, key: &str, data: Vec<u8>) {
        self.objects.lock().unwrap().insert(key.to_owned(), data);
    }

    /// Test-only delete hook to simulate rollback attacks against an untrusted mirror.
    pub fn delete_raw(&self, key: &str) {
        self.objects.lock().unwrap().remove(key);
    }
}

impl BackupDestination for MemoryDestination {
    fn put_exclusive(&self, key: &str, data: &[u8]) -> WorkflowResult<()> {
        let mut map = self.objects.lock().unwrap();
        if map.contains_key(key) {
            return Err(WorkflowError::conflict("object_already_exists"));
        }
        map.insert(key.to_owned(), data.to_vec());
        Ok(())
    }

    fn get(&self, key: &str) -> WorkflowResult<Vec<u8>> {
        let map = self.objects.lock().unwrap();
        map.get(key)
            .cloned()
            .ok_or(WorkflowError::NotFound("object_not_found"))
    }

    fn list(&self, prefix: &str) -> WorkflowResult<Vec<String>> {
        let map = self.objects.lock().unwrap();
        Ok(map
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect())
    }
}

/// Local filesystem immutable backup destination with exclusive `create_new` + `sync_all`.
#[derive(Clone, Debug)]
pub struct FsDestination {
    root: PathBuf,
}

impl FsDestination {
    pub fn new(root: impl AsRef<Path>) -> WorkflowResult<Self> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(&root)
            .map_err(|_| WorkflowError::Unavailable("fs_dest_mkdir_failed"))?;
        Ok(Self { root })
    }

    fn resolve(&self, key: &str) -> WorkflowResult<PathBuf> {
        if key.is_empty()
            || key.starts_with('/')
            || key.contains("..")
            || key.contains('\\')
            || key.contains('\0')
        {
            return Err(WorkflowError::Invalid("fs_dest_key_invalid"));
        }
        Ok(self.root.join(key))
    }
}

impl BackupDestination for FsDestination {
    fn put_exclusive(&self, key: &str, data: &[u8]) -> WorkflowResult<()> {
        let path = self.resolve(key)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|_| WorkflowError::Unavailable("fs_dest_mkdir_failed"))?;
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    WorkflowError::conflict("object_already_exists")
                } else {
                    WorkflowError::Unavailable("fs_dest_open_failed")
                }
            })?;
        file.write_all(data)
            .and_then(|()| file.sync_all())
            .map_err(|_| WorkflowError::Unavailable("fs_dest_write_failed"))
    }

    fn get(&self, key: &str) -> WorkflowResult<Vec<u8>> {
        let path = self.resolve(key)?;
        fs::read(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                WorkflowError::NotFound("object_not_found")
            } else {
                WorkflowError::Unavailable("fs_dest_read_failed")
            }
        })
    }

    fn list(&self, prefix: &str) -> WorkflowResult<Vec<String>> {
        let mut out = Vec::new();
        walk_fs(&self.root, &self.root, prefix, &mut out)?;
        out.sort();
        Ok(out)
    }
}

fn walk_fs(root: &Path, cur: &Path, prefix: &str, out: &mut Vec<String>) -> WorkflowResult<()> {
    let entries =
        fs::read_dir(cur).map_err(|_| WorkflowError::Unavailable("fs_dest_list_failed"))?;
    for entry in entries {
        let entry = entry.map_err(|_| WorkflowError::Unavailable("fs_dest_list_failed"))?;
        let path = entry.path();
        if path.is_dir() {
            walk_fs(root, &path, prefix, out)?;
        } else if let Ok(rel) = path.strip_prefix(root) {
            let key = rel.to_string_lossy().replace('\\', "/");
            if key.starts_with(prefix) {
                out.push(key);
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// S3 SigV4 Request Signer & HTTPS Client (`ring` + `hyper` + `EgressDialer`)

/// S3 SigV4 configuration (`D7.3-6`).
#[derive(Clone)]
pub struct S3Config {
    pub endpoint_url: String,
    pub region: String,
    pub bucket: String,
    pub access_key_id: String,
    pub secret_access_key: Zeroizing<String>,
}

/// Signed AWS Signature Version 4 headers for an S3 HTTP request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigV4Headers {
    pub x_amz_date: String,
    pub x_amz_content_sha256: String,
    pub authorization: String,
}

/// Computes an exact AWS Signature Version 4 `Authorization` header using `ring::hmac` & `sha2`
/// (`D7.3-6`). `amz_date` must be `"YYYYMMDDTHHMMSSZ"`.
#[allow(clippy::too_many_arguments)]
pub fn sign_s3_v4(
    method: &str,
    host: &str,
    canonical_uri: &str,
    canonical_query: &str,
    payload: &[u8],
    region: &str,
    access_key_id: &str,
    secret_access_key: &str,
    amz_date: &str,
    extra_signed_headers: &[(&str, &str)],
) -> WorkflowResult<SigV4Headers> {
    if amz_date.len() != 16 || !amz_date.ends_with('Z') || access_key_id.is_empty() {
        return Err(WorkflowError::Invalid("s3_sigv4_invalid_params"));
    }
    let date_stamp = &amz_date[..8];
    let payload_hash = hex_encode(&sha256_parts(&[payload]));

    let mut hdrs: BTreeMap<String, String> = BTreeMap::new();
    hdrs.insert("host".to_owned(), host.to_ascii_lowercase());
    hdrs.insert("x-amz-content-sha256".to_owned(), payload_hash.clone());
    hdrs.insert("x-amz-date".to_owned(), amz_date.to_owned());
    for (k, v) in extra_signed_headers {
        hdrs.insert(k.to_ascii_lowercase(), v.trim().to_owned());
    }

    let mut canonical_headers = String::new();
    let mut signed_names = Vec::with_capacity(hdrs.len());
    for (k, v) in &hdrs {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
        signed_names.push(k.as_str());
    }
    let signed_headers = signed_names.join(";");

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let canonical_req_hash = hex_encode(&sha256_parts(&[canonical_request.as_bytes()]));
    let credential_scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_req_hash}");

    let k_secret = Zeroizing::new(format!("AWS4{secret_access_key}"));
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let sig = hex_encode(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{credential_scope}, SignedHeaders={signed_headers}, Signature={sig}"
    );
    Ok(SigV4Headers {
        x_amz_date: amz_date.to_owned(),
        x_amz_content_sha256: payload_hash,
        authorization,
    })
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&k, msg);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Maximum response size accepted by `S3Client::get`: 64 MiB.
pub const MAX_S3_OBJECT_BYTES: usize = 64 * 1024 * 1024;

/// Percent-encodes an S3 bucket and object key into an RFC 3986 / AWS SigV4 canonical URI path
/// (`/{bucket}/{encoded_key}`), preserving `/` segment separators while encoding spaces, `%`, `?`,
/// `#`, `+`, and non-ASCII bytes so SigV4 canonicalization and HTTP transport always agree.
pub fn encode_s3_uri_path(bucket: &str, key: &str) -> WorkflowResult<String> {
    if bucket.is_empty()
        || bucket.contains(['/', '\\', '?', '#', '\0'])
        || key.is_empty()
        || key.contains('\0')
    {
        return Err(WorkflowError::Invalid("s3_uri_invalid"));
    }
    let trimmed = key.trim_start_matches('/');
    if trimmed.is_empty() {
        return Err(WorkflowError::Invalid("s3_uri_invalid"));
    }
    let mut out = String::with_capacity(bucket.len() + trimmed.len() * 2 + 2);
    out.push('/');
    push_sigv4_segment(&mut out, bucket);
    for seg in trimmed.split('/') {
        if seg == ".." {
            return Err(WorkflowError::Invalid("s3_uri_path_traversal"));
        }
        out.push('/');
        push_sigv4_segment(&mut out, seg);
    }
    Ok(out)
}

fn push_sigv4_segment(out: &mut String, seg: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for b in seg.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
}

/// Owned HTTPS S3 backup client using SigV4 + SSRF-pinned `EgressDialer` (`D7.3-6`).
pub struct S3Client {
    cfg: S3Config,
    dialer: EgressDialer,
}

impl S3Client {
    pub fn new(cfg: S3Config, dialer: EgressDialer) -> WorkflowResult<Self> {
        let validated = dialer.validate_url(&cfg.endpoint_url)?;
        if validated.scheme != "https" || cfg.bucket.is_empty() || cfg.region.is_empty() {
            return Err(WorkflowError::Invalid("s3_config_invalid"));
        }
        Ok(Self { cfg, dialer })
    }

    /// Uploads an immutable object with `If-None-Match: *` so existing objects are never overwritten.
    pub async fn put_exclusive(
        &self,
        key: &str,
        data: &[u8],
        amz_date: &str,
    ) -> WorkflowResult<()> {
        let validated = self.dialer.validate_url(&self.cfg.endpoint_url)?;
        let port = validated.port.unwrap_or(443);
        let host = format_host_header(&validated.host, port);
        let uri = encode_s3_uri_path(&self.cfg.bucket, key)?;
        let sig = sign_s3_v4(
            "PUT",
            &host,
            &uri,
            "",
            data,
            &self.cfg.region,
            &self.cfg.access_key_id,
            &self.cfg.secret_access_key,
            amz_date,
            &[("if-none-match", "*")],
        )?;
        let url = format!("{}{uri}", self.cfg.endpoint_url.trim_end_matches('/'));
        let headers = [
            ("x-amz-date", sig.x_amz_date),
            ("x-amz-content-sha256", sig.x_amz_content_sha256),
            ("if-none-match", "*".to_owned()),
            ("authorization", sig.authorization),
        ];
        let (status, _, _) = self
            .dialer
            .send_https(Method::PUT, &url, &headers, Bytes::copy_from_slice(data))
            .await
            .map_err(|e| match e {
                EgressHttpError::Blocked => WorkflowError::Forbidden("s3_egress_blocked"),
                _ => WorkflowError::Unavailable("s3_put_failed"),
            })?;
        match status.as_u16() {
            200..=299 => Ok(()),
            300..=399 => Err(WorkflowError::Forbidden("s3_redirect_refused")),
            403 => Err(WorkflowError::Forbidden("s3_forbidden")),
            412 => Err(WorkflowError::conflict("object_already_exists")),
            _ => Err(WorkflowError::Unavailable("s3_put_rejected")),
        }
    }

    /// Reads an object from S3 over SSRF-pinned HTTPS (capped at `MAX_S3_OBJECT_BYTES`).
    pub async fn get(&self, key: &str, amz_date: &str) -> WorkflowResult<Vec<u8>> {
        let validated = self.dialer.validate_url(&self.cfg.endpoint_url)?;
        let port = validated.port.unwrap_or(443);
        let host = format_host_header(&validated.host, port);
        let uri = encode_s3_uri_path(&self.cfg.bucket, key)?;
        let sig = sign_s3_v4(
            "GET",
            &host,
            &uri,
            "",
            &[],
            &self.cfg.region,
            &self.cfg.access_key_id,
            &self.cfg.secret_access_key,
            amz_date,
            &[],
        )?;
        let url = format!("{}{uri}", self.cfg.endpoint_url.trim_end_matches('/'));
        let headers = [
            ("x-amz-date", sig.x_amz_date),
            ("x-amz-content-sha256", sig.x_amz_content_sha256),
            ("authorization", sig.authorization),
        ];
        let (status, _, body) = self
            .dialer
            .send_https_capped(
                Method::GET,
                &url,
                &headers,
                Bytes::new(),
                MAX_S3_OBJECT_BYTES,
            )
            .await
            .map_err(|e| match e {
                EgressHttpError::Blocked => WorkflowError::Forbidden("s3_egress_blocked"),
                _ => WorkflowError::Unavailable("s3_get_failed"),
            })?;
        match status.as_u16() {
            200 => Ok(body.to_vec()),
            300..=399 => Err(WorkflowError::Forbidden("s3_redirect_refused")),
            403 => Err(WorkflowError::Forbidden("s3_forbidden")),
            404 => Err(WorkflowError::NotFound("object_not_found")),
            _ => Err(WorkflowError::Unavailable("s3_get_rejected")),
        }
    }
}

// ---------------------------------------------------------------------------
// RestoreAuthority Journal: Hash-Chained Deltas + Power-of-2 Checkpoints (C12-6)

const AUTHORITY_ROOT_KEY: &str = "authority/ROOT";
const AUTHORITY_HEAD_PREFIX: &str = "authority/head/";

/// Reports whether sequence `seq` carries a full checkpoint (powers of two >= 2).
pub const fn checkpoint_at(seq: u64) -> bool {
    seq >= 2 && (seq & (seq - 1)) == 0
}

fn head_key(seq: u64) -> String {
    format!("{AUTHORITY_HEAD_PREFIX}{seq:020}")
}

/// Authority signing & sealing key bundle (`C12-6`).
///
/// `restricted()` drops the signing seed so restore nodes can ONLY read and verify the authority
/// journal — never append or forge HEAD records.
pub struct AuthorityKeys {
    pub id: String,
    signing_pkcs8: Option<Zeroizing<Vec<u8>>>,
    public_key: Vec<u8>,
    seal_key: BackupKey,
}

impl AuthorityKeys {
    pub fn generate(id: &str) -> WorkflowResult<Self> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| WorkflowError::Unavailable("ed25519_keygen_failed"))?;
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
            .map_err(|_| WorkflowError::Corrupt("ed25519_parse_failed"))?;
        let public_key = kp.public_key().as_ref().to_vec();
        let seal_key = BackupKey::generate(id)?;
        Ok(Self {
            id: id.to_owned(),
            signing_pkcs8: Some(Zeroizing::new(pkcs8.as_ref().to_vec())),
            public_key,
            seal_key,
        })
    }

    /// Returns a read-only subset able to verify & decrypt the authority journal, never sign.
    pub fn restricted(&self) -> Self {
        Self {
            id: self.id.clone(),
            signing_pkcs8: None,
            public_key: self.public_key.clone(),
            seal_key: self.seal_key.clone(),
        }
    }

    pub fn can_sign(&self) -> bool {
        self.signing_pkcs8.is_some()
    }

    pub fn public_key_bytes(&self) -> &[u8] {
        &self.public_key
    }

    fn keypair(&self) -> WorkflowResult<Ed25519KeyPair> {
        let Some(pkcs8) = &self.signing_pkcs8 else {
            return Err(WorkflowError::Forbidden("authority_keys_read_only"));
        };
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
            .map_err(|_| WorkflowError::Corrupt("ed25519_parse_failed"))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AuthorityRootRecord {
    version: u16,
    authority_id: String,
    installation_id: String,
    created_at_ns: i64,
    key_id: String,
    signature: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum HeadRecordKind {
    Delta,
    Checkpoint,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AuthorityHeadRecord {
    version: u16,
    authority_id: String,
    sequence: u64,
    prev_digest: [u8; 32],
    generation: u64,
    total_tombstones: u64,
    kind: HeadRecordKind,
    payload_sha256: [u8; 32],
    at_ns: i64,
    key_id: String,
    nonce: [u8; 12],
    sealed_b64: String,
    signature: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AuthorityPayload {
    tombstones: Vec<DeletePredicate>,
}

/// Verified position of the monotonic `RestoreAuthority` journal (`C12-6`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityHead {
    pub authority_id: String,
    pub installation_id: String,
    pub sequence: u64,
    pub generation: u64,
    pub digest: [u8; 32],
    pub at_ns: i64,
}

/// Complete atomically verified read of the `RestoreAuthority` journal (`C12-6`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedAuthorityState {
    pub head: AuthorityHead,
    pub root_digest: [u8; 32],
    pub chain_digests: Vec<[u8; 32]>,
    pub tombstones: Vec<DeletePredicate>,
}

/// Independently durable, hash-chained, Ed25519-signed & AES-256-GCM-sealed `RestoreAuthority`
/// journal (`C12-6`, `D12-8`).
pub struct RestoreAuthority<D: BackupDestination> {
    dest: D,
    keys: AuthorityKeys,
}

impl<D: BackupDestination> RestoreAuthority<D> {
    pub fn new(dest: D, keys: AuthorityKeys) -> Self {
        Self { dest, keys }
    }

    /// Initializes the signed `authority/ROOT` anchor (fails if already initialized).
    pub fn init(
        &self,
        authority_id: &str,
        installation_id: &str,
        now_ns: i64,
    ) -> WorkflowResult<AuthorityHead> {
        let kp = self.keys.keypair()?;
        let mut root = AuthorityRootRecord {
            version: 2,
            authority_id: authority_id.to_owned(),
            installation_id: installation_id.to_owned(),
            created_at_ns: now_ns,
            key_id: self.keys.id.clone(),
            signature: Vec::new(),
        };
        let unsigned = serde_json::to_vec(&root)
            .map_err(|_| WorkflowError::Corrupt("authority_root_encode"))?;
        root.signature = kp.sign(&unsigned).as_ref().to_vec();
        let raw = serde_json::to_vec(&root)
            .map_err(|_| WorkflowError::Corrupt("authority_root_encode"))?;
        self.dest.put_exclusive(AUTHORITY_ROOT_KEY, &raw)?;
        let digest = sha256_parts(&[&raw]);
        Ok(AuthorityHead {
            authority_id: root.authority_id,
            installation_id: root.installation_id,
            sequence: 0,
            generation: 0,
            digest,
            at_ns: now_ns,
        })
    }

    /// Appends a monotonic deletion generation to the authority journal via conditional exclusive
    /// write (`If-None-Match: *`), reads back and re-verifies the ENTIRE hash chain byte-for-byte,
    /// and returns the verified `AuthorityHead` BEFORE deletion completion (`C12-6`).
    pub fn checkpoint_deletion(
        &self,
        new_generation: u64,
        all_completed_tombstones: &[DeletePredicate],
        now_ns: i64,
    ) -> WorkflowResult<AuthorityHead> {
        let kp = self.keys.keypair()?;
        let current = self.read_and_verify()?;

        if new_generation < current.head.generation
            || all_completed_tombstones.len() < current.tombstones.len()
        {
            return Err(WorkflowError::conflict("authority_not_monotonic"));
        }
        // Verify prefix monotonicity: every previously recorded tombstone stays present.
        if all_completed_tombstones[..current.tombstones.len()] != current.tombstones[..] {
            return Err(WorkflowError::conflict("authority_prefix_mismatch"));
        }

        let next_seq = current.head.sequence + 1;
        let kind = if checkpoint_at(next_seq) {
            HeadRecordKind::Checkpoint
        } else {
            HeadRecordKind::Delta
        };
        let payload = match kind {
            HeadRecordKind::Checkpoint => AuthorityPayload {
                tombstones: all_completed_tombstones.to_vec(),
            },
            HeadRecordKind::Delta => AuthorityPayload {
                tombstones: all_completed_tombstones[current.tombstones.len()..].to_vec(),
            },
        };
        let plain_payload = serde_json::to_vec(&payload)
            .map_err(|_| WorkflowError::Corrupt("authority_payload_encode"))?;
        let payload_sha256 = sha256_parts(&[&plain_payload]);

        let rng = SystemRandom::new();
        let mut nonce_bytes = [0u8; 12];
        rng.fill(&mut nonce_bytes)
            .map_err(|_| WorkflowError::Unavailable("rng_failed"))?;
        let key = aead_key(self.keys.seal_key.as_bytes())?;
        let aad = format!(
            "authority:{}:{next_seq}:{}",
            current.head.authority_id,
            hex_encode(&current.head.digest)
        );
        let mut sealed = plain_payload;
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(aad.as_bytes()),
            &mut sealed,
        )
        .map_err(|_| WorkflowError::Corrupt("authority_seal_failed"))?;

        let mut rec = AuthorityHeadRecord {
            version: 2,
            authority_id: current.head.authority_id.clone(),
            sequence: next_seq,
            prev_digest: current.head.digest,
            generation: new_generation,
            total_tombstones: all_completed_tombstones.len() as u64,
            kind,
            payload_sha256,
            at_ns: now_ns,
            key_id: self.keys.id.clone(),
            nonce: nonce_bytes,
            sealed_b64: base64::engine::general_purpose::STANDARD.encode(&sealed),
            signature: Vec::new(),
        };
        let unsigned = serde_json::to_vec(&rec)
            .map_err(|_| WorkflowError::Corrupt("authority_head_encode"))?;
        rec.signature = kp.sign(&unsigned).as_ref().to_vec();
        let raw = serde_json::to_vec(&rec)
            .map_err(|_| WorkflowError::Corrupt("authority_head_encode"))?;

        self.dest.put_exclusive(&head_key(next_seq), &raw)?;

        // C12-6: read back and re-verify the entire chain before returning!
        let verified = self.read_and_verify()?;
        if verified.head.sequence < next_seq {
            return Err(WorkflowError::Corrupt("authority_readback_mismatch"));
        }
        Ok(verified.head)
    }

    /// Reads `authority/ROOT` and every contiguous `authority/head/<seq>` record, verifies every
    /// Ed25519 signature, hash-chain link, AES-256-GCM payload, delta replay, and power-of-2
    /// checkpoint agreement (`C12-6`). Fails closed on any gap, tamper, or signature mismatch.
    pub fn read_and_verify(&self) -> WorkflowResult<VerifiedAuthorityState> {
        let root_raw = self.dest.get(AUTHORITY_ROOT_KEY)?;
        let root: AuthorityRootRecord = serde_json::from_slice(&root_raw)
            .map_err(|_| WorkflowError::Corrupt("authority_root_corrupt"))?;
        verify_root(&root, self.keys.public_key_bytes())?;

        let root_digest = sha256_parts(&[&root_raw]);
        let mut prev_digest = root_digest;
        let mut cur_seq = 0u64;
        let mut cur_gen = 0u64;
        let mut cur_at = root.created_at_ns;
        let mut chain_digests = Vec::new();
        let mut replayed: Vec<DeletePredicate> = Vec::new();

        let keys = self.dest.list(AUTHORITY_HEAD_PREFIX)?;
        let expected_count = keys.len() as u64;
        let seal_key = aead_key(self.keys.seal_key.as_bytes())?;

        for seq in 1..=expected_count {
            let expected_name = head_key(seq);
            if keys[(seq - 1) as usize] != expected_name {
                return Err(WorkflowError::Corrupt("authority_head_sequence_gap"));
            }
            let raw = self.dest.get(&expected_name)?;
            let rec: AuthorityHeadRecord = serde_json::from_slice(&raw)
                .map_err(|_| WorkflowError::Corrupt("authority_head_corrupt"))?;
            verify_head_sig(&rec, self.keys.public_key_bytes())?;

            if rec.authority_id != root.authority_id
                || rec.sequence != seq
                || rec.prev_digest != prev_digest
                || rec.generation < cur_gen
            {
                return Err(WorkflowError::Corrupt("authority_chain_broken"));
            }
            let expected_kind = if checkpoint_at(seq) {
                HeadRecordKind::Checkpoint
            } else {
                HeadRecordKind::Delta
            };
            if rec.kind != expected_kind {
                return Err(WorkflowError::Corrupt("authority_kind_mismatch"));
            }

            let mut ct = base64::engine::general_purpose::STANDARD
                .decode(&rec.sealed_b64)
                .map_err(|_| WorkflowError::Corrupt("authority_b64_corrupt"))?;
            let aad = format!(
                "authority:{}:{seq}:{}",
                root.authority_id,
                hex_encode(&prev_digest)
            );
            let pt = seal_key
                .open_in_place(
                    Nonce::assume_unique_for_key(rec.nonce),
                    Aad::from(aad.as_bytes()),
                    &mut ct,
                )
                .map_err(|_| WorkflowError::Corrupt("authority_decrypt_failed"))?;
            if sha256_parts(&[pt]) != rec.payload_sha256 {
                return Err(WorkflowError::Corrupt("authority_payload_digest_mismatch"));
            }
            let payload: AuthorityPayload = serde_json::from_slice(pt)
                .map_err(|_| WorkflowError::Corrupt("authority_payload_corrupt"))?;

            match rec.kind {
                HeadRecordKind::Delta => {
                    replayed.extend(payload.tombstones);
                }
                HeadRecordKind::Checkpoint => {
                    if payload.tombstones.len() < replayed.len()
                        || payload.tombstones[..replayed.len()] != replayed[..]
                    {
                        return Err(WorkflowError::Corrupt("authority_checkpoint_mismatch"));
                    }
                    replayed = payload.tombstones;
                }
            }
            if replayed.len() as u64 != rec.total_tombstones {
                return Err(WorkflowError::Corrupt("authority_tombstone_count_mismatch"));
            }

            let rec_digest = sha256_parts(&[&raw]);
            chain_digests.push(rec_digest);
            prev_digest = rec_digest;
            cur_seq = seq;
            cur_gen = rec.generation;
            cur_at = rec.at_ns;
        }

        Ok(VerifiedAuthorityState {
            head: AuthorityHead {
                authority_id: root.authority_id,
                installation_id: root.installation_id,
                sequence: cur_seq,
                generation: cur_gen,
                digest: prev_digest,
                at_ns: cur_at,
            },
            root_digest,
            chain_digests,
            tombstones: replayed,
        })
    }

    /// Validates that the current authority journal HEAD is NOT stale or rolled back relative to
    /// a backup manifest's recorded HEAD (and optional external minimum sequence) (`C12-6`).
    pub fn validate_for_restore(
        &self,
        manifest: &BackupManifest,
        min_known_seq: Option<u64>,
    ) -> WorkflowResult<VerifiedAuthorityState> {
        let verified = self.read_and_verify()?;
        if verified.head.authority_id != manifest.authority_id
            || verified.head.installation_id != manifest.installation_id
        {
            return Err(WorkflowError::Corrupt("authority_identity_mismatch"));
        }
        if verified.head.sequence < manifest.authority_head_seq {
            return Err(WorkflowError::Stale("authority_head_rolled_back"));
        }
        if let Some(min_seq) = min_known_seq
            && verified.head.sequence < min_seq
        {
            return Err(WorkflowError::Stale("authority_head_stale"));
        }
        // Verify that the manifest's recorded HEAD digest actually lies in the verified chain
        // (including seq == 0 against the signed ROOT anchor digest).
        if manifest.authority_head_seq == 0 {
            if verified.root_digest != manifest.authority_head_digest {
                return Err(WorkflowError::Corrupt("authority_root_diverged"));
            }
        } else {
            let idx = (manifest.authority_head_seq - 1) as usize;
            if verified.chain_digests.get(idx) != Some(&manifest.authority_head_digest) {
                return Err(WorkflowError::Corrupt("authority_history_diverged"));
            }
        }
        Ok(verified)
    }
}

fn verify_root(root: &AuthorityRootRecord, pubkey: &[u8]) -> WorkflowResult<()> {
    if root.signature.len() != 64 {
        return Err(WorkflowError::Corrupt("authority_root_sig_invalid"));
    }
    let mut unsigned = root.clone();
    unsigned.signature.clear();
    let raw = serde_json::to_vec(&unsigned)
        .map_err(|_| WorkflowError::Corrupt("authority_root_encode"))?;
    UnparsedPublicKey::new(&ED25519, pubkey)
        .verify(&raw, &root.signature)
        .map_err(|_| WorkflowError::Corrupt("authority_root_sig_invalid"))
}

fn verify_head_sig(rec: &AuthorityHeadRecord, pubkey: &[u8]) -> WorkflowResult<()> {
    if rec.signature.len() != 64 {
        return Err(WorkflowError::Corrupt("authority_head_sig_invalid"));
    }
    let mut unsigned = rec.clone();
    unsigned.signature.clear();
    let raw = serde_json::to_vec(&unsigned)
        .map_err(|_| WorkflowError::Corrupt("authority_head_encode"))?;
    UnparsedPublicKey::new(&ED25519, pubkey)
        .verify(&raw, &rec.signature)
        .map_err(|_| WorkflowError::Corrupt("authority_head_sig_invalid"))
}

// ---------------------------------------------------------------------------
// Pinned Transfer Set & Gap Attestation Verification (C12-4)

/// Pinned backup transfer set tracking required groups, pinned post-cut evidence, and reservation
/// proofs until the bundle is sealed (`C12-4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedBackupCut {
    pub backup_id: String,
    pub control_revision: u64,
    pub expected_groups: BTreeSet<String>,
    pub sealed_groups: BTreeSet<String>,
    pub pinned_post_cut_evidence: bool,
    pub pinned_reservation_proofs: bool,
    pub sealed: bool,
}

impl PinnedBackupCut {
    pub fn begin(backup_id: &str, control_revision: u64, groups: &[&str]) -> WorkflowResult<Self> {
        if backup_id.is_empty() || groups.is_empty() {
            return Err(WorkflowError::Invalid("backup_cut_invalid"));
        }
        Ok(Self {
            backup_id: backup_id.to_owned(),
            control_revision,
            expected_groups: groups.iter().map(|g| (*g).to_owned()).collect(),
            sealed_groups: BTreeSet::new(),
            pinned_post_cut_evidence: true,
            pinned_reservation_proofs: true,
            sealed: false,
        })
    }

    pub fn record_group_snapshot(&mut self, group_id: &str) -> WorkflowResult<()> {
        if !self.expected_groups.contains(group_id) {
            return Err(WorkflowError::Invalid("backup_unexpected_group"));
        }
        self.sealed_groups.insert(group_id.to_owned());
        Ok(())
    }

    /// Seals the transfer set, failing closed if any group is missing or pins were released early (`C12-4`).
    pub fn seal(&mut self) -> WorkflowResult<()> {
        if !self.pinned_post_cut_evidence || !self.pinned_reservation_proofs {
            return Err(WorkflowError::Corrupt("backup_pins_released_before_seal"));
        }
        if self.sealed_groups != self.expected_groups {
            return Err(WorkflowError::Corrupt("backup_missing_data_group"));
        }
        self.sealed = true;
        Ok(())
    }
}

/// Re-verifies every replay gap attestation in a manifest against committed control-plane facts
/// at the manifest's control cut (`C12-4`). Any unbacked, widened, or shifted gap fails closed.
pub fn verify_gap_attestations(
    manifest: &BackupManifest,
    committed_facts: &[DurableEvidenceGap],
) -> WorkflowResult<()> {
    let by_id: BTreeMap<&str, &DurableEvidenceGap> = committed_facts
        .iter()
        .map(|g| (g.gap_id.as_str(), g))
        .collect();
    let mut seen = BTreeSet::new();
    for att in &manifest.gaps {
        if !seen.insert(att.fact_id.as_str()) || att.control_revision != manifest.control_revision {
            return Err(WorkflowError::Corrupt("backup_gap_attestation_invalid"));
        }
        let fact = by_id
            .get(att.fact_id.as_str())
            .ok_or(WorkflowError::Corrupt("backup_unbacked_gap"))?;
        if fact.group_id != att.group_id
            || fact.after_index != att.after_index
            || fact.through_index != att.through_index
            || fact.reason != att.reason
            || fact.digest() != att.digest
        {
            return Err(WorkflowError::Corrupt("backup_gap_fact_mismatch"));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Pre-Intake Quota Reconciliation Certificate (C12-5, D12-8)

/// State of an admission reservation at control cut C.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReservationState {
    Reserved,
    Consumed,
    Cancelled,
}

/// Control-plane admission reservation record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmissionReservation {
    pub id: String,
    pub org_id: String,
    pub project_id: String,
    pub source_id: String,
    pub producer_id: String,
    pub slot: u8,
    pub batch_id: String,
    pub bytes: u64,
    pub state: ReservationState,
    pub cursor: Option<u64>,
}

impl AdmissionReservation {
    /// Canonical idempotency key preventing a post-restore retry from double-charging (`C12-5`).
    pub fn idempotency_key(&self) -> String {
        format!(
            "{}:{}:{}:{}:{:02x}:{}",
            self.org_id,
            self.project_id,
            self.source_id,
            self.producer_id,
            self.slot,
            self.batch_id
        )
    }
}

/// Sealed data-plane proof of a reservation's fate between cut C and seal D (`C12-5`, `D12-8`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SealedReservationProof {
    Consumed {
        reservation: AdmissionReservation,
        cursor: u64,
    },
    FencedCancelled {
        reservation_id: String,
    },
}

/// Verified quota reconciliation certificate persisted before restored intake opens (`C12-5`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaReconciliationCertificate {
    pub version: u16,
    pub backup_id: String,
    pub control_revision: u64,
    pub consumed_ids: Vec<String>,
    pub added_after_cut_ids: Vec<String>,
    pub cancelled_ids: Vec<String>,
    pub pending_ids: Vec<String>,
    /// Exact reconciled byte charge per org (exactly 1 charge per consumed or pending reservation;
    /// 0 charges per fenced-cancelled reservation).
    pub org_charged_bytes: BTreeMap<String, u64>,
    pub cert_digest: [u8; 32],
}

/// Restored control quota state updated idempotently by `reconcile_quotas` (`C12-5`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoredQuotaState {
    pub reservations: BTreeMap<String, AdmissionReservation>,
    pub admission_keys: BTreeMap<String, String>,
    pub org_charged_bytes: BTreeMap<String, u64>,
}

/// Reconciles global quotas against cut C and sealed data D before restored intake opens (`C12-5`,
/// `D12-8`).
///
/// Guarantees:
/// - Every reservation proved consumed by D has EXACTLY 1 charge (whether known at cut C or
///   created after cut C and rebuilt whole from D with its idempotency key).
/// - Every reservation proved unused by a committed cancellation fence in D is marked `Cancelled`
///   with 0 charges.
/// - Every pending reservation at C that is neither consumed nor fenced stays `Reserved` with 1 charge.
/// - Re-applying reconciliation with the same inputs is idempotent.
pub fn reconcile_quotas(
    backup_id: &str,
    control_revision: u64,
    state: &mut RestoredQuotaState,
    sealed_proofs: &[SealedReservationProof],
) -> WorkflowResult<QuotaReconciliationCertificate> {
    let mut consumed_ids = Vec::new();
    let mut added_after_cut_ids = Vec::new();
    let mut cancelled_ids = Vec::new();
    let mut cancelled_set: BTreeSet<String> = BTreeSet::new();

    for proof in sealed_proofs {
        match proof {
            SealedReservationProof::Consumed {
                reservation,
                cursor,
            } => {
                if reservation.slot >= 64 {
                    return Err(WorkflowError::Corrupt("reservation_slot_invalid"));
                }
                if cancelled_set.contains(&reservation.id) {
                    return Err(WorkflowError::conflict(
                        "reservation_consumed_and_cancelled_conflict",
                    ));
                }
                let id_key = reservation.idempotency_key();
                if let Some(existing) = state.reservations.get_mut(&reservation.id) {
                    if existing.state == ReservationState::Cancelled
                        || existing.bytes != reservation.bytes
                        || existing.cursor.is_some_and(|c| c != *cursor)
                    {
                        return Err(WorkflowError::conflict("reservation_reconcile_conflict"));
                    }
                    existing.state = ReservationState::Consumed;
                    existing.cursor = Some(*cursor);
                    state.admission_keys.insert(id_key, existing.id.clone());
                } else {
                    if let Some(other) = state.admission_keys.get(&id_key)
                        && other != &reservation.id
                    {
                        return Err(WorkflowError::conflict("reservation_idempotency_conflict"));
                    }
                    let mut rebuilt = reservation.clone();
                    rebuilt.state = ReservationState::Consumed;
                    rebuilt.cursor = Some(*cursor);
                    state.admission_keys.insert(id_key, rebuilt.id.clone());
                    state.reservations.insert(rebuilt.id.clone(), rebuilt);
                    added_after_cut_ids.push(reservation.id.clone());
                }
                consumed_ids.push(reservation.id.clone());
            }
            SealedReservationProof::FencedCancelled { reservation_id } => {
                if let Some(existing) = state.reservations.get_mut(reservation_id) {
                    if existing.state == ReservationState::Consumed {
                        return Err(WorkflowError::conflict(
                            "reservation_consumed_and_cancelled_conflict",
                        ));
                    }
                    existing.state = ReservationState::Cancelled;
                }
                cancelled_set.insert(reservation_id.clone());
                cancelled_ids.push(reservation_id.clone());
            }
        }
    }

    // Recompute exact single-charge totals from authoritative reservations (idempotent!).
    let mut pending_ids = Vec::new();
    let mut org_charged_bytes: BTreeMap<String, u64> = BTreeMap::new();
    for res in state.reservations.values() {
        match res.state {
            ReservationState::Consumed => {
                let entry = org_charged_bytes.entry(res.org_id.clone()).or_insert(0);
                *entry = entry
                    .checked_add(res.bytes)
                    .ok_or(WorkflowError::Corrupt("quota_bytes_overflow"))?;
            }
            ReservationState::Reserved => {
                pending_ids.push(res.id.clone());
                let entry = org_charged_bytes.entry(res.org_id.clone()).or_insert(0);
                *entry = entry
                    .checked_add(res.bytes)
                    .ok_or(WorkflowError::Corrupt("quota_bytes_overflow"))?;
            }
            ReservationState::Cancelled => {}
        }
    }
    state.org_charged_bytes = org_charged_bytes.clone();

    consumed_ids.sort();
    consumed_ids.dedup();
    added_after_cut_ids.sort();
    added_after_cut_ids.dedup();
    cancelled_ids.sort();
    cancelled_ids.dedup();
    pending_ids.sort();

    let mut cert = QuotaReconciliationCertificate {
        version: 1,
        backup_id: backup_id.to_owned(),
        control_revision,
        consumed_ids,
        added_after_cut_ids,
        cancelled_ids,
        pending_ids,
        org_charged_bytes,
        cert_digest: [0u8; 32],
    };
    let raw = serde_json::to_vec(&cert)
        .map_err(|_| WorkflowError::Corrupt("quota_cert_encode_failed"))?;
    cert.cert_digest = sha256_parts(&[b"soundpost.quota.cert.v1\0", &raw]);
    Ok(cert)
}

// ---------------------------------------------------------------------------
// Fresh Bootstrap-Only Auth Generation & Full Restore Gate (C12-6, C12-7, D12-8)

/// Purpose of a cryptographic key after disaster restore (`C12-7`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyUsage {
    /// Pre-restore backup keys may decrypt historical backup data ONLY (`C12-7`).
    DataDecryptOnly,
    /// Fresh post-restore key active in the new auth generation.
    ActiveAuthAndData,
}

/// Restored principal account state after disaster restore (`C12-7`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoredAccountState {
    /// Inactive by default on restore until audited recovery-admin reauthorization.
    InactivePendingReauth,
    /// Reauthorized under the new bootstrap auth generation (old creds remain permanently dead).
    ReauthorizedInNewGen,
}

/// Audited reauthorization entry recorded when a recovery admin activates a restored account (`C12-7`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReauthAuditEntry {
    pub principal_id: String,
    pub recovery_admin_id: String,
    pub auth_generation: u64,
    pub reason: String,
    pub at_ns: i64,
}

/// Fresh bootstrap-only authentication generation state created on disaster restore (`C12-7`, `D12-8`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapAuthState {
    pub auth_generation: u64,
    pub recovery_admin_id: String,
    /// Every pre-restore session, token, and elevation ID is permanently rejected.
    pub deactivated_pre_restore_sessions: BTreeSet<String>,
    pub deactivated_pre_restore_credentials: BTreeSet<String>,
    pub deactivated_pre_restore_elevations: BTreeSet<String>,
    /// Restored accounts/grants start `InactivePendingReauth` until audited reauthorization.
    pub restored_accounts: BTreeMap<String, RestoredAccountState>,
    /// Pre-restore keys are strictly `DataDecryptOnly`.
    pub key_usages: BTreeMap<String, KeyUsage>,
    pub reauth_audit: Vec<ReauthAuditEntry>,
}

impl BootstrapAuthState {
    /// Initializes a fresh bootstrap-only auth generation (`prev_generation + 1`) on disaster
    /// restore (`C12-7`), deactivating every pre-restore session, credential, elevation, account,
    /// and restricting every pre-restore key to `DataDecryptOnly`.
    pub fn bootstrap_after_restore(
        prev_generation: u64,
        recovery_admin_id: &str,
        pre_restore_sessions: &[String],
        pre_restore_credentials: &[String],
        pre_restore_elevations: &[String],
        restored_accounts: &[String],
        old_key_ids: &[String],
    ) -> WorkflowResult<Self> {
        if recovery_admin_id.is_empty() {
            return Err(WorkflowError::Invalid("bootstrap_recovery_admin_required"));
        }
        Ok(Self {
            auth_generation: prev_generation.saturating_add(1).max(2),
            recovery_admin_id: recovery_admin_id.to_owned(),
            deactivated_pre_restore_sessions: pre_restore_sessions.iter().cloned().collect(),
            deactivated_pre_restore_credentials: pre_restore_credentials.iter().cloned().collect(),
            deactivated_pre_restore_elevations: pre_restore_elevations.iter().cloned().collect(),
            restored_accounts: restored_accounts
                .iter()
                .map(|a| (a.clone(), RestoredAccountState::InactivePendingReauth))
                .collect(),
            key_usages: old_key_ids
                .iter()
                .map(|k| (k.clone(), KeyUsage::DataDecryptOnly))
                .collect(),
            reauth_audit: Vec::new(),
        })
    }

    /// Checks whether a session or credential from `presented_generation` is allowed (`C12-7`).
    /// Any pre-restore session, credential, elevation, or older generation is ALWAYS rejected.
    pub fn validate_session(
        &self,
        principal_id: &str,
        session_id: &str,
        presented_generation: u64,
    ) -> WorkflowResult<()> {
        if presented_generation != self.auth_generation
            || self.deactivated_pre_restore_sessions.contains(session_id)
            || self
                .deactivated_pre_restore_credentials
                .contains(session_id)
            || self.deactivated_pre_restore_elevations.contains(session_id)
        {
            return Err(WorkflowError::Forbidden(
                "pre_restore_credential_permanently_inactive",
            ));
        }
        if principal_id == self.recovery_admin_id {
            return Ok(());
        }
        match self.restored_accounts.get(principal_id) {
            Some(RestoredAccountState::ReauthorizedInNewGen) => Ok(()),
            _ => Err(WorkflowError::Forbidden("restored_account_inactive")),
        }
    }

    /// Audited recovery-admin reauthorization enabling a restored account in the NEW auth
    /// generation (pre-restore sessions/credentials remain permanently inactive, `C12-7`).
    pub fn reauthorize_account(
        &mut self,
        caller_admin_id: &str,
        principal_id: &str,
        reason: &str,
        at_ns: i64,
    ) -> WorkflowResult<()> {
        if caller_admin_id != self.recovery_admin_id {
            return Err(WorkflowError::Forbidden("recovery_admin_required"));
        }
        if reason.is_empty() || at_ns <= 0 {
            return Err(WorkflowError::Invalid("reauth_invalid"));
        }
        let state = self
            .restored_accounts
            .get_mut(principal_id)
            .ok_or(WorkflowError::NotFound("restored_account_not_found"))?;
        *state = RestoredAccountState::ReauthorizedInNewGen;
        self.reauth_audit.push(ReauthAuditEntry {
            principal_id: principal_id.to_owned(),
            recovery_admin_id: caller_admin_id.to_owned(),
            auth_generation: self.auth_generation,
            reason: reason.to_owned(),
            at_ns,
        });
        Ok(())
    }

    /// Checks whether a key may be used for data decryption vs signing/auth (`C12-7`).
    pub fn can_decrypt_data(&self, key_id: &str) -> bool {
        self.key_usages.contains_key(key_id)
    }

    pub fn can_sign_or_authenticate(&self, key_id: &str) -> bool {
        self.key_usages.get(key_id) == Some(&KeyUsage::ActiveAuthAndData)
    }
}

/// Fail-closed restore coordinator enforcing the exact ordering proven in
/// `BackupRestoreAuthority.tla`:
/// 1. Verify manifest signature
/// 2. Validate monotonic `RestoreAuthority` HEAD BEFORE ANY read (`NoReadBeforeAuthorityValidation`)
/// 3. Reconcile quotas & persist `QuotaReconciliationCertificate` (`ExactOneQuotaChargePerConsumedReservation`)
/// 4. Bootstrap fresh auth generation (`PreRestoreCredentialsInactiveAfterRestore`)
/// 5. Only then permit reads & open intake!
pub struct RestoreSession {
    authority_validated: Option<VerifiedAuthorityState>,
    quota_cert: Option<QuotaReconciliationCertificate>,
    bootstrap_auth: Option<BootstrapAuthState>,
    intake_open: bool,
}

impl RestoreSession {
    pub fn new() -> Self {
        Self {
            authority_validated: None,
            quota_cert: None,
            bootstrap_auth: None,
            intake_open: false,
        }
    }

    /// Step 1 & 2: Verify manifest signature and validate current monotonic `RestoreAuthority`
    /// HEAD before any read is allowed (`C12-6`).
    pub fn validate_authority<D: BackupDestination>(
        &mut self,
        manifest: &BackupManifest,
        manifest_pubkey: &[u8],
        authority: &RestoreAuthority<D>,
        min_known_seq: Option<u64>,
    ) -> WorkflowResult<&VerifiedAuthorityState> {
        manifest.verify(manifest_pubkey)?;
        let verified = authority.validate_for_restore(manifest, min_known_seq)?;
        self.authority_validated = Some(verified);
        Ok(self.authority_validated.as_ref().unwrap())
    }

    /// Guard checked BEFORE any read of restored bundle data (`C12-6`, `NoReadBeforeAuthorityValidation`).
    pub fn require_authority_validated(&self) -> WorkflowResult<&VerifiedAuthorityState> {
        self.authority_validated
            .as_ref()
            .ok_or(WorkflowError::Forbidden(
                "restore_read_blocked_before_authority_validation",
            ))
    }

    /// Step 3: Reconcile global quotas after authority validation (`C12-5`).
    pub fn reconcile_quotas(
        &mut self,
        manifest: &BackupManifest,
        quota_state: &mut RestoredQuotaState,
        sealed_proofs: &[SealedReservationProof],
    ) -> WorkflowResult<&QuotaReconciliationCertificate> {
        self.require_authority_validated()?;
        let cert = reconcile_quotas(
            &manifest.backup_id,
            manifest.control_revision,
            quota_state,
            sealed_proofs,
        )?;
        self.quota_cert = Some(cert);
        Ok(self.quota_cert.as_ref().unwrap())
    }

    /// Step 4: Initialize fresh bootstrap-only auth generation (`C12-7`).
    pub fn install_bootstrap_auth(&mut self, auth: BootstrapAuthState) -> WorkflowResult<()> {
        self.require_authority_validated()?;
        if self.quota_cert.is_none() {
            return Err(WorkflowError::Forbidden(
                "restore_quota_reconciliation_required",
            ));
        }
        self.bootstrap_auth = Some(auth);
        Ok(())
    }

    /// Step 5: Open restored intake ONLY after authority validation, quota certificate
    /// persistence, and fresh bootstrap auth installation (`C12-5`, `C12-6`, `C12-7`).
    pub fn open_intake(&mut self) -> WorkflowResult<()> {
        self.require_authority_validated()?;
        if self.quota_cert.is_none() {
            return Err(WorkflowError::Forbidden(
                "restore_intake_requires_quota_cert",
            ));
        }
        if self.bootstrap_auth.is_none() {
            return Err(WorkflowError::Forbidden(
                "restore_intake_requires_bootstrap_auth",
            ));
        }
        self.intake_open = true;
        Ok(())
    }

    pub fn is_intake_open(&self) -> bool {
        self.intake_open
    }

    pub fn bootstrap_auth(&self) -> Option<&BootstrapAuthState> {
        self.bootstrap_auth.as_ref()
    }

    pub fn quota_certificate(&self) -> Option<&QuotaReconciliationCertificate> {
        self.quota_cert.as_ref()
    }
}

impl Default for RestoreSession {
    fn default() -> Self {
        Self::new()
    }
}
