// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Encrypted immutable backup, verification, disaster restore, and authority anchor operations
//! built directly on `sp_workflow::backup` (`C12-4`, `C12-5`, `C12-6`, `C12-7`, `D7.3-6`).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rustls::SignatureScheme;
use rustls::crypto::ring::default_provider;
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use sp_workflow::backup::{
    BackupDestination, BackupKey, BackupManifest, BootstrapAuthState, DEFAULT_CHUNK_SIZE,
    FsDestination, ManifestObject, QuotaReconciliationCertificate, RestoredQuotaState,
    decrypt_stream, encrypt_stream, reconcile_quotas, unwrap_data_key, wrap_data_key,
};
use sp_workflow::retention::{MAX_BACKUP_RETENTION_DAYS, NS_PER_DAY};

use crate::crypto::{OsRng, decode_hex_32, hex_encode, write_private_file};
use crate::error::AppError;

const AUTHORITY_ANCHOR_KEY: &str = "authority/ANCHOR.json";

/// Persisted operator backup & signing key bundle (mode `0600`; never printed or logged).
#[derive(Clone, Serialize, Deserialize)]
pub struct BackupKeyFile {
    pub version: u16,
    pub key_id: String,
    pub kek_hex: String,
    pub ed25519_seed_hex: String,
    pub ed25519_public_hex: String,
}

impl core::fmt::Debug for BackupKeyFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BackupKeyFile")
            .field("key_id", &self.key_id)
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AuthorityAnchor {
    version: u16,
    authority_id: String,
    installation_id: String,
    sequence: u64,
    created_at_ns: i64,
    key_id: String,
    public_key_hex: String,
    signature_hex: String,
}

impl BackupKeyFile {
    /// Generates a fresh 256-bit KEK + Ed25519 signing key pair.
    pub fn generate(key_id: &str) -> Result<Self, AppError> {
        let rng = OsRng;
        let kek = rng.random_bytes::<32>();
        let seed = rng.random_bytes::<32>();
        let (_, pub32) = load_ed25519_signer(seed)?;
        Ok(Self {
            version: 1,
            key_id: key_id.to_owned(),
            kek_hex: hex_encode(&kek),
            ed25519_seed_hex: hex_encode(&seed),
            ed25519_public_hex: hex_encode(&pub32),
        })
    }

    pub fn load(path: &Path) -> Result<Self, AppError> {
        let raw = std::fs::read_to_string(path)?;
        serde_json::from_str(&raw)
            .map_err(|e| AppError::InvalidConfig(format!("invalid backup key file: {e}")))
    }

    pub fn save_private(&self, path: &Path) -> Result<(), AppError> {
        let mut raw = serde_json::to_vec_pretty(self)
            .map_err(|e| AppError::InvalidConfig(format!("encode backup key file: {e}")))?;
        raw.push(b'\n');
        write_private_file(path, &raw, 0o600)?;
        Ok(())
    }

    fn backup_key(&self) -> Result<BackupKey, AppError> {
        let bytes = decode_hex_32(&self.kek_hex)?;
        BackupKey::new(&self.key_id, bytes)
            .map_err(|e| AppError::InvalidConfig(format!("invalid backup KEK: {e}")))
    }

    fn sign_ed25519(&self, message: &[u8]) -> Result<Vec<u8>, AppError> {
        let seed = decode_hex_32(&self.ed25519_seed_hex)?;
        let (signer, _) = load_ed25519_signer(seed)?;
        signer
            .sign(message)
            .map_err(|e| AppError::InvalidConfig(format!("ed25519 sign failed: {e}")))
    }

    fn public_key_bytes(&self) -> Result<[u8; 32], AppError> {
        decode_hex_32(&self.ed25519_public_hex)
    }
}

fn now_wall_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(1)
        .max(1)
}

fn pkcs8_ed25519(seed: [u8; 32]) -> Vec<u8> {
    // RFC 8410 v1 Ed25519 PrivateKeyInfo DER: fixed 16-byte prefix + 32-byte seed.
    let mut out = Vec::with_capacity(48);
    out.extend_from_slice(&[
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ]);
    out.extend_from_slice(&seed);
    out
}

fn load_ed25519_signer(
    seed: [u8; 32],
) -> Result<(Box<dyn rustls::sign::Signer>, [u8; 32]), AppError> {
    let provider = default_provider();
    let pkcs8 = pkcs8_ed25519(seed);
    let key = provider
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8)))
        .map_err(|e| AppError::InvalidConfig(format!("load ed25519 key: {e}")))?;
    let spki = key
        .public_key()
        .ok_or_else(|| AppError::InvalidConfig("missing ed25519 spki".to_owned()))?;
    let spki_bytes = spki.as_ref();
    if spki_bytes.len() < 32 {
        return Err(AppError::InvalidConfig("short ed25519 spki".to_owned()));
    }
    let mut pub32 = [0u8; 32];
    pub32.copy_from_slice(&spki_bytes[spki_bytes.len() - 32..]);
    let signer = key
        .choose_scheme(&[SignatureScheme::ED25519])
        .ok_or_else(|| AppError::InvalidConfig("no ed25519 signer".to_owned()))?;
    Ok((signer, pub32))
}

fn unsigned_manifest_bytes(manifest: &BackupManifest) -> Result<Vec<u8>, AppError> {
    let mut copy = manifest.clone();
    copy.signature.clear();
    serde_json::to_vec(&copy).map_err(|e| AppError::InvalidConfig(format!("encode manifest: {e}")))
}

/// Initializes a separately durable authority anchor + backup key file (`soundpost backup authority init`).
pub fn authority_init(
    authority_dir: &Path,
    key_file_path: &Path,
    installation_id: Option<&str>,
    key_id: &str,
) -> Result<serde_json::Value, AppError> {
    let kf = if key_file_path.exists() {
        BackupKeyFile::load(key_file_path)?
    } else {
        let fresh = BackupKeyFile::generate(key_id)?;
        fresh.save_private(key_file_path)?;
        fresh
    };
    let dest = FsDestination::new(authority_dir)
        .map_err(|e| AppError::InvalidConfig(format!("open authority dir: {e}")))?;
    let rng = OsRng;
    let authority_id = rng.random_id().to_string();
    let inst_id = installation_id
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| rng.random_id().to_string());
    let created_at_ns = now_wall_ns();
    let mut anchor = AuthorityAnchor {
        version: 1,
        authority_id: authority_id.clone(),
        installation_id: inst_id.clone(),
        sequence: 0,
        created_at_ns,
        key_id: kf.key_id.clone(),
        public_key_hex: kf.ed25519_public_hex.clone(),
        signature_hex: String::new(),
    };
    let unsigned = serde_json::to_vec(&anchor)
        .map_err(|e| AppError::InvalidConfig(format!("encode anchor: {e}")))?;
    let sig = kf.sign_ed25519(&unsigned)?;
    anchor.signature_hex = hex_encode(&sig);
    let raw = serde_json::to_vec_pretty(&anchor)
        .map_err(|e| AppError::InvalidConfig(format!("encode anchor: {e}")))?;
    dest.put_exclusive(AUTHORITY_ANCHOR_KEY, &raw)
        .map_err(|e| AppError::InvalidConfig(format!("write authority anchor: {e}")))?;
    let digest = sp_model::sha256(&raw);
    Ok(serde_json::json!({
        "ok": true,
        "authority_id": authority_id,
        "installation_id": inst_id,
        "sequence": 0,
        "key_id": kf.key_id,
        "digest": hex_encode(&digest),
        "key_file": key_file_path.display().to_string(),
    }))
}

/// Reads and verifies the signed authority anchor (`soundpost backup authority verify`).
pub fn authority_verify(
    authority_dir: &Path,
    key_file_path: &Path,
) -> Result<(serde_json::Value, String, String, u64, [u8; 32]), AppError> {
    let kf = BackupKeyFile::load(key_file_path)?;
    let dest = FsDestination::new(authority_dir)
        .map_err(|e| AppError::InvalidConfig(format!("open authority dir: {e}")))?;
    let raw = dest
        .get(AUTHORITY_ANCHOR_KEY)
        .map_err(|e| AppError::InvalidConfig(format!("read authority anchor: {e}")))?;
    let anchor: AuthorityAnchor = serde_json::from_slice(&raw)
        .map_err(|e| AppError::InvalidConfig(format!("parse authority anchor: {e}")))?;
    if anchor.public_key_hex != kf.ed25519_public_hex {
        return Err(AppError::InvalidConfig(
            "authority public key mismatch".to_owned(),
        ));
    }
    let mut unsigned_anchor = anchor.clone();
    unsigned_anchor.signature_hex.clear();
    let unsigned = serde_json::to_vec(&unsigned_anchor)
        .map_err(|e| AppError::InvalidConfig(format!("encode anchor: {e}")))?;
    let expected_sig = hex_encode(&kf.sign_ed25519(&unsigned)?);
    if anchor.signature_hex != expected_sig {
        return Err(AppError::InvalidConfig(
            "authority anchor signature mismatch".to_owned(),
        ));
    }
    let digest = sp_model::sha256(&raw);
    let summary = serde_json::json!({
        "ok": true,
        "authority_id": anchor.authority_id,
        "installation_id": anchor.installation_id,
        "sequence": anchor.sequence,
        "key_id": anchor.key_id,
        "digest": hex_encode(&digest),
    });
    Ok((
        summary,
        anchor.authority_id,
        anchor.installation_id,
        anchor.sequence,
        digest,
    ))
}

fn collect_data_files(
    root: &Path,
    cur: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), AppError> {
    for entry in std::fs::read_dir(cur)? {
        let entry = entry?;
        let path = entry.path();
        let file_name = entry.file_name();
        let name_str = file_name.to_string_lossy();
        // Exclude ephemeral local secrets & sockets (`bootstrap.token`, `membership.sock`, `server.key`).
        if matches!(
            name_str.as_ref(),
            "bootstrap.token" | "membership.sock" | "server.key" | "restore_state.json"
        ) {
            continue;
        }
        if path.is_dir() {
            collect_data_files(root, &path, out)?;
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| AppError::InvalidConfig(format!("strip prefix: {e}")))?;
            let rel_posix = rel.to_string_lossy().replace('\\', "/");
            out.push((rel_posix, path));
        }
    }
    Ok(())
}

/// Takes an encrypted, immutable, Ed25519-signed backup bundle from `data_dir` into `dest_dir`
/// (`C12-4`, `D7.3-6`). Local replicas are NEVER evicted (`evicts_local_replicas = false`).
pub fn backup_take(
    data_dir: &Path,
    dest_dir: &Path,
    key_file_path: &Path,
    authority_dir: Option<&Path>,
    backup_id_opt: Option<&str>,
    retention_days: u16,
) -> Result<serde_json::Value, AppError> {
    if retention_days == 0 || u32::from(retention_days) > MAX_BACKUP_RETENTION_DAYS {
        return Err(AppError::InvalidConfig(format!(
            "retention-days must be between 1 and {MAX_BACKUP_RETENTION_DAYS}"
        )));
    }
    let kf = BackupKeyFile::load(key_file_path)?;
    let kek = kf.backup_key()?;
    let dest = FsDestination::new(dest_dir)
        .map_err(|e| AppError::InvalidConfig(format!("open backup dest: {e}")))?;

    let (authority_id, installation_id, auth_seq, auth_digest) = match authority_dir {
        Some(adir) => {
            let (_, aid, iid, seq, dig) = authority_verify(adir, key_file_path)?;
            (aid, iid, seq, dig)
        }
        None => {
            let rng = OsRng;
            (
                rng.random_id().to_string(),
                rng.random_id().to_string(),
                0,
                [0u8; 32],
            )
        }
    };

    let backup_id = backup_id_opt
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("bkp-{}", OsRng.random_id()));
    let dek = OsRng.random_bytes::<32>();
    let aad = format!("backup:{backup_id}:{installation_id}");
    let wrapped_dek = wrap_data_key(&kek, &dek, aad.as_bytes())
        .map_err(|e| AppError::InvalidConfig(format!("wrap DEK: {e}")))?;

    let mut files = Vec::new();
    collect_data_files(data_dir, data_dir, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut manifest_objects = Vec::with_capacity(files.len());
    for (rel, abs) in &files {
        let plain = std::fs::read(abs)?;
        let obj_key = format!("bundles/{backup_id}/objects/{rel}.spb1");
        let enc = encrypt_stream(&dek, rel.as_bytes(), &plain, DEFAULT_CHUNK_SIZE)
            .map_err(|e| AppError::InvalidConfig(format!("encrypt {rel}: {e}")))?;
        dest.put_exclusive(&obj_key, &enc.ciphertext)
            .map_err(|e| AppError::InvalidConfig(format!("write {obj_key}: {e}")))?;
        manifest_objects.push(ManifestObject {
            name: rel.clone(),
            class: if rel.starts_with("control/") {
                "control".to_owned()
            } else if rel.starts_with("artifacts_store/") {
                "artifacts".to_owned()
            } else {
                "data".to_owned()
            },
            plain_len: enc.plain_len,
            cipher_len: enc.cipher_len,
            plain_sha256: enc.plain_sha256,
            cipher_sha256: enc.cipher_sha256,
        });
    }

    let created_at_ns = now_wall_ns();
    let expires_at_ns =
        created_at_ns.saturating_add(i64::from(retention_days).saturating_mul(NS_PER_DAY));
    let mut manifest = BackupManifest {
        version: 1,
        backup_id: backup_id.clone(),
        installation_id,
        control_revision: 1,
        authority_id,
        authority_head_seq: auth_seq,
        authority_head_digest: auth_digest,
        created_at_ns,
        expires_at_ns,
        kek_id: kf.key_id.clone(),
        wrapped_dek,
        chunk_size: DEFAULT_CHUNK_SIZE,
        expected_groups: vec!["control".to_owned()],
        objects: manifest_objects,
        gaps: Vec::new(),
        evicts_local_replicas: false,
        signature: Vec::new(),
    };
    let unsigned = unsigned_manifest_bytes(&manifest)?;
    manifest.signature = kf.sign_ed25519(&unsigned)?;
    // Self-verify signature immediately before writing manifest!
    manifest
        .verify(&kf.public_key_bytes()?)
        .map_err(|e| AppError::InvalidConfig(format!("manifest self-verify failed: {e}")))?;

    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| AppError::InvalidConfig(format!("encode manifest: {e}")))?;
    let manifest_key = format!("manifests/{backup_id}.json");
    dest.put_exclusive(&manifest_key, &manifest_bytes)
        .map_err(|e| AppError::InvalidConfig(format!("write manifest: {e}")))?;

    Ok(serde_json::json!({
        "ok": true,
        "backup_id": backup_id,
        "manifest_key": manifest_key,
        "objects": manifest.objects.len(),
        "evicts_local_replicas": false,
        "retention_days": retention_days,
    }))
}

fn load_and_verify_manifest(
    dest: &FsDestination,
    kf: &BackupKeyFile,
    backup_id_opt: Option<&str>,
    authority_dir: Option<&Path>,
    key_file_path: &Path,
) -> Result<(BackupManifest, [u8; 32]), AppError> {
    let manifest_key = match backup_id_opt.filter(|s| !s.is_empty()) {
        Some(id) => format!("manifests/{id}.json"),
        None => {
            let mut list = dest
                .list("manifests/")
                .map_err(|e| AppError::InvalidConfig(format!("list manifests: {e}")))?;
            list.pop()
                .ok_or_else(|| AppError::InvalidConfig("no backup manifests found".to_owned()))?
        }
    };
    let raw = dest
        .get(&manifest_key)
        .map_err(|e| AppError::InvalidConfig(format!("read manifest {manifest_key}: {e}")))?;
    let manifest: BackupManifest = serde_json::from_slice(&raw)
        .map_err(|e| AppError::InvalidConfig(format!("parse manifest: {e}")))?;
    manifest
        .verify(&kf.public_key_bytes()?)
        .map_err(|e| AppError::InvalidConfig(format!("manifest verify failed: {e}")))?;

    if let Some(adir) = authority_dir {
        let (_, aid, iid, seq, dig) = authority_verify(adir, key_file_path)?;
        if aid != manifest.authority_id || iid != manifest.installation_id {
            return Err(AppError::InvalidConfig(
                "authority identity mismatch".to_owned(),
            ));
        }
        if seq < manifest.authority_head_seq {
            return Err(AppError::InvalidConfig(
                "authority head rolled back relative to backup manifest".to_owned(),
            ));
        }
        if manifest.authority_head_seq == 0 && dig != manifest.authority_head_digest {
            return Err(AppError::InvalidConfig(
                "authority root digest diverged from backup manifest".to_owned(),
            ));
        }
    }

    let kek = kf.backup_key()?;
    let aad = format!("backup:{}:{}", manifest.backup_id, manifest.installation_id);
    let dek = unwrap_data_key(&kek, &manifest.wrapped_dek, aad.as_bytes())
        .map_err(|e| AppError::InvalidConfig(format!("unwrap DEK failed: {e}")))?;
    Ok((manifest, *dek))
}

/// Verifies a backup manifest signature, authority anchor, wrapped DEK, and decrypts/authenticates
/// every encrypted object byte-for-byte (`D7.3-6`, `C12-6`). Fails closed on any tamper or missing file.
pub fn backup_verify(
    dest_dir: &Path,
    key_file_path: &Path,
    backup_id_opt: Option<&str>,
    authority_dir: Option<&Path>,
) -> Result<serde_json::Value, AppError> {
    let kf = BackupKeyFile::load(key_file_path)?;
    let dest = FsDestination::new(dest_dir)
        .map_err(|e| AppError::InvalidConfig(format!("open backup dest: {e}")))?;
    let (manifest, dek) =
        load_and_verify_manifest(&dest, &kf, backup_id_opt, authority_dir, key_file_path)?;

    let mut total_plain_bytes = 0u64;
    for obj in &manifest.objects {
        let obj_key = format!("bundles/{}/objects/{}.spb1", manifest.backup_id, obj.name);
        let ct = dest
            .get(&obj_key)
            .map_err(|e| AppError::InvalidConfig(format!("read {obj_key}: {e}")))?;
        if ct.len() as u64 != obj.cipher_len || sp_model::sha256(&ct) != obj.cipher_sha256 {
            return Err(AppError::InvalidConfig(format!(
                "ciphertext tamper detected on {}",
                obj.name
            )));
        }
        let plain = decrypt_stream(&dek, obj.name.as_bytes(), &ct, DEFAULT_CHUNK_SIZE)
            .map_err(|e| AppError::InvalidConfig(format!("decrypt {} failed: {e}", obj.name)))?;
        if plain.len() as u64 != obj.plain_len || sp_model::sha256(&plain) != obj.plain_sha256 {
            return Err(AppError::InvalidConfig(format!(
                "plaintext digest mismatch on {}",
                obj.name
            )));
        }
        total_plain_bytes = total_plain_bytes.saturating_add(obj.plain_len);
    }

    Ok(serde_json::json!({
        "ok": true,
        "verified": true,
        "backup_id": manifest.backup_id,
        "objects_verified": manifest.objects.len(),
        "total_plain_bytes": total_plain_bytes,
    }))
}

#[derive(Serialize, Deserialize)]
struct RestoredMetadataFile {
    backup_id: String,
    restored_at_ns: i64,
    quota_certificate: QuotaReconciliationCertificate,
    bootstrap_auth: BootstrapAuthState,
}

/// Verifies and restores a backup into `target_dir`, running pre-intake quota reconciliation
/// (`C12-5`) and initializing a fresh bootstrap-only auth generation (`C12-7`).
pub fn backup_restore(
    dest_dir: &Path,
    target_dir: &Path,
    key_file_path: &Path,
    backup_id_opt: Option<&str>,
    authority_dir: Option<&Path>,
    recovery_admin_id: &str,
) -> Result<serde_json::Value, AppError> {
    let kf = BackupKeyFile::load(key_file_path)?;
    let dest = FsDestination::new(dest_dir)
        .map_err(|e| AppError::InvalidConfig(format!("open backup dest: {e}")))?;
    let (manifest, dek) =
        load_and_verify_manifest(&dest, &kf, backup_id_opt, authority_dir, key_file_path)?;

    // Decrypt and verify EVERY object into memory BEFORE mutating target_dir (fail closed!).
    let mut verified_files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for obj in &manifest.objects {
        if obj.name.is_empty()
            || obj.name.starts_with('/')
            || obj.name.contains("..")
            || obj.name.contains('\\')
        {
            return Err(AppError::InvalidConfig(format!(
                "unsafe object path in manifest: {}",
                obj.name
            )));
        }
        let obj_key = format!("bundles/{}/objects/{}.spb1", manifest.backup_id, obj.name);
        let ct = dest
            .get(&obj_key)
            .map_err(|e| AppError::InvalidConfig(format!("read {obj_key}: {e}")))?;
        if ct.len() as u64 != obj.cipher_len || sp_model::sha256(&ct) != obj.cipher_sha256 {
            return Err(AppError::InvalidConfig(format!(
                "ciphertext tamper detected on {}",
                obj.name
            )));
        }
        let plain = decrypt_stream(&dek, obj.name.as_bytes(), &ct, DEFAULT_CHUNK_SIZE)
            .map_err(|e| AppError::InvalidConfig(format!("decrypt {} failed: {e}", obj.name)))?;
        if plain.len() as u64 != obj.plain_len || sp_model::sha256(&plain) != obj.plain_sha256 {
            return Err(AppError::InvalidConfig(format!(
                "plaintext digest mismatch on {}",
                obj.name
            )));
        }
        verified_files.insert(obj.name.clone(), plain);
    }

    // Run pre-intake quota reconciliation (`C12-5`) and fresh bootstrap auth generation (`C12-7`).
    let mut qstate = RestoredQuotaState::default();
    let quota_cert = reconcile_quotas(
        &manifest.backup_id,
        manifest.control_revision,
        &mut qstate,
        &[],
    )
    .map_err(|e| AppError::InvalidConfig(format!("quota reconcile failed: {e}")))?;
    let bootstrap_auth = BootstrapAuthState::bootstrap_after_restore(
        1,
        recovery_admin_id,
        &[],
        &[],
        &[],
        &[],
        std::slice::from_ref(&kf.key_id),
    )
    .map_err(|e| AppError::InvalidConfig(format!("bootstrap auth init failed: {e}")))?;

    // Write verified files into target_dir (mode 0700).
    std::fs::create_dir_all(target_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(target_dir, std::fs::Permissions::from_mode(0o700))?;
    }
    for (rel, bytes) in &verified_files {
        let out_path = target_dir.join(rel);
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        write_private_file(&out_path, bytes, 0o600)?;
    }
    let meta = RestoredMetadataFile {
        backup_id: manifest.backup_id.clone(),
        restored_at_ns: now_wall_ns(),
        quota_certificate: quota_cert.clone(),
        bootstrap_auth: bootstrap_auth.clone(),
    };
    let mut meta_bytes = serde_json::to_vec_pretty(&meta)
        .map_err(|e| AppError::InvalidConfig(format!("encode restore state: {e}")))?;
    meta_bytes.push(b'\n');
    write_private_file(&target_dir.join("restore_state.json"), &meta_bytes, 0o600)?;

    Ok(serde_json::json!({
        "ok": true,
        "restored": true,
        "backup_id": manifest.backup_id,
        "files_restored": verified_files.len(),
        "auth_generation": bootstrap_auth.auth_generation,
        "quota_cert_digest": hex_encode(&quota_cert.cert_digest),
    }))
}
