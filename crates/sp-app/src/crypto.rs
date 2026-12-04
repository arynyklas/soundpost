// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Cryptographic randomness (`OsRng`), installation key persistence (`install.keys`, mode `0600`),
//! and pure-Rust Ed25519 self-signed X.509 v3 certificate generation backed by `rustls` + `ring`.

use std::net::IpAddr;
use std::path::Path;

use rustls::SignatureScheme;
use rustls::crypto::ring::default_provider;
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use sp_auth::seal::EnvelopeKey;
use sp_auth::token::TokenHashKey;
use sp_httpapi::CursorKey;
use sp_ingest::CapturePolicySigner;
use sp_model::Id;
use sp_sim::Rng;

use crate::error::AppError;

const INSTALL_KEYS_FILE: &str = "install.keys";

/// Production CSPRNG implementing [`sp_sim::Rng`] via `rustls::crypto::ring::default_provider()`.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsRng;

impl OsRng {
    pub fn fill(&self, dst: &mut [u8]) {
        let provider = default_provider();
        provider
            .secure_random
            .fill(dst)
            .expect("OS CSPRNG must not fail");
    }

    pub fn random_bytes<const N: usize>(&self) -> [u8; N] {
        let mut out = [0u8; N];
        self.fill(&mut out);
        out
    }

    pub fn random_id(&self) -> Id {
        loop {
            let bytes = self.random_bytes::<16>();
            if let Ok(id) = Id::from_bytes(bytes) {
                return id;
            }
        }
    }

    pub fn random_hex(&self, num_bytes: usize) -> String {
        let mut buf = vec![0u8; num_bytes];
        self.fill(&mut buf);
        hex_encode(&buf)
    }
}

impl Rng for OsRng {
    fn next_u64(&mut self) -> u64 {
        u64::from_le_bytes(self.random_bytes::<8>())
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        self.fill(dst);
    }
}

/// Persisted installation cryptographic key set (stored at `<data-dir>/install.keys`, mode `0600`).
#[derive(Clone, Serialize, Deserialize)]
pub struct InstallKeys {
    pub cluster_id: String,
    pub token_hash_key_hex: String,
    pub cursor_key_hex: String,
    pub envelope_key_hex: String,
    pub recovery_hmac_key_hex: String,
    pub policy_signing_seed_hex: String,
}

impl core::fmt::Debug for InstallKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("InstallKeys")
            .field("cluster_id", &self.cluster_id)
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

impl InstallKeys {
    /// Generates a brand-new random installation key bundle.
    pub fn generate() -> Self {
        let rng = OsRng;
        Self {
            cluster_id: rng.random_id().to_string(),
            token_hash_key_hex: rng.random_hex(32),
            cursor_key_hex: rng.random_hex(32),
            envelope_key_hex: rng.random_hex(32),
            recovery_hmac_key_hex: rng.random_hex(32),
            policy_signing_seed_hex: rng.random_hex(32),
        }
    }

    /// Loads `<data-dir>/install.keys` if present, or generates and persists it atomically (mode `0600`).
    pub fn load_or_create(data_dir: &Path) -> Result<Self, AppError> {
        let path = data_dir.join(INSTALL_KEYS_FILE);
        if path.exists() {
            let raw = std::fs::read(&path)?;
            let parsed: InstallKeys = serde_json::from_slice(&raw)
                .map_err(|_| AppError::InvalidConfig("corrupt install.keys".to_owned()))?;
            // Validate all key lengths eagerly so restart fails closed on damaged key material.
            let _ = parsed.cluster_id()?;
            let _ = parsed.token_hash_key()?;
            let _ = parsed.cursor_key()?;
            let _ = parsed.envelope_key()?;
            let _ = parsed.recovery_hmac_key()?;
            let _ = parsed.policy_signer()?;
            return Ok(parsed);
        }
        let generated = Self::generate();
        let encoded = serde_json::to_vec_pretty(&generated)
            .map_err(|_| AppError::InvalidConfig("encode install.keys".to_owned()))?;
        write_private_file(&path, &encoded, 0o600)?;
        Ok(generated)
    }

    pub fn cluster_id(&self) -> Result<Id, AppError> {
        self.cluster_id
            .parse::<Id>()
            .map_err(|_| AppError::InvalidConfig("invalid cluster_id in install.keys".to_owned()))
    }

    pub fn token_hash_key(&self) -> Result<TokenHashKey, AppError> {
        Ok(TokenHashKey::from_bytes(decode_hex_32(
            &self.token_hash_key_hex,
        )?))
    }

    pub fn cursor_key(&self) -> Result<CursorKey, AppError> {
        Ok(CursorKey::from_bytes(decode_hex_32(&self.cursor_key_hex)?))
    }

    pub fn envelope_key(&self) -> Result<EnvelopeKey, AppError> {
        Ok(EnvelopeKey::from_bytes(decode_hex_32(
            &self.envelope_key_hex,
        )?))
    }

    pub fn recovery_hmac_key(&self) -> Result<[u8; 32], AppError> {
        decode_hex_32(&self.recovery_hmac_key_hex)
    }

    pub fn policy_signer(&self) -> Result<CapturePolicySigner, AppError> {
        let seed = decode_hex_32(&self.policy_signing_seed_hex)?;
        CapturePolicySigner::from_seed(&seed)
            .map_err(|_| AppError::InvalidConfig("invalid policy signing key".to_owned()))
    }
}

/// Writes `bytes` to `path` with explicit POSIX mode (`0600` for secrets, `0644` for public certs),
/// syncing both the file and its parent directory.
pub fn write_private_file(path: &Path, bytes: &[u8], mode: u32) -> Result<(), std::io::Error> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?
    };
    #[cfg(not(unix))]
    let mut file = {
        let _ = mode;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?
    };
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
        if let Some(parent) = path.parent()
            && let Ok(dir) = std::fs::File::open(parent)
        {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn base64url_encode_nopad(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        }
    }
    out
}

pub fn decode_hex_32(hex: &str) -> Result<[u8; 32], AppError> {
    if hex.len() != 64 {
        return Err(AppError::InvalidConfig(
            "invalid 32-byte hex key".to_owned(),
        ));
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2])
            .ok_or_else(|| AppError::InvalidConfig("invalid hex char".to_owned()))?;
        let lo = hex_nibble(bytes[i * 2 + 1])
            .ok_or_else(|| AppError::InvalidConfig("invalid hex char".to_owned()))?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust ASN.1 DER Ed25519 Self-Signed X.509 v3 Certificate Generator
// ---------------------------------------------------------------------------

/// Generates a fresh Ed25519 PKCS#8 private key PEM and self-signed X.509 v3 server certificate
/// PEM covering `DNS:localhost`, `IP:127.0.0.1`, `IP:::1`, and any explicit host/IP in `listen`.
///
/// Uses pure-Rust ASN.1 DER + `rustls::crypto::ring::default_provider()` (zero `unsafe`, zero
/// external `openssl` exec, zero extra crate dependencies).
pub fn generate_self_signed_cert_pem(listen: &str) -> Result<(Vec<u8>, Vec<u8>), AppError> {
    let rng = OsRng;
    let seed = rng.random_bytes::<32>();
    let mut serial_bytes = rng.random_bytes::<16>();
    serial_bytes[0] &= 0x7f; // positive ASN.1 INTEGER
    if serial_bytes.iter().all(|&b| b == 0) {
        serial_bytes[15] = 1;
    }
    generate_self_signed_cert_pem_from_seed(seed, &serial_bytes, listen)
}

/// Deterministic variant used by tests or when a seed is supplied.
///
/// Emits a standard 2-certificate PEM chain `[server_leaf, local_ca]` so that `rustls-webpki`
/// (which rejects `CaUsedAsEndEntity` on leaf certs) verifies the end-entity leaf cleanly against
/// the local installation CA when `server.crt` is loaded as both server chain and client trust anchor.
pub fn generate_self_signed_cert_pem_from_seed(
    seed: [u8; 32],
    serial_bytes: &[u8],
    listen: &str,
) -> Result<(Vec<u8>, Vec<u8>), AppError> {
    let provider = default_provider();

    // Derive deterministic local-CA seed distinct from the leaf key seed.
    let ca_seed = sp_model::sha256(&[b"soundpost-local-ca:".as_slice(), &seed].concat());
    let ca_pkcs8 = pkcs8_ed25519(ca_seed);
    let ca_key = provider
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ca_pkcs8)))
        .map_err(|e| AppError::Tls(sp_httpapi::TlsError::Rustls(e.to_string())))?;
    let ca_spki = ca_key
        .public_key()
        .ok_or_else(|| AppError::Tls(sp_httpapi::TlsError::Rustls("missing ca spki".to_owned())))?;
    let ca_signer = ca_key
        .choose_scheme(&[SignatureScheme::ED25519])
        .ok_or_else(|| {
            AppError::Tls(sp_httpapi::TlsError::Rustls("no ed25519 signer".to_owned()))
        })?;

    let leaf_pkcs8 = pkcs8_ed25519(seed);
    let leaf_key = provider
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            leaf_pkcs8.clone(),
        )))
        .map_err(|e| AppError::Tls(sp_httpapi::TlsError::Rustls(e.to_string())))?;
    let leaf_spki = leaf_key
        .public_key()
        .ok_or_else(|| AppError::Tls(sp_httpapi::TlsError::Rustls("missing spki".to_owned())))?;

    let ver = der_tlv(0xa0, &der_integer_u64(2)); // v3
    let alg = der_ed25519_alg_id();
    let ca_name = der_cn_name("Soundpost local installation CA");
    let leaf_name = der_cn_name("Soundpost local installation");
    let validity = der_seq(&[
        &der_utc_time("200101000000Z"),
        &der_utc_time("491231235959Z"),
    ]);

    let ca_key_id = key_id_from_spki(ca_spki.as_ref());
    let leaf_key_id = key_id_from_spki(leaf_spki.as_ref());

    // 1. Local installation CA certificate (CA:TRUE, keyCertSign | cRLSign, SKI, AKI).
    let ca_bc = der_extension(&[0x55, 0x1d, 0x13], true, &der_seq(&[&der_bool(true)]));
    let ca_ku = der_extension(&[0x55, 0x1d, 0x0f], true, &der_bit_string(1, &[0x06]));
    let ca_ski = der_ski_extension(&ca_key_id);
    let ca_aki = der_aki_extension(&ca_key_id);
    let ca_exts = der_tlv(0xa3, &der_seq(&[&ca_bc, &ca_ku, &ca_ski, &ca_aki]));
    let ca_tbs = der_seq(&[
        &ver,
        &der_integer_u64(1),
        &alg,
        &ca_name,
        &validity,
        &ca_name,
        ca_spki.as_ref(),
        &ca_exts,
    ]);
    let ca_sig = ca_signer
        .sign(&ca_tbs)
        .map_err(|e| AppError::Tls(sp_httpapi::TlsError::Rustls(e.to_string())))?;
    let ca_cert_der = der_seq(&[&ca_tbs, &alg, &der_bit_string(0, &ca_sig)]);

    // 2. End-entity server certificate (CA:FALSE, digitalSignature, serverAuth, SKI, AKI, SANs)
    //    signed by local CA (compatible with both rustls-webpki and OpenSSL 3.5 VERIFY_X509_STRICT).
    let mut san_entries: Vec<Vec<u8>> = vec![
        der_tlv(0x82, b"localhost"),
        der_tlv(0x87, &[127, 0, 0, 1]),
        der_tlv(0x87, &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
    ];
    if let Some(host) = extract_host_from_listen(listen) {
        if let Ok(ip) = host.parse::<IpAddr>() {
            if !ip.is_unspecified() && !ip.is_loopback() {
                match ip {
                    IpAddr::V4(v4) => san_entries.push(der_tlv(0x87, &v4.octets())),
                    IpAddr::V6(v6) => san_entries.push(der_tlv(0x87, &v6.octets())),
                }
            }
        } else if !host.is_empty() && host != "localhost" && host != "0.0.0.0" && host != "::" {
            san_entries.push(der_tlv(0x82, host.as_bytes()));
        }
    }
    let san_refs: Vec<&[u8]> = san_entries.iter().map(Vec::as_slice).collect();
    let san_ext = der_extension(&[0x55, 0x1d, 0x11], false, &der_seq(&san_refs));

    let leaf_bc = der_extension(&[0x55, 0x1d, 0x13], true, &der_seq(&[]));
    let leaf_ku = der_extension(&[0x55, 0x1d, 0x0f], true, &der_bit_string(7, &[0x80]));
    let eku_oid = der_oid(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]);
    let leaf_eku = der_extension(&[0x55, 0x1d, 0x25], false, &der_seq(&[&eku_oid]));
    let leaf_ski = der_ski_extension(&leaf_key_id);
    let leaf_aki = der_aki_extension(&ca_key_id);
    let leaf_exts = der_tlv(
        0xa3,
        &der_seq(&[
            &leaf_bc, &leaf_ku, &leaf_eku, &leaf_ski, &leaf_aki, &san_ext,
        ]),
    );

    let mut leaf_serial = serial_bytes.to_vec();
    if leaf_serial.iter().all(|&b| b == 0) || leaf_serial == [1] {
        leaf_serial = vec![2];
    }
    let leaf_tbs = der_seq(&[
        &ver,
        &der_integer_bytes(&leaf_serial),
        &alg,
        &ca_name,
        &validity,
        &leaf_name,
        leaf_spki.as_ref(),
        &leaf_exts,
    ]);
    let leaf_sig = ca_signer
        .sign(&leaf_tbs)
        .map_err(|e| AppError::Tls(sp_httpapi::TlsError::Rustls(e.to_string())))?;
    let leaf_cert_der = der_seq(&[&leaf_tbs, &alg, &der_bit_string(0, &leaf_sig)]);

    let mut cert_pem = encode_pem("CERTIFICATE", &leaf_cert_der);
    cert_pem.extend_from_slice(&encode_pem("CERTIFICATE", &ca_cert_der));
    let key_pem = encode_pem("PRIVATE KEY", &leaf_pkcs8);
    Ok((cert_pem, key_pem))
}

/// Generated installation peer PKI bundle (CA PEM + per-node `(node_id, cert_pem, key_pem)`).
pub type PeerPkiBundle = (Vec<u8>, Vec<(u64, Vec<u8>, Vec<u8>)>);

/// Generates an Ed25519 installation CA certificate PEM and SPIFFE-bound peer leaf certificates
/// (`spiffe://soundpost.internal/inst/<installation>/role/<role>/node/<id>`) for distributed
/// cluster deployments and tests using pure-Rust ASN.1 DER + `rustls`/`ring`.
pub fn generate_ca_and_peer_certs_pem(
    installation: &str,
    nodes: &[(u64, sp_replica::net::PeerRole)],
) -> Result<PeerPkiBundle, AppError> {
    let rng = OsRng;
    let provider = default_provider();

    // 1. CA keypair & self-signed CA cert
    let ca_seed = rng.random_bytes::<32>();
    let ca_pkcs8 = pkcs8_ed25519(ca_seed);
    let ca_signing_key = provider
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            ca_pkcs8.clone(),
        )))
        .map_err(|e| AppError::Tls(sp_httpapi::TlsError::Rustls(e.to_string())))?;
    let ca_spki = ca_signing_key
        .public_key()
        .ok_or_else(|| AppError::Tls(sp_httpapi::TlsError::Rustls("missing ca spki".to_owned())))?;
    let ca_signer = ca_signing_key
        .choose_scheme(&[SignatureScheme::ED25519])
        .ok_or_else(|| {
            AppError::Tls(sp_httpapi::TlsError::Rustls("no ed25519 signer".to_owned()))
        })?;
    let ca_cn = format!("soundpost-ca-{installation}");
    let ca_name = der_cn_name(&ca_cn);
    let validity = der_seq(&[
        &der_utc_time("200101000000Z"),
        &der_utc_time("491231235959Z"),
    ]);
    let ver = der_tlv(0xa0, &der_integer_u64(2));
    let alg = der_ed25519_alg_id();

    let ca_key_id = key_id_from_spki(ca_spki.as_ref());
    let ca_bc = der_extension(&[0x55, 0x1d, 0x13], true, &der_seq(&[&der_bool(true)]));
    let ca_ku = der_extension(&[0x55, 0x1d, 0x0f], true, &der_bit_string(1, &[0x06]));
    let ca_ski = der_ski_extension(&ca_key_id);
    let ca_aki = der_aki_extension(&ca_key_id);
    let ca_exts = der_tlv(0xa3, &der_seq(&[&ca_bc, &ca_ku, &ca_ski, &ca_aki]));
    let ca_tbs = der_seq(&[
        &ver,
        &der_integer_u64(1),
        &alg,
        &ca_name,
        &validity,
        &ca_name,
        ca_spki.as_ref(),
        &ca_exts,
    ]);
    let ca_sig = ca_signer
        .sign(&ca_tbs)
        .map_err(|e| AppError::Tls(sp_httpapi::TlsError::Rustls(e.to_string())))?;
    let ca_cert_der = der_seq(&[&ca_tbs, &alg, &der_bit_string(0, &ca_sig)]);
    let ca_pem = encode_pem("CERTIFICATE", &ca_cert_der);

    // 2. Per-node leaf certificates signed by the installation CA
    let mut leaves = Vec::with_capacity(nodes.len());
    for (idx, &(node_id, role)) in nodes.iter().enumerate() {
        let leaf_seed = rng.random_bytes::<32>();
        let leaf_pkcs8 = pkcs8_ed25519(leaf_seed);
        let leaf_key = provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                leaf_pkcs8.clone(),
            )))
            .map_err(|e| AppError::Tls(sp_httpapi::TlsError::Rustls(e.to_string())))?;
        let leaf_spki = leaf_key.public_key().ok_or_else(|| {
            AppError::Tls(sp_httpapi::TlsError::Rustls("missing spki".to_owned()))
        })?;
        let leaf_key_id = key_id_from_spki(leaf_spki.as_ref());

        let uri = sp_replica::net::format_identity_uri(installation, role, node_id);
        let subject = der_cn_name(&format!("node-{node_id}"));
        let bc = der_extension(&[0x55, 0x1d, 0x13], true, &der_seq(&[]));
        let ku = der_extension(&[0x55, 0x1d, 0x0f], true, &der_bit_string(7, &[0x80]));
        let eku_s = der_oid(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]);
        let eku_c = der_oid(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]);
        let eku = der_extension(&[0x55, 0x1d, 0x25], false, &der_seq(&[&eku_s, &eku_c]));
        let ski = der_ski_extension(&leaf_key_id);
        let aki = der_aki_extension(&ca_key_id);
        let san_dns = der_tlv(0x82, b"localhost");
        let san_uri = der_tlv(0x86, uri.as_bytes());
        let san = der_extension(&[0x55, 0x1d, 0x11], false, &der_seq(&[&san_dns, &san_uri]));
        let leaf_exts = der_tlv(0xa3, &der_seq(&[&bc, &ku, &eku, &ski, &aki, &san]));

        let leaf_tbs = der_seq(&[
            &ver,
            &der_integer_u64((idx as u64) + 10),
            &alg,
            &ca_name,
            &validity,
            &subject,
            leaf_spki.as_ref(),
            &leaf_exts,
        ]);
        let leaf_sig = ca_signer
            .sign(&leaf_tbs)
            .map_err(|e| AppError::Tls(sp_httpapi::TlsError::Rustls(e.to_string())))?;
        let leaf_cert_der = der_seq(&[&leaf_tbs, &alg, &der_bit_string(0, &leaf_sig)]);
        leaves.push((
            node_id,
            encode_pem("CERTIFICATE", &leaf_cert_der),
            encode_pem("PRIVATE KEY", &leaf_pkcs8),
        ));
    }

    Ok((ca_pem, leaves))
}

fn extract_host_from_listen(listen: &str) -> Option<&str> {
    if let Some(rest) = listen.strip_prefix('[') {
        let (host, _) = rest.split_once(']')?;
        return Some(host);
    }
    let (host, _) = listen.rsplit_once(':')?;
    Some(host)
}

fn pkcs8_ed25519(seed: [u8; 32]) -> Vec<u8> {
    let ver = der_integer_u64(0);
    let alg = der_ed25519_alg_id();
    let inner_key = der_octet_string(&seed);
    let outer_key = der_octet_string(&inner_key);
    der_seq(&[&ver, &alg, &outer_key])
}

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len < 0x100 {
        vec![0x81, len as u8]
    } else if len < 0x1_0000 {
        vec![0x82, (len >> 8) as u8, len as u8]
    } else {
        vec![0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(body.len()));
    out.extend_from_slice(body);
    out
}

fn der_seq(items: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

fn der_set(items: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x31, &body)
}

fn der_bool(v: bool) -> Vec<u8> {
    der_tlv(0x01, &[if v { 0xff } else { 0x00 }])
}

fn der_integer_u64(v: u64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(7);
    let slice = &bytes[first_nz..];
    der_integer_bytes(slice)
}

fn der_integer_bytes(raw: &[u8]) -> Vec<u8> {
    let mut i = 0;
    while i + 1 < raw.len() && raw[i] == 0 {
        i += 1;
    }
    let slice = &raw[i..];
    let mut body = Vec::with_capacity(slice.len() + 1);
    if slice.is_empty() {
        body.push(0);
    } else {
        if slice[0] & 0x80 != 0 {
            body.push(0);
        }
        body.extend_from_slice(slice);
    }
    der_tlv(0x02, &body)
}

fn der_bit_string(unused_bits: u8, data: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + data.len());
    body.push(unused_bits);
    body.extend_from_slice(data);
    der_tlv(0x03, &body)
}

fn der_octet_string(data: &[u8]) -> Vec<u8> {
    der_tlv(0x04, data)
}

fn der_oid(encoded: &[u8]) -> Vec<u8> {
    der_tlv(0x06, encoded)
}

fn der_ed25519_alg_id() -> Vec<u8> {
    // OID 1.3.101.112 (id-Ed25519)
    der_seq(&[&der_oid(&[0x2b, 0x65, 0x70])])
}

fn der_utf8_string(s: &str) -> Vec<u8> {
    der_tlv(0x0c, s.as_bytes())
}

fn der_utc_time(s: &str) -> Vec<u8> {
    der_tlv(0x17, s.as_bytes())
}

fn der_cn_name(cn: &str) -> Vec<u8> {
    let cn_oid = der_oid(&[0x55, 0x04, 0x03]);
    let atv = der_seq(&[&cn_oid, &der_utf8_string(cn)]);
    let rdn = der_set(&[&atv]);
    der_seq(&[&rdn])
}

fn key_id_from_spki(spki_der: &[u8]) -> [u8; 20] {
    let digest = sp_model::sha256(spki_der);
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest[..20]);
    out
}

fn der_ski_extension(key_id: &[u8; 20]) -> Vec<u8> {
    // OID 2.5.29.14 (id-ce-subjectKeyIdentifier): OCTET STRING keyIdentifier
    der_extension(&[0x55, 0x1d, 0x0e], false, &der_octet_string(key_id))
}

fn der_aki_extension(issuer_key_id: &[u8; 20]) -> Vec<u8> {
    // OID 2.5.29.35 (id-ce-authorityKeyIdentifier): SEQUENCE { [0] IMPLICIT keyIdentifier }
    der_extension(
        &[0x55, 0x1d, 0x23],
        false,
        &der_seq(&[&der_tlv(0x80, issuer_key_id)]),
    )
}

fn der_extension(oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let oid_tlv = der_oid(oid);
    let oct = der_octet_string(value);
    if critical {
        let crit = der_bool(true);
        der_seq(&[&oid_tlv, &crit, &oct])
    } else {
        der_seq(&[&oid_tlv, &oct])
    }
}

pub fn encode_pem(label: &str, der: &[u8]) -> Vec<u8> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
    for chunk in der.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        b64.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        b64.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        b64.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        b64.push(if chunk.len() > 2 {
            TABLE[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    let mut pem = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).expect("ascii base64"));
        pem.push('\n');
    }
    pem.push_str(&format!("-----END {label}-----\n"));
    pem.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls_pki_types::CertificateDer;
    use rustls_pki_types::pem::PemObject;

    #[test]
    fn self_signed_cert_includes_ski_aki_bc_ku_eku_for_strict_x509() {
        let (cert_pem, _key_pem) =
            generate_self_signed_cert_pem("127.0.0.1:8443").expect("generate local cert");
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .expect("parse PEM chain");
        assert_eq!(certs.len(), 2, "expected [leaf, local_ca] PEM chain");

        let leaf_der = certs[0].as_ref();
        let ca_der = certs[1].as_ref();

        let ski_oid: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x0e];
        let aki_oid: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x23];
        let bc_oid: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x13];
        let ku_oid: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x0f];
        let eku_oid: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x25];

        for (label, der) in [("leaf", leaf_der), ("ca", ca_der)] {
            assert!(
                der.windows(ski_oid.len()).any(|w| w == ski_oid),
                "{label} missing SubjectKeyIdentifier (2.5.29.14)"
            );
            assert!(
                der.windows(aki_oid.len()).any(|w| w == aki_oid),
                "{label} missing AuthorityKeyIdentifier (2.5.29.35)"
            );
            assert!(
                der.windows(bc_oid.len()).any(|w| w == bc_oid),
                "{label} missing BasicConstraints (2.5.29.19)"
            );
            assert!(
                der.windows(ku_oid.len()).any(|w| w == ku_oid),
                "{label} missing KeyUsage (2.5.29.15)"
            );
        }
        assert!(
            leaf_der.windows(eku_oid.len()).any(|w| w == eku_oid),
            "leaf missing ExtKeyUsage (2.5.29.37)"
        );

        // Leaf AKI keyIdentifier must equal CA SKI keyIdentifier.
        let ca_ski_pos = ca_der
            .windows(ski_oid.len())
            .position(|w| w == ski_oid)
            .expect("ca ski");
        // SKI extension: OID (5) | OCTET STRING tag+len (04 16) | OCTET STRING tag+len (04 14) | 20-byte key_id
        let ca_key_id = &ca_der[ca_ski_pos + 5 + 4..ca_ski_pos + 5 + 4 + 20];
        let leaf_aki_pos = leaf_der
            .windows(aki_oid.len())
            .position(|w| w == aki_oid)
            .expect("leaf aki");
        // AKI extension: OID (5) | OCTET STRING tag+len (04 18) | SEQ tag+len (30 16) | [0] tag+len (80 14) | 20-byte key_id
        let leaf_aki_key_id = &leaf_der[leaf_aki_pos + 5 + 6..leaf_aki_pos + 5 + 6 + 20];
        assert_eq!(leaf_aki_key_id, ca_key_id, "leaf AKI must match CA SKI");
    }
}
