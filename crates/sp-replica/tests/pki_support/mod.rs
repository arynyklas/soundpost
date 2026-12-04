//! Deterministic, zero-`rand` Ed25519 X.509 v3 test PKI built directly on `ring` (Task 2.12).
//!
//! Generates self-signed installation CAs and leaf certificates with SPIFFE peer-identity SAN URIs
//! (`spiffe://soundpost.internal/inst/<inst>/role/<role>/node/<id>`) and `dNSName = localhost`,
//! plus deliberately invalid/expired/wrong-CA/wrong-role/ambiguous-SAN certs for negative tests.

#![allow(dead_code)]

use std::collections::BTreeSet;
use std::sync::{Arc, RwLock};

use ring::signature::{Ed25519KeyPair, KeyPair};
use sp_replica::net::{PeerRole, PeerTlsPolicy, TlsMaterial, format_identity_uri};

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else if len <= 0xffff {
        vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
    } else {
        vec![
            0x83,
            (len >> 16) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
        ]
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + body.len());
    out.push(tag);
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

fn der_integer_u64(val: u64) -> Vec<u8> {
    let bytes = val.to_be_bytes();
    let first = bytes.iter().position(|&b| b != 0).unwrap_or(7);
    let mut body = Vec::new();
    if bytes[first] & 0x80 != 0 {
        body.push(0x00);
    }
    body.extend_from_slice(&bytes[first..]);
    der_tlv(0x02, &body)
}

fn der_oid(encoded: &[u8]) -> Vec<u8> {
    der_tlv(0x06, encoded)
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

fn der_utf8_string(s: &str) -> Vec<u8> {
    der_tlv(0x0c, s.as_bytes())
}

fn der_utc_time(s: &str) -> Vec<u8> {
    der_tlv(0x17, s.as_bytes())
}

fn der_bool(v: bool) -> Vec<u8> {
    der_tlv(0x01, &[if v { 0xff } else { 0x00 }])
}

fn der_ed25519_alg_id() -> Vec<u8> {
    // OID 1.3.101.112 (id-Ed25519)
    let oid = der_oid(&[0x2b, 0x65, 0x70]);
    der_seq(&[&oid])
}

fn der_cn_name(cn: &str) -> Vec<u8> {
    // OID 2.5.4.3 (commonName)
    let oid = der_oid(&[0x55, 0x04, 0x03]);
    let val = der_utf8_string(cn);
    let atv = der_seq(&[&oid, &val]);
    let rdn = der_set(&[&atv]);
    der_seq(&[&rdn])
}

fn der_extension(oid_bytes: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let oid = der_oid(oid_bytes);
    let oct = der_octet_string(value);
    if critical {
        let crit = der_bool(true);
        der_seq(&[&oid, &crit, &oct])
    } else {
        der_seq(&[&oid, &oct])
    }
}

fn pkcs8_ed25519_from_seed(seed: [u8; 32]) -> (Vec<u8>, Ed25519KeyPair) {
    let ver = der_integer_u64(0);
    let alg = der_ed25519_alg_id();
    let inner_key = der_octet_string(&seed);
    let outer_key = der_octet_string(&inner_key);
    let pkcs8 = der_seq(&[&ver, &alg, &outer_key]);
    let kp = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&pkcs8).expect("valid pkcs8 ed25519");
    (pkcs8, kp)
}

fn seed_from_tag(tag: u64) -> [u8; 32] {
    let mut seed = [0u8; 32];
    let bytes = tag.to_le_bytes();
    for (i, slot) in seed.iter_mut().enumerate() {
        *slot = bytes[i % 8] ^ (i as u8).wrapping_mul(0x5d) ^ 0xa5;
    }
    seed
}

#[derive(Clone)]
pub struct TestCa {
    pub installation: String,
    pub ca_cn: String,
    pub ca_cert_der: Vec<u8>,
    ca_seed: [u8; 32],
}

impl TestCa {
    pub fn new(installation: &str, seed_tag: u64) -> TestCa {
        let ca_seed = seed_from_tag(seed_tag);
        let (_pkcs8, kp) = pkcs8_ed25519_from_seed(ca_seed);
        let ca_cn = format!("soundpost-ca-{installation}");
        let ca_cert_der = build_cert_der(
            1,
            &ca_cn,
            &ca_cn,
            "200101000000Z",
            "350101000000Z",
            kp.public_key().as_ref(),
            &kp,
            true,
            &[],
            &[],
        );
        TestCa {
            installation: installation.to_owned(),
            ca_cn,
            ca_cert_der,
            ca_seed,
        }
    }

    pub fn issue_peer(&self, node_id: u64, role: PeerRole, key_tag: u64) -> TlsMaterial {
        self.issue_custom(
            node_id,
            &self.installation,
            role,
            "200101000000Z",
            "350101000000Z",
            key_tag,
        )
    }

    pub fn issue_expired(&self, node_id: u64, role: PeerRole, key_tag: u64) -> TlsMaterial {
        self.issue_custom(
            node_id,
            &self.installation,
            role,
            "200101000000Z",
            "210101000000Z",
            key_tag,
        )
    }

    pub fn issue_custom(
        &self,
        node_id: u64,
        claimed_installation: &str,
        role: PeerRole,
        not_before: &str,
        not_after: &str,
        key_tag: u64,
    ) -> TlsMaterial {
        let uri = format_identity_uri(claimed_installation, role, node_id);
        self.issue_with_uris(
            &format!("node-{node_id}"),
            not_before,
            not_after,
            &[uri.as_str()],
            &["localhost"],
            key_tag,
        )
    }

    pub fn issue_with_uris(
        &self,
        subject_cn: &str,
        not_before: &str,
        not_after: &str,
        san_uris: &[&str],
        san_dns: &[&str],
        key_tag: u64,
    ) -> TlsMaterial {
        let (_ca_pkcs8, ca_kp) = pkcs8_ed25519_from_seed(self.ca_seed);
        let (node_key_der, node_kp) = pkcs8_ed25519_from_seed(seed_from_tag(key_tag));
        let serial = key_tag.wrapping_mul(17).saturating_add(100);
        let node_cert_der = build_cert_der(
            serial,
            &self.ca_cn,
            subject_cn,
            not_before,
            not_after,
            node_kp.public_key().as_ref(),
            &ca_kp,
            false,
            san_uris,
            san_dns,
        );
        TlsMaterial {
            ca_cert_der: self.ca_cert_der.clone(),
            node_cert_der,
            node_key_der,
        }
    }

    pub fn policy(
        &self,
        local_role: PeerRole,
        expected_remote_role: PeerRole,
        nodes: &[u64],
    ) -> PeerTlsPolicy {
        let allowed: BTreeSet<u64> = nodes.iter().copied().collect();
        PeerTlsPolicy {
            installation: self.installation.clone(),
            local_role,
            expected_remote_role,
            allowed_nodes: Arc::new(RwLock::new(allowed)),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_cert_der(
    serial: u64,
    issuer_cn: &str,
    subject_cn: &str,
    not_before: &str,
    not_after: &str,
    subject_pubkey: &[u8],
    issuer_key: &Ed25519KeyPair,
    is_ca: bool,
    san_uris: &[&str],
    san_dns: &[&str],
) -> Vec<u8> {
    // version [0] EXPLICIT INTEGER 2 (v3)
    let v3 = der_tlv(0xa0, &der_integer_u64(2));
    let serial_der = der_integer_u64(serial);
    let alg = der_ed25519_alg_id();
    let issuer = der_cn_name(issuer_cn);
    let nb = der_utc_time(not_before);
    let na = der_utc_time(not_after);
    let validity = der_seq(&[&nb, &na]);
    let subject = der_cn_name(subject_cn);
    let spki_pk = der_bit_string(0, subject_pubkey);
    let spki = der_seq(&[&alg, &spki_pk]);

    let mut exts: Vec<Vec<u8>> = Vec::new();
    // basicConstraints (2.5.29.19)
    let bc_val = if is_ca {
        let t = der_bool(true);
        der_seq(&[&t])
    } else {
        der_seq(&[])
    };
    exts.push(der_extension(&[0x55, 0x1d, 0x13], true, &bc_val));

    // keyUsage (2.5.29.15)
    let ku_val = if is_ca {
        // keyCertSign (bit 5) | cRLSign (bit 6) => 0x06 with 1 unused bit
        der_bit_string(1, &[0x06])
    } else {
        // digitalSignature (bit 0) => 0x80 with 7 unused bits
        der_bit_string(7, &[0x80])
    };
    exts.push(der_extension(&[0x55, 0x1d, 0x0f], true, &ku_val));

    if !is_ca {
        // extKeyUsage (2.5.29.37): serverAuth + clientAuth
        let server_auth = der_oid(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]);
        let client_auth = der_oid(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]);
        let eku_val = der_seq(&[&server_auth, &client_auth]);
        exts.push(der_extension(&[0x55, 0x1d, 0x25], false, &eku_val));

        // subjectAltName (2.5.29.17)
        if !san_uris.is_empty() || !san_dns.is_empty() {
            let mut entries: Vec<Vec<u8>> = Vec::new();
            for dns in san_dns {
                // [2] IMPLICIT IA5String
                entries.push(der_tlv(0x82, dns.as_bytes()));
            }
            for uri in san_uris {
                // [6] IMPLICIT IA5String
                entries.push(der_tlv(0x86, uri.as_bytes()));
            }
            let refs: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
            let san_val = der_seq(&refs);
            exts.push(der_extension(&[0x55, 0x1d, 0x11], false, &san_val));
        }
    }

    let ext_refs: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
    let ext_seq = der_seq(&ext_refs);
    let ext_wrapper = der_tlv(0xa3, &ext_seq);

    let tbs = der_seq(&[
        &v3,
        &serial_der,
        &alg,
        &issuer,
        &validity,
        &subject,
        &spki,
        &ext_wrapper,
    ]);
    let sig = issuer_key.sign(&tbs);
    let sig_bits = der_bit_string(0, sig.as_ref());
    der_seq(&[&tbs, &alg, &sig_bits])
}

/// Builds a syntactically signed X.509 v3 cert whose SAN extension contains `der_seq(&[raw_san_inner])`.
pub fn build_cert_with_raw_san(ca: &TestCa, raw_san_inner: &[u8], key_tag: u64) -> Vec<u8> {
    let (_ca_pkcs8, ca_kp) = pkcs8_ed25519_from_seed(ca.ca_seed);
    let (_node_key_der, node_kp) = pkcs8_ed25519_from_seed(seed_from_tag(key_tag));
    let v3 = der_tlv(0xa0, &der_integer_u64(2));
    let serial_der = der_integer_u64(key_tag + 500);
    let alg = der_ed25519_alg_id();
    let issuer = der_cn_name(&ca.ca_cn);
    let validity = der_seq(&[
        &der_utc_time("200101000000Z"),
        &der_utc_time("350101000000Z"),
    ]);
    let subject = der_cn_name("raw-san-test");
    let spki = der_seq(&[&alg, &der_bit_string(0, node_kp.public_key().as_ref())]);
    let san_seq = der_tlv(0x30, raw_san_inner);
    let san_ext = der_extension(&[0x55, 0x1d, 0x11], false, &san_seq);
    let ext_wrapper = der_tlv(0xa3, &der_seq(&[&san_ext]));
    let tbs = der_seq(&[
        &v3,
        &serial_der,
        &alg,
        &issuer,
        &validity,
        &subject,
        &spki,
        &ext_wrapper,
    ]);
    let sig = ca_kp.sign(&tbs);
    der_seq(&[&tbs, &alg, &der_bit_string(0, sig.as_ref())])
}

/// Builds an invalid X.509 v1 cert (omitted `[0]` version) that illegally carries `[3]` extensions.
pub fn build_v1_cert_with_extensions(ca: &TestCa, san_uri: &str, key_tag: u64) -> Vec<u8> {
    let (_ca_pkcs8, ca_kp) = pkcs8_ed25519_from_seed(ca.ca_seed);
    let (_node_key_der, node_kp) = pkcs8_ed25519_from_seed(seed_from_tag(key_tag));
    let serial_der = der_integer_u64(key_tag + 600);
    let alg = der_ed25519_alg_id();
    let issuer = der_cn_name(&ca.ca_cn);
    let validity = der_seq(&[
        &der_utc_time("200101000000Z"),
        &der_utc_time("350101000000Z"),
    ]);
    let subject = der_cn_name("v1-with-ext");
    let spki = der_seq(&[&alg, &der_bit_string(0, node_kp.public_key().as_ref())]);
    let san_val = der_seq(&[&der_tlv(0x86, san_uri.as_bytes())]);
    let san_ext = der_extension(&[0x55, 0x1d, 0x11], false, &san_val);
    let ext_wrapper = der_tlv(0xa3, &der_seq(&[&san_ext]));
    let tbs = der_seq(&[
        &serial_der,
        &alg,
        &issuer,
        &validity,
        &subject,
        &spki,
        &ext_wrapper,
    ]);
    let sig = ca_kp.sign(&tbs);
    der_seq(&[&tbs, &alg, &der_bit_string(0, sig.as_ref())])
}
