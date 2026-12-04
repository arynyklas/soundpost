// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! End-to-end differential tests for `sp-diffref` using two in-process loopback TLS 1.3 servers.

use std::sync::Arc;

use rustls::crypto::ring::default_provider;
use rustls::{ServerConfig, SignatureScheme};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use sp_diffref::{
    ClientError, CorpusCredentials, DiffClient, DiffReport, DiffRequest, DiffRunner, DiffTarget,
    Difference, DiscrepancyRule, NormalizeConfig, ORIGIN_PLACEHOLDER, Side,
    format_discrepancy_markdown, phase3_corpus, phase3_corpus_with_credentials,
    phase3_default_rulings,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

// ---------------------------------------------------------------------------
// Deterministic zero-extra-dependency Ed25519 X.509 v3 loopback test PKI
// ---------------------------------------------------------------------------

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
    let oid = der_oid(&[0x2b, 0x65, 0x70]);
    der_seq(&[&oid])
}

fn der_cn_name(cn: &str) -> Vec<u8> {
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

fn seed_from_tag(tag: u64) -> [u8; 32] {
    let mut seed = [0u8; 32];
    let bytes = tag.to_le_bytes();
    for (i, slot) in seed.iter_mut().enumerate() {
        *slot = bytes[i % 8] ^ (i as u8).wrapping_mul(0x5d) ^ 0xa5;
    }
    seed
}

fn pkcs8_ed25519(seed: [u8; 32]) -> Vec<u8> {
    let ver = der_integer_u64(0);
    let alg = der_ed25519_alg_id();
    let inner_key = der_octet_string(&seed);
    let outer_key = der_octet_string(&inner_key);
    der_seq(&[&ver, &alg, &outer_key])
}

fn load_ed25519_signing_key(pkcs8: &[u8]) -> Arc<dyn rustls::sign::SigningKey> {
    let provider = default_provider();
    provider
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            pkcs8.to_vec(),
        )))
        .expect("valid Ed25519 PKCS#8 key")
}

fn encode_pem_cert(der: &[u8]) -> Vec<u8> {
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
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).expect("ascii base64"));
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem.into_bytes()
}

struct TestPki {
    ca_pem: Vec<u8>,
    ca_der: Vec<u8>,
    ca_pkcs8: Vec<u8>,
    ca_cn: String,
}

impl TestPki {
    fn new(ca_cn: &str, seed_tag: u64) -> Self {
        let ca_pkcs8 = pkcs8_ed25519(seed_from_tag(seed_tag));
        let ca_key = load_ed25519_signing_key(&ca_pkcs8);
        let spki = ca_key.public_key().expect("ed25519 spki");

        let bc_val = der_seq(&[&der_bool(true)]);
        let bc_ext = der_extension(&[0x55, 0x1d, 0x13], true, &bc_val);
        let ku_val = der_bit_string(2, &[0x04]); // keyCertSign
        let ku_ext = der_extension(&[0x55, 0x1d, 0x0f], true, &ku_val);
        let exts = der_tlv(0xa3, &der_seq(&[&bc_ext, &ku_ext]));

        let ver = der_tlv(0xa0, &der_integer_u64(2));
        let serial = der_integer_u64(1);
        let alg = der_ed25519_alg_id();
        let name = der_cn_name(ca_cn);
        let validity = der_seq(&[
            &der_utc_time("200101000000Z"),
            &der_utc_time("491231235959Z"),
        ]);

        let tbs = der_seq(&[
            &ver,
            &serial,
            &alg,
            &name,
            &validity,
            &name,
            spki.as_ref(),
            &exts,
        ]);
        let signer = ca_key
            .choose_scheme(&[SignatureScheme::ED25519])
            .expect("ed25519 signer");
        let sig = signer.sign(&tbs).expect("sign ca cert");
        let ca_der = der_seq(&[&tbs, &alg, &der_bit_string(0, &sig)]);
        let ca_pem = encode_pem_cert(&ca_der);

        Self {
            ca_pem,
            ca_der,
            ca_pkcs8,
            ca_cn: ca_cn.to_owned(),
        }
    }

    fn issue_loopback_server(&self, serial_num: u64, key_tag: u64) -> (Vec<Vec<u8>>, Vec<u8>) {
        let ca_key = load_ed25519_signing_key(&self.ca_pkcs8);
        let leaf_pkcs8 = pkcs8_ed25519(seed_from_tag(key_tag));
        let leaf_key = load_ed25519_signing_key(&leaf_pkcs8);
        let spki = leaf_key.public_key().expect("leaf spki");

        let bc_val = der_seq(&[]);
        let bc_ext = der_extension(&[0x55, 0x1d, 0x13], true, &bc_val);
        let ku_val = der_bit_string(7, &[0x80]); // digitalSignature
        let ku_ext = der_extension(&[0x55, 0x1d, 0x0f], true, &ku_val);
        let eku_oid = der_oid(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]); // serverAuth
        let eku_ext = der_extension(&[0x55, 0x1d, 0x25], false, &der_seq(&[&eku_oid]));
        let san_dns = der_tlv(0x82, b"localhost");
        let san_ip = der_tlv(0x87, &[127, 0, 0, 1]);
        let san_ext = der_extension(&[0x55, 0x1d, 0x11], false, &der_seq(&[&san_dns, &san_ip]));
        let exts = der_tlv(0xa3, &der_seq(&[&bc_ext, &ku_ext, &eku_ext, &san_ext]));

        let ver = der_tlv(0xa0, &der_integer_u64(2));
        let serial = der_integer_u64(serial_num);
        let alg = der_ed25519_alg_id();
        let issuer = der_cn_name(&self.ca_cn);
        let subject = der_cn_name("localhost");
        let validity = der_seq(&[
            &der_utc_time("200101000000Z"),
            &der_utc_time("491231235959Z"),
        ]);

        let tbs = der_seq(&[
            &ver,
            &serial,
            &alg,
            &issuer,
            &validity,
            &subject,
            spki.as_ref(),
            &exts,
        ]);
        let signer = ca_key
            .choose_scheme(&[SignatureScheme::ED25519])
            .expect("ca signer");
        let sig = signer.sign(&tbs).expect("sign leaf cert");
        let leaf_der = der_seq(&[&tbs, &alg, &der_bit_string(0, &sig)]);

        (vec![leaf_der, self.ca_der.clone()], leaf_pkcs8)
    }
}

// ---------------------------------------------------------------------------
// Minimal in-process loopback TLS 1.3 HTTP/1.1 test server
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct CapturedRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl CapturedRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Clone, Debug)]
struct MockReply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl MockReply {
    fn json(status: u16, req_id: &str, date: &str, body: Vec<u8>) -> Self {
        Self {
            status,
            headers: vec![
                ("X-Request-ID".to_owned(), req_id.to_owned()),
                ("Date".to_owned(), date.to_owned()),
                ("Content-Type".to_owned(), "application/json".to_owned()),
                ("Cache-Control".to_owned(), "no-store".to_owned()),
                ("X-Content-Type-Options".to_owned(), "nosniff".to_owned()),
                (
                    "Content-Security-Policy".to_owned(),
                    "default-src 'none'; frame-ancestors 'none'".to_owned(),
                ),
                (
                    "Strict-Transport-Security".to_owned(),
                    "max-age=31536000".to_owned(),
                ),
            ],
            body,
        }
    }

    fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    fn replace_header(mut self, name: &str, value: &str) -> Self {
        if let Some(entry) = self
            .headers
            .iter_mut()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
        {
            entry.1 = value.to_owned();
        } else {
            self.headers.push((name.to_owned(), value.to_owned()));
        }
        self
    }

    fn remove_header(mut self, name: &str) -> Self {
        self.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        self
    }
}

struct LoopbackTlsServer {
    port: u16,
    task: JoinHandle<()>,
}

impl LoopbackTlsServer {
    async fn start<F>(pki: &TestPki, serial: u64, key_tag: u64, handler: F) -> Self
    where
        F: Fn(&CapturedRequest) -> MockReply + Send + Sync + 'static,
    {
        let (cert_chain_raw, key_der) = pki.issue_loopback_server(serial, key_tag);
        let certs: Vec<CertificateDer<'static>> = cert_chain_raw
            .into_iter()
            .map(CertificateDer::from)
            .collect();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));

        let server_cfg = ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls 1.3 server config")
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("server cert");

        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();
        let handler = Arc::new(handler);

        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let Some(req) = read_http1_request(&mut tls).await else {
                        return;
                    };
                    let reply = handler(&req);
                    let _ = write_http1_reply(&mut tls, &reply).await;
                    let _ = tls.shutdown().await;
                });
            }
        });

        Self { port, task }
    }

    fn target(&self, label: &str, ca_pem: &[u8]) -> DiffTarget {
        DiffTarget::new(label, "127.0.0.1", self.port, ca_pem.to_vec())
    }
}

impl Drop for LoopbackTlsServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn read_http1_request<S: AsyncReadExt + Unpin>(stream: &mut S) -> Option<CapturedRequest> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 8192];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_crlf_crlf(&buf) {
            header_end = pos;
            break;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
    }

    let head = std::str::from_utf8(&buf[..header_end]).ok()?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();

    let mut headers = Vec::new();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let name = k.trim().to_owned();
            let val = v.trim().to_owned();
            if name.eq_ignore_ascii_case("content-length") {
                content_length = val.parse::<usize>().unwrap_or(0);
            }
            headers.push((name, val));
        }
    }

    let body_start = header_end + 4;
    let mut body = buf[body_start..].to_vec();
    while body.len() < content_length {
        let remaining = content_length - body.len();
        let to_read = remaining.min(tmp.len());
        let n = stream.read(&mut tmp[..to_read]).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_length);

    Some(CapturedRequest {
        method,
        path,
        headers,
        body,
    })
}

async fn write_http1_reply<S: AsyncWriteExt + Unpin>(
    stream: &mut S,
    reply: &MockReply,
) -> std::io::Result<()> {
    let reason = match reply.status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Status",
    };
    let mut head = format!("HTTP/1.1 {} {}\r\n", reply.status, reason);
    for (k, v) in &reply.headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        reply.body.len()
    ));
    stream.write_all(head.as_bytes()).await?;
    if !reply.body.is_empty() {
        stream.write_all(&reply.body).await?;
    }
    stream.flush().await
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

// ---------------------------------------------------------------------------
// Tests (tagged with `// ready-obligation: O109-2`)
// ---------------------------------------------------------------------------

// obligation: O109-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn identical_contract_with_ephemeral_ids_timestamps_and_retry_after_passes() {
    let pki = TestPki::new("Soundpost Diffref CA 1", 101);

    let go_srv = LoopbackTlsServer::start(&pki, 10, 102, |req| match req.path.as_str() {
        "/api/v1/session" => {
            // Go json.Encoder emits trailing newline and different ephemeral IDs/timestamps.
            let body = format!(
                "{}\n",
                json!({
                    "id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "session_id": "11111111111111111111111111111111",
                    "token_id": "22222222222222222222222222222222",
                    "audit_id": "33333333333333333333333333333333",
                    "operation_id": "44444444444444444444444444444444",
                    "batch_id": "55555555555555555555555555555555",
                    "request_id": "66666666666666666666666666666666",
                    "created_at": "2026-12-04T14:20:00Z",
                    "expires_at": "2026-12-04T15:20:00Z",
                    "dedup_until": "2026-12-11T14:20:00Z",
                    "retain_until_ns": "1765462800000000000",
                    "dedup_until_ns": "1765462800123456789",
                    "roles": ["org.reader", "org.admin"],
                    "ok": true
                })
            );
            MockReply::json(
                200,
                "66666666666666666666666666666666",
                "Fri, 04 Dec 2026 14:20:00 GMT",
                body.into_bytes(),
            )
        }
        "/ingest/v1/batches" => {
            let body = json!({
                "code": "unavailable",
                "retryable": true,
                "detail": "overloaded",
                "request_id": "77777777777777777777777777777777"
            })
            .to_string();
            MockReply::json(
                503,
                "77777777777777777777777777777777",
                "Fri, 04 Dec 2026 14:20:01 GMT",
                body.into_bytes(),
            )
            .with_header("Retry-After", "1")
        }
        _ => MockReply::json(
            404,
            "88888888888888888888888888888888",
            "Fri, 04 Dec 2026 14:20:02 GMT",
            b"{}".to_vec(),
        ),
    })
    .await;

    let rust_srv = LoopbackTlsServer::start(&pki, 11, 103, |req| match req.path.as_str() {
        "/api/v1/session" => {
            // Different valid 32-hex IDs, fractional-second ISO-8601 timestamps, different Date,
            // different JSON key order, no trailing newline.
            let body = json!({
                "ok": true,
                "roles": ["org.reader", "org.admin"],
                "dedup_until_ns": "1765462809999999999",
                "retain_until_ns": "1765462809000000000",
                "dedup_until": "2026-12-11T14:20:05.123456Z",
                "expires_at": "2026-12-04T15:20:05.987Z",
                "created_at": "2026-12-04T14:20:05+00:00",
                "request_id": "abcdef0123456789abcdef0123456789",
                "batch_id": "fedcba9876543210fedcba9876543210",
                "operation_id": "0123456789abcdef0123456789abcdef",
                "audit_id": "99999999999999999999999999999999",
                "token_id": "88888888888888888888888888888888",
                "session_id": "cccccccccccccccccccccccccccccccc",
                "id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            })
            .to_string();
            MockReply::json(
                200,
                "abcdef0123456789abcdef0123456789",
                "Fri, 04 Dec 2026 14:20:05 GMT",
                body.into_bytes(),
            )
        }
        "/ingest/v1/batches" => {
            let body = json!({
                "code": "unavailable",
                "retryable": true,
                "detail": "overloaded",
                "request_id": "deadbeefdeadbeefdeadbeefdeadbeef"
            })
            .to_string();
            MockReply::json(
                503,
                "deadbeefdeadbeefdeadbeefdeadbeef",
                "Fri, 04 Dec 2026 14:20:06 GMT",
                body.into_bytes(),
            )
            .with_header("Retry-After", "3")
        }
        _ => MockReply::json(
            404,
            "ffffffffffffffffffffffffffffffff",
            "Fri, 04 Dec 2026 14:20:07 GMT",
            b"{}".to_vec(),
        ),
    })
    .await;

    let corpus = vec![
        DiffRequest::new("session_ephemeral_fields", "GET", "/api/v1/session"),
        DiffRequest::new(
            "ingest_overloaded_retry_after",
            "POST",
            "/ingest/v1/batches",
        ),
    ];

    let report = DiffRunner::run(
        &go_srv.target("go", &pki.ca_pem),
        &rust_srv.target("rust", &pki.ca_pem),
        &corpus,
        &[],
    )
    .await;

    assert!(report.is_clean(), "expected clean report, got: {report:#?}");
    assert_eq!(report.total_cases, 2);
    assert_eq!(report.identical_cases, 2);
    assert_eq!(report.ruled_differences, 0);
    assert_eq!(report.unruled_differences, 0);
    assert_eq!(report.contract_violations, 0);
    assert_eq!(report.error_cases, 0);
    assert!(format_discrepancy_markdown(&report, &[]).is_empty());
}

// obligation: O109-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unruled_contract_differences_are_never_hidden() {
    let pki = TestPki::new("Soundpost Diffref CA 2", 201);

    let go_srv = LoopbackTlsServer::start(&pki, 20, 202, |req| {
        let rid = "11111111111111111111111111111111";
        let date = "Fri, 04 Dec 2026 14:25:00 GMT";
        match req.path.as_str() {
            "/case/status" => MockReply::json(
                401,
                rid,
                date,
                json!({"code": "unauthenticated", "retryable": false, "detail": "unauthenticated", "request_id": rid})
                    .to_string()
                    .into_bytes(),
            ),
            "/case/fault-fields" => MockReply::json(
                422,
                rid,
                date,
                json!({"code": "invalid", "retryable": false, "detail": "duplicate_key", "request_id": rid})
                    .to_string()
                    .into_bytes(),
            ),
            "/case/security-headers" => MockReply::json(200, rid, date, b"{\"ok\":true}".to_vec()),
            "/case/cors-headers" => MockReply::json(204, rid, date, Vec::new())
                .with_header("Access-Control-Allow-Origin", "https://app.example.invalid")
                .with_header("Access-Control-Allow-Methods", "POST"),
            "/case/missing-key" => MockReply::json(
                200,
                rid,
                date,
                json!({"version": 1, "required_flag": true}).to_string().into_bytes(),
            ),
            "/case/array-order" => MockReply::json(
                200,
                rid,
                date,
                json!({"items": ["first", "second"]}).to_string().into_bytes(),
            ),
            _ => MockReply::json(404, rid, date, b"{}".to_vec()),
        }
    })
    .await;

    let rust_srv = LoopbackTlsServer::start(&pki, 21, 203, |req| {
        let rid = "22222222222222222222222222222222";
        let date = "Fri, 04 Dec 2026 14:25:01 GMT";
        match req.path.as_str() {
            "/case/status" => MockReply::json(
                403, // status mismatch!
                rid,
                date,
                json!({"code": "unauthenticated", "retryable": false, "detail": "unauthenticated", "request_id": rid})
                    .to_string()
                    .into_bytes(),
            ),
            "/case/fault-fields" => MockReply::json(
                422,
                rid,
                date,
                json!({"code": "conflict", "retryable": true, "detail": "json", "request_id": rid})
                    .to_string()
                    .into_bytes(),
            ),
            "/case/security-headers" => MockReply::json(200, rid, date, b"{\"ok\":true}".to_vec())
                .remove_header("X-Content-Type-Options")
                .replace_header("Content-Security-Policy", "default-src *")
                .remove_header("Strict-Transport-Security"),
            "/case/cors-headers" => MockReply::json(204, rid, date, Vec::new())
                .with_header("Access-Control-Allow-Origin", "*")
                .with_header("Access-Control-Allow-Methods", "POST"),
            "/case/missing-key" => MockReply::json(
                200,
                rid,
                date,
                json!({"version": 1}).to_string().into_bytes(), // required_flag absent!
            ),
            "/case/array-order" => MockReply::json(
                200,
                rid,
                date,
                json!({"items": ["second", "first"]}).to_string().into_bytes(),
            ),
            _ => MockReply::json(404, rid, date, b"{}".to_vec()),
        }
    })
    .await;

    let corpus = vec![
        DiffRequest::new("status_diff", "GET", "/case/status"),
        DiffRequest::new("fault_fields_diff", "POST", "/case/fault-fields"),
        DiffRequest::new("security_headers_diff", "GET", "/case/security-headers"),
        DiffRequest::new("cors_headers_diff", "OPTIONS", "/case/cors-headers"),
        DiffRequest::new("missing_key_diff", "GET", "/case/missing-key"),
        DiffRequest::new("array_order_diff", "GET", "/case/array-order"),
    ];

    let report = DiffRunner::run(
        &go_srv.target("go", &pki.ca_pem),
        &rust_srv.target("rust", &pki.ca_pem),
        &corpus,
        &[],
    )
    .await;

    assert!(!report.is_clean());
    assert_eq!(report.contract_violations, 0);
    assert_eq!(report.unruled_cases, 6);
    assert_eq!(report.ruled_differences, 0);

    let fields_of = |case_name: &str| -> Vec<String> {
        report
            .cases
            .iter()
            .find(|c| c.name == case_name)
            .expect("case present")
            .differences
            .iter()
            .map(|d| {
                assert!(d.is_unruled(), "expected Unruled diff, got {d:?}");
                d.field().to_owned()
            })
            .collect()
    };

    assert_eq!(fields_of("status_diff"), vec!["status"]);
    let fault_fields = fields_of("fault_fields_diff");
    assert!(fault_fields.contains(&"body.code".to_owned()));
    assert!(fault_fields.contains(&"body.retryable".to_owned()));
    assert!(fault_fields.contains(&"body.detail".to_owned()));

    let sec_fields = fields_of("security_headers_diff");
    assert!(sec_fields.contains(&"header:x-content-type-options".to_owned()));
    assert!(sec_fields.contains(&"header:content-security-policy".to_owned()));
    assert!(sec_fields.contains(&"header:strict-transport-security".to_owned()));

    assert_eq!(
        fields_of("cors_headers_diff"),
        vec!["header:access-control-allow-origin"]
    );
    assert_eq!(fields_of("missing_key_diff"), vec!["body.required_flag"]);
    assert_eq!(
        fields_of("array_order_diff"),
        vec!["body.items[0]", "body.items[1]"]
    );

    let md = format_discrepancy_markdown(&report, &[]);
    assert!(md.contains("| UNRULED |"));
    assert!(md.contains("body.required_flag"));
}

// obligation: O109-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ruled_differences_are_classified_and_rendered() {
    let pki = TestPki::new("Soundpost Diffref CA 3", 301);

    let go_srv = LoopbackTlsServer::start(&pki, 30, 302, |req| {
        let rid = "33333333333333333333333333333333";
        let date = "Fri, 04 Dec 2026 14:30:00 GMT";
        match req.path.as_str() {
            "/readyz" => MockReply::json(
                503,
                rid,
                date,
                json!({"ready": false, "reason": "disk_full"}).to_string().into_bytes(),
            )
            .with_header("Retry-After", "1"),
            "/readyz-ok-leak" => MockReply::json(
                200,
                rid,
                date,
                json!({"ready": true, "version": "1.0.1", "applied_cursor": "1"})
                    .to_string()
                    .into_bytes(),
            ),
            "/fault/corrupt" => MockReply::json(
                503,
                rid,
                date,
                json!({"code": "corrupt", "retryable": true, "detail": "corrupt", "request_id": rid})
                    .to_string()
                    .into_bytes(),
            )
            .with_header("Retry-After", "2"),
            "/fault/timeout" => MockReply::json(
                503,
                rid,
                date,
                json!({"code": "timeout", "retryable": true, "detail": "timeout", "request_id": rid})
                    .to_string()
                    .into_bytes(),
            )
            .with_header("Retry-After", "1"),
            "/fault/cancelled" => MockReply::json(
                503,
                rid,
                date,
                json!({"code": "cancelled", "retryable": true, "detail": "cancelled", "request_id": rid})
                    .to_string()
                    .into_bytes(),
            )
            .with_header("Retry-After", "1"),
            "/ingest/v1/batches" => MockReply::json(
                401,
                rid,
                date,
                json!({"code": "unauthenticated", "retryable": false, "detail": "unauthenticated", "request_id": rid})
                    .to_string()
                    .into_bytes(),
            ),
            "/fault/unavailable" => MockReply::json(
                503,
                rid,
                date,
                json!({"code": "unavailable", "retryable": true, "detail": "no_leader", "request_id": rid})
                    .to_string()
                    .into_bytes(),
            )
            .with_header("Retry-After", "2"),
            _ => MockReply::json(404, rid, date, b"{}".to_vec()),
        }
    })
    .await;

    let rust_srv = LoopbackTlsServer::start(&pki, 31, 303, |req| {
        let rid = "44444444444444444444444444444444";
        let date = "Fri, 04 Dec 2026 14:30:01 GMT";
        match req.path.as_str() {
            "/readyz" => MockReply::json(
                503,
                rid,
                date,
                json!({
                    "ready": false,
                    "reason": "disk_full",
                    "latched_domains": ["control", "group-00"]
                })
                .to_string()
                .into_bytes(),
            )
            .with_header("Retry-After", "3"),
            "/readyz-ok-leak" => MockReply::json(
                200,
                rid,
                date,
                json!({
                    "ready": true,
                    "version": "1.0.1",
                    "applied_cursor": "1",
                    "latched_domains": []
                })
                .to_string()
                .into_bytes(),
            ),
            "/fault/corrupt" => MockReply::json(
                500,
                rid,
                date,
                json!({"code": "corrupt", "retryable": false, "detail": "corrupt", "request_id": rid})
                    .to_string()
                    .into_bytes(),
            ),
            "/fault/timeout" => MockReply::json(
                504,
                rid,
                date,
                json!({"code": "timeout", "retryable": false, "detail": "timeout", "request_id": rid})
                    .to_string()
                    .into_bytes(),
            ),
            "/fault/cancelled" => MockReply::json(
                499,
                rid,
                date,
                json!({"code": "cancelled", "retryable": false, "detail": "cancelled", "request_id": rid})
                    .to_string()
                    .into_bytes(),
            ),
            "/ingest/v1/batches" => MockReply::json(
                403,
                rid,
                date,
                json!({"code": "forbidden", "retryable": false, "detail": "forbidden", "request_id": rid})
                    .to_string()
                    .into_bytes(),
            ),
            "/fault/unavailable" => MockReply::json(
                500, // accidental regression on unavailable (NOT corrupt!)
                rid,
                date,
                json!({"code": "unavailable", "retryable": false, "detail": "no_leader", "request_id": rid})
                    .to_string()
                    .into_bytes(),
            ),
            _ => MockReply::json(404, rid, date, b"{}".to_vec()),
        }
    })
    .await;

    let rulings: Vec<DiscrepancyRule> = phase3_default_rulings();

    // 1. R-46 (`/readyz` 503 `latched_domains`), R-44 (`corrupt`, `timeout`, `cancelled`),
    //    and R-47 (`/ingest/v1/*` 401/unauthenticated -> 403/forbidden).
    let ruled_corpus = vec![
        DiffRequest::new("readyz_unready", "GET", "/readyz"),
        DiffRequest::new("corrupt_fault", "POST", "/fault/corrupt"),
        DiffRequest::new("timeout_fault", "POST", "/fault/timeout"),
        DiffRequest::new("cancelled_fault", "POST", "/fault/cancelled"),
        DiffRequest::new("ingest_auth_denied", "POST", "/ingest/v1/batches"),
    ];
    let report = DiffRunner::run(
        &go_srv.target("go", &pki.ca_pem),
        &rust_srv.target("rust", &pki.ca_pem),
        &ruled_corpus,
        &rulings,
    )
    .await;

    assert!(report.is_clean(), "all diffs should be ruled: {report:#?}");
    assert_eq!(report.unruled_differences, 0);
    // 1 diff for R-46 + 3 diffs each for R-44 (corrupt, timeout, cancelled) + 3 diffs for R-47.
    assert_eq!(report.ruled_differences, 13);
    assert_eq!(report.ruled_only_cases, 5);

    // Ensure ruled differences are preserved explicitly in the report, never dropped.
    let readyz_case = &report.cases[0];
    assert_eq!(readyz_case.differences.len(), 1);
    match &readyz_case.differences[0] {
        Difference::Ruled {
            ruling_id,
            field,
            go_val,
            rust_val,
            ..
        } => {
            assert_eq!(ruling_id, "R-46");
            assert_eq!(field, "body.latched_domains");
            assert_eq!(go_val, "<absent>");
            assert_eq!(rust_val, "[\"control\",\"group-00\"]");
        }
        other => panic!("expected R-46 Ruled diff, got {other:?}"),
    }

    // Verify JSON report round-trips cleanly.
    let json_str = report.to_json_pretty().expect("serialize report");
    let decoded: DiffReport = serde_json::from_str(&json_str).expect("deserialize report");
    assert_eq!(decoded, report);

    // Verify Markdown rows match `docs/obligations/discrepancies.md` 6-column format.
    let md = format_discrepancy_markdown(&report, &rulings);
    let rows: Vec<&str> = md.lines().collect();
    assert_eq!(rows.len(), 13);
    for row in &rows {
        assert!(
            row.starts_with("| ") && row.ends_with(" |"),
            "bad row: {row}"
        );
        assert_eq!(row.matches(" | ").count(), 5, "expected 6 columns: {row}");
    }
    assert!(md.contains("| X-http-readyz-1 |"));
    assert!(md.contains("| controller ruling R-46 | D7.1-15 |"));
    assert!(md.contains("| controller ruling R-44 | P-replay-8 |"));
    assert!(md.contains("| controller ruling R-47 | O109-2 |"));

    // Verify Markdown fallback when allowlist is empty still emits valid `ruling:R-*` / `controller ruling R-*`.
    let md_fallback = format_discrepancy_markdown(&report, &[]);
    assert!(md_fallback.contains("| ruling:R-46 | controller ruling R-46 |"));
    assert!(!md_fallback.contains("ruling:see-note"));

    // 2. Negative guards:
    //    - R-44 for `corrupt`/`timeout`/`cancelled` MUST NOT excuse an `unavailable` regression!
    //    - R-46 for 503 `/readyz` MUST NOT excuse a `latched_domains` leak on a 200 OK `/readyz`!
    let guard_corpus = vec![
        DiffRequest::new("unavailable_regression", "POST", "/fault/unavailable"),
        DiffRequest::new("readyz_ok_leak", "GET", "/readyz-ok-leak"),
    ];
    let guard_report = DiffRunner::run(
        &go_srv.target("go", &pki.ca_pem),
        &rust_srv.target("rust", &pki.ca_pem),
        &guard_corpus,
        &rulings,
    )
    .await;
    assert!(!guard_report.is_clean());
    assert_eq!(guard_report.ruled_differences, 0);
    assert_eq!(guard_report.unruled_differences, 4);
    assert_eq!(
        guard_report.cases[1].differences[0].field(),
        "body.latched_domains"
    );
    assert!(guard_report.cases[1].differences[0].is_unruled());
}

// obligation: O109-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contract_violations_are_caught_for_invalid_retry_after_ids_and_timestamps() {
    let pki = TestPki::new("Soundpost Diffref CA 4", 401);

    let go_srv = LoopbackTlsServer::start(&pki, 40, 402, |req| {
        let valid_id = "55555555555555555555555555555555";
        let date = "Fri, 04 Dec 2026 14:35:00 GMT";
        match req.path.as_str() {
            "/bad/retry-zero" => MockReply::json(
                503,
                valid_id,
                date,
                json!({"code": "unavailable", "retryable": true, "request_id": valid_id})
                    .to_string()
                    .into_bytes(),
            )
            .with_header("Retry-After", "0"),
            "/bad/retry-ten" => MockReply::json(
                503,
                valid_id,
                date,
                json!({"code": "unavailable", "retryable": true, "request_id": valid_id})
                    .to_string()
                    .into_bytes(),
            )
            .with_header("Retry-After", "10"),
            "/bad/req-id-header" => MockReply::json(
                200,
                "not-a-32-hex-id",
                date,
                json!({"ok": true}).to_string().into_bytes(),
            ),
            "/bad/req-id-body" => MockReply::json(
                200,
                valid_id,
                date,
                json!({
                    "request_id": "00000000000000000000000000000000",
                    "session_id": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "created_at": "not-an-iso-timestamp",
                    "retain_until_ns": 1765462800000000000u64
                })
                .to_string()
                .into_bytes(),
            ),
            _ => MockReply::json(404, valid_id, date, b"{}".to_vec()),
        }
    })
    .await;

    // Even when BOTH servers return the exact same invalid values, contract violations must fire!
    let rust_srv = LoopbackTlsServer::start(&pki, 41, 403, |req| {
        let valid_id = "66666666666666666666666666666666";
        let date = "Fri, 04 Dec 2026 14:35:01 GMT";
        match req.path.as_str() {
            "/bad/retry-zero" => MockReply::json(
                503,
                valid_id,
                date,
                json!({"code": "unavailable", "retryable": true, "request_id": valid_id})
                    .to_string()
                    .into_bytes(),
            )
            .with_header("Retry-After", "0"),
            "/bad/retry-ten" => MockReply::json(
                503,
                valid_id,
                date,
                json!({"code": "unavailable", "retryable": true, "request_id": valid_id})
                    .to_string()
                    .into_bytes(),
            )
            .with_header("Retry-After", "2"), // valid on Rust, invalid ("10") on Go
            "/bad/req-id-header" => MockReply::json(
                200,
                valid_id,
                date,
                json!({"ok": true}).to_string().into_bytes(),
            ),
            "/bad/req-id-body" => MockReply::json(
                200,
                valid_id,
                date,
                json!({
                    "request_id": valid_id,
                    "session_id": valid_id,
                    "created_at": "2026-12-04T14:35:01Z",
                    "retain_until_ns": "0123456" // invalid leading zero!
                })
                .to_string()
                .into_bytes(),
            ),
            _ => MockReply::json(404, valid_id, date, b"{}".to_vec()),
        }
    })
    .await;

    let corpus = vec![
        DiffRequest::new("retry_after_zero", "POST", "/bad/retry-zero"),
        DiffRequest::new("retry_after_ten", "POST", "/bad/retry-ten"),
        DiffRequest::new("non_hex_x_request_id", "GET", "/bad/req-id-header"),
        DiffRequest::new("invalid_body_fields", "GET", "/bad/req-id-body"),
    ];

    let report = DiffRunner::run(
        &go_srv.target("go", &pki.ca_pem),
        &rust_srv.target("rust", &pki.ca_pem),
        &corpus,
        &[],
    )
    .await;

    assert!(!report.is_clean());
    assert_eq!(report.violation_cases, 4);

    // Case 1: Retry-After: 0 violates on BOTH sides even though both sent "0".
    let c0 = &report.cases[0];
    assert_eq!(c0.violations.len(), 2);
    assert!(
        c0.violations
            .iter()
            .any(|v| v.side == Side::Go && v.violation.field == "header:retry-after")
    );
    assert!(
        c0.violations
            .iter()
            .any(|v| v.side == Side::Rust && v.violation.field == "header:retry-after")
    );

    // Case 2: Retry-After: 10 violates on Go and also produces an Unruled diff against Rust's <RETRY_AFTER_1_3>.
    let c1 = &report.cases[1];
    assert_eq!(c1.violations.len(), 1);
    assert_eq!(c1.violations[0].side, Side::Go);
    assert_eq!(c1.violations[0].violation.raw_value, "10");
    assert_eq!(c1.unruled_count(), 1);

    // Case 3: non-32-hex X-Request-ID header caught on Go.
    let c2 = &report.cases[2];
    assert_eq!(c2.violations.len(), 1);
    assert_eq!(c2.violations[0].violation.field, "header:x-request-id");

    // Case 4: all-zero request_id, uppercase session_id, invalid created_at, numeric retain_until_ns on Go,
    // plus leading-zero retain_until_ns on Rust.
    let c3 = &report.cases[3];
    assert_eq!(c3.violations.len(), 5);
    let fields: Vec<(Side, &str)> = c3
        .violations
        .iter()
        .map(|v| (v.side, v.violation.field.as_str()))
        .collect();
    assert!(fields.contains(&(Side::Go, "body.request_id")));
    assert!(fields.contains(&(Side::Go, "body.session_id")));
    assert!(fields.contains(&(Side::Go, "body.created_at")));
    assert!(fields.contains(&(Side::Go, "body.retain_until_ns")));
    assert!(fields.contains(&(Side::Rust, "body.retain_until_ns")));

    let md = format_discrepancy_markdown(&report, &[]);
    assert!(md.contains("| CONTRACT VIOLATION |"));
}

// obligation: O109-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_ca_verification_is_enforced_and_phase3_corpus_executes_end_to_end() {
    let pki = TestPki::new("Soundpost Diffref CA 5", 501);
    let untrusted_pki = TestPki::new("Untrusted Other CA", 599);

    // 1. Plain HTTP URL is refused; empty CA PEM is refused.
    assert!(matches!(
        DiffTarget::from_url("bad", "http://127.0.0.1:8443", pki.ca_pem.clone()),
        Err(ClientError::InvalidTarget(_))
    ));
    assert!(matches!(
        DiffClient::new(DiffTarget::new("bad", "127.0.0.1", 8443, Vec::new())),
        Err(ClientError::InvalidCaPem(_))
    ));

    // Shared mock simulating Phase 3 route contracts across both servers.
    let make_handler = |req_id: &'static str, date: &'static str| {
        move |req: &CapturedRequest| -> MockReply {
            let host = req.header("host").unwrap_or("");
            let expected_origin = format!("https://{host}");
            let same_origin = req.header("origin") == Some(expected_origin.as_str());

            let fault = |status: u16, code: &str, detail: &str| {
                MockReply::json(
                    status,
                    req_id,
                    date,
                    json!({
                        "code": code,
                        "retryable": false,
                        "detail": detail,
                        "request_id": req_id
                    })
                    .to_string()
                    .into_bytes(),
                )
            };

            match (req.method.as_str(), req.path.as_str()) {
                ("GET", "/readyz") => MockReply::json(
                    200,
                    req_id,
                    date,
                    json!({"ready": true, "version": "1.0.1", "applied_cursor": "1"})
                        .to_string()
                        .into_bytes(),
                ),
                ("GET", "/" | "/incidents")
                | ("GET", "/incidents/1234567890abcdef1234567890abcdef") => MockReply {
                    status: 200,
                    headers: vec![
                        ("X-Request-ID".to_owned(), req_id.to_owned()),
                        ("Date".to_owned(), date.to_owned()),
                        ("Content-Type".to_owned(), "text/html; charset=utf-8".to_owned()),
                        ("Cache-Control".to_owned(), "no-store".to_owned()),
                        ("X-Content-Type-Options".to_owned(), "nosniff".to_owned()),
                        ("Referrer-Policy".to_owned(), "no-referrer".to_owned()),
                        (
                            "Content-Security-Policy".to_owned(),
                            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; font-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; frame-src 'self'".to_owned(),
                        ),
                        (
                            "Strict-Transport-Security".to_owned(),
                            "max-age=31536000".to_owned(),
                        ),
                    ],
                    body: b"<!doctype html><html><body>shell</body></html>".to_vec(),
                },
                ("GET", "/api/v1/session") => fault(401, "unauthenticated", "unauthenticated"),
                ("POST", "/api/v1/bootstrap") => {
                    if !same_origin {
                        fault(403, "forbidden", "forbidden")
                    } else {
                        fault(400, "invalid", "json")
                    }
                }
                ("POST", "/api/v1/login") => {
                    if !same_origin {
                        fault(403, "forbidden", "forbidden")
                    } else {
                        fault(401, "unauthenticated", "unauthenticated")
                    }
                }
                ("POST", "/api/v1/logout") => {
                    if !same_origin || req.header("x-csrf-token").is_none() {
                        fault(403, "forbidden", "forbidden")
                    } else {
                        fault(401, "unauthenticated", "unauthenticated")
                    }
                }
                ("OPTIONS", "/ingest/v1/batches" | "/ingest/v1/receipts" | "/ingest/v1/source") => {
                    fault(403, "forbidden", "forbidden")
                }
                ("POST", "/ingest/v1/batches") => {
                    if req.header("cookie").is_some()
                        || req.header("authorization") != Some("Bearer test-source-token")
                    {
                        fault(403, "forbidden", "forbidden")
                    } else if req.header("content-type") != Some("application/json")
                        || req.header("content-encoding").is_some()
                    {
                        fault(415, "unsupported", "unsupported")
                    } else if req.body.len() > sp_model::MAX_BATCH_BYTES {
                        fault(413, "too_large", "too_large")
                    } else if sp_model::validate(&req.body).is_err() {
                        fault(400, "invalid", "json")
                    } else {
                        fault(422, "invalid", "route")
                    }
                }
                ("POST", "/ingest/v1/receipts") => fault(403, "forbidden", "forbidden"),
                ("POST", "/api/v1/query" | "/api/v1/admin/commands") => {
                    fault(401, "unauthenticated", "unauthenticated")
                }
                _ => MockReply {
                    status: 404,
                    headers: vec![
                        ("X-Request-ID".to_owned(), req_id.to_owned()),
                        ("Date".to_owned(), date.to_owned()),
                        ("Content-Type".to_owned(), "text/plain; charset=utf-8".to_owned()),
                        ("X-Content-Type-Options".to_owned(), "nosniff".to_owned()),
                        (
                            "Content-Security-Policy".to_owned(),
                            "default-src 'none'; frame-ancestors 'none'".to_owned(),
                        ),
                        (
                            "Strict-Transport-Security".to_owned(),
                            "max-age=31536000".to_owned(),
                        ),
                    ],
                    body: b"404 page not found\n".to_vec(),
                },
            }
        }
    };

    let go_srv = LoopbackTlsServer::start(
        &pki,
        50,
        502,
        make_handler(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "Fri, 04 Dec 2026 14:40:00 GMT",
        ),
    )
    .await;
    let rust_srv = LoopbackTlsServer::start(
        &pki,
        51,
        503,
        make_handler(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "Fri, 04 Dec 2026 14:40:01 GMT",
        ),
    )
    .await;

    // 2. Client with WRONG CA bundle MUST fail TLS verification (never disabled).
    let wrong_client = DiffClient::new(go_srv.target("go", &untrusted_pki.ca_pem))
        .expect("build client with wrong CA");
    let tls_err = wrong_client
        .execute(&DiffRequest::new("readyz", "GET", "/readyz"))
        .await
        .expect_err("untrusted cert must be rejected");
    assert!(
        matches!(tls_err, ClientError::TlsHandshake(_)),
        "expected TlsHandshake error, got {tls_err:?}"
    );

    // 3. Verify built-in `phase3_corpus()` covers all required Phase 3 route families.
    let default_corpus = phase3_corpus();
    let names: Vec<&str> = default_corpus.iter().map(|r| r.name.as_str()).collect();
    for expected in [
        "readyz_get",
        "unknown_api_route_404",
        "console_shell_section_incidents",
        "session_unauthenticated",
        "bootstrap_missing_origin",
        "login_invalid_credentials",
        "csrf_missing_mutation_logout",
        "cors_preflight_ingest_batches",
        "cors_preflight_ingest_receipts",
        "cors_preflight_ingest_source",
        "ingest_batches_unauthenticated",
        "ingest_batches_cookie_rejected",
        "ingest_batches_invalid_json",
        "ingest_batches_duplicate_key",
        "ingest_batches_oversized",
        "ingest_batches_bad_content_type",
        "ingest_batches_mixed_slot",
        "ingest_receipts_unauthenticated",
        "query_unauthenticated",
        "admin_commands_unauthenticated",
    ] {
        assert!(names.contains(&expected), "missing corpus case {expected}");
    }

    // Also verify `{origin}` expansion works across different ports (`go_srv.port != rust_srv.port`).
    assert_ne!(go_srv.port, rust_srv.port);
    let authed_corpus = phase3_corpus_with_credentials(&CorpusCredentials {
        source_bearer: Some("test-source-token".to_owned()),
        ..CorpusCredentials::default()
    });
    assert!(
        authed_corpus
            .iter()
            .any(|r| r.headers.iter().any(|(_, v)| v == ORIGIN_PLACEHOLDER))
    );

    // Verify mixed-slot corpus case actually holds two records with distinct metric names.
    let mixed = authed_corpus
        .iter()
        .find(|r| r.name == "ingest_batches_mixed_slot")
        .expect("mixed slot case");
    let mixed_val: Value = serde_json::from_slice(&mixed.body).expect("valid mixed-slot JSON");
    assert_eq!(mixed_val["records"].as_array().expect("records").len(), 2);

    let report = DiffRunner::run_with_config(
        &go_srv.target("go", &pki.ca_pem),
        &rust_srv.target("rust", &pki.ca_pem),
        &authed_corpus,
        &phase3_default_rulings(),
        &NormalizeConfig::default(),
        sp_diffref::DEFAULT_TIMEOUT,
    )
    .await;

    assert!(report.is_clean(), "expected clean corpus run: {report:#?}");
    assert_eq!(report.total_cases, authed_corpus.len());
    assert_eq!(report.identical_cases, authed_corpus.len());

    // Spot-check the actual HTTP statuses returned for the parameterized ingestion cases.
    let status_of = |name: &str| {
        report
            .cases
            .iter()
            .find(|c| c.name == name)
            .and_then(|c| c.rust_status)
    };
    assert_eq!(status_of("readyz_get"), Some(200));
    assert_eq!(status_of("unknown_api_route_404"), Some(404));
    assert_eq!(status_of("console_shell_section_incidents"), Some(200));
    assert_eq!(status_of("session_unauthenticated"), Some(401));
    assert_eq!(status_of("ingest_batches_unauthenticated"), Some(403));
    assert_eq!(status_of("ingest_batches_cookie_rejected"), Some(403));
    assert_eq!(status_of("ingest_batches_invalid_json"), Some(400));
    assert_eq!(status_of("ingest_batches_duplicate_key"), Some(400));
    assert_eq!(status_of("ingest_batches_oversized"), Some(413));
    assert_eq!(status_of("ingest_batches_bad_content_type"), Some(415));
    assert_eq!(status_of("ingest_batches_mixed_slot"), Some(422));
    assert_eq!(status_of("ingest_receipts_unauthenticated"), Some(403));
    assert_eq!(status_of("query_unauthenticated"), Some(401));
    assert_eq!(status_of("admin_commands_unauthenticated"), Some(401));
}

// obligation: O109-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edge_cases_nested_arrays_pinned_batch_id_binary_bodies_and_transport_errors() {
    use sp_diffref::{DiffResponse, compare_responses, is_valid_http_date, is_valid_iso8601};

    // URL parsing edge cases.
    let pki = TestPki::new("Soundpost Diffref CA 6", 601);
    let default_port = DiffTarget::from_url("t", "https://localhost", pki.ca_pem.clone())
        .expect("https default port");
    assert_eq!(default_port.port, 443);
    assert_eq!(default_port.authority(), "localhost");
    assert_eq!(default_port.origin(), "https://localhost");

    let ipv6 =
        DiffTarget::from_url("v6", "https://[::1]:9443", pki.ca_pem.clone()).expect("https ipv6");
    assert_eq!(ipv6.host, "::1");
    assert_eq!(ipv6.authority(), "[::1]:9443");

    assert!(matches!(
        DiffTarget::from_url("p", "https://localhost/extra", pki.ca_pem.clone()),
        Err(ClientError::InvalidTarget(_))
    ));

    // Calendar & leap-year timestamp boundary checks.
    assert!(is_valid_iso8601("2028-02-29T23:59:59.123456789Z"));
    assert!(!is_valid_iso8601("2026-02-29T12:00:00Z"));
    assert!(!is_valid_iso8601("2026-12-04T24:00:00Z"));
    assert!(!is_valid_iso8601("2026-12-04T12:00:00.Z"));
    assert!(is_valid_http_date("Fri, 04 Dec 2026 14:20:00 GMT"));
    assert!(!is_valid_http_date("Fri, 32 Dec 2026 14:20:00 GMT"));
    assert!(!is_valid_http_date("not-an-http-date"));

    // Pinned `batch_id` (`normalize_batch_id: false`) must NOT hide a mismatched echoed batch_id.
    let go_pinned = DiffResponse {
        status: 200,
        headers: vec![
            ("content-type".to_owned(), "application/json".to_owned()),
            (
                "x-request-id".to_owned(),
                "11111111111111111111111111111111".to_owned(),
            ),
        ],
        body: json!({
            "batch_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "items": [{"id": "33333333333333333333333333333333", "created_at": "2026-12-04T10:00:00Z"}]
        })
        .to_string()
        .into_bytes(),
        elapsed_ms: 1,
    };
    let rust_pinned = DiffResponse {
        status: 200,
        headers: vec![
            ("content-type".to_owned(), "application/json".to_owned()),
            (
                "x-request-id".to_owned(),
                "22222222222222222222222222222222".to_owned(),
            ),
        ],
        body: json!({
            "batch_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "items": [{"id": "44444444444444444444444444444444", "created_at": "2026-12-04T10:00:09.5Z"}]
        })
        .to_string()
        .into_bytes(),
        elapsed_ms: 2,
    };
    let strict_batch_cfg = NormalizeConfig {
        normalize_batch_id: false,
        ..NormalizeConfig::default()
    };
    let pinned_case = compare_responses(
        "pinned_batch",
        "POST",
        "/ingest/v1/batches",
        &go_pinned,
        &rust_pinned,
        &strict_batch_cfg,
        &[],
    );
    assert!(pinned_case.violations.is_empty());
    assert_eq!(pinned_case.differences.len(), 1);
    assert_eq!(pinned_case.differences[0].field(), "body.batch_id");

    // Duplicate JSON key + invalid Date header are caught as contract violations.
    let bad_resp = DiffResponse {
        status: 200,
        headers: vec![
            ("content-type".to_owned(), "application/json".to_owned()),
            ("date".to_owned(), "not-a-date".to_owned()),
        ],
        body: b"{\"a\":1,\"a\":2}".to_vec(),
        elapsed_ms: 1,
    };
    let dup_case = compare_responses(
        "dup_key_resp",
        "GET",
        "/bad",
        &bad_resp,
        &bad_resp,
        &NormalizeConfig::default(),
        &[],
    );
    assert!(!dup_case.is_clean());
    assert!(
        dup_case
            .violations
            .iter()
            .any(|v| v.violation.field == "header:date")
    );
    assert!(
        dup_case
            .violations
            .iter()
            .any(|v| v.violation.field == "body")
    );

    // Same-length distinct binary bodies produce distinct SHA-256 values and Markdown escaping works.
    let bin_go = DiffResponse {
        status: 200,
        headers: vec![
            (
                "content-type".to_owned(),
                "application/octet-stream".to_owned(),
            ),
            ("x-custom".to_owned(), "a|b\nc".to_owned()),
        ],
        body: vec![0xff, 0x00, 0x01, 0x02],
        elapsed_ms: 1,
    };
    let bin_rust = DiffResponse {
        status: 200,
        headers: vec![
            (
                "content-type".to_owned(),
                "application/octet-stream".to_owned(),
            ),
            ("x-custom".to_owned(), "x|y\nz".to_owned()),
        ],
        body: vec![0xff, 0x00, 0x01, 0x03],
        elapsed_ms: 1,
    };
    let bin_case = compare_responses(
        "binary_diff",
        "GET",
        "/bin",
        &bin_go,
        &bin_rust,
        &NormalizeConfig::default(),
        &[],
    );
    assert_eq!(bin_case.differences.len(), 2);
    let body_diff = bin_case
        .differences
        .iter()
        .find(|d| d.field() == "body")
        .expect("binary body diff");
    match body_diff {
        Difference::Unruled {
            go_val, rust_val, ..
        } => {
            assert_ne!(go_val, rust_val);
            assert!(go_val.contains("sha256="));
            assert!(rust_val.contains("sha256="));
        }
        other => panic!("expected Unruled binary diff, got {other:?}"),
    }

    // Empty corpus runs cleanly; unreachable port records a transport error cleanly.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let dead_port = closed_listener.local_addr().expect("addr").port();
    drop(closed_listener);
    let dead_target = DiffTarget::new("dead", "127.0.0.1", dead_port, pki.ca_pem.clone());

    let empty_report = DiffRunner::run(&dead_target, &dead_target, &[], &[]).await;
    assert!(empty_report.is_clean());
    assert_eq!(empty_report.total_cases, 0);

    let err_report = DiffRunner::run(
        &dead_target,
        &dead_target,
        &[DiffRequest::new("unreachable", "GET", "/readyz")],
        &[],
    )
    .await;
    assert!(!err_report.is_clean());
    assert_eq!(err_report.error_cases, 1);
    let md = format_discrepancy_markdown(&err_report, &[]);
    assert!(md.contains("| TRANSPORT ERROR |"));
}

// obligation: O109-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adversarial_tls12_timeout_chunked_correlation_and_wire_edges() {
    use std::time::{Duration, Instant};

    use sp_diffref::{DiffResponse, compare_responses};

    let pki = TestPki::new("Soundpost Diffref CA 7", 701);

    // 1. Invalid target port 0 and non-origin-form request paths are refused upfront.
    assert!(matches!(
        DiffClient::new(DiffTarget::new(
            "zero-port",
            "127.0.0.1",
            0,
            pki.ca_pem.clone()
        )),
        Err(ClientError::InvalidTarget(_))
    ));
    let dummy_client = DiffClient::new(DiffTarget::new(
        "dummy",
        "127.0.0.1",
        8443,
        pki.ca_pem.clone(),
    ))
    .expect("valid target");
    assert!(matches!(
        dummy_client
            .execute(&DiffRequest::new(
                "abs",
                "GET",
                "http://example.invalid/readyz"
            ))
            .await,
        Err(ClientError::InvalidUri(_))
    ));
    assert!(matches!(
        dummy_client
            .execute(&DiffRequest::new("rel", "GET", "readyz"))
            .await,
        Err(ClientError::InvalidUri(_))
    ));

    // 2. TLS 1.2-only server MUST be rejected by the TLS 1.3-only DiffClient.
    //    Emit a raw RFC 5246 TLS 1.2 ServerHello (no supported_versions TLS 1.3 extension) after
    //    reading the client's ClientHello record.
    let tls12_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tls12");
    let tls12_port = tls12_listener.local_addr().expect("addr").port();
    let tls12_task = tokio::spawn(async move {
        if let Ok((mut tcp, _)) = tls12_listener.accept().await {
            let mut ch_buf = [0u8; 2048];
            let _ = tcp.read(&mut ch_buf).await;
            let mut sh = Vec::new();
            // Handshake body: version 3.3, 32-byte random, 0 session_id, cipher 0xc02f, comp 0x00
            let mut body = vec![0x03, 0x03];
            body.extend_from_slice(&[0x11; 32]);
            body.push(0x00); // session_id len
            body.extend_from_slice(&[0xc0, 0x2f]); // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            body.push(0x00); // compression method null
            // Handshake header: ServerHello (0x02) + 3-byte length
            let hs_len = body.len();
            let mut hs = vec![
                0x02,
                ((hs_len >> 16) & 0xff) as u8,
                ((hs_len >> 8) & 0xff) as u8,
                (hs_len & 0xff) as u8,
            ];
            hs.extend_from_slice(&body);
            // TLS record header: Handshake (0x16), legacy version 3.3, 2-byte length
            sh.extend_from_slice(&[0x16, 0x03, 0x03]);
            sh.extend_from_slice(&(hs.len() as u16).to_be_bytes());
            sh.extend_from_slice(&hs);
            let _ = tcp.write_all(&sh).await;
            let _ = tcp.flush().await;
            let _ = tcp.shutdown().await;
        }
    });
    let tls12_client = DiffClient::new(DiffTarget::new(
        "tls12",
        "127.0.0.1",
        tls12_port,
        pki.ca_pem.clone(),
    ))
    .expect("client");
    let tls12_err = tls12_client
        .execute(&DiffRequest::new("tls12_reject", "GET", "/readyz"))
        .await
        .expect_err("TLS 1.2 server must be rejected");
    assert!(
        matches!(tls12_err, ClientError::TlsHandshake(_)),
        "expected TlsHandshake error against TLS 1.2 server, got {tls12_err:?}"
    );
    tls12_task.abort();

    // 3. Slow/hanging TLS peer triggers ClientError::Timeout promptly without leaking/stalling.
    let (hang_certs_raw, hang_key_der) = pki.issue_loopback_server(71, 703);
    let hang_certs: Vec<CertificateDer<'static>> = hang_certs_raw
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    let hang_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(hang_key_der));
    let hang_cfg = ServerConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls 1.3")
        .with_no_client_auth()
        .with_single_cert(hang_certs, hang_key)
        .expect("hang cert");
    let hang_acceptor = TlsAcceptor::from(Arc::new(hang_cfg));
    let hang_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind hang");
    let hang_port = hang_listener.local_addr().expect("addr").port();
    let hang_task = tokio::spawn(async move {
        if let Ok((tcp, _)) = hang_listener.accept().await
            && let Ok(mut tls) = hang_acceptor.accept(tcp).await
        {
            let _ = read_http1_request(&mut tls).await;
            // Deliberately hang without sending a response.
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });
    let fast_timeout_client = DiffClient::with_timeout(
        DiffTarget::new("hang", "127.0.0.1", hang_port, pki.ca_pem.clone()),
        Duration::from_millis(150),
    )
    .expect("timeout client");
    let t0 = Instant::now();
    let timeout_err = fast_timeout_client
        .execute(&DiffRequest::new("slow_peer", "GET", "/readyz"))
        .await
        .expect_err("hanging peer must time out");
    assert!(
        matches!(timeout_err, ClientError::Timeout(_)),
        "expected Timeout error, got {timeout_err:?}"
    );
    assert!(
        t0.elapsed() < Duration::from_secs(3),
        "timeout took too long: {:?}",
        t0.elapsed()
    );
    hang_task.abort();

    // 4. Raw wire HTTP/1.1 tests over TLS 1.3:
    //    - Chunked Transfer-Encoding (Go) vs Content-Length (Rust) -> 0 diffs!
    //    - Non-UTF-8 header bytes ([0xff] on Go vs [0xfe] on Rust) -> NEVER collapsed to U+FFFD!
    let start_raw_tls13 = |serial: u64, key_tag: u64, raw_builder: fn(&str) -> Vec<u8>| {
        let (c_raw, k_raw) = pki.issue_loopback_server(serial, key_tag);
        let cs: Vec<CertificateDer<'static>> =
            c_raw.into_iter().map(CertificateDer::from).collect();
        let k = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(k_raw));
        let cfg = ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls 1.3")
            .with_no_client_auth()
            .with_single_cert(cs, k)
            .expect("cert");
        let acc = TlsAcceptor::from(Arc::new(cfg));
        async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let port = listener.local_addr().expect("addr").port();
            let task = tokio::spawn(async move {
                loop {
                    let Ok((tcp, _)) = listener.accept().await else {
                        break;
                    };
                    let acc = acc.clone();
                    tokio::spawn(async move {
                        let Ok(mut tls) = acc.accept(tcp).await else {
                            return;
                        };
                        let Some(req) = read_http1_request(&mut tls).await else {
                            return;
                        };
                        let wire = raw_builder(&req.path);
                        let _ = tls.write_all(&wire).await;
                        let _ = tls.flush().await;
                        let _ = tls.shutdown().await;
                    });
                }
            });
            (port, task)
        }
    };

    let (raw_go_port, raw_go_task) = start_raw_tls13(72, 704, |path| match path {
        "/chunked" => {
            let part1 = b"{\"ready\":";
            let part2 = b"true}\n";
            let mut w = Vec::new();
            w.extend_from_slice(
                b"HTTP/1.1 200 OK\r\n\
                  Content-Type: application/json\r\n\
                  Transfer-Encoding: chunked\r\n\
                  X-Request-ID: 11111111111111111111111111111111\r\n\
                  Date: Fri, 04 Dec 2026 14:50:00 GMT\r\n\
                  Connection: close\r\n\r\n",
            );
            w.extend_from_slice(format!("{:x}\r\n", part1.len()).as_bytes());
            w.extend_from_slice(part1);
            w.extend_from_slice(b"\r\n");
            w.extend_from_slice(format!("{:x}\r\n", part2.len()).as_bytes());
            w.extend_from_slice(part2);
            w.extend_from_slice(b"\r\n0\r\n\r\n");
            w
        }
        "/non-utf8-hdr" => {
            let mut w = Vec::new();
            w.extend_from_slice(
                b"HTTP/1.1 200 OK\r\n\
                  Content-Type: application/json\r\n\
                  X-Request-ID: 11111111111111111111111111111111\r\n\
                  X-Opaque-Bin: ",
            );
            w.push(0xff);
            w.extend_from_slice(
                b"\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}",
            );
            w
        }
        _ => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
    })
    .await;

    let (raw_rust_port, raw_rust_task) = start_raw_tls13(73, 705, |path| match path {
        "/chunked" => b"HTTP/1.1 200 OK\r\n\
              Content-Type: application/json\r\n\
              Content-Length: 14\r\n\
              X-Request-ID: 22222222222222222222222222222222\r\n\
              Date: Fri, 04 Dec 2026 14:50:02 GMT\r\n\
              Connection: close\r\n\r\n\
              {\"ready\":true}"
            .to_vec(),
        "/non-utf8-hdr" => {
            let mut w = Vec::new();
            w.extend_from_slice(
                b"HTTP/1.1 200 OK\r\n\
                  Content-Type: application/json\r\n\
                  X-Request-ID: 22222222222222222222222222222222\r\n\
                  X-Opaque-Bin: ",
            );
            w.push(0xfe);
            w.extend_from_slice(
                b"\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}",
            );
            w
        }
        _ => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
    })
    .await;

    let raw_go_target = DiffTarget::new("raw-go", "127.0.0.1", raw_go_port, pki.ca_pem.clone());
    let raw_rust_target =
        DiffTarget::new("raw-rust", "127.0.0.1", raw_rust_port, pki.ca_pem.clone());

    let chunked_report = DiffRunner::run(
        &raw_go_target,
        &raw_rust_target,
        &[DiffRequest::new("chunked_vs_len", "GET", "/chunked")],
        &[],
    )
    .await;
    assert!(
        chunked_report.is_clean(),
        "chunked vs content-length should match cleanly: {chunked_report:#?}"
    );

    let bin_hdr_report = DiffRunner::run(
        &raw_go_target,
        &raw_rust_target,
        &[DiffRequest::new("non_utf8_hdr", "GET", "/non-utf8-hdr")],
        &[],
    )
    .await;
    assert!(!bin_hdr_report.is_clean());
    assert_eq!(bin_hdr_report.unruled_differences, 1);
    assert_eq!(
        bin_hdr_report.cases[0].differences[0].field(),
        "header:x-opaque-bin"
    );

    raw_go_task.abort();
    raw_rust_task.abort();

    // 5. Correlation ID mismatch (`X-Request-ID` != top-level `body.request_id`), duplicate
    //    single-value headers, nested historical `request_id`, deeply nested JSON (>64),
    //    and `204 No Content` empty vs non-empty body checks.
    let mismatched_corr = DiffResponse {
        status: 403,
        headers: vec![
            ("content-type".to_owned(), "application/json".to_owned()),
            (
                "x-request-id".to_owned(),
                "11111111111111111111111111111111".to_owned(),
            ),
        ],
        body: json!({
            "code": "forbidden",
            "retryable": false,
            "request_id": "22222222222222222222222222222222"
        })
        .to_string()
        .into_bytes(),
        elapsed_ms: 1,
    };
    let corr_case = compare_responses(
        "mismatched_corr",
        "POST",
        "/ingest/v1/batches",
        &mismatched_corr,
        &mismatched_corr,
        &NormalizeConfig::default(),
        &[],
    );
    assert!(!corr_case.is_clean());
    assert_eq!(corr_case.violations.len(), 2);
    assert!(
        corr_case
            .violations
            .iter()
            .all(|v| v.violation.field == "body.request_id")
    );

    // Nested historical `request_id` (e.g. audit log entries) may differ from outer `X-Request-ID`.
    let audit_resp = |outer_rid: &str, inner_rid: &str| DiffResponse {
        status: 200,
        headers: vec![
            ("content-type".to_owned(), "application/json".to_owned()),
            ("x-request-id".to_owned(), outer_rid.to_owned()),
        ],
        body: json!({
            "request_id": outer_rid,
            "events": [{"audit_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "request_id": inner_rid}]
        })
        .to_string()
        .into_bytes(),
        elapsed_ms: 1,
    };
    let nested_case = compare_responses(
        "nested_historical_req_id",
        "GET",
        "/api/v1/audit",
        &audit_resp(
            "11111111111111111111111111111111",
            "99999999999999999999999999999999",
        ),
        &audit_resp(
            "22222222222222222222222222222222",
            "88888888888888888888888888888888",
        ),
        &NormalizeConfig::default(),
        &[],
    );
    assert!(
        nested_case.is_clean(),
        "nested historical request_id should normalize cleanly: {nested_case:#?}"
    );

    // Duplicate single-value headers (`X-Request-ID`, `Retry-After`, `Content-Type`) fire violations.
    let dup_hdr_resp = DiffResponse {
        status: 503,
        headers: vec![
            ("content-type".to_owned(), "application/json".to_owned()),
            ("content-type".to_owned(), "application/json".to_owned()),
            (
                "x-request-id".to_owned(),
                "11111111111111111111111111111111".to_owned(),
            ),
            (
                "x-request-id".to_owned(),
                "22222222222222222222222222222222".to_owned(),
            ),
            ("retry-after".to_owned(), "1".to_owned()),
            ("retry-after".to_owned(), "2".to_owned()),
        ],
        body: b"{}".to_vec(),
        elapsed_ms: 1,
    };
    let dup_hdr_case = compare_responses(
        "dup_headers",
        "POST",
        "/ingest/v1/batches",
        &dup_hdr_resp,
        &dup_hdr_resp,
        &NormalizeConfig::default(),
        &[],
    );
    assert!(!dup_hdr_case.is_clean());
    let dup_fields: Vec<&str> = dup_hdr_case
        .violations
        .iter()
        .filter(|v| v.side == Side::Go)
        .map(|v| v.violation.field.as_str())
        .collect();
    assert!(dup_fields.contains(&"header:content-type"));
    assert!(dup_fields.contains(&"header:x-request-id"));
    assert!(dup_fields.contains(&"header:retry-after"));

    // Deeply nested JSON (>64 containers) is caught by strict validation.
    let deep_json = format!("{}{}", "[".repeat(65), "]".repeat(65));
    let deep_resp = DiffResponse {
        status: 200,
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: deep_json.into_bytes(),
        elapsed_ms: 1,
    };
    let deep_case = compare_responses(
        "deep_json",
        "GET",
        "/deep",
        &deep_resp,
        &deep_resp,
        &NormalizeConfig::default(),
        &[],
    );
    assert!(!deep_case.is_clean());
    assert!(
        deep_case
            .violations
            .iter()
            .any(|v| v.violation.field == "body")
    );

    // HTTP 204 with non-empty body is a contract violation; empty 204 + JSON content-type is clean.
    let bad_204 = DiffResponse {
        status: 204,
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: b"{}".to_vec(),
        elapsed_ms: 1,
    };
    let bad_204_case = compare_responses(
        "non_empty_204",
        "OPTIONS",
        "/ingest/v1/batches",
        &bad_204,
        &bad_204,
        &NormalizeConfig::default(),
        &[],
    );
    assert!(!bad_204_case.is_clean());
    assert_eq!(bad_204_case.violations.len(), 2);
}

// obligation: O109-2
#[test]
fn phase3_live_rulings_and_policy_payload_normalization_enforce_strict_guards() {
    use sp_diffref::{DiffResponse, compare_responses};

    let rulings = phase3_default_rulings();
    let rid_go = "11111111111111111111111111111111";
    let rid_rust = "22222222222222222222222222222222";
    let headers = |rid: &str| {
        vec![
            ("content-type".to_owned(), "application/json".to_owned()),
            ("x-request-id".to_owned(), rid.to_owned()),
            (
                "date".to_owned(),
                "Fri, 04 Dec 2026 17:00:00 GMT".to_owned(),
            ),
        ]
    };

    // 1. `body.policy.payload` normalizes ONLY `expires_ns` after base64url + strict JSON decode;
    //    any mismatch in capture booleans (e.g. `jobs`) MUST remain an unruled diff!
    let encode_b64url = |raw: &[u8]| -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for c in raw.chunks(3) {
            let n = (u32::from(c[0]) << 16)
                | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
                | u32::from(*c.get(2).unwrap_or(&0));
            out.push(T[((n >> 18) & 0x3f) as usize] as char);
            out.push(T[((n >> 12) & 0x3f) as usize] as char);
            if c.len() > 1 {
                out.push(T[((n >> 6) & 0x3f) as usize] as char);
            }
            if c.len() > 2 {
                out.push(T[(n & 0x3f) as usize] as char);
            }
        }
        out
    };
    let pub_a = encode_b64url(&[0x11; 32]);
    let pub_b = encode_b64url(&[0x22; 32]);
    let sig_go = encode_b64url(&[0xaa; 64]);
    let sig_rust = encode_b64url(&[0xbb; 64]);
    let payload_go = encode_b64url(
        br#"{"bodies":false,"errors":true,"expires_ns":"1796493357962389458","jobs":false,"logs":true,"version":1}"#,
    );
    let payload_rust_ok = encode_b64url(
        br#"{"bodies":false,"errors":true,"expires_ns":"1796493358054018790","jobs":false,"logs":true,"version":1}"#,
    );
    let payload_rust_bad_jobs = encode_b64url(
        br#"{"bodies":false,"errors":true,"expires_ns":"1796493358054018790","jobs":true,"logs":true,"version":1}"#,
    );
    let payload_non_canonical = encode_b64url(
        br#"{"version":1,"bodies":false,"errors":true,"expires_ns":"1796493358054018790","jobs":false,"logs":true}"#,
    );

    let stateful_cfg = NormalizeConfig {
        normalize_batch_id: true,
        normalize_ephemeral_secrets: true,
        pinned_ns_fields: Default::default(),
    };

    let go_policy_resp = DiffResponse {
        status: 200,
        headers: headers(rid_go),
        body: json!({
            "descriptor": {"version": 1, "slots": 64},
            "policy": {"version": 1, "algorithm": "Ed25519", "key_id": "k-go", "payload": payload_go, "signature": sig_go},
            "trusted_keys": {"k-go": pub_a}
        })
        .to_string()
        .into_bytes(),
        elapsed_ms: 1,
    };
    let rust_policy_ok = DiffResponse {
        status: 200,
        headers: headers(rid_rust),
        body: json!({
            "descriptor": {"version": 1, "slots": 64},
            "policy": {"version": 1, "algorithm": "Ed25519", "key_id": "k-rust", "payload": payload_rust_ok, "signature": sig_rust},
            "trusted_keys": {"k-rust": pub_b},
            "key_id": "k-rust",
            "public_key_hex": "deadbeef"
        })
        .to_string()
        .into_bytes(),
        elapsed_ms: 1,
    };
    let ok_case = compare_responses(
        "ingest_signed_policy",
        "POST",
        "/ingest/v1/source",
        &go_policy_resp,
        &rust_policy_ok,
        &stateful_cfg,
        &rulings,
    );
    assert!(
        ok_case.is_clean(),
        "expected clean policy case: {ok_case:#?}"
    );
    assert_eq!(ok_case.ruled_count(), 2); // additive key_id + public_key_hex only

    let rust_policy_bad = DiffResponse {
        status: 200,
        headers: headers(rid_rust),
        body: json!({
            "descriptor": {"version": 1, "slots": 64},
            "policy": {"version": 1, "algorithm": "Ed25519", "key_id": "k-rust", "payload": payload_rust_bad_jobs, "signature": sig_rust},
            "trusted_keys": {"k-rust": pub_b}
        })
        .to_string()
        .into_bytes(),
        elapsed_ms: 1,
    };
    let bad_case = compare_responses(
        "ingest_signed_policy",
        "POST",
        "/ingest/v1/source",
        &go_policy_resp,
        &rust_policy_bad,
        &stateful_cfg,
        &rulings,
    );
    assert!(!bad_case.is_clean());
    assert_eq!(bad_case.unruled_count(), 1);
    assert_eq!(bad_case.differences[0].field(), "body.policy.payload.jobs");

    // 1b. Non-canonical JSON in `policy.payload` OR short/malformed `policy.signature` MUST fire a violation.
    let rust_non_canon = DiffResponse {
        status: 200,
        headers: headers(rid_rust),
        body: json!({
            "descriptor": {"version": 1, "slots": 64},
            "policy": {"version": 1, "algorithm": "Ed25519", "key_id": "k-rust", "payload": payload_non_canonical, "signature": "short-sig"},
            "trusted_keys": {"k-rust": pub_b}
        })
        .to_string()
        .into_bytes(),
        elapsed_ms: 1,
    };
    let non_canon_case = compare_responses(
        "ingest_signed_policy",
        "POST",
        "/ingest/v1/source",
        &go_policy_resp,
        &rust_non_canon,
        &stateful_cfg,
        &rulings,
    );
    assert!(!non_canon_case.is_clean());
    assert!(
        non_canon_case
            .violations
            .iter()
            .any(|v| v.violation.field == "body.policy.payload")
    );
    assert!(
        non_canon_case
            .violations
            .iter()
            .any(|v| v.violation.field == "body.policy.signature")
    );

    // 2. Malformed `trusted_keys` (wrong Ed25519 key length) MUST fire a contract violation.
    let rust_bad_key = DiffResponse {
        status: 200,
        headers: headers(rid_rust),
        body: json!({
            "trusted_keys": {"k-rust": "AAAA"}
        })
        .to_string()
        .into_bytes(),
        elapsed_ms: 1,
    };
    let bad_key_case = compare_responses(
        "ingest_signed_policy",
        "POST",
        "/ingest/v1/source",
        &rust_bad_key,
        &rust_bad_key,
        &stateful_cfg,
        &rulings,
    );
    assert!(!bad_key_case.is_clean());
    assert!(!bad_key_case.violations.is_empty());

    // 3. Guard check: `readyz_get` ruling MUST NEVER excuse `ready: false` vs `ready: true`,
    //    and MUST NEVER excuse an absent `applied_cursor`.
    let readyz_go = DiffResponse {
        status: 200,
        headers: headers(rid_go),
        body: json!({"ready": true, "version": "1.0.1", "applied_cursor": {"group": rid_go, "index": "2"}, "leader": 1, "role": "leader", "term": 2})
            .to_string()
            .into_bytes(),
        elapsed_ms: 1,
    };
    let readyz_rust_bad = DiffResponse {
        status: 200,
        headers: headers(rid_rust),
        body: json!({"ready": false, "version": "0.0.0-dev"})
            .to_string()
            .into_bytes(),
        elapsed_ms: 1,
    };
    let readyz_guard = compare_responses(
        "readyz_get",
        "GET",
        "/readyz",
        &readyz_go,
        &readyz_rust_bad,
        &NormalizeConfig::default(),
        &rulings,
    );
    assert!(!readyz_guard.is_clean());
    assert_eq!(readyz_guard.unruled_count(), 2);
    assert!(
        readyz_guard
            .differences
            .iter()
            .any(|d| d.is_unruled() && d.field() == "body.ready")
    );
    assert!(
        readyz_guard
            .differences
            .iter()
            .any(|d| d.is_unruled() && d.field() == "body.applied_cursor")
    );

    // 4. Phase 4/5 501 seam rulings MUST NEVER excuse missing security headers or `retryable: true`.
    let mut seam_go_headers = headers(rid_go);
    seam_go_headers.push((
        "strict-transport-security".to_owned(),
        "max-age=63072000; includeSubDomains".to_owned(),
    ));
    let seam_go = DiffResponse {
        status: 400,
        headers: seam_go_headers,
        body: json!({"code": "invalid", "retryable": false, "detail": "invalid", "request_id": rid_go})
            .to_string()
            .into_bytes(),
        elapsed_ms: 1,
    };
    let seam_rust_broken = DiffResponse {
        status: 501,
        headers: headers(rid_rust), // missing HSTS!
        body: json!({"code": "unsupported", "retryable": true, "detail": "unsupported", "request_id": rid_rust})
            .to_string()
            .into_bytes(),
        elapsed_ms: 1,
    };
    let seam_guard = compare_responses(
        "phase4_query_seam",
        "POST",
        "/api/v1/query",
        &seam_go,
        &seam_rust_broken,
        &NormalizeConfig::default(),
        &rulings,
    );
    assert!(!seam_guard.is_clean());
    assert!(
        seam_guard
            .differences
            .iter()
            .any(|d| d.is_unruled() && d.field() == "header:strict-transport-security")
    );
    assert!(
        seam_guard
            .differences
            .iter()
            .any(|d| d.is_unruled() && d.field() == "body.retryable")
    );

    // 5. Missing `header:x-soundpost-cursor` or malformed `X-Soundpost-Cursor` or wrong
    //    `is_instance_admin` or empty `route_hints` MUST NEVER be excused.
    let mut cursor_go_headers = headers(rid_go);
    cursor_go_headers.push(("x-soundpost-cursor".to_owned(), format!("{rid_go}:1")));
    let cursor_go = DiffResponse {
        status: 200,
        headers: cursor_go_headers,
        body: json!({"cursor": {"group": rid_go, "index": "1"}})
            .to_string()
            .into_bytes(),
        elapsed_ms: 1,
    };
    let cursor_rust_missing = DiffResponse {
        status: 200,
        headers: headers(rid_rust), // missing x-soundpost-cursor!
        body: json!({"cursor": {"index": "2"}}) // missing group!
            .to_string()
            .into_bytes(),
        elapsed_ms: 1,
    };
    let cursor_guard = compare_responses(
        "ingest_batch_valid",
        "POST",
        "/ingest/v1/batches",
        &cursor_go,
        &cursor_rust_missing,
        &NormalizeConfig::default(),
        &rulings,
    );
    assert!(!cursor_guard.is_clean());
    assert!(
        cursor_guard
            .differences
            .iter()
            .any(|d| d.is_unruled() && d.field() == "header:x-soundpost-cursor")
    );
    assert!(
        cursor_guard
            .differences
            .iter()
            .any(|d| d.is_unruled() && d.field() == "body.cursor.group")
    );
    assert!(
        cursor_guard
            .violations
            .iter()
            .any(|v| v.violation.field == "body.cursor.group")
    );

    let login_go = DiffResponse {
        status: 200,
        headers: headers(rid_go),
        body: json!({"csrf": "tok-a", "user": rid_go, "expires": "1796493357962389458"})
            .to_string()
            .into_bytes(),
        elapsed_ms: 1,
    };
    let login_rust_bad_admin = DiffResponse {
        status: 200,
        headers: headers(rid_rust),
        body: json!({
            "csrf": "tok-b",
            "user": rid_rust,
            "expires": "1796493358054018790",
            "is_instance_admin": false
        })
        .to_string()
        .into_bytes(),
        elapsed_ms: 1,
    };
    let login_guard = compare_responses(
        "stateful_login",
        "POST",
        "/api/v1/login",
        &login_go,
        &login_rust_bad_admin,
        &stateful_cfg,
        &rulings,
    );
    assert!(!login_guard.is_clean());
    assert!(
        login_guard
            .differences
            .iter()
            .any(|d| d.is_unruled() && d.field() == "body.is_instance_admin")
    );

    let mixed_go = DiffResponse {
        status: 422,
        headers: headers(rid_go),
        body: json!({"code": "invalid", "retryable": false, "detail": "route_slot_mismatch:expected_60", "request_id": rid_go})
            .to_string()
            .into_bytes(),
        elapsed_ms: 1,
    };
    let mixed_rust_empty = DiffResponse {
        status: 422,
        headers: headers(rid_rust),
        body: json!({"code": "invalid", "retryable": false, "detail": "mixed_route_slot", "route_hints": [], "request_id": rid_rust})
            .to_string()
            .into_bytes(),
        elapsed_ms: 1,
    };
    let mixed_guard = compare_responses(
        "ingest_batch_mixed_slot_authed",
        "POST",
        "/ingest/v1/batches",
        &mixed_go,
        &mixed_rust_empty,
        &NormalizeConfig::default(),
        &rulings,
    );
    assert!(!mixed_guard.is_clean());
    assert!(
        mixed_guard
            .violations
            .iter()
            .any(|v| v.violation.field == "body.route_hints")
    );
}
