// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Live loopback TLS/HTTP/SMTP wire verification tests for `EgressDialer`, `WebhookSender`,
//! `TelegramSender`, `SmtpSender`, `GitLabClient`, and `S3Client` (`C08-2`, `C08-4`, `D7.3-6`,
//! `D11-6`, `O36-1`, `O92-1`).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::Method;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use sp_auth::egress::EgressPolicy;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

use crate::WorkflowError;
use crate::backup::{S3Client, S3Config, encode_s3_uri_path, sign_s3_v4};
use crate::gitlab::{GitLabClient, issue_marker};
use crate::notify::{
    DeliveryOutcome, EgressDialer, EgressHttpError, HEADER_DELIVERY_ID, HEADER_SIGNATURE,
    HEADER_TIMESTAMP, SmtpAuthMode, SmtpConfig, SmtpSender, SmtpTlsMode, TelegramSender,
    WebhookSender, verify_webhook_signature,
};

// ---------------------------------------------------------------------------
// Minimal Pure-DER Self-Signed X.509 v3 Ed25519 Certificate Generator (zero extra deps)

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 3 + content.len());
    out.push(tag);
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut content = Vec::with_capacity(1 + bytes.len());
    content.push(0x00); // 0 unused bits
    content.extend_from_slice(bytes);
    der_tlv(0x03, &content)
}

fn der_cn_name(cn: &[u8]) -> Vec<u8> {
    let cn_atv = der_seq(&[der_tlv(0x06, &[0x55, 0x04, 0x03]), der_tlv(0x0c, cn)]);
    der_seq(&[der_tlv(0x31, &cn_atv)])
}

fn generate_test_tls_materials(dns_names: &[&str]) -> (Arc<ServerConfig>, Arc<ClientConfig>) {
    let rng = SystemRandom::new();
    let ca_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("ca keygen");
    let ca_kp = Ed25519KeyPair::from_pkcs8(ca_pkcs8.as_ref()).expect("parse ca");
    let leaf_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("leaf keygen");
    let leaf_kp = Ed25519KeyPair::from_pkcs8(leaf_pkcs8.as_ref()).expect("parse leaf");

    // AlgorithmIdentifier for Ed25519: OID 1.3.101.112
    let alg_id = der_seq(&[der_tlv(0x06, &[0x2b, 0x65, 0x70])]);
    let ca_name = der_cn_name(b"soundpost-test-ca");
    let leaf_name = der_cn_name(b"soundpost-test-leaf");

    // Validity: GeneralizedTime 2020-01-01 to 2099-12-31
    let validity = der_seq(&[
        der_tlv(0x18, b"20200101000000Z"),
        der_tlv(0x18, b"20991231235959Z"),
    ]);

    // 1. Self-signed Root CA cert (CA=TRUE, KeyUsage=keyCertSign)
    let ca_spki = der_seq(&[alg_id.clone(), der_bit_string(ca_kp.public_key().as_ref())]);
    let ca_bc_val = der_seq(&[der_tlv(0x01, &[0xff])]);
    let ca_ext_bc = der_seq(&[
        der_tlv(0x06, &[0x55, 0x1d, 0x13]),
        der_tlv(0x01, &[0xff]),
        der_tlv(0x04, &ca_bc_val),
    ]);
    // KeyUsage: bit 5 (keyCertSign) = 0x04 with 2 unused bits
    let ca_ku_val = der_tlv(0x03, &[0x02, 0x04]);
    let ca_ext_ku = der_seq(&[
        der_tlv(0x06, &[0x55, 0x1d, 0x0f]),
        der_tlv(0x01, &[0xff]),
        der_tlv(0x04, &ca_ku_val),
    ]);
    let ca_exts = der_tlv(0xa3, &der_seq(&[ca_ext_bc, ca_ext_ku]));
    let ca_tbs = der_seq(&[
        der_tlv(0xa0, &der_tlv(0x02, &[0x02])),
        der_tlv(0x02, &[0x01]),
        alg_id.clone(),
        ca_name.clone(),
        validity.clone(),
        ca_name.clone(),
        ca_spki,
        ca_exts,
    ]);
    let ca_sig = ca_kp.sign(&ca_tbs);
    let ca_cert_der = der_seq(&[ca_tbs, alg_id.clone(), der_bit_string(ca_sig.as_ref())]);

    // 2. End-entity leaf cert signed by CA (CA=FALSE, SAN=dns_names, EKU=serverAuth)
    let leaf_spki = der_seq(&[
        alg_id.clone(),
        der_bit_string(leaf_kp.public_key().as_ref()),
    ]);
    let leaf_bc_val = der_seq(&[]);
    let leaf_ext_bc = der_seq(&[
        der_tlv(0x06, &[0x55, 0x1d, 0x13]),
        der_tlv(0x01, &[0xff]),
        der_tlv(0x04, &leaf_bc_val),
    ]);
    let san_entries: Vec<Vec<u8>> = dns_names
        .iter()
        .map(|d| der_tlv(0x82, d.as_bytes()))
        .collect();
    let san_val = der_seq(&san_entries);
    let leaf_ext_san = der_seq(&[der_tlv(0x06, &[0x55, 0x1d, 0x11]), der_tlv(0x04, &san_val)]);
    // EKU: id-kp-serverAuth (1.3.6.1.5.5.7.3.1)
    let eku_val = der_seq(&[der_tlv(
        0x06,
        &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01],
    )]);
    let leaf_ext_eku = der_seq(&[der_tlv(0x06, &[0x55, 0x1d, 0x25]), der_tlv(0x04, &eku_val)]);
    let leaf_exts = der_tlv(0xa3, &der_seq(&[leaf_ext_bc, leaf_ext_san, leaf_ext_eku]));
    let leaf_tbs = der_seq(&[
        der_tlv(0xa0, &der_tlv(0x02, &[0x02])),
        der_tlv(0x02, &[0x02]),
        alg_id.clone(),
        ca_name,
        validity,
        leaf_name,
        leaf_spki,
        leaf_exts,
    ]);
    let leaf_sig = ca_kp.sign(&leaf_tbs);
    let leaf_cert_der = der_seq(&[leaf_tbs, alg_id, der_bit_string(leaf_sig.as_ref())]);

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let ca_cert = CertificateDer::from(ca_cert_der);
    let leaf_cert = CertificateDer::from(leaf_cert_der);
    let leaf_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_pkcs8.as_ref().to_vec()));

    let server_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .expect("server protocol versions")
        .with_no_client_auth()
        .with_single_cert(vec![leaf_cert, ca_cert.clone()], leaf_key)
        .expect("server cert");

    let mut roots = RootCertStore::empty();
    roots.add(ca_cert).expect("add test root cert");
    let client_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("client protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();

    (Arc::new(server_cfg), Arc::new(client_cfg))
}

#[derive(Clone, Debug)]
struct CapturedHttpRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

enum MockHttpAction {
    Respond {
        status_line: &'static str,
        headers: Vec<(&'static str, String)>,
        body: Vec<u8>,
    },
    DropAfterRead,
}

async fn read_http_request<S>(stream: &mut S) -> CapturedHttpRequest
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut reader = BufReader::new(stream);
    let mut req_line = String::new();
    reader.read_line(&mut req_line).await.expect("req line");
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    let method = parts.first().copied().unwrap_or("").to_owned();
    let path = parts.get(1).copied().unwrap_or("").to_owned();

    let mut headers = BTreeMap::new();
    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await.expect("header line");
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_owned();
            if key == "content-length" {
                content_len = val.parse().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }
    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body).await.expect("req body");
    }
    CapturedHttpRequest {
        method,
        path,
        headers,
        body,
    }
}

async fn spawn_https_mock<F>(
    server_cfg: Arc<ServerConfig>,
    handler: F,
) -> (SocketAddr, tokio::task::JoinHandle<()>)
where
    F: Fn(CapturedHttpRequest) -> MockHttpAction + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let acceptor = TlsAcceptor::from(server_cfg);
    let handler = Arc::new(handler);

    let handle = tokio::spawn(async move {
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
                let req = read_http_request(&mut tls).await;
                match handler(req) {
                    MockHttpAction::DropAfterRead => {
                        drop(tls);
                    }
                    MockHttpAction::Respond {
                        status_line,
                        headers,
                        body,
                    } => {
                        let mut resp = format!("HTTP/1.1 {status_line}\r\n");
                        resp.push_str(&format!("Content-Length: {}\r\n", body.len()));
                        resp.push_str("Connection: close\r\n");
                        for (k, v) in headers {
                            resp.push_str(&format!("{k}: {v}\r\n"));
                        }
                        resp.push_str("\r\n");
                        let _ = tls.write_all(resp.as_bytes()).await;
                        let _ = tls.write_all(&body).await;
                        let _ = tls.flush().await;
                        let _ = tls.shutdown().await;
                    }
                }
            });
        }
    });
    (addr, handle)
}

fn dialer_for(client_cfg: Arc<ClientConfig>, addr: SocketAddr, timeout: Duration) -> EgressDialer {
    EgressDialer::new(EgressPolicy::default(), client_cfg, timeout)
        .expect("egress dialer")
        .with_pinned_override(addr)
}

// ---------------------------------------------------------------------------
// 1. Live TLS WebhookSender + EgressDialer response-cap & redirect tests

// obligation: C08-2, C08-4, D11-6, O36-1
#[tokio::test]
async fn live_tls_webhook_sender_hmac_redirects_retries_unknown_and_body_cap() {
    let (server_cfg, client_cfg) = generate_test_tls_materials(&["hooks.example.test"]);
    let secret = b"live-webhook-secret-0123456789abcdef";
    let secret_copy = secret.to_vec();
    let seen_delivery_ids: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_delivery_ids);

    let (addr, server) = spawn_https_mock(server_cfg, move |req| {
        if let Some(did) = req.headers.get(&HEADER_DELIVERY_ID.to_ascii_lowercase()) {
            seen_clone.lock().unwrap().push(did.clone());
        }
        match req.path.as_str() {
            "/ok" => {
                let sig = req
                    .headers
                    .get(&HEADER_SIGNATURE.to_ascii_lowercase())
                    .expect("sig header");
                let ts: i64 = req
                    .headers
                    .get(&HEADER_TIMESTAMP.to_ascii_lowercase())
                    .expect("ts header")
                    .parse()
                    .expect("ts int");
                let did = req
                    .headers
                    .get(&HEADER_DELIVERY_ID.to_ascii_lowercase())
                    .expect("did header");
                verify_webhook_signature(&secret_copy, sig, ts, ts + 5, did, &req.body)
                    .expect("server verified HMAC signature");
                MockHttpAction::Respond {
                    status_line: "200 OK",
                    headers: vec![("Soundpost-Receipt-ID", "rcpt-live-99".to_owned())],
                    body: b"{}".to_vec(),
                }
            }
            "/redirect" => MockHttpAction::Respond {
                status_line: "302 Found",
                headers: vec![("Location", "https://hooks.example.test/ok".to_owned())],
                body: Vec::new(),
            },
            "/retry-408" => MockHttpAction::Respond {
                status_line: "408 Request Timeout",
                headers: vec![],
                body: Vec::new(),
            },
            "/retry-503" => MockHttpAction::Respond {
                status_line: "503 Service Unavailable",
                headers: vec![("Retry-After", "45".to_owned())],
                body: Vec::new(),
            },
            "/drop" => MockHttpAction::DropAfterRead,
            "/huge" => MockHttpAction::Respond {
                status_line: "200 OK",
                headers: vec![],
                body: vec![b'A'; 4096],
            },
            _ => MockHttpAction::Respond {
                status_line: "404 Not Found",
                headers: vec![],
                body: Vec::new(),
            },
        }
    })
    .await;

    let dialer = dialer_for(client_cfg, addr, Duration::from_secs(3));
    let sender = WebhookSender::new(dialer.clone());
    let port = addr.port();
    let payload = br#"{"incident":"inc-42","state":"firing"}"#;

    // 200 OK with server-side HMAC verification + receipt capture.
    let ok_out = sender
        .send(
            &format!("https://hooks.example.test:{port}/ok"),
            secret,
            "del-live-1",
            1_750_000_000,
            payload,
        )
        .await;
    assert_eq!(
        ok_out,
        DeliveryOutcome::Accepted {
            provider_id: Some("rcpt-live-99".to_owned())
        }
    );

    // 302 redirect MUST be refused, never followed.
    let redir = sender
        .send(
            &format!("https://hooks.example.test:{port}/redirect"),
            secret,
            "del-live-2",
            1_750_000_000,
            payload,
        )
        .await;
    assert_eq!(
        redir,
        DeliveryOutcome::Terminal {
            code: "redirect_refused".to_owned()
        }
    );

    // 408 and 503 with Retry-After classify as Retry reusing exact delivery ID.
    let r408 = sender
        .send(
            &format!("https://hooks.example.test:{port}/retry-408"),
            secret,
            "del-live-retry",
            1_750_000_000,
            payload,
        )
        .await;
    assert_eq!(
        r408,
        DeliveryOutcome::Retry {
            code: "http_408".to_owned(),
            retry_after_ns: None,
        }
    );
    let r503 = sender
        .send(
            &format!("https://hooks.example.test:{port}/retry-503"),
            secret,
            "del-live-retry",
            1_750_000_010,
            payload,
        )
        .await;
    assert_eq!(
        r503,
        DeliveryOutcome::Retry {
            code: "http_503".to_owned(),
            retry_after_ns: Some(45 * 1_000_000_000),
        }
    );

    // Drop after write -> Unknown (never silently dropped).
    let dropped = sender
        .send(
            &format!("https://hooks.example.test:{port}/drop"),
            secret,
            "del-live-drop",
            1_750_000_020,
            payload,
        )
        .await;
    assert!(matches!(dropped, DeliveryOutcome::Unknown { .. }));

    // SSRF policy STILL blocks literal loopback URL even with pinned_override.
    let blocked = sender
        .send(
            &format!("https://127.0.0.1:{port}/ok"),
            secret,
            "del-live-ssrf",
            1_750_000_020,
            payload,
        )
        .await;
    assert_eq!(
        blocked,
        DeliveryOutcome::Terminal {
            code: "egress_blocked".to_owned()
        }
    );

    // Response body exceeding cap fails closed without OOM.
    let cap_err = dialer
        .send_https_capped(
            Method::GET,
            &format!("https://hooks.example.test:{port}/huge"),
            &[],
            Bytes::new(),
            512,
        )
        .await
        .expect_err("oversized body must fail");
    assert_eq!(
        cap_err,
        EgressHttpError::AfterWriteUnknown("response_too_large")
    );

    // Verify retry reused the exact same delivery ID on the wire.
    let ids = seen_delivery_ids.lock().unwrap();
    assert_eq!(
        ids.iter()
            .filter(|id| id.as_str() == "del-live-retry")
            .count(),
        2
    );

    server.abort();
}

// ---------------------------------------------------------------------------
// 2. Live TLS TelegramSender tests

// obligation: C08-4, D11-6
#[tokio::test]
async fn live_tls_telegram_sender_accepts_rate_limits_and_never_leaks_token() {
    let (server_cfg, client_cfg) = generate_test_tls_materials(&["api.telegram.org"]);
    let (addr, server) = spawn_https_mock(server_cfg, |req| {
        if req.path == "/botSECRET_OK_TOKEN/sendMessage" {
            MockHttpAction::Respond {
                status_line: "200 OK",
                headers: vec![("Content-Type", "application/json".to_owned())],
                body: br#"{"ok":true,"result":{"message_id":4242}}"#.to_vec(),
            }
        } else if req.path == "/botSECRET_429_TOKEN/sendMessage" {
            MockHttpAction::Respond {
                status_line: "429 Too Many Requests",
                headers: vec![("Content-Type", "application/json".to_owned())],
                body: br#"{"ok":false,"error_code":429,"parameters":{"retry_after":30}}"#.to_vec(),
            }
        } else {
            MockHttpAction::Respond {
                status_line: "302 Found",
                headers: vec![("Location", "https://api.telegram.org/other".to_owned())],
                body: Vec::new(),
            }
        }
    })
    .await;

    let dialer = dialer_for(client_cfg, addr, Duration::from_secs(3));
    let base = format!("https://api.telegram.org:{}", addr.port());
    let tg = TelegramSender::new(dialer, Some(&base)).expect("tg sender");

    let ok = tg
        .send_message("SECRET_OK_TOKEN", "-100999", "incident firing")
        .await;
    assert_eq!(
        ok,
        DeliveryOutcome::Accepted {
            provider_id: Some("4242".to_owned())
        }
    );

    let rl = tg
        .send_message("SECRET_429_TOKEN", "-100999", "incident firing")
        .await;
    assert_eq!(
        rl,
        DeliveryOutcome::Retry {
            code: "http_429".to_owned(),
            retry_after_ns: Some(30 * 1_000_000_000),
        }
    );
    assert!(!format!("{rl:?}").contains("SECRET_429_TOKEN"));

    let redir = tg
        .send_message("SECRET_REDIR_TOKEN", "-100999", "incident firing")
        .await;
    assert_eq!(
        redir,
        DeliveryOutcome::Terminal {
            code: "redirect_refused".to_owned()
        }
    );
    assert!(!format!("{redir:?}").contains("SECRET_REDIR_TOKEN"));

    server.abort();
}

// ---------------------------------------------------------------------------
// 3. Live TLS SmtpSender tests (ImplicitTls, StartTls, Downgrade, Injection, Post-DATA EOF, Timeout)

enum SmtpScenario {
    ImplicitPlainOk,
    StartTlsLoginOk,
    StartTlsDowngrade,
    StartTlsPipelinedInjection,
    ImplicitPostDataEof,
    StalledGreeting,
}

async fn spawn_smtp_mock(
    server_cfg: Arc<ServerConfig>,
    scenario: SmtpScenario,
) -> (
    SocketAddr,
    Arc<Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind smtp");
    let addr = listener.local_addr().expect("smtp addr");
    let acceptor = TlsAcceptor::from(server_cfg);
    let transcript = Arc::new(Mutex::new(Vec::new()));
    let tr = Arc::clone(&transcript);

    let handle = tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        match scenario {
            SmtpScenario::StalledGreeting => {
                tokio::time::sleep(Duration::from_secs(5)).await;
                drop(tcp);
            }
            SmtpScenario::StartTlsDowngrade => {
                let mut r = BufReader::new(tcp);
                let _ = r
                    .get_mut()
                    .write_all(b"220 mail.example.test ESMTP\r\n")
                    .await;
                let mut line = String::new();
                let _ = r.read_line(&mut line).await;
                // Advertises a substring-deceptive extension X-NOSTARTTLS, NOT STARTTLS.
                let _ = r
                    .get_mut()
                    .write_all(b"250-mail.example.test\r\n250 X-NOSTARTTLS\r\n")
                    .await;
            }
            SmtpScenario::StartTlsPipelinedInjection => {
                let mut r = BufReader::new(tcp);
                let _ = r
                    .get_mut()
                    .write_all(b"220 mail.example.test ESMTP\r\n")
                    .await;
                let mut line = String::new();
                let _ = r.read_line(&mut line).await;
                let _ = r
                    .get_mut()
                    .write_all(b"250-mail.example.test\r\n250 STARTTLS\r\n")
                    .await;
                line.clear();
                let _ = r.read_line(&mut line).await;
                // CVE-2021-41184: inject extra plaintext line right after 220 Ready.
                let _ = r
                    .get_mut()
                    .write_all(b"220 Ready to start TLS\r\n250 INJECTED\r\n")
                    .await;
                let _ = r.get_mut().flush().await;
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            SmtpScenario::StartTlsLoginOk => {
                let mut r = BufReader::new(tcp);
                let _ = r
                    .get_mut()
                    .write_all(b"220 mail.example.test ESMTP\r\n")
                    .await;
                let mut line = String::new();
                let _ = r.read_line(&mut line).await;
                let _ = r
                    .get_mut()
                    .write_all(b"250-mail.example.test\r\n250-SIZE 10485760\r\n250 STARTTLS\r\n")
                    .await;
                line.clear();
                let _ = r.read_line(&mut line).await;
                let _ = r.get_mut().write_all(b"220 Go ahead\r\n").await;
                let _ = r.get_mut().flush().await;
                let raw_tcp = r.into_inner();
                let Ok(tls) = acceptor.accept(raw_tcp).await else {
                    return;
                };
                run_mock_smtp_tls(tls, &tr, false, false).await;
            }
            SmtpScenario::ImplicitPlainOk => {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                run_mock_smtp_tls(tls, &tr, true, false).await;
            }
            SmtpScenario::ImplicitPostDataEof => {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                run_mock_smtp_tls(tls, &tr, true, true).await;
            }
        }
    });
    (addr, transcript, handle)
}

async fn run_mock_smtp_tls(
    tls: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    transcript: &Arc<Mutex<Vec<String>>>,
    send_greeting: bool,
    eof_after_data: bool,
) {
    let mut r = BufReader::new(tls);
    if send_greeting {
        let _ = r
            .get_mut()
            .write_all(b"220 mail.example.test ESMTP\r\n")
            .await;
    }
    let mut in_data = false;
    let mut auth_login_step = 0u8;
    loop {
        let mut line = String::new();
        let Ok(n) = r.read_line(&mut line).await else {
            break;
        };
        if n == 0 {
            break;
        }
        transcript.lock().unwrap().push(line.clone());
        if in_data {
            if line == ".\r\n" {
                in_data = false;
                if eof_after_data {
                    break;
                }
                let _ = r
                    .get_mut()
                    .write_all(b"250 2.0.0 Ok: queued as smtp-msg-77\r\n")
                    .await;
            }
            continue;
        }
        if auth_login_step == 1 {
            auth_login_step = 2;
            let _ = r.get_mut().write_all(b"334 UGFzc3dvcmQ6\r\n").await;
            continue;
        } else if auth_login_step == 2 {
            auth_login_step = 0;
            let _ = r.get_mut().write_all(b"235 2.7.0 Auth OK\r\n").await;
            continue;
        }
        let upper = line.to_ascii_uppercase();
        if upper.starts_with("EHLO ") {
            let _ = r
                .get_mut()
                .write_all(b"250-mail.example.test\r\n250 AUTH PLAIN LOGIN\r\n")
                .await;
        } else if upper.starts_with("AUTH PLAIN ") {
            let _ = r.get_mut().write_all(b"235 2.7.0 Auth OK\r\n").await;
        } else if upper.starts_with("AUTH LOGIN") {
            auth_login_step = 1;
            let _ = r.get_mut().write_all(b"334 VXNlcm5hbWU6\r\n").await;
        } else if upper.starts_with("MAIL FROM:") || upper.starts_with("RCPT TO:") {
            let _ = r.get_mut().write_all(b"250 2.1.0 Ok\r\n").await;
        } else if upper.starts_with("DATA") {
            in_data = true;
            let _ = r
                .get_mut()
                .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                .await;
        } else if upper.starts_with("QUIT") {
            let _ = r.get_mut().write_all(b"221 Bye\r\n").await;
            break;
        }
    }
}

// obligation: C08-2, C08-4, D11-6
#[tokio::test]
async fn live_tls_smtp_implicit_starttls_downgrade_injection_eof_and_timeout() {
    let (server_cfg, client_cfg) = generate_test_tls_materials(&["mail.example.test"]);

    // 1. ImplicitTls + AUTH PLAIN + RFC 5321 dot-stuffing.
    let (addr, tr, h1) =
        spawn_smtp_mock(Arc::clone(&server_cfg), SmtpScenario::ImplicitPlainOk).await;
    let sender = SmtpSender::new(
        SmtpConfig {
            host: "mail.example.test".to_owned(),
            port: addr.port(),
            tls_mode: SmtpTlsMode::ImplicitTls,
            auth_mode: SmtpAuthMode::Plain,
            from_addr: "alerts@example.test".to_owned(),
            username: "mailer".to_owned(),
            local_ehlo: "soundpost.test".to_owned(),
        },
        dialer_for(Arc::clone(&client_cfg), addr, Duration::from_secs(3)),
    )
    .expect("smtp implicit");
    let out = sender
        .send(
            "ops@example.test",
            Some("s3cret"),
            "Alert",
            "line1\n.dotline\nend",
        )
        .await;
    assert_eq!(
        out,
        DeliveryOutcome::Accepted {
            provider_id: Some("2.0.0 Ok: queued as smtp-msg-77".to_owned())
        }
    );
    assert!(
        tr.lock().unwrap().iter().any(|l| l == "..dotline\r\n"),
        "leading dot must be RFC 5321 dot-stuffed"
    );
    let _ = h1.await;

    // 2. StartTls + AUTH LOGIN.
    let (addr2, _, h2) =
        spawn_smtp_mock(Arc::clone(&server_cfg), SmtpScenario::StartTlsLoginOk).await;
    let sender2 = SmtpSender::new(
        SmtpConfig {
            host: "mail.example.test".to_owned(),
            port: addr2.port(),
            tls_mode: SmtpTlsMode::StartTls,
            auth_mode: SmtpAuthMode::Login,
            from_addr: "alerts@example.test".to_owned(),
            username: "mailer".to_owned(),
            local_ehlo: "soundpost.test".to_owned(),
        },
        dialer_for(Arc::clone(&client_cfg), addr2, Duration::from_secs(3)),
    )
    .expect("smtp starttls");
    let out2 = sender2
        .send(
            "ops@example.test",
            Some("s3cret"),
            "Alert",
            "hello starttls",
        )
        .await;
    assert!(matches!(out2, DeliveryOutcome::Accepted { .. }));
    let _ = h2.await;

    // 3. STARTTLS downgrade refused (X-NOSTARTTLS must NOT match STARTTLS).
    let (addr3, _, h3) =
        spawn_smtp_mock(Arc::clone(&server_cfg), SmtpScenario::StartTlsDowngrade).await;
    let sender3 = SmtpSender::new(
        SmtpConfig {
            host: "mail.example.test".to_owned(),
            port: addr3.port(),
            tls_mode: SmtpTlsMode::StartTls,
            auth_mode: SmtpAuthMode::None,
            from_addr: "alerts@example.test".to_owned(),
            username: String::new(),
            local_ehlo: "soundpost.test".to_owned(),
        },
        dialer_for(Arc::clone(&client_cfg), addr3, Duration::from_secs(3)),
    )
    .expect("smtp downgrade");
    let out3 = sender3
        .send("ops@example.test", None, "Alert", "body")
        .await;
    assert_eq!(
        out3,
        DeliveryOutcome::Terminal {
            code: "smtp_starttls_unsupported".to_owned()
        }
    );
    let _ = h3.await;

    // 4. STARTTLS pipelined plaintext injection refused (CVE-2021-41184).
    let (addr4, _, h4) = spawn_smtp_mock(
        Arc::clone(&server_cfg),
        SmtpScenario::StartTlsPipelinedInjection,
    )
    .await;
    let sender4 = SmtpSender::new(
        SmtpConfig {
            host: "mail.example.test".to_owned(),
            port: addr4.port(),
            tls_mode: SmtpTlsMode::StartTls,
            auth_mode: SmtpAuthMode::None,
            from_addr: "alerts@example.test".to_owned(),
            username: String::new(),
            local_ehlo: "soundpost.test".to_owned(),
        },
        dialer_for(Arc::clone(&client_cfg), addr4, Duration::from_secs(3)),
    )
    .expect("smtp inj");
    let out4 = sender4
        .send("ops@example.test", None, "Alert", "body")
        .await;
    assert_eq!(
        out4,
        DeliveryOutcome::Terminal {
            code: "smtp_starttls_pipelined_injection".to_owned()
        }
    );
    h4.abort();

    // 5. Post-DATA EOF -> Unknown (never silently retried or dropped).
    let (addr5, _, h5) =
        spawn_smtp_mock(Arc::clone(&server_cfg), SmtpScenario::ImplicitPostDataEof).await;
    let sender5 = SmtpSender::new(
        SmtpConfig {
            host: "mail.example.test".to_owned(),
            port: addr5.port(),
            tls_mode: SmtpTlsMode::ImplicitTls,
            auth_mode: SmtpAuthMode::None,
            from_addr: "alerts@example.test".to_owned(),
            username: String::new(),
            local_ehlo: "soundpost.test".to_owned(),
        },
        dialer_for(Arc::clone(&client_cfg), addr5, Duration::from_secs(3)),
    )
    .expect("smtp eof");
    let out5 = sender5
        .send("ops@example.test", None, "Alert", "body")
        .await;
    assert_eq!(
        out5,
        DeliveryOutcome::Unknown {
            code: "smtp_data_end_eof".to_owned()
        }
    );
    let _ = h5.await;

    // 6. Stalled greeting hits timeout cleanly instead of hanging forever.
    let (addr6, _, h6) =
        spawn_smtp_mock(Arc::clone(&server_cfg), SmtpScenario::StalledGreeting).await;
    let sender6 = SmtpSender::new(
        SmtpConfig {
            host: "mail.example.test".to_owned(),
            port: addr6.port(),
            tls_mode: SmtpTlsMode::StartTls,
            auth_mode: SmtpAuthMode::None,
            from_addr: "alerts@example.test".to_owned(),
            username: String::new(),
            local_ehlo: "soundpost.test".to_owned(),
        },
        dialer_for(client_cfg, addr6, Duration::from_millis(250)),
    )
    .expect("smtp timeout");
    let out6 = sender6
        .send("ops@example.test", None, "Alert", "body")
        .await;
    assert_eq!(
        out6,
        DeliveryOutcome::Retry {
            code: "smtp_greeting_failed".to_owned(),
            retry_after_ns: None,
        }
    );
    h6.abort();
}

// ---------------------------------------------------------------------------
// 4. Live TLS GitLabClient tests (exact marker filtering + idempotent adoption)

// obligation: O92-1
#[tokio::test]
async fn live_tls_gitlab_client_filters_fuzzy_search_and_adopts_exact_marker_idempotently() {
    let (server_cfg, client_cfg) = generate_test_tls_materials(&["gitlab.example.test"]);
    let created: Arc<Mutex<Vec<(u64, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let created_srv = Arc::clone(&created);

    let (addr, server) = spawn_https_mock(server_cfg, move |req| {
        assert_eq!(
            req.headers.get("private-token").map(String::as_str),
            Some("glpat-live-secret-token")
        );
        if req.method == "GET"
            && req
                .path
                .starts_with("/api/v4/projects/team%2Fapp/issues?search=")
        {
            let mut items = vec![serde_json::json!({
                "iid": 10,
                "web_url": "https://gitlab.example.test/team/app/-/issues/10",
                "description": "Unrelated issue mentioning soundpost-link:org-1:incident:OTHER"
            })];
            for (iid, desc) in created_srv.lock().unwrap().iter() {
                items.push(serde_json::json!({
                    "iid": iid,
                    "web_url": format!("https://gitlab.example.test/team/app/-/issues/{iid}"),
                    "description": desc,
                }));
            }
            MockHttpAction::Respond {
                status_line: "200 OK",
                headers: vec![("Content-Type", "application/json".to_owned())],
                body: serde_json::to_vec(&items).unwrap(),
            }
        } else if req.method == "POST" && req.path == "/api/v4/projects/team%2Fapp/issues" {
            let v: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            let desc = v["description"].as_str().unwrap().to_owned();
            let mut guard = created_srv.lock().unwrap();
            let iid = 100 + guard.len() as u64 + 1;
            guard.push((iid, desc));
            MockHttpAction::Respond {
                status_line: "201 Created",
                headers: vec![("Content-Type", "application/json".to_owned())],
                body: serde_json::to_vec(&serde_json::json!({
                    "iid": iid,
                    "web_url": format!("https://gitlab.example.test/team/app/-/issues/{iid}")
                }))
                .unwrap(),
            }
        } else {
            MockHttpAction::Respond {
                status_line: "404 Not Found",
                headers: vec![],
                body: Vec::new(),
            }
        }
    })
    .await;

    let dialer = dialer_for(client_cfg, addr, Duration::from_secs(3));
    let client = GitLabClient::new(
        &format!("https://gitlab.example.test:{}", addr.port()),
        "glpat-live-secret-token",
        dialer,
    )
    .expect("gitlab client");

    // First call: fuzzy search returns only unrelated issue #10 -> MUST NOT adopt #10; creates #101.
    let first = client
        .ensure_issue(
            "org-1", "incident", "inc-9", "team/app", "DB Down", "summary",
        )
        .await
        .expect("create issue");
    assert_eq!(first.iid, 101);

    // Second call: exact marker matches #101 -> adopts #101 idempotently without creating #102.
    let second = client
        .ensure_issue(
            "org-1", "incident", "inc-9", "team/app", "DB Down", "summary",
        )
        .await
        .expect("adopt issue");
    assert_eq!(second, first);
    assert_eq!(created.lock().unwrap().len(), 1);
    assert!(
        created.lock().unwrap()[0]
            .1
            .contains(&issue_marker("org-1", "incident", "inc-9"))
    );

    server.abort();
}

// ---------------------------------------------------------------------------
// 5. Live TLS S3Client tests (SigV4 wire verification, special-char encoding, 412/404/302)

// obligation: D7.3-6, C12-4
#[tokio::test]
async fn live_tls_s3_client_verifies_sigv4_special_char_encoding_exclusive_put_and_get() {
    let (server_cfg, client_cfg) = generate_test_tls_materials(&["s3.example.test"]);
    let store: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let store_srv = Arc::clone(&store);

    let (addr, server) = spawn_https_mock(server_cfg, move |req| {
        if req.path == "/sp-backups/redirect-key" {
            return MockHttpAction::Respond {
                status_line: "302 Found",
                headers: vec![("Location", "https://s3.example.test/elsewhere".to_owned())],
                body: Vec::new(),
            };
        }
        // Recompute expected SigV4 on server side to prove wire canonicalization matches!
        let host = req.headers.get("host").cloned().unwrap_or_default();
        let amz_date = req.headers.get("x-amz-date").cloned().unwrap_or_default();
        let mut extra: Vec<(&str, &str)> = Vec::new();
        let inm = req.headers.get("if-none-match").cloned();
        if let Some(ref v) = inm {
            extra.push(("if-none-match", v.as_str()));
        }
        let expected = sign_s3_v4(
            &req.method,
            &host,
            &req.path,
            "",
            &req.body,
            "us-east-1",
            "AKIAEXAMPLETST",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            &amz_date,
            &extra,
        )
        .expect("server sign");
        if req.headers.get("authorization") != Some(&expected.authorization) {
            return MockHttpAction::Respond {
                status_line: "403 Forbidden",
                headers: vec![],
                body: Vec::new(),
            };
        }

        let mut map = store_srv.lock().unwrap();
        match req.method.as_str() {
            "PUT" => {
                if inm.as_deref() == Some("*") && map.contains_key(&req.path) {
                    return MockHttpAction::Respond {
                        status_line: "412 Precondition Failed",
                        headers: vec![],
                        body: Vec::new(),
                    };
                }
                map.insert(req.path, req.body);
                MockHttpAction::Respond {
                    status_line: "200 OK",
                    headers: vec![],
                    body: Vec::new(),
                }
            }
            "GET" => match map.get(&req.path) {
                Some(data) => MockHttpAction::Respond {
                    status_line: "200 OK",
                    headers: vec![],
                    body: data.clone(),
                },
                None => MockHttpAction::Respond {
                    status_line: "404 Not Found",
                    headers: vec![],
                    body: Vec::new(),
                },
            },
            _ => MockHttpAction::Respond {
                status_line: "405 Method Not Allowed",
                headers: vec![],
                body: Vec::new(),
            },
        }
    })
    .await;

    let dialer = dialer_for(client_cfg, addr, Duration::from_secs(3));
    let client = S3Client::new(
        S3Config {
            endpoint_url: format!("https://s3.example.test:{}", addr.port()),
            region: "us-east-1".to_owned(),
            bucket: "sp-backups".to_owned(),
            access_key_id: "AKIAEXAMPLETST".to_owned(),
            secret_access_key: Zeroizing::new(
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned(),
            ),
        },
        dialer,
    )
    .expect("s3 client");

    // Key with spaces, '+', and '%' verifies RFC 3986 path encoding + SigV4 match.
    let key = "backups/2026 12/snap+1%test.bin";
    assert_eq!(
        encode_s3_uri_path("sp-backups", key).unwrap(),
        "/sp-backups/backups/2026%2012/snap%2B1%25test.bin"
    );
    let payload = b"encrypted-backup-bundle-bytes";
    client
        .put_exclusive(key, payload, "20261205T010203Z")
        .await
        .expect("put_exclusive ok");

    // Repeat put_exclusive returns Conflict (412).
    assert!(matches!(
        client.put_exclusive(key, payload, "20261205T010203Z").await,
        Err(WorkflowError::Conflict { .. })
    ));

    // GET reads exact bytes back.
    let fetched = client.get(key, "20261205T010204Z").await.expect("get ok");
    assert_eq!(fetched, payload);

    // Missing key returns NotFound (404).
    assert!(matches!(
        client.get("backups/missing.bin", "20261205T010204Z").await,
        Err(WorkflowError::NotFound(_))
    ));

    // Redirect on S3 is refused fail-closed.
    assert!(matches!(
        client.get("redirect-key", "20261205T010204Z").await,
        Err(WorkflowError::Forbidden("s3_redirect_refused"))
    ));

    server.abort();
}
