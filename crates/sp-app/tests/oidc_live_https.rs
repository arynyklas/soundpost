// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! End-to-end live loopback TLS 1.3 HTTPS OIDC tests covering:
//! - Live discovery (`/.well-known/openid-configuration`), PKCE S256 token exchange, JWKS fetch,
//!   and EdDSA JWT ID-token signature/claims verification via `ring` (`sp_auth::oidc`).
//! - Mapped subject -> verified `__Host-soundpost` session cookie (`GET /api/v1/session` 200).
//! - Single-use state replay protection (`401`).
//! - Unmapped subject -> fail-closed denial (`403`, no session cookie).
//! - Wrong issuer -> fail-closed denial (`401`, no session cookie).
//! - SSRF egress protection refusing cloud metadata / non-HTTPS / disallowed loopback.

#![forbid(unsafe_code)]

use core::time::Duration;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use rustls::crypto::ring::default_provider;
use rustls::{ServerConfig, SignatureScheme};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sp_app::{
    AppConfig, AppCore, BOOTSTRAP_TOKEN_FILE, EarlyHttpsListener, OsRng,
    generate_self_signed_cert_pem, https_request, write_private_file,
};
use sp_auth::oidc::{OidcDiscovery, OidcError, validate_oidc_url, verify_pkce_s256};
use sp_auth::password::PasswordParams;
use sp_model::{Id, RouteSlot};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

fn unique_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("soundpost-oidc-{tag}-{}", OsRng.random_hex(8)));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn base64url_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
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

fn pkcs8_ed25519(seed: [u8; 32]) -> Vec<u8> {
    // PKCS#8 v0 Ed25519 private key DER (RFC 8410)
    let mut out = vec![
        0x30, 0x2e, // SEQUENCE (46 bytes)
        0x02, 0x01, 0x00, // INTEGER 0
        0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, // SEQUENCE { OID 1.3.101.112 }
        0x04, 0x22, 0x04, 0x20, // OCTET STRING { OCTET STRING (32 bytes) }
    ];
    out.extend_from_slice(&seed);
    out
}

struct Ed25519JwtSigner {
    kid: String,
    signing_key: Arc<dyn rustls::sign::SigningKey>,
    pub_x_b64url: String,
}

impl Ed25519JwtSigner {
    fn generate(kid: &str) -> Self {
        let seed = OsRng.random_bytes::<32>();
        let pkcs8 = pkcs8_ed25519(seed);
        let provider = default_provider();
        let signing_key = provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8)))
            .expect("load Ed25519 signing key via ring");
        let spki = signing_key.public_key().expect("Ed25519 SPKI");
        let raw_pub = &spki.as_ref()[spki.as_ref().len() - 32..];
        let pub_x_b64url = base64url_encode(raw_pub);
        Self {
            kid: kid.to_owned(),
            signing_key,
            pub_x_b64url,
        }
    }

    fn sign_jwt(&self, claims: &serde_json::Value) -> String {
        let header = serde_json::json!({
            "alg": "EdDSA",
            "typ": "JWT",
            "kid": self.kid,
        });
        let h_b64 = base64url_encode(header.to_string().as_bytes());
        let p_b64 = base64url_encode(claims.to_string().as_bytes());
        let signing_input = format!("{h_b64}.{p_b64}");
        let signer = self
            .signing_key
            .choose_scheme(&[SignatureScheme::ED25519])
            .expect("Ed25519 signer");
        let sig = signer
            .sign(signing_input.as_bytes())
            .expect("sign JWT via ring");
        format!("{signing_input}.{}", base64url_encode(&sig))
    }

    fn jwks_json(&self) -> String {
        serde_json::json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "use": "sig",
                "alg": "EdDSA",
                "kid": self.kid,
                "x": self.pub_x_b64url,
            }]
        })
        .to_string()
    }
}

#[derive(Clone)]
struct PendingAuthCode {
    nonce: String,
    code_challenge: String,
    redirect_uri: String,
    client_id: String,
    subject: String,
    claim_issuer: String,
}

struct MockOidcIdp {
    issuer: String,
    codes: Arc<Mutex<BTreeMap<String, PendingAuthCode>>>,
    task: JoinHandle<()>,
}

impl MockOidcIdp {
    async fn start(cert_pem: &[u8], key_pem: &[u8]) -> Self {
        Self::start_with_host(cert_pem, key_pem, "127.0.0.1").await
    }

    async fn start_with_host(cert_pem: &[u8], key_pem: &[u8], issuer_host: &str) -> Self {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .expect("parse idp cert");
        let key = PrivateKeyDer::from_pem_slice(key_pem).expect("parse idp key");
        let server_cfg = ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls 1.3")
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("idp server cert");
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock idp");
        let port = listener.local_addr().expect("idp addr").port();
        let issuer = format!("https://{issuer_host}:{port}");
        let issuer_for_task = issuer.clone();
        let codes: Arc<Mutex<BTreeMap<String, PendingAuthCode>>> =
            Arc::new(Mutex::new(BTreeMap::new()));
        let codes_for_task = Arc::clone(&codes);
        let signer = Arc::new(Ed25519JwtSigner::generate("mock-ed25519-k1"));

        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let issuer = issuer_for_task.clone();
                let codes = Arc::clone(&codes_for_task);
                let signer = Arc::clone(&signer);
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let Some((method, path, body)) = read_http1_request(&mut tls).await else {
                        return;
                    };
                    let (status, resp_body) = match (method.as_str(), path.as_str()) {
                        ("GET", "/.well-known/openid-configuration") => (
                            200u16,
                            serde_json::json!({
                                "issuer": issuer,
                                "authorization_endpoint": format!("{issuer}/authorize"),
                                "token_endpoint": format!("{issuer}/token"),
                                "jwks_uri": format!("{issuer}/keys"),
                                "id_token_signing_alg_values_supported": ["EdDSA"],
                            })
                            .to_string(),
                        ),
                        ("GET", "/keys") => (200u16, signer.jwks_json()),
                        ("POST", "/token") => {
                            let form = parse_form_urlencoded(&String::from_utf8_lossy(&body));
                            let grant_type = form.get("grant_type").map(String::as_str);
                            let code = form.get("code").cloned().unwrap_or_default();
                            let verifier = form.get("code_verifier").cloned().unwrap_or_default();
                            let redirect_uri =
                                form.get("redirect_uri").cloned().unwrap_or_default();
                            let client_id = form.get("client_id").cloned().unwrap_or_default();
                            let pending = codes.lock().expect("codes lock").remove(&code);
                            match pending {
                                Some(p)
                                    if grant_type == Some("authorization_code")
                                        && p.redirect_uri == redirect_uri
                                        && p.client_id == client_id
                                        && verify_pkce_s256(&verifier, &p.code_challenge) =>
                                {
                                    let now_secs = std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .expect("unix time")
                                        .as_secs();
                                    let id_token = signer.sign_jwt(&serde_json::json!({
                                        "iss": p.claim_issuer,
                                        "sub": p.subject,
                                        "aud": p.client_id,
                                        "nonce": p.nonce,
                                        "exp": now_secs + 300,
                                        "iat": now_secs,
                                        "email": "mapped@example.test",
                                        "email_verified": true,
                                    }));
                                    (
                                        200u16,
                                        serde_json::json!({
                                            "access_token": "mock-access-token",
                                            "token_type": "Bearer",
                                            "id_token": id_token,
                                        })
                                        .to_string(),
                                    )
                                }
                                _ => (
                                    401u16,
                                    serde_json::json!({"error": "invalid_grant"}).to_string(),
                                ),
                            }
                        }
                        _ => (
                            404u16,
                            serde_json::json!({"error": "not_found"}).to_string(),
                        ),
                    };

                    let reply = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = tls.write_all(reply.as_bytes()).await;
                    let _ = tls.flush().await;
                    let _ = tls.shutdown().await;
                });
            }
        });

        Self {
            issuer,
            codes,
            task,
        }
    }

    fn issue_code(&self, auth_url: &str, subject: &str, claim_issuer: &str) -> (String, String) {
        let query = auth_url.split_once('?').expect("query params").1;
        let params = parse_form_urlencoded(query);
        let state = params.get("state").expect("state").clone();
        let nonce = params.get("nonce").expect("nonce").clone();
        let code_challenge = params
            .get("code_challenge")
            .expect("code_challenge")
            .clone();
        assert_eq!(
            params.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );
        let redirect_uri = params.get("redirect_uri").expect("redirect_uri").clone();
        let client_id = params.get("client_id").expect("client_id").clone();
        let code = format!("code-{}", OsRng.random_hex(16));
        self.codes.lock().expect("codes lock").insert(
            code.clone(),
            PendingAuthCode {
                nonce,
                code_challenge,
                redirect_uri,
                client_id,
                subject: subject.to_owned(),
                claim_issuer: claim_issuer.to_owned(),
            },
        );
        (state, code)
    }
}

impl Drop for MockOidcIdp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn read_http1_request<S: AsyncReadExt + Unpin>(
    stream: &mut S,
) -> Option<(String, String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos;
            break;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
    }
    let head = std::str::from_utf8(&buf[..header_end]).ok()?;
    let mut lines = head.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_length = v.trim().parse().unwrap_or(0);
        }
    }
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_length {
        let to_read = (content_length - body.len()).min(tmp.len());
        let n = stream.read(&mut tmp[..to_read]).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_length);
    Some((method, path, body))
}

fn parse_form_urlencoded(s: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for pair in s.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            out.insert(percent_decode(k), percent_decode(v));
        }
    }
    out
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn extract_cookie(set_cookie_headers: &[String], name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    for raw in set_cookie_headers {
        if let Some(rest) = raw.strip_prefix(&prefix) {
            let val = rest.split(';').next().unwrap_or("");
            if !val.is_empty() {
                return Some(val.to_owned());
            }
        }
    }
    None
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_loopback_https_oidc_discovery_token_jwks_and_subject_mapping() {
    let timeout = Duration::from_secs(10);
    let data_dir = unique_temp_dir("live-idp");
    let (cert_pem, key_pem) =
        generate_self_signed_cert_pem("127.0.0.1:0").expect("generate shared test cert");
    let cert_path = data_dir.join("server.crt");
    let key_path = data_dir.join("server.key");
    write_private_file(&cert_path, &cert_pem, 0o644).expect("write cert");
    write_private_file(&key_path, &key_pem, 0o600).expect("write key");

    // 1. Start real TLS 1.3 mock OIDC IdP on loopback.
    let idp = MockOidcIdp::start(&cert_pem, &key_pem).await;

    // 2. Start real Soundpost single-mode HTTPS server trusting the mock IdP's CA.
    let listener = EarlyHttpsListener::start("127.0.0.1:0", &cert_path, &key_path, "starting")
        .await
        .expect("start https listener");
    let base_url = format!("https://127.0.0.1:{}", listener.local_addr().port());

    let mut cfg = AppConfig::single(&data_dir);
    cfg.slots = vec![RouteSlot::new(0).expect("slot 0")];
    cfg.password_params = PasswordParams::fast_for_tests();
    let core = AppCore::open_host(cfg).await.expect("open AppCore");
    core.oidc.lock().expect("oidc lock").extra_ca_pem = Some(cert_pem.clone());
    listener.swap_router(core.build_router());

    // 3. Bootstrap instance admin, create org, create mapped user + org membership, configure SSO via AdminCommand.
    let boot_token = std::fs::read_to_string(data_dir.join(BOOTSTRAP_TOKEN_FILE))
        .expect("bootstrap token")
        .trim()
        .to_owned();
    let boot_resp = https_request(
        &base_url,
        &cert_pem,
        "POST",
        "/api/v1/bootstrap",
        &[("Content-Type", "application/json"), ("Origin", &base_url)],
        serde_json::json!({
            "Token": boot_token,
            "Email": "owner@example.test",
            "Password": "owner-password-2026!"
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("bootstrap");
    assert_eq!(boot_resp.status, 200);
    let boot_json: serde_json::Value = serde_json::from_slice(&boot_resp.body).expect("json");
    let admin_cookie = format!(
        "__Host-soundpost={}",
        extract_cookie(boot_resp.headers_all("set-cookie"), "__Host-soundpost")
            .expect("admin session cookie")
    );
    let admin_csrf = boot_json["csrf"].as_str().expect("csrf").to_owned();

    let read_orgs = https_request(
        &base_url,
        &cert_pem,
        "POST",
        "/api/v1/admin/read",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &admin_cookie),
            ("X-CSRF-Token", &admin_csrf),
        ],
        br#"{"kind":"organizations"}"#,
        timeout,
        64 * 1024,
    )
    .await
    .expect("read orgs");
    assert_eq!(read_orgs.status, 200);
    let rev0 =
        serde_json::from_slice::<serde_json::Value>(&read_orgs.body).expect("json")["revision"]
            .as_str()
            .expect("rev0")
            .to_owned();

    let create_org = https_request(
        &base_url,
        &cert_pem,
        "POST",
        "/api/v1/admin/commands",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &admin_cookie),
            ("X-CSRF-Token", &admin_csrf),
        ],
        serde_json::json!({
            "command_id": OsRng.random_id().to_string(),
            "expected_revision": rev0,
            "kind": "create_org",
            "payload": { "name": "OIDC Test Org" },
            "reason": "oidc test"
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("create org");
    assert_eq!(create_org.status, 200);
    let create_org_json: serde_json::Value =
        serde_json::from_slice(&create_org.body).expect("json");
    let org_id = create_org_json["affected_ids"][0]
        .as_str()
        .expect("org_id")
        .to_owned();
    let rev1 = create_org_json["revision"]
        .as_str()
        .expect("rev1")
        .to_owned();

    let mapped_user_id: Id = OsRng.random_id();
    let create_user = https_request(
        &base_url,
        &cert_pem,
        "POST",
        "/api/v1/admin/commands",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &admin_cookie),
            ("X-CSRF-Token", &admin_csrf),
        ],
        serde_json::json!({
            "command_id": OsRng.random_id().to_string(),
            "expected_revision": rev1,
            "org_id": org_id,
            "kind": "create_user",
            "payload": {
                "id": mapped_user_id.to_string(),
                "email": "oidc-mapped@example.test",
                "password": "unused-local-password-2026!"
            },
            "reason": "create oidc user"
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("create user");
    assert_eq!(create_user.status, 200);
    let rev2 =
        serde_json::from_slice::<serde_json::Value>(&create_user.body).expect("json")["revision"]
            .as_str()
            .expect("rev2")
            .to_owned();

    let add_member = https_request(
        &base_url,
        &cert_pem,
        "POST",
        "/api/v1/admin/commands",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &admin_cookie),
            ("X-CSRF-Token", &admin_csrf),
        ],
        serde_json::json!({
            "command_id": OsRng.random_id().to_string(),
            "expected_revision": rev2,
            "org_id": org_id,
            "kind": "add_member",
            "payload": { "user_id": mapped_user_id.to_string(), "org_admin": false },
            "reason": "add oidc user to org"
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("add member");
    assert_eq!(add_member.status, 200);
    let rev3 =
        serde_json::from_slice::<serde_json::Value>(&add_member.body).expect("json")["revision"]
            .as_str()
            .expect("rev3")
            .to_owned();

    let provider_id = OsRng.random_id().to_string();
    let configure_sso = https_request(
        &base_url,
        &cert_pem,
        "POST",
        "/api/v1/admin/commands",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &admin_cookie),
            ("X-CSRF-Token", &admin_csrf),
        ],
        serde_json::json!({
            "command_id": OsRng.random_id().to_string(),
            "expected_revision": rev3,
            "org_id": org_id,
            "kind": "sso",
            "payload": {
                "id": provider_id,
                "config": {
                    "Issuer": idp.issuer,
                    "ClientID": "soundpost-browser",
                    "RedirectURL": format!("{base_url}/api/v1/oidc/callback"),
                    "Subjects": {
                        "mapped-subject": mapped_user_id.to_string()
                    }
                }
            },
            "reason": "configure loopback oidc idp"
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("configure sso");
    assert_eq!(
        configure_sso.status,
        200,
        "configure sso failed: {}",
        String::from_utf8_lossy(&configure_sso.body)
    );

    // 4. Happy path: POST /api/v1/oidc/start -> mock IdP code -> GET /api/v1/oidc/callback -> session cookie!
    let start_body = serde_json::json!({
        "org_id": org_id,
        "provider_id": provider_id
    })
    .to_string();
    let start_resp = https_request(
        &base_url,
        &cert_pem,
        "POST",
        "/api/v1/oidc/start",
        &[("Content-Type", "application/json"), ("Origin", &base_url)],
        start_body.as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("oidc start");
    assert_eq!(
        start_resp.status,
        200,
        "oidc start failed: {}",
        String::from_utf8_lossy(&start_resp.body)
    );
    let binding_val = extract_cookie(
        start_resp.headers_all("set-cookie"),
        "__Host-soundpost-oidc",
    )
    .expect("oidc binding cookie");
    let binding_hdr = format!("__Host-soundpost-oidc={binding_val}");
    let auth_url =
        serde_json::from_slice::<serde_json::Value>(&start_resp.body).expect("json")["url"]
            .as_str()
            .expect("auth url")
            .to_owned();
    let (state, code) = idp.issue_code(&auth_url, "mapped-subject", &idp.issuer);

    let cb_path = format!("/api/v1/oidc/callback?state={state}&code={code}");
    let cb_resp = https_request(
        &base_url,
        &cert_pem,
        "GET",
        &cb_path,
        &[("Cookie", &binding_hdr)],
        &[],
        timeout,
        64 * 1024,
    )
    .await
    .expect("oidc callback");
    assert_eq!(
        cb_resp.status,
        200,
        "oidc callback failed: {}",
        String::from_utf8_lossy(&cb_resp.body)
    );
    let oidc_session_token = extract_cookie(cb_resp.headers_all("set-cookie"), "__Host-soundpost")
        .expect("verified __Host-soundpost session cookie");
    let oidc_cookie_hdr = format!("__Host-soundpost={oidc_session_token}");

    let sess_resp = https_request(
        &base_url,
        &cert_pem,
        "GET",
        "/api/v1/session",
        &[("Cookie", &oidc_cookie_hdr)],
        &[],
        timeout,
        64 * 1024,
    )
    .await
    .expect("session after oidc");
    assert_eq!(sess_resp.status, 200);
    let sess_json: serde_json::Value = serde_json::from_slice(&sess_resp.body).expect("json");
    assert_eq!(
        sess_json["user_id"].as_str(),
        Some(mapped_user_id.to_string().as_str())
    );

    // 5. Replay of the same state+code must fail closed (401, no session cookie).
    let replay_resp = https_request(
        &base_url,
        &cert_pem,
        "GET",
        &cb_path,
        &[("Cookie", &binding_hdr)],
        &[],
        timeout,
        64 * 1024,
    )
    .await
    .expect("oidc replay");
    assert_eq!(replay_resp.status, 401);
    assert!(
        extract_cookie(replay_resp.headers_all("set-cookie"), "__Host-soundpost").is_none(),
        "replayed callback must not issue a session cookie"
    );

    // 6. Unmapped subject -> 403 forbidden, no session cookie.
    let start_unmapped = https_request(
        &base_url,
        &cert_pem,
        "POST",
        "/api/v1/oidc/start",
        &[("Content-Type", "application/json"), ("Origin", &base_url)],
        start_body.as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("oidc start unmapped");
    assert_eq!(start_unmapped.status, 200);
    let binding_unmapped = format!(
        "__Host-soundpost-oidc={}",
        extract_cookie(
            start_unmapped.headers_all("set-cookie"),
            "__Host-soundpost-oidc"
        )
        .expect("binding cookie")
    );
    let auth_url_unmapped = serde_json::from_slice::<serde_json::Value>(&start_unmapped.body)
        .expect("json")["url"]
        .as_str()
        .expect("url")
        .to_owned();
    let (state_u, code_u) = idp.issue_code(&auth_url_unmapped, "unmapped-subject", &idp.issuer);
    let cb_unmapped = https_request(
        &base_url,
        &cert_pem,
        "GET",
        &format!("/api/v1/oidc/callback?state={state_u}&code={code_u}"),
        &[("Cookie", &binding_unmapped)],
        &[],
        timeout,
        64 * 1024,
    )
    .await
    .expect("oidc callback unmapped");
    assert_eq!(
        cb_unmapped.status,
        403,
        "unmapped subject must be denied with 403, got: {}",
        String::from_utf8_lossy(&cb_unmapped.body)
    );
    assert!(
        extract_cookie(cb_unmapped.headers_all("set-cookie"), "__Host-soundpost").is_none(),
        "unmapped subject must never receive a session cookie"
    );

    // 7. Wrong issuer claim in signed ID token -> 401 unauthenticated, no session cookie.
    let start_bad_iss = https_request(
        &base_url,
        &cert_pem,
        "POST",
        "/api/v1/oidc/start",
        &[("Content-Type", "application/json"), ("Origin", &base_url)],
        start_body.as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("oidc start bad iss");
    assert_eq!(start_bad_iss.status, 200);
    let binding_bad_iss = format!(
        "__Host-soundpost-oidc={}",
        extract_cookie(
            start_bad_iss.headers_all("set-cookie"),
            "__Host-soundpost-oidc"
        )
        .expect("binding cookie")
    );
    let auth_url_bad_iss = serde_json::from_slice::<serde_json::Value>(&start_bad_iss.body)
        .expect("json")["url"]
        .as_str()
        .expect("url")
        .to_owned();
    let (state_i, code_i) = idp.issue_code(
        &auth_url_bad_iss,
        "mapped-subject",
        "https://foreign.example.invalid",
    );
    let cb_bad_iss = https_request(
        &base_url,
        &cert_pem,
        "GET",
        &format!("/api/v1/oidc/callback?state={state_i}&code={code_i}"),
        &[("Cookie", &binding_bad_iss)],
        &[],
        timeout,
        64 * 1024,
    )
    .await
    .expect("oidc callback bad iss");
    assert_eq!(cb_bad_iss.status, 401);
    assert!(
        extract_cookie(cb_bad_iss.headers_all("set-cookie"), "__Host-soundpost").is_none(),
        "wrong issuer must never receive a session cookie"
    );

    // 8. SSRF protection: metadata, RFC 1918, non-HTTPS, and unconfigured loopback remain blocked.
    assert_eq!(
        validate_oidc_url("https://169.254.169.254/latest/meta-data", true),
        Err(OidcError::InvalidEndpoint)
    );
    assert_eq!(
        validate_oidc_url("https://10.0.0.1/token", true),
        Err(OidcError::InvalidEndpoint)
    );
    assert_eq!(
        validate_oidc_url("http://127.0.0.1:8443/token", true),
        Err(OidcError::InvalidEndpoint)
    );
    assert_eq!(
        validate_oidc_url("https://127.0.0.1:8443/token", false),
        Err(OidcError::InvalidEndpoint)
    );
    let ssrf_disc = serde_json::json!({
        "issuer": "https://idp.example.com",
        "authorization_endpoint": "https://idp.example.com/auth",
        "token_endpoint": "https://127.0.0.1:8443/token",
        "jwks_uri": "https://idp.example.com/keys"
    })
    .to_string();
    assert_eq!(
        OidcDiscovery::parse_and_validate_with_loopback(
            &ssrf_disc,
            "https://idp.example.com",
            true
        ),
        Err(OidcError::InvalidEndpoint),
        "non-loopback issuer must NEVER allow discovery endpoints pointing to loopback"
    );

    listener.shutdown().await.expect("shutdown listener");
    drop(core);
    let _ = std::fs::remove_dir_all(&data_dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_localhost_issuer_with_ipv4_only_idp_and_admin_command_guards() {
    let timeout = Duration::from_secs(10);
    let data_dir = unique_temp_dir("localhost-idp");
    let (cert_pem, key_pem) =
        generate_self_signed_cert_pem("127.0.0.1:0").expect("generate shared test cert");
    let cert_path = data_dir.join("server.crt");
    let key_path = data_dir.join("server.key");
    write_private_file(&cert_path, &cert_pem, 0o644).expect("write cert");
    write_private_file(&key_path, &key_pem, 0o600).expect("write key");

    // Mock IdP binds IPv4 127.0.0.1 only while advertising issuer `https://localhost:<port>`
    // (the exact web/e2e-harness setup that hits `::1` before `127.0.0.1` on dual-stack hosts).
    let idp = MockOidcIdp::start_with_host(&cert_pem, &key_pem, "localhost").await;

    let listener = EarlyHttpsListener::start("127.0.0.1:0", &cert_path, &key_path, "starting")
        .await
        .expect("start https listener");
    let base_url = format!("https://127.0.0.1:{}", listener.local_addr().port());

    let mut cfg = AppConfig::single(&data_dir);
    cfg.slots = vec![RouteSlot::new(0).expect("slot 0")];
    cfg.password_params = PasswordParams::fast_for_tests();
    let core = AppCore::open_host(cfg).await.expect("open AppCore");
    core.oidc.lock().expect("oidc lock").extra_ca_pem = Some(cert_pem.clone());
    listener.swap_router(core.build_router());

    let boot_token = std::fs::read_to_string(data_dir.join(BOOTSTRAP_TOKEN_FILE))
        .expect("bootstrap token")
        .trim()
        .to_owned();
    let boot_resp = https_request(
        &base_url,
        &cert_pem,
        "POST",
        "/api/v1/bootstrap",
        &[("Content-Type", "application/json"), ("Origin", &base_url)],
        serde_json::json!({
            "Token": boot_token,
            "Email": "owner@example.test",
            "Password": "owner-password-2026!"
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("bootstrap");
    assert_eq!(boot_resp.status, 200);
    let boot_json: serde_json::Value = serde_json::from_slice(&boot_resp.body).expect("json");
    let admin_cookie = format!(
        "__Host-soundpost={}",
        extract_cookie(boot_resp.headers_all("set-cookie"), "__Host-soundpost")
            .expect("admin session cookie")
    );
    let admin_csrf = boot_json["csrf"].as_str().expect("csrf").to_owned();

    // Helper: read current control revision.
    let read_rev = |cookie: String, csrf: String| {
        let base_url = base_url.clone();
        let cert_pem = cert_pem.clone();
        async move {
            let resp = https_request(
                &base_url,
                &cert_pem,
                "POST",
                "/api/v1/admin/read",
                &[
                    ("Content-Type", "application/json"),
                    ("Origin", &base_url),
                    ("Cookie", &cookie),
                    ("X-CSRF-Token", &csrf),
                ],
                br#"{"kind":"organizations"}"#,
                timeout,
                64 * 1024,
            )
            .await
            .expect("read orgs");
            assert_eq!(resp.status, 200);
            serde_json::from_slice::<serde_json::Value>(&resp.body).expect("json")["revision"]
                .as_str()
                .expect("revision")
                .to_owned()
        }
    };

    // Provision org + project using explicit caller IDs and payload-nested `reason` (real.ts shape).
    let org_id = OsRng.random_id().to_string();
    let rev = read_rev(admin_cookie.clone(), admin_csrf.clone()).await;
    let create_org = https_request(
        &base_url,
        &cert_pem,
        "POST",
        "/api/v1/admin/commands",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &admin_cookie),
            ("X-CSRF-Token", &admin_csrf),
        ],
        serde_json::json!({
            "command_id": OsRng.random_id().to_string(),
            "expected_revision": rev,
            "org_id": org_id,
            "kind": "create_org",
            "payload": { "name": "Localhost OIDC Org", "reason": "provision org" }
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("create org");
    assert_eq!(create_org.status, 200);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&create_org.body).expect("json")["affected_ids"]
            [0]
            .as_str(),
        Some(org_id.as_str())
    );

    let project_id = OsRng.random_id().to_string();
    let rev = read_rev(admin_cookie.clone(), admin_csrf.clone()).await;
    let create_proj = https_request(
        &base_url,
        &cert_pem,
        "POST",
        "/api/v1/admin/commands",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &admin_cookie),
            ("X-CSRF-Token", &admin_csrf),
        ],
        serde_json::json!({
            "command_id": OsRng.random_id().to_string(),
            "expected_revision": rev,
            "org_id": org_id,
            "kind": "create_project",
            "payload": { "id": project_id, "name": "P1", "reason": "provision project" }
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("create project");
    assert_eq!(create_proj.status, 200);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&create_proj.body).expect("json")
            ["affected_ids"][0]
            .as_str(),
        Some(project_id.as_str())
    );

    // Create a plain org-admin (NOT instance admin) and verify they CANNOT call `create_user`.
    let org_admin_id = OsRng.random_id().to_string();
    let rev = read_rev(admin_cookie.clone(), admin_csrf.clone()).await;
    let create_u = https_request(
        &base_url,
        &cert_pem,
        "POST",
        "/api/v1/admin/commands",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &admin_cookie),
            ("X-CSRF-Token", &admin_csrf),
        ],
        serde_json::json!({
            "command_id": OsRng.random_id().to_string(),
            "expected_revision": rev,
            "org_id": org_id,
            "kind": "create_user",
            "payload": {
                "id": org_admin_id,
                "email": "org-admin@example.test",
                "password": "org-admin-password-2026!",
                "reason": "create org admin"
            }
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("create org admin user");
    assert_eq!(create_u.status, 200);

    let rev = read_rev(admin_cookie.clone(), admin_csrf.clone()).await;
    let make_org_admin = https_request(
        &base_url,
        &cert_pem,
        "POST",
        "/api/v1/admin/commands",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &admin_cookie),
            ("X-CSRF-Token", &admin_csrf),
        ],
        serde_json::json!({
            "command_id": OsRng.random_id().to_string(),
            "expected_revision": rev,
            "org_id": org_id,
            "kind": "membership",
            "payload": {
                "user_id": org_admin_id,
                "enabled": true,
                "org_admin": true,
                "reason": "grant org admin"
            }
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("add org admin");
    assert_eq!(make_org_admin.status, 200);

    let oa_login = https_request(
        &base_url,
        &cert_pem,
        "POST",
        "/api/v1/login",
        &[("Content-Type", "application/json"), ("Origin", &base_url)],
        serde_json::json!({
            "Email": "org-admin@example.test",
            "Password": "org-admin-password-2026!",
            "Code": ""
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("org admin login");
    assert_eq!(oa_login.status, 200);
    let oa_cookie = format!(
        "__Host-soundpost={}",
        extract_cookie(oa_login.headers_all("set-cookie"), "__Host-soundpost")
            .expect("org admin cookie")
    );
    let oa_csrf =
        serde_json::from_slice::<serde_json::Value>(&oa_login.body).expect("json")["csrf"]
            .as_str()
            .expect("oa csrf")
            .to_owned();
    let rev = read_rev(oa_cookie.clone(), oa_csrf.clone()).await;
    let escalated = https_request(
        &base_url,
        &cert_pem,
        "POST",
        "/api/v1/admin/commands",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &oa_cookie),
            ("X-CSRF-Token", &oa_csrf),
        ],
        serde_json::json!({
            "command_id": OsRng.random_id().to_string(),
            "expected_revision": rev,
            "org_id": org_id,
            "kind": "create_user",
            "payload": {
                "id": OsRng.random_id().to_string(),
                "email": "unauthorized@example.test",
                "password": "should-fail-password-2026!",
                "reason": "must be refused"
            }
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("org admin create_user attempt");
    assert_eq!(
        escalated.status, 403,
        "non-instance-admin org admin must be refused on create_user"
    );

    // Verify Go/e2e wire format on POST /api/v1/sources (`kinds`, singular resource keys, explicit 32-hex source ID).
    let explicit_source_id = OsRng.random_id().to_string();
    let svc_id = OsRng.random_id().to_string();
    let env_id = OsRng.random_id().to_string();
    let bld_id = OsRng.random_id().to_string();
    let onboard_resp = https_request(
        &base_url,
        &cert_pem,
        "POST",
        "/api/v1/sources",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &admin_cookie),
            ("X-CSRF-Token", &admin_csrf),
        ],
        serde_json::json!({
            "command_id": OsRng.random_id().to_string(),
            "org": org_id,
            "project": project_id,
            "source": explicit_source_id,
            "browser": false,
            "origins": [],
            "expires_ns": "2000000000000000000",
            "policy": {
                "revision": "1",
                "enabled": true,
                "class": "structured",
                "kinds": ["metric", "log"],
                "templates": [{
                    "id": "signin",
                    "revision": "1",
                    "line": "User {name} signed in",
                    "severity": "info",
                    "fields": [{
                        "name": "name",
                        "type": "string",
                        "max_bytes": 128,
                        "sensitivity": "metadata",
                        "values": ["alice", "bob"]
                    }]
                }],
                "max_bytes": "1048576",
                "max_series": "1000",
                "replay": false,
                "resources": {
                    "service_id": [svc_id],
                    "environment_id": [env_id],
                    "build_id": [bld_id],
                    "instance_pseudonym": ["inst-01"]
                }
            },
            "reason": "go wire onboard"
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("onboard source");
    assert_eq!(
        onboard_resp.status,
        200,
        "source onboard failed: {}",
        String::from_utf8_lossy(&onboard_resp.body)
    );
    let onboard_json =
        serde_json::from_slice::<serde_json::Value>(&onboard_resp.body).expect("json");
    assert_eq!(
        onboard_json["source_id"].as_str(),
        Some(explicit_source_id.as_str())
    );
    assert_eq!(onboard_json["descriptor"]["slots"].as_u64(), Some(64));
    assert_eq!(
        onboard_json["policy"]["algorithm"].as_str(),
        Some("Ed25519")
    );
    assert!(
        onboard_json["trusted_keys"]
            .as_object()
            .is_some_and(|m| !m.is_empty()),
        "trusted_keys must be present on source onboard"
    );

    // Configure SSO with `https://localhost:<port>` issuer and verify full live flow.
    let provider_id = OsRng.random_id().to_string();
    let rev = read_rev(admin_cookie.clone(), admin_csrf.clone()).await;
    let sso_resp = https_request(
        &base_url,
        &cert_pem,
        "POST",
        "/api/v1/admin/commands",
        &[
            ("Content-Type", "application/json"),
            ("Origin", &base_url),
            ("Cookie", &admin_cookie),
            ("X-CSRF-Token", &admin_csrf),
        ],
        serde_json::json!({
            "command_id": OsRng.random_id().to_string(),
            "expected_revision": rev,
            "org_id": org_id,
            "kind": "sso",
            "payload": {
                "id": provider_id,
                "config": {
                    "Issuer": idp.issuer,
                    "ClientID": "soundpost-browser",
                    "RedirectURL": format!("{base_url}/api/v1/oidc/callback"),
                    "Subjects": { "mapped-subject": org_admin_id }
                },
                "reason": "configure localhost sso"
            }
        })
        .to_string()
        .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("configure localhost sso");
    assert_eq!(sso_resp.status, 200);

    let start_resp = https_request(
        &base_url,
        &cert_pem,
        "POST",
        "/api/v1/oidc/start",
        &[("Content-Type", "application/json"), ("Origin", &base_url)],
        serde_json::json!({ "org_id": org_id, "provider_id": provider_id })
            .to_string()
            .as_bytes(),
        timeout,
        64 * 1024,
    )
    .await
    .expect("oidc start localhost");
    assert_eq!(
        start_resp.status,
        200,
        "localhost OIDC start failed (dual-stack fallback regression): {}",
        String::from_utf8_lossy(&start_resp.body)
    );
    let binding_hdr = format!(
        "__Host-soundpost-oidc={}",
        extract_cookie(
            start_resp.headers_all("set-cookie"),
            "__Host-soundpost-oidc"
        )
        .expect("binding")
    );
    let auth_url =
        serde_json::from_slice::<serde_json::Value>(&start_resp.body).expect("json")["url"]
            .as_str()
            .expect("url")
            .to_owned();
    let (state, code) = idp.issue_code(&auth_url, "mapped-subject", &idp.issuer);
    let cb_resp = https_request(
        &base_url,
        &cert_pem,
        "GET",
        &format!("/api/v1/oidc/callback?state={state}&code={code}"),
        &[("Cookie", &binding_hdr)],
        &[],
        timeout,
        64 * 1024,
    )
    .await
    .expect("oidc callback localhost");
    assert_eq!(
        cb_resp.status,
        200,
        "localhost OIDC callback failed: {}",
        String::from_utf8_lossy(&cb_resp.body)
    );
    assert!(
        extract_cookie(cb_resp.headers_all("set-cookie"), "__Host-soundpost").is_some(),
        "expected session cookie from localhost OIDC callback"
    );

    listener.shutdown().await.expect("shutdown listener");
    drop(core);
    let _ = std::fs::remove_dir_all(&data_dir);
}
