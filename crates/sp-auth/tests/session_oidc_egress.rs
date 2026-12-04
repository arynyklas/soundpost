// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Integration tests for `session`, `oidc`, and `egress`.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use core::time::Duration;
use std::collections::BTreeMap;

use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RSA_PKCS1_SHA256,
    RsaKeyPair,
};
use sp_auth::egress::{EgressError, EgressPolicy, IpCidr, valid_allowlist};
use sp_auth::oidc::{
    IdTokenValidation, Jwk, JwkSet, OidcDiscovery, OidcError, OidcProviderMapping,
    PendingOidcLimits, PendingOidcStore, PkcePair, TrustedProxySelector, verify_id_token,
    verify_pkce_s256,
};
use sp_auth::session::{
    LoginThrottle, SessionConfig, SessionError, SessionRecord, ThrottleConfig,
    build_clear_session_cookie, build_session_cookie,
};
use sp_model::Id;
use sp_sim::{Clock, DEFAULT_WALL_BASE, Mono, Seed, SimClock, SimRng, Wall};

fn id(b: u8) -> Id {
    Id::from_bytes([b; 16]).expect("nonzero id")
}

fn b64url(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    let (chunks, rem) = data.as_chunks::<3>();
    for c in chunks {
        let n = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
        out.push(TABLE[(n & 63) as usize] as char);
    }
    match rem {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        }
        _ => {}
    }
    out
}

fn b64_std_decode(s: &str) -> Vec<u8> {
    fn val(b: u8) -> u8 {
        match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("invalid base64 byte"),
        }
    }
    let clean: Vec<u8> = s
        .bytes()
        .filter(|&b| b != b'\n' && b != b'\r' && b != b' ')
        .collect();
    let mut out = Vec::new();
    for c in clean.as_chunks::<4>().0 {
        let a = u32::from(val(c[0]));
        let b = u32::from(val(c[1]));
        out.push(((a << 2) | (b >> 4)) as u8);
        if c[2] != b'=' {
            let cv = u32::from(val(c[2]));
            out.push((((b & 0xf) << 4) | (cv >> 2)) as u8);
            if c[3] != b'=' {
                let d = u32::from(val(c[3]));
                out.push((((cv & 0x3) << 6) | d) as u8);
            }
        }
    }
    out
}

fn parse_pkcs1_pub_der(der: &[u8]) -> (&[u8], &[u8]) {
    fn read_tlv(input: &[u8], expected_tag: u8) -> (&[u8], &[u8]) {
        assert_eq!(input[0], expected_tag);
        let (len, rest) = if input[1] < 0x80 {
            (usize::from(input[1]), &input[2..])
        } else {
            let nbytes = usize::from(input[1] & 0x7f);
            let mut len = 0usize;
            for &b in &input[2..2 + nbytes] {
                len = (len << 8) | usize::from(b);
            }
            (len, &input[2 + nbytes..])
        };
        (&rest[..len], &rest[len..])
    }
    let (seq, _) = read_tlv(der, 0x30);
    let (n_raw, rem) = read_tlv(seq, 0x02);
    let (e_raw, _) = read_tlv(rem, 0x02);
    fn strip(b: &[u8]) -> &[u8] {
        b.strip_prefix(&[0]).unwrap_or(b)
    }
    (strip(n_raw), strip(e_raw))
}

// Throwaway test-only RSA-2048 PKCS#1 DER key (never used in production).
const TEST_RSA_PKCS1_DER_B64: &str = "\
MIIEowIBAAKCAQEA2GwTgbqj9bXDNJ26qdhGhjB4cIYQFRDBCXbo3fUJ+jPuCgqs\
GF2zQ3x2aQwpTZVih219cOKlblrbfVHgKJnoB9yCUfVQf6GM0WDSS6dqtllwPxiO\
v876PSSN2qJXd1l/CfNMZ4c5yt9X7nbyiVJVDHSK6Qv+gmfmOE0lD4DIOOlrF792\
j7t+nDf5kpN5XQ1DyVjR2JxHxIYHyAJSC/+h5ZfhIr3sDLO1TNhZEkh0BswI+3iN\
AIOUl1PEu53pXMcKLXrQ09OQxcbv003vMQsB5Ll9zWPFwohR8uZAlVT//pelrTsb\
6V8PchDr/Bz25qYZYa4NoHQ3AtVvJg9Ydl1idQIDAQABAoIBADSfOrL9baZt1pPx\
khSAGM3B9Vbu0fQ9SaKCfiaR0SY8ADIC3EtkZRUQqz3pjhVmMDnbnneXNEA76Uh0\
YvucSHW44RsKedM+tZ2nXBq3D1RdNNSypOrwaZn6TF+Pv5KueRwzQy2dDKlOWvQJ\
iflnwnQv1iLKHs0YdDrWTx+Q4Z4seLiXLgD27JzZROKX3RyPlxXr+Q5C5NL7S45B\
M5gQi2y5HHZKzXLGfnqKNSAj+LZLlcSYx7BrSXr/Pe8Ow4oV1Bz5F12VVEgwghDw\
vOlQf+s2kWstbWxXFz2wSLehetD9gj36eNaZKdaa5pbphs7D2Y+MEO17gWDPxd5n\
9pnxOVUCgYEA78NHmrnWywy9Md23e9bcJ1Ctj2Rp3XS7vL0Hv5Xerw28p7vNDnHe\
+9aD2nJ2oUhfAGa0Lu2hGfr2/t3c1xqyxsIkhhsK3mMgBV3+21xhHgmDGVe+nqi4\
qzUAIBgC8a4FVyBYPbJnJMq7JggM9RLUCqDqvw0nL1p3R7PXnuTnphsCgYEA5xQk\
/AtHhpC38eFIqRgqZtAs8FMSOBf6QWD65VZ+dOc8/pSoi0LTjDCUaFos1dcU0XE0\
sPOGkjjf6i9awhQsvl603NczTt5n99E8zC3FY9pWTc/GE66AwvS4o75+gFajksFw\
thEFsY+5KnoLg2vV6HaMIZV2dueQ7Ori9uQN4q8CgYEApaWG7PED4tj0RWVnBNoW\
09q7blvzgBrMMcNvfP+wD8Uv17q6Gwa1BczY361BJIB5ki9iwSFPskFfMApcLwi1\
BvjOfxBj2+0kDFE6aJdUSYpM1s92VOtAWpiNc57jOdH+wokILef5tsORtN7PBOpz\
MLyoMkKGFgMscY9gotiG6o0CgYA4hUbel2uxUGiNs0rwgUatyzGSvt7v9X1yzGPS\
AKwBsCXNJ1NqbLgNzDwgoh3hWDBxYj0/IvHBhkPOpjKO0hx3m/alJcYY/nFzviwe\
zPtBB0Cg27dZTQ+VoAIhmxCaF5b+6G3HOranzb2+1AdI5/F0YLq55DMLtmxOZs2J\
EhMLZQKBgBHwg7FB7RlbJidK0Ki+GDsV0K5jqHetQXTIrp26ji32AxEgYQHDr5sU\
jbugkebmJPc7EOpAOLVh7jUEPuVLVxvN5hfeVFZDsaD2xiAtmK+Udu4unCHin/Xt\
MC5h446HlsXehIbU4Er8OGAY2kKHq1xblm27vOefUixMQDGgG7Qu";

// obligation: D4-1, O47-1
#[test]
fn session_lifecycle_rotation_cookie_and_throttle_saturation() {
    let mut rng = SimRng::new(Seed(601));
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    let cfg = SessionConfig {
        idle_timeout: Duration::from_secs(600),
        absolute_timeout: Duration::from_secs(3600),
        fresh_reauth_window: Duration::from_secs(300),
        cookie_name: "sp_session".to_owned(),
    };

    let (issued, mut rec) = SessionRecord::issue(id(1), id(2), clock.now_wall(), &cfg, &mut rng);
    assert!(
        rec.verify_token(issued.token.expose(), clock.now_wall(), &cfg)
            .is_ok()
    );
    assert!(rec.verify_csrf(&issued.csrf_token));
    assert!(!rec.verify_csrf("wrong-csrf"));
    assert!(rec.is_fresh(clock.now_wall(), &cfg));

    // Set-Cookie attributes.
    let cookie = build_session_cookie(
        &cfg.cookie_name,
        issued.token.expose(),
        cfg.absolute_timeout,
    )
    .expect("cookie");
    assert!(cookie.contains("; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=3600"));
    assert!(build_session_cookie("bad;name", "tok", Duration::from_secs(1)).is_err());
    let cleared = build_clear_session_cookie(&cfg.cookie_name).expect("clear");
    assert!(cleared.contains("sp_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0"));

    // Idle expiry after 600s without touch.
    clock.advance_to(Mono::from_nanos(600 * 1_000_000_000));
    assert_eq!(
        rec.validate(clock.now_wall(), &cfg),
        Err(SessionError::IdleExpired)
    );
    assert!(!rec.is_fresh(clock.now_wall(), &cfg));

    // Rotation revokes old session and mints fresh token/CSRF/reauth timestamp.
    let (rotated, rot_rec) = rec.rotate(id(3), clock.now_wall(), &cfg, &mut rng);
    assert_eq!(
        rec.validate(clock.now_wall(), &cfg),
        Err(SessionError::Revoked)
    );
    assert_ne!(rotated.token.expose(), issued.token.expose());
    assert_ne!(rotated.csrf_token, issued.csrf_token);
    assert!(rot_rec.is_fresh(clock.now_wall(), &cfg));

    // Absolute expiry after 3600s even if touched.
    let mut touched = rot_rec.clone();
    for step in 1..=6 {
        let t = (600 + step * 500) * 1_000_000_000;
        clock.advance_to(Mono::from_nanos(t));
        touched.touch(clock.now_wall());
    }
    clock.advance_to(Mono::from_nanos((600 + 3600) * 1_000_000_000));
    assert_eq!(
        touched.validate(clock.now_wall(), &cfg),
        Err(SessionError::AbsoluteExpired)
    );

    // O47-1: per-node login failure throttle + saturation defense (never evicts blocked keys).
    let tclock = SimClock::new(DEFAULT_WALL_BASE);
    let mut throttle = LoginThrottle::new(ThrottleConfig {
        window: Duration::from_secs(60),
        address_limit: 2,
        source_limit: 5,
        max_keys: 2,
        elevation_start_limit: 2,
        elevation_read_miss_limit: 2,
    });
    for user in ["a@example.com", "b@example.com"] {
        throttle.record_login_failure(user, Some("198.51.100.1"), &tclock);
        throttle.record_login_failure(user, Some("198.51.100.1"), &tclock);
    }
    // Both tracked keys are blocked; a 3rd key cannot evict them and is refused with RetryAfter.
    assert!(
        throttle
            .check_login("a@example.com", None, &tclock)
            .is_err()
    );
    assert!(
        throttle
            .check_login("c@example.com", None, &tclock)
            .is_err()
    );
    // Wall clock step backwards does NOT bypass monotonic throttle!
    tclock.step_wall(-1_000_000_000_000);
    assert!(
        throttle
            .check_login("a@example.com", None, &tclock)
            .is_err()
    );
    // Advancing monotonic clock past 60s window lifts the block.
    tclock.advance_to(Mono::from_nanos(61 * 1_000_000_000));
    assert!(throttle.check_login("a@example.com", None, &tclock).is_ok());
    assert!(throttle.check_login("c@example.com", None, &tclock).is_ok());
}

// obligation: D4-2, O6-4
#[test]
fn oidc_discovery_pkce_state_caps_and_trusted_proxy_selector() {
    let mut rng = SimRng::new(Seed(701));
    let now = DEFAULT_WALL_BASE;

    let disc_json = r#"{
        "issuer": "https://idp.example.com",
        "authorization_endpoint": "https://idp.example.com/oauth2/authorize",
        "token_endpoint": "https://idp.example.com/oauth2/token",
        "jwks_uri": "https://idp.example.com/.well-known/jwks.json",
        "id_token_signing_alg_values_supported": ["RS256", "ES256", "EdDSA"]
    }"#;
    let disc =
        OidcDiscovery::parse_and_validate(disc_json, "https://idp.example.com").expect("valid");
    assert_eq!(
        OidcDiscovery::parse_and_validate(disc_json, "https://other.example.com").unwrap_err(),
        OidcError::IssuerMismatch
    );
    // Non-HTTPS endpoint rejected.
    let http_disc = disc_json.replace(
        "https://idp.example.com/oauth2/token",
        "http://idp.example.com/token",
    );
    assert_eq!(
        OidcDiscovery::parse_and_validate(&http_disc, "https://idp.example.com").unwrap_err(),
        OidcError::InvalidEndpoint
    );

    // PKCE S256 verification.
    let pkce = PkcePair::generate(&mut rng);
    assert_eq!(pkce.method(), "S256");
    assert!(verify_pkce_s256(pkce.verifier(), pkce.challenge()));
    assert!(!verify_pkce_s256(
        "wrong-verifier-that-is-at-least-43-characters-long",
        pkce.challenge()
    ));

    // O6-4: Trusted proxy CIDR selector for X-Forwarded-For.
    let selector =
        TrustedProxySelector::from_cidrs(&["10.0.0.0/8", "192.168.1.0/24"]).expect("cidrs");
    let untrusted_peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));
    let trusted_peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
    // Untrusted peer cannot spoof X-Forwarded-For.
    assert_eq!(
        selector.select_client_ip(untrusted_peer, Some("203.0.113.7")),
        untrusted_peer
    );
    // Trusted proxy walks right-to-left skipping trusted hops; ignores attacker-prepended left IP.
    assert_eq!(
        selector.select_client_ip(
            trusted_peer,
            Some("198.51.100.1, 203.0.113.42, 192.168.1.10")
        ),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))
    );
    // IPv4-mapped IPv6 trusted hop and IPv6 client address.
    assert_eq!(
        selector.select_client_ip(trusted_peer, Some("2001:db8::5, ::ffff:192.168.1.10")),
        IpAddr::V6("2001:db8::5".parse::<Ipv6Addr>().unwrap())
    );
    // Malformed middle entry stops right-to-left walk at last valid trusted hop (never trusts left spoof).
    assert_eq!(
        selector.select_client_ip(trusted_peer, Some("198.51.100.1, not-an-ip, 192.168.1.10")),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))
    );
    // Zoned IPv6 and empty XFF fall back to peer.
    assert_eq!(
        selector.select_client_ip(trusted_peer, Some("fe80::1%eth0")),
        trusted_peer
    );
    assert_eq!(
        selector.select_client_ip(trusted_peer, Some("")),
        trusted_peer
    );

    // O6-4: Pending OIDC per-IP cap + global cap + single-use replay protection.
    let provider = OidcProviderMapping {
        provider_id: "corp-oidc".to_owned(),
        org_id: id(10),
        issuer: "https://idp.example.com".to_owned(),
        client_id: "sp-client".to_owned(),
        redirect_uri: "https://sp.example.com/api/v1/oidc/callback".to_owned(),
        require_email_verified: true,
        subject_to_user: BTreeMap::from([("sub-1".to_owned(), id(20))]),
        group_to_teams: BTreeMap::new(),
    };
    let mut store = PendingOidcStore::new(PendingOidcLimits {
        max_global: 3,
        max_per_source: 2,
        ttl: Duration::from_secs(300),
    });
    // Empty client_id or provider_id is rejected before allocating pending state.
    let mut bad_provider = provider.clone();
    bad_provider.client_id.clear();
    assert_eq!(
        store
            .start(&bad_provider, &disc, "bind-bad", None, now, &mut rng)
            .unwrap_err(),
        OidcError::InvalidEndpoint
    );
    let ip1 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
    let ip2 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2));
    let s1 = store
        .start(&provider, &disc, "bind-1", Some(ip1), now, &mut rng)
        .expect("start 1");
    let _s2 = store
        .start(&provider, &disc, "bind-2", Some(ip1), now, &mut rng)
        .expect("start 2");
    // 3rd from ip1 hits per-source cap (2).
    assert_eq!(
        store
            .start(&provider, &disc, "bind-3", Some(ip1), now, &mut rng)
            .unwrap_err(),
        OidcError::PendingCapacityExceeded
    );
    // 1st from ip2 succeeds (global = 3).
    let _s3 = store
        .start(&provider, &disc, "bind-4", Some(ip2), now, &mut rng)
        .expect("start 3");
    // 4th hits global cap (3).
    assert_eq!(
        store
            .start(&provider, &disc, "bind-5", Some(ip2), now, &mut rng)
            .unwrap_err(),
        OidcError::PendingCapacityExceeded
    );

    // Consuming state works once, redacts secrets in Debug, and replay fails.
    assert!(s1.authorization_url.contains("code_challenge_method=S256"));
    let consumed = store
        .consume_callback(&provider, &s1.state, "bind-1", now)
        .expect("consume");
    assert_eq!(consumed.nonce, s1.nonce);
    let dbg = format!("{consumed:?}");
    assert!(!dbg.contains(&consumed.pkce_verifier));
    assert!(!dbg.contains(&consumed.nonce));
    assert_eq!(
        store
            .consume_callback(&provider, &s1.state, "bind-1", now)
            .unwrap_err(),
        OidcError::InvalidState
    );
}

// obligation: D4-2
#[test]
fn oidc_jwt_verification_eddsa_es256_rs256_claims_and_explicit_mapping() {
    let sys_rng = SystemRandom::new();
    let now_secs = 1_700_000_000u64;
    let now = Wall::from_nanos(now_secs * 1_000_000_000);

    // 1. EdDSA (Ed25519) keypair + JWK
    let ed_pkcs8 = Ed25519KeyPair::generate_pkcs8(&sys_rng).expect("ed pkcs8");
    let ed_kp = Ed25519KeyPair::from_pkcs8(ed_pkcs8.as_ref()).expect("ed kp");
    let ed_jwk = Jwk {
        kty: "OKP".to_owned(),
        kid: Some("ed-1".to_owned()),
        key_use: Some("sig".to_owned()),
        alg: Some("EdDSA".to_owned()),
        n: None,
        e: None,
        crv: Some("Ed25519".to_owned()),
        x: Some(b64url(ed_kp.public_key().as_ref())),
        y: None,
    };

    // 2. ES256 (P-256) keypair + JWK
    let ec_pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &sys_rng).expect("ec pkcs8");
    let ec_kp = EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_FIXED_SIGNING,
        ec_pkcs8.as_ref(),
        &sys_rng,
    )
    .expect("ec kp");
    let ec_pub = ec_kp.public_key().as_ref();
    assert_eq!(ec_pub.len(), 65);
    assert_eq!(ec_pub[0], 0x04);
    let ec_jwk = Jwk {
        kty: "EC".to_owned(),
        kid: Some("ec-1".to_owned()),
        key_use: Some("sig".to_owned()),
        alg: Some("ES256".to_owned()),
        n: None,
        e: None,
        crv: Some("P-256".to_owned()),
        x: Some(b64url(&ec_pub[1..33])),
        y: Some(b64url(&ec_pub[33..65])),
    };

    let jwks = JwkSet {
        keys: vec![ed_jwk, ec_jwk],
    };

    let claims_json = serde_json::json!({
        "iss": "https://idp.example.com",
        "sub": "user-subject-42",
        "aud": "sp-client",
        "exp": now_secs + 600,
        "nbf": now_secs - 10,
        "nonce": "nonce-xyz",
        "email": "alice@example.com",
        "email_verified": true,
        "groups": ["sre"]
    })
    .to_string();

    let validation = IdTokenValidation {
        expected_issuer: "https://idp.example.com",
        expected_client_id: "sp-client",
        expected_nonce: "nonce-xyz",
        require_email_verified: true,
        now,
        clock_skew_secs: 30,
    };

    // Verify EdDSA signed JWT.
    let ed_hdr = b64url(br#"{"alg":"EdDSA","kid":"ed-1"}"#);
    let payload = b64url(claims_json.as_bytes());
    let ed_input = format!("{ed_hdr}.{payload}");
    let ed_sig = ed_kp.sign(ed_input.as_bytes());
    let ed_jwt = format!("{ed_input}.{}", b64url(ed_sig.as_ref()));
    let verified_ed = verify_id_token(&ed_jwt, &jwks, &validation).expect("ed verify");
    assert_eq!(verified_ed.sub, "user-subject-42");

    // Verify ES256 signed JWT.
    let ec_hdr = b64url(br#"{"alg":"ES256","kid":"ec-1"}"#);
    let ec_input = format!("{ec_hdr}.{payload}");
    let ec_sig = ec_kp.sign(&sys_rng, ec_input.as_bytes()).expect("ec sign");
    let ec_jwt = format!("{ec_input}.{}", b64url(ec_sig.as_ref()));
    let verified_ec = verify_id_token(&ec_jwt, &jwks, &validation).expect("ec verify");
    assert_eq!(verified_ec.sub, "user-subject-42");

    // 3. Real RS256 (RSA-2048) keypair + JWK positive and negative verification.
    let rsa_der = b64_std_decode(TEST_RSA_PKCS1_DER_B64);
    let rsa_kp = RsaKeyPair::from_der(&rsa_der).expect("rsa kp");
    let (rsa_n, rsa_e) = parse_pkcs1_pub_der(rsa_kp.public_key().as_ref());
    let rsa_jwk = Jwk {
        kty: "RSA".to_owned(),
        kid: Some("rsa-1".to_owned()),
        key_use: Some("sig".to_owned()),
        alg: Some("RS256".to_owned()),
        n: Some(b64url(rsa_n)),
        e: Some(b64url(rsa_e)),
        crv: None,
        x: None,
        y: None,
    };
    let rsa_jwks = JwkSet {
        keys: vec![rsa_jwk],
    };
    let rsa_hdr = b64url(br#"{"alg":"RS256","kid":"rsa-1"}"#);
    let rsa_input = format!("{rsa_hdr}.{payload}");
    let mut rsa_sig = vec![0u8; rsa_kp.public().modulus_len()];
    rsa_kp
        .sign(
            &RSA_PKCS1_SHA256,
            &sys_rng,
            rsa_input.as_bytes(),
            &mut rsa_sig,
        )
        .expect("rsa sign");
    let rsa_jwt = format!("{rsa_input}.{}", b64url(&rsa_sig));
    let verified_rsa = verify_id_token(&rsa_jwt, &rsa_jwks, &validation).expect("rsa verify");
    assert_eq!(verified_rsa.sub, "user-subject-42");

    // Tampered RS256 signature must fail.
    rsa_sig[0] ^= 0xff;
    let bad_rsa_jwt = format!("{rsa_input}.{}", b64url(&rsa_sig));
    assert_eq!(
        verify_id_token(&bad_rsa_jwt, &rsa_jwks, &validation).unwrap_err(),
        OidcError::InvalidSignature
    );

    // Reject alg=none, tampered payload, wrong nonce, expired token, unverified email.
    let none_jwt = format!(
        "{}.{payload}.{}",
        b64url(br#"{"alg":"none"}"#),
        b64url(b"sig")
    );
    assert_eq!(
        verify_id_token(&none_jwt, &jwks, &validation).unwrap_err(),
        OidcError::UnsupportedAlgorithm
    );
    assert_eq!(
        verify_id_token(
            &ed_jwt,
            &jwks,
            &IdTokenValidation {
                expected_nonce: "wrong-nonce",
                ..validation
            }
        )
        .unwrap_err(),
        OidcError::NonceMismatch
    );
    assert_eq!(
        verify_id_token(
            &ed_jwt,
            &jwks,
            &IdTokenValidation {
                now: Wall::from_nanos((now_secs + 1000) * 1_000_000_000),
                ..validation
            }
        )
        .unwrap_err(),
        OidcError::TokenExpired
    );

    // Explicit provider -> org mapping (no implicit email-domain join).
    let mapping = OidcProviderMapping {
        provider_id: "idp".to_owned(),
        org_id: id(10),
        issuer: "https://idp.example.com".to_owned(),
        client_id: "sp-client".to_owned(),
        redirect_uri: "https://sp.example.com/api/v1/oidc/callback".to_owned(),
        require_email_verified: true,
        subject_to_user: BTreeMap::from([("user-subject-42".to_owned(), id(20))]),
        group_to_teams: BTreeMap::from([("sre".to_owned(), vec![id(30)])]),
    };
    let resolved = mapping.resolve_identity(&verified_ed).expect("mapped");
    assert_eq!(resolved.org_id, id(10));
    assert_eq!(resolved.user_id, id(20));
    assert_eq!(resolved.mapped_teams, vec![id(30)]);

    let mut unmapped = verified_ed.clone();
    unmapped.sub = "stranger@example.com".to_owned();
    assert_eq!(
        mapping.resolve_identity(&unmapped).unwrap_err(),
        OidcError::UnmappedSubject
    );

    // Additional JWT claim & JWKS edge cases:
    let sign_ed = |hdr_json: &str, claims: serde_json::Value| {
        let h = b64url(hdr_json.as_bytes());
        let p = b64url(claims.to_string().as_bytes());
        let inp = format!("{h}.{p}");
        let sig = ed_kp.sign(inp.as_bytes());
        format!("{inp}.{}", b64url(sig.as_ref()))
    };

    // Single-audience JWT with mismatched `azp` must be rejected (OIDC Core §3.1.3.7).
    let bad_single_azp = sign_ed(
        r#"{"alg":"EdDSA","kid":"ed-1"}"#,
        serde_json::json!({
            "iss": "https://idp.example.com",
            "sub": "user-subject-42",
            "aud": "sp-client",
            "azp": "other-client",
            "exp": now_secs + 600,
            "nonce": "nonce-xyz",
            "email_verified": true
        }),
    );
    assert_eq!(
        verify_id_token(&bad_single_azp, &jwks, &validation).unwrap_err(),
        OidcError::AudienceMismatch
    );

    // Multi-audience JWT without `azp` or mismatched `azp` rejected; matching `azp` accepted.
    let multi_no_azp = sign_ed(
        r#"{"alg":"EdDSA","kid":"ed-1"}"#,
        serde_json::json!({
            "iss": "https://idp.example.com",
            "sub": "user-subject-42",
            "aud": ["sp-client", "second-aud"],
            "exp": now_secs + 600,
            "nonce": "nonce-xyz",
            "email_verified": true
        }),
    );
    assert_eq!(
        verify_id_token(&multi_no_azp, &jwks, &validation).unwrap_err(),
        OidcError::AudienceMismatch
    );
    let multi_ok_azp = sign_ed(
        r#"{"alg":"EdDSA","kid":"ed-1"}"#,
        serde_json::json!({
            "iss": "https://idp.example.com",
            "sub": "user-subject-42",
            "aud": ["sp-client", "second-aud"],
            "azp": "sp-client",
            "exp": now_secs + 600,
            "nonce": "nonce-xyz",
            "email_verified": true
        }),
    );
    assert!(verify_id_token(&multi_ok_azp, &jwks, &validation).is_ok());

    // Future `nbf` (beyond clock skew) rejected.
    let future_nbf = sign_ed(
        r#"{"alg":"EdDSA","kid":"ed-1"}"#,
        serde_json::json!({
            "iss": "https://idp.example.com",
            "sub": "user-subject-42",
            "aud": "sp-client",
            "exp": now_secs + 600,
            "nbf": now_secs + 120,
            "nonce": "nonce-xyz",
            "email_verified": true
        }),
    );
    assert_eq!(
        verify_id_token(&future_nbf, &jwks, &validation).unwrap_err(),
        OidcError::TokenNotYetValid
    );

    // `email_verified: false` rejected when required.
    let unverified_email = sign_ed(
        r#"{"alg":"EdDSA","kid":"ed-1"}"#,
        serde_json::json!({
            "iss": "https://idp.example.com",
            "sub": "user-subject-42",
            "aud": "sp-client",
            "exp": now_secs + 600,
            "nonce": "nonce-xyz",
            "email_verified": false
        }),
    );
    assert_eq!(
        verify_id_token(&unverified_email, &jwks, &validation).unwrap_err(),
        OidcError::EmailNotVerified
    );

    // JWKS key rotation without `kid`: multiple EdDSA keys, signed by second key.
    let ed2_pkcs8 = Ed25519KeyPair::generate_pkcs8(&sys_rng).expect("ed2 pkcs8");
    let ed2_kp = Ed25519KeyPair::from_pkcs8(ed2_pkcs8.as_ref()).expect("ed2 kp");
    let rotated_jwks = JwkSet {
        keys: vec![
            Jwk {
                kty: "OKP".to_owned(),
                kid: None,
                key_use: Some("sig".to_owned()),
                alg: Some("EdDSA".to_owned()),
                n: None,
                e: None,
                crv: Some("Ed25519".to_owned()),
                x: Some(b64url(ed2_kp.public_key().as_ref())),
                y: None,
            },
            Jwk {
                kty: "OKP".to_owned(),
                kid: None,
                key_use: Some("sig".to_owned()),
                alg: Some("EdDSA".to_owned()),
                n: None,
                e: None,
                crv: Some("Ed25519".to_owned()),
                x: Some(b64url(ed_kp.public_key().as_ref())),
                y: None,
            },
        ],
    };
    let no_kid_jwt = sign_ed(
        r#"{"alg":"EdDSA"}"#,
        serde_json::json!({
            "iss": "https://idp.example.com",
            "sub": "user-subject-42",
            "aud": "sp-client",
            "exp": now_secs + 600,
            "nonce": "nonce-xyz",
            "email_verified": true
        }),
    );
    assert!(verify_id_token(&no_kid_jwt, &rotated_jwks, &validation).is_ok());
}

// deferred-obligation (unlanded): C08-4, D11-6
#[test]
fn egress_ssrf_blocks_private_loopback_link_local_mapped_v6_and_redirects() {
    let policy = EgressPolicy::strict_https();

    // Public HTTPS URL and public IP allowed.
    let ok = policy
        .validate_url("https://hooks.example.com:8443/notify?k=1")
        .expect("public https");
    assert_eq!(ok.host, "hooks.example.com");
    assert_eq!(ok.port, Some(8443));
    assert!(policy.is_ip_allowed(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))));
    assert!(policy.is_ip_allowed(IpAddr::V6(
        "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()
    )));

    // Disallowed schemes, userinfo, fragments, redirects, localhost, obfuscated IPs.
    assert_eq!(
        policy
            .validate_url("http://hooks.example.com/notify")
            .unwrap_err(),
        EgressError::DisallowedScheme
    );
    assert_eq!(
        policy
            .validate_url("https://user:pass@hooks.example.com/")
            .unwrap_err(),
        EgressError::UserinfoForbidden
    );
    assert_eq!(
        policy
            .validate_url("https://hooks.example.com/#frag")
            .unwrap_err(),
        EgressError::FragmentForbidden
    );
    assert_eq!(
        policy
            .validate_redirect("https://hooks.example.com/next")
            .unwrap_err(),
        EgressError::RedirectsForbidden
    );
    assert_eq!(
        policy.validate_url("https://localhost/admin").unwrap_err(),
        EgressError::BlockedAddress
    );
    assert_eq!(
        policy.validate_url("https://2130706433/").unwrap_err(),
        EgressError::InvalidUrl
    );
    assert_eq!(
        policy.validate_url("https://0x7f000001/").unwrap_err(),
        EgressError::InvalidUrl
    );
    // Multi-dot trailing hostname and stray brackets / invalid bracketed IPv6 rejected.
    assert_eq!(
        policy
            .validate_url("https://hooks.example.com.../")
            .unwrap_err(),
        EgressError::InvalidUrl
    );
    assert_eq!(
        policy.validate_url("https://foo]bar/").unwrap_err(),
        EgressError::InvalidUrl
    );
    assert_eq!(
        policy
            .validate_url("https://[not-an-ipv6]:443/")
            .unwrap_err(),
        EgressError::InvalidUrl
    );

    // Every dangerous IP class blocked by default, including IPv4-mapped IPv6 bypasses.
    let blocked_ips = [
        "127.0.0.1",
        "0.0.0.0",
        "169.254.169.254",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "224.0.0.1",
        "::1",
        "::",
        "fe80::1",
        "fc00::1",
        "fd00:ec2::254",
        "ff02::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:10.1.2.3",
    ];
    for raw in blocked_ips {
        let ip: IpAddr = raw.parse().unwrap();
        assert!(!policy.is_ip_allowed(ip), "expected {raw} to be blocked");
    }
    assert_eq!(
        policy
            .validate_url("https://[::ffff:127.0.0.1]/")
            .unwrap_err(),
        EgressError::BlockedAddress
    );
    // Dual-record DNS (one public + one private) rejects the whole resolution.
    assert_eq!(
        policy
            .validate_resolved_ips(&[
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            ])
            .unwrap_err(),
        EgressError::BlockedAddress
    );

    // Operator allowlist lifts RFC 1918 private ranges, but NEVER loopback or link-local metadata.
    assert!(!valid_allowlist(&[IpCidr::parse("127.0.0.0/8").unwrap()]));
    assert!(!valid_allowlist(&[
        IpCidr::parse("169.254.169.254/32").unwrap()
    ]));
    assert!(!valid_allowlist(&[
        IpCidr::parse("::ffff:127.0.0.1/128").unwrap()
    ]));
    // IPv6 supernets covering ::ffff:0:0/96 (and thus ::ffff:127.0.0.1 etc.) MUST be refused!
    assert!(!valid_allowlist(&[IpCidr::parse("::fffe:0:0/95").unwrap()]));
    assert!(!valid_allowlist(&[IpCidr::parse("::fff0:0:0/92").unwrap()]));
    assert_eq!(
        EgressPolicy::strict_https()
            .with_allowlist(vec![IpCidr::parse("::fffe:0:0/95").unwrap()])
            .unwrap_err(),
        EgressError::AllowlistOverlapsNeverAllowed
    );
    let with_allow = EgressPolicy::strict_https()
        .with_allowlist(vec![IpCidr::parse("10.20.0.0/16").unwrap()])
        .expect("allow private");
    assert!(with_allow.is_ip_allowed(IpAddr::V4(Ipv4Addr::new(10, 20, 1, 5))));
    assert!(with_allow.is_ip_allowed(IpAddr::V6("::ffff:10.20.1.5".parse::<Ipv6Addr>().unwrap())));
    assert!(!with_allow.is_ip_allowed(IpAddr::V4(Ipv4Addr::new(10, 21, 1, 5))));
    assert!(!with_allow.is_ip_allowed(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
}
