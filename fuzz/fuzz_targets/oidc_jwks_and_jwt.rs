// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Phase 3 fuzz target (`I-g3-1`): `sp_auth::oidc` discovery, JWKS, RS256/ES256/EdDSA JWT
//! ID-token verification, PKCE S256, and `sp_auth::egress` SSRF URL & CIDR validator.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sp_auth::egress::{EgressPolicy, IpCidr};
use sp_auth::oidc::{
    DEFAULT_JWT_CLOCK_SKEW_SECS, IdTokenValidation, Jwk, JwkSet, OidcDiscovery,
    TrustedProxySelector, is_loopback_https_url, validate_oidc_url, verify_id_token,
    verify_pkce_s256,
};
use sp_sim::Wall;

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }
    let text = String::from_utf8_lossy(data);

    // 1. SSRF egress URL, CIDR, and trusted-proxy validation.
    let policy = EgressPolicy::strict_https();
    let _ = policy.validate_url(&text);
    let _ = is_loopback_https_url(&text);
    let _ = validate_oidc_url(&text, false);
    let _ = validate_oidc_url(&text, true);
    if let Ok(cidr) = IpCidr::parse(&text) {
        let _ = cidr.normalize();
    }
    let _ = TrustedProxySelector::from_cidrs(&[text.as_ref()]);

    // 2. OIDC discovery & PKCE verification.
    let _ = OidcDiscovery::parse_and_validate(&text, "https://idp.example.com");
    let _ = OidcDiscovery::parse_and_validate_with_loopback(&text, "https://127.0.0.1:8443", true);
    let mid = text.len() / 2;
    let (a, b) = text.split_at(text.floor_char_boundary(mid));
    let _ = verify_pkce_s256(a, b);

    // 3. JWKS parsing + JWT ID-token verification (both fuzzed JWKS and static RS256/ES256/EdDSA JWKs).
    let validation = IdTokenValidation {
        expected_issuer: "https://idp.example.com",
        expected_client_id: "soundpost-browser",
        expected_nonce: "fuzz-nonce",
        require_email_verified: false,
        now: Wall::from_nanos(1_765_000_000_000_000_000),
        clock_skew_secs: DEFAULT_JWT_CLOCK_SKEW_SECS,
    };

    if let Ok(jwks) = JwkSet::from_json(&text) {
        let _ = verify_id_token(a, &jwks, &validation);
    }

    // Split input on newline so fuzzer can supply `<jwks_json>\n<jwt>` together.
    if let Some((jwks_part, jwt_part)) = text.split_once('\n')
        && let Ok(jwks) = JwkSet::from_json(jwks_part)
    {
        let _ = verify_id_token(jwt_part, &jwks, &validation);
    }

    // Fixed multi-alg JWKS covering EdDSA (OKP Ed25519), ES256 (EC P-256), and RS256 (RSA).
    let static_jwks = JwkSet {
        keys: vec![
            Jwk {
                kty: "OKP".to_owned(),
                kid: Some("ed1".to_owned()),
                key_use: Some("sig".to_owned()),
                alg: Some("EdDSA".to_owned()),
                n: None,
                e: None,
                crv: Some("Ed25519".to_owned()),
                x: Some("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo".to_owned()),
                y: None,
            },
            Jwk {
                kty: "EC".to_owned(),
                kid: Some("ec1".to_owned()),
                key_use: Some("sig".to_owned()),
                alg: Some("ES256".to_owned()),
                n: None,
                e: None,
                crv: Some("P-256".to_owned()),
                x: Some("f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU".to_owned()),
                y: Some("x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0".to_owned()),
            },
            Jwk {
                kty: "RSA".to_owned(),
                kid: Some("rs1".to_owned()),
                key_use: Some("sig".to_owned()),
                alg: Some("RS256".to_owned()),
                n: Some("0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbIS".to_owned()),
                e: Some("AQAB".to_owned()),
                crv: None,
                x: None,
                y: None,
            },
        ],
    };
    let _ = verify_id_token(&text, &static_jwks, &validation);
});
