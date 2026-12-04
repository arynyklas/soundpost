// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Integration tests for `password`, `seal`, and `token`.

use core::time::Duration;

use sp_auth::Permission;
use sp_auth::password::{
    DEFAULT_ARGON2_M_COST_KIB, DEFAULT_ARGON2_P_COST, DEFAULT_ARGON2_T_COST, PasswordError,
    PasswordHash, PasswordParams, TotpSecret, generate_recovery_codes, hash_password,
    totp_code_at_step, totp_step, verify_and_consume_recovery_code, verify_password, verify_totp,
};
use sp_auth::seal::{EnvelopeKey, EnvelopeKeyRing, SealError, SealedEnvelope};
use sp_auth::token::{
    BootstrapTokenRecord, PublicBrowserKeyRecord, RawToken, ServerTokenRecord, SourceTokenRecord,
    TokenError, TokenHashKey, TokenKind, WORKER_ALLOWED_PERMISSIONS, derive_worker_principal,
    is_worker_permission_allowed, is_worker_principal,
};
use sp_model::Id;
use sp_sim::{DEFAULT_WALL_BASE, Seed, SimRng, Wall};

fn id(b: u8) -> Id {
    Id::from_bytes([b; 16]).expect("nonzero id")
}

// obligation: C02-5, D4-1
#[test]
fn argon2id_production_defaults_and_constant_time_verification() {
    let prod = PasswordParams::PRODUCTION;
    assert_eq!(prod.m_cost_kib(), DEFAULT_ARGON2_M_COST_KIB);
    assert_eq!(prod.m_cost_kib(), 65_536);
    assert_eq!(prod.t_cost(), DEFAULT_ARGON2_T_COST);
    assert_eq!(prod.t_cost(), 3);
    assert_eq!(prod.p_cost(), DEFAULT_ARGON2_P_COST);
    assert_eq!(prod.p_cost(), 1);
    assert_eq!(PasswordParams::default(), prod);

    // Run one real 64 MiB production Argon2id hash+verify to prove production params work end-to-end.
    let mut rng = SimRng::new(Seed(101));
    let pw = "correct-horse-battery-staple-2026!";
    let hash = hash_password(pw, PasswordParams::PRODUCTION, &mut rng).expect("prod hash");
    assert!(hash.as_str().starts_with("$argon2id$v=19$m=65536,t=3,p=1$"));
    assert_eq!(format!("{hash:?}"), "PasswordHash([REDACTED])");
    assert!(verify_password(pw, &hash));
    assert!(!verify_password("wrong-password-long-enough-1234", &hash));

    // Boundary password lengths and malformed hashes using fast test params.
    let fast = PasswordParams::fast_for_tests();
    assert_eq!(
        hash_password("too-short-15chr", fast, &mut rng),
        Err(PasswordError::InvalidLength)
    );
    assert_eq!(
        hash_password(&"a".repeat(1025), fast, &mut rng),
        Err(PasswordError::InvalidLength)
    );
    let min_pw = "a".repeat(16);
    let min_hash = hash_password(&min_pw, fast, &mut rng).expect("16-byte pw");
    assert!(verify_password(&min_pw, &min_hash));
    assert!(PasswordHash::parse("$argon2id$v=19$m=9999999,t=3,p=1$abc$def").is_err());
    assert!(PasswordHash::parse("not-a-phc-string").is_err());
}

// obligation: D4-1
#[test]
fn totp_rfc6238_vectors_window_and_replay_guard() {
    // RFC 6238 / RFC 4226 SHA-1 test vector: ASCII "12345678901234567890", T=59s (step 1) -> 287082 (6-digit).
    let rfc_secret = TotpSecret::from_bytes(b"12345678901234567890").expect("rfc secret");
    assert_eq!(totp_code_at_step(&rfc_secret, 59 / 30), "287082");
    assert_eq!(totp_code_at_step(&rfc_secret, 1_111_111_109 / 30), "081804");
    assert_eq!(totp_code_at_step(&rfc_secret, 1_234_567_890 / 30), "005924");
    assert_eq!(format!("{rfc_secret:?}"), "TotpSecret([REDACTED])");

    // Base32 round-trip.
    let mut rng = SimRng::new(Seed(202));
    let secret = TotpSecret::generate(&mut rng);
    let b32 = secret.to_base32();
    let decoded = TotpSecret::from_base32(&b32).expect("decode b32");
    assert_eq!(secret.expose_bytes(), decoded.expose_bytes());

    // ±1 window and strict replay-step guard.
    let wall = DEFAULT_WALL_BASE;
    let step = totp_step(wall);
    let prev_code = totp_code_at_step(&secret, step - 1);
    let curr_code = totp_code_at_step(&secret, step);
    let next_code = totp_code_at_step(&secret, step + 1);
    let far_code = totp_code_at_step(&secret, step + 2);

    assert_eq!(verify_totp(&secret, &prev_code, wall, None), Some(step - 1));
    assert_eq!(
        verify_totp(&secret, &prev_code, wall, Some(step - 1)),
        None,
        "replaying same step must fail"
    );
    assert_eq!(
        verify_totp(&secret, &curr_code, wall, Some(step - 1)),
        Some(step)
    );
    assert_eq!(
        verify_totp(&secret, &prev_code, wall, Some(step)),
        None,
        "older step after newer step must fail"
    );
    assert_eq!(
        verify_totp(&secret, &next_code, wall, Some(step)),
        Some(step + 1)
    );
    assert_eq!(verify_totp(&secret, &far_code, wall, None), None);
    assert_eq!(verify_totp(&secret, "12345", wall, None), None);
    assert_eq!(verify_totp(&secret, "abcdef", wall, None), None);
}

// obligation: D4-1
#[test]
fn recovery_codes_are_hmac_hashed_and_strictly_single_use() {
    let mut rng = SimRng::new(Seed(303));
    let hmac_key = [0x42u8; 32];
    let (plain, mut hashes) = generate_recovery_codes(&hmac_key, 10, &mut rng);
    assert_eq!(plain.len(), 10);
    assert_eq!(hashes.len(), 10);
    assert_eq!(format!("{:?}", hashes[0]), "RecoveryCodeHash([REDACTED])");

    assert!(verify_and_consume_recovery_code(
        &hmac_key,
        &plain[3],
        &mut hashes
    ));
    assert_eq!(hashes.len(), 9);
    // Replay of consumed code must fail.
    assert!(!verify_and_consume_recovery_code(
        &hmac_key,
        &plain[3],
        &mut hashes
    ));
    // Wrong key must fail.
    let wrong_key = [0x99u8; 32];
    assert!(!verify_and_consume_recovery_code(
        &wrong_key,
        &plain[0],
        &mut hashes
    ));
    // Unused code still succeeds.
    assert!(verify_and_consume_recovery_code(
        &hmac_key,
        &plain[0],
        &mut hashes
    ));
    assert_eq!(hashes.len(), 8);

    // Hex round-trip and constant-time PartialEq on RecoveryCodeHash.
    let hex = hashes[0].to_hex();
    let parsed = sp_auth::password::RecoveryCodeHash::from_hex(&hex).expect("hex round-trip");
    assert_eq!(parsed, hashes[0]);
    assert_ne!(parsed, hashes[1]);
}

// obligation: C02-5
#[test]
fn envelope_sealing_aad_tamper_rotation_and_redaction() {
    let mut rng = SimRng::new(Seed(404));
    let key1 = EnvelopeKey::generate(&mut rng);
    let key2 = EnvelopeKey::generate(&mut rng);
    assert_eq!(format!("{key1:?}"), "EnvelopeKey([REDACTED])");

    let env = key1
        .seal(
            "kek-2026-01",
            b"super-secret-webhook-key",
            b"org:1:dest:2",
            &mut rng,
        )
        .expect("seal");
    let compact = env.encode_compact().expect("compact");
    assert!(compact.starts_with("spenc:v1:kek-2026-01:"));
    let parsed = SealedEnvelope::decode_compact(&compact).expect("decode");
    assert_eq!(parsed, env);

    let plain = key1.open(&parsed, b"org:1:dest:2").expect("open");
    assert_eq!(plain.expose(), b"super-secret-webhook-key");
    assert_eq!(format!("{plain:?}"), "SecretBytes([REDACTED])");

    // Wrong AAD, wrong key, tampered ciphertext all fail closed.
    assert_eq!(
        key1.open(&parsed, b"org:1:dest:999").unwrap_err(),
        SealError::AuthenticationFailed
    );
    assert_eq!(
        key2.open(&parsed, b"org:1:dest:2").unwrap_err(),
        SealError::AuthenticationFailed
    );
    let mut tampered = parsed.clone();
    tampered.ciphertext[0] ^= 0x01;
    assert_eq!(
        key1.open(&tampered, b"org:1:dest:2").unwrap_err(),
        SealError::AuthenticationFailed
    );

    // Keyring rotation: old envelopes still open while new envelopes use the rotated active key.
    let mut ring = EnvelopeKeyRing::new("kek-1", EnvelopeKey::generate(&mut rng)).expect("ring");
    let old_env = ring.seal(b"secret-a", b"aad", &mut rng).expect("seal old");
    assert_eq!(old_env.key_id, "kek-1");
    ring.rotate("kek-2", EnvelopeKey::generate(&mut rng))
        .expect("rotate");
    let new_env = ring.seal(b"secret-b", b"aad", &mut rng).expect("seal new");
    assert_eq!(new_env.key_id, "kek-2");
    assert_eq!(ring.open(&old_env, b"aad").unwrap().expose(), b"secret-a");
    assert_eq!(ring.open(&new_env, b"aad").unwrap().expose(), b"secret-b");
}

// deferred-obligation (unlanded): O93-1
// obligation: C02-5, D4-3, O1-1
#[test]
fn tokens_prefixes_org_admin_ban_bootstrap_browser_and_worker_principal() {
    let mut rng = SimRng::new(Seed(505));
    let hash_key = TokenHashKey::generate(&mut rng);
    assert_eq!(format!("{hash_key:?}"), "TokenHashKey([REDACTED])");

    for (kind, prefix) in [
        (TokenKind::Server, "sp_srv_"),
        (TokenKind::Source, "sp_src_"),
        (TokenKind::PublicBrowser, "sp_pub_"),
        (TokenKind::Bootstrap, "sp_boot_"),
    ] {
        let raw = RawToken::generate(kind, &mut rng);
        assert!(raw.expose().starts_with(prefix));
        assert_eq!(TokenKind::from_raw(raw.expose()), Some(kind));
        assert!(format!("{raw:?}").contains("[REDACTED]"));
        assert!(!format!("{raw:?}").contains(raw.expose()));
    }

    let now = DEFAULT_WALL_BASE;
    let exp = Wall::from_nanos(now.as_nanos() + Duration::from_secs(3600).as_nanos() as u64);

    // O93-1: server tokens NEVER hold org.admin or instance.admin.
    assert_eq!(
        ServerTokenRecord::issue(
            id(1),
            id(10),
            id(20),
            [id(30)],
            [Permission::OrgAdmin],
            false,
            now,
            exp,
            &hash_key,
            &mut rng,
        )
        .unwrap_err(),
        TokenError::ForbiddenServerTokenPermission(Permission::OrgAdmin)
    );
    assert_eq!(
        ServerTokenRecord::issue(
            id(2),
            id(10),
            id(20),
            [id(30)],
            [Permission::InstanceAdmin],
            false,
            now,
            exp,
            &hash_key,
            &mut rng,
        )
        .unwrap_err(),
        TokenError::ForbiddenServerTokenPermission(Permission::InstanceAdmin)
    );

    // O1-1: worker principal cannot hold a server token.
    let worker_id = derive_worker_principal(id(10));
    assert!(is_worker_principal(worker_id));
    assert!(!is_worker_principal(id(20)));
    assert_ne!(
        derive_worker_principal(id(10)),
        derive_worker_principal(id(11))
    );
    assert_eq!(
        ServerTokenRecord::issue(
            id(3),
            id(10),
            worker_id,
            [id(30)],
            [Permission::TelemetryRead],
            false,
            now,
            exp,
            &hash_key,
            &mut rng,
        )
        .unwrap_err(),
        TokenError::ReservedWorkerPrincipal
    );
    for p in Permission::ALL {
        assert_eq!(
            is_worker_permission_allowed(p),
            WORKER_ALLOWED_PERMISSIONS.contains(&p)
        );
    }

    // Valid server token expires and revokes cleanly.
    let (_raw_srv, mut srv) = ServerTokenRecord::issue(
        id(4),
        id(10),
        id(20),
        [id(30)],
        [Permission::TelemetryRead],
        true,
        now,
        exp,
        &hash_key,
        &mut rng,
    )
    .expect("valid server token");
    assert!(srv.allows(id(10), id(30), Permission::TelemetryRead, now));
    assert!(!srv.allows(id(10), id(30), Permission::OrgAdmin, now));
    assert!(!srv.allows(id(10), id(31), Permission::TelemetryRead, now));
    assert!(!srv.allows(id(11), id(30), Permission::TelemetryRead, now));
    assert!(!srv.allows(id(10), id(30), Permission::TelemetryRead, exp));
    srv.revoke();
    assert!(!srv.allows(id(10), id(30), Permission::TelemetryRead, now));

    // C02-5: one-time bootstrap admin token.
    let (boot_raw, mut boot) = BootstrapTokenRecord::generate(&hash_key, &mut rng).expect("boot");
    assert!(boot.matches(boot_raw.expose(), &hash_key));
    assert!(!boot.matches("sp_boot_wrong", &hash_key));
    boot.consume(boot_raw.expose(), &hash_key)
        .expect("consume once");
    assert!(boot.is_consumed());
    assert_eq!(
        boot.consume(boot_raw.expose(), &hash_key).unwrap_err(),
        TokenError::BootstrapRejected
    );

    // D4-3: public browser write-only key requires exact HTTPS origins and never reads.
    assert_eq!(
        PublicBrowserKeyRecord::issue(
            id(5),
            id(10),
            id(30),
            id(40),
            vec!["https://*.example.com".to_owned()],
            100,
            &hash_key,
            &mut rng,
        )
        .unwrap_err(),
        TokenError::InvalidBrowserOrigin
    );
    let (_pub_raw, pub_key) = PublicBrowserKeyRecord::issue(
        id(6),
        id(10),
        id(30),
        id(40),
        vec!["https://app.example.com".to_owned()],
        120,
        &hash_key,
        &mut rng,
    )
    .expect("pub key");
    assert!(!pub_key.can_read());
    assert!(pub_key.allows_browser_ingest(id(10), id(30), "https://app.example.com"));
    assert!(!pub_key.allows_browser_ingest(id(10), id(30), "https://evil.example.com"));
    assert!(!pub_key.allows_browser_ingest(id(10), id(30), "http://app.example.com"));

    // Private source token (sp_src_): revocable, expiring, write-only, strictly scoped.
    let (src_raw, mut src_tok) =
        SourceTokenRecord::issue(id(7), id(10), id(30), id(41), now, exp, &hash_key, &mut rng)
            .expect("source token");
    assert!(src_raw.expose().starts_with("sp_src_"));
    assert!(!src_tok.can_read());
    assert!(src_tok.allows_source_ingest(id(10), id(30), id(41), now));
    assert!(!src_tok.allows_source_ingest(id(11), id(30), id(41), now));
    assert!(!src_tok.allows_source_ingest(id(10), id(31), id(41), now));
    assert!(!src_tok.allows_source_ingest(id(10), id(30), id(42), now));
    assert!(!src_tok.allows_source_ingest(id(10), id(30), id(41), exp));
    src_tok.revoke();
    assert!(!src_tok.allows_source_ingest(id(10), id(30), id(41), now));
}
