// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

// Covers: C03-2 C09-2 D5-4 P-ingest-3

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use ring::signature::{Ed25519KeyPair, KeyPair};
use sp_control::registry::{
    Ed25519SigningMeta, SourceClassPolicy, SourceKind, SourceRecord, TypedSourcePolicyRecord,
};
use sp_ingest::{
    CAPTURE_POLICY_ALGORITHM, CAPTURE_POLICY_VERSION, CapturePolicyEnvelope, CapturePolicyPayload,
    EffectiveCapturePolicy, LocalCaptureBaseline, PolicyBinding, PolicyError, ROUTING_VERSION,
    ResourceRegistry, SourceFenceState, TrustedPolicyKeys, evaluate_capture_policy,
    key_id_for_public_key, resolve_source_grant,
};
use sp_model::{Code, Id, ROUTE_SLOTS, SIGNALS, Signal};
use sp_sim::{Clock, DEFAULT_WALL_BASE, Mono, SimClock};

fn id(b: u8) -> Id {
    Id::from_bytes([b; 16]).unwrap()
}

fn deterministic_keypair(seed_byte: u8) -> Ed25519KeyPair {
    let seed = [seed_byte; 32];
    Ed25519KeyPair::from_seed_unchecked(&seed).unwrap()
}

fn sample_payload(now_ns: u64, revision: u64) -> CapturePolicyPayload {
    let signals: BTreeSet<Signal> = [
        Signal::Error,
        Signal::Log,
        Signal::Span,
        Signal::ReplayChunk,
    ]
    .into_iter()
    .collect();
    CapturePolicyPayload::build(
        id(1),
        id(2),
        id(3),
        revision,
        now_ns + 60_000_000_000,
        true,
        true,
        false,
        &signals,
        true,
    )
    .unwrap()
}

// obligation: C09-2, D5-4, P-ingest-3
#[test]
fn ed25519_policy_envelope_sign_verify_and_local_narrowing() {
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    let now_ns = clock.now_wall().as_nanos();
    let kp = deterministic_keypair(0x42);

    let mut trusted = TrustedPolicyKeys::new();
    let key_id = trusted.insert_keypair(&kp).unwrap();
    let pk_arr: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
    assert_eq!(key_id, key_id_for_public_key(&pk_arr));

    let payload = sample_payload(now_ns, 3);
    assert!(!payload.bodies);
    assert!(payload.errors && payload.logs && payload.traces && payload.replay);
    assert!(!payload.jobs && !payload.loss);

    let envelope = CapturePolicyEnvelope::sign(&payload, &key_id, &kp).unwrap();
    assert_eq!(envelope.version, CAPTURE_POLICY_VERSION);
    assert_eq!(envelope.algorithm, CAPTURE_POLICY_ALGORITHM);

    // Wire JSON roundtrip of envelope.
    let wire = envelope.encode_canonical_json().unwrap();
    let decoded = CapturePolicyEnvelope::decode_json(&wire).unwrap();
    assert_eq!(decoded, envelope);

    let binding = PolicyBinding {
        org: id(1),
        project: id(2),
        source: id(3),
        min_revision: Some(2),
    };
    let verified = decoded.verify(&trusted, &binding, &clock).unwrap();
    assert_eq!(verified, payload);

    // Local deployment baseline can ONLY narrow, never widen (replay off by default).
    let default_baseline = LocalCaptureBaseline::default();
    let (eff, err) = evaluate_capture_policy(
        Some(&decoded),
        &trusted,
        &binding,
        &default_baseline,
        &clock,
    );
    assert!(err.is_none());
    assert!(eff.errors && eff.logs && eff.traces);
    assert!(!eff.jobs && !eff.loss);
    assert!(!eff.masked_replay, "replay must require local opt-in too");
    assert!(!eff.bodies && !eff.heap_dumps && !eff.arbitrary_getters && !eff.unmasked_replay);

    // Explicit local opt-in allows masked replay when server policy also enables it, while
    // forbidden capabilities remain permanently false.
    let opt_in = LocalCaptureBaseline {
        allow_logs: false,
        allow_masked_replay: true,
        ..LocalCaptureBaseline::default()
    };
    let (eff2, err2) = evaluate_capture_policy(Some(&decoded), &trusted, &binding, &opt_in, &clock);
    assert!(err2.is_none());
    assert!(!eff2.logs, "local baseline narrowed logs to false");
    assert!(eff2.masked_replay);
    assert!(!eff2.bodies && !eff2.heap_dumps && !eff2.arbitrary_getters && !eff2.unmasked_replay);
}

// obligation: C09-2, D5-4
#[test]
fn policy_verification_fails_closed_on_unknown_key_bad_sig_mismatch_and_expiry() {
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    let now_ns = clock.now_wall().as_nanos();
    let kp_trusted = deterministic_keypair(0x11);
    let kp_other = deterministic_keypair(0x22);

    let mut trusted = TrustedPolicyKeys::new();
    let key_id = trusted.insert_keypair(&kp_trusted).unwrap();

    let payload = sample_payload(now_ns, 5);
    let envelope = CapturePolicyEnvelope::sign(&payload, &key_id, &kp_trusted).unwrap();
    let binding = PolicyBinding {
        org: id(1),
        project: id(2),
        source: id(3),
        min_revision: Some(5),
    };
    let baseline = LocalCaptureBaseline {
        allow_masked_replay: true,
        ..LocalCaptureBaseline::default()
    };

    // 1. Unavailable policy -> fail closed.
    let (eff, err) = evaluate_capture_policy(None, &trusted, &binding, &baseline, &clock);
    assert_eq!(eff, EffectiveCapturePolicy::disabled());
    assert_eq!(err, Some(PolicyError::Unavailable));

    // 2. Unknown key_id -> fail closed.
    let mut bad_key = envelope.clone();
    bad_key.key_id = "deadbeef".to_owned();
    let (eff, err) = evaluate_capture_policy(Some(&bad_key), &trusted, &binding, &baseline, &clock);
    assert_eq!(eff, EffectiveCapturePolicy::disabled());
    assert_eq!(err, Some(PolicyError::UnknownKey));

    // 3. Signature from untrusted key under trusted key_id -> InvalidSignature, fail closed.
    let forged = CapturePolicyEnvelope::sign(&payload, &key_id, &kp_other).unwrap();
    let (eff, err) = evaluate_capture_policy(Some(&forged), &trusted, &binding, &baseline, &clock);
    assert_eq!(eff, EffectiveCapturePolicy::disabled());
    assert_eq!(err, Some(PolicyError::InvalidSignature));

    // 4. Scope/project/source mismatch -> ScopeMismatch, fail closed.
    let wrong_source_binding = PolicyBinding {
        source: id(99),
        ..binding
    };
    let (eff, err) = evaluate_capture_policy(
        Some(&envelope),
        &trusted,
        &wrong_source_binding,
        &baseline,
        &clock,
    );
    assert_eq!(eff, EffectiveCapturePolicy::disabled());
    assert_eq!(err, Some(PolicyError::ScopeMismatch));

    // 5. Stale revision -> StaleRevision, fail closed.
    let higher_rev_binding = PolicyBinding {
        min_revision: Some(6),
        ..binding
    };
    let (eff, err) = evaluate_capture_policy(
        Some(&envelope),
        &trusted,
        &higher_rev_binding,
        &baseline,
        &clock,
    );
    assert_eq!(eff, EffectiveCapturePolicy::disabled());
    assert_eq!(err, Some(PolicyError::StaleRevision));

    // 6. Expiry enforced via SimClock: advancing past expires_ns disables optional capture.
    clock.advance_to(Mono::ZERO.plus(Duration::from_secs(60)));
    let (eff, err) =
        evaluate_capture_policy(Some(&envelope), &trusted, &binding, &baseline, &clock);
    assert_eq!(eff, EffectiveCapturePolicy::disabled());
    assert_eq!(err, Some(PolicyError::Expired));
}

// obligation: D5-4, C09-2
#[test]
fn remote_policy_cannot_enable_bodies_heap_dumps_getters_or_unmasked_replay() {
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    let now_ns = clock.now_wall().as_nanos();
    let kp = deterministic_keypair(0x55);
    let mut trusted = TrustedPolicyKeys::new();
    let key_id = trusted.insert_keypair(&kp).unwrap();
    let binding = PolicyBinding {
        org: id(1),
        project: id(2),
        source: id(3),
        min_revision: None,
    };

    // Helper: manually sign raw canonical bytes with the trusted key to simulate a malicious
    // server attempting to turn on forbidden remote capabilities.
    let sign_raw = |raw: &[u8]| -> CapturePolicyEnvelope {
        let sig = kp.sign(raw);
        let b64 = |b: &[u8]| {
            // Build via CapturePolicyEnvelope by reusing standard base64url alphabet.
            const T: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            let mut out = String::new();
            let (chunks, rem) = b.as_chunks::<3>();
            for c in chunks {
                let n = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
                out.push(T[((n >> 18) & 63) as usize] as char);
                out.push(T[((n >> 12) & 63) as usize] as char);
                out.push(T[((n >> 6) & 63) as usize] as char);
                out.push(T[(n & 63) as usize] as char);
            }
            match rem {
                [a] => {
                    let n = u32::from(*a) << 16;
                    out.push(T[((n >> 18) & 63) as usize] as char);
                    out.push(T[((n >> 12) & 63) as usize] as char);
                }
                [a, b] => {
                    let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
                    out.push(T[((n >> 18) & 63) as usize] as char);
                    out.push(T[((n >> 12) & 63) as usize] as char);
                    out.push(T[((n >> 6) & 63) as usize] as char);
                }
                _ => {}
            }
            out
        };
        CapturePolicyEnvelope {
            version: 1,
            algorithm: "Ed25519".to_owned(),
            key_id: key_id.clone(),
            payload: b64(raw),
            signature: b64(sig.as_ref()),
        }
    };

    let exp = now_ns + 60_000_000_000;

    // 1. `bodies: true` even with a valid signature MUST fail closed!
    let with_bodies = format!(
        "{{\"bodies\":true,\"errors\":true,\"expires_ns\":\"{exp}\",\"jobs\":false,\"logs\":true,\"loss\":false,\"org\":\"{}\",\"project\":\"{}\",\"replay\":false,\"revision\":\"1\",\"source\":\"{}\",\"traces\":false,\"version\":1}}",
        id(1),
        id(2),
        id(3),
    );
    let env_bodies = sign_raw(with_bodies.as_bytes());
    let (eff, err) = evaluate_capture_policy(
        Some(&env_bodies),
        &trusted,
        &binding,
        &LocalCaptureBaseline::default(),
        &clock,
    );
    assert_eq!(eff, EffectiveCapturePolicy::disabled());
    assert_eq!(err, Some(PolicyError::ForbiddenCapability("bodies")));

    // 2. Attempting to inject `heap_dumps`, `js_getters`, or `unmasked_replay` keys MUST fail closed!
    for forbidden_key in ["heap_dumps", "js_getters", "unmasked_replay"] {
        let raw = format!(
            "{{\"bodies\":false,\"errors\":true,\"expires_ns\":\"{exp}\",\"{forbidden_key}\":true,\"jobs\":false,\"logs\":true,\"loss\":false,\"org\":\"{}\",\"project\":\"{}\",\"replay\":false,\"revision\":\"1\",\"source\":\"{}\",\"traces\":false,\"version\":1}}",
            id(1),
            id(2),
            id(3),
        );
        let canon = sp_model::canonicalize(raw.as_bytes()).unwrap();
        let env = sign_raw(&canon);
        let (eff, err) = evaluate_capture_policy(
            Some(&env),
            &trusted,
            &binding,
            &LocalCaptureBaseline::default(),
            &clock,
        );
        assert_eq!(eff, EffectiveCapturePolicy::disabled());
        assert!(matches!(err, Some(PolicyError::ForbiddenCapability(_))));
    }

    // 3. Non-canonical JSON bytes (whitespace / unsorted keys) signed directly MUST fail closed!
    let non_canon = format!(
        "{{ \"version\": 1, \"bodies\": false, \"errors\": true, \"expires_ns\": \"{exp}\", \"jobs\": false, \"logs\": false, \"loss\": false, \"org\": \"{}\", \"project\": \"{}\", \"replay\": false, \"revision\": \"1\", \"source\": \"{}\", \"traces\": false }}",
        id(1),
        id(2),
        id(3),
    );
    let env_non_canon = sign_raw(non_canon.as_bytes());
    let err = env_non_canon
        .verify(&trusted, &binding, &clock)
        .unwrap_err();
    assert_eq!(err, PolicyError::Malformed("non_canonical_payload"));
}

// obligation: C03-2, P-ingest-3
#[test]
fn resolve_source_grant_enforces_joint_control_and_data_group_fence_and_descriptor() {
    let clock = SimClock::new(DEFAULT_WALL_BASE);
    let kp = deterministic_keypair(0x77);
    let pk: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
    let key_id = key_id_for_public_key(&pk);

    let source_rec = SourceRecord {
        org: id(1),
        project: id(2),
        source: id(3),
        name: "api-prod".to_owned(),
        kind: SourceKind::Private,
        class: SourceClassPolicy::Structured,
        allowed_origins: Vec::new(),
        credential_hash: [0xaa; 32],
        credential_revoked: false,
        revoked: false,
        revoked_at_ns: None,
        active_policy_revision: 4,
        version: 1,
    };
    let typed_policy = TypedSourcePolicyRecord {
        org: id(1),
        project: id(2),
        source: id(3),
        policy_revision: 4,
        policy_hash: [0xbb; 32],
        class: SourceClassPolicy::Structured,
        allowed_signals: vec![Signal::Metric, Signal::Log],
        templates: Vec::new(),
        restricted_raw: None,
        source_policy_days: 14,
        signing: Ed25519SigningMeta {
            key_id: key_id.clone(),
            public_key: pk,
            signature: [0xcc; 64],
            signed_at_ns: 1,
        },
        byte_cap: 10 * 1024 * 1024,
        series_cap: 1000,
        field_cap: 100,
        version: 1,
    };
    let ret = [14u16; SIGNALS];

    // Closing / unfenced data group MUST deny grant resolution (`C03-2`).
    let closing_fence = SourceFenceState {
        control_policy_epoch: 5,
        data_group_fenced_epoch: 4,
        closing: true,
    };
    let err = resolve_source_grant(
        &source_rec,
        &typed_policy,
        closing_fence,
        false,
        false,
        ResourceRegistry::default(),
        BTreeMap::new(),
        None,
        ret,
        1,
        &clock,
    )
    .unwrap_err();
    assert_eq!(err.code(), Code::Unavailable);
    assert!(!err.retryable());

    // Data group behind control epoch (even with closing=false) MUST also deny.
    let lagging_fence = SourceFenceState {
        control_policy_epoch: 5,
        data_group_fenced_epoch: 4,
        closing: false,
    };
    assert!(
        resolve_source_grant(
            &source_rec,
            &typed_policy,
            lagging_fence,
            false,
            false,
            ResourceRegistry::default(),
            BTreeMap::new(),
            None,
            ret,
            1,
            &clock,
        )
        .is_err()
    );

    // Settled joint fence succeeds and produces a clean public SourceDescriptor + signed policy.
    let settled = SourceFenceState {
        control_policy_epoch: 5,
        data_group_fenced_epoch: 5,
        closing: false,
    };
    let grant = resolve_source_grant(
        &source_rec,
        &typed_policy,
        settled,
        false,
        false,
        ResourceRegistry::default(),
        BTreeMap::new(),
        None,
        ret,
        1,
        &clock,
    )
    .unwrap();

    let desc = grant.descriptor();
    assert_eq!(desc.version, 1);
    assert_eq!(desc.routing_version, ROUTING_VERSION);
    assert_eq!(desc.route_slots, ROUTE_SLOTS);
    assert_eq!(desc.policy_revision, 4);
    assert_eq!(desc.org, id(1));
    assert_eq!(desc.project, id(2));
    assert_eq!(desc.source, id(3));

    // Signed capture policy built from grant carries independent booleans and verifies cleanly.
    let env = grant
        .sign_capture_policy(clock.now_wall().as_nanos() + 10_000, &key_id, &kp)
        .unwrap();
    let mut trusted = TrustedPolicyKeys::new();
    trusted.insert(&key_id, pk).unwrap();
    let verified = env
        .verify(
            &trusted,
            &PolicyBinding {
                org: id(1),
                project: id(2),
                source: id(3),
                min_revision: Some(4),
            },
            &clock,
        )
        .unwrap();
    assert!(verified.logs);
    assert!(!verified.errors && !verified.traces && !verified.replay && !verified.bodies);

    // Class mismatch (`source_record.class != typed_policy.class`) MUST be rejected (`Forbidden`).
    let mut raw_policy = typed_policy.clone();
    raw_policy.class = SourceClassPolicy::RestrictedRaw;
    let err = resolve_source_grant(
        &source_rec,
        &raw_policy,
        settled,
        false,
        false,
        ResourceRegistry::default(),
        BTreeMap::new(),
        None,
        ret,
        1,
        &clock,
    )
    .unwrap_err();
    assert_eq!(err.code(), Code::Forbidden);

    // Zero retention days for an allowed signal MUST be rejected (`Invalid`).
    let mut zero_ret = ret;
    zero_ret[usize::from(Signal::Metric.code())] = 0;
    let err = resolve_source_grant(
        &source_rec,
        &typed_policy,
        settled,
        false,
        false,
        ResourceRegistry::default(),
        BTreeMap::new(),
        None,
        zero_ret,
        1,
        &clock,
    )
    .unwrap_err();
    assert_eq!(err.code(), Code::Invalid);

    // Oversized in-memory payload in `verify` MUST fail closed (`Malformed`).
    let mut huge_env = env.clone();
    huge_env.payload = "A".repeat(sp_ingest::MAX_POLICY_ENVELOPE_BYTES + 1);
    assert_eq!(
        huge_env
            .verify(
                &trusted,
                &PolicyBinding {
                    org: id(1),
                    project: id(2),
                    source: id(3),
                    min_revision: None,
                },
                &clock,
            )
            .unwrap_err(),
        PolicyError::Malformed("payload_too_large")
    );
}
