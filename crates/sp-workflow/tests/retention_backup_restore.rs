// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use sp_sim::{Rng, Seed, SimRng, Suite, World, sim};
use sp_workflow::WorkflowError;
use sp_workflow::backup::{
    AdmissionReservation, AuthorityKeys, BackupDestination, BackupKey, BackupManifest,
    BootstrapAuthState, FsDestination, GapAttestation, KeyUsage, MIN_CHUNK_SIZE, MemoryDestination,
    PinnedBackupCut, ReservationState, RestoreAuthority, RestoreSession, RestoredAccountState,
    RestoredQuotaState, SealedReservationProof, checkpoint_at, decrypt_stream, encrypt_stream,
    reconcile_quotas, sign_s3_v4, unwrap_data_key, verify_gap_attestations, wrap_data_key,
};
use sp_workflow::retention::{
    DeleteMode, DeletePhase, DeleteRequest, EntityRootKind, EntityRootRef, EntityVoterProof,
    LIFECYCLE_JOURNAL_DAYS, LegalHold, LifecycleEvidenceJournal, MAX_BACKUP_RETENTION_DAYS,
    NS_PER_DAY, OverErasedReport, PhysicalStatus, RangeMatchOutcome, RetentionEngine,
    RetentionOverride, RetentionPolicy, RetentionSignal, ScopedTextRecord, evaluate_range_deletion,
    redact_scoped_record, resolve_retention_policy, validate_operator_reason,
};

// obligation: D12-1, O34-1, O3-1, O6-3, O45-1, C05-7, D12-9
#[test]
fn retention_defaults_overrides_range_over_erasure_redaction_and_lifecycle_journal_backpressure() {
    // 1. Default retention table (`D12-1`).
    let def = RetentionPolicy::default();
    assert_eq!(def.days_for(RetentionSignal::Metrics, false), 14);
    assert_eq!(def.days_for(RetentionSignal::Logs, false), 14);
    assert_eq!(def.days_for(RetentionSignal::Traces, false), 14);
    assert_eq!(def.days_for(RetentionSignal::Errors, false), 90);
    assert_eq!(def.days_for(RetentionSignal::Issues, false), 90);
    assert_eq!(def.days_for(RetentionSignal::Incidents, false), 90);
    assert_eq!(def.days_for(RetentionSignal::Jobs, false), 90);
    assert_eq!(def.days_for(RetentionSignal::Replay, false), 7);
    assert_eq!(def.days_for(RetentionSignal::Profiles, false), 7);
    assert_eq!(def.days_for(RetentionSignal::Artifacts, false), 90);
    assert_eq!(def.days_for(RetentionSignal::Audit, false), 365);
    assert_eq!(def.days_for(RetentionSignal::Logs, true), 1);

    // Project override applies only at/after effective_at_ns.
    let mut proj_days = BTreeMap::new();
    proj_days.insert(RetentionSignal::Metrics, 30);
    let overrides = vec![RetentionOverride {
        org_id: "org-1".to_owned(),
        project_id: Some("proj-1".to_owned()),
        effective_at_ns: 10_000,
        days: proj_days,
        restricted_raw_days: Some(2),
        artifact_days: Some(120),
    }];
    let before = resolve_retention_policy(&overrides, "org-1", Some("proj-1"), 9_999);
    assert_eq!(before.days_for(RetentionSignal::Metrics, false), 14);
    let after = resolve_retention_policy(&overrides, "org-1", Some("proj-1"), 10_000);
    assert_eq!(after.days_for(RetentionSignal::Metrics, false), 30);
    assert_eq!(after.days_for(RetentionSignal::Logs, true), 2);
    assert_eq!(after.artifact_days, 120);

    // O34-1: unified effective artifact deadline honors referencing records past base 90d.
    let uploaded = 1_000;
    let ref_deadline = uploaded + 180 * NS_PER_DAY;
    assert_eq!(
        def.effective_artifact_deadline_ns(uploaded, &[ref_deadline]),
        ref_deadline
    );

    // 2. O3-1: exact timestamp, overlapping window, and conservative over-erasure when window absent.
    assert_eq!(
        evaluate_range_deletion(100, 200, Some(150), None),
        RangeMatchOutcome::ExactDelete
    );
    assert_eq!(
        evaluate_range_deletion(100, 200, Some(250), None),
        RangeMatchOutcome::Keep
    );
    assert_eq!(
        evaluate_range_deletion(100, 200, None, Some((180, 300))),
        RangeMatchOutcome::ExactDelete
    );
    assert_eq!(
        evaluate_range_deletion(100, 200, None, Some((201, 300))),
        RangeMatchOutcome::Keep
    );
    assert_eq!(
        evaluate_range_deletion(100, 200, None, None),
        RangeMatchOutcome::ConservativeOverErase
    );

    // 3. O6-3 & O45-1: restricted-raw clock expiry redacts free-text while keeping operator reason intact.
    validate_operator_reason("operator verified incident gap").unwrap();
    assert!(validate_operator_reason("").is_err());
    assert!(validate_operator_reason(&"x".repeat(65)).is_err());

    let mut rec = ScopedTextRecord {
        org_id: "org-1".to_owned(),
        project_id: "proj-1".to_owned(),
        free_text: "sensitive customer payload".to_owned(),
        operator_audit_reason: "audit-gap-ticket-42".to_owned(),
        restricted_raw: true,
        admitted_at_ns: 1_000,
        redacted: false,
    };
    assert!(!redact_scoped_record(
        &mut rec,
        &def,
        false,
        1_000 + NS_PER_DAY - 1
    ));
    assert!(redact_scoped_record(
        &mut rec,
        &def,
        false,
        1_000 + NS_PER_DAY
    ));
    assert!(rec.redacted);
    assert_eq!(rec.free_text, "[redacted]");
    assert_eq!(rec.operator_audit_reason, "audit-gap-ticket-42");

    // 4. 90-day lifecycle evidence journal (`C05-7`, `D12-9`):
    //    Uncommittable gap holds journal AND activates admission backpressure!
    let mut journal = LifecycleEvidenceJournal::new();
    let t0 = 1_000_000i64;
    journal.append("grp-1", 1, t0).unwrap();
    journal.append("grp-1", 2, t0).unwrap();
    journal.checkpoint_processed("grp-1", 1);

    let after_90d = t0 + i64::from(LIFECYCLE_JOURNAL_DAYS) * NS_PER_DAY;
    // Simulate gap commit failure -> index 2 MUST stay held and backpressure activates!
    let err = journal.expire_with_gap(after_90d, "journal_90d_expiry", |_| {
        Err(WorkflowError::Unavailable("control_down"))
    });
    assert!(err.is_err());
    assert!(journal.backpressure_active());
    assert_eq!(
        journal.retained_len(),
        1,
        "unprocessed index 2 must be held"
    );
    assert!(matches!(
        journal.append("grp-1", 3, after_90d),
        Err(WorkflowError::Unavailable("evidence_gap_backpressure"))
    ));

    // Once gap commits, explicit DurableEvidenceGap is recorded, index 2 expires, and backpressure clears!
    let pruned = journal
        .expire_with_gap(after_90d, "journal_90d_expiry", |_| Ok(()))
        .unwrap();
    assert_eq!(pruned, 1);
    assert!(!journal.backpressure_active());
    assert_eq!(journal.retained_len(), 0);
    assert_eq!(journal.committed_gaps().len(), 1);
    assert_eq!(journal.committed_gaps()[0].after_index, 1);
    assert_eq!(journal.committed_gaps()[0].through_index, 2);
}

// obligation: C11-4, D12-7, O46-2, O110-20
#[test]
fn retention_all_4_deletion_modes_legal_holds_and_multi_voter_entity_pr12() {
    let mut engine = RetentionEngine::new();
    let now = 1_000_000i64;

    // Install legal hold on proj-1.
    engine
        .put_hold(LegalHold {
            hold_id: "hold-1".to_owned(),
            org_id: "org-1".to_owned(),
            project_ids: vec!["proj-1".to_owned()],
            start_ns: None,
            end_ns: None,
            entities: Vec::new(),
            reason: "litigation hold".to_owned(),
            actor: "legal-admin".to_owned(),
            active: true,
        })
        .unwrap();

    // 1. RetireProject blocked by hold -> Held phase + PhysicalStatus::Held.
    let r_proj = engine
        .delete(
            DeleteRequest {
                command_id: "del-proj-1".to_owned(),
                org_id: "org-1".to_owned(),
                mode: DeleteMode::RetireProject,
                project_ids: vec!["proj-1".to_owned()],
                signals: Vec::new(),
                start_ns: None,
                end_ns: None,
                entities: Vec::new(),
                reason: "retire proj-1".to_owned(),
                expected_voters: vec!["v1".to_owned()],
            },
            now,
            NS_PER_DAY,
            60 * NS_PER_DAY, // must be capped at 30d (`D12-7`)
        )
        .unwrap();
    assert_eq!(r_proj.phase, DeletePhase::Held);
    assert_eq!(r_proj.physical, PhysicalStatus::Held);
    assert_eq!(r_proj.blocking_holds, vec!["hold-1".to_owned()]);
    assert_eq!(
        r_proj.backup_deadline_ns,
        now + i64::from(MAX_BACKUP_RETENTION_DAYS) * NS_PER_DAY
    );

    // Release hold and resume.
    engine.release_hold("org-1", "hold-1").unwrap();
    let resumed = engine.resume_held("org-1", &r_proj.operation_id).unwrap();
    assert_eq!(resumed.phase, DeletePhase::Fencing);

    // 2. Multi-voter Entity-mode deletion (PR-12 `O110-20`): replay + profile + artifact roots.
    let entity_req = DeleteRequest {
        command_id: "del-ent-1".to_owned(),
        org_id: "org-1".to_owned(),
        mode: DeleteMode::Entity,
        project_ids: vec!["proj-1".to_owned()],
        signals: Vec::new(),
        start_ns: None,
        end_ns: None,
        entities: vec![
            EntityRootRef {
                kind: EntityRootKind::Replay,
                id: "rep-1".to_owned(),
            },
            EntityRootRef {
                kind: EntityRootKind::Profile,
                id: "prof-1".to_owned(),
            },
            EntityRootRef {
                kind: EntityRootKind::Artifact,
                id: "art-1".to_owned(),
            },
        ],
        reason: "user erasure request".to_owned(),
        expected_voters: vec!["v1".to_owned(), "v2".to_owned(), "v3".to_owned()],
    };
    let r_ent = engine
        .delete(entity_req.clone(), now + 10, NS_PER_DAY, 7 * NS_PER_DAY)
        .unwrap();
    // Idempotent retry returns exact same receipt.
    assert_eq!(
        engine
            .delete(entity_req, now + 20, NS_PER_DAY, 7 * NS_PER_DAY)
            .unwrap()
            .operation_id,
        r_ent.operation_id
    );

    // Cannot complete until all 3 voters ack AND authority HEAD is verified (`O110-20`, `C12-6`).
    for voter in ["v1", "v2"] {
        engine
            .record_voter_proof(
                "org-1",
                &r_ent.operation_id,
                EntityVoterProof {
                    voter_id: voter.to_owned(),
                    generation: r_ent.generation,
                    root_digests: vec![[1u8; 32]],
                    acked_at_ns: now + 30,
                },
            )
            .unwrap();
    }
    assert!(
        engine
            .complete_deletion("org-1", &r_ent.operation_id, Some(1), true)
            .is_err()
    );

    engine
        .record_voter_proof(
            "org-1",
            &r_ent.operation_id,
            EntityVoterProof {
                voter_id: "v3".to_owned(),
                generation: r_ent.generation,
                root_digests: vec![[1u8; 32]],
                acked_at_ns: now + 40,
            },
        )
        .unwrap();
    // Still fails if authority HEAD is missing when required!
    assert!(
        engine
            .complete_deletion("org-1", &r_ent.operation_id, None, true)
            .is_err()
    );

    let done = engine
        .complete_deletion("org-1", &r_ent.operation_id, Some(1), true)
        .unwrap();
    assert_eq!(done.phase, DeletePhase::Complete);
    assert_eq!(done.physical, PhysicalStatus::Done);
    assert_eq!(done.voter_acks, 3);

    // 3. HistoricalRange with over-erasure report + RetireOrg modes also work.
    let r_hist = engine
        .delete(
            DeleteRequest {
                command_id: "del-hist-1".to_owned(),
                org_id: "org-1".to_owned(),
                mode: DeleteMode::HistoricalRange,
                project_ids: vec!["proj-1".to_owned()],
                signals: vec![RetentionSignal::Logs],
                start_ns: Some(100),
                end_ns: Some(500),
                entities: Vec::new(),
                reason: "historical purge".to_owned(),
                expected_voters: Vec::new(),
            },
            now + 50,
            NS_PER_DAY,
            7 * NS_PER_DAY,
        )
        .unwrap();
    engine
        .record_over_erased(
            "org-1",
            &r_hist.operation_id,
            OverErasedReport {
                state_id: "legacy-state-1".to_owned(),
                reason: "missing_recorded_window".to_owned(),
            },
        )
        .unwrap();
    assert_eq!(
        engine
            .poll_delete("org-1", &r_hist.operation_id)
            .unwrap()
            .over_erased
            .len(),
        1
    );

    let r_org = engine
        .delete(
            DeleteRequest {
                command_id: "del-org-1".to_owned(),
                org_id: "org-2".to_owned(),
                mode: DeleteMode::RetireOrg,
                project_ids: Vec::new(),
                signals: Vec::new(),
                start_ns: None,
                end_ns: None,
                entities: Vec::new(),
                reason: "customer offboard".to_owned(),
                expected_voters: Vec::new(),
            },
            now + 60,
            NS_PER_DAY,
            7 * NS_PER_DAY,
        )
        .unwrap();
    assert_eq!(r_org.mode, DeleteMode::RetireOrg);
    assert!(!engine.list_pending_settlement(10).is_empty());
}

// obligation: C12-4, C12-5, C12-6, C12-7, D7.3-6, D12-8
#[test]
fn backup_encryption_s3_sigv4_authority_checkpoints_quota_reconcile_and_bootstrap_restore() {
    // 1. AES-256-GCM chunked STREAM encryption + tamper/truncation failure + KEK wrap (`D7.3-6`).
    let kek = BackupKey::generate("kek-2026-01").unwrap();
    assert!(!format!("{kek:?}").contains("00")); // never prints raw bytes
    let dek_key = BackupKey::generate("dek-1").unwrap();
    let mut dek = [0xABu8; 32];
    dek[0] = 0x42;
    let wrapped = wrap_data_key(&kek, &dek, b"backup:b1").unwrap();
    let unwrapped = unwrap_data_key(&kek, &wrapped, b"backup:b1").unwrap();
    assert_eq!(*unwrapped, dek);
    // Wrong AAD fails unwrap
    assert!(unwrap_data_key(&kek, &wrapped, b"backup:other").is_err());
    let _ = dek_key;

    let payload: Vec<u8> = (0..(MIN_CHUNK_SIZE * 2 + 123))
        .map(|i| (i % 251) as u8)
        .collect();
    let enc = encrypt_stream(&dek, b"b1/slot-00", &payload, MIN_CHUNK_SIZE).unwrap();
    let dec = decrypt_stream(&dek, b"b1/slot-00", &enc.ciphertext, MIN_CHUNK_SIZE).unwrap();
    assert_eq!(dec, payload);

    // Flip 1 bit -> fails closed
    let mut tampered = enc.ciphertext.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    assert!(decrypt_stream(&dek, b"b1/slot-00", &tampered, MIN_CHUNK_SIZE).is_err());
    // Truncate last chunk -> fails closed (final-chunk flag prevents silent truncation)
    let truncated = &enc.ciphertext[..enc.ciphertext.len() - 40];
    assert!(decrypt_stream(&dek, b"b1/slot-00", truncated, MIN_CHUNK_SIZE).is_err());

    // 2. S3 SigV4 deterministic signing (`D7.3-6`).
    let sig = sign_s3_v4(
        "PUT",
        "s3.example.test",
        "/soundpost-backups/b1/manifest.json",
        "",
        b"manifest-bytes",
        "us-east-1",
        "AKIAEXAMPLE",
        "secret-key-example",
        "20261205T010000Z",
        &[("if-none-match", "*")],
    )
    .unwrap();
    assert!(
        sig.authorization.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261205/us-east-1/s3/aws4_request"
        )
    );
    assert!(sig.authorization.contains("if-none-match"));

    // Local filesystem exclusive destination (`FsDestination`).
    let tmp_dir = std::env::temp_dir().join("sp_workflow_fs_dest_test");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let fs_dest = FsDestination::new(&tmp_dir).unwrap();
    fs_dest.put_exclusive("a/obj1", b"immutable").unwrap();
    assert!(matches!(
        fs_dest.put_exclusive("a/obj1", b"overwrite"),
        Err(WorkflowError::Conflict { .. })
    ));
    assert_eq!(fs_dest.get("a/obj1").unwrap(), b"immutable");
    assert_eq!(fs_dest.list("a/").unwrap(), vec!["a/obj1".to_owned()]);
    let _ = std::fs::remove_dir_all(&tmp_dir);

    // 3. RestoreAuthority journal: hash-chained deltas + power-of-2 checkpoints (seq 1,2,3,4) (`C12-6`).
    assert!(!checkpoint_at(1));
    assert!(checkpoint_at(2));
    assert!(!checkpoint_at(3));
    assert!(checkpoint_at(4));

    let auth_dest = MemoryDestination::new();
    let auth_keys = AuthorityKeys::generate("auth-key-1").unwrap();
    let restricted_keys = auth_keys.restricted();
    assert!(auth_keys.can_sign());
    assert!(!restricted_keys.can_sign());

    let authority = RestoreAuthority::new(auth_dest.clone(), auth_keys);
    let root_head = authority.init("auth-1", "inst-1", 1_000).unwrap();
    assert_eq!(root_head.sequence, 0);

    let mut engine = RetentionEngine::new();
    let mut tombstones = Vec::new();
    let mut head_at_2 = root_head.clone();
    for i in 1..=4u64 {
        let r = engine
            .delete(
                DeleteRequest {
                    command_id: format!("d-cmd-{i}"),
                    org_id: "org-1".to_owned(),
                    mode: DeleteMode::RetireProject,
                    project_ids: vec![format!("proj-{i}")],
                    signals: Vec::new(),
                    start_ns: None,
                    end_ns: None,
                    entities: Vec::new(),
                    reason: format!("retire proj {i}"),
                    expected_voters: Vec::new(),
                },
                2_000 + i as i64 * 100,
                NS_PER_DAY,
                7 * NS_PER_DAY,
            )
            .unwrap();
        let done = engine
            .complete_deletion("org-1", &r.operation_id, Some(i), true)
            .unwrap();
        tombstones = engine.completed_tombstones();
        let h = authority
            .checkpoint_deletion(done.generation, &tombstones, 2_500 + i as i64 * 100)
            .unwrap();
        assert_eq!(h.sequence, i);
        if i == 2 {
            head_at_2 = h;
        }
    }

    // Restricted (read-only) keys verify the full 4-record delta+checkpoint chain, cannot write!
    let ro_authority = RestoreAuthority::new(auth_dest.clone(), restricted_keys);
    let verified = ro_authority.read_and_verify().unwrap();
    assert_eq!(verified.head.sequence, 4);
    assert_eq!(verified.tombstones.len(), 4);
    assert!(matches!(
        ro_authority.checkpoint_deletion(99, &tombstones, 9_999),
        Err(WorkflowError::Forbidden(_))
    ));

    // 4. PinnedBackupCut (`C12-4`) + Ed25519 signed BackupManifest (`D7.3-6`) + gap attestation check.
    let mut cut = PinnedBackupCut::begin("bkp-1", 10, &["slot-00", "slot-01"]).unwrap();
    cut.record_group_snapshot("slot-00").unwrap();
    assert!(cut.seal().is_err(), "missing slot-01 must fail closed");
    cut.record_group_snapshot("slot-01").unwrap();
    cut.seal().unwrap();

    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
    let gap = sp_workflow::retention::DurableEvidenceGap {
        gap_id: "gap-1".to_owned(),
        group_id: "slot-00".to_owned(),
        after_index: 5,
        through_index: 8,
        reason: "90d_expiry".to_owned(),
        committed_at_ns: 3_000,
    };
    let mut manifest = BackupManifest {
        version: 2,
        backup_id: "bkp-1".to_owned(),
        installation_id: "inst-1".to_owned(),
        control_revision: 10,
        authority_id: "auth-1".to_owned(),
        authority_head_seq: head_at_2.sequence,
        authority_head_digest: head_at_2.digest,
        created_at_ns: 4_000,
        expires_at_ns: 4_000 + 14 * NS_PER_DAY,
        kek_id: kek.id().to_owned(),
        wrapped_dek: wrapped,
        chunk_size: MIN_CHUNK_SIZE,
        expected_groups: vec!["slot-00".to_owned(), "slot-01".to_owned()],
        objects: Vec::new(),
        gaps: vec![GapAttestation {
            fact_id: gap.gap_id.clone(),
            group_id: gap.group_id.clone(),
            after_index: gap.after_index,
            through_index: gap.through_index,
            reason: gap.reason.clone(),
            control_revision: 10,
            digest: gap.digest(),
        }],
        evicts_local_replicas: false,
        signature: Vec::new(),
    };
    manifest.sign(&kp).unwrap();
    manifest.verify(kp.public_key().as_ref()).unwrap();
    verify_gap_attestations(&manifest, std::slice::from_ref(&gap)).unwrap();
    // Unbacked gap fails closed!
    assert!(verify_gap_attestations(&manifest, &[]).is_err());

    // 5. RestoreSession enforces NoReadBeforeAuthorityValidation, rollback rejection,
    //    ExactOneQuotaChargePerConsumedReservation, and PreRestoreCredentialsInactiveAfterRestore!
    let mut restore = RestoreSession::new();
    // Reading BEFORE authority validation fails closed (`C12-6`).
    assert!(matches!(
        restore.require_authority_validated(),
        Err(WorkflowError::Forbidden(_))
    ));
    // Stale/rolled-back authority HEAD (simulated by deleting seq 3 & 4 when min_known_seq = 4) fails closed!
    assert!(matches!(
        restore.validate_authority(&manifest, kp.public_key().as_ref(), &ro_authority, Some(5)),
        Err(WorkflowError::Stale(_))
    ));
    // Valid current authority HEAD (seq 4 >= manifest seq 2) passes!
    let auth_state = restore
        .validate_authority(&manifest, kp.public_key().as_ref(), &ro_authority, Some(4))
        .unwrap();
    assert_eq!(auth_state.tombstones.len(), 4);

    // Pre-intake quota reconciliation (`C12-5`, `D12-8`):
    // - r1: reserved at cut C (100 bytes), consumed in sealed data D -> EXACTLY 1 charge (100)
    // - r2: created AFTER cut C (250 bytes), consumed in sealed data D -> rebuilt + EXACTLY 1 charge (250)
    // - r3: reserved at cut C (400 bytes), fenced-cancelled in sealed data D -> 0 charges!
    // - r4: pending at cut C (50 bytes), neither consumed nor cancelled -> stays reserved (50)
    let r1 = AdmissionReservation {
        id: "r1".to_owned(),
        org_id: "org-1".to_owned(),
        project_id: "p1".to_owned(),
        source_id: "s1".to_owned(),
        producer_id: "prod1".to_owned(),
        slot: 1,
        batch_id: "b1".to_owned(),
        bytes: 100,
        state: ReservationState::Reserved,
        cursor: None,
    };
    let r2_post_cut = AdmissionReservation {
        id: "r2".to_owned(),
        org_id: "org-1".to_owned(),
        project_id: "p1".to_owned(),
        source_id: "s1".to_owned(),
        producer_id: "prod1".to_owned(),
        slot: 2,
        batch_id: "b2".to_owned(),
        bytes: 250,
        state: ReservationState::Reserved,
        cursor: None,
    };
    let r3_cancel = AdmissionReservation {
        id: "r3".to_owned(),
        org_id: "org-1".to_owned(),
        project_id: "p1".to_owned(),
        source_id: "s1".to_owned(),
        producer_id: "prod1".to_owned(),
        slot: 3,
        batch_id: "b3".to_owned(),
        bytes: 400,
        state: ReservationState::Reserved,
        cursor: None,
    };
    let r4_pending = AdmissionReservation {
        id: "r4".to_owned(),
        org_id: "org-1".to_owned(),
        project_id: "p1".to_owned(),
        source_id: "s1".to_owned(),
        producer_id: "prod1".to_owned(),
        slot: 4,
        batch_id: "b4".to_owned(),
        bytes: 50,
        state: ReservationState::Reserved,
        cursor: None,
    };

    let mut qstate = RestoredQuotaState::default();
    qstate.reservations.insert(r1.id.clone(), r1.clone());
    qstate.reservations.insert(r3_cancel.id.clone(), r3_cancel);
    qstate
        .reservations
        .insert(r4_pending.id.clone(), r4_pending);

    let proofs = vec![
        SealedReservationProof::Consumed {
            reservation: r1,
            cursor: 101,
        },
        SealedReservationProof::Consumed {
            reservation: r2_post_cut.clone(),
            cursor: 102,
        },
        SealedReservationProof::FencedCancelled {
            reservation_id: "r3".to_owned(),
        },
    ];
    let cert = restore
        .reconcile_quotas(&manifest, &mut qstate, &proofs)
        .unwrap()
        .clone();
    assert_eq!(cert.org_charged_bytes["org-1"], 100 + 250 + 50);
    assert_eq!(cert.added_after_cut_ids, vec!["r2".to_owned()]);
    assert!(
        qstate
            .admission_keys
            .contains_key(&r2_post_cut.idempotency_key())
    );
    // Idempotent re-application never double-charges!
    let cert2 = reconcile_quotas(
        &manifest.backup_id,
        manifest.control_revision,
        &mut qstate,
        &proofs,
    )
    .unwrap();
    assert_eq!(cert2.org_charged_bytes["org-1"], 400);

    // 6. Fresh bootstrap-only auth generation on restore (`C12-7`, `D12-8`).
    assert!(
        restore.open_intake().is_err(),
        "cannot open intake before bootstrap auth"
    );
    let mut boot = BootstrapAuthState::bootstrap_after_restore(
        1,
        "recovery-admin",
        &["sess-old-1".to_owned()],
        &["tok-old-1".to_owned()],
        &["elev-old-1".to_owned()],
        &["alice".to_owned()],
        &["kek-2026-01".to_owned()],
    )
    .unwrap();
    assert_eq!(boot.auth_generation, 2);
    // Pre-restore sessions, credentials, elevations, and restored accounts are ALL inactive!
    assert!(boot.validate_session("alice", "sess-old-1", 1).is_err());
    assert!(boot.validate_session("alice", "sess-old-1", 2).is_err());
    assert!(boot.validate_session("alice", "sess-new-1", 2).is_err());
    assert_eq!(
        boot.restored_accounts["alice"],
        RestoredAccountState::InactivePendingReauth
    );
    // Old keys are DataDecryptOnly (never signing/auth).
    assert_eq!(boot.key_usages["kek-2026-01"], KeyUsage::DataDecryptOnly);
    assert!(boot.can_decrypt_data("kek-2026-01"));
    assert!(!boot.can_sign_or_authenticate("kek-2026-01"));

    // Audited recovery-admin reauthorization activates alice in generation 2 (old session STILL dead!).
    assert!(
        boot.reauthorize_account("alice", "alice", "self", 5_000)
            .is_err()
    );
    boot.reauthorize_account(
        "recovery-admin",
        "alice",
        "verified identity post-DR",
        5_000,
    )
    .unwrap();
    assert_eq!(boot.reauth_audit.len(), 1);
    assert!(boot.validate_session("alice", "sess-new-1", 2).is_ok());
    assert!(boot.validate_session("alice", "sess-old-1", 2).is_err());

    restore.install_bootstrap_auth(boot).unwrap();
    restore.open_intake().unwrap();
    assert!(restore.is_intake_open());

    // Tampered authority journal (deleting seq 4 -> rollback!) fails restore validation!
    auth_dest.delete_raw("authority/head/00000000000000000004");
    let mut restore_rolled_back = RestoreSession::new();
    assert!(matches!(
        restore_rolled_back.validate_authority(
            &manifest,
            kp.public_key().as_ref(),
            &ro_authority,
            Some(4)
        ),
        Err(WorkflowError::Stale(_))
    ));

    // Deterministic sp-sim multi-seed quota reconciliation invariant campaign (`C12-5`, `D12-8`).
    for seed in 1..=24u64 {
        let mut sim_rng = SimRng::new(Seed(seed));
        let mut qs = RestoredQuotaState::default();
        let mut sim_proofs = Vec::new();
        let mut expected_bytes = 0u64;
        for idx in 0..12u8 {
            let bytes = 64 + (sim_rng.next_u64() % 512);
            let res = AdmissionReservation {
                id: format!("sr-{idx}"),
                org_id: "org-sim".to_owned(),
                project_id: "p-sim".to_owned(),
                source_id: "s-sim".to_owned(),
                producer_id: "pr-sim".to_owned(),
                slot: idx,
                batch_id: format!("sb-{idx}"),
                bytes,
                state: ReservationState::Reserved,
                cursor: None,
            };
            match sim_rng.next_u64() % 4 {
                0 => {
                    // Reserved at cut, consumed in sealed data
                    qs.reservations.insert(res.id.clone(), res.clone());
                    sim_proofs.push(SealedReservationProof::Consumed {
                        reservation: res,
                        cursor: u64::from(idx) + 1,
                    });
                    expected_bytes += bytes;
                }
                1 => {
                    // Created after cut, consumed in sealed data
                    sim_proofs.push(SealedReservationProof::Consumed {
                        reservation: res,
                        cursor: u64::from(idx) + 1,
                    });
                    expected_bytes += bytes;
                }
                2 => {
                    // Reserved at cut, fenced-cancelled in sealed data -> 0 charge
                    qs.reservations.insert(res.id.clone(), res.clone());
                    sim_proofs.push(SealedReservationProof::FencedCancelled {
                        reservation_id: res.id,
                    });
                }
                _ => {
                    // Pending at cut -> 1 charge
                    qs.reservations.insert(res.id.clone(), res);
                    expected_bytes += bytes;
                }
            }
        }
        let c1 = reconcile_quotas("sim-bkp", 1, &mut qs, &sim_proofs).unwrap();
        let c2 = reconcile_quotas("sim-bkp", 1, &mut qs, &sim_proofs).unwrap();
        assert_eq!(
            c1.org_charged_bytes.get("org-sim").copied().unwrap_or(0),
            expected_bytes
        );
        assert_eq!(
            c2.org_charged_bytes.get("org-sim").copied().unwrap_or(0),
            expected_bytes
        );
    }
}

fn sim_retention_deletion_and_backup_restore(world: &mut World<()>) -> Result<(), String> {
    let seed = world.seed().0;
    let trace = world.trace().clone();
    let rng = world.rng();
    let now = 10_000_000i64;

    // 1. Seeded deletion mode (`Entity`, `RetireProject`, `RetireOrg`, `HistoricalRange`) +
    //    legal hold + 30-day backup expiry cap + multi-voter Entity proof (`C11-4`, `D12-7`, `O110-20`).
    let mut engine = RetentionEngine::new();
    let mode_pick = rng.next_u64() % 4;
    let use_hold = (rng.next_u64() & 1) == 0;
    if use_hold {
        engine
            .put_hold(LegalHold {
                hold_id: format!("hold-{seed}"),
                org_id: "org-sim".to_owned(),
                project_ids: if mode_pick == 2 {
                    Vec::new()
                } else {
                    vec!["proj-sim".to_owned()]
                },
                start_ns: None,
                end_ns: None,
                entities: Vec::new(),
                reason: "sim hold".to_owned(),
                actor: "legal".to_owned(),
                active: true,
            })
            .map_err(|e| format!("put_hold: {e}"))?;
    }
    let req = match mode_pick {
        0 => DeleteRequest {
            command_id: format!("del-sim-{seed}"),
            org_id: "org-sim".to_owned(),
            mode: DeleteMode::Entity,
            project_ids: vec!["proj-sim".to_owned()],
            signals: Vec::new(),
            start_ns: None,
            end_ns: None,
            entities: vec![EntityRootRef {
                kind: EntityRootKind::Replay,
                id: format!("rep-{seed}"),
            }],
            reason: "sim entity delete".to_owned(),
            expected_voters: vec!["v1".to_owned(), "v2".to_owned(), "v3".to_owned()],
        },
        1 => DeleteRequest {
            command_id: format!("del-sim-{seed}"),
            org_id: "org-sim".to_owned(),
            mode: DeleteMode::RetireProject,
            project_ids: vec!["proj-sim".to_owned()],
            signals: Vec::new(),
            start_ns: None,
            end_ns: None,
            entities: Vec::new(),
            reason: "sim retire project".to_owned(),
            expected_voters: Vec::new(),
        },
        2 => DeleteRequest {
            command_id: format!("del-sim-{seed}"),
            org_id: "org-sim".to_owned(),
            mode: DeleteMode::RetireOrg,
            project_ids: Vec::new(),
            signals: Vec::new(),
            start_ns: None,
            end_ns: None,
            entities: Vec::new(),
            reason: "sim retire org".to_owned(),
            expected_voters: Vec::new(),
        },
        _ => DeleteRequest {
            command_id: format!("del-sim-{seed}"),
            org_id: "org-sim".to_owned(),
            mode: DeleteMode::HistoricalRange,
            project_ids: vec!["proj-sim".to_owned()],
            signals: vec![RetentionSignal::Logs],
            start_ns: Some(1_000),
            end_ns: Some(5_000),
            entities: Vec::new(),
            reason: "sim range delete".to_owned(),
            expected_voters: Vec::new(),
        },
    };
    let rec = engine
        .delete(req, now, NS_PER_DAY, 60 * NS_PER_DAY)
        .map_err(|e| format!("delete: {e}"))?;
    if rec.backup_deadline_ns != now + i64::from(MAX_BACKUP_RETENTION_DAYS) * NS_PER_DAY {
        return Err("backup deadline not capped at 30d".to_owned());
    }
    if use_hold {
        if rec.phase != DeletePhase::Held {
            return Err("held delete did not enter Held phase".to_owned());
        }
        engine
            .release_hold("org-sim", &format!("hold-{seed}"))
            .map_err(|e| format!("release_hold: {e}"))?;
        engine
            .resume_held("org-sim", &rec.operation_id)
            .map_err(|e| format!("resume_held: {e}"))?;
    }
    if mode_pick == 0 {
        // Entity deletion requires every expected voter's proof before completion (`O110-20`).
        if engine
            .complete_deletion("org-sim", &rec.operation_id, Some(1), true)
            .is_ok()
        {
            return Err("entity deletion completed without voter proofs".to_owned());
        }
        for voter in ["v1", "v2", "v3"] {
            engine
                .record_voter_proof(
                    "org-sim",
                    &rec.operation_id,
                    EntityVoterProof {
                        voter_id: voter.to_owned(),
                        generation: rec.generation,
                        root_digests: vec![[u8::try_from(seed & 0xff).unwrap_or(1); 32]],
                        acked_at_ns: now + 100,
                    },
                )
                .map_err(|e| format!("voter proof {voter}: {e}"))?;
        }
    }
    let done = engine
        .complete_deletion("org-sim", &rec.operation_id, Some(1), true)
        .map_err(|e| format!("complete_deletion: {e}"))?;
    trace.event(
        "retention",
        format_args!(
            "seed={seed} mode={mode_pick} hold={use_hold} gen={}",
            done.generation
        ),
    );

    // 2. RestoreAuthority journal, PinnedBackupCut, optional post-cut deletions advancing HEAD
    //    past backup cut, RestoreSession fail-closed validation, seeded quota reconciliation,
    //    and bootstrap auth generation (`C12-4..7`, `D12-8`).
    let auth_dest = MemoryDestination::new();
    let auth_keys =
        AuthorityKeys::generate("sim-auth-key").map_err(|e| format!("auth keys: {e}"))?;
    let ro_keys = auth_keys.restricted();
    let authority = RestoreAuthority::new(auth_dest.clone(), auth_keys);
    authority
        .init("auth-sim", "inst-sim", 1_000)
        .map_err(|e| format!("authority init: {e}"))?;
    let cut_head = authority
        .checkpoint_deletion(done.generation, &engine.completed_tombstones(), 2_000)
        .map_err(|e| format!("checkpoint_deletion: {e}"))?;

    let mut cut = PinnedBackupCut::begin("sim-bkp", 1, &["slot-00", "slot-01"])
        .map_err(|e| format!("cut begin: {e}"))?;
    cut.record_group_snapshot("slot-00")
        .map_err(|e| format!("slot-00: {e}"))?;
    if cut.seal().is_ok() {
        return Err("missing group snapshot must fail seal".to_owned());
    }
    cut.record_group_snapshot("slot-01")
        .map_err(|e| format!("slot-01: {e}"))?;
    cut.seal().map_err(|e| format!("cut seal: {e}"))?;

    let mut ed_seed = [0u8; 32];
    for chunk in ed_seed.as_chunks_mut::<8>().0 {
        *chunk = rng.next_u64().to_le_bytes();
    }
    let kp = Ed25519KeyPair::from_seed_unchecked(&ed_seed)
        .map_err(|e| format!("deterministic ed25519: {e}"))?;
    let kek = BackupKey::new("kek-sim", [0x5Au8; 32]).map_err(|e| format!("kek: {e}"))?;
    let wrapped =
        wrap_data_key(&kek, &[0xA5u8; 32], b"sim-bkp").map_err(|e| format!("wrap: {e}"))?;
    let mut manifest = BackupManifest {
        version: 2,
        backup_id: "sim-bkp".to_owned(),
        installation_id: "inst-sim".to_owned(),
        control_revision: 1,
        authority_id: "auth-sim".to_owned(),
        authority_head_seq: cut_head.sequence,
        authority_head_digest: cut_head.digest,
        created_at_ns: 3_000,
        expires_at_ns: 3_000 + 14 * NS_PER_DAY,
        kek_id: kek.id().to_owned(),
        wrapped_dek: wrapped,
        chunk_size: MIN_CHUNK_SIZE,
        expected_groups: vec!["slot-00".to_owned(), "slot-01".to_owned()],
        objects: Vec::new(),
        gaps: Vec::new(),
        evicts_local_replicas: false,
        signature: Vec::new(),
    };
    manifest.sign(&kp).map_err(|e| format!("sign: {e}"))?;

    // Optional post-cut deletions advance the authority journal past `manifest.authority_head_seq`
    // so restore must observe post-cut tombstones and reject any rolled-back HEAD (`C12-6`, `D12-8`).
    let post_cut_deletes = rng.next_u64() % 3;
    let mut latest_head = cut_head.clone();
    for extra in 1..=post_cut_deletes {
        let post_req = DeleteRequest {
            command_id: format!("del-post-{seed}-{extra}"),
            org_id: "org-sim".to_owned(),
            mode: DeleteMode::RetireProject,
            project_ids: vec![format!("proj-post-{extra}")],
            signals: Vec::new(),
            start_ns: None,
            end_ns: None,
            entities: Vec::new(),
            reason: "post-cut delete".to_owned(),
            expected_voters: Vec::new(),
        };
        let post_rec = engine
            .delete(
                post_req,
                now + (extra as i64) * 1000,
                NS_PER_DAY,
                7 * NS_PER_DAY,
            )
            .map_err(|e| format!("post delete {extra}: {e}"))?;
        let post_done = engine
            .complete_deletion("org-sim", &post_rec.operation_id, Some(1 + extra), true)
            .map_err(|e| format!("post complete {extra}: {e}"))?;
        latest_head = authority
            .checkpoint_deletion(
                post_done.generation,
                &engine.completed_tombstones(),
                2_000 + (extra as i64) * 100,
            )
            .map_err(|e| format!("post checkpoint {extra}: {e}"))?;
    }
    let ro_authority = RestoreAuthority::new(auth_dest, ro_keys);

    let mut restore = RestoreSession::new();
    if restore.require_authority_validated().is_ok() {
        return Err("read before authority validation must fail closed".to_owned());
    }
    if restore
        .validate_authority(
            &manifest,
            kp.public_key().as_ref(),
            &ro_authority,
            Some(latest_head.sequence + 1),
        )
        .is_ok()
    {
        return Err("rolled-back authority HEAD must fail closed".to_owned());
    }
    let verified_auth = restore
        .validate_authority(
            &manifest,
            kp.public_key().as_ref(),
            &ro_authority,
            Some(latest_head.sequence),
        )
        .map_err(|e| format!("validate_authority: {e}"))?;
    let expected_tombstones = usize::try_from(1 + post_cut_deletes).unwrap_or(1);
    if verified_auth.tombstones.len() != expected_tombstones {
        return Err(format!(
            "verified authority tombstones {} != expected {expected_tombstones}",
            verified_auth.tombstones.len()
        ));
    }
    trace.event(
        "authority",
        format_args!(
            "cut_seq={} latest_seq={} tombstones={}",
            cut_head.sequence,
            latest_head.sequence,
            verified_auth.tombstones.len()
        ),
    );

    let mut qs = RestoredQuotaState::default();
    let mut sim_proofs = Vec::new();
    let mut expected_bytes = 0u64;
    for idx in 0..12u8 {
        let bytes = 64 + (rng.next_u64() % 512);
        let res = AdmissionReservation {
            id: format!("sr-{idx}"),
            org_id: "org-sim".to_owned(),
            project_id: "p-sim".to_owned(),
            source_id: "s-sim".to_owned(),
            producer_id: "pr-sim".to_owned(),
            slot: idx,
            batch_id: format!("sb-{idx}"),
            bytes,
            state: ReservationState::Reserved,
            cursor: None,
        };
        match rng.next_u64() % 4 {
            0 => {
                qs.reservations.insert(res.id.clone(), res.clone());
                sim_proofs.push(SealedReservationProof::Consumed {
                    reservation: res,
                    cursor: u64::from(idx) + 1,
                });
                expected_bytes += bytes;
            }
            1 => {
                sim_proofs.push(SealedReservationProof::Consumed {
                    reservation: res,
                    cursor: u64::from(idx) + 1,
                });
                expected_bytes += bytes;
            }
            2 => {
                qs.reservations.insert(res.id.clone(), res.clone());
                sim_proofs.push(SealedReservationProof::FencedCancelled {
                    reservation_id: res.id,
                });
            }
            _ => {
                qs.reservations.insert(res.id.clone(), res);
                expected_bytes += bytes;
            }
        }
    }
    let cert = restore
        .reconcile_quotas(&manifest, &mut qs, &sim_proofs)
        .map_err(|e| format!("reconcile_quotas: {e}"))?;
    let charged = cert.org_charged_bytes.get("org-sim").copied().unwrap_or(0);
    if charged != expected_bytes {
        return Err(format!(
            "quota charge mismatch: {charged} != {expected_bytes}"
        ));
    }
    // Idempotent re-application must never double-charge (`C12-5`).
    let cert2 = reconcile_quotas(
        &manifest.backup_id,
        manifest.control_revision,
        &mut qs,
        &sim_proofs,
    )
    .map_err(|e| format!("reconcile_quotas repeat: {e}"))?;
    if cert2.org_charged_bytes.get("org-sim").copied().unwrap_or(0) != expected_bytes {
        return Err("repeat quota reconciliation double-charged".to_owned());
    }
    trace.event(
        "quota",
        format_args!("charged={charged} proofs={}", sim_proofs.len()),
    );

    let mut boot = BootstrapAuthState::bootstrap_after_restore(
        1,
        "recovery-admin",
        &["sess-old".to_owned()],
        &["tok-old".to_owned()],
        &["elev-old".to_owned()],
        &["alice".to_owned()],
        &["kek-sim".to_owned()],
    )
    .map_err(|e| format!("bootstrap_after_restore: {e}"))?;
    for stale_id in ["sess-old", "tok-old", "elev-old"] {
        if boot.validate_session("alice", stale_id, 2).is_ok() {
            return Err(format!("pre-restore credential {stale_id} stayed active"));
        }
    }
    if boot.validate_session("alice", "sess-new", 2).is_ok() {
        return Err("unreauthorized account accepted before recovery-admin reauth".to_owned());
    }
    if boot
        .reauthorize_account("alice", "alice", "self-reauth", 5_000)
        .is_ok()
    {
        return Err("non-recovery-admin reauthorized account".to_owned());
    }
    boot.reauthorize_account("recovery-admin", "alice", "post-restore audit", 5_000)
        .map_err(|e| format!("reauthorize_account: {e}"))?;
    if boot.validate_session("alice", "sess-old", 2).is_ok() {
        return Err("pre-restore session became valid after reauth".to_owned());
    }
    boot.validate_session("alice", "sess-new", 2)
        .map_err(|e| format!("new-gen session after reauth failed: {e}"))?;
    restore
        .install_bootstrap_auth(boot)
        .map_err(|e| format!("install_bootstrap_auth: {e}"))?;
    restore
        .open_intake()
        .map_err(|e| format!("open_intake: {e}"))?;
    trace.event("restore", format_args!("intake_open=true gen=2"));
    Ok(())
}

// obligation: C11-4, C12-4, C12-5, C12-6, C12-7, D12-7, D12-8, O110-20 kind=sim suite=workflow-backup-sim
#[test]
fn retention_deletion_and_backup_restore_sim_campaign() {
    let suite = Suite::new(
        "workflow-backup-sim",
        sim_retention_deletion_and_backup_restore,
    );
    if std::env::var_os("SP_SIM_CAMPAIGN").is_none() {
        sim::check_deterministic(&suite, 0).expect("workflow-backup-sim must be deterministic");
    }
    sim::evidence(&suite, 0..16);
}
