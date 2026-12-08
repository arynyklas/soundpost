// Copyright 2026 Aryn Yklas
// SPDX-License-Identifier: Apache-2.0

//! Integration tests for `sp_artifacts::replays`
//! (`C07-3`, `D10.1-1`, `O2-1`, `O6-6`, `O48-1`, `O76-1`, `O100-1`, `P-replay-1..7`, `R07-1`).

use std::sync::{Arc, Mutex};

use sp_artifacts::replays::{
    INCREMENTAL_INDEX_MASK_BUILT, MAX_CHECKPOINTS, MAX_CHUNK_BYTES, MemoryReplayControl,
    MemoryReplayStorage, READ_BATCH, REASON_AUTHORITY_REVOKED, REASON_DELETED,
    REASON_DEPENDENCY_MISMATCH, REASON_HASH_MISMATCH, REASON_MISSING_CHUNK, REASON_RECORDER_GAP,
    REASON_RECORDER_VERSION, ReplayAuthorizer, ReplayCapabilityRecord, ReplayDeletionRule,
    ReplayEventKind, ReplayService, ReplayStorage, ReplayWindow, canonical_chunk_json, chunk_hash,
    reason_allowed, validate_chunk, validate_chunk_json, verify_delta_appends_subtree_once,
};
use sp_auth::testing::issue_scope;
use sp_auth::{Permission, PolicyEpoch, Scope};
use sp_model::{
    Cause, ClockDomain, ClockStamp, Code, Fault, Id, MaskedEvent, MaskedNode,
    REPLAY_RECORDER_VERSION, ReplayChunk,
};

fn id(byte: u8) -> Id {
    Id::from_bytes([byte; 16]).expect("nonzero id")
}

struct MockReplayAuth {
    revoked: Mutex<bool>,
    transient_fail: Mutex<bool>,
    projects: Vec<Id>,
}

impl MockReplayAuth {
    fn new(projects: Vec<Id>) -> Self {
        Self {
            revoked: Mutex::new(false),
            transient_fail: Mutex::new(false),
            projects,
        }
    }

    fn revoke(&self) {
        *self.revoked.lock().unwrap() = true;
    }

    fn set_transient(&self, v: bool) {
        *self.transient_fail.lock().unwrap() = v;
    }
}

impl ReplayAuthorizer for MockReplayAuth {
    fn revalidate(&self, _scope: &Scope) -> Result<(), Fault> {
        if *self.transient_fail.lock().unwrap() {
            return Err(Fault::from(Cause::NoLeader));
        }
        if *self.revoked.lock().unwrap() {
            return Err(Fault::from(Cause::Unauthenticated));
        }
        Ok(())
    }

    fn allowed_projects(&self, scope: &Scope, permission: Permission) -> Vec<Id> {
        self.projects
            .iter()
            .copied()
            .filter(|&p| scope.allows(p, permission))
            .collect()
    }
}

fn make_clock(wall_ns: i64, mono_ns: u64) -> ClockStamp {
    ClockStamp {
        wall_ns,
        mono_ns,
        domain: ClockDomain::RuntimeMonotonic {
            host: id(90),
            boot: id(91),
            runtime: id(92),
        },
        uncertainty_ns: 1000,
    }
}

fn make_checkpoint(
    replay_id: Id,
    session_id: Id,
    seq: u64,
    prev_hash: [u8; 32],
    wall_ns: i64,
) -> ReplayChunk {
    ReplayChunk {
        replay_id,
        session_id,
        recorder_version: REPLAY_RECORDER_VERSION.to_owned(),
        sequence: seq,
        previous_hash: prev_hash,
        checkpoint_sequence: seq,
        checkpoint_hash: prev_hash,
        clock: make_clock(wall_ns, seq * 1_000_000),
        nodes: vec![MaskedNode {
            id: 1,
            parent: 0,
            tag: "div".to_owned(),
            class: "masked".to_owned(),
            text: "[masked]".to_owned(),
        }],
        events: vec![MaskedEvent {
            at_ns: seq * 1_000_000,
            kind: "checkpoint".to_owned(),
            target_node_id: Some(1),
            x: Some(10),
            y: Some(20),
        }],
        loss: 0,
        gap: false,
        capture_policy_revision: 1,
    }
}

fn make_delta(
    replay_id: Id,
    session_id: Id,
    seq: u64,
    prev_hash: [u8; 32],
    cp_seq: u64,
    cp_hash: [u8; 32],
    wall_ns: i64,
) -> ReplayChunk {
    ReplayChunk {
        replay_id,
        session_id,
        recorder_version: REPLAY_RECORDER_VERSION.to_owned(),
        sequence: seq,
        previous_hash: prev_hash,
        checkpoint_sequence: cp_seq,
        checkpoint_hash: cp_hash,
        clock: make_clock(wall_ns, seq * 1_000_000),
        nodes: vec![MaskedNode {
            id: seq as u32 + 10,
            parent: 1,
            tag: "span".to_owned(),
            class: String::new(),
            text: "[masked]".to_owned(),
        }],
        events: vec![MaskedEvent {
            at_ns: seq * 1_000_000,
            kind: "mutation".to_owned(),
            target_node_id: Some(seq as u32 + 10),
            x: None,
            y: None,
        }],
        loss: 0,
        gap: false,
        capture_policy_revision: 1,
    }
}

// obligation: O2-1
// obligation: P-replay-1
// obligation: P-replay-7
// obligation: O48-1
// obligation: O76-1
// obligation: O100-1
// obligation: R07-1
#[test]
fn closed_replay_schema_hash_capability_late_start_and_subtree_rules() {
    const { assert!(!INCREMENTAL_INDEX_MASK_BUILT) };

    let replay = id(1);
    let session = id(2);
    let cp1 = make_checkpoint(replay, session, 1, [0u8; 32], 1_000_000_000);
    validate_chunk(&cp1).expect("valid checkpoint 1");
    let raw = canonical_chunk_json(&cp1).expect("canonical");
    assert!(raw.len() <= MAX_CHUNK_BYTES);
    let parsed = validate_chunk_json(&raw).expect("roundtrip strict JSON");
    assert_eq!(chunk_hash(&cp1).unwrap(), chunk_hash(&parsed).unwrap());

    // Unknown field (e.g. raw html/css/url) rejected as Invalid (O2-1, P-replay-1)
    let mut val: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    val["html"] = serde_json::json!("<div>secret</div>");
    assert_eq!(
        validate_chunk_json(&serde_json::to_vec(&val).unwrap())
            .unwrap_err()
            .code(),
        Code::Invalid
    );

    // Duplicate key rejected as Invalid (P-replay-1)
    let dup = br#"{"gap":false,"gap":true}"#;
    assert_eq!(validate_chunk_json(dup).unwrap_err().code(), Code::Invalid);

    // Oversized (> 128 KiB) rejected as TooLarge BEFORE decoding
    let huge = vec![b' '; MAX_CHUNK_BYTES + 1];
    assert_eq!(
        validate_chunk_json(&huge).unwrap_err().code(),
        Code::TooLarge
    );

    // Raw text outside "[masked]" or class outside "masked" rejected (O2-1, R07-1)
    let mut bad_text = cp1.clone();
    bad_text.nodes[0].text = "user-email@example.com".to_owned();
    assert_eq!(validate_chunk(&bad_text).unwrap_err().code(), Code::Invalid);

    let mut bad_tag = cp1.clone();
    bad_tag.nodes[0].tag = "script".to_owned();
    assert_eq!(validate_chunk(&bad_tag).unwrap_err().code(), Code::Invalid);

    // Unsupported recorder version -> Unsupported
    let mut bad_ver = cp1.clone();
    bad_ver.recorder_version = "2".to_owned();
    assert_eq!(
        validate_chunk(&bad_ver).unwrap_err().code(),
        Code::Unsupported
    );

    // O76-1: delta records appended subtree once (duplicate node ID refused)
    let h1 = chunk_hash(&cp1).unwrap();
    let mut d2 = make_delta(replay, session, 2, h1, 1, h1, 1_000_000_100);
    verify_delta_appends_subtree_once(&d2).expect("unique subtree nodes");
    d2.nodes.push(d2.nodes[0].clone());
    assert_eq!(
        verify_delta_appends_subtree_once(&d2).unwrap_err().code(),
        Code::Invalid
    );

    // O100-1 & R07-1: opt-in, pre-buffer masking, no screenshots/canvas/network bodies, late_start
    let cap_ok = ReplayCapabilityRecord {
        opt_in_enabled: true,
        pre_buffer_masking: true,
        screenshots_enabled: false,
        canvas_capture_enabled: false,
        network_bodies_enabled: false,
        loaded_first_in_head: true,
        late_start: false,
        late_start_reason: None,
        recorder_version: "1".to_owned(),
    };
    cap_ok.validate().unwrap();
    assert!(cap_ok.privacy_defaults_hold());
    assert!(cap_ok.claims_full_coverage());

    let cap_late = ReplayCapabilityRecord {
        loaded_first_in_head: false,
        late_start: true,
        late_start_reason: Some("script_injected_after_dom_ready".to_owned()),
        ..cap_ok.clone()
    };
    cap_late.validate().unwrap();
    assert!(
        !cap_late.claims_full_coverage(),
        "late start never claims full coverage"
    );

    let cap_late_no_reason = ReplayCapabilityRecord {
        late_start: true,
        late_start_reason: None,
        ..cap_ok
    };
    assert_eq!(
        cap_late_no_reason.validate().unwrap_err().code(),
        Code::Invalid
    );
}

// obligation: P-replay-2
// obligation: P-replay-3
// obligation: O6-6
#[test]
fn admission_ordering_race_conflict_retry_deadline_and_receipt_lookup_pinning() {
    let org = id(10);
    let project = id(11);
    let user = id(12);
    let replay = id(13);
    let session = id(14);
    let now_ns = 1_700_000_000_000_000_000i64;
    let deadline_ns = now_ns + 600_000_000_000;

    let scope = issue_scope(
        org,
        user,
        PolicyEpoch::new(1),
        &[
            (project, Permission::TelemetryIngest),
            (project, Permission::ReplayRead),
        ],
        &[],
    );
    let storage = MemoryReplayStorage::new(id(50));
    let control = MemoryReplayControl::new();
    let auth = Arc::new(MockReplayAuth::new(vec![project]));
    let svc = ReplayService::new(storage.clone(), Arc::clone(&auth), control.clone());

    let cp1 = make_checkpoint(replay, session, 1, [0u8; 32], now_ns);
    let h1 = chunk_hash(&cp1).unwrap();

    // Delta cannot root an unindexed replay -> Conflict BEFORE quota reservation (P-replay-2)!
    let orphan_delta = make_delta(replay, session, 2, h1, 1, h1, now_ns + 100);
    assert_eq!(
        svc.admit_batch(
            &scope,
            project,
            id(100),
            &[orphan_delta],
            deadline_ns,
            now_ns
        )
        .unwrap_err()
        .code(),
        Code::Conflict
    );
    assert_eq!(storage.quota_reservation_count(), 0);
    assert_eq!(storage.stored_row_count(), 0);

    // No ACK before index step: simulate control unavailable during step 4 (P-replay-3)
    // First admit batch 101: append succeeds, but index fails (simulate by failing control after append?
    // Or directly append batch 101 to storage without index and test receipt lookup pinning O6-6!).
    let batch1 = id(101);
    let _ = storage
        .append_batch(
            org,
            project,
            batch1,
            std::slice::from_ref(&cp1),
            deadline_ns,
        )
        .unwrap();
    // Index has NOT recorded cp1 yet!
    assert!(control.with_state_mut(|s| s.groups.is_empty()));

    // O6-6: receipt lookup pins the checkpoint it answers for!
    let rcpt = svc
        .lookup_receipt(&scope, project, batch1, now_ns)
        .expect("receipt lookup pins checkpoint");
    assert_eq!(rcpt.batch_id, batch1);
    control.with_state_mut(|s| {
        let (g, p) = s.load_verified(org, project, replay).unwrap().unwrap();
        assert_eq!(g.checkpoints.len(), 1);
        assert_eq!(g.checkpoints[0].sequence, 1);
        assert_eq!(g.checkpoints[0].hash, h1);
        assert_eq!(p.retain_until_ns, deadline_ns);
    });

    // Race on checkpoint sequence 2: both chunks stored, index pins winner, loser gets terminal 409 Conflict (P-replay-3)
    let cp2_winner = make_checkpoint(replay, session, 2, h1, now_ns + 200);
    let mut cp2_loser = make_checkpoint(replay, session, 2, h1, now_ns + 200);
    cp2_loser.loss = 99; // different hash at same seq 2
    assert_ne!(
        chunk_hash(&cp2_winner).unwrap(),
        chunk_hash(&cp2_loser).unwrap()
    );

    let batch_win = id(102);
    let batch_lose = id(103);
    // Winner admits and pins seq 2
    svc.admit_batch(
        &scope,
        project,
        batch_win,
        std::slice::from_ref(&cp2_winner),
        deadline_ns,
        now_ns,
    )
    .expect("winner pins seq 2");
    // Loser races and fails with terminal Conflict (409)
    assert_eq!(
        svc.admit_batch(
            &scope,
            project,
            batch_lose,
            std::slice::from_ref(&cp2_loser),
            deadline_ns,
            now_ns
        )
        .unwrap_err()
        .code(),
        Code::Conflict
    );

    // Retried batch whose replay deadline has ALREADY PASSED returns original receipt WITHOUT index step (P-replay-3)
    let writes_before = control.with_state_mut(|s| s.control_writes);
    let past_now = deadline_ns + 1;
    let retried = svc
        .admit_batch(
            &scope,
            project,
            batch_win,
            &[cp2_winner],
            deadline_ns,
            past_now,
        )
        .expect("expired retry returns original receipt");
    assert_eq!(retried.batch_id, batch_win);
    assert_eq!(
        control.with_state_mut(|s| s.control_writes),
        writes_before,
        "expired retry must not touch control index"
    );
}

// obligation: P-replay-4
#[test]
fn checkpoint_index_tamper_rollback_cap_and_project_retirement() {
    let org = id(20);
    let project = id(21);
    let user = id(22);
    let replay = id(23);
    let session = id(24);
    let now_ns = 1_700_000_000_000_000_000i64;
    let deadline_ns = now_ns + 600_000_000_000;

    let scope = issue_scope(
        org,
        user,
        PolicyEpoch::new(1),
        &[
            (project, Permission::TelemetryIngest),
            (project, Permission::ReplayRead),
        ],
        &[],
    );
    let storage = MemoryReplayStorage::new(id(51));
    let control = MemoryReplayControl::new();
    let auth = Arc::new(MockReplayAuth::new(vec![project]));
    let svc = ReplayService::new(storage, auth, control.clone());

    let cp1 = make_checkpoint(replay, session, 1, [0u8; 32], now_ns);
    let h1 = chunk_hash(&cp1).unwrap();
    svc.admit_batch(&scope, project, id(200), &[cp1], deadline_ns, now_ns)
        .expect("admit cp1");

    // LatestReference answers group deadline for whole replay
    let latest = control
        .with_state_mut(|s| s.latest_reference(org, project, replay, now_ns))
        .unwrap();
    assert_eq!(latest, deadline_ns);

    // Tampering with checkpoint digest makes load_verified return Corrupt!
    let saved = control.with_state_mut(|s| s.groups.get(&(org, project, replay)).cloned().unwrap());
    control.with_state_mut(|s| {
        s.groups
            .get_mut(&(org, project, replay))
            .unwrap()
            .checkpoints[0]
            .hash[0] ^= 0xaa;
    });
    assert_eq!(
        control
            .with_state_mut(|s| s.load_verified(org, project, replay))
            .unwrap_err()
            .code(),
        Code::Corrupt
    );
    // Restore valid group, then simulate rollback (group.seq < pin.seq) -> Corrupt!
    control.with_state_mut(|s| {
        s.groups.insert((org, project, replay), saved.clone());
        s.pins.get_mut(&(org, project, replay)).unwrap().seq += 1;
    });
    assert_eq!(
        control
            .with_state_mut(|s| s.load_verified(org, project, replay))
            .unwrap_err()
            .code(),
        Code::Corrupt
    );
    // Restore pin
    control.with_state_mut(|s| {
        s.pins.get_mut(&(org, project, replay)).unwrap().seq = saved.seq;
    });

    // Enforce MAX_CHECKPOINTS = 1024 ceiling
    control.with_state_mut(|s| {
        let g = s.groups.get_mut(&(org, project, replay)).unwrap();
        g.checkpoints.clear();
        for seq in 1..=(MAX_CHECKPOINTS as u64) {
            g.checkpoints.push(sp_artifacts::replays::CheckpointEntry {
                sequence: seq,
                hash: h1,
            });
        }
        g.head = g.digest();
        s.pins.get_mut(&(org, project, replay)).unwrap().head = g.head;
    });
    let cp_overflow = make_checkpoint(
        replay,
        session,
        (MAX_CHECKPOINTS as u64) + 1,
        h1,
        now_ns + 5000,
    );
    assert_eq!(
        svc.record_scope(&scope, project, &cp_overflow, deadline_ns, now_ns)
            .unwrap_err()
            .code(),
        Code::TooLarge
    );

    // Project retirement forgets index immediately (P-replay-4)
    control.with_state_mut(|s| s.retire_project(org, project));
    control.with_state_mut(|s| {
        assert!(s.groups.is_empty());
        assert!(s.pins.is_empty());
        assert_eq!(s.latest_reference(org, project, replay, now_ns).unwrap(), 0);
    });
}

// obligation: C07-3
// obligation: D10.1-1
// obligation: P-replay-5
// obligation: P-replay-6
#[test]
fn replay_stream_continuity_gaps_snapback_ambiguous_not_found_and_dual_fencing() {
    let org = id(30);
    let p1 = id(31);
    let p2 = id(32);
    let user = id(33);
    let replay = id(34);
    let session = id(35);
    let now_ns = 1_700_000_000_000_000_000i64;
    let deadline_ns = now_ns + 600_000_000_000;

    let scope = issue_scope(
        org,
        user,
        PolicyEpoch::new(1),
        &[
            (p1, Permission::TelemetryIngest),
            (p1, Permission::ReplayRead),
        ],
        &[],
    );
    let storage = MemoryReplayStorage::new(id(52));
    let control = MemoryReplayControl::new();
    let auth = Arc::new(MockReplayAuth::new(vec![p1, p2]));
    let svc = ReplayService::new(storage.clone(), Arc::clone(&auth), control.clone());

    // Build a 12-chunk replay:
    // 1: checkpoint, 2..=10: valid deltas (proves <= 8 buffered bodies!),
    // 11: missing (gap!), 12: delta after missing (stays in gap, never fabricates continuity!),
    // 13: checkpoint recovery with recorder gap flag, 14: valid delta
    let mut chunks = Vec::new();
    let cp1 = make_checkpoint(replay, session, 1, [0u8; 32], now_ns);
    let h1 = chunk_hash(&cp1).unwrap();
    chunks.push(cp1);
    let mut prev_h = h1;
    for seq in 2..=10u64 {
        let d = make_delta(
            replay,
            session,
            seq,
            prev_h,
            1,
            h1,
            now_ns + (seq as i64) * 100,
        );
        prev_h = chunk_hash(&d).unwrap();
        chunks.push(d);
    }
    // Seq 11 missing! Seq 12 staged ahead -> must be part of gap!
    let d12 = make_delta(replay, session, 12, [9u8; 32], 1, h1, now_ns + 1200);
    let h12 = chunk_hash(&d12).unwrap();
    chunks.push(d12);
    // cp13 references its present predecessor d12's hash (does not contradict d12), so it is a valid recovery point!
    let mut cp13 = make_checkpoint(replay, session, 13, h12, now_ns + 1300);
    cp13.gap = true;
    let h13 = chunk_hash(&cp13).unwrap();
    chunks.push(cp13);
    let d14 = make_delta(replay, session, 14, h13, 13, h13, now_ns + 1400);
    chunks.push(d14);

    // Admit seq 1..=10 cleanly, then inject seq 12..=14
    svc.admit_batch(&scope, p1, id(210), &chunks[..10], deadline_ns, now_ns)
        .expect("admit 1..=10");
    for c in &chunks[10..] {
        storage.insert_raw_row(org, p1, c.clone());
    }

    // Full read: verifies checkpoints, deltas, gap (11..=12), recorder_gap (13), checkpoint (13), delta (14),
    // and verifies <= READ_BATCH (8) bodies buffered!
    let mut stream = svc
        .read(scope.clone(), replay, ReplayWindow::default())
        .expect("open replay stream");
    let events = stream.collect_all();
    assert!(
        stream.max_buffered_observed() <= READ_BATCH,
        "must buffer <= 8 bodies, observed {}",
        stream.max_buffered_observed()
    );
    assert_eq!(events[0].kind, ReplayEventKind::Checkpoint);
    assert_eq!(events[0].sequence, 1);
    for seq in 2..=10u64 {
        assert_eq!(events[(seq - 1) as usize].kind, ReplayEventKind::Delta);
        assert_eq!(events[(seq - 1) as usize].sequence, seq);
    }
    assert_eq!(events[10].kind, ReplayEventKind::Gap);
    assert_eq!(events[10].sequence, 11);
    assert_eq!(events[10].through, 12);
    assert_eq!(events[10].reason, REASON_MISSING_CHUNK);
    assert_eq!(events[11].kind, ReplayEventKind::Gap);
    assert_eq!(events[11].reason, REASON_RECORDER_GAP);
    assert_eq!(events[12].kind, ReplayEventKind::Checkpoint);
    assert_eq!(events[12].sequence, 13);
    assert_eq!(events[13].kind, ReplayEventKind::Delta);
    assert_eq!(events[13].sequence, 14);
    for ev in &events {
        assert!(reason_allowed(ev.kind, &ev.reason));
    }

    // Window starting on delta (from=4, to=6) MUST snap back to checkpoint 1 and emit 1, 2, 3, 4, 5, 6 (P-replay-5)!
    let mut snapped = svc
        .read(scope.clone(), replay, ReplayWindow { from: 4, to: 6 })
        .expect("window read");
    let snapped_ev = snapped.collect_all();
    let seqs: Vec<u64> = snapped_ev.iter().map(|e| e.sequence).collect();
    assert_eq!(seqs, vec![1, 2, 3, 4, 5, 6]);
    assert_eq!(snapped_ev[0].kind, ReplayEventKind::Checkpoint);

    // Unauthorized caller gets identical NotFound as unknown replay (P-replay-5)
    let unauth_scope = issue_scope(org, id(99), PolicyEpoch::new(1), &[], &[]);
    assert_eq!(
        svc.read(unauth_scope, replay, ReplayWindow::default())
            .err()
            .unwrap()
            .code(),
        Code::NotFound
    );
    assert_eq!(
        svc.read(scope.clone(), id(250), ReplayWindow::default())
            .err()
            .unwrap()
            .code(),
        Code::NotFound
    );

    // Mid-stream deletion bumps delete_generation -> typed Revoke(deleted) ends stream (P-replay-6)
    let mut del_stream = svc
        .read(scope.clone(), replay, ReplayWindow::default())
        .expect("open");
    assert_eq!(
        del_stream.next_event().unwrap().kind,
        ReplayEventKind::Checkpoint
    );
    control.with_state_mut(|s| {
        s.add_deletion(
            org,
            ReplayDeletionRule::EntityReplay {
                org,
                project: p1,
                replay,
            },
        );
    });
    let rev = del_stream.next_event().expect("revoke event");
    assert_eq!(rev.kind, ReplayEventKind::Revoke);
    assert_eq!(rev.reason, REASON_DELETED);
    assert!(del_stream.next_event().is_none(), "no events after revoke");

    // Reset deletions and test mid-stream auth revocation -> Revoke(authority_revoked)
    control.with_state_mut(|s| s.deletions.clear());
    let mut auth_stream = svc
        .read(scope.clone(), replay, ReplayWindow::default())
        .expect("open");
    assert_eq!(
        auth_stream.next_event().unwrap().kind,
        ReplayEventKind::Checkpoint
    );
    auth.revoke();
    let rev2 = auth_stream.next_event().expect("revoke");
    assert_eq!(rev2.kind, ReplayEventKind::Revoke);
    assert_eq!(rev2.reason, REASON_AUTHORITY_REVOKED);
    assert!(auth_stream.next_event().is_none());

    // Unreachable authority emits Error(Unavailable), NOT Revoke (P-replay-6)
    *auth.revoked.lock().unwrap() = false;
    let mut err_stream = svc
        .read(scope.clone(), replay, ReplayWindow::default())
        .expect("open");
    assert_eq!(
        err_stream.next_event().unwrap().kind,
        ReplayEventKind::Checkpoint
    );
    auth.set_transient(true);
    let err_ev = err_stream.next_event().expect("error");
    assert_eq!(err_ev.kind, ReplayEventKind::Error);
    assert_eq!(err_ev.code, Some(Code::Unavailable));
    assert!(err_stream.next_event().is_none());
    auth.set_transient(false);

    // Corrupt stored bytes after planning -> Error(Corrupt) (P-replay-6)
    let mut corrupt_stream = svc
        .read(scope.clone(), replay, ReplayWindow { from: 1, to: 10 })
        .expect("open");
    // Drain 1..=8 (first batch), then tamper seq 9 before second batch fetch!
    for _ in 0..8 {
        assert!(corrupt_stream.next_event().is_some());
    }
    storage.tamper_stored_chunk(replay, 9, |c| c.loss = 777_777);
    let cor_ev = corrupt_stream.next_event().expect("corrupt error");
    assert_eq!(cor_ev.kind, ReplayEventKind::Error);
    assert_eq!(cor_ev.code, Some(Code::Corrupt));
    assert!(corrupt_stream.next_event().is_none());

    // Ambiguous replay present in 2 projects of caller -> identical NotFound (P-replay-5)
    let both_scope = issue_scope(
        org,
        user,
        PolicyEpoch::new(1),
        &[(p1, Permission::ReplayRead), (p2, Permission::ReplayRead)],
        &[],
    );
    storage.insert_raw_row(org, p2, chunks[0].clone());
    assert_eq!(
        svc.read(both_scope, replay, ReplayWindow::default())
            .err()
            .unwrap()
            .code(),
        Code::NotFound
    );

    // Verify remaining closed reason codes match vocabulary
    assert!(reason_allowed(ReplayEventKind::Gap, REASON_HASH_MISMATCH));
    assert!(reason_allowed(
        ReplayEventKind::Gap,
        REASON_DEPENDENCY_MISMATCH
    ));
    assert!(reason_allowed(
        ReplayEventKind::Unsupported,
        REASON_RECORDER_VERSION
    ));
}

// obligation: C07-3
// obligation: P-replay-2
// obligation: P-replay-5
#[test]
fn replay_foreign_session_conflict_hash_dependency_gaps_and_unsupported_version_event() {
    let org = id(80);
    let project = id(81);
    let user = id(82);
    let replay = id(83);
    let session_a = id(84);
    let session_b = id(85);
    let now_ns = 1_700_000_000_000_000_000i64;
    let deadline_ns = now_ns + 600_000_000_000;

    let scope = issue_scope(
        org,
        user,
        PolicyEpoch::new(1),
        &[
            (project, Permission::TelemetryIngest),
            (project, Permission::ReplayRead),
        ],
        &[],
    );
    let storage = MemoryReplayStorage::new(id(86));
    let control = MemoryReplayControl::new();
    let auth = Arc::new(MockReplayAuth::new(vec![project]));
    let svc = ReplayService::new(storage.clone(), auth, control);

    let cp1 = make_checkpoint(replay, session_a, 1, [0u8; 32], now_ns);
    let h1 = chunk_hash(&cp1).unwrap();
    svc.admit_batch(
        &scope,
        project,
        id(87),
        std::slice::from_ref(&cp1),
        deadline_ns,
        now_ns,
    )
    .expect("admit cp1");

    // Foreign session claiming existing replay root -> Conflict BEFORE quota reservation (P-replay-2)
    let foreign_cp2 = make_checkpoint(replay, session_b, 2, h1, now_ns + 100);
    let quotas_before = storage.quota_reservation_count();
    assert_eq!(
        svc.admit_batch(&scope, project, id(88), &[foreign_cp2], deadline_ns, now_ns)
            .unwrap_err()
            .code(),
        Code::Conflict
    );
    assert_eq!(storage.quota_reservation_count(), quotas_before);

    // Inject seq 2 with bad previous_hash (hash_mismatch), seq 3 with valid checkpoint,
    // seq 4 with bad checkpoint_hash (dependency_mismatch), and seq 5 with unsupported recorder version
    let bad_prev = make_delta(replay, session_a, 2, [0x77; 32], 1, h1, now_ns + 200);
    storage.insert_raw_row(org, project, bad_prev);

    let cp3 = make_checkpoint(
        replay,
        session_a,
        3,
        chunk_hash(&make_delta(
            replay,
            session_a,
            2,
            [0x77; 32],
            1,
            h1,
            now_ns + 200,
        ))
        .unwrap(),
        now_ns + 300,
    );
    let h3 = chunk_hash(&cp3).unwrap();
    storage.insert_raw_row(org, project, cp3);

    let bad_dep = make_delta(replay, session_a, 4, h3, 3, [0x44; 32], now_ns + 400);
    storage.insert_raw_row(org, project, bad_dep);

    let mut unsup = make_checkpoint(replay, session_a, 5, [0x33; 32], now_ns + 500);
    unsup.recorder_version = "99".to_owned();
    storage.insert_raw_row(org, project, unsup);

    let mut stream = svc
        .read(scope, replay, ReplayWindow::default())
        .expect("read stream");
    let events = stream.collect_all();
    assert_eq!(events[0].kind, ReplayEventKind::Checkpoint);
    assert_eq!(events[1].kind, ReplayEventKind::Gap);
    assert_eq!(events[1].reason, REASON_HASH_MISMATCH);
    assert_eq!(events[2].kind, ReplayEventKind::Checkpoint);
    assert_eq!(events[2].sequence, 3);
    assert_eq!(events[3].kind, ReplayEventKind::Gap);
    assert_eq!(events[3].reason, REASON_DEPENDENCY_MISMATCH);
    assert_eq!(events[4].kind, ReplayEventKind::Unsupported);
    assert_eq!(events[4].reason, REASON_RECORDER_VERSION);

    // Also verify a checkpoint whose previous_hash contradicts a present predecessor is NOT a recovery point!
    let replay2 = id(89);
    let c1 = make_checkpoint(replay2, session_a, 1, [0u8; 32], now_ns);
    let c2_contradict = make_checkpoint(replay2, session_a, 2, [0xee; 32], now_ns + 100);
    storage.insert_raw_row(org, project, c1);
    storage.insert_raw_row(org, project, c2_contradict);
    let scope2 = issue_scope(
        org,
        user,
        PolicyEpoch::new(1),
        &[(project, Permission::ReplayRead)],
        &[],
    );
    let mut st2 = svc
        .read(scope2, replay2, ReplayWindow::default())
        .expect("read replay2");
    let evs2 = st2.collect_all();
    assert_eq!(evs2.len(), 2);
    assert_eq!(evs2[0].kind, ReplayEventKind::Checkpoint);
    assert_eq!(evs2[1].kind, ReplayEventKind::Gap);
    assert_eq!(evs2[1].reason, REASON_HASH_MISMATCH);
}

// obligation: O2-1
// obligation: P-replay-1
// obligation: P-replay-2
// obligation: P-replay-5
// obligation: P-replay-7
#[test]
fn golden_browser_recorder_fixtures_decode_strictly_and_agree_on_sha256_hash_chain() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let fixtures_root = manifest_dir.join("../../fixtures/replays/recorder");

    let org = id(91);
    let project = id(92);
    let user = id(93);
    let now_ns = 1_700_000_000_000_000_000i64;
    let deadline_ns = now_ns + 600_000_000_000;
    let scope = issue_scope(
        org,
        user,
        PolicyEpoch::new(1),
        &[
            (project, Permission::TelemetryIngest),
            (project, Permission::ReplayRead),
        ],
        &[],
    );

    let mut total_chunks = 0usize;
    for (idx, scenario) in ["session", "append", "recovery"].iter().enumerate() {
        let dir = fixtures_root.join(scenario);
        let manifest_raw =
            std::fs::read(dir.join("manifest.json")).expect("read golden manifest.json");
        let manifest: serde_json::Value =
            serde_json::from_slice(&manifest_raw).expect("parse golden manifest");
        let files = manifest["chunks"].as_array().expect("chunks array");
        assert!(files.len() >= 4, "scenario {scenario} has >= 4 chunks");

        let mut prev_hash = [0u8; 32];
        let mut cp_hash = [0u8; 32];
        let mut decoded_chunks = Vec::with_capacity(files.len());
        let mut first_wire = Vec::new();

        for (i, fname) in files.iter().enumerate() {
            let wire = std::fs::read(dir.join(fname.as_str().unwrap())).expect("read golden chunk");
            if i == 0 {
                first_wire = wire.clone();
            }
            assert!(wire.len() <= MAX_CHUNK_BYTES);
            let chunk = validate_chunk_json(&wire)
                .unwrap_or_else(|e| panic!("{scenario}/{fname}: closed validator refused: {e:?}"));
            assert_eq!(chunk.sequence, (i + 1) as u64);
            assert_eq!(
                chunk.previous_hash, prev_hash,
                "{scenario}/{fname}: cross-language SHA-256 previous_hash mismatch"
            );
            if chunk.checkpoint_sequence == chunk.sequence {
                assert_eq!(chunk.checkpoint_hash, prev_hash);
            } else {
                assert_eq!(
                    chunk.checkpoint_hash, cp_hash,
                    "{scenario}/{fname}: cross-language SHA-256 checkpoint_hash mismatch"
                );
            }
            let h = chunk_hash(&chunk).expect("compute canonical chunk_hash");
            if chunk.checkpoint_sequence == chunk.sequence {
                cp_hash = h;
            }
            prev_hash = h;
            decoded_chunks.push(chunk);
            total_chunks += 1;
        }

        // Closed schema still refuses old recorder shapes (rect/pres/html/text/attributes/dup keys)
        if *scenario == "session" {
            let first_str = std::str::from_utf8(&first_wire).unwrap();
            let root = r#"{"id":"1","parent":"0","tag":"masked","class":"","text":""}"#;
            assert!(first_str.contains(root));
            for bad in [
                first_str.replacen(
                    root,
                    r#"{"id":"1","parent":"0","tag":"masked","class":"","text":"","rect":{"x":0,"y":0,"w":8,"h":8}}"#,
                    1,
                ),
                first_str.replacen(
                    root,
                    r#"{"id":"1","parent":"0","tag":"masked","class":"","text":"","pres":"block"}"#,
                    1,
                ),
                first_str.replacen(r#""gap":"#, r#""html":"<b>x</b>","gap":"#, 1),
                first_str.replacen(r#""gap":"#, r#""loss":"0","gap":"#, 1),
                first_str.replacen(
                    root,
                    r#"{"id":"1","parent":"0","tag":"img","class":"","text":""}"#,
                    1,
                ),
                first_str.replacen(
                    root,
                    r#"{"id":"1","parent":"0","tag":"input","class":"","text":"hunter2"}"#,
                    1,
                ),
            ] {
                assert_eq!(
                    validate_chunk_json(bad.as_bytes()).unwrap_err().code(),
                    Code::Invalid
                );
            }
        }

        // Admit golden chain through production ReplayService and read it back continuously!
        let storage = MemoryReplayStorage::new(id(94 + idx as u8));
        let control = MemoryReplayControl::new();
        let auth = Arc::new(MockReplayAuth::new(vec![project]));
        let svc = ReplayService::new(storage, auth, control);

        let replay_id = decoded_chunks[0].replay_id;
        svc.admit_batch(
            &scope,
            project,
            id(150 + idx as u8),
            &decoded_chunks,
            deadline_ns,
            now_ns,
        )
        .expect("admit golden scenario");

        let mut stream = svc
            .read(scope.clone(), replay_id, ReplayWindow::default())
            .expect("stream golden scenario");
        let events = stream.collect_all();
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e.kind, ReplayEventKind::Checkpoint | ReplayEventKind::Delta))
                .count(),
            decoded_chunks.len(),
            "scenario {scenario} must stream every chunk with proven continuity"
        );
    }
    assert_eq!(
        total_chunks, 17,
        "all 17 golden recorder chunks must be verified"
    );
}

// obligation: P-replay-2
// obligation: P-replay-3
// obligation: O6-6
// obligation: P-replay-5
// obligation: P-replay-6
#[test]
fn out_of_order_batch_rooting_permission_isolation_and_reverse_scan_buffer_cap() {
    let org = id(110);
    let project = id(111);
    let user = id(112);
    let replay = id(113);
    let session = id(114);
    let now_ns = 1_700_000_000_000_000_000i64;
    let deadline_ns = now_ns + 600_000_000_000;

    let scope = issue_scope(
        org,
        user,
        PolicyEpoch::new(1),
        &[
            (project, Permission::TelemetryIngest),
            (project, Permission::ReplayRead),
        ],
        &[],
    );
    let telemetry_only_scope = issue_scope(
        org,
        id(115),
        PolicyEpoch::new(1),
        &[(project, Permission::TelemetryRead)],
        &[],
    );

    let storage = MemoryReplayStorage::new(id(116));
    let control = MemoryReplayControl::new();
    let auth = Arc::new(MockReplayAuth::new(vec![project]));
    let svc = ReplayService::new(storage.clone(), Arc::clone(&auth), control.clone());

    // Batch with delta BEFORE the checkpoint that roots the replay MUST succeed in both
    // admit_batch (Step 4) AND lookup_receipt (O6-6)!
    let cp1 = make_checkpoint(replay, session, 1, [0u8; 32], now_ns);
    let h1 = chunk_hash(&cp1).unwrap();
    let d2 = make_delta(replay, session, 2, h1, 1, h1, now_ns + 100);
    let h2 = chunk_hash(&d2).unwrap();

    svc.admit_batch(
        &scope,
        project,
        id(117),
        &[d2.clone(), cp1.clone()],
        deadline_ns,
        now_ns,
    )
    .expect("batch with leading delta + rooting checkpoint must succeed");

    // Verify lookup_receipt on an out-of-order stored batch also pins checkpoint cleanly (O6-6)
    let replay_ooo = id(118);
    let ooo_cp1 = make_checkpoint(replay_ooo, session, 1, [0u8; 32], now_ns);
    let ooo_h1 = chunk_hash(&ooo_cp1).unwrap();
    let ooo_d2 = make_delta(replay_ooo, session, 2, ooo_h1, 1, ooo_h1, now_ns + 100);
    let batch_ooo = id(119);
    storage
        .append_batch(org, project, batch_ooo, &[ooo_d2, ooo_cp1], deadline_ns)
        .unwrap();
    svc.lookup_receipt(&scope, project, batch_ooo, now_ns)
        .expect("lookup_receipt pins out-of-order batch checkpoint");

    // TelemetryRead alone MUST NOT grant ReplayRead (returns indistinguishable NotFound)!
    assert_eq!(
        svc.read(telemetry_only_scope, replay, ReplayWindow::default())
            .err()
            .expect("telemetry-only denied")
            .code(),
        Code::NotFound
    );

    // Reverse-order storage rows (> READ_BATCH = 8) still stream cleanly with <= 8 bodies buffered!
    let mut prev = h2;
    let mut extra = Vec::new();
    for seq in 3..=12u64 {
        let d = make_delta(
            replay,
            session,
            seq,
            prev,
            1,
            h1,
            now_ns + (seq as i64) * 100,
        );
        prev = chunk_hash(&d).unwrap();
        extra.push(d);
    }
    // Insert extra rows in REVERSE sequence order!
    for c in extra.into_iter().rev() {
        storage.insert_raw_row(org, project, c);
    }
    let mut stream = svc
        .read(scope, replay, ReplayWindow::default())
        .expect("read reverse-stored replay");
    let events = stream.collect_all();
    assert_eq!(events.len(), 12);
    assert!(
        stream.max_buffered_observed() <= READ_BATCH,
        "buffer exceeded READ_BATCH: {}",
        stream.max_buffered_observed()
    );
}
