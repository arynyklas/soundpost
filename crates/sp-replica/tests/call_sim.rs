//! Peer-forwarded read simulation & authority tests (`D7.2-7`, R-41 PR-10, Task 3.2).
//!
//! Proves that a node hosting no voter for a requested data slot can forward a fenced read to a
//! voter peer using a certificate-bound [`ForwardedReadScope`] (never serializing raw
//! `sp_auth::Scope`, preserving `C02-1`/`C02-7`), while refusing spoofed/foreign peer identities,
//! stale incarnations, stale policy epochs, and tampered wire frames.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use sp_auth::testing::issue_scope;
use sp_auth::{Permission, PolicyEpoch, Scope, SourceName};
use sp_model::{
    Cause, Code, Fault, Id, NormalizedBatch, Outcome, Payload, QuotaConsumption, Record, RouteSlot,
    Signal, SourceClass, Stage, hash_canonical,
};
use sp_replica::call::{
    AuthenticatedPeer, AuthorityContext, CallId, CallWireError, ForwardedReadExecutor,
    ForwardedReadMeta, ForwardedReadRequest, ForwardedReadResponse, ForwardedReadScope,
    decode_forwarded_read_request, encode_forwarded_read_request,
};
use sp_replica::engine::{
    GroupIoWork, GroupOutEvent, ReplicatedGroup, ReplicatedGroupConfig, ReplicatedNode,
};
use sp_replica::net::PeerRole;
use sp_replica::seam::RngTimeouts;
use sp_sim::{DiskConfig, Seed, SimClock, SimDisk, Trace, Wall};
use sp_storage::sim_suite::{Probe, ProbeState, SharedDisk, SimDiskHandle};
use sp_storage::store::SharedCrash;
use sp_storage::view::{AuthorityCell, AuthorityView, AuthorityWatermark};

const ADMITTED_NS: u64 = 1_700_000_000_000_000_000;
const DEDUP_NS: u64 = 7 * 24 * 3600 * 1_000_000_000;
const RETAIN_NS: u64 = ADMITTED_NS + 30 * 24 * 3600 * 1_000_000_000;
const INST: &str = "inst-fwd-read";

fn id(n: u8) -> Id {
    Id::from_bytes([n; 16]).expect("nonzero id")
}

fn routed_key(org: Id, project: Id, slot: RouteSlot, kind: Signal, prefix: &str) -> Vec<u8> {
    for i in 0u64.. {
        let key = format!("{prefix}-{i}").into_bytes();
        if RouteSlot::owner(&org, &project, kind, &key) == slot {
            return key;
        }
    }
    unreachable!("routing hash reaches every slot")
}

fn drive_single_voter(
    rg: &mut ReplicatedGroup<SimDiskHandle>,
    initial_io: Vec<GroupIoWork>,
    clock: &SimClock,
) -> Vec<GroupOutEvent> {
    let mut io_q: VecDeque<GroupIoWork> = initial_io.into();
    let mut events = Vec::new();
    while let Some(work) = io_q.pop_front() {
        let step = rg.execute_io(work, clock);
        io_q.extend(step.io);
        events.extend(step.events);
    }
    events
}

struct VoterFixture {
    slot: RouteSlot,
    org: Id,
    project: Id,
    normal_source: Id,
    restricted_source: Id,
    voter_node: ReplicatedNode<SimDiskHandle>,
    non_voter_node: ReplicatedNode<SimDiskHandle>,
    authority: Arc<AuthorityCell>,
    applied_index: u64,
}

fn build_voter_fixture(seed: u64) -> VoterFixture {
    let slot = RouteSlot::new(7).expect("slot 7");
    let org = id(1);
    let project = id(2);
    let normal_source = id(3);
    let restricted_source = id(0x33);
    let producer = id(4);
    let clock = Arc::new(SimClock::new(Wall::from_nanos(ADMITTED_NS)));

    let mut org_epochs = BTreeMap::new();
    org_epochs.insert(org, 1);
    let authority = Arc::new(AuthorityCell::with_view(AuthorityView {
        watermark: AuthorityWatermark {
            control_group: id(0xC0),
            term: 1,
            applied_index: 10,
        },
        org_epochs,
        closing_orgs: BTreeSet::new(),
        closing_projects: BTreeSet::new(),
    }));

    let disk = SharedDisk::new(SimDisk::new(
        DiskConfig::default(),
        Seed(seed),
        Trace::new((*clock).clone()),
    ));
    let cfg = ReplicatedGroupConfig {
        slot,
        raft_id: 1,
        voters: vec![1],
        incarnation: 1,
        owner_generation: 1,
        segment_bytes: 64 * 1024,
        cut_every: u64::MAX,
        domain_name: "n1/g07".to_owned(),
        acknowledge: false,
    };
    let (mut rg, open_out) = ReplicatedGroup::open(
        Probe::new(disk, ProbeState::new()),
        "n1/g07",
        &cfg,
        Some(authority.clone()),
        Box::new(RngTimeouts::new(Seed(seed).fork("v1").rng())),
        SharedCrash::none(),
    )
    .expect("open voter");
    drive_single_voter(&mut rg, open_out.io, &clock);

    // Elect single voter as leader.
    let camp = rg.campaign(Some(&*clock));
    drive_single_voter(&mut rg, camp.io, &clock);
    assert_eq!(rg.leader_id(), 1);

    // Write 1: normal structured log row.
    let rec_normal = Record {
        kind: Signal::Log,
        owner_key: routed_key(org, project, slot, Signal::Log, "norm"),
        time_ns: ADMITTED_NS as i64 + 10,
        admitted_ns: ADMITTED_NS,
        retain_until_ns: RETAIN_NS,
        payload: Payload::Body(b"structured-line".to_vec()),
    };
    let batch_normal = NormalizedBatch {
        org,
        project,
        source: normal_source,
        producer,
        slot,
        batch: id(0x51),
        hash: hash_canonical(b"{\"b\":1}").unwrap(),
        policy_epoch: 1,
        policy_hash: [0x11; 32],
        source_class: SourceClass::Structured.code(),
        consumption: QuotaConsumption::for_records(id(0x61), std::slice::from_ref(&rec_normal)),
        admitted_ns: ADMITTED_NS,
        dedup_until_ns: ADMITTED_NS + DEDUP_NS,
        records: vec![rec_normal],
    };
    let ingest_normal = issue_scope(
        org,
        normal_source,
        PolicyEpoch::new(1),
        &[(project, Permission::TelemetryIngest)],
        &[],
    );
    let step1 = rg.propose_batch(1, &ingest_normal, &batch_normal, 1, Some(&*clock));
    let ev1 = drive_single_voter(&mut rg, step1.io, &clock);
    assert!(ev1.iter().any(|e| matches!(
        e,
        GroupOutEvent::Reply {
            token: 1,
            outcome: Outcome::Applied(_)
        }
    )));

    // Write 2: restricted_raw log row.
    let rec_raw = Record {
        kind: Signal::Log,
        owner_key: routed_key(org, project, slot, Signal::Log, "raw"),
        time_ns: ADMITTED_NS as i64 + 20,
        admitted_ns: ADMITTED_NS,
        retain_until_ns: RETAIN_NS,
        payload: Payload::Body(b"restricted-raw-line".to_vec()),
    };
    let batch_raw = NormalizedBatch {
        org,
        project,
        source: restricted_source,
        producer,
        slot,
        batch: id(0x52),
        hash: hash_canonical(b"{\"b\":2}").unwrap(),
        policy_epoch: 1,
        policy_hash: [0x22; 32],
        source_class: SourceClass::RestrictedRaw.code(),
        consumption: QuotaConsumption::for_records(id(0x62), std::slice::from_ref(&rec_raw)),
        admitted_ns: ADMITTED_NS,
        dedup_until_ns: ADMITTED_NS + DEDUP_NS,
        records: vec![rec_raw],
    };
    let ingest_raw = issue_scope(
        org,
        restricted_source,
        PolicyEpoch::new(1),
        &[(project, Permission::TelemetryIngest)],
        &[],
    );
    let step2 = rg.propose_batch(2, &ingest_raw, &batch_raw, 1, Some(&*clock));
    let ev2 = drive_single_voter(&mut rg, step2.io, &clock);
    assert!(ev2.iter().any(|e| matches!(
        e,
        GroupOutEvent::Reply {
            token: 2,
            outcome: Outcome::Applied(_)
        }
    )));

    let applied_index = rg.published_index();
    assert!(applied_index >= 2);

    let mut voter_node = ReplicatedNode::new(1, authority.clone());
    voter_node.insert_group(rg);
    let non_voter_node = ReplicatedNode::new(2, authority.clone());

    VoterFixture {
        slot,
        org,
        project,
        normal_source,
        restricted_source,
        voter_node,
        non_voter_node,
        authority,
        applied_index,
    }
}

fn default_auth_ctx(org: Id, required_epoch: u64) -> AuthorityContext {
    let mut authorized_members = BTreeMap::new();
    authorized_members.insert(1, 1);
    authorized_members.insert(2, 1);
    let mut org_policy_epochs = BTreeMap::new();
    org_policy_epochs.insert(org, required_epoch);
    AuthorityContext {
        local_installation: INST.to_owned(),
        required_caller_role: PeerRole::Peer,
        authorized_members,
        org_policy_epochs,
        member_allowed_orgs: None,
    }
}

fn peer_cert(node_id: u64, incarnation: u64) -> AuthenticatedPeer {
    AuthenticatedPeer {
        node_id,
        incarnation,
        role: PeerRole::Peer,
        installation: INST.to_owned(),
    }
}

struct WireBridgeExecutor<'a> {
    target: &'a ReplicatedNode<SimDiskHandle>,
    peer: AuthenticatedPeer,
    auth_ctx: AuthorityContext,
    wire_roundtrips: usize,
}

impl ForwardedReadExecutor for WireBridgeExecutor<'_> {
    fn forward_read(&mut self, req: ForwardedReadRequest) -> Result<ForwardedReadResponse, Fault> {
        // Round-trip through the strict "SPFR" wire codec (proving zero raw `sp_auth::Scope`
        // serialization and CRC-32C framing integrity).
        let wire = encode_forwarded_read_request(&req)
            .map_err(|_| Fault::at(Stage::NotCommitted, Cause::Corrupt))?;
        let decoded = decode_forwarded_read_request(&wire)
            .map_err(|_| Fault::at(Stage::NotCommitted, Cause::Corrupt))?;
        assert_eq!(decoded, req);
        self.wire_roundtrips += 1;
        Ok(self
            .target
            .handle_forwarded_read(&self.peer, &decoded, &self.auth_ctx))
    }
}

struct FailingExecutor(Fault);

impl ForwardedReadExecutor for FailingExecutor {
    fn forward_read(&mut self, _req: ForwardedReadRequest) -> Result<ForwardedReadResponse, Fault> {
        Err(self.0)
    }
}

fn meta_for(node: u64, incarnation: u64, seq: u64, restricted: Vec<(Id, Id)>) -> ForwardedReadMeta {
    ForwardedReadMeta {
        call_id: CallId {
            caller_node: node,
            incarnation,
            sequence: seq,
        },
        installation: INST.to_owned(),
        caller_role: PeerRole::Peer,
        restricted_sources: restricted,
    }
}

fn read_scope(org: Id, project: Id, epoch: u64, restricted_source: Option<Id>) -> Scope {
    let mut perms = vec![(project, Permission::TelemetryRead)];
    let mut sources = Vec::new();
    if let Some(src) = restricted_source {
        perms.push((project, Permission::RawRead));
        sources.push((project, SourceName::new(&src.to_string()).unwrap()));
    }
    issue_scope(org, id(0x99), PolicyEpoch::new(epoch), &perms, &sources)
}

// obligation: D7.2-7
#[test]
fn peer_forwarded_read_succeeds_with_cert_bound_forwarded_scope() {
    let f = build_voter_fixture(0x3201);
    let basic_scope = read_scope(f.org, f.project, 1, None);
    let raw_scope = read_scope(f.org, f.project, 1, Some(f.restricted_source));

    // 1. Without a forwarder, the non-voter node preserves Phase 2 PR-10 non-retryable UnsupportedSlot.
    let err = f
        .non_voter_node
        .scan_slot_or_forward(
            f.slot,
            f.applied_index,
            &basic_scope,
            &[f.project],
            Signal::Log,
            0,
            i64::MAX,
            ADMITTED_NS,
            None,
        )
        .expect_err("non-voter without forwarder must return UnsupportedSlot");
    assert_eq!(err.unsupported_slot(), Some(f.slot.get()));
    assert_eq!(err.fault().code(), Code::Unsupported);
    assert!(!err.retryable());

    // 2. With a cert-bound ForwardedReadExecutor, the non-voter forwards to voter node 1 and
    //    gets the exact same rows & watermark as a voter-local scan (R-28 hides restricted_raw
    //    for basic_scope and reveals it for raw_scope!).
    let mut exec = WireBridgeExecutor {
        target: &f.voter_node,
        peer: peer_cert(2, 1),
        auth_ctx: default_auth_ctx(f.org, 1),
        wire_roundtrips: 0,
    };

    let (fwd_basic, wm_basic) = f
        .non_voter_node
        .scan_slot_or_forward(
            f.slot,
            f.applied_index,
            &basic_scope,
            &[f.project],
            Signal::Log,
            0,
            i64::MAX,
            ADMITTED_NS,
            Some((
                &mut exec,
                meta_for(2, 1, 1, vec![(f.project, f.restricted_source)]),
            )),
        )
        .expect("forwarded read for basic_scope");
    let (local_basic, local_wm_basic) = f
        .voter_node
        .scan_slot_fenced(
            f.slot,
            f.applied_index,
            &basic_scope,
            &[f.project],
            Signal::Log,
            0,
            i64::MAX,
            ADMITTED_NS,
        )
        .expect("local read for basic_scope");
    assert_eq!(fwd_basic, local_basic);
    assert_eq!(wm_basic, local_wm_basic);
    assert_eq!(fwd_basic.len(), 1);
    assert_eq!(
        fwd_basic[0].record.payload,
        Payload::Body(b"structured-line".to_vec())
    );

    let (fwd_raw, wm_raw) = f
        .non_voter_node
        .scan_slot_or_forward(
            f.slot,
            f.applied_index,
            &raw_scope,
            &[f.project],
            Signal::Log,
            0,
            i64::MAX,
            ADMITTED_NS,
            Some((
                &mut exec,
                meta_for(2, 1, 2, vec![(f.project, f.restricted_source)]),
            )),
        )
        .expect("forwarded read for raw_scope");
    let (local_raw, local_wm_raw) = f
        .voter_node
        .scan_slot_fenced(
            f.slot,
            f.applied_index,
            &raw_scope,
            &[f.project],
            Signal::Log,
            0,
            i64::MAX,
            ADMITTED_NS,
        )
        .expect("local read for raw_scope");
    assert_eq!(fwd_raw, local_raw);
    assert_eq!(wm_raw, local_wm_raw);
    assert_eq!(fwd_raw.len(), 2);
    assert_eq!(exec.wire_roundtrips, 2);

    // 2b. Calling `scan_slot_or_forward` on the voter node itself serves locally without forwarding.
    let (direct_rows, _) = f
        .voter_node
        .scan_slot_or_forward(
            f.slot,
            f.applied_index,
            &basic_scope,
            &[f.project],
            Signal::Log,
            0,
            i64::MAX,
            ADMITTED_NS,
            Some((&mut exec, meta_for(1, 1, 99, Vec::new()))),
        )
        .expect("local voter serves directly");
    assert_eq!(direct_rows, local_basic);
    assert_eq!(exec.wire_roundtrips, 2);

    // 3. Fenced index ahead of voter's applied view fails closed with retryable Stale.
    let behind_err = f
        .non_voter_node
        .scan_slot_or_forward(
            f.slot,
            f.applied_index + 10,
            &basic_scope,
            &[f.project],
            Signal::Log,
            0,
            i64::MAX,
            ADMITTED_NS,
            Some((&mut exec, meta_for(2, 1, 3, Vec::new()))),
        )
        .expect_err("ahead fenced_index must return Stale");
    assert_eq!(behind_err.fault().code(), Code::Stale);
    assert!(behind_err.retryable());

    // 4. Transport failure surfaces as typed Fault, never silent empty rows.
    let mut failing = FailingExecutor(Fault::at(Stage::NotCommitted, Cause::NoLeader));
    let trans_err = f
        .non_voter_node
        .scan_slot_or_forward(
            f.slot,
            f.applied_index,
            &basic_scope,
            &[f.project],
            Signal::Log,
            0,
            i64::MAX,
            ADMITTED_NS,
            Some((&mut failing, meta_for(2, 1, 4, Vec::new()))),
        )
        .expect_err("transport error must surface typed fault");
    assert_eq!(trans_err.fault().code(), Code::Unavailable);
    assert!(trans_err.retryable());
}

// obligation: D7.2-7
#[test]
fn peer_forwarded_read_refuses_spoofed_and_foreign_peer_identity() {
    let f = build_voter_fixture(0x3202);
    let scope = read_scope(f.org, f.project, 1, None);
    let auth_ctx = default_auth_ctx(f.org, 1);

    let base_req = ForwardedReadRequest {
        call_id: CallId {
            caller_node: 2,
            incarnation: 1,
            sequence: 1,
        },
        slot: f.slot,
        fenced_index: f.applied_index,
        scope: ForwardedReadScope::from_scope(
            &scope,
            &[f.project],
            Signal::Log,
            &[],
            INST.to_owned(),
            PeerRole::Peer,
        ),
        projects: vec![f.project],
        signal: Signal::Log,
        start_ns: 0,
        end_ns: i64::MAX,
        now_wall_ns: ADMITTED_NS,
    };

    // Control: valid cert-bound peer succeeds.
    let ok_resp = f
        .voter_node
        .handle_forwarded_read(&peer_cert(2, 1), &base_req, &auth_ctx);
    assert!(ok_resp.result.is_ok());

    // 1. Spoofed caller_node (cert says node 2, request claims node 1) -> Forbidden.
    let mut spoofed_node = base_req.clone();
    spoofed_node.call_id.caller_node = 1;
    let resp = f
        .voter_node
        .handle_forwarded_read(&peer_cert(2, 1), &spoofed_node, &auth_ctx);
    assert_eq!(
        resp.result.expect_err("spoofed node").code(),
        Code::Forbidden
    );

    // 2. Spoofed incarnation (cert says 1, request claims 2) -> Forbidden.
    let mut spoofed_inc = base_req.clone();
    spoofed_inc.call_id.incarnation = 2;
    let resp = f
        .voter_node
        .handle_forwarded_read(&peer_cert(2, 1), &spoofed_inc, &auth_ctx);
    assert_eq!(
        resp.result.expect_err("spoofed incarnation").code(),
        Code::Forbidden
    );

    // 3. Foreign installation in peer cert -> Unauthenticated.
    let mut foreign_peer = peer_cert(2, 1);
    foreign_peer.installation = "foreign-cluster".to_owned();
    let resp = f
        .voter_node
        .handle_forwarded_read(&foreign_peer, &base_req, &auth_ctx);
    assert_eq!(
        resp.result.expect_err("foreign installation").code(),
        Code::Unauthenticated
    );

    // 4. Wrong peer role in cert -> Forbidden.
    let mut wrong_role = peer_cert(2, 1);
    wrong_role.role = PeerRole::Agent;
    let resp = f
        .voter_node
        .handle_forwarded_read(&wrong_role, &base_req, &auth_ctx);
    assert_eq!(resp.result.expect_err("wrong role").code(), Code::Forbidden);

    // 5. Unknown member node (node 99 not in authorized_members) -> Unauthenticated.
    let mut unknown_req = base_req.clone();
    unknown_req.call_id.caller_node = 99;
    let resp = f
        .voter_node
        .handle_forwarded_read(&peer_cert(99, 1), &unknown_req, &auth_ctx);
    assert_eq!(
        resp.result.expect_err("unknown member").code(),
        Code::Unauthenticated
    );

    // 6. Stale member incarnation -> Unauthenticated.
    let mut stale_inc_ctx = auth_ctx.clone();
    stale_inc_ctx.authorized_members.insert(2, 2);
    let resp = f
        .voter_node
        .handle_forwarded_read(&peer_cert(2, 1), &base_req, &stale_inc_ctx);
    assert_eq!(
        resp.result.expect_err("stale incarnation").code(),
        Code::Unauthenticated
    );

    // 7. Foreign organization -> Forbidden.
    let mut foreign_org_req = base_req.clone();
    foreign_org_req.scope.org = id(0xee);
    let resp = f
        .voter_node
        .handle_forwarded_read(&peer_cert(2, 1), &foreign_org_req, &auth_ctx);
    assert_eq!(
        resp.result.expect_err("foreign org").code(),
        Code::Forbidden
    );

    // 8. Zero visibility fingerprint -> Forbidden.
    let mut zero_fp = base_req.clone();
    zero_fp.scope.fingerprint = [0u8; 32];
    let resp = f
        .voter_node
        .handle_forwarded_read(&peer_cert(2, 1), &zero_fp, &auth_ctx);
    assert_eq!(resp.result.expect_err("zero fp").code(), Code::Forbidden);

    // 9. Non-read permission escalation (InstanceAdmin / OrgAdmin / TelemetryIngest) is refused
    //    both by the wire codec and by handle_forwarded_read.
    for forbidden_perm in [
        Permission::InstanceAdmin,
        Permission::OrgAdmin,
        Permission::TelemetryIngest,
        Permission::PolicyWrite,
    ] {
        let mut escalated = base_req.clone();
        escalated
            .scope
            .project_grants
            .push((f.project, forbidden_perm));
        assert!(
            encode_forwarded_read_request(&escalated).is_err(),
            "wire codec must reject non-read permission {forbidden_perm:?}"
        );
        let resp = f
            .voter_node
            .handle_forwarded_read(&peer_cert(2, 1), &escalated, &auth_ctx);
        assert_eq!(
            resp.result
                .expect_err("non-read permission must be refused")
                .code(),
            Code::Forbidden
        );
    }

    // 10. Cross-project grant smuggling (grant for a project not in `req.projects`) is refused.
    let mut smuggled = base_req.clone();
    smuggled
        .scope
        .project_grants
        .push((id(0xfe), Permission::TelemetryRead));
    let resp = f
        .voter_node
        .handle_forwarded_read(&peer_cert(2, 1), &smuggled, &auth_ctx);
    assert_eq!(
        resp.result
            .expect_err("extraneous project grant must be refused")
            .code(),
        Code::Forbidden
    );

    // 11. Corrupt forwarded response (self-responder or applied_index < fenced_index) is refused
    //     by `scan_slot_or_forward` with `Code::Corrupt`.
    struct CorruptRespExecutor {
        responder_node: u64,
        applied_index: u64,
        wm_slot: RouteSlot,
    }
    impl ForwardedReadExecutor for CorruptRespExecutor {
        fn forward_read(
            &mut self,
            req: ForwardedReadRequest,
        ) -> Result<ForwardedReadResponse, Fault> {
            Ok(ForwardedReadResponse {
                call_id: req.call_id,
                slot: req.slot,
                responder_node: self.responder_node,
                result: Ok((
                    Vec::new(),
                    sp_replica::engine::ShardWatermark {
                        slot: self.wm_slot,
                        group: sp_storage::store::group_id(self.wm_slot),
                        read_index: self.applied_index,
                        applied_index: self.applied_index,
                        visible_last: None,
                    },
                )),
            })
        }
    }
    let mut self_resp = CorruptRespExecutor {
        responder_node: 2, // same as non_voter_node.node_id()
        applied_index: f.applied_index,
        wm_slot: f.slot,
    };
    let err = f
        .non_voter_node
        .scan_slot_or_forward(
            f.slot,
            f.applied_index,
            &scope,
            &[f.project],
            Signal::Log,
            0,
            i64::MAX,
            ADMITTED_NS,
            Some((&mut self_resp, meta_for(2, 1, 50, Vec::new()))),
        )
        .expect_err("self-responder must fail closed");
    assert_eq!(err.fault().code(), Code::Corrupt);

    let mut behind_wm_resp = CorruptRespExecutor {
        responder_node: 1,
        applied_index: f.applied_index - 1,
        wm_slot: f.slot,
    };
    let err = f
        .non_voter_node
        .scan_slot_or_forward(
            f.slot,
            f.applied_index,
            &scope,
            &[f.project],
            Signal::Log,
            0,
            i64::MAX,
            ADMITTED_NS,
            Some((&mut behind_wm_resp, meta_for(2, 1, 51, Vec::new()))),
        )
        .expect_err("applied_index < fenced_index response must fail closed");
    assert_eq!(err.fault().code(), Code::Corrupt);

    // 12. Invalid request bounds (`start_ns > end_ns` or empty projects) fail locally before forwarding.
    let err = f
        .non_voter_node
        .scan_slot_or_forward(
            f.slot,
            f.applied_index,
            &scope,
            &[],
            Signal::Log,
            0,
            i64::MAX,
            ADMITTED_NS,
            Some((&mut behind_wm_resp, meta_for(2, 1, 52, Vec::new()))),
        )
        .expect_err("empty projects must fail locally");
    assert_eq!(err.fault().code(), Code::Invalid);

    // 13. Tampered "SPFR" wire frame fails CRC-32C verification.
    let mut wire = encode_forwarded_read_request(&base_req).expect("encode spfr");
    let mid = wire.len() / 2;
    wire[mid] ^= 0xff;
    assert_eq!(
        decode_forwarded_read_request(&wire),
        Err(CallWireError::ChecksumMismatch)
    );
    let _ = f.normal_source;
}

// obligation: D7.2-7
#[test]
fn peer_forwarded_read_refuses_stale_policy_epoch() {
    let f = build_voter_fixture(0x3203);
    let stale_scope = read_scope(f.org, f.project, 1, None);
    let fresh_scope = read_scope(f.org, f.project, 2, None);

    // 1. AuthorityContext requires org policy_epoch >= 2 -> forwarded epoch 1 refused BEFORE scan.
    let mut exec_epoch2 = WireBridgeExecutor {
        target: &f.voter_node,
        peer: peer_cert(2, 1),
        auth_ctx: default_auth_ctx(f.org, 2),
        wire_roundtrips: 0,
    };
    let err = f
        .non_voter_node
        .scan_slot_or_forward(
            f.slot,
            f.applied_index,
            &stale_scope,
            &[f.project],
            Signal::Log,
            0,
            i64::MAX,
            ADMITTED_NS,
            Some((&mut exec_epoch2, meta_for(2, 1, 1, Vec::new()))),
        )
        .expect_err("stale policy epoch must be refused by AuthorityContext");
    assert_eq!(err.fault().code(), Code::Forbidden);
    assert!(!err.retryable());

    // 2. Even if AuthorityContext still says epoch 1, once the voter's PR-5 AuthorityCell
    //    publishes org epoch 2, the voter refuses forwarded epoch 1 and accepts epoch 2.
    let mut org_epochs = BTreeMap::new();
    org_epochs.insert(f.org, 2);
    f.authority.publish(AuthorityView {
        watermark: AuthorityWatermark {
            control_group: id(0xC0),
            term: 1,
            applied_index: 11,
        },
        org_epochs,
        closing_orgs: BTreeSet::new(),
        closing_projects: BTreeSet::new(),
    });
    let mut exec_epoch1 = WireBridgeExecutor {
        target: &f.voter_node,
        peer: peer_cert(2, 1),
        auth_ctx: default_auth_ctx(f.org, 1),
        wire_roundtrips: 0,
    };
    let cell_err = f
        .non_voter_node
        .scan_slot_or_forward(
            f.slot,
            f.applied_index,
            &stale_scope,
            &[f.project],
            Signal::Log,
            0,
            i64::MAX,
            ADMITTED_NS,
            Some((&mut exec_epoch1, meta_for(2, 1, 2, Vec::new()))),
        )
        .expect_err("PR-5 AuthorityCell must refuse stale forwarded policy epoch");
    assert_eq!(cell_err.fault().code(), Code::Forbidden);

    let (rows, _) = f
        .non_voter_node
        .scan_slot_or_forward(
            f.slot,
            f.applied_index,
            &fresh_scope,
            &[f.project],
            Signal::Log,
            0,
            i64::MAX,
            ADMITTED_NS,
            Some((&mut exec_epoch2, meta_for(2, 1, 3, Vec::new()))),
        )
        .expect("fresh policy epoch 2 succeeds");
    assert_eq!(rows.len(), 1);
}
