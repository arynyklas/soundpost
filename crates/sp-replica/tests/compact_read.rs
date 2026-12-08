//! Replicated voter local compaction + fenced scan verification (`design` §7.3; `plan2` Task 2.20;
//! obligations `D7.3-5`, `D7.3-2`).
//!
//! Proves that a three-voter `ReplicatedGroup` cluster whose voters sit in different local
//! compaction states (uncompacted `RowsV1`, `PagesV1`, and `PagesZstdV1` — compacted locally on
//! followers without any leader term or quorum read, `C05-5`) answers `scan_fenced` identically
//! across metrics (floats, `-0.0`, NaN payloads, `STALE_NAN_BITS`, counts > `2^53`, integer &
//! float `NativeHistogram`s), duplicate logs, and same-batch equal-timestamp records.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use raft::StateRole;
use sp_auth::testing::issue_scope;
use sp_auth::{Permission, PolicyEpoch, Scope};
use sp_model::{
    BatchHash, CounterResetHint, HistogramFlavor, HistogramSpan, Id, IntegerBuckets,
    NativeHistogram, NormalizedBatch, Outcome, Payload, QuotaConsumption, Record, RouteSlot,
    STALE_NAN_BITS, Signal, Value,
};
use sp_replica::engine::{
    GroupIoWork, GroupOutEvent, ReplicatedGroup, ReplicatedGroupConfig, StepOutput,
};
use sp_replica::seam::RngTimeouts;
use sp_sim::{DiskConfig, Seed, SimClock, SimDisk, Trace, Wall};
use sp_storage::compact::CompactionPolicy;
use sp_storage::erase_guard::NoGuard;
use sp_storage::segment::SegmentEncoding;
use sp_storage::sim_suite::{Probe, ProbeState, SharedDisk, SimDiskHandle};
use sp_storage::store::SharedCrash;
use sp_storage::view::{AuthorityCell, AuthorityView, AuthorityWatermark};

const ADMITTED_NS: u64 = 1_700_000_000_000_000_000;
const DEDUP_NS: u64 = 7 * 24 * 3600 * 1_000_000_000;
const RETAIN_NS: u64 = ADMITTED_NS + 30 * 24 * 3600 * 1_000_000_000;

fn id(n: u8) -> Id {
    Id::from_bytes([n; 16]).expect("nonzero id")
}

fn batch_id(n: u64) -> Id {
    let mut b = [0u8; 16];
    b[0] = 0xB0;
    b[8..16].copy_from_slice(&n.to_be_bytes());
    Id::from_bytes(b).expect("nonzero id")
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

fn make_voter(
    seed: u64,
    slot: RouteSlot,
    raft_id: u64,
    voters: &[u64],
    disk: SharedDisk<SimDisk>,
    dir: &str,
    authority: Arc<AuthorityCell>,
) -> (ReplicatedGroup<SimDiskHandle>, VecDeque<GroupIoWork>) {
    let cfg = ReplicatedGroupConfig {
        slot,
        raft_id,
        voters: voters.to_vec(),
        incarnation: 1,
        owner_generation: 1,
        segment_bytes: 16 * 512,
        cut_every: 1,
        domain_name: dir.to_owned(),
        acknowledge: false,
    };
    let timeouts = Box::new(RngTimeouts::new(
        Seed(seed).fork(&format!("voter-{raft_id}")).rng(),
    ));
    let handle = Probe::new(disk, ProbeState::new());
    let (rg, out) = ReplicatedGroup::open(
        handle,
        dir,
        &cfg,
        Some(authority),
        timeouts,
        SharedCrash::none(),
    )
    .expect("open replicated voter");
    (rg, out.io.into_iter().collect())
}

// obligation: D7.3-5
#[test]
fn replicated_voters_in_different_compaction_states_answer_fenced_scans_identically() {
    let seed = 0x2200_BEEF;
    let slot = RouteSlot::new(11).expect("slot");
    let voters = [1u64, 2, 3];
    let org = id(1);
    let project = id(2);
    let source = id(3);
    let producer = id(4);
    let clock = Arc::new(SimClock::new(Wall::from_nanos(ADMITTED_NS)));
    let authority = Arc::new(AuthorityCell::with_view(AuthorityView {
        watermark: AuthorityWatermark {
            control_group: id(0xC0),
            term: 1,
            applied_index: 100,
        },
        org_epochs: BTreeMap::new(),
        closing_orgs: BTreeSet::new(),
        closing_projects: BTreeSet::new(),
    }));

    let mut disks: BTreeMap<u64, SharedDisk<SimDisk>> = BTreeMap::new();
    let mut groups: BTreeMap<u64, ReplicatedGroup<SimDiskHandle>> = BTreeMap::new();
    let mut pending_io: BTreeMap<u64, VecDeque<GroupIoWork>> = BTreeMap::new();
    let mut net: VecDeque<(u64, u64, sp_replica::node::PeerMessage)> = VecDeque::new();
    let mut replies: Vec<(u64, Outcome<sp_model::Receipt>)> = Vec::new();

    for &vid in &voters {
        let disk = SharedDisk::new(SimDisk::new(
            DiskConfig::default(),
            Seed(seed ^ vid),
            Trace::new((*clock).clone()),
        ));
        let dir = format!("n{vid}/g11");
        let (rg, io) = make_voter(
            seed,
            slot,
            vid,
            &voters,
            disk.clone(),
            &dir,
            authority.clone(),
        );
        disks.insert(vid, disk);
        groups.insert(vid, rg);
        pending_io.insert(vid, io);
    }

    let absorb = |vid: u64,
                  out: StepOutput,
                  pending_io: &mut BTreeMap<u64, VecDeque<GroupIoWork>>,
                  net: &mut VecDeque<(u64, u64, sp_replica::node::PeerMessage)>,
                  replies: &mut Vec<(u64, Outcome<sp_model::Receipt>)>| {
        for w in out.io {
            pending_io.get_mut(&vid).unwrap().push_back(w);
        }
        for ev in out.events {
            match ev {
                GroupOutEvent::Send { to, message } => net.push_back((vid, to, message)),
                GroupOutEvent::Reply { token, outcome } => replies.push((token, outcome)),
                _ => {}
            }
        }
    };

    let drive = |groups: &mut BTreeMap<u64, ReplicatedGroup<SimDiskHandle>>,
                 pending_io: &mut BTreeMap<u64, VecDeque<GroupIoWork>>,
                 net: &mut VecDeque<(u64, u64, sp_replica::node::PeerMessage)>,
                 replies: &mut Vec<(u64, Outcome<sp_model::Receipt>)>,
                 clock: &SimClock| {
        for _ in 0..400 {
            let mut progress = false;
            for &vid in &voters {
                while let Some(work) = pending_io.get_mut(&vid).unwrap().pop_front() {
                    progress = true;
                    let out = groups.get_mut(&vid).unwrap().execute_io(work, clock);
                    absorb(vid, out, pending_io, net, replies);
                }
            }
            while let Some((_from, to, msg)) = net.pop_front() {
                progress = true;
                let out = groups.get_mut(&to).unwrap().on_message(msg, Some(clock));
                absorb(to, out, pending_io, net, replies);
            }
            if !progress {
                break;
            }
        }
    };

    // Elect voter 1 as leader.
    let out = groups.get_mut(&1).unwrap().campaign(Some(&*clock));
    absorb(1, out, &mut pending_io, &mut net, &mut replies);
    for _ in 0..30 {
        drive(&mut groups, &mut pending_io, &mut net, &mut replies, &clock);
        if groups[&1].role() == StateRole::Leader {
            break;
        }
        for &vid in &voters {
            let out = groups.get_mut(&vid).unwrap().tick(Some(&*clock));
            absorb(vid, out, &mut pending_io, &mut net, &mut replies);
        }
    }
    assert_eq!(groups[&1].role(), StateRole::Leader);

    let scope: Scope = issue_scope(
        org,
        source,
        PolicyEpoch::new(1),
        &[
            (project, Permission::TelemetryIngest),
            (project, Permission::TelemetryRead),
        ],
        &[],
    );

    let mk_metric_a = routed_key(org, project, slot, Signal::Metric, "aaa-metric");
    let mk_metric_z = routed_key(org, project, slot, Signal::Metric, "zzz-metric");
    let mk_log_a = routed_key(org, project, slot, Signal::Log, "aaa-log");
    let mk_log_z = routed_key(org, project, slot, Signal::Log, "zzz-log");

    let int_hist = NativeHistogram {
        schema: 3,
        zero_threshold_bits: 0.001f64.to_bits(),
        sum_bits: STALE_NAN_BITS,
        reset_hint: CounterResetHint::Reset,
        positive_spans: vec![HistogramSpan {
            offset: 0,
            length: 2,
        }],
        negative_spans: Vec::new(),
        custom_bounds_bits: Vec::new(),
        stale: false,
        flavor: HistogramFlavor::Integer {
            count: (1u64 << 53) + 19,
            zero_count: (1u64 << 53) + 7,
            positive_buckets: IntegerBuckets::Delta(vec![10, -3]),
            negative_buckets: IntegerBuckets::Delta(Vec::new()),
        },
    };
    let float_hist = NativeHistogram {
        schema: -53,
        zero_threshold_bits: 0u64,
        sum_bits: 42.25f64.to_bits(),
        reset_hint: CounterResetHint::Gauge,
        positive_spans: vec![HistogramSpan {
            offset: 0,
            length: 2,
        }],
        negative_spans: Vec::new(),
        custom_bounds_bits: vec![0.1f64.to_bits(), 1.0f64.to_bits()],
        stale: true,
        flavor: HistogramFlavor::Float {
            count_bits: 5.5f64.to_bits(),
            zero_count_bits: (-0.0f64).to_bits(),
            positive_buckets: vec![2.5f64.to_bits(), 0x7ff8_0000_0000_0099],
            negative_buckets: Vec::new(),
        },
    };

    let base_t: i64 = 1_700_000_000_000_000_000;
    let batches_records = vec![
        // Batch 1: reversed owner_key order ("zzz" before "aaa") at the EXACT SAME timestamp!
        vec![
            Record {
                kind: Signal::Log,
                owner_key: mk_log_z.clone(),
                time_ns: base_t + 1_000,
                admitted_ns: ADMITTED_NS,
                retain_until_ns: RETAIN_NS,
                payload: Payload::Body(b"same-ts-ordinal-0-zzz".to_vec()),
            },
            Record {
                kind: Signal::Log,
                owner_key: mk_log_a.clone(),
                time_ns: base_t + 1_000,
                admitted_ns: ADMITTED_NS,
                retain_until_ns: RETAIN_NS,
                payload: Payload::Body(b"same-ts-ordinal-1-aaa".to_vec()),
            },
            Record {
                kind: Signal::Metric,
                owner_key: mk_metric_z.clone(),
                time_ns: base_t + 2_000,
                admitted_ns: ADMITTED_NS,
                retain_until_ns: RETAIN_NS,
                payload: Payload::Sample(Value::Float {
                    bits: (-0.0f64).to_bits(),
                }),
            },
            Record {
                kind: Signal::Metric,
                owner_key: mk_metric_a.clone(),
                time_ns: base_t + 2_000,
                admitted_ns: ADMITTED_NS,
                retain_until_ns: RETAIN_NS,
                payload: Payload::Sample(Value::Histogram(Box::new(int_hist))),
            },
        ],
        // Batch 2: duplicate log + float histogram + stale NaN + count > 2^53
        vec![
            Record {
                kind: Signal::Log,
                owner_key: mk_log_z.clone(),
                time_ns: base_t + 1_000,
                admitted_ns: ADMITTED_NS,
                retain_until_ns: RETAIN_NS,
                payload: Payload::Body(b"same-ts-ordinal-0-zzz".to_vec()),
            },
            Record {
                kind: Signal::Metric,
                owner_key: mk_metric_a.clone(),
                time_ns: base_t + 3_000,
                admitted_ns: ADMITTED_NS,
                retain_until_ns: RETAIN_NS,
                payload: Payload::Sample(Value::Histogram(Box::new(float_hist))),
            },
            Record {
                kind: Signal::Metric,
                owner_key: mk_metric_z.clone(),
                time_ns: base_t + 3_000,
                admitted_ns: ADMITTED_NS,
                retain_until_ns: RETAIN_NS,
                payload: Payload::Sample(Value::Float {
                    bits: STALE_NAN_BITS,
                }),
            },
        ],
        // Batch 3: out-of-order earlier sample + count > 2^53
        vec![
            Record {
                kind: Signal::Metric,
                owner_key: mk_metric_a.clone(),
                time_ns: base_t + 500,
                admitted_ns: ADMITTED_NS,
                retain_until_ns: RETAIN_NS,
                payload: Payload::Sample(Value::Count((1u64 << 53) + 77)),
            },
            Record {
                kind: Signal::Log,
                owner_key: mk_log_a.clone(),
                time_ns: base_t + 500,
                admitted_ns: ADMITTED_NS,
                retain_until_ns: RETAIN_NS,
                payload: Payload::Body(b"earlier-log".to_vec()),
            },
        ],
    ];

    for (i, records) in batches_records.into_iter().enumerate() {
        let seq = (i as u64) + 1;
        let consumption = QuotaConsumption::for_records(batch_id(100 + seq), &records);
        let b = NormalizedBatch {
            org,
            project,
            source,
            producer,
            slot,
            batch: batch_id(seq),
            hash: BatchHash::from_stored([seq as u8; 32]),
            policy_epoch: 1,
            policy_hash: [0xEE; 32],
            source_class: 1,
            consumption,
            admitted_ns: ADMITTED_NS,
            dedup_until_ns: ADMITTED_NS + DEDUP_NS,
            records,
        };
        b.check().expect("valid batch");
        let out = groups
            .get_mut(&1)
            .unwrap()
            .propose_batch(seq, &scope, &b, 0, Some(&*clock));
        absorb(1, out, &mut pending_io, &mut net, &mut replies);
        for _ in 0..20 {
            drive(&mut groups, &mut pending_io, &mut net, &mut replies, &clock);
            if replies.iter().any(|(t, _)| *t == seq) {
                break;
            }
            for &vid in &voters {
                let out = groups.get_mut(&vid).unwrap().tick(Some(&*clock));
                absorb(vid, out, &mut pending_io, &mut net, &mut replies);
            }
        }
        assert!(
            replies
                .iter()
                .any(|(t, o)| *t == seq && matches!(o, Outcome::Applied(_))),
            "batch {seq} must be applied"
        );
    }

    // Drive ticks so all 3 voters apply and seal every batch into segments.
    let target_index = groups[&1].applied_index();
    for _ in 0..30 {
        for &vid in &voters {
            let out = groups.get_mut(&vid).unwrap().tick(Some(&*clock));
            absorb(vid, out, &mut pending_io, &mut net, &mut replies);
        }
        drive(&mut groups, &mut pending_io, &mut net, &mut replies, &clock);
        if voters
            .iter()
            .all(|vid| groups[vid].published_index() >= target_index)
        {
            break;
        }
    }
    for &vid in &voters {
        assert_eq!(groups[&vid].published_index(), target_index);
        assert!(
            groups[&vid].view().segments.segments.len() >= 2,
            "voter {vid} should have multiple sealed segments"
        );
    }

    // Locally compact FOLLOWER voter 2 into PagesZstdV1 and FOLLOWER voter 3 into PagesV1,
    // leaving LEADER voter 1 completely uncompacted (RowsV1) — zero leader term needed (C05-5)!
    assert_eq!(groups[&2].role(), StateRole::Follower);
    assert_eq!(groups[&3].role(), StateRole::Follower);
    let rep2 = groups
        .get_mut(&2)
        .unwrap()
        .compact_now(CompactionPolicy::compact_all(
            SegmentEncoding::default_pages_zstd(),
        ))
        .expect("follower 2 compact")
        .expect("follower 2 compacted");
    assert!(rep2.stats.input_segments > rep2.stats.output_segments);
    let reclaimed2 = groups
        .get_mut(&2)
        .unwrap()
        .reclaim_compacted(&NoGuard)
        .expect("reclaim follower 2");
    assert_eq!(reclaimed2, rep2.stats.input_segments);

    let rep3 = groups
        .get_mut(&3)
        .unwrap()
        .compact_now(CompactionPolicy::compact_all(
            SegmentEncoding::default_pages(),
        ))
        .expect("follower 3 compact")
        .expect("follower 3 compacted");
    assert!(rep3.stats.input_segments > rep3.stats.output_segments);

    // Every voter in its distinct compaction state MUST answer `scan_fenced` identically!
    for signal in [Signal::Metric, Signal::Log] {
        let (rows1, wm1) = groups[&1]
            .scan_fenced(
                target_index,
                &scope,
                &[project],
                signal,
                i64::MIN,
                i64::MAX,
                ADMITTED_NS,
            )
            .expect("voter 1 scan");
        let (rows2, wm2) = groups[&2]
            .scan_fenced(
                target_index,
                &scope,
                &[project],
                signal,
                i64::MIN,
                i64::MAX,
                ADMITTED_NS,
            )
            .expect("voter 2 scan (PagesZstdV1)");
        let (rows3, wm3) = groups[&3]
            .scan_fenced(
                target_index,
                &scope,
                &[project],
                signal,
                i64::MIN,
                i64::MAX,
                ADMITTED_NS,
            )
            .expect("voter 3 scan (PagesV1)");
        assert!(!rows1.is_empty());
        assert_eq!(rows2, rows1, "PagesZstdV1 follower diverged on {signal:?}");
        assert_eq!(rows3, rows1, "PagesV1 follower diverged on {signal:?}");
        assert_eq!(wm2, wm1);
        assert_eq!(wm3, wm1);
    }

    // Reopen compacted follower voter 2 and verify `scan_fenced` still matches leader voter 1.
    drop(groups.remove(&2));
    let (reopened2, _) = make_voter(
        seed,
        slot,
        2,
        &voters,
        disks[&2].clone(),
        "n2/g11",
        authority.clone(),
    );
    for signal in [Signal::Metric, Signal::Log] {
        let (rows1, _) = groups[&1]
            .scan_fenced(
                target_index,
                &scope,
                &[project],
                signal,
                i64::MIN,
                i64::MAX,
                ADMITTED_NS,
            )
            .expect("voter 1 scan");
        let (rows2, _) = reopened2
            .scan_fenced(
                target_index,
                &scope,
                &[project],
                signal,
                i64::MIN,
                i64::MAX,
                ADMITTED_NS,
            )
            .expect("reopened follower 2 scan");
        assert_eq!(
            rows2, rows1,
            "reopened compacted follower diverged on {signal:?}"
        );
    }
}
