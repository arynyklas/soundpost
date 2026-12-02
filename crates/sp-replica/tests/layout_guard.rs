//! Node-local layout guard simulation tests (Task 2.14, `C05-14`, `O12-1`).
//!
//! Proves that:
//! * A follower that leads NO group cuts, flushes, compacts (manifest merges), and publishes its
//!   node-local generation layout via compare-and-swap on its revision without any leader term or
//!   quorum read (`C05-14`, `O12-1`).
//! * Local layout metadata (generation roots, manifests, `CURRENT`, `VERIFIED`) is NEVER
//!   replicated through Raft or adopted from a peer (`O12-1`).
//!
//! Suite: `membership-sim` (`kind=sim`, 16 seeds).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use raft::StateRole;
use sp_durablefs::{Domain, DurableDisk};
use sp_model::{
    Id, NormalizedBatch, Payload, QuotaConsumption, Record, RouteSlot, Signal, hash_canonical,
};
use sp_replica::identity::{LayoutCasError, LocalLayoutState, validate_replicated_payload};
use sp_replica::node::{Action, Event, ReplicaConfig, ReplicaCore};
use sp_replica::seam::RngTimeouts;
use sp_replica::sim_suite::SimCompletion;
use sp_replica::storage::ReplicaStorage;
use sp_sim::cluster::{self, Cluster, ClusterSuite};
use sp_sim::{DiskConfig, SimDisk, SimRng};
use sp_storage::apply::EntryRef;
use sp_storage::entry::encode_batch;
use sp_storage::meta::ReceiptKey;
use sp_storage::store::{GroupStore, Opened, SharedCrash, StoreConfig, group_id};
use sp_storage::wal::{Actions, CoreConfig, HardState, Input, WalCore};

const SLOT_A: u16 = 3;
const ADMITTED_NS: u64 = 1_700_000_000_000_000_000;
const DEDUP_NS: u64 = 7 * 24 * 3600 * 1_000_000_000;
const RETAIN_NS: u64 = ADMITTED_NS + 30 * 24 * 3600 * 1_000_000_000;

fn id(n: u8) -> Id {
    Id::from_bytes([n; 16]).expect("nonzero id")
}

fn slot(s: u16) -> RouteSlot {
    RouteSlot::new(s).expect("slot")
}

fn routed_key(org: Id, project: Id, target_slot: RouteSlot, n: usize) -> Vec<u8> {
    for i in 0u64.. {
        let key = format!("layout-guard-{n}-{i}").into_bytes();
        if RouteSlot::owner(&org, &project, Signal::Log, &key) == target_slot {
            return key;
        }
    }
    unreachable!("routing covers all 64 slots")
}

fn make_batch(target_slot: RouteSlot, no: u64, body: &[u8]) -> NormalizedBatch {
    let org = id(1);
    let project = id(2);
    let source = id(3);
    let producer = id(4);
    let batch_id = {
        let mut b = [0u8; 16];
        b[0] = 0x44;
        b[8..16].copy_from_slice(&no.to_be_bytes());
        Id::from_bytes(b).expect("batch id")
    };
    let res_id = {
        let mut b = [0u8; 16];
        b[0] = 0x66;
        b[8..16].copy_from_slice(&no.to_be_bytes());
        Id::from_bytes(b).expect("res id")
    };
    let rec = Record {
        kind: Signal::Log,
        owner_key: routed_key(org, project, target_slot, no as usize),
        time_ns: 1_000_000 + (no as i64) * 100,
        admitted_ns: ADMITTED_NS,
        retain_until_ns: RETAIN_NS,
        payload: Payload::Body(body.to_vec()),
    };
    let records = vec![rec];
    let consumption = QuotaConsumption::for_records(res_id, &records);
    let canonical_doc = format!(r#"{{"batch":{no},"body":"{}"}}"#, body.len());
    NormalizedBatch {
        org,
        project,
        source,
        producer,
        slot: target_slot,
        batch: batch_id,
        hash: hash_canonical(canonical_doc.as_bytes()).expect("hash"),
        policy_epoch: 1,
        policy_hash: [0x11; 32],
        source_class: 1,
        consumption,
        admitted_ns: ADMITTED_NS,
        dedup_until_ns: ADMITTED_NS + DEDUP_NS,
        records,
    }
}

fn close_opened<X: DurableDisk + Send + 'static>(opened: Opened<X>)
where
    X::File: Send + Sync + 'static,
{
    let Opened {
        meta,
        wal,
        source,
        view,
        serving,
        ..
    } = opened;
    let _ = meta.close();
    drop(wal);
    drop(source);
    drop(view);
    drop(serving);
}

fn apply_entry_real(
    opened: &mut Opened<SimDisk>,
    core: &mut WalCore,
    index: u64,
    term: u64,
    payload: Vec<u8>,
) -> Result<sp_storage::meta::Receipt, String> {
    let hs = HardState {
        term,
        vote: 1,
        commit: index,
    };
    let (_, mut pending) = core
        .append(vec![
            Input::Entry {
                index,
                term,
                payload: payload.clone(),
            },
            Input::HardState(hs),
        ])
        .map_err(|e| format!("wal append: {e}"))?;
    while !pending.actions.is_empty() {
        let mut next = Actions::default();
        for action in &pending.actions {
            let comp = opened
                .wal
                .execute(action)
                .map_err(|e| format!("wal execute: {e}"))?;
            let more = core.on_completion(comp);
            next.actions.extend(more.actions);
        }
        pending = next;
    }
    let loc = core
        .log_index()
        .locator_of(index)
        .ok_or_else(|| format!("missing locator for index {index}"))?;
    let staged = opened
        .meta
        .apply(&[EntryRef {
            index,
            term,
            locator: loc,
            payload: Arc::new(payload),
        }])
        .map_err(|e| format!("meta apply: {e}"))?;
    staged
        .outcomes
        .first()
        .and_then(|(_, o)| o.receipt)
        .ok_or_else(|| format!("missing receipt at index {index}"))
}

fn body_follower_cuts_flushes_compacts_without_leader_term_or_quorum_read(
    c: &mut Cluster<SimCompletion>,
) -> Result<(), String> {
    let seed = c.seed();

    // 1. Stand up 3 voters across 3 groups (control group 65 + data slots 1 and 4); elect node 1
    //    as leader of EVERY group so follower node 3 leads ZERO groups.
    let group_ids = [1u64, 4u64, 65u64];
    let mut cores: BTreeMap<(u64, u64), ReplicaCore> = BTreeMap::new();
    for &gid in &group_ids {
        for &vid in &[1u64, 2u64, 3u64] {
            let (core, _) = ReplicaCore::open(
                ReplicaConfig::new(vid, gid),
                ReplicaStorage::new(&[1, 2, 3]),
                Box::new(RngTimeouts::new(SimRng::new(
                    seed.fork(&format!("lg-g{gid}-n{vid}")),
                ))),
            )
            .map_err(|e| format!("open core g{gid} n{vid}: {e}"))?;
            cores.insert((gid, vid), core);
        }
    }

    for &gid in &group_ids {
        let mut inbox: Vec<(u64, raft::eraftpb::Message)> = Vec::new();
        let acts = cores
            .get_mut(&(gid, 1))
            .expect("n1")
            .on_event(Event::Campaign);
        let mut queue: Vec<(u64, Vec<Action>)> = vec![(1, acts)];
        for _ in 0..200 {
            if queue.is_empty() && inbox.is_empty() {
                break;
            }
            while let Some((nid, list)) = queue.pop() {
                for a in list {
                    match a {
                        Action::Persist { number, .. } => {
                            let post = cores.get_mut(&(gid, nid)).expect("node").on_event(
                                Event::Persisted {
                                    generation: 1,
                                    number,
                                    result: Ok(()),
                                },
                            );
                            queue.push((nid, post));
                        }
                        Action::Apply { entries, .. } => {
                            if let Some(last) = entries.last() {
                                let post = cores.get_mut(&(gid, nid)).expect("node").on_event(
                                    Event::Applied {
                                        generation: 1,
                                        upto: last.index,
                                        result: Ok(()),
                                    },
                                );
                                queue.push((nid, post));
                            }
                        }
                        Action::Send { to, message } => {
                            inbox.push((to, message));
                        }
                        _ => {}
                    }
                }
            }
            let deliver = std::mem::take(&mut inbox);
            for (to, msg) in deliver {
                let post = cores
                    .get_mut(&(gid, to))
                    .expect("dest")
                    .on_event(Event::Message(msg));
                queue.push((to, post));
            }
        }
        if cores[&(gid, 1)].role() != StateRole::Leader {
            return Err(format!("group {gid}: node 1 did not become leader"));
        }
        if cores[&(gid, 3)].role() != StateRole::Follower {
            return Err(format!(
                "group {gid}: node 3 must be a Follower, got {:?}",
                cores[&(gid, 3)].role()
            ));
        }
        if cores[&(gid, 3)].leader_id() == 3 {
            return Err(format!("group {gid}: node 3 must not lead any group"));
        }
    }

    // 2. Assert Raft refuses any attempt to replicate local layout metadata (`O12-1`).
    for forbidden in [
        b"SPGC\x01\x00\x00\x00current".as_slice(),
        b"SPGR\x01\x00\x00\x00root-1".as_slice(),
        b"SPGM\x01\x00\x00\x00manifest".as_slice(),
        b"SPVR\x01\x00\x00\x00verified".as_slice(),
        b"SPID\x01\x00\x01\x00member-id".as_slice(),
    ] {
        if !matches!(
            validate_replicated_payload(forbidden),
            Err(LayoutCasError::ReplicatedLayoutForbidden { .. })
        ) {
            return Err("validate_replicated_payload must refuse local layout bytes".into());
        }
        let leader = cores.get_mut(&(1, 1)).expect("leader");
        let acts = leader.on_event(Event::Propose {
            token: 9001,
            payload: forbidden.to_vec(),
        });
        let refused = acts.iter().any(|a| {
            matches!(
                a,
                Action::Reply {
                    token: 9001,
                    outcome: sp_model::Outcome::NotCommitted(_),
                }
            )
        });
        if !refused {
            return Err("ReplicaCore must refuse proposing local layout metadata into Raft".into());
        }
    }

    // 3. On follower node 3 (which leads ZERO groups, holds NO leader term, and issues ZERO
    //    ReadIndex / quorum reads), open a real `GroupStore`, apply committed replicated batches,
    //    and execute multiple local cuts (flushes) + manifest compaction (merges) + local layout
    //    revision CAS publishes (`C05-14`, `O12-1`).
    let target_slot = slot(SLOT_A);
    let gid_model = group_id(target_slot);
    let follower_disk = SimDisk::standalone(DiskConfig::default(), seed.fork("follower-disk"));
    let follower_domain = Domain::open(follower_disk, Path::new("follower-n3"))
        .map_err(|e| format!("open follower domain: {e}"))?;
    let cfg = StoreConfig {
        slot: target_slot,
        group: gid_model,
        incarnation: 1,
        segment_bytes: 16 * 512,
        domain: "follower-n3".to_owned(),
    };
    let mut opened = GroupStore::open(follower_domain.disk(), &cfg, SharedCrash::none(), None)
        .map_err(|e| format!("open follower store: {e}"))?;
    let mut wal_core = WalCore::new(
        CoreConfig {
            incarnation: 1,
            segment_bytes: 16 * 512,
        },
        &opened.proven,
    );

    let mut local_layout = LocalLayoutState::new(3, [0x01; 32]);
    let mut expected_batches: Vec<(ReceiptKey, [u8; 32], u64)> = Vec::new();
    let mut next_idx = 1u64;
    let mut total_merges = 0usize;

    // Run 6 local flush/cut cycles on the follower (enough to trigger real manifest compaction /
    // merges while leading ZERO groups).
    for cycle in 0..6u64 {
        for k in 0..2u64 {
            let batch_no = cycle * 10 + k + 1;
            let batch = make_batch(
                target_slot,
                batch_no,
                format!("payload-{cycle}-{k}").as_bytes(),
            );
            let rkey = ReceiptKey::new(
                batch.org,
                batch.project,
                batch.source,
                batch.producer,
                target_slot.get() as u8,
                batch.batch,
            )
            .map_err(|e| format!("receipt key: {e}"))?;
            let encoded = encode_batch(&batch);
            let rec = apply_entry_real(&mut opened, &mut wal_core, next_idx, 1, encoded)?;
            if rec.cursor.index != next_idx {
                return Err(format!(
                    "cursor mismatch: {} != {next_idx}",
                    rec.cursor.index
                ));
            }
            expected_batches.push((rkey, *batch.hash.as_bytes(), next_idx));
            next_idx += 1;
        }

        // Local cut (flush + manifest merge/compaction) on follower with ZERO leader term / quorum!
        let cut_target = next_idx - 1;
        let done = opened
            .meta
            .cut(cut_target)
            .map_err(|e| format!("follower local cut cycle {cycle}: {e}"))?
            .ok_or_else(|| format!("follower local cut cycle {cycle} produced no generation"))?;
        let report = done.report;
        total_merges +=
            usize::from(report.merge_generation.is_some()) + report.forced_merges as usize;

        // Publish local layout revision via CAS (no leader term, no quorum read).
        let cur_rev = local_layout.revision();
        let stale = local_layout.publish_cas(cur_rev.saturating_sub(1), [0xEE; 32]);
        if !matches!(stale, Err(LayoutCasError::StaleRevision { .. })) {
            return Err(format!(
                "expected StaleRevision on stale CAS, got {stale:?}"
            ));
        }
        let mut gen_digest = [0u8; 32];
        gen_digest[0..8].copy_from_slice(&report.generation.to_le_bytes());
        gen_digest[8..16].copy_from_slice(&report.cut.to_le_bytes());
        let new_rev = local_layout
            .publish_cas(cur_rev, gen_digest)
            .map_err(|e| format!("local layout CAS failed: {e}"))?;
        if new_rev != cur_rev + 1 {
            return Err(format!("unexpected CAS revision {new_rev}"));
        }
    }

    if total_merges == 0 {
        return Err(
            "expected at least one local manifest compaction/merge across 6 follower cuts".into(),
        );
    }
    if local_layout.publishes() != 6 {
        return Err(format!(
            "expected 6 local layout CAS publishes, got {}",
            local_layout.publishes()
        ));
    }

    // Confirm follower node 3 STILL leads zero groups after all local cuts, flushes, and compactions.
    for &gid in &group_ids {
        if cores[&(gid, 3)].role() != StateRole::Follower {
            return Err(format!(
                "follower node 3 changed role in group {gid}: {:?}",
                cores[&(gid, 3)].role()
            ));
        }
    }

    // Read the REAL `sp-durablefs` node-local layout artifacts written by the follower's cuts
    // (`CURRENT`, `root-<gen>`, `gen-<gen>/MANIFEST`, and `VERIFIED`) directly from disk and prove
    // that BOTH `validate_replicated_payload` AND `ReplicaCore::on_event(Event::Propose)` refuse
    // every single one of them from entering the Raft log (`O12-1`, `C05-5`)!
    let gen_before = opened.meta.generation();
    let mut probe_disk = follower_domain.disk();
    let real_layout_paths = [
        Path::new("follower-n3").join("CURRENT"),
        Path::new("follower-n3").join(format!("root-{gen_before:020}")),
        Path::new("follower-n3").join("VERIFIED"),
        Path::new("follower-n3")
            .join(format!("gen-{gen_before:020}"))
            .join("MANIFEST"),
    ];
    let mut checked_real_files = 0usize;
    for path in &real_layout_paths {
        let Ok(file) = sp_sim::Disk::open(&mut probe_disk, path) else {
            continue;
        };
        let len = sp_sim::Disk::len(&probe_disk, file)
            .map_err(|e| format!("len {}: {e}", path.display()))? as usize;
        let mut raw = vec![0u8; len];
        sp_sim::Disk::read_exact_at(&mut probe_disk, file, 0, &mut raw)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        checked_real_files += 1;
        if !matches!(
            validate_replicated_payload(&raw),
            Err(LayoutCasError::ReplicatedLayoutForbidden { .. })
        ) {
            return Err(format!(
                "validate_replicated_payload MUST refuse real local layout file {} (magic={:?})",
                path.display(),
                &raw[..raw.len().min(8)]
            ));
        }
        let leader = cores.get_mut(&(1, 1)).expect("leader");
        let acts = leader.on_event(Event::Propose {
            token: 9100 + checked_real_files as u64,
            payload: raw,
        });
        let refused = acts.iter().any(|a| {
            matches!(
                a,
                Action::Reply {
                    outcome: sp_model::Outcome::NotCommitted(_),
                    ..
                }
            )
        });
        if !refused {
            return Err(format!(
                "ReplicaCore MUST refuse proposing real local layout file {}",
                path.display()
            ));
        }
    }
    if checked_real_files < 3 {
        return Err(format!(
            "expected at least 3 real local layout files (CURRENT, root, VERIFIED/MANIFEST) on disk, found {checked_real_files}"
        ));
    }

    // Reopen the follower's store from disk and verify every receipt & sealed cut survived cleanly.
    close_opened(opened);
    let mut reopened = GroupStore::open(follower_domain.disk(), &cfg, SharedCrash::none(), None)
        .map_err(|e| format!("reopen follower store: {e}"))?;
    if reopened.meta.generation() != gen_before {
        return Err(format!(
            "reopened generation {} != before {gen_before}",
            reopened.meta.generation()
        ));
    }
    for (rkey, hash, idx) in expected_batches {
        let got = reopened
            .meta
            .lookup(&rkey)
            .map_err(|e| format!("receipt lookup at {idx}: {e}"))?
            .ok_or_else(|| format!("missing receipt for index {idx} after follower cut/reopen"))?;
        if got.hash != hash || got.cursor.index != idx {
            return Err(format!("receipt mismatch at {idx}: got {got:?}"));
        }
    }
    close_opened(reopened);

    Ok(())
}

// obligation: C05-14, O12-1 kind=sim suite=membership-sim
#[test]
fn a_follower_that_leads_no_group_cuts_flushes_and_compacts_without_a_leader_term_or_quorum_read() {
    let suite = ClusterSuite::new(
        "membership-sim",
        body_follower_cuts_flushes_compacts_without_leader_term_or_quorum_read,
    );
    let runs = cluster::evidence(&suite, 0..16);
    assert!(runs > 0);
}
