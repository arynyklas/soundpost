//! Cluster harness tests: multi-node determinism, crash/restart ephemeral owner generation vs durable member
//! incarnation, disk wipe with new incarnation and Raft ID, asymmetric partitions, stalled disks, slow apply,
//! per-node clock skew isolation, and cluster histories checked for durability and linearizability with per-node
//! outcomes (Task 2.10).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use sp_sim::cluster::{
    self, Cluster, ClusterConfig, ClusterEvent, ClusterSuite, NodeConfig, NodeIdentity,
};
use sp_sim::history::{BatchId, Call, KvModel, Outcome, Receipt, Reply, Row, Snapshot, Violation};
use sp_sim::sim::{self, Replay};
use sp_sim::{Clock, ClockSkew, CrashPolicy, Disk, DiskConfig, Faults, Mono, NetConfig, Rng, Seed};

fn ensure(condition: bool, message: &str) -> Result<(), String> {
    if condition {
        Ok(())
    } else {
        Err(message.to_owned())
    }
}

fn cluster_workload(c: &mut Cluster<u64>) -> Result<(), String> {
    let nodes: Vec<u32> = c.node_ids().collect();
    let mut files: BTreeMap<u32, sp_sim::SimFile> = BTreeMap::new();
    for &id in &nodes {
        let f = c
            .node_mut(id)
            .disk
            .create(Path::new("wal/seg"))
            .map_err(|e| format!("node {id} create: {e}"))?;
        files.insert(id, f);
    }

    for step in 0..80u64 {
        let pick = c.rng().below(nodes.len() as u64) as usize;
        let id = nodes[pick];
        match c.rng().below(13) {
            0..=1 => {
                let f = files[&id];
                let off = c.rng().below(4) * 512;
                let len = 1 + c.rng().below(512) as usize;
                let byte = c.rng().next_u64() as u8;
                let _ = c.node_mut(id).disk.write_all_at(f, off, &vec![byte; len]);
            }
            2 => {
                let f = files[&id];
                let _ = c.node_mut(id).disk.sync_data(f);
            }
            3 => {
                let _ = c.node_mut(id).disk.sync_dir(Path::new("wal"));
            }
            4 => {
                let cid = c.completion_id(id, 1, step, 0);
                c.submit_disk(id, cid, step);
            }
            5 => {
                let cid = c.completion_id(id, 1, step, 1);
                c.submit_apply(id, cid, step);
            }
            6 => {
                let peer = nodes
                    [(pick + 1 + c.rng().below((nodes.len() - 1) as u64) as usize) % nodes.len()];
                c.net.send(id, peer, vec![id as u8, step as u8]);
            }
            7 => {
                let peer = nodes[(pick + 1) % nodes.len()];
                if c.rng().chance_ppm(400_000) {
                    c.net.cut(id, peer);
                } else {
                    c.net.heal(id, peer);
                }
            }
            8 => {
                let after = Duration::from_millis(1 + c.rng().below(40));
                c.set_timer(id, after);
            }
            9 => {
                if c.rng().chance_ppm(250_000) {
                    let policy = [CrashPolicy::Lose, CrashPolicy::Keep, CrashPolicy::Subset]
                        [c.rng().below(3) as usize];
                    c.crash_and_restart_node(id, policy);
                    let f = match c.node_mut(id).disk.open(Path::new("wal/seg")) {
                        Ok(f) => f,
                        Err(_) => c
                            .node_mut(id)
                            .disk
                            .create(Path::new("wal/seg"))
                            .map_err(|e| format!("recreate after crash: {e}"))?,
                    };
                    files.insert(id, f);
                }
            }
            10 => {
                if c.rng().chance_ppm(100_000) {
                    c.wipe_disk(id);
                    let f = c
                        .node_mut(id)
                        .disk
                        .create(Path::new("wal/seg"))
                        .map_err(|e| format!("recreate after wipe: {e}"))?;
                    files.insert(id, f);
                }
            }
            11 => {
                if c.rng().chance_ppm(150_000) {
                    c.stall_disk(id, Duration::from_millis(25));
                }
            }
            _ => {
                let _ = c.next_event();
            }
        }
    }
    while c.next_event().is_some() {}
    Ok(())
}

fn workload_cluster_suite() -> ClusterSuite<u64> {
    let mut cfg = ClusterConfig::with_nodes(3);
    cfg.net = NetConfig {
        drop_ppm: 80_000,
        duplicate_ppm: 40_000,
        min_delay_ns: 1_000_000,
        jitter_ns: 4_000_000,
        reorder_ppm: 50_000,
        reorder_delay_ns: 20_000_000,
    };
    cfg.nodes[0].clock_skew = ClockSkew {
        mono_offset_ns: 1_000_000,
        wall_offset_ns: -5_000_000,
        drift_ppm: 15_000,
    };
    cfg.nodes[1].apply_delay = Duration::from_millis(5);
    for node in &mut cfg.nodes {
        node.disk = DiskConfig {
            sector_size: 512,
            faults: Faults {
                short_write_ppm: 20_000,
                read_error_ppm: 20_000,
                bit_flip_ppm: 5_000,
                misdirected_write_ppm: 10_000,
                sync_error_ppm: 10_000,
            },
            ..DiskConfig::default()
        };
    }
    ClusterSuite::new("cluster-determinism", cluster_workload).with_config(cfg)
}

// obligation: I-sim-16
#[test]
fn the_same_seed_gives_the_same_cluster_trace() {
    let suite = workload_cluster_suite();
    for seed in sim::seeds(suite.name(), 0..1000) {
        cluster::check_deterministic(&suite, seed).unwrap_or_else(|report| panic!("{report}"));
    }

    let digests: BTreeSet<u64> = (0..64)
        .map(|seed| cluster::run(seed, &suite).trace_digest())
        .collect();
    assert_eq!(digests.len(), 64, "distinct seeds explore distinct traces");

    let mut combined = String::new();
    for seed in 0..20 {
        let out = cluster::run(seed, &suite);
        assert!(out.failure.is_none(), "{:?}", out.failure);
        assert!(out.trace.len() > 1_000, "trace len = {}", out.trace.len());
        combined.push_str(&String::from_utf8(out.trace).expect("trace is UTF-8"));
    }
    for marker in [
        "cluster crash",
        "cluster restart",
        "cluster wipe",
        "cluster stall-disk",
        "net send",
        "event completion",
        "event timer",
        "event message",
    ] {
        assert!(combined.contains(marker), "cluster trace lacks `{marker}`");
    }
}

fn stale_completions_body(c: &mut Cluster<&'static str>) -> Result<(), String> {
    let id = 1;
    let before: NodeIdentity = c.node(id).identity();
    let f = c
        .node_mut(id)
        .disk
        .create(Path::new("wal/durable"))
        .map_err(|e| e.to_string())?;
    c.node_mut(id)
        .disk
        .write_all_at(f, 0, b"durable-state")
        .map_err(|e| e.to_string())?;
    c.node_mut(id)
        .disk
        .sync_data(f)
        .map_err(|e| e.to_string())?;
    c.node_mut(id)
        .disk
        .sync_dir(Path::new("wal"))
        .map_err(|e| e.to_string())?;

    // Issue two completions and a volatile timer before crash.
    let c1 = c.completion_id(id, 7, 10, 1);
    let c2 = c.completion_id(id, 7, 11, 2);
    c.submit_disk_after(id, Duration::from_millis(10), c1, "wal-sync");
    c.submit_apply_after(id, Duration::from_millis(15), c2, "meta-commit");
    let _volatile_timer = c.set_timer(id, Duration::from_millis(5));
    // A timer on node 2 must NOT be dropped when node 1 crashes.
    let node2_timer = c.set_timer(2, Duration::from_millis(8));

    // Crash node 1 and advance the cluster PAST c1/c2's original due times while node 1 stays down.
    c.crash_node(id, CrashPolicy::Subset);
    ensure(!c.node(id).is_running(), "node 1 is down after crash")?;
    ensure(
        c.is_completion_stale(id, c1),
        "pre-crash completion is already stale while node is down",
    )?;
    ensure(
        c.node(id).member_incarnation() == before.member_incarnation,
        "crash never changes durable member_incarnation",
    )?;
    ensure(
        c.node(id).raft_id() == before.raft_id,
        "crash never changes durable raft_id",
    )?;

    // Send a network message to crashed node 1 and schedule a timer on node 2 at 50ms (past c1/c2 due times).
    c.net.send(2, id, b"to-dead-node".to_vec());
    let down_wait_timer = c.set_timer(2, Duration::from_millis(50));

    let mut saw_node2_timer = false;
    let mut saw_down_wait = false;
    while !saw_down_wait {
        let Some(ev) = c.next_event() else {
            return Err("cluster went idle before node 2's 50ms timer".to_owned());
        };
        match ev {
            ClusterEvent::Timer { node, timer } => {
                ensure(
                    node != id,
                    "volatile timers of the crashed node must be dropped",
                )?;
                if node == 2 && timer == node2_timer {
                    saw_node2_timer = true;
                }
                if node == 2 && timer == down_wait_timer {
                    saw_down_wait = true;
                }
            }
            ClusterEvent::Completion { node, .. } => {
                ensure(
                    node != id,
                    "completions of a crashed node must not be delivered while the node is down",
                )?;
            }
            ClusterEvent::Message(d) => {
                ensure(
                    d.to != id,
                    "network messages must not be delivered to a crashed node while it is down",
                )?;
            }
        }
    }

    let after = c.restart_node(id);
    ensure(c.node(id).is_running(), "node 1 is up after restart")?;
    ensure(
        after.member_incarnation == before.member_incarnation,
        "restart preserves durable member_incarnation",
    )?;
    ensure(
        after.raft_id == before.raft_id,
        "restart preserves durable raft_id",
    )?;
    ensure(
        after.owner_generation == before.owner_generation + 1,
        "restart advances ephemeral owner_generation",
    )?;

    // Fresh completion issued after restart must NOT be stale.
    let fresh = c.completion_id(id, 7, 12, 1);
    c.submit_disk_after(id, Duration::from_millis(20), fresh, "post-restart");

    let mut saw_c1 = false;
    let mut saw_c2 = false;
    let mut saw_fresh = false;
    while let Some(ev) = c.next_event() {
        match ev {
            ClusterEvent::Timer { node, .. } => {
                ensure(
                    node != id,
                    "volatile timers of the crashed node were dropped",
                )?;
            }
            ClusterEvent::Completion {
                node,
                completion,
                stale,
            } => {
                ensure(node == id, "completion delivered to issuer node")?;
                if completion.id == c1 {
                    ensure(stale, "pre-crash disk completion is flagged stale")?;
                    ensure(
                        c.is_completion_stale(id, completion.id),
                        "cluster identifies pre-crash disk completion stale",
                    )?;
                    ensure(
                        completion.id.incarnation == after.member_incarnation,
                        "member_incarnation matches because only owner_generation changed",
                    )?;
                    ensure(
                        completion.id.generation == before.owner_generation,
                        "completion carries old owner_generation",
                    )?;
                    ensure(completion.result == "wal-sync", "payload preserved")?;
                    saw_c1 = true;
                } else if completion.id == c2 {
                    ensure(stale, "pre-crash apply completion is flagged stale")?;
                    ensure(completion.result == "meta-commit", "payload preserved")?;
                    saw_c2 = true;
                } else if completion.id == fresh {
                    ensure(!stale, "post-restart completion is current, not stale")?;
                    ensure(
                        !c.is_completion_stale(id, completion.id),
                        "cluster identifies post-restart completion as current",
                    )?;
                    saw_fresh = true;
                }
            }
            ClusterEvent::Message(_) => {}
        }
    }

    ensure(
        saw_c1 && saw_c2,
        "both pre-crash completions were delivered",
    )?;
    ensure(saw_fresh, "post-restart completion was delivered")?;
    ensure(saw_node2_timer, "other node's timer was unaffected")?;

    // Synced file survived crash + restart.
    let reopened = c
        .node_mut(id)
        .disk
        .open(Path::new("wal/durable"))
        .map_err(|e| format!("durable file missing after restart: {e}"))?;
    let mut buf = vec![0u8; 13];
    c.node_mut(id)
        .disk
        .read_exact_at(reopened, 0, &mut buf)
        .map_err(|e| e.to_string())?;
    ensure(buf == b"durable-state", "durable file contents preserved")
}

// obligation: I-sim-16 kind=sim suite=cluster-sim
#[test]
fn a_crashed_nodes_completions_are_delivered_after_its_restart_and_identified_stale() {
    let suite = ClusterSuite::new("cluster-sim", stale_completions_body)
        .with_config(ClusterConfig::with_nodes(3));
    cluster::evidence(&suite, 0..16);
}

fn wipe_disk_body(c: &mut Cluster<u64>) -> Result<(), String> {
    let id = 2;
    let initial = c.node(id).identity();
    let other_raft_ids: BTreeSet<u64> = c.node_ids().map(|n| c.node(n).raft_id()).collect();

    // Write and sync data on node 2 and node 3.
    for target in [2u32, 3u32] {
        let f = c
            .node_mut(target)
            .disk
            .create(Path::new("data/state"))
            .map_err(|e| e.to_string())?;
        c.node_mut(target)
            .disk
            .write_all_at(f, 0, b"persisted")
            .map_err(|e| e.to_string())?;
        c.node_mut(target)
            .disk
            .sync_data(f)
            .map_err(|e| e.to_string())?;
        c.node_mut(target)
            .disk
            .sync_dir(Path::new("data"))
            .map_err(|e| e.to_string())?;
    }

    // Ordinary crash + restart must NOT change incarnation or raft_id.
    let after_restart = c.crash_and_restart_node(id, CrashPolicy::Keep);
    ensure(
        after_restart.member_incarnation == initial.member_incarnation
            && after_restart.raft_id == initial.raft_id,
        "crash+restart keeps member_incarnation and raft_id",
    )?;

    // Submit a completion before wipe so we verify it is stale by both incarnation and generation.
    let pre_wipe = c.completion_id(id, 1, 1, 0);
    c.submit_disk(id, pre_wipe, 42);

    // Wipe node 2's disk: new incarnation, fresh monotonic raft_id never colliding with any prior ID,
    // bumped owner_generation, empty disk; node 3 is untouched.
    let wiped1 = c.wipe_disk(id);
    ensure(
        wiped1.member_incarnation == initial.member_incarnation + 1,
        "wipe_disk increments member_incarnation",
    )?;
    ensure(
        wiped1.raft_id > initial.raft_id && !other_raft_ids.contains(&wiped1.raft_id),
        "wipe_disk allocates a fresh monotonic raft_id",
    )?;
    ensure(
        wiped1.owner_generation > after_restart.owner_generation,
        "wipe_disk advances owner_generation",
    )?;
    ensure(
        c.node_mut(id).disk.open(Path::new("data/state")).is_err(),
        "wiped disk is empty",
    )?;
    ensure(
        c.node_mut(3).disk.open(Path::new("data/state")).is_ok(),
        "other node's disk is untouched",
    )?;

    // A second wipe allocates yet another strictly greater incarnation and raft_id.
    let wiped2 = c.wipe_disk(id);
    ensure(
        wiped2.member_incarnation == wiped1.member_incarnation + 1,
        "second wipe increments member_incarnation again",
    )?;
    ensure(
        wiped2.raft_id > wiped1.raft_id,
        "raft_id is strictly monotonic and never reused",
    )?;

    // Pre-wipe completion arrives and is identified stale.
    let mut saw_pre_wipe = false;
    while let Some(ev) = c.next_event() {
        if let ClusterEvent::Completion {
            node,
            completion,
            stale,
        } = ev
            && node == id
            && completion.id == pre_wipe
        {
            ensure(stale, "pre-wipe completion is stale")?;
            ensure(
                completion.id.incarnation != wiped2.member_incarnation,
                "stale by incarnation too",
            )?;
            saw_pre_wipe = true;
        }
    }
    ensure(
        saw_pre_wipe,
        "pre-wipe completion delivered and flagged stale",
    )
}

// obligation: I-sim-16 kind=sim suite=cluster-sim
#[test]
fn a_wiped_disk_comes_back_with_a_new_incarnation() {
    let suite =
        ClusterSuite::new("cluster-sim", wipe_disk_body).with_config(ClusterConfig::with_nodes(3));
    cluster::evidence(&suite, 0..16);
}

fn asymmetric_partition_body(c: &mut Cluster<()>) -> Result<(), String> {
    c.net.set_link(
        1,
        2,
        NetConfig {
            min_delay_ns: 5_000_000,
            ..NetConfig::default()
        },
    );
    c.net.set_link(
        2,
        1,
        NetConfig {
            min_delay_ns: 5_000_000,
            ..NetConfig::default()
        },
    );
    // In-flight message on 1->2 before cut must be dropped when 1->2 is cut.
    c.net.send(1, 2, b"inflight-cut".to_vec());
    c.net.send(2, 1, b"inflight-kept".to_vec());

    // Asymmetric partition: cut 1 -> 2 only!
    c.net.cut(1, 2);
    ensure(c.net.is_cut(1, 2), "1->2 is cut")?;
    ensure(!c.net.is_cut(2, 1), "2->1 is NOT cut")?;

    c.net.send(1, 2, b"blocked".to_vec());
    c.net.send(2, 1, b"reverse-ok".to_vec());
    c.net.send(1, 3, b"other-ok".to_vec());
    c.net.send(3, 2, b"third-ok".to_vec());

    let mut delivered: Vec<(u32, u32, Vec<u8>)> = Vec::new();
    while let Some(ev) = c.next_event() {
        if let ClusterEvent::Message(d) = ev {
            delivered.push((d.from, d.to, d.payload));
        }
    }
    ensure(
        !delivered.iter().any(|(f, t, _)| (*f, *t) == (1, 2)),
        "no message on cut direction 1->2 arrived",
    )?;
    ensure(
        delivered
            .iter()
            .filter(|(f, t, _)| (*f, *t) == (2, 1))
            .count()
            == 2,
        "reverse direction 2->1 delivered both messages",
    )?;
    ensure(
        delivered.iter().any(|(f, t, _)| (*f, *t) == (1, 3)),
        "unrelated link 1->3 delivered",
    )?;
    ensure(
        delivered.iter().any(|(f, t, _)| (*f, *t) == (3, 2)),
        "unrelated link 3->2 delivered",
    )?;

    // Heal 1 -> 2 and verify traffic resumes; also exercise duplicate + reorder on 1 -> 2.
    c.net.heal(1, 2);
    c.net.set_link(
        1,
        2,
        NetConfig {
            duplicate_ppm: 1_000_000,
            min_delay_ns: 1_000_000,
            ..NetConfig::default()
        },
    );
    c.net.send(1, 2, b"healed".to_vec());
    let mut after_heal = 0usize;
    while let Some(ev) = c.next_event() {
        if let ClusterEvent::Message(d) = ev
            && (d.from, d.to) == (1, 2)
            && d.payload == b"healed"
        {
            after_heal += 1;
        }
    }
    ensure(
        after_heal == 2,
        "healed link with 100% duplicate delivers 2 copies",
    )
}

// obligation: I-sim-16 kind=sim suite=cluster-sim
#[test]
fn an_asymmetric_partition_cuts_one_direction_only() {
    let suite = ClusterSuite::new("cluster-sim", asymmetric_partition_body)
        .with_config(ClusterConfig::with_nodes(3));
    cluster::evidence(&suite, 0..16);
}

fn stalled_disk_body(c: &mut Cluster<&'static str>) -> Result<(), String> {
    let stall_dur = Duration::from_secs(5);
    let stall_until = c.now_mono().plus(stall_dur);

    // Submit a disk op on node 1 BEFORE stalling, then stall node 1 for 5s, then submit another.
    let pre = c.completion_id(1, 1, 1, 0);
    c.submit_disk_after(1, Duration::from_millis(5), pre, "n1-pre-stall");
    c.stall_disk(1, stall_dur);
    ensure(c.node(1).is_disk_stalled(c.now_mono()), "node 1 is stalled")?;
    ensure(
        !c.node(2).is_disk_stalled(c.now_mono()),
        "node 2 is not stalled",
    )?;

    let during = c.completion_id(1, 1, 2, 0);
    c.submit_disk_after(1, Duration::from_millis(10), during, "n1-during-stall");

    // Slow apply on node 3: apply takes at least 250ms, disk takes 10ms.
    c.set_apply_delay(3, Duration::from_millis(250));
    let n3_apply = c.completion_id(3, 1, 1, 1);
    c.submit_apply(3, n3_apply, "n3-slow-apply");

    // Node 2 and node 3 continue normal disk, timer and network progress during node 1's stall.
    let n2_disk = c.completion_id(2, 1, 1, 0);
    let n3_disk = c.completion_id(3, 1, 1, 0);
    c.submit_disk_after(2, Duration::from_millis(10), n2_disk, "n2-disk");
    c.submit_disk_after(3, Duration::from_millis(10), n3_disk, "n3-disk");
    c.set_timer(2, Duration::from_millis(50));
    c.net.send(2, 3, b"heartbeat".to_vec());

    let mut n1_times: Vec<Mono> = Vec::new();
    let mut n2_disk_at: Option<Mono> = None;
    let mut n3_disk_at: Option<Mono> = None;
    let mut n3_apply_at: Option<Mono> = None;
    let mut n2_timer_at: Option<Mono> = None;
    let mut msg_at: Option<Mono> = None;

    while let Some(ev) = c.next_event() {
        let now = c.now_mono();
        match ev {
            ClusterEvent::Completion {
                node, completion, ..
            } => match (node, completion.result) {
                (1, "n1-pre-stall" | "n1-during-stall") => n1_times.push(now),
                (2, "n2-disk") => n2_disk_at = Some(now),
                (3, "n3-disk") => n3_disk_at = Some(now),
                (3, "n3-slow-apply") => n3_apply_at = Some(now),
                _ => {}
            },
            ClusterEvent::Timer { node: 2, .. } => n2_timer_at = Some(now),
            ClusterEvent::Message(_) => msg_at = Some(now),
            _ => {}
        }
    }

    ensure(
        n1_times.len() == 2,
        "both node 1 disk ops eventually completed",
    )?;
    ensure(
        n1_times.iter().all(|&t| t >= stall_until),
        "no disk op on stalled node 1 completed before the stated stall time",
    )?;
    ensure(
        n2_disk_at.is_some_and(|t| t < stall_until),
        "node 2 disk completed during node 1's stall",
    )?;
    ensure(
        n3_disk_at.is_some_and(|t| t < stall_until),
        "node 3 disk completed during node 1's stall",
    )?;
    ensure(
        n2_timer_at.is_some_and(|t| t < stall_until),
        "node 2 timer fired during node 1's stall",
    )?;
    ensure(
        msg_at.is_some_and(|t| t < stall_until),
        "network message delivered during node 1's stall",
    )?;
    ensure(
        n3_apply_at.is_some_and(|t| t >= Mono::from_nanos(250_000_000) && t < stall_until),
        "slow apply delayed node 3's apply completion by at least apply_delay",
    )?;

    // Also verify unstall_disk releases stalled completions without firing un-stalled future completions early.
    let base = c.now_mono();
    let stalled_op = c.completion_id(1, 2, 1, 0);
    let long_op = c.completion_id(1, 2, 2, 0);
    c.submit_disk_after(1, Duration::from_millis(10), stalled_op, "n1-stalled-op");
    c.submit_disk_after(1, Duration::from_secs(10), long_op, "n1-long-op");
    c.stall_disk(1, Duration::from_secs(5));
    let unstall_timer = c.set_timer(2, Duration::from_secs(1));
    let mut stalled_at = None;
    let mut long_at = None;
    while let Some(ev) = c.next_event() {
        let now = c.now_mono();
        match ev {
            ClusterEvent::Timer { node: 2, timer } if timer == unstall_timer => {
                c.unstall_disk(1);
            }
            ClusterEvent::Completion {
                node: 1,
                completion,
                ..
            } => match completion.result {
                "n1-stalled-op" => stalled_at = Some(now),
                "n1-long-op" => long_at = Some(now),
                _ => {}
            },
            _ => {}
        }
    }
    ensure(
        stalled_at.is_some_and(|t| {
            t >= base.plus(Duration::from_secs(1)) && t < base.plus(Duration::from_secs(2))
        }),
        &format!("unstalled op should complete promptly after unstall: {stalled_at:?}"),
    )?;
    ensure(
        long_at.is_some_and(|t| t >= base.plus(Duration::from_secs(10))),
        &format!("unstall_disk must not fire un-stalled 10s disk op early: {long_at:?}"),
    )
}

// obligation: I-sim-16 kind=sim suite=cluster-sim
#[test]
fn a_stalled_disk_never_completes_for_the_stated_time_and_other_nodes_continue() {
    let suite = ClusterSuite::new("cluster-sim", stalled_disk_body)
        .with_config(ClusterConfig::with_nodes(3));
    cluster::evidence(&suite, 0..16);
}

// obligation: I-sim-16
#[test]
fn per_node_clock_skew_changes_tick_times_not_the_logical_trace_of_other_nodes() {
    struct SkewRun {
        node1_ticks: Vec<Mono>,
        other_events: Vec<(u32, Mono, u64)>,
        node1_walls: Vec<u64>,
    }

    let run_with_skew = |skew: ClockSkew| -> SkewRun {
        let mut cfg = ClusterConfig::with_nodes(3);
        cfg.nodes[0].clock_skew = skew;
        let mut c = Cluster::<u64>::new(Seed(42), cfg);

        // Schedule 5 ticks of 100ms on each node, plus disk completions on nodes 2 and 3.
        let mut ticks_left: BTreeMap<u32, u32> = BTreeMap::from([(1, 5), (2, 5), (3, 5)]);
        for id in [1u32, 2, 3] {
            c.set_timer(id, Duration::from_millis(100));
        }
        for id in [2u32, 3] {
            let cid = c.completion_id(id, 1, 1, 0);
            c.submit_disk_after(id, Duration::from_millis(30), cid, u64::from(id));
        }

        let mut node1_ticks = Vec::new();
        let mut other_events = Vec::new();
        let mut node1_walls = Vec::new();

        while let Some(ev) = c.next_event() {
            match ev {
                ClusterEvent::Timer { node, timer } => {
                    if node == 1 {
                        node1_ticks.push(c.now_mono());
                        node1_walls.push(c.node(1).clock().now_wall().as_nanos());
                    } else {
                        other_events.push((
                            node,
                            c.now_mono(),
                            (timer.raw() << 48) ^ c.node(node).clock().now_mono().as_nanos(),
                        ));
                    }
                    let rem = ticks_left.get_mut(&node).expect("known node");
                    *rem -= 1;
                    if *rem > 0 {
                        c.set_timer(node, Duration::from_millis(100));
                    }
                }
                ClusterEvent::Completion {
                    node, completion, ..
                } => {
                    if node != 1 {
                        other_events.push((node, c.now_mono(), completion.result));
                    }
                }
                ClusterEvent::Message(_) => {}
            }
        }
        SkewRun {
            node1_ticks,
            other_events,
            node1_walls,
        }
    };

    let base = run_with_skew(ClockSkew::default());
    let skewed = run_with_skew(ClockSkew {
        mono_offset_ns: 5_000_000_000,
        wall_offset_ns: -30_000_000_000,
        drift_ppm: 100_000, // +10% faster clock on node 1
    });

    assert_eq!(base.node1_ticks.len(), 5);
    assert_eq!(skewed.node1_ticks.len(), 5);
    assert_ne!(
        base.node1_ticks, skewed.node1_ticks,
        "node 1's drift changes its cluster tick times"
    );
    assert!(
        skewed.node1_ticks.last().unwrap() < base.node1_ticks.last().unwrap(),
        "a +10% faster clock completes 5 ticks earlier in cluster virtual time"
    );
    assert_ne!(
        base.node1_walls, skewed.node1_walls,
        "node 1's wall offset shifts its wall clock readings"
    );
    assert_eq!(
        base.other_events, skewed.other_events,
        "other nodes' logical traces, TimerIds, tick times and completion times are identical"
    );

    // Dynamic drift slow-down mid-run must NEVER cause a pending timer to fire before its local duration elapses.
    let mut dyn_c = Cluster::<()>::new(Seed(99), ClusterConfig::with_nodes(2));
    let start_local = dyn_c.node(1).clock().now_mono();
    let t = dyn_c.set_timer(1, Duration::from_millis(100));
    dyn_c.node(1).clock().set_drift(-500_000); // half speed
    match dyn_c.next_event() {
        Some(ClusterEvent::Timer { node: 1, timer }) => {
            assert_eq!(timer, t);
            let elapsed_local = dyn_c.node(1).clock().now_mono().since(start_local);
            assert!(
                elapsed_local >= Duration::from_millis(100),
                "timer fired early after slow-down: local elapsed = {elapsed_local:?}"
            );
            assert_eq!(dyn_c.now_mono(), Mono::from_nanos(200_000_000));
        }
        other => panic!("expected node 1 timer, got {other:?}"),
    }

    // Dynamic drift speed-up via `set_clock_drift` reschedules pending timers earlier to match local deadline.
    let mut fast_c = Cluster::<()>::new(Seed(100), ClusterConfig::with_nodes(2));
    let start_local = fast_c.node(1).clock().now_mono();
    let t2 = fast_c.set_timer(1, Duration::from_millis(100));
    fast_c.set_clock_drift(1, 1_000_000); // 2x speed
    match fast_c.next_event() {
        Some(ClusterEvent::Timer { node: 1, timer }) => {
            assert_eq!(timer, t2);
            let elapsed_local = fast_c.node(1).clock().now_mono().since(start_local);
            assert!(
                elapsed_local >= Duration::from_millis(100),
                "timer local elapsed = {elapsed_local:?}"
            );
            assert_eq!(fast_c.now_mono(), Mono::from_nanos(50_000_000));
        }
        other => panic!("expected node 1 timer, got {other:?}"),
    }
}

/// Simulates a 3-node replicated key-value workload recording appends, receipt lookups, reads, node failures,
/// per-node durable outcomes and per-node recoveries into `Cluster::history_mut()`.
fn replicated_history_body(c: &mut Cluster<()>) -> Result<(), String> {
    let mut committed_rows: BTreeMap<u32, (u64, BatchId)> = BTreeMap::new();
    let mut committed_receipts: BTreeMap<BatchId, Receipt> = BTreeMap::new();
    let mut per_node_rows: BTreeMap<u32, BTreeMap<u32, Row>> = BTreeMap::from([
        (1, BTreeMap::new()),
        (2, BTreeMap::new()),
        (3, BTreeMap::new()),
    ]);
    let mut per_node_receipts: BTreeMap<u32, BTreeMap<BatchId, Receipt>> = BTreeMap::from([
        (1, BTreeMap::new()),
        (2, BTreeMap::new()),
        (3, BTreeMap::new()),
    ]);
    let mut next_index = 1u64;
    let mut next_batch = 1u64;

    for step in 0..10u64 {
        let key = (c.rng().below(3) + 1) as u32;
        match c.rng().below(5) {
            0..=1 => {
                // Append that commits on a quorum (nodes 1 and 2) and optionally replicates to node 3.
                let batch = BatchId(next_batch);
                next_batch += 1;
                let value = 100 + step;
                let receipt = Receipt(next_index * 10);
                let idx = next_index;
                next_index += 1;

                let op = c.history_mut().invoke(Call::Write { batch, key, value });
                c.history_mut().proposed(op);
                let outcome = Outcome::Applied {
                    index: idx,
                    receipt,
                };
                // Per-node durable apply on quorum voters 1 and 2.
                for voter in [1u32, 2] {
                    c.history_mut().node_outcome(voter, op, outcome.clone());
                    per_node_rows
                        .get_mut(&voter)
                        .unwrap()
                        .insert(key, Row { value, batch });
                    per_node_receipts
                        .get_mut(&voter)
                        .unwrap()
                        .insert(batch, receipt);
                }
                committed_rows.insert(key, (value, batch));
                committed_receipts.insert(batch, receipt);

                let ack_mode = c.rng().below(10);
                if ack_mode < 7 {
                    // Normal ACK: released, sent and observed.
                    c.history_mut().release(op);
                    let reply = Reply::Ack { receipt };
                    c.history_mut().sent(op, reply.clone());
                    c.history_mut().observed(op, reply);
                } else if ack_mode < 9 {
                    // Lost ACK: released and sent, never observed by the client; write is still durable.
                    c.history_mut().release(op);
                    c.history_mut().sent(op, Reply::Ack { receipt });
                } else {
                    // Client timeout before ACK was sent: client sees Ambiguous, write is still durable.
                    c.history_mut().observed(op, Reply::Ambiguous);
                }

                // Voter 3 catches up asynchronously after ACK release.
                if c.rng().chance_ppm(700_000) {
                    c.history_mut().node_outcome(3, op, outcome);
                    per_node_rows
                        .get_mut(&3)
                        .unwrap()
                        .insert(key, Row { value, batch });
                    per_node_receipts
                        .get_mut(&3)
                        .unwrap()
                        .insert(batch, receipt);
                }
            }
            2 => {
                // Linearizable read.
                let op = c.history_mut().invoke(Call::Read { key });
                let val = committed_rows.get(&key).map(|(v, _)| *v);
                c.history_mut().observed(op, Reply::Value(val));
            }
            3 => {
                // Receipt lookup.
                let target_batch = if next_batch > 1 {
                    BatchId(1 + c.rng().below(next_batch - 1))
                } else {
                    BatchId(999)
                };
                let op = c.history_mut().invoke(Call::Lookup {
                    batch: target_batch,
                });
                let found = committed_receipts.get(&target_batch).copied();
                c.history_mut().observed(op, Reply::Lookup(found));
            }
            _ => {
                // Single-node crash + restart + per-node recovery snapshot (may lag behind leader!).
                let victim = 1 + c.rng().below(3) as u32;
                c.crash_and_restart_node(victim, CrashPolicy::Subset);
                c.history_mut().node_failure(victim);
                let snap = Snapshot {
                    rows: per_node_rows[&victim].clone(),
                    receipts: per_node_receipts[&victim].clone(),
                };
                c.history_mut().node_recovery(victim, snap);
            }
        }
    }

    // Final whole-cluster recovery cut after all voters catch up.
    let full_snap = Snapshot {
        rows: committed_rows
            .iter()
            .map(|(&k, &(value, batch))| (k, Row { value, batch }))
            .collect(),
        receipts: committed_receipts,
    };
    c.history_mut().recovery(full_snap);
    Ok(())
}

// obligation: I-sim-15 kind=sim suite=cluster-sim
#[test]
fn cluster_run_with_history_checks_durability_and_linearizability_with_per_node_outcomes() {
    let suite = ClusterSuite::new("cluster-sim", replicated_history_body)
        .with_config(ClusterConfig::with_nodes(3));
    cluster::evidence_with_history(&suite, &KvModel, 0..16);
}

fn history_violation_checks(c: &mut Cluster<()>) -> Result<(), String> {
    let seed = c.seed().0;

    // 1. Divergent per-node outcomes (node 1 and node 2 disagree on the outcome of op0).
    let diverge_suite = ClusterSuite::new("cluster-diverge", |cl: &mut Cluster<()>| {
        let op = cl.history_mut().invoke(Call::Write {
            batch: BatchId(1),
            key: 1,
            value: 7,
        });
        cl.history_mut().proposed(op);
        cl.history_mut().node_outcome(
            1,
            op,
            Outcome::Applied {
                index: 1,
                receipt: Receipt(10),
            },
        );
        cl.history_mut().node_outcome(
            2,
            op,
            Outcome::Applied {
                index: 1,
                receipt: Receipt(99),
            },
        );
        Ok(())
    });
    let out = cluster::run_with_history_reporting(seed, &diverge_suite, &KvModel, &mut |_| {});
    let msg = out
        .failure
        .as_deref()
        .ok_or("divergent per-node outcomes must fail check_durable/check_linearizable")?;
    ensure(
        msg.contains("NodeOutcomeDivergence"),
        &format!("expected NodeOutcomeDivergence, got: {msg}"),
    )?;

    // 2. Per-node recovery loses a row that node durably applied.
    let node_loss_suite = ClusterSuite::new("cluster-node-loss", |cl: &mut Cluster<()>| {
        let op = cl.history_mut().invoke(Call::Write {
            batch: BatchId(1),
            key: 1,
            value: 7,
        });
        cl.history_mut().proposed(op);
        cl.history_mut().node_outcome(
            2,
            op,
            Outcome::Applied {
                index: 1,
                receipt: Receipt(10),
            },
        );
        cl.history_mut().node_recovery(2, Snapshot::default());
        Ok(())
    });
    let out = cluster::run_with_history_reporting(seed, &node_loss_suite, &KvModel, &mut |_| {});
    let msg = out
        .failure
        .as_deref()
        .ok_or("lost row on node recovery must fail check_durable")?;
    ensure(
        msg.contains("CommittedRowLost") || msg.contains("CommittedReceiptLost"),
        &format!("expected CommittedRowLost/CommittedReceiptLost, got: {msg}"),
    )?;

    // 3. Non-linearizable stale read after acknowledged write.
    let stale_read_suite = ClusterSuite::new("cluster-stale-read", |cl: &mut Cluster<()>| {
        let w = cl.history_mut().invoke(Call::Write {
            batch: BatchId(1),
            key: 1,
            value: 55,
        });
        cl.history_mut().proposed(w);
        cl.history_mut().node_outcome(
            1,
            w,
            Outcome::Applied {
                index: 1,
                receipt: Receipt(11),
            },
        );
        cl.history_mut().release(w);
        cl.history_mut().sent(
            w,
            Reply::Ack {
                receipt: Receipt(11),
            },
        );
        cl.history_mut().observed(
            w,
            Reply::Ack {
                receipt: Receipt(11),
            },
        );

        let r = cl.history_mut().invoke(Call::Read { key: 1 });
        cl.history_mut().observed(r, Reply::Value(None));
        Ok(())
    });
    let out = cluster::run_with_history_reporting(seed, &stale_read_suite, &KvModel, &mut |_| {});
    let msg = out
        .failure
        .as_deref()
        .ok_or("stale read after ACK must fail check_linearizable")?;
    ensure(
        msg.contains("NotLinearizable"),
        &format!("expected NotLinearizable, got: {msg}"),
    )?;

    // 4. Verify repro line carries SP_SIM_SEED, SP_SIM_SUITE and SP_BUILD_DIGEST.
    let report = out
        .failure_report("cafebabe")
        .ok_or("failed history run must format a failure report")?;
    ensure(
        report.contains(&format!(
            "SP_SIM_SEED={seed} SP_SIM_SUITE=cluster-stale-read SP_BUILD_DIGEST=cafebabe"
        )),
        &format!("repro line missing fields: {report}"),
    )?;

    // 5. Per-node recovery must NOT excuse a lost row via a global Delete that the snapshot never absorbed.
    let unabsorbed_del_suite =
        ClusterSuite::new("cluster-unabsorbed-del", |cl: &mut Cluster<()>| {
            let w = cl.history_mut().invoke(Call::Write {
                batch: BatchId(1),
                key: 1,
                value: 10,
            });
            cl.history_mut().proposed(w);
            cl.history_mut().node_outcome(
                1,
                w,
                Outcome::Applied {
                    index: 1,
                    receipt: Receipt(10),
                },
            );
            let d = cl.history_mut().invoke(Call::Delete {
                batch: BatchId(2),
                key: 1,
            });
            cl.history_mut().proposed(d);
            cl.history_mut().node_outcome(
                2,
                d,
                Outcome::Applied {
                    index: 2,
                    receipt: Receipt(20),
                },
            );
            // Node 1's snapshot only has receipt for b1 (NOT b2), yet b1's row vanished!
            let mut snap = Snapshot::default();
            snap.receipts.insert(BatchId(1), Receipt(10));
            cl.history_mut().node_recovery(1, snap);
            Ok(())
        });
    let out =
        cluster::run_with_history_reporting(seed, &unabsorbed_del_suite, &KvModel, &mut |_| {});
    ensure(
        out.failure
            .as_deref()
            .is_some_and(|m| m.contains("CommittedRowLost")),
        &format!(
            "unabsorbed global Delete must not excuse lost row on NodeRecovery: {:?}",
            out.failure
        ),
    )?;

    // 6. Per-node recovery with a present row from snapshot catch-up must also preserve its receipt.
    let missing_catchup_rcpt =
        ClusterSuite::new("cluster-missing-catchup-rcpt", |cl: &mut Cluster<()>| {
            let w = cl.history_mut().invoke(Call::Write {
                batch: BatchId(1),
                key: 1,
                value: 10,
            });
            cl.history_mut().proposed(w);
            cl.history_mut().node_outcome(
                2,
                w,
                Outcome::Applied {
                    index: 1,
                    receipt: Receipt(10),
                },
            );
            let mut snap = Snapshot::default();
            snap.rows.insert(
                1,
                Row {
                    value: 10,
                    batch: BatchId(1),
                },
            );
            // Missing receipt for BatchId(1) despite serving its row!
            cl.history_mut().node_recovery(1, snap);
            Ok(())
        });
    let out =
        cluster::run_with_history_reporting(seed, &missing_catchup_rcpt, &KvModel, &mut |_| {});
    ensure(
        out.failure
            .as_deref()
            .is_some_and(|m| m.contains("CommittedReceiptLost")),
        &format!(
            "NodeRecovery serving a row without its unexpired receipt must fail: {:?}",
            out.failure
        ),
    )?;

    // 7. Per-node recovery whose receipts prove a higher-index Write applied must not serve an older row.
    let stale_row_with_newer_rcpt =
        ClusterSuite::new("cluster-stale-row-rcpt", |cl: &mut Cluster<()>| {
            let w1 = cl.history_mut().invoke(Call::Write {
                batch: BatchId(1),
                key: 1,
                value: 10,
            });
            cl.history_mut().proposed(w1);
            cl.history_mut().node_outcome(
                1,
                w1,
                Outcome::Applied {
                    index: 1,
                    receipt: Receipt(10),
                },
            );
            let w2 = cl.history_mut().invoke(Call::Write {
                batch: BatchId(2),
                key: 1,
                value: 20,
            });
            cl.history_mut().proposed(w2);
            cl.history_mut().node_outcome(
                2,
                w2,
                Outcome::Applied {
                    index: 2,
                    receipt: Receipt(20),
                },
            );
            let mut snap = Snapshot::default();
            snap.rows.insert(
                1,
                Row {
                    value: 10,
                    batch: BatchId(1),
                },
            );
            snap.receipts.insert(BatchId(1), Receipt(10));
            snap.receipts.insert(BatchId(2), Receipt(20));
            cl.history_mut().node_recovery(1, snap);
            Ok(())
        });
    let out = cluster::run_with_history_reporting(
        seed,
        &stale_row_with_newer_rcpt,
        &KvModel,
        &mut |_| {},
    );
    ensure(
        out.failure
            .as_deref()
            .is_some_and(|m| m.contains("CommittedRowLost")),
        &format!(
            "NodeRecovery with b2 receipt but stale b1 row must fail: {:?}",
            out.failure
        ),
    )?;

    // 8. Positive NodeRecovery cases: absorbed Delete (with receipt) and expired Delete receipt both pass.
    let absorbed_del_suite = ClusterSuite::new("cluster-absorbed-del", |cl: &mut Cluster<()>| {
        let w = cl.history_mut().invoke(Call::Write {
            batch: BatchId(1),
            key: 1,
            value: 10,
        });
        cl.history_mut().proposed(w);
        cl.history_mut().node_outcome(
            1,
            w,
            Outcome::Applied {
                index: 1,
                receipt: Receipt(10),
            },
        );
        let d = cl.history_mut().invoke(Call::Delete {
            batch: BatchId(2),
            key: 1,
        });
        cl.history_mut().proposed(d);
        cl.history_mut().node_outcome(
            2,
            d,
            Outcome::Applied {
                index: 2,
                receipt: Receipt(20),
            },
        );
        let mut snap = Snapshot::default();
        snap.receipts.insert(BatchId(1), Receipt(10));
        snap.receipts.insert(BatchId(2), Receipt(20));
        cl.history_mut().node_recovery(1, snap);
        Ok(())
    });
    let out = cluster::run_with_history_reporting(seed, &absorbed_del_suite, &KvModel, &mut |_| {});
    ensure(
        out.failure.is_none(),
        &format!(
            "absorbed Delete on NodeRecovery must pass: {:?}",
            out.failure
        ),
    )?;

    let expired_del_suite = ClusterSuite::new("cluster-expired-del", |cl: &mut Cluster<()>| {
        let w = cl.history_mut().invoke(Call::Write {
            batch: BatchId(1),
            key: 1,
            value: 10,
        });
        cl.history_mut().proposed(w);
        cl.history_mut().node_outcome(
            1,
            w,
            Outcome::Applied {
                index: 1,
                receipt: Receipt(10),
            },
        );
        let d = cl.history_mut().invoke(Call::Delete {
            batch: BatchId(2),
            key: 1,
        });
        cl.history_mut().proposed(d);
        cl.history_mut().node_outcome(
            2,
            d,
            Outcome::Applied {
                index: 2,
                receipt: Receipt(20),
            },
        );
        cl.history_mut()
            .authorized(sp_sim::history::Authorization::ExpireReceipt(BatchId(2)));
        let mut snap = Snapshot::default();
        snap.receipts.insert(BatchId(1), Receipt(10));
        cl.history_mut().node_recovery(1, snap);
        Ok(())
    });
    let out = cluster::run_with_history_reporting(seed, &expired_del_suite, &KvModel, &mut |_| {});
    ensure(
        out.failure.is_none(),
        &format!(
            "expired global Delete on NodeRecovery must pass: {:?}",
            out.failure
        ),
    )?;

    // 9. Also verify direct Violation::NodeOutcomeDivergence signature preserves offending op/nodes.
    let v = Violation::NodeOutcomeDivergence {
        op: sp_sim::history::OpId(0),
        node_a: 1,
        outcome_a: Outcome::Applied {
            index: 1,
            receipt: Receipt(1),
        },
        node_b: 2,
        outcome_b: Outcome::AppliedRejected { index: 1 },
    };
    ensure(
        v.signature() == v,
        "NodeOutcomeDivergence signature is stable",
    )
}

// obligation: I-sim-15 kind=sim suite=cluster-sim
#[test]
fn cluster_run_with_history_detects_per_node_outcome_divergence_and_violations() {
    let suite = ClusterSuite::new("cluster-sim", history_violation_checks)
        .with_config(ClusterConfig::with_nodes(3));
    cluster::evidence(&suite, 0..16);
}

fn failing_cluster(c: &mut Cluster<()>) -> Result<(), String> {
    if c.seed().0 == 7 {
        Err("intentional failure on seed 7".to_owned())
    } else {
        Ok(())
    }
}

fn panicking_cluster(c: &mut Cluster<()>) -> Result<(), String> {
    panic!("cluster panic {}", c.seed().0)
}

// obligation: I-sim-16
#[test]
fn cluster_failure_prints_seed_suite_and_build_digest_and_replays() {
    let suite = ClusterSuite::new("cluster-repro", failing_cluster)
        .with_config(ClusterConfig::with_nodes(3));
    let mut printed = Vec::new();
    let out = cluster::run_reporting(7, &suite, &mut |r| printed.push(r.to_owned()));
    assert_eq!(
        out.failure.as_deref(),
        Some("intentional failure on seed 7")
    );
    assert_eq!(printed.len(), 1);
    assert!(
        printed[0].contains("SP_SIM_SEED=7 SP_SIM_SUITE=cluster-repro SP_BUILD_DIGEST="),
        "{}",
        printed[0]
    );
    assert!(printed[0].contains("intentional failure on seed 7"));

    // Replay targets exactly seed 7.
    let replay = Replay {
        seed: Some(7),
        suite: Some("cluster-repro".to_owned()),
    };
    let err = cluster::campaign_over(&suite, 0..100, &replay).expect_err("seed 7 fails");
    assert!(
        err.contains("SP_SIM_SEED=7 SP_SIM_SUITE=cluster-repro"),
        "{err}"
    );

    // Another suite name skips.
    let other = Replay {
        seed: Some(7),
        suite: Some("other-suite".to_owned()),
    };
    assert_eq!(cluster::campaign_over(&suite, 0..100, &other), Ok(0));

    // A panic is also caught and printed with its repro line.
    let panic_suite = ClusterSuite::new("cluster-panic", panicking_cluster)
        .with_config(ClusterConfig::with_nodes(2));
    let err = cluster::campaign_over(&panic_suite, 3..4, &Replay::default()).expect_err("panics");
    assert!(err.contains("cluster panic 3"), "{err}");
    assert!(
        err.contains("SP_SIM_SEED=3 SP_SIM_SUITE=cluster-panic SP_BUILD_DIGEST="),
        "{err}"
    );

    // A panic inside a custom Model during `run_with_history_reporting` is also caught with a repro line.
    struct PanickingModel;
    impl sp_sim::history::Model for PanickingModel {
        type State = ();
        fn init(&self) {}
        fn step(&self, _state: &(), _call: &Call, _reply: Option<&Reply>) -> Option<()> {
            panic!("model step exploded")
        }
    }
    let model_panic_suite = ClusterSuite::new("cluster-model-panic", |cl: &mut Cluster<()>| {
        let op = cl.history_mut().invoke(Call::Read { key: 1 });
        cl.history_mut().observed(op, Reply::Value(None));
        Ok(())
    });
    let mut model_printed = Vec::new();
    let out =
        cluster::run_with_history_reporting(11, &model_panic_suite, &PanickingModel, &mut |r| {
            model_printed.push(r.to_owned())
        });
    assert!(
        out.failure
            .as_deref()
            .is_some_and(|m| m.contains("model step exploded")),
        "{:?}",
        out.failure
    );
    assert_eq!(model_printed.len(), 1);
    assert!(
        model_printed[0]
            .contains("SP_SIM_SEED=11 SP_SIM_SUITE=cluster-model-panic SP_BUILD_DIGEST="),
        "{}",
        model_printed[0]
    );

    // `campaign_with_history_over` replays a targeted seed.
    let hist_replay = Replay {
        seed: Some(11),
        suite: Some("cluster-model-panic".to_owned()),
    };
    let err = cluster::campaign_with_history_over(
        &model_panic_suite,
        &PanickingModel,
        0..50,
        &hist_replay,
    )
    .expect_err("seed 11 fails");
    assert!(
        err.contains("SP_SIM_SEED=11 SP_SIM_SUITE=cluster-model-panic"),
        "{err}"
    );
}

// Sanity check that NodeConfig supports custom initial raft_id/incarnation.
#[allow(dead_code)]
fn _node_config_compile_check() -> NodeConfig {
    NodeConfig::new(1)
}
