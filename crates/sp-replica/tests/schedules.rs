//! Exported Version 2 `ThreeVoter` TLA+ model schedule replay against real `ReplicaCore`s (Task 2.11).
//!
//! Reads the committed Version 2 schedules from `models/schedules/replica/*.json`, replays each
//! against three real [`sp_replica::node::ReplicaCore`] instances on [`sp_sim::Cluster`], counts
//! applied and skipped events, and asserts the exact safety boundary each mutant fixture targets.
//!
//! Evidence kind: `sim` (`repl-model-sim`), citing `I-rmodel-12`.

use std::fs;
use std::path::PathBuf;

use raft::StateRole;
use sp_replica::sim_suite::{SimCompletion, replay_three_voter_schedule};
use sp_sim::cluster::{self, Cluster, ClusterSuite};
use sp_sim::schedule::Schedule;

fn load_replica_schedule(file_name: &str) -> Result<Schedule, String> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../models/schedules/replica")
        .join(file_name);
    let text = fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    Schedule::parse(&text).map_err(|e| format!("parse {file_name}: {e}"))
}

fn body_persist_boundary_schedules(c: &mut Cluster<SimCompletion>) -> Result<(), String> {
    // 1. FollowerAcksBeforePersist: follower v2 receives AppendReq without `persist_done v2`.
    // Boundary: v2 MUST hold its AppendResp (ZERO AppendResp sent on wire, pending persist > 0).
    let s1 = load_replica_schedule("FollowerAcksBeforePersist.json")?;
    let r1 = replay_three_voter_schedule(c, &s1)?;
    if r1.report.total != s1.events.len() {
        return Err(format!(
            "FollowerAcksBeforePersist total mismatch: {} != {}",
            r1.report.total,
            s1.events.len()
        ));
    }
    if r1.report.skipped != 0 {
        return Err(format!(
            "FollowerAcksBeforePersist unexpectedly skipped events: {:?}",
            r1.report.skipped_indices
        ));
    }
    if r1.sent_append_responses.get(&2).copied().unwrap_or(0) != 0 {
        return Err(
            "FollowerAcksBeforePersist boundary broken: v2 sent AppendResp before persist_done"
                .to_owned(),
        );
    }
    if r1.node_pending_persists.get(&2).copied().unwrap_or(0) == 0
        || r1.node_held_messages.get(&2).copied().unwrap_or(0) == 0
    {
        return Err(format!(
            "FollowerAcksBeforePersist: expected v2 to hold AppendResp behind pending persist, got persists={:?} held={:?}",
            r1.node_pending_persists, r1.node_held_messages
        ));
    }

    // 2. LeaderCountsOwnBeforePersist: v1 proposes b1 WITHOUT `persist_done v1`, then the
    // schedule tries `deliver AppendReq v1->v2`, `persist_done v2`, `deliver AppendResp v2->v1`.
    // Under strict PR-2, v1 holds AppendReq until v1 persists, so those 3 steps are skipped
    // (counted explicitly!) AND v1 NEVER commits b1!
    let s2 = load_replica_schedule("LeaderCountsOwnBeforePersist.json")?;
    let mut c2 = Cluster::new(c.seed().fork("leader-counts-own"), Default::default());
    let r2 = replay_three_voter_schedule(&mut c2, &s2)?;
    if r2.report.total != s2.events.len() {
        return Err("LeaderCountsOwnBeforePersist total mismatch".to_owned());
    }
    if r2.report.applied < 6 {
        return Err(format!(
            "LeaderCountsOwnBeforePersist applied too few events: {}",
            r2.report.applied
        ));
    }
    // Steps 6, 7, 8 (deliver AppendReq, persist_done v2, deliver AppendResp) are prevented by PR-2!
    if r2.report.skipped != 3 {
        return Err(format!(
            "LeaderCountsOwnBeforePersist expected exactly 3 PR-2-blocked skipped events, got {} ({:?})",
            r2.report.skipped, r2.report.skipped_indices
        ));
    }
    if r2.node_held_messages.get(&1).copied().unwrap_or(0) == 0 {
        return Err(
            "LeaderCountsOwnBeforePersist: v1 must hold AppendReq before persist_done".to_owned(),
        );
    }
    if r2.node_committed.get(&1).copied().unwrap_or(0) != 0 {
        return Err(format!(
            "LeaderCountsOwnBeforePersist boundary broken: v1 committed {} before persisting",
            r2.node_committed[&1]
        ));
    }
    Ok(())
}

fn body_all_three_voter_schedules(c: &mut Cluster<SimCompletion>) -> Result<(), String> {
    // 1. AckBeforeApply: v1 commits & persists commit, but `apply_done v1` has NOT occurred.
    // Boundary: applied_index == 0 and ZERO Applied ACKs released!
    let s_ack = load_replica_schedule("AckBeforeApply.json")?;
    let r_ack = replay_three_voter_schedule(c, &s_ack)?;
    if r_ack.report.skipped != 0 {
        return Err(format!(
            "AckBeforeApply unexpectedly skipped events: {:?}",
            r_ack.report.skipped_indices
        ));
    }
    if r_ack.node_committed.get(&1).copied().unwrap_or(0) == 0 {
        return Err("AckBeforeApply: v1 should have committed before apply_done".to_owned());
    }
    if r_ack.node_applied.get(&1).copied().unwrap_or(0) != 0 {
        return Err(format!(
            "AckBeforeApply boundary broken: v1 applied {} without apply_done",
            r_ack.node_applied[&1]
        ));
    }
    if !r_ack.acked_replies.is_empty() {
        return Err(format!(
            "AckBeforeApply boundary broken: released ACKs before apply_done: {:?}",
            r_ack.acked_replies
        ));
    }

    // 2. ReadIndexWithoutQuorum: v1 applies commit and starts `read v1`, with NO quorum
    // heartbeat responses delivered. Boundary: ZERO ReadReady emitted!
    let s_read = load_replica_schedule("ReadIndexWithoutQuorum.json")?;
    let mut c_read = Cluster::new(c.seed().fork("read-no-quorum"), Default::default());
    let r_read = replay_three_voter_schedule(&mut c_read, &s_read)?;
    if r_read.report.skipped != 0 {
        return Err(format!(
            "ReadIndexWithoutQuorum unexpectedly skipped events: {:?}",
            r_read.report.skipped_indices
        ));
    }
    if r_read.node_roles.get(&1) != Some(&StateRole::Leader) {
        return Err("ReadIndexWithoutQuorum: v1 must be leader".to_owned());
    }
    if r_read.node_applied.get(&1).copied().unwrap_or(0) == 0 {
        return Err("ReadIndexWithoutQuorum: v1 must have applied before read".to_owned());
    }
    if !r_read.read_failed_events.is_empty() {
        return Err(format!(
            "ReadIndexWithoutQuorum: Safe ReadIndex failed unexpectedly instead of waiting for quorum: {:?}",
            r_read.read_failed_events
        ));
    }
    if r_read.sent_heartbeats.get(&1).copied().unwrap_or(0) < 2 {
        return Err(format!(
            "ReadIndexWithoutQuorum: expected leader v1 to broadcast >= 2 MsgHeartbeats for Safe ReadIndex quorum round, got {:?}",
            r_read.sent_heartbeats
        ));
    }
    if !r_read.read_ready_events.is_empty() {
        return Err(format!(
            "ReadIndexWithoutQuorum boundary broken: served ReadReady without quorum: {:?}",
            r_read.read_ready_events
        ));
    }

    // 3. TruncateCommitted: duplicate AppendReq delivered to v2 after commit.
    // Boundary: v2 NEVER truncates its committed prefix and NEVER latches!
    let s_trunc = load_replica_schedule("TruncateCommitted.json")?;
    let mut c_trunc = Cluster::new(c.seed().fork("truncate-committed"), Default::default());
    let r_trunc = replay_three_voter_schedule(&mut c_trunc, &s_trunc)?;
    if r_trunc.report.skipped != 0 {
        return Err(format!(
            "TruncateCommitted unexpectedly skipped events: {:?}",
            r_trunc.report.skipped_indices
        ));
    }
    if r_trunc.node_latched.values().any(|&l| l) {
        return Err("TruncateCommitted: duplicate AppendReq must not latch any node".to_owned());
    }
    if r_trunc.node_last_index.get(&2).copied().unwrap_or(0) == 0 {
        return Err("TruncateCommitted boundary broken: v2 lost committed entry".to_owned());
    }

    Ok(())
}

// obligation: I-rmodel-12 kind=sim suite=repl-model-sim
#[test]
fn replays_follower_acks_before_persist_and_leader_counts_own_before_persist_schedules() {
    let suite = ClusterSuite::new("repl-model-sim", body_persist_boundary_schedules);
    let runs = cluster::evidence(&suite, 0..8);
    assert!(runs > 0);
}

// obligation: I-rmodel-12 kind=sim suite=repl-model-sim
#[test]
fn replays_all_three_voter_model_schedules_counting_skipped_events_and_asserting_boundaries() {
    let suite = ClusterSuite::new("repl-model-sim", body_all_three_voter_schedules);
    let runs = cluster::evidence(&suite, 0..8);
    assert!(runs > 0);
}
