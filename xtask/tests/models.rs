//! Black-box tests of the generalized TLA+ model runner (`cargo xtask models check` / `export`) and the
//! Phase 2 model matrices (`ThreeVoter`, `SnapshotInstall`, `Membership`, `TwoSlotControl`, `ErasureVoters`)
//! and version-2 schedule contracts (Tasks 2.3, 2.4, 2.5, 2.6 and 2.7; obligations `I-rmodel-1`, `I-rmodel-3`).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const FAKE_JAVA: &str = r##"#!/bin/sh
cfg=
workers=
while [ $# -gt 0 ]; do
  if [ "$1" = -config ]; then
    cfg=$(basename "$2" .cfg)
    dir=$(basename "$(dirname "$2")")
  fi
  if [ "$1" = -workers ]; then workers=$2; fi
  shift
done
echo "$dir/$cfg $workers" >> "$0.d/calls"
cat "$0.d/$dir-$cfg.out"
exit "$(cat "$0.d/$dir-$cfg.code")"
"##;

const WAL_TRACE: &str = "Error: The behavior up to this point is:\nState 1: <Initial predicate>\n/\\ sched = <<>>\nState 2: <Propose line 1, col 1 to line 2, col 2 of module WalApplyAck>\n/\\ sched = <<[ev |-> \"propose\", batch |-> b1]>>\n7 states generated, 4 distinct states found, 1 states left on queue.\n";
const REPLICA_TRACE: &str = "Error: The behavior up to this point is:\nState 1: <Initial predicate>\n/\\ sched = <<>>\nState 2: <Timeout line 1, col 1 to line 2, col 2 of module ThreeVoter>\n/\\ sched = <<[ev |-> \"tick\", node |-> v1]>>\n7 states generated, 4 distinct states found, 1 states left on queue.\n";
const SNAPSHOT_TRACE: &str = "Error: The behavior up to this point is:\nState 1: <Initial predicate>\n/\\ sched = <<>>\nState 2: <LeaderCommitEntry line 1, col 1 to line 2, col 2 of module SnapshotInstall>\n/\\ sched = <<[ev |-> \"commit_entry\", idx |-> 1, term |-> 1]>>\n7 states generated, 4 distinct states found, 1 states left on queue.\n";
const MEMBERSHIP_TRACE: &str = "Error: The behavior up to this point is:\nState 1: <Initial predicate>\n/\\ sched = <<>>\nState 2: <ProposeRemoveBeforePromote line 1, col 1 to line 2, col 2 of module Membership>\n/\\ sched = <<[ev |-> \"propose_remove\", old_id |-> 2]>>\n7 states generated, 4 distinct states found, 1 states left on queue.\n";
const COMPOSED_TRACE: &str = "Error: The behavior up to this point is:\nState 1: <Initial predicate>\n/\\ sched = <<>>\nState 2: <ControlReserve line 1, col 1 to line 2, col 2 of module TwoSlotControl>\n/\\ sched = <<[ev |-> \"reserve\", epoch |-> 1, res |-> r1, slot |-> s0]>>\n7 states generated, 4 distinct states found, 1 states left on queue.\n";
const ERASURE_TRACE: &str = "Error: The behavior up to this point is:\nState 1: <Initial predicate>\n/\\ sched = <<>>\nState 2: <CommitDenyFence line 1, col 1 to line 2, col 2 of module ErasureVoters>\n/\\ sched = <<[ev |-> \"append_entry\", idx |-> 2, kind |-> \"deny_fence\", mode |-> retire_org]>>\n7 states generated, 4 distinct states found, 1 states left on queue.\n";
const PASSED: &str = "Model checking completed. No error has been found.\n3000000 states generated, 2000000 distinct states found, 0 states left on queue.\nThe depth of the complete state graph search is 22.\n";

const WAL_MATRIX: [(&str, &str); 22] = [
    ("correct", "pass"),
    ("early_ack", "violates NoReleaseBeforeSync"),
    ("apply_before_sync", "violates ReleasedIsDurable"),
    (
        "tail_as_torn",
        "violates RecoveryNeverDropsAProvenDurableFrame",
    ),
    (
        "tail_as_torn_slot",
        "violates RecoveryNeverDropsAProvenDurableFrame",
    ),
    (
        "ignore_older_bad_slot",
        "violates RecoveryNeverDropsAProvenDurableFrame",
    ),
    (
        "serve_before_current_synced",
        "violates OnlyCurrentGenerationServed",
    ),
    ("root_not_synced", "violates OnlyCurrentGenerationServed"),
    (
        "recovery_ignores_truncate",
        "violates RecoveryNeverDropsAProvenDurableFrame",
    ),
    (
        "truncate_not_certified_before_append",
        "violates RecoveryNeverDropsAProvenDurableFrame",
    ),
    (
        "reach_release_after_live_sync",
        "reaches Unreachable_ReleaseAfterLiveSync",
    ),
    (
        "reach_release_after_recovery_proof",
        "reaches Unreachable_ReleaseAfterRecoveryProof",
    ),
    (
        "reach_replay_after_crash",
        "reaches Unreachable_ReplayAfterCrash",
    ),
    (
        "reach_recovery_truncates_tail",
        "reaches Unreachable_RecoveryTruncatesTail",
    ),
    ("reach_slot_reuse", "reaches Unreachable_SlotReuse"),
    (
        "reach_generation_switch_completes",
        "reaches Unreachable_GenerationSwitchCompletes",
    ),
    (
        "reach_recovery_on_new_generation",
        "reaches Unreachable_RecoveryOnNewGeneration",
    ),
    (
        "reach_refusal_after_damage",
        "reaches Unreachable_RefusalAfterDamage",
    ),
    (
        "reach_recovery_proof_after_failed_frontier_write",
        "reaches Unreachable_RecoveryProofAfterFailedFrontierWrite",
    ),
    (
        "reach_recovery_proof_after_failed_frontier_sync",
        "reaches Unreachable_RecoveryProofAfterFailedFrontierSync",
    ),
    (
        "reach_live_certify_then_damage",
        "reaches Unreachable_LiveCertifiedFrameDamagedIsCorrupt",
    ),
    (
        "reach_truncate_replaces_suffix",
        "reaches Unreachable_TruncateReplacesSuffix",
    ),
];

const REPLICA_MATRIX: [(&str, &str); 27] = [
    ("correct", "pass"),
    (
        "FollowerAcksBeforePersist",
        "violates FollowerNeverAcksUnpersisted",
    ),
    (
        "LeaderCountsOwnBeforePersist",
        "violates CommittedOnTwoDurable",
    ),
    (
        "CommitPreviousTermByCount",
        "violates LeaderAdvancesByCurrentTermMatch",
    ),
    ("AckBeforeApply", "violates NoAckBeforeApply"),
    ("AckBeforeView", "violates NoAckBeforeApply"),
    ("ApplyBeforeCommit", "violates DurableApplyAtMostCommit"),
    ("VoteBeforePersist", "violates NoDoubleVote"),
    ("AcceptStaleTermAppend", "violates TruncationNeverCommitted"),
    ("TruncateCommitted", "violates TruncationNeverCommitted"),
    (
        "ReadIndexWithoutQuorum",
        "violates ReadResultCarriesCurrentTermProof",
    ),
    (
        "ReadIndexBeforeCommitInTerm",
        "violates ReadResultCarriesCurrentTermProof",
    ),
    (
        "CountStaleTermAck",
        "violates LeaderAdvancesByCurrentTermMatch",
    ),
    ("SendBeforeSync", "violates NoSendBeforePersist"),
    (
        "CommitOnlyHardStateLoss",
        "violates DurableApplyAtMostCommit",
    ),
    (
        "DelayedOldReadIndex",
        "violates ReadResultCarriesCurrentTermProof",
    ),
    (
        "AckWithoutQuorumObservation",
        "violates NoAckByLeaderWithoutQuorumObservation",
    ),
    (
        "reach_ack_after_leader_change",
        "reaches Unreachable_AckAfterLeaderChange",
    ),
    (
        "reach_conflict_suffix_replaced",
        "reaches Unreachable_ConflictSuffixReplaced",
    ),
    (
        "reach_retry_answered_from_receipt",
        "reaches Unreachable_RetryAnsweredFromReceipt",
    ),
    (
        "reach_read_by_new_leader",
        "reaches Unreachable_ReadByNewLeader",
    ),
    (
        "reach_leader_crash_after_ack_kept",
        "reaches Unreachable_LeaderCrashAfterAckKept",
    ),
    (
        "reach_restart_with_longer_persisted_suffix",
        "reaches Unreachable_RestartWithLongerPersistedSuffix",
    ),
    (
        "reach_view_published_after_apply",
        "reaches Unreachable_ViewPublishedAfterApply",
    ),
    (
        "reach_commit_only_hard_state_persisted",
        "reaches Unreachable_CommitOnlyHardStatePersisted",
    ),
    (
        "reach_delayed_readindex_discarded",
        "reaches Unreachable_DelayedReadIndexDiscarded",
    ),
    (
        "reach_failed_persist_latches_and_restarts",
        "reaches Unreachable_FailedPersistLatchesAndRestarts",
    ),
];

const REPLICA_REQUIRED_SCHEDULES: [&str; 5] = [
    "FollowerAcksBeforePersist",
    "LeaderCountsOwnBeforePersist",
    "AckBeforeApply",
    "ReadIndexWithoutQuorum",
    "TruncateCommitted",
];

const SNAPSHOT_MATRIX: [(&str, &str); 18] = [
    ("correct", "pass"),
    ("InstallInPlace", "violates InstallIsAllOrNothing"),
    ("SelectBeforeSync", "violates InstallIsAllOrNothing"),
    (
        "AckBeforeInstall",
        "violates ReceiverAcksOnlyAfterDurableInstall",
    ),
    ("InstallOlderSnapshot", "violates NeverInstallBehindCommit"),
    ("AdoptSenderLayout", "violates LocalLayoutNeverAdopted"),
    ("AcceptStaleTransfer", "violates StaleTransferRejected"),
    ("DropReceipts", "violates InstallPreservesReceiptsAndDedup"),
    ("RejoinWithOldIdentityEmpty", "violates NoAmnesiaVoter"),
    (
        "SnapshotWithoutConfig",
        "violates ConfigTravelsWithSnapshot",
    ),
    (
        "reach_install_after_cut",
        "reaches Unreachable_InstallAfterCut",
    ),
    (
        "reach_stale_transfer_rejected",
        "reaches Unreachable_StaleTransferRejected",
    ),
    (
        "reach_crash_after_select_before_ack",
        "reaches Unreachable_CrashAfterSelectBeforeAck",
    ),
    (
        "reach_wiped_rejoin_new_incarnation",
        "reaches Unreachable_WipedRejoinNewIncarnation",
    ),
    (
        "reach_rejoin_reaches_leader_state",
        "reaches Unreachable_RejoinReachesLeaderState",
    ),
    (
        "reach_restore_fast_forward",
        "reaches Unreachable_RestoreFastForward",
    ),
    (
        "reach_confstate_missing_local_id_refused",
        "reaches Unreachable_ConfStateMissingLocalIdRefused",
    ),
    (
        "reach_phantom_ack_ignored",
        "reaches Unreachable_PhantomAckIgnored",
    ),
];

const SNAPSHOT_REQUIRED_SCHEDULES: [&str; 2] = ["InstallInPlace", "AckBeforeInstall"];

const MEMBERSHIP_MATRIX: [(&str, &str); 18] = [
    ("correct", "pass"),
    ("PromoteBeforeCatchUp", "violates NoRemoveBeforeCaughtUp"),
    ("RemoveBeforePromote", "violates NoRemoveBeforeCaughtUp"),
    ("TwoChangesInFlight", "violates SingleChangeInFlight"),
    ("SkipJointForTwoChanges", "violates JointQuorumOverlap"),
    ("PlaceTwoVotersOnOneNode", "violates DistinctNodePlacement"),
    ("RehashOnMove", "violates SlotIdentityFixed"),
    ("AdmitOldFormatMember", "violates RefusedMemberNeverVotes"),
    ("ReplicateLayout", "violates LocalLayoutNeverReplicated"),
    ("VoteWithEmptyState", "violates NoAmnesiaVoter"),
    (
        "reach_replace_node_end_to_end",
        "reaches Unreachable_ReplaceNodeEndToEnd",
    ),
    (
        "reach_orphan_joint_left",
        "reaches Unreachable_OrphanJointLeft",
    ),
    ("reach_refused_member", "reaches Unreachable_RefusedMember"),
    (
        "reach_bootstrapping_learner_admitted",
        "reaches Unreachable_BootstrappingLearnerAdmitted",
    ),
    (
        "reach_lagging_member_not_refused",
        "reaches Unreachable_LaggingMemberNotRefused",
    ),
    (
        "reach_local_layout_publish_by_follower",
        "reaches Unreachable_LocalLayoutPublishByFollower",
    ),
    (
        "reach_change_survives_leader_change",
        "reaches Unreachable_ChangeSurvivesLeaderChange",
    ),
    (
        "reach_amnesia_voter_refused",
        "reaches Unreachable_AmnesiaVoterRefused",
    ),
];

const MEMBERSHIP_REQUIRED_SCHEDULES: [&str; 3] = [
    "PromoteBeforeCatchUp",
    "RemoveBeforePromote",
    "SkipJointForTwoChanges",
];

const COMPOSED_MATRIX: [(&str, &str); 21] = [
    ("correct", "pass"),
    ("RefundOnTimeout", "violates TimeoutNeverRefunds"),
    ("ReleaseWithoutFence", "violates NoCommitAfterRelease"),
    ("EvidenceBeforeFence", "violates NoRefundOfCommitted"),
    ("ReleaseOnPreFenceEvidence", "violates FenceBeforeEvidence"),
    (
        "EvidenceFromAppliedState",
        "violates CancelVersusCommittedUnappliedResolvesOnce",
    ),
    ("EvidenceFromFollowerRead", "violates NoRefundOfCommitted"),
    (
        "CompleteWithoutSlotTwo",
        "violates UnavailableSlotBlocksCompletion",
    ),
    ("ReadyBeforeBarrier", "violates JoinerInheritsBarriers"),
    ("ConsumeTwice", "violates ConsumedExactlyOnce"),
    (
        "ApplyStaleEpochAfterBarrier",
        "violates NoSuccessAfterCompletion",
    ),
    ("FinalizeWithoutDedup", "violates EffectAppliedOnce"),
    (
        "RecordWrongCursor",
        "violates AllBarriersRecordedBeforeComplete",
    ),
    (
        "reach_cancel_vs_unapplied_batch_wins",
        "reaches Unreachable_CancelVsUnappliedBatchWins",
    ),
    (
        "reach_cancel_vs_unapplied_fence_wins",
        "reaches Unreachable_CancelVsUnappliedFenceWins",
    ),
    (
        "reach_ambiguous_proposal_keeps_charge",
        "reaches Unreachable_AmbiguousProposalKeepsCharge",
    ),
    (
        "reach_saga_completes_after_heal",
        "reaches Unreachable_SagaCompletesAfterHeal",
    ),
    (
        "reach_late_replica_inherits_barrier",
        "reaches Unreachable_LateReplicaInheritsBarrier",
    ),
    (
        "reach_source_policy_change_fenced",
        "reaches Unreachable_SourcePolicyChangeFenced",
    ),
    (
        "reach_snapshot_covered_batch_prevents_refund",
        "reaches Unreachable_SnapshotCoveredBatchPreventsRefund",
    ),
    (
        "reach_old_epoch_before_barrier_succeeds",
        "reaches Unreachable_OldEpochBeforeBarrierSucceeds",
    ),
];

const COMPOSED_REQUIRED_SCHEDULES: [&str; 3] = [
    "EvidenceFromAppliedState",
    "ReleaseWithoutFence",
    "ReadyBeforeBarrier",
];

const ERASURE_MATRIX: [(&str, &str); 17] = [
    ("correct", "pass"),
    (
        "SwitchIgnoresSuffix",
        "violates SwitchOnlyWithProvenFreeSuffix",
    ),
    (
        "SwitchWithoutWaiting",
        "violates ErasureNeverTruncatesCommitted",
    ),
    ("AckBeforeReclaim", "violates AckedVoterHoldsNoMatchingByte"),
    (
        "InstallStaleSnapshotNoWithdraw",
        "violates InstallWithdrawsAck",
    ),
    (
        "AckSurvivesDiskReplacement",
        "violates ReplacedDiskInheritsNothing",
    ),
    (
        "SnapshotBuiltUnfiltered",
        "violates NoReintroductionAfterAck",
    ),
    ("ReceiptBeforeAllAcks", "violates ReceiptWaitsForEveryVoter"),
    ("ReceiptWithoutReadPoint", "violates ReceiptStatesReadPoint"),
    (
        "LogicalDenyWaitsForPhysical",
        "violates LogicalDenyNeverWaits",
    ),
    (
        "reach_deferred_switch_then_complete",
        "reaches Unreachable_DeferredSwitchThenComplete",
    ),
    (
        "reach_stale_snapshot_refused",
        "reaches Unreachable_StaleSnapshotRefused",
    ),
    (
        "reach_down_voter_returns_and_completes",
        "reaches Unreachable_DownVoterReturnsAndCompletes",
    ),
    (
        "reach_install_withdraws_ack",
        "reaches Unreachable_InstallWithdrawsAck",
    ),
    (
        "reach_retired_offline_disk_held_until_confirmed",
        "reaches Unreachable_RetiredOfflineDiskHeldUntilConfirmed",
    ),
    (
        "reach_control_scrub_after_install",
        "reaches Unreachable_ControlScrubAfterInstall",
    ),
    (
        "reach_pinned_reader_delays_reclaim_then_acks",
        "reaches Unreachable_PinnedReaderDelaysReclaimThenAcks",
    ),
];

const ERASURE_REQUIRED_SCHEDULES: [&str; 2] =
    ["SwitchIgnoresSuffix", "InstallStaleSnapshotNoWithdraw"];

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(PathBuf::from)
        .expect("workspace root")
}

fn copy_dir(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("mkdir");
    for entry in fs::read_dir(src).expect("read_dir") {
        let entry = entry.expect("entry");
        let path = entry.path();
        let target = dst.join(entry.file_name());
        if path.is_dir() {
            copy_dir(&path, &target);
        } else {
            fs::copy(&path, &target).expect("copy file");
        }
    }
}

struct Fixture {
    dir: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Fixture {
        let dir = std::env::temp_dir().join(format!("xtask-rmodels-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        let f = Fixture { dir };
        copy_dir(&repo().join("models/wal"), &f.dir.join("models/wal"));
        copy_dir(
            &repo().join("models/replica"),
            &f.dir.join("models/replica"),
        );
        copy_dir(
            &repo().join("models/composed"),
            &f.dir.join("models/composed"),
        );
        copy_dir(
            &repo().join("models/erasure"),
            &f.dir.join("models/erasure"),
        );
        f.write(
            "docs/obligations/README.md",
            "# Obligations\n\nLanded tasks: 0.10, 2.3, 2.4, 2.5, 2.6, 2.7\nCurrent phase: 2\n",
        );
        f.write(
            "docs/support/rust-toolchain.md",
            "| Tool | Version | Source | sha256 |\n|---|---|---|---|\n| Java runtime (Eclipse Temurin JDK, for TLA+) | 21.0.13.1+2 | `https://example/jdk` | `bb8a93f9ae6e7a693b2b721e85dbeff26ae1a77447985a8d7afcdd9c7cf6222e` |\n| TLA+ tools jar | v1.7.4 | `https://example/jar` | `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad` |\n",
        );
        f.write("tools/tla2tools.jar", "abc");
        f.write("tools/jdk/release", "JAVA_VERSION=\"21.0.13.1\"\n");
        f.write("tools/jdk/bin/java", FAKE_JAVA);
        fs::set_permissions(
            f.dir.join("tools/jdk/bin/java"),
            fs::Permissions::from_mode(0o755),
        )
        .expect("chmod fake java");
        f.write(".gitignore", "/target\n/tools\n/out.json\n");
        let git = Command::new("git")
            .arg("-C")
            .arg(&f.dir)
            .args(["init", "-q"])
            .output()
            .expect("git init");
        assert!(
            git.status.success(),
            "git init: {}",
            String::from_utf8_lossy(&git.stderr)
        );
        f.install_default_tlc_outputs();
        f
    }

    fn write(&self, rel: &str, text: &str) {
        let path = self.dir.join(rel);
        fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        fs::write(path, text).expect("write");
    }

    fn set_tlc(&self, model_dir: &str, cfg: &str, output: &str, code: i32) {
        self.write(
            &format!("tools/jdk/bin/java.d/{model_dir}-{cfg}.out"),
            output,
        );
        self.write(
            &format!("tools/jdk/bin/java.d/{model_dir}-{cfg}.code"),
            &code.to_string(),
        );
    }

    fn install_default_tlc_outputs(&self) {
        for (model_dir, matrix, trace) in [
            ("wal", WAL_MATRIX.as_slice(), WAL_TRACE),
            ("replica", REPLICA_MATRIX.as_slice(), REPLICA_TRACE),
            ("snapshot", SNAPSHOT_MATRIX.as_slice(), SNAPSHOT_TRACE),
            ("membership", MEMBERSHIP_MATRIX.as_slice(), MEMBERSHIP_TRACE),
            ("composed", COMPOSED_MATRIX.as_slice(), COMPOSED_TRACE),
            ("erasure", ERASURE_MATRIX.as_slice(), ERASURE_TRACE),
        ] {
            for &(name, expect) in matrix {
                let (out, code) = if expect == "pass" {
                    (PASSED.to_owned(), 0)
                } else if let Some(inv) = expect.strip_prefix("violates ") {
                    (format!("Error: Invariant {inv} is violated.\n{trace}"), 12)
                } else if let Some(prop) = expect.strip_prefix("reaches ") {
                    (
                        format!("Error: Action property {prop} is violated.\n{trace}"),
                        13,
                    )
                } else {
                    panic!("unknown expectation: {expect}");
                };
                self.set_tlc(model_dir, name, &out, code);
            }
        }
    }

    fn run(&self, args: &[&str]) -> (bool, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_xtask"))
            .arg("models")
            .args(args)
            .arg("--root")
            .arg(&self.dir)
            .env("SP_TLA_JAVA", self.dir.join("tools/jdk/bin/java"))
            .env("SP_TLA2TOOLS", self.dir.join("tools/tla2tools.jar"))
            .env_remove("SP_BUILD_DIGEST")
            .output()
            .expect("run xtask");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.success(), text)
    }

    fn export_required_schedules(&self) {
        let _ = self.run(&["check"]);
        for name in [
            "early_ack",
            "tail_as_torn",
            "reach_live_certify_then_damage",
            "recovery_ignores_truncate",
            "truncate_not_certified_before_append",
        ] {
            let (ok, text) = self.run(&["export", name]);
            assert!(ok, "export wal {name}: {text}");
        }
        for name in REPLICA_REQUIRED_SCHEDULES {
            let (ok, text) = self.run(&["export", &format!("replica/{name}")]);
            assert!(ok, "export replica {name}: {text}");
        }
        for name in SNAPSHOT_REQUIRED_SCHEDULES {
            let (ok, text) = self.run(&["export", &format!("snapshot/{name}")]);
            assert!(ok, "export snapshot {name}: {text}");
        }
        for name in MEMBERSHIP_REQUIRED_SCHEDULES {
            let (ok, text) = self.run(&["export", &format!("membership/{name}")]);
            assert!(ok, "export membership {name}: {text}");
        }
        for name in COMPOSED_REQUIRED_SCHEDULES {
            let (ok, text) = self.run(&["export", &format!("composed/{name}")]);
            assert!(ok, "export composed {name}: {text}");
        }
        for name in ERASURE_REQUIRED_SCHEDULES {
            let (ok, text) = self.run(&["export", &format!("erasure/{name}")]);
            assert!(ok, "export erasure {name}: {text}");
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

// obligation: I-rmodel-1
#[test]
fn phase2_runner_checks_both_models_and_records_per_model_results() {
    let f = Fixture::new("both");
    f.export_required_schedules();

    let _ = fs::remove_file(f.dir.join("tools/jdk/bin/java.d/calls"));
    let (ok, text) = f.run(&["check", "--workers", "8"]);
    assert!(ok, "full multi-model check failed: {text}");

    let calls = fs::read_to_string(f.dir.join("tools/jdk/bin/java.d/calls")).expect("calls");
    assert_eq!(
        calls.lines().count(),
        WAL_MATRIX.len()
            + REPLICA_MATRIX.len()
            + SNAPSHOT_MATRIX.len()
            + MEMBERSHIP_MATRIX.len()
            + COMPOSED_MATRIX.len()
            + ERASURE_MATRIX.len(),
        "every configuration of all active models must run: {calls}"
    );
    // Recording schedules and Phase 0 counterexamples always run with one worker; passing `correct` runs use `--workers`.
    for line in calls.lines() {
        let (target, workers) = line.split_once(' ').expect("target and workers");
        if target.ends_with("/correct") {
            assert_eq!(workers, "8", "{target}: {line}");
        } else if target.starts_with("wal/")
            || REPLICA_REQUIRED_SCHEDULES
                .iter()
                .any(|s| target == format!("replica/{s}"))
            || SNAPSHOT_REQUIRED_SCHEDULES
                .iter()
                .any(|s| target == format!("snapshot/{s}"))
            || MEMBERSHIP_REQUIRED_SCHEDULES
                .iter()
                .any(|s| target == format!("membership/{s}"))
            || COMPOSED_REQUIRED_SCHEDULES
                .iter()
                .any(|s| target == format!("composed/{s}"))
            || ERASURE_REQUIRED_SCHEDULES
                .iter()
                .any(|s| target == format!("erasure/{s}"))
        {
            assert_eq!(workers, "1", "recording config {target} must use 1 worker");
        }
    }

    let result = fs::read_to_string(f.dir.join("target/models/result.json")).expect("result.json");
    assert!(result.contains("\"complete\": true"), "{result}");
    assert!(result.contains("\"ok\": true"), "{result}");
    assert!(result.contains("\"id\": \"wal\""), "{result}");
    assert!(result.contains("\"id\": \"replica\""), "{result}");
    assert!(result.contains("\"id\": \"snapshot\""), "{result}");
    assert!(result.contains("\"id\": \"membership\""), "{result}");
    assert!(result.contains("\"id\": \"composed\""), "{result}");
    assert!(result.contains("\"id\": \"erasure\""), "{result}");
    assert!(
        result.contains("\"spec\": \"models/wal/WalApplyAck.tla\""),
        "{result}"
    );
    assert!(
        result.contains("\"spec\": \"models/replica/ThreeVoter.tla\""),
        "{result}"
    );
    assert!(
        result.contains("\"spec\": \"models/replica/SnapshotInstall.tla\""),
        "{result}"
    );
    assert!(
        result.contains("\"spec\": \"models/replica/Membership.tla\""),
        "{result}"
    );
    assert!(
        result.contains("\"spec\": \"models/composed/TwoSlotControl.tla\""),
        "{result}"
    );
    assert!(
        result.contains("\"spec\": \"models/erasure/ErasureVoters.tla\""),
        "{result}"
    );
    assert!(
        f.dir.join("target/models/correct.out.txt").is_file(),
        "wal outputs stay at target/models/<cfg>.out.txt"
    );
    assert!(
        f.dir
            .join("target/models/replica/correct.out.txt")
            .is_file(),
        "replica outputs live under target/models/replica/<cfg>.out.txt"
    );
    assert!(
        f.dir
            .join("target/models/snapshot/correct.out.txt")
            .is_file(),
        "snapshot outputs live under target/models/snapshot/<cfg>.out.txt"
    );
    assert!(
        f.dir
            .join("target/models/membership/correct.out.txt")
            .is_file(),
        "membership outputs live under target/models/membership/<cfg>.out.txt"
    );
    assert!(
        f.dir
            .join("target/models/composed/correct.out.txt")
            .is_file(),
        "composed outputs live under target/models/composed/<cfg>.out.txt"
    );
    assert!(
        f.dir
            .join("target/models/erasure/correct.out.txt")
            .is_file(),
        "erasure outputs live under target/models/erasure/<cfg>.out.txt"
    );

    // `--model erasure` runs only erasure and marks the top-level result partial (complete: false).
    let _ = fs::remove_file(f.dir.join("tools/jdk/bin/java.d/calls"));
    let (ok, text) = f.run(&["check", "--model", "erasure"]);
    assert!(ok, "--model erasure failed: {text}");
    let calls = fs::read_to_string(f.dir.join("tools/jdk/bin/java.d/calls")).expect("calls");
    assert_eq!(calls.lines().count(), ERASURE_MATRIX.len(), "{calls}");
    assert!(calls.lines().all(|l| l.starts_with("erasure/")), "{calls}");
    let partial = fs::read_to_string(f.dir.join("target/models/result.json")).expect("result");
    assert!(partial.contains("\"complete\": false"), "{partial}");

    // `--only erasure/<cfg>` runs a single configuration.
    let _ = fs::remove_file(f.dir.join("tools/jdk/bin/java.d/calls"));
    let (ok, text) = f.run(&["check", "--only", "erasure/SwitchIgnoresSuffix"]);
    assert!(ok, "--only erasure failed: {text}");
    let calls = fs::read_to_string(f.dir.join("tools/jdk/bin/java.d/calls")).expect("calls");
    assert_eq!(calls.trim(), "erasure/SwitchIgnoresSuffix 1");

    // `--model composed` runs only composed and marks the top-level result partial (complete: false).
    let _ = fs::remove_file(f.dir.join("tools/jdk/bin/java.d/calls"));
    let (ok, text) = f.run(&["check", "--model", "composed"]);
    assert!(ok, "--model composed failed: {text}");
    let calls = fs::read_to_string(f.dir.join("tools/jdk/bin/java.d/calls")).expect("calls");
    assert_eq!(calls.lines().count(), COMPOSED_MATRIX.len(), "{calls}");
    assert!(calls.lines().all(|l| l.starts_with("composed/")), "{calls}");
    let partial = fs::read_to_string(f.dir.join("target/models/result.json")).expect("result");
    assert!(partial.contains("\"complete\": false"), "{partial}");

    // `--only composed/<cfg>` runs a single configuration.
    let _ = fs::remove_file(f.dir.join("tools/jdk/bin/java.d/calls"));
    let (ok, text) = f.run(&["check", "--only", "composed/EvidenceFromAppliedState"]);
    assert!(ok, "--only composed failed: {text}");
    let calls = fs::read_to_string(f.dir.join("tools/jdk/bin/java.d/calls")).expect("calls");
    assert_eq!(calls.trim(), "composed/EvidenceFromAppliedState 1");

    // `--model membership` runs only membership and marks the top-level result partial (complete: false).
    let _ = fs::remove_file(f.dir.join("tools/jdk/bin/java.d/calls"));
    let (ok, text) = f.run(&["check", "--model", "membership"]);
    assert!(ok, "--model membership failed: {text}");
    let calls = fs::read_to_string(f.dir.join("tools/jdk/bin/java.d/calls")).expect("calls");
    assert_eq!(calls.lines().count(), MEMBERSHIP_MATRIX.len(), "{calls}");
    assert!(
        calls.lines().all(|l| l.starts_with("membership/")),
        "{calls}"
    );
    let partial = fs::read_to_string(f.dir.join("target/models/result.json")).expect("result");
    assert!(partial.contains("\"complete\": false"), "{partial}");

    // `--only membership/<cfg>` runs a single configuration.
    let _ = fs::remove_file(f.dir.join("tools/jdk/bin/java.d/calls"));
    let (ok, text) = f.run(&["check", "--only", "membership/SkipJointForTwoChanges"]);
    assert!(ok, "--only membership failed: {text}");
    let calls = fs::read_to_string(f.dir.join("tools/jdk/bin/java.d/calls")).expect("calls");
    assert_eq!(calls.trim(), "membership/SkipJointForTwoChanges 1");

    // `--model snapshot` runs only snapshot and marks the top-level result partial (complete: false).
    let _ = fs::remove_file(f.dir.join("tools/jdk/bin/java.d/calls"));
    let (ok, text) = f.run(&["check", "--model", "snapshot"]);
    assert!(ok, "--model snapshot failed: {text}");
    let calls = fs::read_to_string(f.dir.join("tools/jdk/bin/java.d/calls")).expect("calls");
    assert_eq!(calls.lines().count(), SNAPSHOT_MATRIX.len(), "{calls}");
    assert!(calls.lines().all(|l| l.starts_with("snapshot/")), "{calls}");
    let partial = fs::read_to_string(f.dir.join("target/models/result.json")).expect("result");
    assert!(partial.contains("\"complete\": false"), "{partial}");

    // `--only snapshot/<cfg>` runs a single configuration.
    let _ = fs::remove_file(f.dir.join("tools/jdk/bin/java.d/calls"));
    let (ok, text) = f.run(&["check", "--only", "snapshot/InstallInPlace"]);
    assert!(ok, "--only snapshot failed: {text}");
    let calls = fs::read_to_string(f.dir.join("tools/jdk/bin/java.d/calls")).expect("calls");
    assert_eq!(calls.trim(), "snapshot/InstallInPlace 1");

    // `--model replica` runs only replica and marks the top-level result partial (complete: false).
    let _ = fs::remove_file(f.dir.join("tools/jdk/bin/java.d/calls"));
    let (ok, text) = f.run(&["check", "--model", "replica"]);
    assert!(ok, "--model replica failed: {text}");
    let calls = fs::read_to_string(f.dir.join("tools/jdk/bin/java.d/calls")).expect("calls");
    assert_eq!(calls.lines().count(), REPLICA_MATRIX.len(), "{calls}");
    assert!(calls.lines().all(|l| l.starts_with("replica/")), "{calls}");
    let partial = fs::read_to_string(f.dir.join("target/models/result.json")).expect("result");
    assert!(partial.contains("\"complete\": false"), "{partial}");

    // `--only replica/<cfg>` runs a single configuration.
    let _ = fs::remove_file(f.dir.join("tools/jdk/bin/java.d/calls"));
    let (ok, text) = f.run(&["check", "--only", "replica/FollowerAcksBeforePersist"]);
    assert!(ok, "--only failed: {text}");
    let calls = fs::read_to_string(f.dir.join("tools/jdk/bin/java.d/calls")).expect("calls");
    assert_eq!(calls.trim(), "replica/FollowerAcksBeforePersist 1");

    // Unknown model is refused.
    let (ok, text) = f.run(&["check", "--model", "no_such_model"]);
    assert!(!ok, "unknown model must fail");
    assert!(text.contains("unknown model"), "{text}");
}

// obligation: I-rmodel-1
#[test]
fn replica_matrix_refuses_missing_extra_reexpecting_or_shrunk_correct_config() {
    let f = Fixture::new("matrix");
    f.export_required_schedules();

    // Missing mutant is refused.
    let ack_path = f.dir.join("models/replica/AckBeforeApply.cfg");
    let ack_orig = fs::read_to_string(&ack_path).expect("AckBeforeApply.cfg");
    fs::remove_file(&ack_path).expect("remove");
    let (ok, text) = f.run(&["check", "--model", "replica"]);
    assert!(!ok, "missing mutant must fail");
    assert!(
        text.contains("required configuration models/replica/AckBeforeApply.cfg is missing"),
        "{text}"
    );
    fs::write(&ack_path, &ack_orig).expect("restore");

    // Missing witness is refused.
    let wit_path = f.dir.join("models/replica/reach_read_by_new_leader.cfg");
    let wit_orig = fs::read_to_string(&wit_path).expect("witness");
    fs::remove_file(&wit_path).expect("remove");
    let (ok, text) = f.run(&["check", "--model", "replica"]);
    assert!(!ok, "missing witness must fail");
    assert!(text.contains("is missing"), "{text}");
    fs::write(&wit_path, &wit_orig).expect("restore");

    // Extra unpinned configuration is refused.
    let extra_path = f.dir.join("models/replica/ExtraMutant.cfg");
    fs::write(&extra_path, &ack_orig).expect("extra");
    let (ok, text) = f.run(&["check", "--model", "replica"]);
    assert!(!ok, "extra config must fail");
    assert!(text.contains("is not in the matrix"), "{text}");
    fs::remove_file(&extra_path).expect("remove");

    // Re-expecting a mutant is refused.
    fs::write(
        &ack_path,
        ack_orig.replace("violates NoAckBeforeApply", "violates ReceiptStable"),
    )
    .expect("edit");
    let (ok, text) = f.run(&["check", "--model", "replica"]);
    assert!(!ok, "changed expectation must fail");
    assert!(
        text.contains("must expect") || text.contains("only the invariant"),
        "{text}"
    );
    fs::write(&ack_path, &ack_orig).expect("restore");

    // Forbidden directive and shrunk bounds or dropped invariant on `correct.cfg` are refused.
    let correct_path = f.dir.join("models/replica/correct.cfg");
    let correct_orig = fs::read_to_string(&correct_path).expect("correct.cfg");
    for (label, mutated, needle) in [
        (
            "forbidden constraint",
            format!("{correct_orig}CONSTRAINT Quiescent\n"),
            "is not allowed",
        ),
        (
            "two voters",
            correct_orig.replace("Voters = {v1, v2, v3}", "Voters = {v1, v2}"),
            "Voters must name 3 voters",
        ),
        (
            "shrunk MaxTerms",
            correct_orig.replace("MaxTerms = 2", "MaxTerms = 1"),
            "MaxTerms must be at least",
        ),
        (
            "shrunk MaxTimeouts",
            correct_orig.replace("MaxTimeouts = 2", "MaxTimeouts = 1"),
            "MaxTimeouts must be at least",
        ),
        (
            "shrunk MaxEntries",
            correct_orig.replace("MaxEntries = 1", "MaxEntries = 0"),
            "MaxEntries must be at least",
        ),
        (
            "shrunk MaxCrashes",
            correct_orig.replace("MaxCrashes = 1", "MaxCrashes = 0"),
            "MaxCrashes must be at least",
        ),
        (
            "shrunk MaxFails",
            correct_orig.replace("MaxFails = 1", "MaxFails = 0"),
            "MaxFails must be at least",
        ),
        (
            "shrunk MaxFaults",
            correct_orig.replace("MaxFaults = 1", "MaxFaults = 0"),
            "MaxFaults must be at least",
        ),
        (
            "dropped invariant",
            correct_orig.replace("    NoSendBeforePersist\n", ""),
            "must check invariant NoSendBeforePersist",
        ),
    ] {
        assert_ne!(mutated, correct_orig, "{label}: mutation did not apply");
        fs::write(&correct_path, &mutated).expect("write mutated correct");
        let (ok, text) = f.run(&["check", "--model", "replica"]);
        assert!(!ok, "{label} must fail");
        assert!(
            text.contains(needle),
            "{label}: expected `{needle}`, got {text}"
        );
    }
    fs::write(&correct_path, &correct_orig).expect("restore correct");

    // Exhaustive `correct` searching fewer than the minimum distinct states floor is refused.
    f.set_tlc(
        "replica",
        "correct",
        "Model checking completed. No error has been found.\n500 states generated, 200 distinct states found, 0 states left on queue.\nThe depth of the complete state graph search is 5.\n",
        0,
    );
    let (ok, text) = f.run(&["check", "--model", "replica", "--only", "replica/correct"]);
    assert!(!ok, "below minimum distinct states must fail");
    assert!(text.contains("fewer than"), "{text}");
}

// obligation: I-rmodel-1
#[test]
fn phase0_model_matrix_and_schedules_are_unchanged() {
    let wal_dir = repo().join("models/wal");
    let mut cfgs: Vec<String> = fs::read_dir(&wal_dir)
        .expect("models/wal")
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().to_str().map(str::to_owned))
        .filter_map(|n| n.strip_suffix(".cfg").map(str::to_owned))
        .collect();
    cfgs.sort();
    let mut expected: Vec<String> = WAL_MATRIX.iter().map(|(n, _)| (*n).to_owned()).collect();
    expected.sort();
    assert_eq!(cfgs, expected, "Phase 0 WalApplyAck matrix changed");

    let sched_dir = repo().join("models/schedules");
    let mut v1_schedules: Vec<String> = fs::read_dir(&sched_dir)
        .expect("models/schedules")
        .filter_map(Result::ok)
        .filter(|e| e.path().is_file())
        .filter_map(|e| e.file_name().to_str().map(str::to_owned))
        .filter(|n| n.ends_with(".json"))
        .collect();
    v1_schedules.sort();
    assert_eq!(
        v1_schedules,
        vec![
            "early_ack.json".to_owned(),
            "reach_live_certify_then_damage.json".to_owned(),
            "recovery_ignores_truncate.json".to_owned(),
            "tail_as_torn.json".to_owned(),
            "truncate_not_certified_before_append.json".to_owned(),
        ],
        "WalApplyAck schedule fixtures changed"
    );
}

// obligation: I-rmodel-3
#[test]
fn version2_schedule_vocabulary_accepts_all_exogenous_events_and_rejects_invalid_ones() {
    let f = Fixture::new("vocab");
    let full_sched = "<<\
        [ev |-> \"tick\", node |-> v1],\
        [ev |-> \"persist_done\", node |-> v1, ok |-> TRUE],\
        [ev |-> \"deliver\", from |-> v1, to |-> v2, kind |-> \"VoteReq\", term |-> 1],\
        [ev |-> \"duplicate\", from |-> v1, to |-> v2, kind |-> \"AppendReq\", term |-> 1],\
        [ev |-> \"drop\", from |-> v2, to |-> v1, kind |-> \"AppendResp\", term |-> 1],\
        [ev |-> \"propose\", node |-> v1, batch |-> b1],\
        [ev |-> \"apply_done\", node |-> v1, cut |-> 1],\
        [ev |-> \"read\", node |-> v1],\
        [ev |-> \"partition\", node |-> v3],\
        [ev |-> \"heal\", node |-> v3],\
        [ev |-> \"crash\", node |-> v2, survive |-> {[sector |-> [file |-> \"wal\", n |-> 1], kept |-> \"synced\"], [sector |-> [file |-> \"hard_state\", n |-> 0], kept |-> \"unsynced\"]}],\
        [ev |-> \"restart\", node |-> v2]>>";
    let trace = format!(
        "Error: Invariant FollowerNeverAcksUnpersisted is violated.\nError: The behavior up to this point is:\nState 1: <Initial predicate>\n/\\ sched = <<>>\nState 2: <Step>\n/\\ sched = {full_sched}\n20 states generated, 10 distinct states found, 2 states left on queue.\n"
    );
    f.write(
        "target/models/replica/FollowerAcksBeforePersist.out.txt",
        &trace,
    );
    let out_path = f.dir.join("out.json");
    let (ok, text) = f.run(&[
        "export",
        "replica/FollowerAcksBeforePersist",
        "--out",
        out_path.to_str().expect("utf8 path"),
    ]);
    assert!(ok, "export of all 12 version-2 events failed: {text}");
    let json = fs::read_to_string(&out_path).expect("exported json");
    assert!(json.contains("\"version\": 2"), "{json}");
    assert!(
        json.contains("\"model\": \"models/replica/ThreeVoter.tla\""),
        "{json}"
    );
    assert!(
        json.contains("\"violates\": \"FollowerNeverAcksUnpersisted\""),
        "{json}"
    );
    for ev in [
        "propose",
        "tick",
        "deliver",
        "drop",
        "duplicate",
        "persist_done",
        "apply_done",
        "crash",
        "restart",
        "partition",
        "heal",
        "read",
    ] {
        assert!(
            json.contains(&format!("\"ev\": \"{ev}\"")),
            "missing exported event {ev}: {json}"
        );
    }

    // Invalid events, fields, survivors and traces must all be refused on export.
    for (label, bad_sched) in [
        (
            "internal event commit",
            "<<[ev |-> \"commit\", node |-> v1]>>",
        ),
        (
            "internal event reply",
            "<<[ev |-> \"reply\", node |-> v1, batch |-> b1]>>",
        ),
        (
            "missing field on deliver",
            "<<[ev |-> \"deliver\", from |-> v1, to |-> v2, kind |-> \"VoteReq\"]>>",
        ),
        (
            "extra field on tick",
            "<<[ev |-> \"tick\", node |-> v1, term |-> 1]>>",
        ),
        (
            "malformed bool on persist_done",
            "<<[ev |-> \"persist_done\", node |-> v1, ok |-> 1]>>",
        ),
        (
            "unknown message kind on deliver",
            "<<[ev |-> \"deliver\", from |-> v1, to |-> v2, kind |-> \"UnknownMsg\", term |-> 1]>>",
        ),
        (
            "bad survivor kept on crash",
            "<<[ev |-> \"crash\", node |-> v1, survive |-> {[sector |-> [file |-> \"wal\", n |-> 1], kept |-> \"maybe\"]}]>>",
        ),
        (
            "bad survivor file on crash",
            "<<[ev |-> \"crash\", node |-> v1, survive |-> {[sector |-> [file |-> \"frontier\", n |-> 0], kept |-> \"synced\"]}]>>",
        ),
        ("empty schedule", "<<>>"),
    ] {
        let bad_trace = format!(
            "Error: Invariant FollowerNeverAcksUnpersisted is violated.\nError: The behavior up to this point is:\nState 1: <Initial predicate>\n/\\ sched = <<>>\nState 2: <Step>\n/\\ sched = {bad_sched}\n10 states generated, 5 distinct states found, 1 states left on queue.\n"
        );
        f.write(
            "target/models/replica/FollowerAcksBeforePersist.out.txt",
            &bad_trace,
        );
        let (ok, text) = f.run(&[
            "export",
            "replica/FollowerAcksBeforePersist",
            "--out",
            out_path.to_str().expect("utf8 path"),
        ]);
        assert!(!ok, "{label} must be refused, got: {text}");
    }

    // Wrong violated invariant must be refused on export.
    let wrong_inv = trace.replace("FollowerNeverAcksUnpersisted", "ElectionSafety");
    f.write(
        "target/models/replica/FollowerAcksBeforePersist.out.txt",
        &wrong_inv,
    );
    let (ok, _) = f.run(&[
        "export",
        "replica/FollowerAcksBeforePersist",
        "--out",
        out_path.to_str().expect("utf8 path"),
    ]);
    assert!(!ok, "trace violating another invariant must be refused");
}

// obligation: I-rmodel-3
#[test]
fn committed_replica_schedules_validate_and_match_strict_pr2() {
    let root = repo();
    let spec =
        fs::read_to_string(root.join("models/replica/ThreeVoter.tla")).expect("ThreeVoter.tla");
    let correct =
        fs::read_to_string(root.join("models/replica/correct.cfg")).expect("replica correct.cfg");

    // Strict PR-2 (D112): no leader-send-before-persist production switch exists; `SendBeforeSync` is strictly
    // a negative mutant (FALSE in `correct.cfg` and every witness, TRUE only in `SendBeforeSync.cfg`).
    assert!(
        !spec.contains("LeaderSendBeforePersist"),
        "PR-2 forbids any LeaderSendBeforePersist mode switch"
    );
    assert!(
        correct.contains("SendBeforeSync = FALSE"),
        "correct.cfg must keep SendBeforeSync = FALSE"
    );
    let send_cfg = fs::read_to_string(root.join("models/replica/SendBeforeSync.cfg"))
        .expect("SendBeforeSync.cfg");
    assert!(
        send_cfg.contains("SendBeforeSync = TRUE")
            && send_cfg.contains("\\* expect: violates NoSendBeforePersist"),
        "SendBeforeSync.cfg must be a negative mutant violating NoSendBeforePersist"
    );

    // Every committed replica schedule exists, is version 2 for ThreeVoter.tla, and names its mutant's invariant.
    for &(name, expect) in &REPLICA_MATRIX {
        if !REPLICA_REQUIRED_SCHEDULES.contains(&name) {
            continue;
        }
        let inv = expect
            .strip_prefix("violates ")
            .expect("required schedule must be a mutant");
        let path = root.join(format!("models/schedules/replica/{name}.json"));
        let text = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("missing required schedule {}: {e}", path.display()));
        assert!(text.contains("\"version\": 2"), "{name}: {text}");
        assert!(
            text.contains("\"model\": \"models/replica/ThreeVoter.tla\""),
            "{name}: {text}"
        );
        assert!(text.contains(&format!("\"name\": \"{name}\"")), "{name}");
        assert!(text.contains(&format!("\"config\": \"{name}\"")), "{name}");
        assert!(text.contains(&format!("\"violates\": \"{inv}\"")), "{name}");
        assert!(
            text.contains("\"ev\": \"tick\""),
            "{name} starts elections via tick"
        );
        assert!(
            !text.contains('\r'),
            "{} must use LF line endings",
            path.display()
        );
    }

    // Check that every cited I-rmodel-2 invariant is in `correct.cfg` and every cited Unreachable_* witness has a cfg.
    let lines: Vec<&str> = spec.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        if let Some(ids) = line.trim().strip_prefix("\\* obligation:")
            && let Some(def) = lines.get(i + 1)
            && let Some((name, _)) = def.split_once("==")
        {
            let name = name.trim();
            if ids.contains("I-rmodel-2") {
                assert!(
                    correct.lines().any(|l| l.trim() == name),
                    "correct.cfg must check cited invariant {name}"
                );
            }
            if name.starts_with("Unreachable_") {
                assert!(
                    REPLICA_MATRIX
                        .iter()
                        .any(|(_, exp)| exp == &format!("reaches {name}")),
                    "cited witness {name} must be in REPLICA_MATRIX"
                );
            }
        }
    }
}

#[test]
fn snapshot_matrix_refuses_missing_extra_reexpecting_or_shrunk_correct_config() {
    let f = Fixture::new("snap-matrix");
    f.export_required_schedules();

    // Missing mutant is refused.
    let mut_path = f.dir.join("models/replica/snapshot/InstallInPlace.cfg");
    let mut_orig = fs::read_to_string(&mut_path).expect("InstallInPlace.cfg");
    fs::remove_file(&mut_path).expect("remove");
    let (ok, text) = f.run(&["check", "--model", "snapshot"]);
    assert!(!ok, "missing snapshot mutant must fail");
    assert!(
        text.contains(
            "required configuration models/replica/snapshot/InstallInPlace.cfg is missing"
        ),
        "{text}"
    );
    fs::write(&mut_path, &mut_orig).expect("restore");

    // Missing witness is refused.
    let wit_path = f
        .dir
        .join("models/replica/snapshot/reach_install_after_cut.cfg");
    let wit_orig = fs::read_to_string(&wit_path).expect("witness");
    fs::remove_file(&wit_path).expect("remove");
    let (ok, text) = f.run(&["check", "--model", "snapshot"]);
    assert!(!ok, "missing snapshot witness must fail");
    assert!(text.contains("is missing"), "{text}");
    fs::write(&wit_path, &wit_orig).expect("restore");

    // Extra unpinned configuration is refused.
    let extra_path = f.dir.join("models/replica/snapshot/ExtraMutant.cfg");
    fs::write(&extra_path, &mut_orig).expect("extra");
    let (ok, text) = f.run(&["check", "--model", "snapshot"]);
    assert!(!ok, "extra snapshot config must fail");
    assert!(text.contains("is not in the matrix"), "{text}");
    fs::remove_file(&extra_path).expect("remove");

    // Re-expecting a mutant is refused.
    fs::write(
        &mut_path,
        mut_orig.replace("violates InstallIsAllOrNothing", "violates NoAmnesiaVoter"),
    )
    .expect("edit");
    let (ok, text) = f.run(&["check", "--model", "snapshot"]);
    assert!(!ok, "changed snapshot expectation must fail");
    assert!(
        text.contains("must expect") || text.contains("only the invariant"),
        "{text}"
    );
    fs::write(&mut_path, &mut_orig).expect("restore");

    // Forbidden directive and shrunk bounds or dropped invariant on `correct.cfg` are refused.
    let correct_path = f.dir.join("models/replica/snapshot/correct.cfg");
    let correct_orig = fs::read_to_string(&correct_path).expect("correct.cfg");
    for (label, mutated, needle) in [
        (
            "forbidden constraint",
            format!("{correct_orig}CONSTRAINT Quiescent\n"),
            "is not allowed",
        ),
        (
            "identical GroupId and ForeignGroup",
            correct_orig.replace("ForeignGroup = g2", "ForeignGroup = g1"),
            "two distinct groups",
        ),
        (
            "shrunk MaxIdx",
            correct_orig.replace("MaxIdx = 2", "MaxIdx = 1"),
            "MaxIdx must be at least",
        ),
        (
            "shrunk MaxTerms",
            correct_orig.replace("MaxTerms = 2", "MaxTerms = 1"),
            "MaxTerms must be at least",
        ),
        (
            "shrunk NumChunks",
            correct_orig.replace("NumChunks = 2", "NumChunks = 1"),
            "NumChunks must be at least",
        ),
        (
            "shrunk MaxTransfers",
            correct_orig.replace("MaxTransfers = 2", "MaxTransfers = 1"),
            "MaxTransfers must be at least",
        ),
        (
            "shrunk MaxCrashes",
            correct_orig.replace("MaxCrashes = 1", "MaxCrashes = 0"),
            "MaxCrashes must be at least",
        ),
        (
            "shrunk MaxWipes",
            correct_orig.replace("MaxWipes = 1", "MaxWipes = 0"),
            "MaxWipes must be at least",
        ),
        (
            "shrunk MaxFaults",
            correct_orig.replace("MaxFaults = 2", "MaxFaults = 1"),
            "MaxFaults must be at least",
        ),
        (
            "dropped invariant",
            correct_orig.replace("    NoAmnesiaVoter\n", ""),
            "must check invariant NoAmnesiaVoter",
        ),
    ] {
        assert_ne!(mutated, correct_orig, "{label}: mutation did not apply");
        fs::write(&correct_path, &mutated).expect("write mutated correct");
        let (ok, text) = f.run(&["check", "--model", "snapshot"]);
        assert!(!ok, "{label} must fail");
        assert!(
            text.contains(needle),
            "{label}: expected `{needle}`, got {text}"
        );
    }
    fs::write(&correct_path, &correct_orig).expect("restore correct");

    // Exhaustive `correct` searching fewer than the minimum distinct states floor is refused.
    f.set_tlc(
        "snapshot",
        "correct",
        "Model checking completed. No error has been found.\n500 states generated, 200 distinct states found, 0 states left on queue.\nThe depth of the complete state graph search is 5.\n",
        0,
    );
    let (ok, text) = f.run(&["check", "--model", "snapshot", "--only", "snapshot/correct"]);
    assert!(!ok, "below minimum distinct states must fail");
    assert!(text.contains("fewer than"), "{text}");
}

#[test]
fn snapshot_schedule_vocabulary_accepts_all_exogenous_events_and_rejects_invalid_ones() {
    let f = Fixture::new("snap-vocab");
    let full_sched = "<<\
        [ev |-> \"commit_entry\", idx |-> 1, term |-> 1],\
        [ev |-> \"leader_cut\", cut |-> 1, retain_tail |-> FALSE],\
        [ev |-> \"leader_term\", term |-> 2],\
        [ev |-> \"deliver_chunk\", chunk |-> 1, cut |-> 1, group |-> g1, id |-> 1, term |-> 1],\
        [ev |-> \"drop_chunk\", chunk |-> 2, id |-> 1],\
        [ev |-> \"duplicate_chunk\", chunk |-> 1, id |-> 1],\
        [ev |-> \"inject_stale\", kind |-> \"foreign_group\"],\
        [ev |-> \"deliver_append\", idx |-> 2, term |-> 2],\
        [ev |-> \"deliver_ack\", cut |-> 1, id |-> 1, inc |-> 1],\
        [ev |-> \"stage_files_sync\", gen |-> 1, ok |-> TRUE],\
        [ev |-> \"stage_dirs_sync\", gen |-> 1, ok |-> TRUE],\
        [ev |-> \"root_dir_sync\", gen |-> 1, ok |-> TRUE],\
        [ev |-> \"crash\", node |-> \"follower\", survive |-> {[sector |-> [file |-> \"current\", n |-> 1], kept |-> \"synced\"], [sector |-> [file |-> \"staged\", n |-> 1], kept |-> \"unsynced\"], [sector |-> [file |-> \"live_gen\", n |-> 0], kept |-> \"unsynced\"]}],\
        [ev |-> \"restart\", node |-> \"follower\"],\
        [ev |-> \"wipe_disk\", node |-> \"follower\"],\
        [ev |-> \"rejoin\", inc |-> 2, node |-> \"follower\"]>>";
    let trace = format!(
        "Error: Invariant InstallIsAllOrNothing is violated.\nError: The behavior up to this point is:\nState 1: <Initial predicate>\n/\\ sched = <<>>\nState 2: <Step>\n/\\ sched = {full_sched}\n20 states generated, 10 distinct states found, 2 states left on queue.\n"
    );
    f.write("target/models/snapshot/InstallInPlace.out.txt", &trace);
    let out_path = f.dir.join("out.json");
    let (ok, text) = f.run(&[
        "export",
        "snapshot/InstallInPlace",
        "--out",
        out_path.to_str().expect("utf8 path"),
    ]);
    assert!(ok, "export of all 16 snapshot events failed: {text}");
    let json = fs::read_to_string(&out_path).expect("exported json");
    assert!(json.contains("\"version\": 2"), "{json}");
    assert!(
        json.contains("\"model\": \"models/replica/SnapshotInstall.tla\""),
        "{json}"
    );
    assert!(
        json.contains("\"violates\": \"InstallIsAllOrNothing\""),
        "{json}"
    );
    for ev in [
        "commit_entry",
        "leader_cut",
        "leader_term",
        "deliver_chunk",
        "drop_chunk",
        "duplicate_chunk",
        "inject_stale",
        "deliver_append",
        "deliver_ack",
        "stage_files_sync",
        "stage_dirs_sync",
        "root_dir_sync",
        "crash",
        "restart",
        "wipe_disk",
        "rejoin",
    ] {
        assert!(
            json.contains(&format!("\"ev\": \"{ev}\"")),
            "missing exported snapshot event {ev}: {json}"
        );
    }

    for (label, bad_sched) in [
        (
            "internal event select_root",
            "<<[ev |-> \"select_root\", gen |-> 1]>>",
        ),
        (
            "missing field on leader_cut",
            "<<[ev |-> \"leader_cut\", cut |-> 1]>>",
        ),
        (
            "extra field on restart",
            "<<[ev |-> \"restart\", node |-> \"follower\", gen |-> 1]>>",
        ),
        (
            "malformed bool on leader_cut",
            "<<[ev |-> \"leader_cut\", cut |-> 1, retain_tail |-> 1]>>",
        ),
        (
            "unknown inject_stale kind",
            "<<[ev |-> \"inject_stale\", kind |-> \"bogus\"]>>",
        ),
        (
            "bad survivor kept on crash",
            "<<[ev |-> \"crash\", node |-> \"follower\", survive |-> {[sector |-> [file |-> \"current\", n |-> 1], kept |-> \"maybe\"]}]>>",
        ),
        (
            "bad survivor file on crash",
            "<<[ev |-> \"crash\", node |-> \"follower\", survive |-> {[sector |-> [file |-> \"wal\", n |-> 1], kept |-> \"synced\"]}]>>",
        ),
        ("empty schedule", "<<>>"),
    ] {
        let bad_trace = format!(
            "Error: Invariant InstallIsAllOrNothing is violated.\nError: The behavior up to this point is:\nState 1: <Initial predicate>\n/\\ sched = <<>>\nState 2: <Step>\n/\\ sched = {bad_sched}\n10 states generated, 5 distinct states found, 1 states left on queue.\n"
        );
        f.write("target/models/snapshot/InstallInPlace.out.txt", &bad_trace);
        let (ok, text) = f.run(&[
            "export",
            "snapshot/InstallInPlace",
            "--out",
            out_path.to_str().expect("utf8 path"),
        ]);
        assert!(!ok, "{label} must be refused, got: {text}");
    }
}

#[test]
fn committed_snapshot_schedules_and_cited_obligations_are_valid() {
    let root = repo();
    let spec = fs::read_to_string(root.join("models/replica/SnapshotInstall.tla"))
        .expect("SnapshotInstall.tla");
    let correct = fs::read_to_string(root.join("models/replica/snapshot/correct.cfg"))
        .expect("snapshot correct.cfg");

    for &(name, expect) in &SNAPSHOT_MATRIX {
        if !SNAPSHOT_REQUIRED_SCHEDULES.contains(&name) {
            continue;
        }
        let inv = expect
            .strip_prefix("violates ")
            .expect("required snapshot schedule must be a mutant");
        let path = root.join(format!("models/schedules/snapshot/{name}.json"));
        let text = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("missing required schedule {}: {e}", path.display()));
        assert!(text.contains("\"version\": 2"), "{name}: {text}");
        assert!(
            text.contains("\"model\": \"models/replica/SnapshotInstall.tla\""),
            "{name}: {text}"
        );
        assert!(text.contains(&format!("\"name\": \"{name}\"")), "{name}");
        assert!(text.contains(&format!("\"config\": \"{name}\"")), "{name}");
        assert!(text.contains(&format!("\"violates\": \"{inv}\"")), "{name}");
        assert!(
            !text.contains('\r'),
            "{} must use LF line endings",
            path.display()
        );
    }

    let lines: Vec<&str> = spec.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        if let Some(ids) = line.trim().strip_prefix("\\* obligation:")
            && let Some(def) = lines.get(i + 1)
            && let Some((name, _)) = def.split_once("==")
        {
            let name = name.trim();
            if ids.contains("I-rmodel-4") {
                assert!(
                    correct.lines().any(|l| l.trim() == name),
                    "snapshot correct.cfg must check cited invariant {name}"
                );
            }
            if name.starts_with("Unreachable_") {
                assert!(
                    SNAPSHOT_MATRIX
                        .iter()
                        .any(|(_, exp)| exp == &format!("reaches {name}")),
                    "cited snapshot witness {name} must be in SNAPSHOT_MATRIX"
                );
            }
        }
    }
}

#[test]
fn membership_matrix_refuses_missing_extra_reexpecting_or_shrunk_correct_config() {
    let f = Fixture::new("mem-matrix");
    f.export_required_schedules();

    // Missing mutant is refused.
    let mut_path = f
        .dir
        .join("models/replica/membership/SkipJointForTwoChanges.cfg");
    let mut_orig = fs::read_to_string(&mut_path).expect("SkipJointForTwoChanges.cfg");
    fs::remove_file(&mut_path).expect("remove");
    let (ok, text) = f.run(&["check", "--model", "membership"]);
    assert!(!ok, "missing membership mutant must fail");
    assert!(
        text.contains(
            "required configuration models/replica/membership/SkipJointForTwoChanges.cfg is missing"
        ),
        "{text}"
    );
    fs::write(&mut_path, &mut_orig).expect("restore");

    // Missing witness is refused.
    let wit_path = f
        .dir
        .join("models/replica/membership/reach_orphan_joint_left.cfg");
    let wit_orig = fs::read_to_string(&wit_path).expect("witness");
    fs::remove_file(&wit_path).expect("remove");
    let (ok, text) = f.run(&["check", "--model", "membership"]);
    assert!(!ok, "missing membership witness must fail");
    assert!(text.contains("is missing"), "{text}");
    fs::write(&wit_path, &wit_orig).expect("restore");

    // Extra unpinned configuration is refused.
    let extra_path = f.dir.join("models/replica/membership/ExtraMutant.cfg");
    fs::write(&extra_path, &mut_orig).expect("extra");
    let (ok, text) = f.run(&["check", "--model", "membership"]);
    assert!(!ok, "extra membership config must fail");
    assert!(text.contains("is not in the matrix"), "{text}");
    fs::remove_file(&extra_path).expect("remove");

    // Re-expecting a mutant is refused.
    fs::write(
        &mut_path,
        mut_orig.replace("violates JointQuorumOverlap", "violates NoAmnesiaVoter"),
    )
    .expect("edit");
    let (ok, text) = f.run(&["check", "--model", "membership"]);
    assert!(!ok, "changed membership expectation must fail");
    assert!(
        text.contains("must expect") || text.contains("only the invariant"),
        "{text}"
    );
    fs::write(&mut_path, &mut_orig).expect("restore");

    // Forbidden directive and shrunk bounds or dropped invariant on `correct.cfg` are refused.
    let correct_path = f.dir.join("models/replica/membership/correct.cfg");
    let correct_orig = fs::read_to_string(&correct_path).expect("correct.cfg");
    for (label, mutated, needle) in [
        (
            "forbidden constraint",
            format!("{correct_orig}CONSTRAINT Quiescent\n"),
            "is not allowed",
        ),
        (
            "three nodes",
            correct_orig.replace("Nodes = {n1, n2, n3, n4}", "Nodes = {n1, n2, n3}"),
            "Nodes must name at least 4 nodes",
        ),
        (
            "identical slots",
            correct_orig.replace("OtherSlot = s1", "OtherSlot = s0"),
            "two distinct slots",
        ),
        (
            "identical keys",
            correct_orig.replace("Key2 = k2", "Key2 = k1"),
            "two distinct keys",
        ),
        (
            "shrunk MaxTerms",
            correct_orig.replace("MaxTerms = 2", "MaxTerms = 1"),
            "MaxTerms must be at least",
        ),
        (
            "shrunk MaxLog",
            correct_orig.replace("MaxLog = 3", "MaxLog = 2"),
            "MaxLog must be at least",
        ),
        (
            "shrunk MaxChanges",
            correct_orig.replace("MaxChanges = 1", "MaxChanges = 0"),
            "MaxChanges must be at least",
        ),
        (
            "shrunk MaxWipes",
            correct_orig.replace("MaxWipes = 1", "MaxWipes = 0"),
            "MaxWipes must be at least",
        ),
        (
            "shrunk MaxFaults",
            correct_orig.replace("MaxFaults = 2", "MaxFaults = 1"),
            "MaxFaults must be at least",
        ),
        (
            "dropped invariant",
            correct_orig.replace("    OrphanJointIsLeft\n", ""),
            "must check invariant OrphanJointIsLeft",
        ),
    ] {
        assert_ne!(mutated, correct_orig, "{label}: mutation did not apply");
        fs::write(&correct_path, &mutated).expect("write mutated correct");
        let (ok, text) = f.run(&["check", "--model", "membership"]);
        assert!(!ok, "{label} must fail");
        assert!(
            text.contains(needle),
            "{label}: expected `{needle}`, got {text}"
        );
    }
    fs::write(&correct_path, &correct_orig).expect("restore correct");

    // Exhaustive `correct` searching fewer than the minimum distinct states floor is refused.
    f.set_tlc(
        "membership",
        "correct",
        "Model checking completed. No error has been found.\n500 states generated, 200 distinct states found, 0 states left on queue.\nThe depth of the complete state graph search is 5.\n",
        0,
    );
    let (ok, text) = f.run(&[
        "check",
        "--model",
        "membership",
        "--only",
        "membership/correct",
    ]);
    assert!(!ok, "below minimum distinct states must fail");
    assert!(text.contains("fewer than"), "{text}");
}

#[test]
fn membership_schedule_vocabulary_accepts_all_exogenous_events_and_rejects_invalid_ones() {
    let f = Fixture::new("mem-vocab");
    let full_sched = "<<\
        [ev |-> \"add_learner\", inc |-> 1, node |-> n4, raft_id |-> 4, replace |-> 3],\
        [ev |-> \"handshake\", format |-> \"v1\", raft_id |-> 4],\
        [ev |-> \"install_snapshot\", cut |-> 0, raft_id |-> 4],\
        [ev |-> \"propose_data\", term |-> 1],\
        [ev |-> \"replicate\", idx |-> 1, raft_id |-> 2],\
        [ev |-> \"propose_joint\", new_id |-> 4, old_id |-> 3],\
        [ev |-> \"propose_remove\", old_id |-> 3],\
        [ev |-> \"propose_leave\", term |-> 1],\
        [ev |-> \"step_down\", leader |-> 1, term |-> 1],\
        [ev |-> \"elect\", leader |-> 2, term |-> 2],\
        [ev |-> \"wipe_voter\", raft_id |-> 3],\
        [ev |-> \"lag_voter\", raft_id |-> 2],\
        [ev |-> \"bad_format\", raft_id |-> 3],\
        [ev |-> \"local_layout\", node |-> n2, rev |-> 2]>>";
    let trace = format!(
        "Error: Invariant JointQuorumOverlap is violated.\nError: The behavior up to this point is:\nState 1: <Initial predicate>\n/\\ sched = <<>>\nState 2: <Step>\n/\\ sched = {full_sched}\n20 states generated, 10 distinct states found, 2 states left on queue.\n"
    );
    f.write(
        "target/models/membership/SkipJointForTwoChanges.out.txt",
        &trace,
    );
    let out_path = f.dir.join("out.json");
    let (ok, text) = f.run(&[
        "export",
        "membership/SkipJointForTwoChanges",
        "--out",
        out_path.to_str().expect("utf8 path"),
    ]);
    assert!(ok, "export of all 14 membership events failed: {text}");
    let json = fs::read_to_string(&out_path).expect("exported json");
    assert!(json.contains("\"version\": 2"), "{json}");
    assert!(
        json.contains("\"model\": \"models/replica/Membership.tla\""),
        "{json}"
    );
    assert!(
        json.contains("\"violates\": \"JointQuorumOverlap\""),
        "{json}"
    );
    for ev in [
        "add_learner",
        "bad_format",
        "elect",
        "handshake",
        "install_snapshot",
        "lag_voter",
        "local_layout",
        "propose_data",
        "propose_joint",
        "propose_leave",
        "propose_remove",
        "replicate",
        "step_down",
        "wipe_voter",
    ] {
        assert!(
            json.contains(&format!("\"ev\": \"{ev}\"")),
            "missing exported membership event {ev}: {json}"
        );
    }

    for (label, bad_sched) in [
        (
            "internal event commit_log",
            "<<[ev |-> \"commit_log\", idx |-> 1]>>",
        ),
        (
            "missing field on add_learner",
            "<<[ev |-> \"add_learner\", inc |-> 1, node |-> n4, raft_id |-> 4]>>",
        ),
        (
            "extra field on wipe_voter",
            "<<[ev |-> \"wipe_voter\", raft_id |-> 3, node |-> n3]>>",
        ),
        (
            "unknown format on handshake",
            "<<[ev |-> \"handshake\", format |-> \"v99\", raft_id |-> 4]>>",
        ),
        (
            "non-numeric term on elect",
            "<<[ev |-> \"elect\", leader |-> 2, term |-> \"two\"]>>",
        ),
        ("empty schedule", "<<>>"),
    ] {
        let bad_trace = format!(
            "Error: Invariant JointQuorumOverlap is violated.\nError: The behavior up to this point is:\nState 1: <Initial predicate>\n/\\ sched = <<>>\nState 2: <Step>\n/\\ sched = {bad_sched}\n10 states generated, 5 distinct states found, 1 states left on queue.\n"
        );
        f.write(
            "target/models/membership/SkipJointForTwoChanges.out.txt",
            &bad_trace,
        );
        let (ok, text) = f.run(&[
            "export",
            "membership/SkipJointForTwoChanges",
            "--out",
            out_path.to_str().expect("utf8 path"),
        ]);
        assert!(!ok, "{label} must be refused, got: {text}");
    }
}

#[test]
fn committed_membership_schedules_and_cited_obligations_are_valid() {
    let root = repo();
    let spec =
        fs::read_to_string(root.join("models/replica/Membership.tla")).expect("Membership.tla");
    let correct = fs::read_to_string(root.join("models/replica/membership/correct.cfg"))
        .expect("membership correct.cfg");

    for &(name, expect) in &MEMBERSHIP_MATRIX {
        if !MEMBERSHIP_REQUIRED_SCHEDULES.contains(&name) {
            continue;
        }
        let inv = expect
            .strip_prefix("violates ")
            .expect("required membership schedule must be a mutant");
        let path = root.join(format!("models/schedules/membership/{name}.json"));
        let text = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("missing required schedule {}: {e}", path.display()));
        assert!(text.contains("\"version\": 2"), "{name}: {text}");
        assert!(
            text.contains("\"model\": \"models/replica/Membership.tla\""),
            "{name}: {text}"
        );
        assert!(text.contains(&format!("\"name\": \"{name}\"")), "{name}");
        assert!(text.contains(&format!("\"config\": \"{name}\"")), "{name}");
        assert!(text.contains(&format!("\"violates\": \"{inv}\"")), "{name}");
        assert!(
            !text.contains('\r'),
            "{} must use LF line endings",
            path.display()
        );
    }

    let lines: Vec<&str> = spec.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        if let Some(ids) = line.trim().strip_prefix("\\* obligation:")
            && let Some(def) = lines.get(i + 1)
            && let Some((name, _)) = def.split_once("==")
        {
            let name = name.trim();
            if ids.contains("I-rmodel-6") {
                assert!(
                    correct.lines().any(|l| l.trim() == name),
                    "membership correct.cfg must check cited invariant {name}"
                );
            }
            if name.starts_with("Unreachable_") {
                assert!(
                    MEMBERSHIP_MATRIX
                        .iter()
                        .any(|(_, exp)| exp == &format!("reaches {name}")),
                    "cited membership witness {name} must be in MEMBERSHIP_MATRIX"
                );
            }
        }
    }
}

#[test]
fn composed_matrix_refuses_missing_extra_reexpecting_or_shrunk_correct_config() {
    let f = Fixture::new("comp-matrix");
    f.export_required_schedules();

    // Missing mutant is refused.
    let mut_path = f.dir.join("models/composed/EvidenceFromAppliedState.cfg");
    let mut_orig = fs::read_to_string(&mut_path).expect("EvidenceFromAppliedState.cfg");
    fs::remove_file(&mut_path).expect("remove");
    let (ok, text) = f.run(&["check", "--model", "composed"]);
    assert!(!ok, "missing composed mutant must fail");
    assert!(
        text.contains(
            "required configuration models/composed/EvidenceFromAppliedState.cfg is missing"
        ),
        "{text}"
    );
    fs::write(&mut_path, &mut_orig).expect("restore");

    // Missing witness is refused.
    let wit_path = f
        .dir
        .join("models/composed/reach_cancel_vs_unapplied_batch_wins.cfg");
    let wit_orig = fs::read_to_string(&wit_path).expect("witness");
    fs::remove_file(&wit_path).expect("remove");
    let (ok, text) = f.run(&["check", "--model", "composed"]);
    assert!(!ok, "missing composed witness must fail");
    assert!(text.contains("is missing"), "{text}");
    fs::write(&wit_path, &wit_orig).expect("restore");

    // Extra unpinned configuration is refused.
    let extra_path = f.dir.join("models/composed/ExtraMutant.cfg");
    fs::write(&extra_path, &mut_orig).expect("extra");
    let (ok, text) = f.run(&["check", "--model", "composed"]);
    assert!(!ok, "extra composed config must fail");
    assert!(text.contains("is not in the matrix"), "{text}");
    fs::remove_file(&extra_path).expect("remove");

    // Re-expecting a mutant is refused.
    fs::write(
        &mut_path,
        mut_orig.replace(
            "violates CancelVersusCommittedUnappliedResolvesOnce",
            "violates ChargeConservation",
        ),
    )
    .expect("edit");
    let (ok, text) = f.run(&["check", "--model", "composed"]);
    assert!(!ok, "changed composed expectation must fail");
    assert!(
        text.contains("must expect") || text.contains("only the invariant"),
        "{text}"
    );
    fs::write(&mut_path, &mut_orig).expect("restore");

    // Forbidden directive and shrunk bounds or dropped invariant on `correct.cfg` are refused.
    let correct_path = f.dir.join("models/composed/correct.cfg");
    let correct_orig = fs::read_to_string(&correct_path).expect("correct.cfg");
    for (label, mutated, needle) in [
        (
            "forbidden constraint",
            format!("{correct_orig}CONSTRAINT Quiescent\n"),
            "is not allowed",
        ),
        (
            "identical slots",
            correct_orig.replace("Slot2 = s1", "Slot2 = s0"),
            "two distinct slots",
        ),
        (
            "single reservation",
            correct_orig.replace("ResIds = {r1, r2}", "ResIds = {r1}"),
            "at least 2 reservations",
        ),
        (
            "shrunk QuotaCap",
            correct_orig.replace("QuotaCap = 1", "QuotaCap = 0"),
            "QuotaCap must be at least",
        ),
        (
            "shrunk MaxLog",
            correct_orig.replace("MaxLog = 2", "MaxLog = 1"),
            "MaxLog must be at least",
        ),
        (
            "shrunk MaxSagas",
            correct_orig.replace("MaxSagas = 1", "MaxSagas = 0"),
            "MaxSagas must be at least",
        ),
        (
            "shrunk MaxFaults",
            correct_orig.replace("MaxFaults = 1", "MaxFaults = 0"),
            "MaxFaults must be at least",
        ),
        (
            "dropped invariant",
            correct_orig.replace("    FenceBeforeEvidence\n", ""),
            "must check invariant FenceBeforeEvidence",
        ),
    ] {
        assert_ne!(mutated, correct_orig, "{label}: mutation did not apply");
        fs::write(&correct_path, &mutated).expect("write mutated correct");
        let (ok, text) = f.run(&["check", "--model", "composed"]);
        assert!(!ok, "{label} must fail");
        assert!(
            text.contains(needle),
            "{label}: expected `{needle}`, got {text}"
        );
    }
    fs::write(&correct_path, &correct_orig).expect("restore correct");

    // Exhaustive `correct` searching fewer than the minimum distinct states floor is refused.
    f.set_tlc(
        "composed",
        "correct",
        "Model checking completed. No error has been found.\n500 states generated, 200 distinct states found, 0 states left on queue.\nThe depth of the complete state graph search is 5.\n",
        0,
    );
    let (ok, text) = f.run(&["check", "--model", "composed", "--only", "composed/correct"]);
    assert!(!ok, "below minimum distinct states must fail");
    assert!(text.contains("fewer than"), "{text}");
}

#[test]
fn composed_schedule_vocabulary_accepts_all_exogenous_events_and_rejects_invalid_ones() {
    let f = Fixture::new("comp-vocab");
    let full_sched = "<<\
        [ev |-> \"reserve\", epoch |-> 1, res |-> r1, slot |-> s0],\
        [ev |-> \"propose_batch\", res |-> r1, slot |-> s0],\
        [ev |-> \"deliver_proposal\", res |-> r1, slot |-> s0],\
        [ev |-> \"start_cancel\", res |-> r1],\
        [ev |-> \"deliver_fence\", res |-> r1, slot |-> s0],\
        [ev |-> \"read_evidence\", res |-> r1, slot |-> s0, source |-> \"applied\"],\
        [ev |-> \"drop_call\", kind |-> \"proposal\", res |-> r1],\
        [ev |-> \"timeout\", res |-> r1],\
        [ev |-> \"router_crash\"],\
        [ev |-> \"router_restart\"],\
        [ev |-> \"slot_apply\", idx |-> 1, slot |-> s0],\
        [ev |-> \"slot_snapshot\", cut |-> 1, slot |-> s0],\
        [ev |-> \"deliver_effect\", idx |-> 1, res |-> r1, slot |-> s0],\
        [ev |-> \"begin_saga\", epoch |-> 1, kind |-> \"source_policy_change\"],\
        [ev |-> \"commit_barrier\", epoch |-> 1, slot |-> s0],\
        [ev |-> \"slot_down\", slot |-> s1],\
        [ev |-> \"slot_heal\", slot |-> s1],\
        [ev |-> \"join_start\", mode |-> \"snapshot\", slot |-> s0],\
        [ev |-> \"join_ready\", slot |-> s0]>>";
    let trace = format!(
        "Error: Invariant CancelVersusCommittedUnappliedResolvesOnce is violated.\nError: The behavior up to this point is:\nState 1: <Initial predicate>\n/\\ sched = <<>>\nState 2: <Step>\n/\\ sched = {full_sched}\n20 states generated, 10 distinct states found, 2 states left on queue.\n"
    );
    f.write(
        "target/models/composed/EvidenceFromAppliedState.out.txt",
        &trace,
    );
    let out_path = f.dir.join("out.json");
    let (ok, text) = f.run(&[
        "export",
        "composed/EvidenceFromAppliedState",
        "--out",
        out_path.to_str().expect("utf8 path"),
    ]);
    assert!(ok, "export of all 19 composed events failed: {text}");
    let json = fs::read_to_string(&out_path).expect("exported json");
    assert!(json.contains("\"version\": 2"), "{json}");
    assert!(
        json.contains("\"model\": \"models/composed/TwoSlotControl.tla\""),
        "{json}"
    );
    assert!(
        json.contains("\"violates\": \"CancelVersusCommittedUnappliedResolvesOnce\""),
        "{json}"
    );
    for ev in [
        "begin_saga",
        "commit_barrier",
        "deliver_effect",
        "deliver_fence",
        "deliver_proposal",
        "drop_call",
        "join_ready",
        "join_start",
        "propose_batch",
        "read_evidence",
        "reserve",
        "router_crash",
        "router_restart",
        "slot_apply",
        "slot_down",
        "slot_heal",
        "slot_snapshot",
        "start_cancel",
        "timeout",
    ] {
        assert!(
            json.contains(&format!("\"ev\": \"{ev}\"")),
            "missing exported composed event {ev}: {json}"
        );
    }

    for (label, bad_sched) in [
        (
            "internal event control_release",
            "<<[ev |-> \"control_release\", res |-> r1]>>",
        ),
        (
            "missing field on reserve",
            "<<[ev |-> \"reserve\", epoch |-> 1, res |-> r1]>>",
        ),
        (
            "extra field on timeout",
            "<<[ev |-> \"timeout\", res |-> r1, slot |-> s0]>>",
        ),
        (
            "unknown source on read_evidence",
            "<<[ev |-> \"read_evidence\", res |-> r1, slot |-> s0, source |-> \"bogus\"]>>",
        ),
        (
            "unknown kind on begin_saga",
            "<<[ev |-> \"begin_saga\", epoch |-> 1, kind |-> \"proposal\"]>>",
        ),
        (
            "unknown kind on drop_call",
            "<<[ev |-> \"drop_call\", kind |-> \"deletion\", res |-> r1]>>",
        ),
        (
            "unknown mode on join_start",
            "<<[ev |-> \"join_start\", mode |-> \"copy\", slot |-> s0]>>",
        ),
        ("empty schedule", "<<>>"),
    ] {
        let bad_trace = format!(
            "Error: Invariant CancelVersusCommittedUnappliedResolvesOnce is violated.\nError: The behavior up to this point is:\nState 1: <Initial predicate>\n/\\ sched = <<>>\nState 2: <Step>\n/\\ sched = {bad_sched}\n10 states generated, 5 distinct states found, 1 states left on queue.\n"
        );
        f.write(
            "target/models/composed/EvidenceFromAppliedState.out.txt",
            &bad_trace,
        );
        let (ok, text) = f.run(&[
            "export",
            "composed/EvidenceFromAppliedState",
            "--out",
            out_path.to_str().expect("utf8 path"),
        ]);
        assert!(!ok, "{label} must be refused, got: {text}");
    }
}

#[test]
fn committed_composed_schedules_and_cited_obligations_are_valid() {
    let root = repo();
    let spec = fs::read_to_string(root.join("models/composed/TwoSlotControl.tla"))
        .expect("TwoSlotControl.tla");
    let correct =
        fs::read_to_string(root.join("models/composed/correct.cfg")).expect("composed correct.cfg");

    for &(name, expect) in &COMPOSED_MATRIX {
        if !COMPOSED_REQUIRED_SCHEDULES.contains(&name) {
            continue;
        }
        let inv = expect
            .strip_prefix("violates ")
            .expect("required composed schedule must be a mutant");
        let path = root.join(format!("models/schedules/composed/{name}.json"));
        let text = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("missing required schedule {}: {e}", path.display()));
        assert!(text.contains("\"version\": 2"), "{name}: {text}");
        assert!(
            text.contains("\"model\": \"models/composed/TwoSlotControl.tla\""),
            "{name}: {text}"
        );
        assert!(text.contains(&format!("\"name\": \"{name}\"")), "{name}");
        assert!(text.contains(&format!("\"config\": \"{name}\"")), "{name}");
        assert!(text.contains(&format!("\"violates\": \"{inv}\"")), "{name}");
        assert!(
            !text.contains('\r'),
            "{} must use LF line endings",
            path.display()
        );
    }

    let lines: Vec<&str> = spec.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        if let Some(ids) = line.trim().strip_prefix("\\* obligation:")
            && let Some(def) = lines.get(i + 1)
            && let Some((name, _)) = def.split_once("==")
        {
            let name = name.trim();
            if ids.contains("I-rmodel-8") {
                assert!(
                    correct.lines().any(|l| l.trim() == name),
                    "composed correct.cfg must check cited invariant {name}"
                );
            }
            if name.starts_with("Unreachable_") {
                assert!(
                    COMPOSED_MATRIX
                        .iter()
                        .any(|(_, exp)| exp == &format!("reaches {name}")),
                    "cited composed witness {name} must be in COMPOSED_MATRIX"
                );
            }
        }
    }
}

#[test]
fn erasure_matrix_refuses_missing_extra_reexpecting_or_shrunk_correct_config() {
    let f = Fixture::new("erase-matrix");
    f.export_required_schedules();

    // Missing mutant is refused.
    let mut_path = f.dir.join("models/erasure/SwitchIgnoresSuffix.cfg");
    let mut_orig = fs::read_to_string(&mut_path).expect("SwitchIgnoresSuffix.cfg");
    fs::remove_file(&mut_path).expect("remove");
    let (ok, text) = f.run(&["check", "--model", "erasure"]);
    assert!(!ok, "missing erasure mutant must fail");
    assert!(
        text.contains("required configuration models/erasure/SwitchIgnoresSuffix.cfg is missing"),
        "{text}"
    );
    fs::write(&mut_path, &mut_orig).expect("restore");

    // Missing witness is refused.
    let wit_path = f
        .dir
        .join("models/erasure/reach_deferred_switch_then_complete.cfg");
    let wit_orig = fs::read_to_string(&wit_path).expect("witness");
    fs::remove_file(&wit_path).expect("remove");
    let (ok, text) = f.run(&["check", "--model", "erasure"]);
    assert!(!ok, "missing erasure witness must fail");
    assert!(text.contains("is missing"), "{text}");
    fs::write(&wit_path, &wit_orig).expect("restore");

    // Extra unpinned configuration is refused.
    let extra_path = f.dir.join("models/erasure/ExtraMutant.cfg");
    fs::write(&extra_path, &mut_orig).expect("extra");
    let (ok, text) = f.run(&["check", "--model", "erasure"]);
    assert!(!ok, "extra erasure config must fail");
    assert!(text.contains("is not in the matrix"), "{text}");
    fs::remove_file(&extra_path).expect("remove");

    // Re-expecting a mutant is refused.
    fs::write(
        &mut_path,
        mut_orig.replace(
            "violates SwitchOnlyWithProvenFreeSuffix",
            "violates LogicalDenyNeverWaits",
        ),
    )
    .expect("edit");
    let (ok, text) = f.run(&["check", "--model", "erasure"]);
    assert!(!ok, "changed erasure expectation must fail");
    assert!(
        text.contains("must expect") || text.contains("only the invariant"),
        "{text}"
    );
    fs::write(&mut_path, &mut_orig).expect("restore");

    // Forbidden directive, missing erasure mode, shrunk bounds or dropped invariant on `correct.cfg` are refused.
    let correct_path = f.dir.join("models/erasure/correct.cfg");
    let correct_orig = fs::read_to_string(&correct_path).expect("correct.cfg");
    for (label, mutated, needle) in [
        (
            "forbidden constraint",
            format!("{correct_orig}CONSTRAINT Quiescent\n"),
            "is not allowed",
        ),
        (
            "two voters",
            correct_orig.replace("Voters = {v1, v2, v3}", "Voters = {v1, v2}"),
            "Voters must name 3 voters",
        ),
        (
            "missing erasure mode",
            correct_orig.replace(
                "EraseModes = {retire_org, retire_project, historical_range}",
                "EraseModes = {retire_org, retire_project}",
            ),
            "EraseModes must include historical_range",
        ),
        (
            "shrunk MaxLog",
            correct_orig.replace("MaxLog = 3", "MaxLog = 2"),
            "MaxLog must be at least",
        ),
        (
            "shrunk MaxGens",
            correct_orig.replace("MaxGens = 2", "MaxGens = 1"),
            "MaxGens must be at least",
        ),
        (
            "shrunk MaxSnaps",
            correct_orig.replace("MaxSnaps = 1", "MaxSnaps = 0"),
            "MaxSnaps must be at least",
        ),
        (
            "shrunk MaxFaults",
            correct_orig.replace("MaxFaults = 1", "MaxFaults = 0"),
            "MaxFaults must be at least",
        ),
        (
            "dropped invariant",
            correct_orig.replace("    ControlScrubAfterInstall\n", ""),
            "must check invariant ControlScrubAfterInstall",
        ),
    ] {
        assert_ne!(mutated, correct_orig, "{label}: mutation did not apply");
        fs::write(&correct_path, &mutated).expect("write mutated correct");
        let (ok, text) = f.run(&["check", "--model", "erasure"]);
        assert!(!ok, "{label} must fail");
        assert!(
            text.contains(needle),
            "{label}: expected `{needle}`, got {text}"
        );
    }
    fs::write(&correct_path, &correct_orig).expect("restore correct");

    // Exhaustive `correct` searching fewer than the minimum distinct states floor is refused.
    f.set_tlc(
        "erasure",
        "correct",
        "Model checking completed. No error has been found.\n500 states generated, 200 distinct states found, 0 states left on queue.\nThe depth of the complete state graph search is 5.\n",
        0,
    );
    let (ok, text) = f.run(&["check", "--model", "erasure", "--only", "erasure/correct"]);
    assert!(!ok, "below minimum distinct states must fail");
    assert!(text.contains("fewer than"), "{text}");
}

#[test]
fn erasure_schedule_vocabulary_accepts_all_exogenous_events_and_rejects_invalid_ones() {
    let f = Fixture::new("erase-vocab");
    let full_sched = "<<\
        [ev |-> \"append_entry\", idx |-> 2, kind |-> \"deny_fence\", mode |-> retire_org],\
        [ev |-> \"append_entry\", idx |-> 3, kind |-> \"match_data\", mode |-> \"none\"],\
        [ev |-> \"replicate\", idx |-> 3, voter |-> v1],\
        [ev |-> \"apply\", idx |-> 2, voter |-> v1],\
        [ev |-> \"hold_erase\", voter |-> v1],\
        [ev |-> \"switch_gen\", cut |-> 2, gen |-> 1, voter |-> v1],\
        [ev |-> \"open_reader\", voter |-> v1],\
        [ev |-> \"close_reader\", voter |-> v1],\
        [ev |-> \"reclaim\", gen |-> 1, voter |-> v1],\
        [ev |-> \"voter_ack\", cut |-> 2, gen |-> 1, inc |-> 1, voter |-> v1],\
        [ev |-> \"build_snap\", cut |-> 1, deny_epoch |-> 0, id |-> 1, voter |-> v2],\
        [ev |-> \"refuse_snap\", id |-> 1, voter |-> v1],\
        [ev |-> \"stage_stale_snap\", id |-> 1, voter |-> v1],\
        [ev |-> \"discard_stale_snap\", voter |-> v1],\
        [ev |-> \"install_snap\", cut |-> 1, id |-> 1, voter |-> v1],\
        [ev |-> \"voter_down\", voter |-> v3],\
        [ev |-> \"voter_up\", voter |-> v3],\
        [ev |-> \"replace_disk\", new_inc |-> 2, old_inc |-> 1, voter |-> v3],\
        [ev |-> \"confirm_disk_gone\", inc |-> 1, voter |-> v3],\
        [ev |-> \"ctrl_install_snap\"],\
        [ev |-> \"ctrl_scrub_gen\", gen |-> 1],\
        [ev |-> \"issue_receipt\", read_point |-> 3]>>";
    let trace = format!(
        "Error: Invariant SwitchOnlyWithProvenFreeSuffix is violated.\nError: The behavior up to this point is:\nState 1: <Initial predicate>\n/\\ sched = <<>>\nState 2: <Step>\n/\\ sched = {full_sched}\n20 states generated, 10 distinct states found, 2 states left on queue.\n"
    );
    f.write("target/models/erasure/SwitchIgnoresSuffix.out.txt", &trace);
    let out_path = f.dir.join("out.json");
    let (ok, text) = f.run(&[
        "export",
        "erasure/SwitchIgnoresSuffix",
        "--out",
        out_path.to_str().expect("utf8 path"),
    ]);
    assert!(ok, "export of all 21 erasure events failed: {text}");
    let json = fs::read_to_string(&out_path).expect("exported json");
    assert!(json.contains("\"version\": 2"), "{json}");
    assert!(
        json.contains("\"model\": \"models/erasure/ErasureVoters.tla\""),
        "{json}"
    );
    assert!(
        json.contains("\"violates\": \"SwitchOnlyWithProvenFreeSuffix\""),
        "{json}"
    );
    for ev in [
        "append_entry",
        "apply",
        "build_snap",
        "close_reader",
        "confirm_disk_gone",
        "ctrl_install_snap",
        "ctrl_scrub_gen",
        "discard_stale_snap",
        "hold_erase",
        "install_snap",
        "issue_receipt",
        "open_reader",
        "reclaim",
        "refuse_snap",
        "replace_disk",
        "replicate",
        "stage_stale_snap",
        "switch_gen",
        "voter_ack",
        "voter_down",
        "voter_up",
    ] {
        assert!(
            json.contains(&format!("\"ev\": \"{ev}\"")),
            "missing exported erasure event {ev}: {json}"
        );
    }

    for (label, bad_sched) in [
        (
            "internal event revalidate_ack",
            "<<[ev |-> \"revalidate_ack\", voter |-> v1]>>",
        ),
        (
            "missing field on switch_gen",
            "<<[ev |-> \"switch_gen\", cut |-> 2, voter |-> v1]>>",
        ),
        (
            "extra field on ctrl_install_snap",
            "<<[ev |-> \"ctrl_install_snap\", gen |-> 1]>>",
        ),
        (
            "unknown kind on append_entry",
            "<<[ev |-> \"append_entry\", idx |-> 2, kind |-> \"entity_delete\", mode |-> \"none\"]>>",
        ),
        (
            "entity mode rejected on append_entry",
            "<<[ev |-> \"append_entry\", idx |-> 2, kind |-> \"deny_fence\", mode |-> \"entity\"]>>",
        ),
        ("empty schedule", "<<>>"),
    ] {
        let bad_trace = format!(
            "Error: Invariant SwitchOnlyWithProvenFreeSuffix is violated.\nError: The behavior up to this point is:\nState 1: <Initial predicate>\n/\\ sched = <<>>\nState 2: <Step>\n/\\ sched = {bad_sched}\n10 states generated, 5 distinct states found, 1 states left on queue.\n"
        );
        f.write(
            "target/models/erasure/SwitchIgnoresSuffix.out.txt",
            &bad_trace,
        );
        let (ok, text) = f.run(&[
            "export",
            "erasure/SwitchIgnoresSuffix",
            "--out",
            out_path.to_str().expect("utf8 path"),
        ]);
        assert!(!ok, "{label} must be refused, got: {text}");
    }
}

#[test]
fn committed_erasure_schedules_and_cited_obligations_are_valid() {
    let root = repo();
    let spec = fs::read_to_string(root.join("models/erasure/ErasureVoters.tla"))
        .expect("ErasureVoters.tla");
    let correct =
        fs::read_to_string(root.join("models/erasure/correct.cfg")).expect("erasure correct.cfg");

    for &(name, expect) in &ERASURE_MATRIX {
        if !ERASURE_REQUIRED_SCHEDULES.contains(&name) {
            continue;
        }
        let inv = expect
            .strip_prefix("violates ")
            .expect("required erasure schedule must be a mutant");
        let path = root.join(format!("models/schedules/erasure/{name}.json"));
        let text = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("missing required schedule {}: {e}", path.display()));
        assert!(text.contains("\"version\": 2"), "{name}: {text}");
        assert!(
            text.contains("\"model\": \"models/erasure/ErasureVoters.tla\""),
            "{name}: {text}"
        );
        assert!(text.contains(&format!("\"name\": \"{name}\"")), "{name}");
        assert!(text.contains(&format!("\"config\": \"{name}\"")), "{name}");
        assert!(text.contains(&format!("\"violates\": \"{inv}\"")), "{name}");
        assert!(
            !text.contains('\r'),
            "{} must use LF line endings",
            path.display()
        );
    }

    let lines: Vec<&str> = spec.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        if let Some(ids) = line.trim().strip_prefix("\\* obligation:")
            && let Some(def) = lines.get(i + 1)
            && let Some((name, _)) = def.split_once("==")
        {
            let name = name.trim();
            if ids.contains("I-rmodel-10") {
                assert!(
                    correct.lines().any(|l| l.trim() == name),
                    "erasure correct.cfg must check cited invariant {name}"
                );
            }
            if name.starts_with("Unreachable_") {
                assert!(
                    ERASURE_MATRIX
                        .iter()
                        .any(|(_, exp)| exp == &format!("reaches {name}")),
                    "cited erasure witness {name} must be in ERASURE_MATRIX"
                );
            }
        }
    }
}

#[test]
fn six_model_result_record_is_judged_by_obligations_runner_for_all_models() {
    use std::collections::{BTreeMap, BTreeSet};

    let f = Fixture::new("six-models-gate");
    f.export_required_schedules();

    // Build a self-contained obligation ledger in the fixture covering every TLA+ model citation across
    // all six models (`wal`, `replica`, `snapshot`, `membership`, `composed`, `erasure`), then run the
    // real `obligations run --phase 2` gate against the six-model `target/models/result.json`.
    f.write(
        "docs/spec.md",
        "# Spec\n## 1. Models\nModels verify replication and erasure.\n",
    );
    f.write(
        "docs/obligations/README.md",
        "# Obligations\n\nLanded tasks: 0.10, 2.3, 2.4, 2.5, 2.6, 2.7\nCurrent phase: 2\n\n| alias | path |\n|---|---|\n| `spec` | `docs/spec.md` |\n",
    );
    f.write(
        "docs/obligations/discrepancies.md",
        "| ID | observation | spec text | ruling | obligation | regression test |\n|---|---|---|---|---|---|\n",
    );
    f.write(
        "docs/obligations/suites.md",
        "| suite | evidence kind | owning crate | seeds |\n|---|---|---|---|\n\n| suite | test |\n|---|---|\n",
    );
    let hdr = "| ID | source | statement | evidence kind | owning task | tests |\n|---|---|---|---|---|---|\n";
    for (file, id) in [
        ("requirements", "R01-1"),
        ("design", "D6-1"),
        ("contracts", "C01-1"),
        ("protocol", "P-ingest-1"),
    ] {
        f.write(
            &format!("docs/obligations/{file}.md"),
            &format!("{hdr}| {id} | spec#§1 | stub | inventory | P5 | — |\n"),
        );
    }
    f.write(
        "docs/obligations/decisions.md",
        &format!("{hdr}| O1-1 | decision:D1 | stub | inventory | P5 | — |\n"),
    );

    let specs = [
        ("models/wal/WalApplyAck.tla", "0.10"),
        ("models/replica/ThreeVoter.tla", "2.3"),
        ("models/replica/SnapshotInstall.tla", "2.4"),
        ("models/replica/Membership.tla", "2.5"),
        ("models/composed/TwoSlotControl.tla", "2.6"),
        ("models/erasure/ErasureVoters.tla", "2.7"),
    ];
    let mut rows: BTreeMap<String, (&str, BTreeSet<String>)> = BTreeMap::new();
    for (rel, owner) in specs {
        let text = fs::read_to_string(f.dir.join(rel)).expect("read tla");
        let lines: Vec<&str> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            if let Some(ids) = line.trim().strip_prefix("\\* obligation:")
                && let Some(def) = lines.get(i + 1)
                && let Some((name, _)) = def.split_once("==")
            {
                let test_key = format!("{rel}::{}", name.trim());
                for id in ids.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    rows.entry(id.to_owned())
                        .or_insert_with(|| (owner, BTreeSet::new()))
                        .1
                        .insert(test_key.clone());
                }
            }
        }
    }
    let mut infra = hdr.to_owned();
    for (id, (owner, tests)) in &rows {
        let joined: Vec<&str> = tests.iter().map(String::as_str).collect();
        infra.push_str(&format!(
            "| {id} | spec#§1 | model row {id} | model | {owner} | {} |\n",
            joined.join(", ")
        ));
    }
    f.write("docs/obligations/infrastructure.md", &infra);

    // Produce complete six-model `target/models/result.json` bound to the fixture's current source digest.
    let (ok, text) = f.run(&["check", "--workers", "4"]);
    assert!(ok, "six-model check failed: {text}");

    let run_gate = || {
        let out = Command::new(env!("CARGO_BIN_EXE_xtask"))
            .args(["obligations", "run", "--phase", "2", "--root"])
            .arg(&f.dir)
            .env_remove("SP_BUILD_DIGEST")
            .output()
            .expect("run obligations gate");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.success(), combined)
    };

    let (ok, text) = run_gate();
    assert!(ok, "six-model obligations gate must pass: {text}");
    let gate_json =
        fs::read_to_string(f.dir.join("target/obligations-phase-2.json")).expect("gate json");
    for (rel, _) in specs {
        assert!(
            gate_json.contains(rel),
            "gate json missing model {rel}: {gate_json}"
        );
    }
    assert!(
        gate_json.contains("models/erasure/ErasureVoters.tla::AckedVoterHoldsNoMatchingByte"),
        "{gate_json}"
    );
    assert!(
        gate_json.contains(
            "models/erasure/ErasureVoters.tla::Unreachable_RetiredOfflineDiskHeldUntilConfirmed"
        ),
        "{gate_json}"
    );
    assert!(!gate_json.contains("\"result\": \"fail\""), "{gate_json}");
    assert!(
        !gate_json.contains("\"result\": \"not run\""),
        "{gate_json}"
    );

    // Tampering with an erasure output file invalidates the six-model evidence and fails the gate.
    let erase_out = f.dir.join("target/models/erasure/correct.out.txt");
    let orig_out = fs::read_to_string(&erase_out).expect("erasure correct out");
    fs::write(&erase_out, format!("{orig_out}\ntampered\n")).expect("tamper");
    let (ok, text) = run_gate();
    assert!(!ok, "tampered erasure output must fail the gate");
    assert!(
        text.contains("changed since the model run"),
        "expected tamper failure, got: {text}"
    );
    fs::write(&erase_out, &orig_out).expect("restore");

    // Partial `--model erasure` run marks `complete: false` and is refused by the gate.
    let (ok, text) = f.run(&["check", "--model", "erasure"]);
    assert!(ok, "partial erasure check failed: {text}");
    let (ok, text) = run_gate();
    assert!(!ok, "partial model result must be refused by the gate");
    assert!(
        text.contains("partial run"),
        "expected partial run refusal, got: {text}"
    );
}

#[test]
fn phase5_outbox_and_backup_models_validate_and_check_22_configs() {
    const OUTBOX_MATRIX: [(&str, &str); 11] = [
        ("correct", "pass"),
        ("complete_without_fence", "violates NoUnfencedCompletion"),
        (
            "drop_unknown_outcome",
            "violates UnknownStaysVisibleWithSameDeliveryId",
        ),
        (
            "duplicate_intent_on_retry",
            "violates IdempotentSubmitNoDuplicateIntent",
        ),
        ("reopen_terminal_delivery", "violates RetryBudgetBounded"),
        (
            "reach_deposed_worker_blocked",
            "reaches Unreachable_DeposedWorkerBlocked",
        ),
        (
            "reach_fenced_accepted",
            "reaches Unreachable_FencedAccepted",
        ),
        (
            "reach_idempotent_resubmit",
            "reaches Unreachable_IdempotentResubmit",
        ),
        (
            "reach_repeat_after_provider_accept",
            "reaches Unreachable_RepeatAfterProviderAccept",
        ),
        (
            "reach_retry_exhausted_terminal",
            "reaches Unreachable_RetryExhaustedTerminal",
        ),
        (
            "reach_unknown_outcome_visible",
            "reaches Unreachable_UnknownOutcomeVisible",
        ),
    ];
    const BACKUP_MATRIX: [(&str, &str); 11] = [
        ("correct", "pass"),
        (
            "activate_restored_session",
            "violates PreRestoreCredentialsInactiveAfterRestore",
        ),
        (
            "complete_delete_before_head_verify",
            "violates DeletionNeverCompleteWithoutVerifiedHead",
        ),
        (
            "double_charge_reservation",
            "violates ExactOneQuotaChargePerConsumedReservation",
        ),
        (
            "skip_head_check_on_restore",
            "violates NoReadBeforeAuthorityValidation",
        ),
        (
            "reach_backup_pins_post_cut_evidence",
            "reaches Unreachable_BackupPinsPostCutEvidence",
        ),
        (
            "reach_deletion_head_verified",
            "reaches Unreachable_DeletionHeadVerified",
        ),
        (
            "reach_restore_blocks_pre_restore_session",
            "reaches Unreachable_RestoreBlocksPreRestoreSession",
        ),
        (
            "reach_restore_bootstrap_reauth",
            "reaches Unreachable_RestoreBootstrapReauth",
        ),
        (
            "reach_restore_reconciles_post_cut_reservation",
            "reaches Unreachable_RestoreReconcilesPostCutReservation",
        ),
        (
            "reach_restore_rejects_rolled_back_head",
            "reaches Unreachable_RestoreRejectsRolledBackHead",
        ),
    ];
    const SIMPLE_TRACE: &str = "Error: The behavior up to this point is:\nState 1: <Initial predicate>\nState 2: <Step line 1>\n7 states generated, 4 distinct states found, 1 states left on queue.\n";

    let f = Fixture::new("phase5-models");
    copy_dir(
        &repo().join("models/workflow"),
        &f.dir.join("models/workflow"),
    );
    copy_dir(&repo().join("models/backup"), &f.dir.join("models/backup"));
    for (model_dir, matrix) in [
        ("workflow", OUTBOX_MATRIX.as_slice()),
        ("backup", BACKUP_MATRIX.as_slice()),
    ] {
        for &(name, expect) in matrix {
            let (out, code) = if expect == "pass" {
                (PASSED.to_owned(), 0)
            } else if let Some(inv) = expect.strip_prefix("violates ") {
                (
                    format!("Error: Invariant {inv} is violated.\n{SIMPLE_TRACE}"),
                    12,
                )
            } else if let Some(prop) = expect.strip_prefix("reaches ") {
                (
                    format!("Error: Action property {prop} is violated.\n{SIMPLE_TRACE}"),
                    13,
                )
            } else {
                panic!("unknown expectation: {expect}");
            };
            f.set_tlc(model_dir, name, &out, code);
        }
    }

    let _ = fs::remove_file(f.dir.join("tools/jdk/bin/java.d/calls"));
    let (ok, text) = f.run(&["check", "--model", "outbox,backup"]);
    assert!(ok, "--model outbox,backup failed: {text}");
    let calls = fs::read_to_string(f.dir.join("tools/jdk/bin/java.d/calls")).expect("calls");
    assert_eq!(calls.lines().count(), 22, "{calls}");

    let result = fs::read_to_string(f.dir.join("target/models/result.json")).expect("result.json");
    assert!(result.contains("\"id\": \"outbox\""), "{result}");
    assert!(result.contains("\"id\": \"backup\""), "{result}");

    // Shrinking any bound or dropping a pinned invariant in `outbox` `correct.cfg` must be refused.
    let outbox_cfg = f.dir.join("models/workflow/correct.cfg");
    let orig_outbox = fs::read_to_string(&outbox_cfg).expect("outbox correct");
    for (from, to, needle) in [
        (
            "Keys = {k1, k2}",
            "Keys = {k1}",
            "Keys must name at least 2 intent keys",
        ),
        (
            "Workers = {w1, w2}",
            "Workers = {w1}",
            "Workers must name at least 2 workers",
        ),
        ("MaxTerm = 3", "MaxTerm = 2", "MaxTerm must be at least 3"),
        (
            "MaxAttempts = 3",
            "MaxAttempts = 2",
            "MaxAttempts must be at least 3",
        ),
        (
            "MaxSubmits = 3",
            "MaxSubmits = 2",
            "MaxSubmits must be at least 3",
        ),
        (
            "MaxCrashes = 2",
            "MaxCrashes = 1",
            "MaxCrashes must be at least 2",
        ),
        (
            "    NoUnfencedCompletion\n",
            "",
            "`correct` must check invariant NoUnfencedCompletion",
        ),
    ] {
        fs::write(&outbox_cfg, orig_outbox.replace(from, to)).expect("mutate outbox");
        let (ok, text) = f.run(&["check", "--model", "outbox"]);
        assert!(
            !ok && text.contains(needle),
            "expected `{needle}`, got ok={ok}: {text}"
        );
        fs::write(&outbox_cfg, &orig_outbox).expect("restore");
    }

    // Shrinking any bound or dropping a pinned invariant in `backup` `correct.cfg` must be refused.
    let backup_cfg = f.dir.join("models/backup/correct.cfg");
    let orig_backup = fs::read_to_string(&backup_cfg).expect("backup correct");
    for (from, to, needle) in [
        (
            "Deletions = {d1, d2}",
            "Deletions = {d1}",
            "Deletions must name at least 2 deletions",
        ),
        (
            "Reservations = {r1, r2}",
            "Reservations = {r1}",
            "Reservations must name at least 2 reservations",
        ),
        (
            "Principals = {p1, p2}",
            "Principals = {p1}",
            "Principals must name at least 2 principals",
        ),
        ("MaxSeq = 3", "MaxSeq = 2", "MaxSeq must be at least 3"),
        (
            "    NoReadBeforeAuthorityValidation\n",
            "",
            "`correct` must check invariant NoReadBeforeAuthorityValidation",
        ),
    ] {
        fs::write(&backup_cfg, orig_backup.replace(from, to)).expect("mutate backup");
        let (ok, text) = f.run(&["check", "--model", "backup"]);
        assert!(
            !ok && text.contains(needle),
            "expected `{needle}`, got ok={ok}: {text}"
        );
        fs::write(&backup_cfg, &orig_backup).expect("restore");
    }

    // Exporting schedules for schedule-less Phase 5 models must fail clearly (not fall into ThreeVoter).
    for target in [
        "outbox/complete_without_fence",
        "backup/skip_head_check_on_restore",
    ] {
        let (ok, text) = f.run(&["export", target]);
        assert!(
            !ok && text.contains("does not export counterexample schedules"),
            "export {target} gave unexpected result ok={ok}: {text}"
        );
    }

    // Every `\* obligation:` citation in both Phase 5 models must match `correct.cfg` or its pinned `reach_*` matrix.
    for (spec_rel, correct_text, matrix) in [
        (
            "models/workflow/OutboxFencedClaim.tla",
            orig_outbox.as_str(),
            OUTBOX_MATRIX.as_slice(),
        ),
        (
            "models/backup/BackupRestoreAuthority.tla",
            orig_backup.as_str(),
            BACKUP_MATRIX.as_slice(),
        ),
    ] {
        let spec = fs::read_to_string(repo().join(spec_rel)).expect("read phase5 tla");
        let lines: Vec<&str> = spec.lines().collect();
        let mut cited = 0usize;
        for (i, line) in lines.iter().enumerate() {
            if line.trim().starts_with("\\* obligation:")
                && let Some(def) = lines.get(i + 1)
                && let Some((name, _)) = def.split_once("==")
            {
                let name = name.trim();
                cited += 1;
                if name.starts_with("Unreachable_") {
                    assert!(
                        matrix
                            .iter()
                            .any(|(_, exp)| exp == &format!("reaches {name}")),
                        "{spec_rel}: cited witness {name} not in pinned matrix"
                    );
                } else {
                    assert!(
                        correct_text.lines().any(|l| l.trim() == name),
                        "{spec_rel}: cited invariant {name} not checked in correct.cfg"
                    );
                }
            }
        }
        assert!(
            cited >= 6,
            "{spec_rel}: expected cited obligations, got {cited}"
        );
    }

    // Verify full 8-model `obligations run --phase 5` gate judges both Phase 5 models end-to-end.
    use std::collections::{BTreeMap, BTreeSet};
    f.export_required_schedules();
    f.write(
        "docs/spec.md",
        "# Spec\n## 1. Models\nModels verify replication, outbox fencing, and backup authority.\n",
    );
    f.write(
        "docs/obligations/README.md",
        "# Obligations\n\nLanded tasks: 0.10, 2.3, 2.4, 2.5, 2.6, 2.7, 5.1\nCurrent phase: 5\n\n| alias | path |\n|---|---|\n| `spec` | `docs/spec.md` |\n",
    );
    f.write(
        "docs/obligations/discrepancies.md",
        "| ID | observation | spec text | ruling | obligation | regression test |\n|---|---|---|---|---|---|\n",
    );
    f.write(
        "docs/obligations/suites.md",
        "| suite | evidence kind | owning crate | seeds |\n|---|---|---|---|\n\n| suite | test |\n|---|---|\n",
    );
    let hdr = "| ID | source | statement | evidence kind | owning task | tests |\n|---|---|---|---|---|---|\n";
    let mut decisions_table = format!("{hdr}| O1-1 | decision:D1 | stub | inventory | P8 | — |\n");
    for d in 2..=109 {
        decisions_table.push_str(&format!(
            "| O{d}-1 | decision:D{d} | stub | inventory | P8 | — |\n"
        ));
    }
    let mut tables: BTreeMap<&str, String> = BTreeMap::from([
        (
            "requirements",
            format!("{hdr}| R01-1 | spec#§1 | stub | inventory | P8 | — |\n"),
        ),
        (
            "design",
            format!("{hdr}| D6-1 | spec#§1 | stub | inventory | P8 | — |\n"),
        ),
        (
            "contracts",
            format!("{hdr}| C01-1 | spec#§1 | stub | inventory | P8 | — |\n"),
        ),
        (
            "protocol",
            format!("{hdr}| P-ingest-1 | spec#§1 | stub | inventory | P8 | — |\n"),
        ),
        ("decisions", decisions_table),
        ("infrastructure", hdr.to_owned()),
    ]);

    let all_specs = [
        ("models/wal/WalApplyAck.tla", "0.10"),
        ("models/replica/ThreeVoter.tla", "2.3"),
        ("models/replica/SnapshotInstall.tla", "2.4"),
        ("models/replica/Membership.tla", "2.5"),
        ("models/composed/TwoSlotControl.tla", "2.6"),
        ("models/erasure/ErasureVoters.tla", "2.7"),
        ("models/workflow/OutboxFencedClaim.tla", "5.1"),
        ("models/backup/BackupRestoreAuthority.tla", "5.1"),
    ];
    let mut rows: BTreeMap<String, (&str, BTreeSet<String>)> = BTreeMap::new();
    for (rel, owner) in all_specs {
        let text = fs::read_to_string(f.dir.join(rel)).expect("read tla");
        let lines: Vec<&str> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            if let Some(ids) = line.trim().strip_prefix("\\* obligation:")
                && let Some(def) = lines.get(i + 1)
                && let Some((name, _)) = def.split_once("==")
            {
                let test_key = format!("{rel}::{}", name.trim());
                for id in ids.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    rows.entry(id.to_owned())
                        .or_insert_with(|| (owner, BTreeSet::new()))
                        .1
                        .insert(test_key.clone());
                }
            }
        }
    }
    for (id, (owner, tests)) in &rows {
        let joined: Vec<&str> = tests.iter().map(String::as_str).collect();
        let (file, src) = if id.starts_with('C') {
            ("contracts", "spec#§1".to_owned())
        } else if id.starts_with('D') {
            ("design", "spec#§1".to_owned())
        } else if let Some(rest) = id.strip_prefix('O') {
            let num = rest.split('-').next().unwrap_or("1");
            ("decisions", format!("decision:D{num}"))
        } else if id.starts_with("P-") {
            ("protocol", "spec#§1".to_owned())
        } else if id.starts_with('R') {
            ("requirements", "spec#§1".to_owned())
        } else {
            ("infrastructure", "spec#§1".to_owned())
        };
        tables.get_mut(file).unwrap().push_str(&format!(
            "| {id} | {src} | model row {id} | model | {owner} | {} |\n",
            joined.join(", ")
        ));
    }
    for (file, body) in tables {
        f.write(&format!("docs/obligations/{file}.md"), &body);
    }

    let (ok, text) = f.run(&["check", "--workers", "4"]);
    assert!(ok, "eight-model check failed: {text}");

    let run_gate = || {
        let out = Command::new(env!("CARGO_BIN_EXE_xtask"))
            .args(["obligations", "run", "--phase", "5", "--root"])
            .arg(&f.dir)
            .env_remove("SP_BUILD_DIGEST")
            .output()
            .expect("run obligations gate");
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.success(), combined)
    };
    let (ok, text) = run_gate();
    assert!(ok, "eight-model phase 5 gate must pass: {text}");
    let gate_json =
        fs::read_to_string(f.dir.join("target/obligations-phase-5.json")).expect("gate json");
    assert!(
        gate_json.contains("models/workflow/OutboxFencedClaim.tla::NoUnfencedCompletion"),
        "{gate_json}"
    );
    assert!(
        gate_json.contains(
            "models/backup/BackupRestoreAuthority.tla::ExactOneQuotaChargePerConsumedReservation"
        ),
        "{gate_json}"
    );
    assert!(!gate_json.contains("\"result\": \"fail\""), "{gate_json}");
    assert!(
        !gate_json.contains("\"result\": \"not run\""),
        "{gate_json}"
    );

    // Tampering with an outbox output file must fail the phase 5 gate.
    let outbox_out = f.dir.join("target/models/outbox/correct.out.txt");
    let orig_out = fs::read_to_string(&outbox_out).expect("outbox out");
    fs::write(&outbox_out, format!("{orig_out}\ntampered\n")).expect("tamper");
    let (ok, text) = run_gate();
    assert!(
        !ok && text.contains("changed since the model run"),
        "expected tamper failure, got ok={ok}: {text}"
    );
    fs::write(&outbox_out, &orig_out).expect("restore");

    // Partial `--model outbox,backup` run must be refused by the phase 5 gate.
    let (ok, text) = f.run(&["check", "--model", "outbox,backup"]);
    assert!(ok, "partial outbox,backup check failed: {text}");
    let (ok, text) = run_gate();
    assert!(
        !ok && text.contains("partial run"),
        "expected partial run refusal, got ok={ok}: {text}"
    );
}
