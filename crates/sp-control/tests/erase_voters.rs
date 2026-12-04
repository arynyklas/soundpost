//! Production tests for control-domain erasure scrubbing, voter attestation re-validation,
//! retired-disk coverage, and read-point erasure receipts (`plan2` Task 2.21).
//!
//! Covers:
//! * `O41-1`: After a snapshot install in an erasure era, the control domain is rebuilt in a
//!   filtered generation scrubbed of erased scopes and reclaims superseded `wal-*`/`ctl-*` files
//!   so zero erased bytes remain on disk.
//! * `O74-1`: Erasure receipts state their explicit read point, re-validate every acknowledgement
//!   at issuance against the voter's current `(incarnation, generation, cut, install_counter)`, keep
//!   the receipt open when a voter's attestation is invalidated by an install or a removed/replaced
//!   voter's old disk is uncovered until `proven_gone`, and cover later notices in the next receipt.
//! * `O74-2` (production): Receipts use acknowledgements tied to `(op_id, coverage_epoch)`: proof
//!   of one operation never clears residue of a later one, a newer operation does not retroactively
//!   invalidate an earlier receipt, and any answering voter enforces the same checks.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use sp_control::command::{Body, Command, CommandScope, Precondition};
use sp_control::erase::{
    ControlErasureMode, ReceiptPendingReason, VoterDiskId, VoterLiveSnapshot,
    notices_after_receipt, validate_and_build_receipt,
};
use sp_control::retry::RetryConfig;
use sp_control::store::{ControlCutPolicy, ControlDomain, ControlDomainConfig, ControlIdentity};
use sp_durablefs::{CrashPoints, DurableDisk};
use sp_model::{Code, Id, Outcome};
use sp_sim::{CrashPolicy, Disk, DiskConfig, Seed, SimClock, SimDisk, Trace, Wall};
use sp_storage::erase_voter::VoterErasureAck;
use sp_storage::sim_suite::SharedDisk;

fn sim_disk(seed: u64) -> SharedDisk<SimDisk> {
    SharedDisk::new(SimDisk::new(
        DiskConfig::default(),
        Seed(seed),
        Trace::new(SimClock::new(Wall::from_nanos(1_000))),
    ))
}

fn id(tag: u8, n: u64) -> Id {
    let mut b = [0u8; 16];
    b[0] = tag;
    b[8..16].copy_from_slice(&n.to_be_bytes());
    Id::from_bytes(b).expect("nonzero id")
}

fn collect_sim_files(disk: &SharedDisk<SimDisk>, dir: &str) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_owned()];
    disk.with(|d| {
        while let Some(cur) = stack.pop() {
            let p = Path::new(&cur);
            for name in d.list(p).unwrap_or_default() {
                let full = format!("{cur}/{name}");
                let fp = Path::new(&full);
                if let Ok(f) = d.open(fp) {
                    let len = d.len(f).unwrap_or(0) as usize;
                    let mut buf = vec![0u8; len];
                    if len > 0 {
                        let _ = d.read_exact_at(f, 0, &mut buf);
                    }
                    d.close(f);
                    out.push((full, buf));
                }
            }
            for sub in d.list_other(p).unwrap_or_default() {
                stack.push(format!("{cur}/{sub}"));
            }
        }
    });
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn commit_ok(
    domain: &mut ControlDomain<SharedDisk<SimDisk>>,
    cmd: Command,
    now_ns: i64,
    term: u64,
) {
    let (out, _) = domain
        .commit_command(cmd, now_ns, term)
        .expect("commit_command");
    assert!(
        matches!(out, Outcome::Applied(_)),
        "expected Applied, got {out:?}"
    );
}

fn make_domain(
    disk: SharedDisk<SimDisk>,
    dir: &str,
    node: u64,
) -> ControlDomain<SharedDisk<SimDisk>> {
    let cfg = ControlDomainConfig {
        identity: ControlIdentity::new(id(0xCC, 1), node, 1, id(0xC0, 1)),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy::default(),
        segment_bytes: 4 * 1024 * 1024,
        initial_layout: None,
    };
    ControlDomain::create(disk, Path::new(dir), cfg).expect("create ControlDomain")
}

fn initial_three_voters() -> Vec<VoterDiskId> {
    vec![
        VoterDiskId {
            voter: 1,
            incarnation: 1,
        },
        VoterDiskId {
            voter: 2,
            incarnation: 1,
        },
        VoterDiskId {
            voter: 3,
            incarnation: 1,
        },
    ]
}

fn live_map(entries: &[(u64, u64, u64, u64, u64)]) -> BTreeMap<u64, VoterLiveSnapshot> {
    entries
        .iter()
        .map(
            |&(voter, incarnation, generation, applied, install_counter)| {
                (
                    voter,
                    VoterLiveSnapshot {
                        voter,
                        incarnation,
                        generation,
                        applied,
                        install_counter,
                        has_staged_stale_snapshot: false,
                        live_wal_has_match: false,
                        local_debt: false,
                    },
                )
            },
        )
        .collect()
}

// obligation: O41-1
#[test]
fn the_control_domain_scrubs_erased_scopes_after_an_install_in_an_erasure_era() {
    let org_dead = id(0x11, 1);
    let org_keep = id(0x22, 1);
    let dead_canary = b"CTL-SECRET-ERASED-ORG-CANARY-4141";
    let keep_canary = b"CTL-RETAINED-ORG-CANARY-2222";

    let mut sender = make_domain(sim_disk(4101), "ctl-sender", 1);

    // Populate sender with records belonging to BOTH `org_dead` and `org_keep`.
    commit_ok(
        &mut sender,
        Command {
            id: id(0x90, 1),
            issued_at_ns: 1_000,
            scope: CommandScope::OrgScoped { org: org_dead },
            precondition: Precondition::None,
            body: Body::PutBookRecord {
                org: org_dead,
                book_id: id(0xB1, 1),
                value: dead_canary.to_vec(),
            },
        },
        1_000,
        1,
    );
    commit_ok(
        &mut sender,
        Command {
            id: id(0x90, 2),
            issued_at_ns: 2_000,
            scope: CommandScope::OrgScoped { org: org_keep },
            precondition: Precondition::None,
            body: Body::PutBookRecord {
                org: org_keep,
                book_id: id(0xB2, 1),
                value: keep_canary.to_vec(),
            },
        },
        2_000,
        1,
    );
    // Begin an erasure operation for `org_dead`, placing the cluster into an erasure era!
    let op_id = id(0xE1, 1);
    commit_ok(
        &mut sender,
        Command {
            id: id(0x90, 3),
            issued_at_ns: 3_000,
            scope: CommandScope::OrgScoped { org: org_dead },
            precondition: Precondition::None,
            body: Body::BeginErasureOp {
                op_id,
                coverage_epoch: 1,
                group: id(0xD0, 1),
                mode: ControlErasureMode::RetireOrg { org: org_dead },
                deny_fence_index: 10,
                deny_epoch: 1,
                initial_voters: initial_three_voters(),
            },
        },
        3_000,
        1,
    );

    // Build a control snapshot while `org_dead` records are still in the pre-scrub state, then
    // install that snapshot on a follower `ControlDomain` in the erasure era.
    let snap = sender.build_snapshot(16 * 1024).expect("build snapshot");
    let follower_disk = sim_disk(4102);
    let mut follower = make_domain(follower_disk.clone(), "ctl-follower", 2);
    // Pre-populate follower's old WAL/DB with `org_dead` canary too so superseded files hold it!
    commit_ok(
        &mut follower,
        Command {
            id: id(0x91, 1),
            issued_at_ns: 1_500,
            scope: CommandScope::OrgScoped { org: org_dead },
            precondition: Precondition::None,
            body: Body::PutBookRecord {
                org: org_dead,
                book_id: id(0xB1, 9),
                value: dead_canary.to_vec(),
            },
        },
        1_500,
        1,
    );

    let gen_before_install = follower.current_generation();
    follower
        .install_snapshot(&snap)
        .expect("install snapshot in erasure era");
    assert!(
        follower.scrub_state().install_pending_scrub,
        "snapshot install in an erasure era must mark control scrub pending"
    );
    // Receipt issuance MUST stay blocked while control scrub is pending!
    let live = live_map(&[(1, 1, 2, 10, 0), (2, 1, 2, 10, 0), (3, 1, 2, 10, 0)]);
    assert_eq!(
        validate_and_build_receipt(
            follower.state(),
            op_id,
            1,
            10,
            follower.state().applied_index(),
            &live,
        ),
        Err(ReceiptPendingReason::ControlScrubPending)
    );

    // Rebuild the control domain into a filtered generation scrubbed of `org_dead` AND reclaim
    // all superseded `wal-*`/`ctl-*`/`gen-*`/`root-*` files on disk!
    let scrub_report = follower.scrub_erased_scopes().expect("scrub_erased_scopes");
    assert!(
        scrub_report.to_generation > gen_before_install,
        "scrub must advance control file generation"
    );
    assert!(
        scrub_report.records_scrubbed >= 1,
        "scrub must remove erased org's records: {scrub_report:?}"
    );
    assert!(
        !follower.scrub_state().install_pending_scrub,
        "scrub completion must clear install_pending_scrub"
    );
    assert_eq!(
        follower.scrub_state().scrubbed_generation,
        scrub_report.to_generation
    );

    // Kept org record MUST survive; dead org record MUST be gone from state.
    assert!(
        follower
            .state()
            .books()
            .get(org_dead, id(0xB1, 1))
            .is_none()
    );
    let kept = follower
        .state()
        .books()
        .get(org_keep, id(0xB2, 1))
        .expect("org_keep book record must survive control scrub");
    assert_eq!(kept.value, keep_canary);

    // Drop follower and run a raw byte scan across EVERY file in `ctl-follower` on disk:
    // ZERO bytes of `dead_canary` may survive in any WAL, redb, snapshot, or root file!
    drop(follower);
    let files = collect_sim_files(&follower_disk, "ctl-follower");
    let dead_hits: Vec<&str> = files
        .iter()
        .filter(|(_, bytes)| bytes.windows(dead_canary.len()).any(|w| w == dead_canary))
        .map(|(p, _)| p.as_str())
        .collect();
    assert!(
        dead_hits.is_empty(),
        "erased org canary survived control-domain scrub in files: {dead_hits:?}"
    );
    let keep_hits: Vec<&str> = files
        .iter()
        .filter(|(_, bytes)| bytes.windows(keep_canary.len()).any(|w| w == keep_canary))
        .map(|(p, _)| p.as_str())
        .collect();
    assert!(
        !keep_hits.is_empty(),
        "retained org canary must survive on disk after control scrub"
    );

    // Reopen the scrubbed ControlDomain from disk to verify persistence and clean serving.
    let cfg_reopen = ControlDomainConfig {
        identity: ControlIdentity::new(id(0xCC, 1), 2, 1, id(0xC0, 1)),
        retry: RetryConfig::default(),
        cut: ControlCutPolicy::default(),
        segment_bytes: 4 * 1024 * 1024,
        initial_layout: None,
    };
    let (reopened, _open_report) =
        ControlDomain::open_existing(follower_disk, Path::new("ctl-follower"), cfg_reopen)
            .expect("reopen");
    assert!(!reopened.scrub_state().install_pending_scrub);
    assert!(
        reopened
            .state()
            .books()
            .get(org_dead, id(0xB1, 1))
            .is_none()
    );
    assert_eq!(
        reopened
            .state()
            .books()
            .get(org_keep, id(0xB2, 1))
            .expect("kept after reopen")
            .value,
        keep_canary
    );
    drop(reopened);

    // Crash-recovery sweep of `ControlDomain::scrub_erased_scopes_with_crash` (`O41-1`):
    // inject a crash at EVERY scrub step (`ctl_scrub_staged`, `ctl_scrub_root_committed`,
    // `ctl_scrub_reclaimed`), including right AFTER `root.commit` BEFORE deleting superseded
    // `wal-*`/`ctl-*` files! Verify `install_pending_scrub` stays `true` and receipts stay
    // blocked until rerun reclaims all old files and leaves 0 erased bytes on disk!
    struct ScrubCrashHook {
        target: &'static str,
        armed: Arc<AtomicBool>,
        hit: Arc<AtomicBool>,
    }
    struct ScrubCrashPanic;
    impl CrashPoints for ScrubCrashHook {
        fn hit(&self, point: &'static str) {
            if point == self.target && self.armed.swap(false, Ordering::SeqCst) {
                self.hit.store(true, Ordering::SeqCst);
                std::panic::panic_any(ScrubCrashPanic);
            }
        }
    }

    for (ix, point) in [
        "ctl_scrub_staged",
        "ctl_scrub_root_committed",
        "ctl_scrub_reclaimed",
    ]
    .iter()
    .enumerate()
    {
        let dir_name = format!("ctl-crash-{ix}");
        let crash_disk = sim_disk(4200 + ix as u64);
        let mut crashed_follower = make_domain(crash_disk.clone(), &dir_name, 2);
        commit_ok(
            &mut crashed_follower,
            Command {
                id: id(0x98, 1),
                issued_at_ns: 1_500,
                scope: CommandScope::OrgScoped { org: org_dead },
                precondition: Precondition::None,
                body: Body::PutBookRecord {
                    org: org_dead,
                    book_id: id(0xB1, 9),
                    value: dead_canary.to_vec(),
                },
            },
            1_500,
            1,
        );
        crashed_follower
            .install_snapshot(&snap)
            .expect("install snapshot");
        assert!(crashed_follower.scrub_state().install_pending_scrub);

        let armed = Arc::new(AtomicBool::new(true));
        let hit = Arc::new(AtomicBool::new(false));
        let hook = ScrubCrashHook {
            target: point,
            armed,
            hit: hit.clone(),
        };
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = crashed_follower.scrub_erased_scopes_with_crash(&hook);
        }));
        assert!(
            res.is_err() && hit.load(Ordering::SeqCst),
            "expected crash point {point} to fire"
        );
        drop(crashed_follower);
        crash_disk.with(|d| d.crash(CrashPolicy::Lose));

        // Reopen after crash: `install_pending_scrub` MUST STILL BE TRUE and receipts BLOCKED!
        let cfg_crash = ControlDomainConfig {
            identity: ControlIdentity::new(id(0xCC, 1), 2, 1, id(0xC0, 1)),
            retry: RetryConfig::default(),
            cut: ControlCutPolicy::default(),
            segment_bytes: 4 * 1024 * 1024,
            initial_layout: None,
        };
        let (mut recovered, _) =
            ControlDomain::open_existing(crash_disk.clone(), Path::new(&dir_name), cfg_crash)
                .expect("reopen after scrub crash");
        assert!(
            recovered.scrub_state().install_pending_scrub,
            "after crash at {point}, install_pending_scrub must remain true"
        );
        assert!(
            !recovered.scrub_state().is_clean_for_receipt(),
            "after crash at {point}, control must not report clean before reclaim"
        );
        assert_eq!(
            validate_and_build_receipt(
                recovered.state(),
                op_id,
                1,
                10,
                recovered.state().applied_index(),
                &live,
            ),
            Err(ReceiptPendingReason::ControlScrubPending),
            "receipt must stay blocked after crash at {point}"
        );

        // Rerun `scrub_erased_scopes` to convergence!
        recovered
            .scrub_erased_scopes()
            .expect("rerun scrub_erased_scopes");
        assert!(recovered.scrub_state().is_clean_for_receipt());
        drop(recovered);
        let files = collect_sim_files(&crash_disk, &dir_name);
        let remaining_dead: Vec<&str> = files
            .iter()
            .filter(|(_, bytes)| bytes.windows(dead_canary.len()).any(|w| w == dead_canary))
            .map(|(p, _)| p.as_str())
            .collect();
        assert!(
            remaining_dead.is_empty(),
            "erased org canary survived crash+rerun at {point}: {remaining_dead:?}"
        );
    }
}

// obligation: O74-1
#[test]
fn an_attestation_invalidated_by_an_install_before_issuance_is_not_in_the_receipt() {
    let org = id(0x31, 1);
    let op_id = id(0xE2, 1);
    let mut domain = make_domain(sim_disk(7401), "ctl-7401", 1);

    commit_ok(
        &mut domain,
        Command {
            id: id(0x92, 1),
            issued_at_ns: 1_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::BeginErasureOp {
                op_id,
                coverage_epoch: 1,
                group: id(0xD0, 1),
                mode: ControlErasureMode::RetireOrg { org },
                deny_fence_index: 5,
                deny_epoch: 1,
                initial_voters: initial_three_voters(),
            },
        },
        1_000,
        1,
    );

    domain.scrub_erased_scopes().expect("scrub control domain");

    // All three voters submit valid acks at install_counter = 0.
    for voter in 1..=3u64 {
        let ack = VoterErasureAck {
            voter,
            incarnation: 1,
            generation: 2,
            cut: 5,
            install_counter: 0,
            op_id,
            coverage_epoch: 1,
        };
        commit_ok(
            &mut domain,
            Command {
                id: id(0x92, 10 + voter),
                issued_at_ns: 2_000 + voter as i64,
                scope: CommandScope::VoterSelf { voter },
                precondition: Precondition::None,
                body: Body::RecordVoterErasureAck { ack },
            },
            2_000 + voter as i64,
            1,
        );
    }

    // Before receipt issuance, voter 2 installs a snapshot (bumping its live install_counter 0 -> 1)
    // and has NOT yet withdrawn or re-erased. Re-validation at receipt issuance MUST refuse voter 2's
    // invalidated attestation!
    let live_after_install = live_map(&[
        (1, 1, 2, 5, 0),
        (2, 1, 3, 6, 1), // install_counter bumped 0 -> 1!
        (3, 1, 2, 5, 0),
    ]);
    let err = validate_and_build_receipt(
        domain.state(),
        op_id,
        1,
        6,
        domain.state().applied_index(),
        &live_after_install,
    )
    .expect_err("invalidated attestation must not enter receipt");
    assert!(
        matches!(err, ReceiptPendingReason::StaleVoterAck { voter: 2, .. }),
        "expected StaleVoterAck for voter 2, got {err:?}"
    );

    // Voter 2 withdraws its old ack, re-erases in generation 4 at install_counter = 1, and submits
    // a fresh ack. Now receipt issuance succeeds with voter 2's NEW attestation ONLY!
    commit_ok(
        &mut domain,
        Command {
            id: id(0x92, 20),
            issued_at_ns: 3_000,
            scope: CommandScope::VoterSelf { voter: 2 },
            precondition: Precondition::None,
            body: Body::WithdrawVoterErasureAck {
                voter: 2,
                incarnation: 1,
                op_id,
                coverage_epoch: 1,
            },
        },
        3_000,
        1,
    );
    assert_eq!(
        validate_and_build_receipt(
            domain.state(),
            op_id,
            1,
            6,
            domain.state().applied_index(),
            &live_after_install,
        ),
        Err(ReceiptPendingReason::MissingVoterAck {
            voter: 2,
            incarnation: 1,
        })
    );

    let fresh_ack2 = VoterErasureAck {
        voter: 2,
        incarnation: 1,
        generation: 4,
        cut: 6,
        install_counter: 1,
        op_id,
        coverage_epoch: 1,
    };
    commit_ok(
        &mut domain,
        Command {
            id: id(0x92, 21),
            issued_at_ns: 4_000,
            scope: CommandScope::VoterSelf { voter: 2 },
            precondition: Precondition::None,
            body: Body::RecordVoterErasureAck {
                ack: fresh_ack2.clone(),
            },
        },
        4_000,
        1,
    );
    let live_reerased = live_map(&[(1, 1, 2, 5, 0), (2, 1, 4, 6, 1), (3, 1, 2, 5, 0)]);
    let receipt = validate_and_build_receipt(
        domain.state(),
        op_id,
        1,
        6,
        domain.state().applied_index(),
        &live_reerased,
    )
    .expect("receipt must succeed once fresh ack replaces invalidated ack");
    assert_eq!(
        receipt.acked_disks.get(&VoterDiskId {
            voter: 2,
            incarnation: 1,
        }),
        Some(&fresh_ack2)
    );
}

// obligation: O74-1
#[test]
fn a_removed_voters_old_disk_keeps_the_receipt_open() {
    let org = id(0x41, 1);
    let op_id = id(0xE3, 1);
    let mut domain = make_domain(sim_disk(7402), "ctl-7402", 1);

    commit_ok(
        &mut domain,
        Command {
            id: id(0x93, 1),
            issued_at_ns: 1_000,
            scope: CommandScope::OrgScoped { org },
            precondition: Precondition::None,
            body: Body::BeginErasureOp {
                op_id,
                coverage_epoch: 1,
                group: id(0xD0, 1),
                mode: ControlErasureMode::RetireOrg { org },
                deny_fence_index: 8,
                deny_epoch: 1,
                initial_voters: initial_three_voters(),
            },
        },
        1_000,
        1,
    );

    domain.scrub_erased_scopes().expect("scrub control domain");

    // Replace voter 3's disk (inc 1 -> inc 2) BEFORE voter 3 inc 1 ever acked!
    commit_ok(
        &mut domain,
        Command {
            id: id(0x93, 2),
            issued_at_ns: 2_000,
            scope: CommandScope::ClusterLayout,
            precondition: Precondition::None,
            body: Body::RegisterDiskReplacement {
                op_id,
                coverage_epoch: 1,
                voter: 3,
                old_incarnation: 1,
                new_incarnation: 2,
            },
        },
        2_000,
        1,
    );

    // All CURRENT voters — (1, inc 1), (2, inc 1), AND replacement (3, inc 2) — submit valid acks!
    for (voter, inc) in [(1u64, 1u64), (2, 1), (3, 2)] {
        commit_ok(
            &mut domain,
            Command {
                id: id(0x93, 10 + voter),
                issued_at_ns: 3_000 + voter as i64,
                scope: CommandScope::VoterSelf { voter },
                precondition: Precondition::None,
                body: Body::RecordVoterErasureAck {
                    ack: VoterErasureAck {
                        voter,
                        incarnation: inc,
                        generation: 2,
                        cut: 8,
                        install_counter: 0,
                        op_id,
                        coverage_epoch: 1,
                    },
                },
            },
            3_000 + voter as i64,
            1,
        );
    }

    // Even though all 3 live voters acked, the removed/replaced old disk (3, inc 1) keeps the
    // receipt OPEN until proven gone!
    let live = live_map(&[(1, 1, 2, 8, 0), (2, 1, 2, 8, 0), (3, 2, 2, 8, 0)]);
    let old_disk = VoterDiskId {
        voter: 3,
        incarnation: 1,
    };
    assert_eq!(
        validate_and_build_receipt(
            domain.state(),
            op_id,
            1,
            8,
            domain.state().applied_index(),
            &live
        ),
        Err(ReceiptPendingReason::RetiredDiskUncovered(old_disk))
    );

    // Operator confirms the retired disk (3, inc 1) is destroyed/wiped (`proven_gone`).
    commit_ok(
        &mut domain,
        Command {
            id: id(0x93, 20),
            issued_at_ns: 4_000,
            scope: CommandScope::ClusterLayout,
            precondition: Precondition::None,
            body: Body::ConfirmRetiredDiskGone {
                op_id,
                coverage_epoch: 1,
                voter: 3,
                incarnation: 1,
            },
        },
        4_000,
        1,
    );

    // Now the receipt issues cleanly and explicitly records BOTH the 3 acked live disks AND the
    // proven-gone retired disk!
    let receipt = validate_and_build_receipt(
        domain.state(),
        op_id,
        1,
        8,
        domain.state().applied_index(),
        &live,
    )
    .expect("receipt must issue once retired disk is proven_gone");
    assert!(receipt.covered_disks.contains(&old_disk));
    assert!(receipt.proven_gone_disks.contains(&old_disk));
    assert_eq!(receipt.acked_disks.len(), 3);
}

// obligation: O74-1
// obligation: O74-2
#[test]
fn the_receipt_waits_for_every_voter_states_its_read_point_and_a_later_notice_is_covered_by_the_next_receipt()
 {
    let org1 = id(0x51, 1);
    let org2 = id(0x52, 1);
    let op1 = id(0xE4, 1);
    let op2 = id(0xE5, 1);
    let mut domain = make_domain(sim_disk(7403), "ctl-7403", 1);

    commit_ok(
        &mut domain,
        Command {
            id: id(0x94, 1),
            issued_at_ns: 1_000,
            scope: CommandScope::OrgScoped { org: org1 },
            precondition: Precondition::None,
            body: Body::BeginErasureOp {
                op_id: op1,
                coverage_epoch: 1,
                group: id(0xD0, 1),
                mode: ControlErasureMode::RetireOrg { org: org1 },
                deny_fence_index: 10,
                deny_epoch: 1,
                initial_voters: initial_three_voters(),
            },
        },
        1_000,
        1,
    );

    domain.scrub_erased_scopes().expect("scrub after op1");

    let live1 = live_map(&[(1, 1, 2, 10, 0), (2, 1, 2, 10, 0), (3, 1, 2, 10, 0)]);

    // Voters 1 and 2 ack; voter 3 has not yet acked -> receipt MUST wait for every voter!
    for voter in 1..=2u64 {
        commit_ok(
            &mut domain,
            Command {
                id: id(0x94, 10 + voter),
                issued_at_ns: 2_000 + voter as i64,
                scope: CommandScope::VoterSelf { voter },
                precondition: Precondition::None,
                body: Body::RecordVoterErasureAck {
                    ack: VoterErasureAck {
                        voter,
                        incarnation: 1,
                        generation: 2,
                        cut: 10,
                        install_counter: 0,
                        op_id: op1,
                        coverage_epoch: 1,
                    },
                },
            },
            2_000 + voter as i64,
            1,
        );
    }
    assert_eq!(
        validate_and_build_receipt(
            domain.state(),
            op1,
            1,
            10,
            domain.state().applied_index(),
            &live1
        ),
        Err(ReceiptPendingReason::MissingVoterAck {
            voter: 3,
            incarnation: 1,
        })
    );

    // Voter 3 acks -> receipt 1 issues stating its explicit read point (`read_point = 10`,
    // `control_read_index = ctl_idx_1`).
    commit_ok(
        &mut domain,
        Command {
            id: id(0x94, 13),
            issued_at_ns: 2_003,
            scope: CommandScope::VoterSelf { voter: 3 },
            precondition: Precondition::None,
            body: Body::RecordVoterErasureAck {
                ack: VoterErasureAck {
                    voter: 3,
                    incarnation: 1,
                    generation: 2,
                    cut: 10,
                    install_counter: 0,
                    op_id: op1,
                    coverage_epoch: 1,
                },
            },
        },
        2_003,
        1,
    );
    let ctl_read_point_1 = domain.state().applied_index();
    let receipt1 = validate_and_build_receipt(domain.state(), op1, 1, 10, ctl_read_point_1, &live1)
        .expect("receipt 1");
    assert_eq!(receipt1.read_point, 10);
    assert_eq!(receipt1.control_read_index, ctl_read_point_1);
    assert_eq!(receipt1.op_id, op1);
    assert_eq!(receipt1.coverage_epoch, 1);

    commit_ok(
        &mut domain,
        Command {
            id: id(0x94, 20),
            issued_at_ns: 3_000,
            scope: CommandScope::OrgScoped { org: org1 },
            precondition: Precondition::None,
            body: Body::RecordErasureReceipt {
                receipt: receipt1.clone(),
            },
        },
        3_000,
        1,
    );

    // A later notice (`op2`, `coverage_epoch = 2`) commits AFTER `receipt1`'s control read point!
    commit_ok(
        &mut domain,
        Command {
            id: id(0x94, 30),
            issued_at_ns: 4_000,
            scope: CommandScope::OrgScoped { org: org2 },
            precondition: Precondition::None,
            body: Body::BeginErasureOp {
                op_id: op2,
                coverage_epoch: 2,
                group: id(0xD0, 1),
                mode: ControlErasureMode::RetireOrg { org: org2 },
                deny_fence_index: 20,
                deny_epoch: 2,
                initial_voters: initial_three_voters(),
            },
        },
        4_000,
        1,
    );

    // 1. `notices_after_receipt(&receipt1)` explicitly identifies `(op2, 2)` committed after
    //    `receipt1.control_read_index`.
    let later = notices_after_receipt(domain.state(), &receipt1);
    assert_eq!(later, vec![(op2, 2)]);

    domain.scrub_erased_scopes().expect("scrub after op2");

    // 2. `op1`'s acknowledgements NEVER clear `op2` (`O74-2`)!
    let live2 = live_map(&[(1, 1, 3, 20, 0), (2, 1, 3, 20, 0), (3, 1, 3, 20, 0)]);
    assert_eq!(
        validate_and_build_receipt(
            domain.state(),
            op2,
            2,
            20,
            domain.state().applied_index(),
            &live2
        ),
        Err(ReceiptPendingReason::MissingVoterAck {
            voter: 1,
            incarnation: 1,
        })
    );

    // 3. Starting `op2` does NOT retroactively invalidate `receipt1` (`O74-2`)!
    let op1_rec = domain
        .state()
        .erasure()
        .get_op(op1, 1)
        .expect("op1 record retained");
    assert_eq!(op1_rec.receipt.as_ref(), Some(&receipt1));

    // 4. All 3 voters ack `(op2, coverage_epoch = 2)` -> next receipt (`receipt2`) covers `op2`
    //    with its own read point (`read_point = 20`, `control_read_index > receipt1.control_read_index`)!
    for voter in 1..=3u64 {
        commit_ok(
            &mut domain,
            Command {
                id: id(0x94, 40 + voter),
                issued_at_ns: 5_000 + voter as i64,
                scope: CommandScope::VoterSelf { voter },
                precondition: Precondition::None,
                body: Body::RecordVoterErasureAck {
                    ack: VoterErasureAck {
                        voter,
                        incarnation: 1,
                        generation: 3,
                        cut: 20,
                        install_counter: 0,
                        op_id: op2,
                        coverage_epoch: 2,
                    },
                },
            },
            5_000 + voter as i64,
            1,
        );
    }
    let ctl_read_point_2 = domain.state().applied_index();
    let receipt2 = validate_and_build_receipt(domain.state(), op2, 2, 20, ctl_read_point_2, &live2)
        .expect("receipt 2");
    assert_eq!(receipt2.op_id, op2);
    assert_eq!(receipt2.coverage_epoch, 2);
    assert_eq!(receipt2.read_point, 20);
    assert!(receipt2.control_read_index > receipt1.control_read_index);
    assert!(notices_after_receipt(domain.state(), &receipt2).is_empty());

    // 5. Hardening checks (`O43-2`, `O74-1`, `O74-2`):
    //    (a) Cross-org caller MUST NOT overwrite another org's erasure receipt (`Cause::Forbidden`).
    let (cross_org_out, _) = domain
        .commit_command(
            Command {
                id: id(0x94, 60),
                issued_at_ns: 6_000,
                scope: CommandScope::OrgScoped { org: org2 },
                precondition: Precondition::None,
                body: Body::RecordErasureReceipt {
                    receipt: receipt1.clone(),
                },
            },
            6_000,
            1,
        )
        .expect("commit cross-org receipt");
    assert!(
        matches!(
            cross_org_out,
            Outcome::AppliedRejected(r) if r.fault().code() == Code::Forbidden
        ),
        "cross-org RecordErasureReceipt must be Forbidden, got {cross_org_out:?}"
    );

    //    (b) Reordered stale voter ack with lower (install_counter, generation) MUST NOT regress
    //        an existing newer ack (`Cause::Conflict`).
    let (stale_ack_out, _) = domain
        .commit_command(
            Command {
                id: id(0x94, 61),
                issued_at_ns: 6_001,
                scope: CommandScope::VoterSelf { voter: 1 },
                precondition: Precondition::None,
                body: Body::RecordVoterErasureAck {
                    ack: VoterErasureAck {
                        voter: 1,
                        incarnation: 1,
                        generation: 1, // regresses from generation 3!
                        cut: 20,
                        install_counter: 0,
                        op_id: op2,
                        coverage_epoch: 2,
                    },
                },
            },
            6_001,
            1,
        )
        .expect("commit stale ack");
    assert!(
        matches!(
            stale_ack_out,
            Outcome::AppliedRejected(r) if r.fault().code() == Code::Conflict
        ),
        "regressing stale ack must be Conflict, got {stale_ack_out:?}"
    );

    //    (c) Duplicate voter ID in `BeginErasureOp::initial_voters` MUST be rejected at shape validation.
    let dup_cmd = Command {
        id: id(0x94, 62),
        issued_at_ns: 6_002,
        scope: CommandScope::OrgScoped { org: org1 },
        precondition: Precondition::None,
        body: Body::BeginErasureOp {
            op_id: id(0xE9, 99),
            coverage_epoch: 9,
            group: id(0xD0, 1),
            mode: ControlErasureMode::RetireOrg { org: org1 },
            deny_fence_index: 30,
            deny_epoch: 3,
            initial_voters: vec![
                VoterDiskId {
                    voter: 1,
                    incarnation: 1,
                },
                VoterDiskId {
                    voter: 1,
                    incarnation: 2,
                },
            ],
        },
    };
    assert!(
        dup_cmd.validate_shape().is_err(),
        "duplicate voter in initial_voters must fail validate_shape"
    );
}
