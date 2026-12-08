//! The sans-IO core of the single-voter group, driven by hand: what each milestone changes, what a stale, duplicate or
//! hostile completion does (it is dropped and counted, it never latches or releases), and when the core latches (found
//! by `cargo-mutants`, Task 1.9 Step 4: the counters and the guards of `GroupCore` that no whole-engine test pinned).

use std::collections::VecDeque;

use sp_model::{Cause, Code, Id, Outcome, Receipt};
use sp_sim::{Completion, CompletionId, DiskConfig, Seed, SimDisk};
use sp_storage::apply::EntryOutcome;
use sp_storage::group::{Action, Event, GroupCore, GroupCoreConfig, Milestone, ReleaseGate};
use sp_storage::wal::{Action as WalAction, CreateParams, HardState, MAX_PAYLOAD, WalPaths};

const INCARNATION: u64 = 1;

struct Allow;

impl ReleaseGate for Allow {
    fn check(&mut self, _token: u64) -> Result<(), Cause> {
        Ok(())
    }
}

/// A core on a fresh log (nothing certified, nothing applied) and what its driver has been asked to do.
struct Rig {
    core: GroupCore,
    wal: VecDeque<WalAction>,
    metas: Vec<(CompletionId, Vec<u64>)>,
    views: Vec<u64>,
    replies: Vec<(u64, Outcome<Receipt>)>,
}

impl Rig {
    fn new() -> Rig {
        let mut disk = SimDisk::standalone(
            DiskConfig {
                sector_size: 512,
                ..DiskConfig::default()
            },
            Seed(17),
        );
        let proven = sp_storage::wal::create(
            &mut disk,
            &WalPaths::new("w/core"),
            &CreateParams {
                group: 7,
                generation: 1,
                base_index: 0,
                base_term: 0,
                hard_state: HardState::default(),
            },
        )
        .expect("a fresh log");
        Rig {
            core: GroupCore::new(
                GroupCoreConfig {
                    group: Id::from_bytes([7; 16]).expect("a group"),
                    incarnation: INCARNATION,
                    segment_bytes: 64 * 512,
                },
                &proven,
                0,
            ),
            wal: VecDeque::new(),
            metas: Vec::new(),
            views: Vec::new(),
            replies: Vec::new(),
        }
    }

    fn feed(&mut self, event: Event) {
        let actions = self.core.handle(event, &mut Allow);
        for action in actions {
            match action {
                Action::Wal(step) => self.wal.push_back(step),
                Action::CommitMeta { id, entries } => {
                    self.metas
                        .push((id, entries.iter().map(|entry| entry.index).collect()));
                }
                Action::PublishView { cut } => self.views.push(cut),
                Action::Reply { token, outcome } => self.replies.push((token, outcome)),
            }
        }
    }

    fn propose(&mut self, token: u64) {
        self.feed(Event::Proposed {
            token,
            payload: vec![token as u8; 64],
        });
    }

    /// Completes every step of the WAL the core asked for, in order, until it asks for nothing more.
    fn settle_wal_only(&mut self) {
        while let Some(step) = self.wal.pop_front() {
            self.feed(Event::Wal(Completion {
                id: step.id(),
                result: Ok(()),
            }));
        }
    }

    /// Completes every step of the WAL, asserts commit did not auto-advance (PR-6), and then feeds
    /// explicit [`Event::CommitAdvanced`] up to the persisted index.
    fn settle_wal(&mut self) {
        let before_commit = self.core.commit();
        self.settle_wal_only();
        let persisted = self.core.persisted();
        if !self.core.is_latched() && persisted > before_commit {
            assert_eq!(
                self.core.commit(),
                before_commit,
                "PR-6: WAL certification alone must not advance commit"
            );
            self.feed(Event::CommitAdvanced {
                term: 1,
                index: persisted,
            });
        }
    }

    /// The metadata transaction of the cohort `id` committed: every entry up to `cut` was rejected as `TooLarge`.
    fn commit_meta(&mut self, id: CompletionId, cut: u64) {
        let results = (1..=cut)
            .map(|index| (index, EntryOutcome::Rejected(Cause::TooLarge)))
            .collect();
        self.feed(Event::ApplyCommitted { id, cut, results });
    }

    /// The id of a completion nobody asked for.
    fn stranger(&self, seq: u64) -> CompletionId {
        CompletionId {
            incarnation: INCARNATION,
            group: 7,
            generation: 1,
            seq,
            op: 1,
        }
    }
}

// obligation: I-mut-4
#[test]
fn an_entry_passes_the_five_milestones_in_order_and_the_core_reports_where_it_is() {
    let mut rig = Rig::new();
    assert_eq!((rig.core.persisted(), rig.core.commit()), (0, 0));
    assert_eq!((rig.core.applied(), rig.core.published()), (0, 0));
    assert!(rig.core.is_idle(), "nothing is in flight on a fresh log");
    assert_eq!(rig.core.token_of(1), None);

    rig.propose(7);
    assert!(!rig.core.is_idle(), "an entry is in flight");
    assert_eq!(rig.core.token_of(1), Some(7));
    assert_eq!(rig.core.token_of(2), None, "no second entry was proposed");
    assert!(rig.metas.is_empty() && rig.replies.is_empty());

    rig.settle_wal();
    assert_eq!((rig.core.persisted(), rig.core.commit()), (1, 1));
    assert_eq!((rig.core.applied(), rig.core.published()), (0, 0));
    assert!(!rig.core.is_idle());
    let [(id, indices)] = rig.metas.as_slice() else {
        panic!("one cohort was handed to apply: {:?}", rig.metas);
    };
    assert_eq!(indices, &[1]);
    let id = *id;
    assert!(rig.views.is_empty() && rig.replies.is_empty());

    rig.commit_meta(id, 1);
    assert_eq!((rig.core.applied(), rig.core.published()), (1, 0));
    assert_eq!(rig.views, [1], "the applied view is published");
    assert!(
        rig.replies.is_empty(),
        "nothing is released before the view is published"
    );
    assert!(!rig.core.is_idle(), "the entry is not released yet");

    rig.feed(Event::ViewPublished { cut: 1 });
    assert_eq!(rig.core.published(), 1);
    let [(7, Outcome::AppliedRejected(fault))] = rig.replies.as_slice() else {
        panic!(
            "the entry is released with its own outcome: {:?}",
            rig.replies
        );
    };
    assert_eq!(fault.code(), Code::TooLarge);
    assert!(rig.core.is_idle(), "the entry is released");
    assert_eq!(
        rig.core.token_of(1),
        None,
        "a released entry has no operation behind it"
    );

    assert_eq!(
        rig.core.trace(),
        [
            (1, Milestone::Proposed),
            (1, Milestone::LocalPersisted),
            (1, Milestone::CommitAdvanced),
            (1, Milestone::ApplyCommitted),
            (1, Milestone::ViewPublished),
            (1, Milestone::Released),
        ]
    );
}

// obligation: I-mut-4
#[test]
fn a_second_cohort_is_a_transaction_of_its_own_with_its_own_identity() {
    let mut rig = Rig::new();
    rig.propose(1);
    rig.settle_wal();
    // the second entry is certified while the first cohort is being applied: it waits for the next transaction
    rig.propose(2);
    rig.settle_wal();
    assert_eq!(
        (rig.core.persisted(), rig.core.commit(), rig.core.applied()),
        (2, 2, 0)
    );
    assert_eq!(rig.metas.len(), 1, "one transaction at a time");
    let first = rig.metas[0].0;
    assert_eq!(rig.metas[0].1, [1]);

    rig.commit_meta(first, 1);
    assert_eq!(
        rig.metas.len(),
        2,
        "the next cohort follows the commit of the previous one"
    );
    let (second, indices) = rig.metas[1].clone();
    assert_eq!(indices, [2]);
    assert_ne!(second, first);
    assert_eq!(
        second.seq,
        first.seq + 1,
        "the identity of a cohort is the next number"
    );
    // the completion of the first cohort again is the answer to nothing now
    rig.commit_meta(first, 1);
    assert_eq!(
        rig.core.applied(),
        1,
        "a duplicate completion applies nothing"
    );
    rig.commit_meta(second, 2);
    assert_eq!(rig.core.applied(), 2);
    rig.feed(Event::ViewPublished { cut: 2 });
    assert_eq!(
        rig.replies
            .iter()
            .map(|(token, _)| *token)
            .collect::<Vec<_>>(),
        [1, 2],
        "both operations are released, in the order of the log"
    );
}

// obligation: I-mut-4
#[test]
fn a_completion_the_core_did_not_ask_for_is_dropped_and_counted_once_and_changes_nothing() {
    let mut rig = Rig::new();
    rig.propose(1);
    rig.settle_wal();
    let id = rig.metas[0].0;
    assert_eq!(rig.core.dropped_completions(), 0);

    // a transaction that is not the one in flight
    let stranger = rig.stranger(id.seq + 40);
    rig.commit_meta(stranger, 1);
    assert_eq!(rig.core.dropped_completions(), 1);
    assert_eq!(rig.core.applied(), 0);
    // its failure is not the failure of the one in flight: the group does not latch
    rig.feed(Event::ApplyFailed { id: stranger });
    assert_eq!(rig.core.dropped_completions(), 2);
    assert!(!rig.core.is_latched());
    // a view nobody published: past what is applied, and at what is already published
    rig.feed(Event::ViewPublished { cut: 2 });
    assert_eq!(rig.core.dropped_completions(), 3);
    assert_eq!(
        rig.core.published(),
        0,
        "a view past the applied cut is not published"
    );
    rig.feed(Event::ViewPublished { cut: 0 });
    assert_eq!(rig.core.dropped_completions(), 4);
    // a late answer of the WAL, from another life: the WAL drops and counts it too, and the two counts are summed
    rig.feed(Event::Wal(Completion {
        id: CompletionId {
            incarnation: INCARNATION + 1,
            group: 7,
            generation: 1,
            seq: 1,
            op: 1,
        },
        result: Ok(()),
    }));
    assert_eq!(rig.core.dropped_completions(), 5);
    assert!(rig.replies.is_empty() && !rig.core.is_latched());

    // the entry is still served by the completions it waits for
    rig.commit_meta(id, 1);
    rig.feed(Event::ViewPublished { cut: 1 });
    assert_eq!(rig.replies.len(), 1);
    // a duplicate of the publication, and of the metadata completion, once the entry is released
    rig.feed(Event::ViewPublished { cut: 1 });
    rig.commit_meta(id, 1);
    assert_eq!(rig.core.dropped_completions(), 7);
    assert_eq!(rig.replies.len(), 1, "an entry is answered once");
    assert_eq!(rig.core.published(), 1);
}

// obligation: I-mut-4
#[test]
fn a_failed_or_misdirected_transaction_latches_the_group_and_answers_every_operation() {
    for failure in ["failed", "another range"] {
        let mut rig = Rig::new();
        rig.propose(1);
        rig.settle_wal();
        rig.propose(2);
        let id = rig.metas[0].0;
        match failure {
            "failed" => rig.feed(Event::ApplyFailed { id }),
            _ => rig.commit_meta(id, 5),
        }
        assert!(rig.core.is_latched(), "{failure}");
        // both operations, the one in the cohort and the one that was not certified yet, may have committed
        let mut tokens: Vec<u64> = Vec::new();
        for (token, outcome) in &rig.replies {
            let Outcome::Ambiguous(fault) = outcome else {
                panic!("{failure}: {outcome:?}");
            };
            assert!(
                fault.latched() && !fault.retryable(),
                "{failure}: {fault:?}"
            );
            tokens.push(*token);
        }
        tokens.sort_unstable();
        assert_eq!(tokens, [1, 2], "{failure}");
        assert_eq!(rig.core.applied(), 0, "{failure}: nothing was applied");
        // nothing is proposed, applied, published or released any more
        rig.replies.clear();
        rig.propose(3);
        let [(3, Outcome::NotCommitted(fault))] = rig.replies.as_slice() else {
            panic!("{failure}: {:?}", rig.replies);
        };
        assert!(fault.latched(), "{failure}: {fault:?}");
        let before = rig.core.dropped_completions();
        rig.settle_wal();
        rig.feed(Event::ViewPublished { cut: 1 });
        assert!(rig.core.dropped_completions() > before, "{failure}");
        assert_eq!(rig.core.published(), 0, "{failure}");
    }
}

// obligation: I-mut-4
#[test]
fn a_late_wal_completion_after_the_latch_is_dropped_and_counted_once_each() {
    let mut rig = Rig::new();
    rig.propose(1);
    assert!(!rig.wal.is_empty(), "the log was asked to write the entry");
    rig.feed(Event::ApplyFailed {
        id: rig.stranger(9),
    });
    assert!(
        !rig.core.is_latched(),
        "a stranger's failure latches nothing"
    );
    // the real failure of the cohort in flight comes with a certified entry
    rig.settle_wal();
    let id = rig.metas[0].0;
    rig.feed(Event::ApplyFailed { id });
    assert!(rig.core.is_latched());
    let before = rig.core.dropped_completions();
    for n in 1..=3 {
        rig.feed(Event::Wal(Completion {
            id: rig.stranger(n),
            result: Ok(()),
        }));
        assert_eq!(rig.core.dropped_completions(), before + n);
    }
}

// obligation: I-mut-4
#[test]
fn the_largest_payload_the_log_takes_is_accepted_and_one_byte_more_is_refused_as_too_large() {
    let mut rig = Rig::new();
    rig.feed(Event::Proposed {
        token: 1,
        payload: vec![0xAB; MAX_PAYLOAD as usize],
    });
    assert!(rig.replies.is_empty(), "{:?}", rig.replies);
    assert!(!rig.wal.is_empty(), "the log was asked to write the entry");
    assert_eq!(rig.core.token_of(1), Some(1));

    let mut rig = Rig::new();
    rig.feed(Event::Proposed {
        token: 1,
        payload: vec![0xAB; MAX_PAYLOAD as usize + 1],
    });
    let [(1, Outcome::NotCommitted(fault))] = rig.replies.as_slice() else {
        panic!("{:?}", rig.replies);
    };
    assert_eq!(fault.code(), Code::TooLarge);
    assert!(rig.wal.is_empty(), "refused before any I/O");
    assert!(rig.core.is_idle());
}
