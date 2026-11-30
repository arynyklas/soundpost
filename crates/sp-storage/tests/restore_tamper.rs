//! An open serves the entries above the live cut from the outcomes the metadata store committed and decides none of them
//! again, but the store must hold what its outcomes say (`ApplyState::restore`): the WAL frame of the entry, the receipt
//! an admission derives, the receipt of the identity, the rows of an admission, the original receipt of a replay, and for a
//! fence its answer, the organization's epoch, the deny fence and the tombstone it wrote. Anything else is `corrupt` and
//! the open refuses (rows `I-mut-1`, `I-meta-18`, ruling R-22). Each test builds a log, closes the engine, edits one fact
//! of the metadata database offline (the domain's store opened on the simulated disk) and asks for the open.

mod common;
mod group_support;
mod read_support;

use group_support::*;
use read_support::*;
use sp_durablefs::{Domain, DomainDisk};
use sp_model::{Code, Fault, Id, NormalizedBatch, Outcome, Signal, Value};
use sp_storage::deny::{DeletePredicate, DenyCursor};
use sp_storage::engine::Engine;
use sp_storage::meta::{
    Deny, DenyKey, MetaStore, OrgEpoch, Outcome as Decided, OutcomeKind, Receipt as Held,
    ReceiptKey, Tombstone, TombstoneKey, Tx,
};
use sp_storage::receipt::identity;
use sp_storage::sim_suite::{Probe, SharedDisk};

const S: u16 = 30;
const DIR: &str = "data/g30";

/// The metadata store of the engine's domain over the simulated disk.
type Store = MetaStore<DomainDisk<Probe<SharedDisk<sp_sim::SimDisk>>>>;

fn committed(outcome: Outcome<DenyCursor>) -> DenyCursor {
    match outcome {
        Outcome::Applied(cursor) => cursor,
        other => panic!("the deny was answered {other:?}"),
    }
}

/// Opens the engine over the rig's disk and closes it: the refusal, or nothing.
fn open(rig: &Rig, incarnation: u64) -> Result<(), Fault> {
    let engine = Engine::open(rig.config(&[S], limits(), incarnation))?;
    engine.close().ok();
    Ok(())
}

/// What the metadata database holds, as the tamper closures see it.
struct Facts {
    group: Id,
    org: Id,
    outcomes: Vec<(u64, Decided)>,
    receipts: Vec<(ReceiptKey, Held)>,
    denies: Vec<(DenyKey, Deny)>,
    tombstones: Vec<(TombstoneKey, Tombstone)>,
    org_epoch: Option<OrgEpoch>,
}

impl Facts {
    fn of_kind(&self, kind: OutcomeKind) -> Vec<(u64, Decided)> {
        self.outcomes
            .iter()
            .filter(|(_, outcome)| outcome.kind == kind)
            .copied()
            .collect()
    }
}

/// The facts of the database of the rig's one group, read offline.
fn read_facts(rig: &Rig, org: Id) -> Facts {
    with_store(rig, |store| {
        let group = E::group_of(slot(S));
        let snapshot = store.snapshot().expect("a snapshot");
        let mut found = Facts {
            group,
            org,
            outcomes: Vec::new(),
            receipts: Vec::new(),
            denies: Vec::new(),
            tombstones: Vec::new(),
            org_epoch: snapshot.org_epoch(&org).expect("the epoch"),
        };
        let mut index = 1;
        while let Some(outcome) = snapshot.outcome(&group, index).expect("an outcome") {
            found.outcomes.push((index, outcome));
            index += 1;
        }
        snapshot
            .each_receipt(|key, receipt| found.receipts.push((key, receipt)))
            .expect("the receipts");
        snapshot
            .each_deny(|key, deny| found.denies.push((key, deny)))
            .expect("the denies");
        snapshot
            .each_tombstone(|key, tombstone| found.tombstones.push((key, tombstone)))
            .expect("the tombstones");
        found
    })
}

/// The group's metadata store, opened offline through the domain the engine closed.
fn with_store<R>(rig: &Rig, run: impl FnOnce(&mut Store) -> R) -> R {
    let mut config = rig.config(&[S], limits(), 90);
    let domain = Domain::open((config.disks)(slot(S)), DIR).expect("the domain");
    let mut store = MetaStore::open(domain.disk(), "meta").expect("the metadata store");
    let result = run(&mut store);
    store.close().expect("closed");
    result
}

/// Edits the metadata database offline, in one transaction.
fn tamper(rig: &Rig, org: Id, edit: impl FnOnce(&mut Tx<'_>, &Facts) -> Result<(), Fault>) {
    let before = read_facts(rig, org);
    with_store(rig, |store| {
        store
            .commit(|tx| edit(tx, &before))
            .expect("the edit commits");
    });
}

/// The same outcome with another WAL frame.
fn reframed(
    outcome: &Decided,
    segment: u64,
    offset: u64,
    term: u64,
    rows: Option<&[usize]>,
) -> Decided {
    let mut made = Decided::new(outcome.kind, segment, offset, term, outcome.receipt)
        .expect("a receipt where the kind answers with one");
    for ordinal in rows.unwrap_or(&[]) {
        made.mark_row(*ordinal);
    }
    made
}

/// The same outcome with these records as its rows.
fn with_rows(outcome: &Decided, rows: &[usize]) -> Decided {
    reframed(
        outcome,
        outcome.segment,
        outcome.offset,
        outcome.term,
        Some(rows),
    )
}

/// The same outcome answered with `receipt`.
fn answered(outcome: &Decided, receipt: Held, kind: OutcomeKind) -> Decided {
    let mut made = Decided::new(
        kind,
        outcome.segment,
        outcome.offset,
        outcome.term,
        Some(receipt),
    )
    .expect("a receipt where the kind answers with one");
    for ordinal in 0..64 {
        if outcome.has_row(ordinal) {
            made.mark_row(ordinal);
        }
    }
    made
}

fn put(engine: &E, t: &Tenant, b: &NormalizedBatch) -> sp_model::Receipt {
    applied(engine.append(&ctx(), &t.scope(), b))
}

/// An admission of two records (a sample and a log line), a replay of it, and an admission of another batch whose only
/// record is a sample equal to the first one's: the three kinds of entry an admission restores from.
struct Batches {
    rig: Rig,
    t: Tenant,
    first: NormalizedBatch,
}

fn batches(seed: u64) -> Batches {
    let rig = Rig::new(seed);
    let t = Tenant::new();
    let sample = |series, time| metric(&t, slot(S), series, time, Value::Count(5), RETAIN);
    let first = batch(
        &t,
        slot(S),
        1,
        1,
        vec![
            sample(0, 10),
            log_record(&t, slot(S), 0, 20, b"a line of the batch"),
        ],
    );
    let engine = rig.open(&[S], limits(), 1);
    put(&engine, &t, &first);
    // the same batch again: a replay, answered with the original receipt
    put(&engine, &t, &first);
    // another batch whose one sample is the stored one: it collapses into it and is no row
    put(&engine, &t, &batch(&t, slot(S), 3, 3, vec![sample(0, 10)]));
    engine.close().expect("closed");
    Batches { rig, t, first }
}

/// Fences of one organization at one epoch: a Range fence of the tenant's project, a retirement of another project, the
/// same retirement again (a fence already in force), and the retirement of the tenant's project, which covers the Range.
struct Fences {
    rig: Rig,
    t: Tenant,
    other: Id,
}

fn fences(seed: u64) -> Fences {
    let rig = Rig::new(seed);
    let t = Tenant::new();
    let other = id(90);
    let engine = rig.open(&[S], limits(), 1);
    put(
        &engine,
        &t,
        &batch(
            &t,
            slot(S),
            1,
            1,
            vec![log_record(&t, slot(S), 0, 20, b"a line")],
        ),
    );
    let deny = |predicate: DeletePredicate| {
        committed(engine.deny(&ctx(), &admin(&t, 1), &[predicate]));
    };
    deny(DeletePredicate::Range {
        project: t.project,
        signal: Signal::Log,
        start_ns: 15,
        end_ns: 35,
    });
    deny(DeletePredicate::Project { project: other });
    deny(DeletePredicate::Project { project: other });
    deny(DeletePredicate::Project { project: t.project });
    engine.close().expect("closed");
    Fences { rig, t, other }
}

/// The open refuses `corrupt` and serves nothing.
fn assert_refused(rig: &Rig, incarnation: u64, what: &str) {
    match open(rig, incarnation) {
        Err(fault) => assert_eq!(fault.code(), Code::Corrupt, "{what}: {fault:?}"),
        Ok(()) => panic!("{what}: an open served a store that disagrees with its log"),
    }
}

// obligation: I-mut-1
#[test]
fn an_untouched_store_opens_whatever_its_entries_were() {
    // the control of every tamper below: what the engine wrote reopens, so a refusal is the edit's
    let b = batches(1201);
    let facts = read_facts(&b.rig, b.t.org);
    let kinds: Vec<OutcomeKind> = facts.outcomes.iter().map(|(_, o)| o.kind).collect();
    assert_eq!(
        kinds,
        [
            OutcomeKind::Admitted,
            OutcomeKind::Replayed,
            OutcomeKind::Admitted
        ],
        "the entries the tamper tests assume"
    );
    assert!(facts.outcomes[0].1.has_row(0) && facts.outcomes[0].1.has_row(1));
    assert!(
        !facts.outcomes[2].1.has_row(0),
        "the equal sample collapsed into the stored one"
    );
    open(&b.rig, 2).expect("a collapsed sample leaves no row and the open does not refuse it");
    open(&b.rig, 3).expect("again");

    let f = fences(1202);
    let facts = read_facts(&f.rig, f.t.org);
    assert_eq!(
        facts
            .outcomes
            .iter()
            .map(|(_, o)| o.kind)
            .collect::<Vec<_>>(),
        [
            OutcomeKind::Admitted,
            OutcomeKind::Fenced,
            OutcomeKind::Fenced,
            OutcomeKind::Fenced,
            OutcomeKind::Fenced
        ],
        "the entries the tamper tests assume"
    );
    // the fence already in force is answered with the cursor of the first, which is an earlier entry than its own
    let answers: Vec<u64> = facts
        .outcomes
        .iter()
        .filter_map(|(_, o)| o.receipt.map(|r| r.cursor.index))
        .collect();
    assert_eq!(answers, [1, 2, 3, 3, 5]);
    open(&f.rig, 2).expect("fences, one of them already in force, reopen");
    open(&f.rig, 3).expect("again");
}

// obligation: I-mut-2
#[test]
fn a_later_fence_of_the_same_epoch_leaves_the_epoch_row_with_the_fence_that_raised_it() {
    // the organization's row names the epoch and the cursor index of the fence that raised it: the Range (entry 2); the
    // fences of the same epoch after it, with other predicates, do not rewrite it
    let f = fences(1203);
    let facts = read_facts(&f.rig, f.t.org);
    assert_eq!(
        facts.org_epoch,
        Some(OrgEpoch {
            epoch: 1,
            fence_index: 2
        })
    );
}

// obligation: I-mut-2
#[test]
fn a_fence_of_an_older_epoch_never_lowers_the_organizations_epoch_row() {
    let rig = Rig::new(1204);
    let t = Tenant::new();
    let engine = rig.open(&[S], limits(), 1);
    put(
        &engine,
        &t,
        &batch(
            &t,
            slot(S),
            1,
            1,
            vec![log_record(&t, slot(S), 0, 20, b"a line")],
        ),
    );
    // the newer capability first, then an older one over another project: the epoch of the organization is the newest
    committed(engine.deny(
        &ctx(),
        &admin(&t, 2),
        &[DeletePredicate::Project { project: id(90) }],
    ));
    committed(engine.deny(
        &ctx(),
        &admin(&t, 1),
        &[DeletePredicate::Project { project: id(91) }],
    ));
    engine.close().expect("closed");
    let facts = read_facts(&rig, t.org);
    assert_eq!(
        facts.org_epoch,
        Some(OrgEpoch {
            epoch: 2,
            fence_index: 2
        })
    );
    open(&rig, 2).expect("the fences reopen");
}

// obligation: I-mut-1
#[test]
fn an_admission_that_the_store_records_differently_from_its_log_is_refused() {
    type Edit = fn(&Batches, &Facts, &mut Tx<'_>) -> Result<(), Fault>;
    let cases: [(&str, Edit); 8] = [
        ("a row beyond the records of the batch", |_, f, tx| {
            let (index, admitted) = f.of_kind(OutcomeKind::Admitted)[0];
            tx.put_outcome(&f.group, index, &with_rows(&admitted, &[0, 1, 2]))
        }),
        ("a log record without its row", |_, f, tx| {
            let (index, admitted) = f.of_kind(OutcomeKind::Admitted)[0];
            tx.put_outcome(&f.group, index, &with_rows(&admitted, &[0]))
        }),
        ("another WAL segment", |_, f, tx| {
            let (index, o) = f.of_kind(OutcomeKind::Admitted)[0];
            tx.put_outcome(
                &f.group,
                index,
                &reframed(&o, o.segment + 1, o.offset, o.term, Some(&[0, 1])),
            )
        }),
        ("another WAL offset", |_, f, tx| {
            let (index, o) = f.of_kind(OutcomeKind::Admitted)[0];
            tx.put_outcome(
                &f.group,
                index,
                &reframed(&o, o.segment, o.offset + 1, o.term, Some(&[0, 1])),
            )
        }),
        ("another term", |_, f, tx| {
            let (index, o) = f.of_kind(OutcomeKind::Admitted)[0];
            tx.put_outcome(
                &f.group,
                index,
                &reframed(&o, o.segment, o.offset, o.term + 1, Some(&[0, 1])),
            )
        }),
        ("a receipt the batch does not derive", |_, f, tx| {
            let (index, o) = f.of_kind(OutcomeKind::Admitted)[0];
            let mut receipt = o.receipt.expect("an admission is answered");
            receipt.retain_until_ns += 1;
            tx.put_outcome(
                &f.group,
                index,
                &answered(&o, receipt, OutcomeKind::Admitted),
            )
        }),
        (
            "a receipt table that holds this cursor with other content",
            |b, f, tx| {
                let key = identity(&b.first).expect("an identity");
                let (_, mut receipt) = *f
                    .receipts
                    .iter()
                    .find(|(k, _)| *k == key)
                    .expect("the receipt of the first batch");
                receipt.dedup_until_ns += 1;
                tx.put_receipt(&key, &receipt).map(|_| ())
            },
        ),
        ("an admission with no receipt row at all", |b, f, tx| {
            let key = identity(&b.first).expect("an identity");
            assert!(f.receipts.iter().any(|(k, _)| *k == key));
            tx.remove_receipt(&key).map(|_| ())
        }),
    ];
    for (n, (what, edit)) in cases.into_iter().enumerate() {
        let b = batches(1210 + n as u64);
        tamper(&b.rig, b.t.org, |tx, f| edit(&b, f, tx));
        assert_refused(&b.rig, 2, what);
    }
}

// obligation: I-mut-1
#[test]
fn a_replay_that_the_store_records_differently_from_its_log_is_refused() {
    type Edit = fn(&Facts, &mut Tx<'_>) -> Result<(), Fault>;
    let cases: [(&str, Edit); 4] = [
        (
            "a replay answered with another content's receipt",
            |f, tx| {
                let (index, o) = f.of_kind(OutcomeKind::Replayed)[0];
                let mut receipt = o.receipt.expect("a replay is answered");
                receipt.hash[0] ^= 1;
                tx.put_outcome(
                    &f.group,
                    index,
                    &answered(&o, receipt, OutcomeKind::Replayed),
                )
            },
        ),
        ("a replay answered with its own cursor", |f, tx| {
            let (index, o) = f.of_kind(OutcomeKind::Replayed)[0];
            let mut receipt = o.receipt.expect("a replay is answered");
            receipt.cursor.index = index;
            tx.put_outcome(
                &f.group,
                index,
                &answered(&o, receipt, OutcomeKind::Replayed),
            )
        }),
        ("a replay answered with a later cursor", |f, tx| {
            let (index, o) = f.of_kind(OutcomeKind::Replayed)[0];
            let mut receipt = o.receipt.expect("a replay is answered");
            receipt.cursor.index = index + 1;
            tx.put_outcome(
                &f.group,
                index,
                &answered(&o, receipt, OutcomeKind::Replayed),
            )
        }),
        ("a replay whose entry was never a fence", |f, tx| {
            let (index, o) = f.of_kind(OutcomeKind::Replayed)[0];
            let receipt = o.receipt.expect("a replay is answered");
            tx.put_outcome(&f.group, index, &answered(&o, receipt, OutcomeKind::Fenced))
        }),
    ];
    for (n, (what, edit)) in cases.into_iter().enumerate() {
        let b = batches(1230 + n as u64);
        tamper(&b.rig, b.t.org, |tx, f| edit(f, tx));
        assert_refused(&b.rig, 2, what);
    }
}

// obligation: I-mut-1
#[test]
fn a_fence_that_the_store_records_differently_from_its_log_is_refused() {
    type Edit = fn(&Fences, &Facts, &mut Tx<'_>) -> Result<(), Fault>;
    // the first fence of the log is the Range, the second retires `other`, the third is the same again (in force), the
    // fourth retires the tenant's project
    let cases: [(&str, Edit); 13] = [
        ("a fence recorded as a replay", |_, f, tx| {
            let (index, o) = f.of_kind(OutcomeKind::Fenced)[1];
            tx.put_outcome(
                &f.group,
                index,
                &answered(&o, o.receipt.expect("answered"), OutcomeKind::Replayed),
            )
        }),
        ("a fence answered with another receipt", |_, f, tx| {
            let (index, o) = f.of_kind(OutcomeKind::Fenced)[1];
            let mut receipt = o.receipt.expect("answered");
            receipt.retain_until_ns += 1;
            tx.put_outcome(&f.group, index, &answered(&o, receipt, OutcomeKind::Fenced))
        }),
        ("a fence answered with cursor zero", |_, f, tx| {
            let (index, o) = f.of_kind(OutcomeKind::Fenced)[1];
            let mut receipt = o.receipt.expect("answered");
            receipt.cursor.index = 0;
            tx.put_outcome(&f.group, index, &answered(&o, receipt, OutcomeKind::Fenced))
        }),
        ("a fence answered with a later cursor", |_, f, tx| {
            let (index, o) = f.of_kind(OutcomeKind::Fenced)[1];
            let mut receipt = o.receipt.expect("answered");
            receipt.cursor.index = index + 1;
            tx.put_outcome(&f.group, index, &answered(&o, receipt, OutcomeKind::Fenced))
        }),
        ("a fence in another WAL frame", |_, f, tx| {
            let (index, o) = f.of_kind(OutcomeKind::Fenced)[1];
            tx.put_outcome(
                &f.group,
                index,
                &reframed(&o, o.segment, o.offset + 1, o.term, None),
            )
        }),
        ("a fence recorded in another term", |_, f, tx| {
            let (index, o) = f.of_kind(OutcomeKind::Fenced)[1];
            tx.put_outcome(
                &f.group,
                index,
                &reframed(&o, o.segment, o.offset, o.term + 1, None),
            )
        }),
        (
            "an organization whose epoch is below the fence's",
            |_, f, tx| {
                let held = f.org_epoch.expect("an epoch row");
                tx.put_org_epoch(
                    &f.org,
                    &OrgEpoch {
                        epoch: held.epoch - 1,
                        ..held
                    },
                )
                .map(|_| ())
            },
        ),
        (
            "a deny row whose generation is below the fence's",
            |s, f, tx| {
                let (key, held) = *f
                    .denies
                    .iter()
                    .find(|(k, _)| k.project == s.other)
                    .expect("the deny of the other project");
                tx.put_deny(
                    &key,
                    &Deny {
                        generation: held.generation - 1,
                        ..held
                    },
                )
                .map(|_| ())
            },
        ),
        (
            "a deny row older than the fence that wrote it",
            |s, f, tx| {
                let (key, held) = *f
                    .denies
                    .iter()
                    .find(|(k, _)| k.project == s.other)
                    .expect("the deny of the other project");
                tx.put_deny(
                    &key,
                    &Deny {
                        fence_index: held.fence_index - 1,
                        ..held
                    },
                )
                .map(|_| ())
            },
        ),
        (
            "a tombstone older than the fence that wrote it",
            |_, f, tx| {
                let (key, held) = f.tombstones[0];
                tx.put_tombstone(
                    &key,
                    &Tombstone {
                        fence_index: held.fence_index - 1,
                        ..held
                    },
                )
                .map(|_| ())
            },
        ),
        ("a tombstone that is gone", |_, f, tx| {
            let (key, _) = f.tombstones[0];
            tx.remove_tombstone(&key).map(|_| ())
        }),
        (
            "a deny row whose generation is below the epoch of the later retirement",
            |s, f, tx| {
                let key = DenyKey {
                    org: f.org,
                    project: s.t.project,
                };
                let (_, held) = *f
                    .denies
                    .iter()
                    .find(|(k, _)| *k == key)
                    .expect("the deny of the project");
                tx.put_deny(
                    &key,
                    &Deny {
                        generation: held.generation - 1,
                        ..held
                    },
                )
                .map(|_| ())
            },
        ),
        ("a deny row older than the later retirement", |s, f, tx| {
            let key = DenyKey {
                org: f.org,
                project: s.t.project,
            };
            let (_, held) = *f
                .denies
                .iter()
                .find(|(k, _)| *k == key)
                .expect("the deny of the project");
            tx.put_deny(
                &key,
                &Deny {
                    fence_index: held.fence_index - 1,
                    ..held
                },
            )
            .map(|_| ())
        }),
    ];
    for (n, (what, edit)) in cases.into_iter().enumerate() {
        let s = fences(1250 + n as u64);
        tamper(&s.rig, s.t.org, |tx, f| edit(&s, f, tx));
        assert_refused(&s.rig, 2, what);
    }
}
