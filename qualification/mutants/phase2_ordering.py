#!/usr/bin/env python3
# Copyright 2026 Aryn Yklas
# SPDX-License-Identifier: Apache-2.0
"""The 14 hand-written Phase 2 ordering mutants of Task 2.23 Step 4 (obligation I-g2-3).

`cargo-mutants` mutates values and operators; it never swaps the order of two durability,
consensus, or erasure steps. Each mutant here breaks one Phase 2 ordering invariant in the way
a plausible edit would:

 1. persist_after_send                       (sp-replica)
 2. follower_ack_before_persist              (sp-replica)
 3. leader_counts_own_before_persist         (sp-replica)
 4. apply_before_commit                      (sp-replica)
 5. advance_apply_before_durable             (sp-replica)
 6. commit_previous_term_by_count            (sp-replica)
 7. stale_term_ack_counted                   (sp-replica)
 8. read_index_without_quorum                (sp-replica)
 9. lost_leader_call_dedup                   (sp-replica)
10. reservation_refunded_on_timeout          (sp-control)
11. barrier_skipped_for_unavailable_group    (sp-control)
12. snapshot_installed_unverified_or_sender_layout (sp-storage, sp-replica)
13. erasure_ack_before_reclamation           (sp-storage, sp-replica)
14. stale_snapshot_no_withdraw_ack           (sp-storage, sp-replica)

Usage from repository root on a lab VM:

    python3 qualification/mutants/phase2_ordering.py --list --verify-matches
    python3 qualification/mutants/phase2_ordering.py [--only NAME]... [--timeout SECONDS]
"""

import argparse
import json
import os
import re
import signal
import subprocess
import sys
import time

# (name, rule it breaks, file, text to find, replacement, packages)
MUTANTS = [
    (
        "persist_after_send",
        "no message of a Ready leaves before that Ready is durably persisted (strict PR-2)",
        "crates/sp-replica/src/node.rs",
        """            if needs_persist {
                let written_last_index = entries.last().map(|e| e.index);
                let snapshot_index = snapshot.as_ref().map(|s| s.get_metadata().index);
                self.ready_queue.push(PendingReady {
                    number,
                    needs_wal: true,
                    held_messages: all_messages,
                    held_read_states: read_states,
                    written_last_index,
                    snapshot_index,
                });""",
        """            if needs_persist {
                let written_last_index = entries.last().map(|e| e.index);
                let snapshot_index = snapshot.as_ref().map(|s| s.get_metadata().index);
                for msg in all_messages {
                    out.push(Action::Send {
                        to: msg.to,
                        message: msg,
                    });
                }
                self.ready_queue.push(PendingReady {
                    number,
                    needs_wal: true,
                    held_messages: Vec::new(),
                    held_read_states: read_states,
                    written_last_index,
                    snapshot_index,
                });""",
        ("sp-replica",),
    ),
    (
        "follower_ack_before_persist",
        "a follower never emits MsgAppendResponse before its entries and hard state are persisted",
        "crates/sp-replica/src/node.rs",
        """            let mut all_messages = rd.take_messages();
            all_messages.extend(rd.take_persisted_messages());""",
        """            let mut all_messages = rd.take_messages();
            all_messages.extend(rd.take_persisted_messages());
            let mut held = Vec::with_capacity(all_messages.len());
            for msg in all_messages {
                if msg.get_msg_type() == MessageType::MsgAppendResponse {
                    out.push(Action::Send {
                        to: msg.to,
                        message: msg,
                    });
                } else {
                    held.push(msg);
                }
            }
            let all_messages = held;""",
        ("sp-replica",),
    ),
    (
        "leader_counts_own_before_persist",
        "leader never counts its own unpersisted entry before WAL certification (on_persist_ready)",
        "crates/sp-replica/src/node.rs",
        """                out.push(Action::Persist {
                    generation: self.owner_generation,
                    number,
                    snapshot,
                    entries,
                    hard_state: hs,
                    must_sync,
                });""",
        """                if self.role() == StateRole::Leader {
                    let _ = self.node.on_persist_ready(number);
                }
                out.push(Action::Persist {
                    generation: self.owner_generation,
                    number,
                    snapshot,
                    entries,
                    hard_state: hs,
                    must_sync,
                });""",
        ("sp-replica",),
    ),
    (
        "apply_before_commit",
        "entries are applied only after they are committed and locally persisted",
        "crates/sp-replica/src/node.rs",
        """            // Committed entries returned in `Ready` are guaranteed `<= min(committed, persisted)`
            // because `max_apply_unpersisted_log_limit == 0` is enforced by `SeamedNode`.
            let mut dispatched_apply = false;""",
        """            // Mutant: dispatch Action::Apply for uncommitted entries before commit.
            if !entries.is_empty() && committed_entries.is_empty() {
                out.push(Action::Apply {
                    generation: self.owner_generation,
                    entries: entries.clone(),
                });
            }
            let mut dispatched_apply = false;""",
        ("sp-replica",),
    ),
    (
        "advance_apply_before_durable",
        "advance_apply_to is called only after durable metadata apply completes",
        "crates/sp-replica/src/node.rs",
        """                if !to_apply.is_empty() {
                    dispatched_apply = true;
                    out.push(Action::Apply {
                        generation: self.owner_generation,
                        entries: to_apply,
                    });
                }""",
        """                if !to_apply.is_empty() {
                    dispatched_apply = true;
                    let _ = self.node.advance_apply_to(self.apply_dispatched_upto);
                    out.push(Action::Apply {
                        generation: self.owner_generation,
                        entries: to_apply,
                    });
                }""",
        ("sp-replica",),
    ),
    (
        "commit_previous_term_by_count",
        "proposals commit only when entry term matches proposed term, never by index count alone",
        "crates/sp-replica/src/fence.rs",
        """        for mut p in entries.drain(..) {
            if p.term != entry_term {
                self.token_to_index.remove(&p.token);
                resolved.push((p.token, Outcome::not_committed(Cause::NoLeader)));
            } else {
                p.committed = true;
                kept.push(p);
            }
        }""",
        """        for mut p in entries.drain(..) {
            let _ = entry_term;
            p.committed = true;
            kept.push(p);
        }""",
        ("sp-replica",),
    ),
    (
        "stale_term_ack_counted",
        "a deposed leader or stale term never releases a proposal as Applied",
        "crates/sp-replica/src/fence.rs",
        """                    } else if role == StateRole::Leader && current_term == p.term && !p.deposed {
                        self.token_to_index.remove(&p.token);
                        resolved.push((
                            p.token,
                            Outcome::Applied(CommittedPosition {
                                term: p.term,
                                index: p.index,
                            }),
                        ));""",
        """                    } else if role == StateRole::Leader || current_term != p.term || p.deposed {
                        self.token_to_index.remove(&p.token);
                        resolved.push((
                            p.token,
                            Outcome::Applied(CommittedPosition {
                                term: p.term,
                                index: p.index,
                            }),
                        ));""",
        ("sp-replica",),
    ),
    (
        "read_index_without_quorum",
        "Safe ReadIndex requires a live quorum heartbeat round in the current term",
        "crates/sp-replica/src/node.rs",
        """        self.sync_storage_meta();
        let ctx = self.reads.begin_for_node(token, self.id, term, is_leader);
        if self.node.read_index(ctx).is_err() {
            self.reads.cancel(token);
            out.push(Action::ReadFailed {
                token,
                fault: Fault::at(Stage::NotCommitted, Cause::Untyped),
            });
            return;
        }
        self.drain_ready(out);""",
        """        let _ = is_leader;
        out.push(Action::ReadReady {
            token,
            index: self.applied,
            term,
        });""",
        ("sp-replica",),
    ),
    (
        "lost_leader_call_dedup",
        "leader-call retries return their original durable receipt via idempotency dedup",
        "crates/sp-replica/src/call.rs",
        """        // 4. Durable idempotency lookup (`O104-2` + `C05-15`):
        //    Even when already applied, release the cached receipt ONLY after a live Safe
        //    ReadIndex quorum observation so a partitioned or deposed leader answers nothing!
        if let Some(existing) = self.recorded.get(&map_key) {""",
        """        // Mutant: bypass durable leader-call idempotency dedup lookup.
        let _ = self.recorded.get(&map_key);
        if let Some(existing) = None::<&RecordedEffect> {""",
        ("sp-replica",),
    ),
    (
        "reservation_refunded_on_timeout",
        "unconfirmed or unfenced reservation cancellation is refused; TTL/timeout never refunds",
        "crates/sp-control/src/reserve.rs",
        """    if ev.reservation_id != res.reservation_id
        || ev.slot != res.slot
        || !ev.linearizable
        || ev.fence_index == 0
        || ev.read_index < ev.fence_index
    {
        return Err(Cause::Invalid(InvalidReason::Batch));
    }""",
        """    if ev.reservation_id != res.reservation_id || ev.slot != res.slot {
        return Err(Cause::Invalid(InvalidReason::Batch));
    }""",
        ("sp-control",),
    ),
    (
        "barrier_skipped_for_unavailable_group",
        "a fencing or deletion saga cannot complete while any target slot has not recorded its barrier",
        "crates/sp-control/src/apply.rs",
        """            } else if saga.phase != SagaPhase::Fencing || !saga.all_barriers_recorded() {
                // C12-9: unavailable slot / missing barrier blocks completion, never silently skips!
                Err(Cause::Conflict)""",
        """            } else if saga.phase != SagaPhase::Fencing {
                // Mutant: allow completion while a data group has not recorded its barrier.
                Err(Cause::Conflict)""",
        ("sp-control",),
    ),
    (
        "snapshot_installed_unverified_or_sender_layout",
        "snapshot install verifies manifest digest and required tables and never adopts sender layout",
        "crates/sp-storage/src/snapshot_install.rs",
        """        // 3. Verify canonical manifest digest against transfer_id.digest.
        if sha256(&manifest_bytes) != tid.digest {
            return Err(SnapshotInstallError::DigestMismatch);
        }""",
        """        // Mutant: skip manifest digest verification during snapshot install.
        let _ = (&manifest_bytes, &tid.digest);""",
        (("sp-storage", ("--test", "snapshot_install")), ("sp-storage", ()), ("sp-replica", ())),
    ),
    (
        "erasure_ack_before_reclamation",
        "voter erasure ack is emitted only after superseded files are reclaimed and local debt clears",
        "crates/sp-storage/src/erase_voter.rs",
        """        if self.phase != ErasePhase::Reclaimed
            || self.local_debt
            || !self.staged_stale_dirs.is_empty()
        {
            return None;
        }
        if self.own_reclaimed
            != Some((self.incarnation, self.file_generation, self.install_counter))
        {
            return None;
        }""",
        """        // Mutant: emit erasure ack as soon as Switched, before reclamation completes.
        if !matches!(self.phase, ErasePhase::Switched | ErasePhase::Reclaimed) {
            return None;
        }""",
        (
            ("sp-storage", ("--lib", "erase_voter::tests")),
            ("sp-storage", ("--test", "erase_voters")),
            ("sp-storage", ()),
            ("sp-replica", ()),
        ),
    ),
    (
        "stale_snapshot_no_withdraw_ack",
        "installing a snapshot withdraws any standing voter erasure acknowledgement",
        "crates/sp-storage/src/erase_voter.rs",
        """        let withdrawn = self.standing_ack.take();
        self.own_reclaimed = None;""",
        """        // Mutant: install snapshot without withdrawing standing erasure ack.
        let withdrawn: Option<VoterErasureAck> = None;""",
        (
            ("sp-storage", ("--lib", "erase_voter::tests")),
            ("sp-storage", ("--test", "erase_voters")),
            ("sp-storage", ()),
            ("sp-replica", ()),
        ),
    ),
]


def run(cmd, timeout):
    """(exit code, output, timed out): kills the whole process group on timeout."""
    child = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True
    )
    try:
        output, _ = child.communicate(timeout=timeout)
        return child.returncode, output, False
    except subprocess.TimeoutExpired:
        os.killpg(child.pid, signal.SIGKILL)
        output, _ = child.communicate()
        return child.returncode, output, True


def package_names(packages):
    names = []
    for entry in packages:
        pkg = entry[0] if isinstance(entry, tuple) else entry
        if pkg not in names:
            names.append(pkg)
    return names


def verify_matches(chosen):
    ok = True
    for name, rule, path, find, _, packages in chosen:
        if not os.path.isfile(path):
            print(f"{name}: MISSING FILE {path}")
            ok = False
            continue
        with open(path, encoding="utf-8", newline="") as f:
            text = f.read()
        count = text.count(find)
        status = "OK (1 match)" if count == 1 else f"ERROR ({count} matches)"
        print(f"{name}\t{','.join(package_names(packages))}\t{path}\t{status}\t{rule}")
        if count != 1:
            ok = False
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", action="append", default=[])
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--verify-matches", action="store_true")
    ap.add_argument("--timeout", type=int, default=2400, help="seconds one mutant's test run may take")
    ap.add_argument("--json-out", help="optional path to write structured JSON results")
    args = ap.parse_args()

    chosen = [m for m in MUTANTS if not args.only or m[0] in args.only]
    if args.only and not chosen:
        print(f"ERROR: no mutants matched --only={args.only}", file=sys.stderr)
        return 2

    if args.verify_matches:
        ok = verify_matches(chosen)
        print(f"verified {len(chosen)} mutant(s): {'ALL UNIQUE' if ok else 'FAILED'}")
        return 0 if ok else 2

    if args.list:
        for name, rule, path, _, _, packages in chosen:
            print(f"{name}\t{','.join(package_names(packages))}\t{path}\t{rule}")
        return 0

    survived = 0
    hung = 0
    unviable = 0
    results = []
    for name, rule, path, find, replace, packages in chosen:
        with open(path, encoding="utf-8", newline="") as f:
            original = f.read()
        if original.count(find) != 1:
            print(f"{name}: ERROR the text to replace occurs {original.count(find)} times in {path}")
            return 2
        start = time.time()
        verdict = "SURVIVED"
        caught_by = []
        status = "SURVIVED"
        try:
            with open(path, "w", encoding="utf-8", newline="") as f:
                f.write(original.replace(find, replace))
            for entry in packages:
                if isinstance(entry, tuple):
                    package, extra_args = entry
                else:
                    package, extra_args = entry, ()
                code, output, timed_out = run(
                    ["cargo", "test", "-p", package, "--release", "--locked", "--offline", *extra_args],
                    args.timeout,
                )
                built = "could not compile" not in output and "error[E" not in output
                failed = sorted(set(re.findall(r"^test (\S+) \.\.\. FAILED$", output, re.M)))
                finished = set(re.findall(r"^test (\S+) \.\.\. (?:ok|FAILED|ignored)", output, re.M))
                waiting = sorted(
                    set(re.findall(r"^test (\S+) has been running for over \d+ seconds$", output, re.M))
                    - finished
                )
                hung_tests = ", ".join(waiting) or "none named by libtest"
                if timed_out and failed:
                    verdict = (
                        f"CAUGHT ({package}) by "
                        + ", ".join(failed[:4])
                        + f" (hung after {args.timeout}s: {hung_tests})"
                    )
                    caught_by = failed[:4]
                    status = "CAUGHT"
                    break
                if timed_out:
                    verdict = f"HUNG ({package}, killed after {args.timeout}s: {hung_tests})"
                    status = "HUNG"
                    break
                if not built:
                    verdict = f"UNVIABLE ({package}, does not compile)"
                    status = "UNVIABLE"
                    break
                if code != 0:
                    verdict = f"CAUGHT ({package}) by " + (", ".join(failed[:4]) or "a failing test binary")
                    caught_by = failed[:4]
                    status = "CAUGHT"
                    break
        finally:
            with open(path, "w", encoding="utf-8", newline="") as f:
                f.write(original)

        elapsed = round(time.time() - start, 1)
        if status == "SURVIVED":
            survived += 1
        elif status == "HUNG":
            hung += 1
        elif status == "UNVIABLE":
            unviable += 1
        results.append(
            {
                "name": name,
                "status": status,
                "verdict": verdict,
                "caught_by": caught_by,
                "packages": package_names(packages),
                "file": path,
                "rule": rule,
                "seconds": elapsed,
            }
        )
        print(f"{name}: {verdict} [{elapsed:.0f}s] ({rule})", flush=True)

    summary = f"{len(chosen)} mutants, {survived} survived, {hung} hung, {unviable} unviable"
    print(summary)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8", newline="\n") as f:
            json.dump(
                {
                    "mutants": len(chosen),
                    "survived": survived,
                    "hung": hung,
                    "unviable": unviable,
                    "results": results,
                },
                f,
                indent=2,
            )
            f.write("\n")
    return 1 if survived or hung or unviable else 0


if __name__ == "__main__":
    sys.exit(main())
