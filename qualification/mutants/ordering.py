#!/usr/bin/env python3
# Copyright 2026 Aryn Yklas
# SPDX-License-Identifier: Apache-2.0
"""The hand-written ordering mutants of Task 1.9 Step 4 (obligation I-camp-3), run against the storage tests.

`cargo-mutants` mutates values and operators; it never swaps the order of two durability steps. Each mutant here breaks
one ordering rule of the write path in the way a plausible edit would: the reply released before a sync, before the
apply commit, a cursor that names the wrong entry, a deny fence not revalidated, a tail dropped as torn without proof.
A mutant is replaced into the source text (the text to find must occur exactly once), the package tests run, and the
mutant is CAUGHT when they fail and SURVIVED when they pass (a defect in the tests: write the test, show it red against
the mutant, keep it). The source file is restored afterwards.

Run on a lab VM, in a checkout that is a scratch copy (`vm.py start --lane <lane> ...`), from the repository root:

    python3 qualification/mutants/ordering.py [--only NAME]... [--list] [--timeout SECONDS]

It needs the pinned toolchain on PATH and runs `cargo test --release --locked --offline`. A run that outlives
`--timeout SECONDS` (default 2400) is killed with its process group and reported HUNG; HUNG, SURVIVED and UNVIABLE all
make the exit code nonzero (a hung test suite did not kill the mutant by an assertion).
"""

import argparse
import os
import re
import signal
import subprocess
import sys
import time

# (name, rule it breaks, file, text to find, replacement, package)
MUTANTS = [
    (
        "release_before_frames_sync",
        "the frontier is written after the frames it names are synced",
        "crates/sp-storage/src/wal/core.rs",
        """                steps.push_back(Step::Write {
                    segment,
                    offset,
                    bytes,
                });
                steps.push_back(Step::Sync(segment));
""",
        """                steps.push_back(Step::Write {
                    segment,
                    offset,
                    bytes,
                });
""",
        "sp-storage",
    ),
    (
        "release_before_frontier_sync",
        "a batch is certified (and so released) only after its frontier slot is synced",
        "crates/sp-storage/src/wal/core.rs",
        """        steps.push_back(Step::SyncFrontier);
""",
        "",
        "sp-storage",
    ),
    (
        "release_before_apply_commit",
        "a reply is released only for a cut the metadata transaction has committed",
        "crates/sp-storage/src/group.rs",
        "if self.latched || cut > self.applied || cut <= self.published {",
        "if self.latched || cut <= self.published {",
        "sp-storage",
    ),
    (
        "wrong_cursor_receipt",
        "the receipt of an entry carries the cursor of that entry",
        "crates/sp-storage/src/apply.rs",
        """                    Cursor {
                        group: self.group,
                        index: entry.index,
                    },
""",
        """                    Cursor {
                        group: self.group,
                        index: entry.index + 1,
                    },
""",
        "sp-storage",
    ),
    (
        "wrong_cursor_applied",
        "the applied cut the metadata transaction stores is the last entry of the cohort",
        "crates/sp-storage/src/store.rs",
        """                    index: staged.cut,
                    term: staged.term,
""",
        """                    index: staged.cut.saturating_sub(1),
                    term: staged.term,
""",
        "sp-storage",
    ),
    (
        "wrong_cursor_cohort",
        "a cohort commits the cut of the last entry it holds, whatever its size",
        "crates/sp-storage/src/group.rs",
        "self.meta_inflight = Some((id, self.commit));",
        "self.meta_inflight = Some((id, self.applied + 1));",
        "sp-storage",
    ),
    (
        "skipped_deny_revalidation_release",
        "the release check reads the published deny epoch in the step that releases",
        "crates/sp-storage/src/group.rs",
        """            || self.deny.denies(op.org, op.project)
""",
        "",
        "sp-storage",
    ),
    (
        "skipped_deny_revalidation_apply",
        "apply decides a batch again against the fences ordered before it",
        "crates/sp-storage/src/apply.rs",
        "if current.rejects(&batch) {",
        "if false && current.rejects(&batch) {",
        "sp-storage",
    ),
    (
        "tail_as_torn_without_proof_frame",
        "a frame that fails inside the proven prefix is corruption, never a torn tail",
        "crates/sp-storage/src/wal/recover.rs",
        "        let frame = read_frame_at(disk, file, len, at, unit).map_err(fault)?;\n",
        """        let frame = match read_frame_at(disk, file, len, at, unit) {
            Ok(frame) => frame,
            Err(FrameFault::Corrupt(_)) => {
                state.tail = (segment, offset);
                state.tail_len = len;
                return Ok(());
            }
            Err(other) => return Err(fault(other)),
        };
""",
        "sp-storage",
    ),
    (
        "tail_as_torn_without_proof_short",
        "a segment that ends inside the proven prefix is corruption, never a torn tail",
        "crates/sp-storage/src/wal/recover.rs",
        "            return Err(corrupt(Corruption::SegmentShort { segment, offset }));\n",
        """            state.tail = (segment, offset);
            state.tail_len = len;
            return Ok(());
""",
        "sp-storage",
    ),
]


def run(cmd, timeout):
    """(exit code, output, timed out): a run that exceeds `timeout` seconds is killed with its whole process group."""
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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", action="append", default=[])
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--timeout", type=int, default=2400, help="seconds one mutant's test run may take")
    args = ap.parse_args()
    if args.list:
        for name, rule, path, _, _, package in MUTANTS:
            print(f"{name}\t{package}\t{path}\t{rule}")
        return 0
    chosen = [m for m in MUTANTS if not args.only or m[0] in args.only]
    survived = 0
    hung = 0
    unviable = 0
    for name, rule, path, find, replace, package in chosen:
        with open(path, encoding="utf-8", newline="") as f:
            original = f.read()
        if original.count(find) != 1:
            print(f"{name}: ERROR the text to replace occurs {original.count(find)} times in {path}")
            return 2
        start = time.time()
        try:
            with open(path, "w", encoding="utf-8", newline="") as f:
                f.write(original.replace(find, replace))
            code, output, timed_out = run(
                ["cargo", "test", "-p", package, "--release", "--locked", "--offline"], args.timeout
            )
        finally:
            with open(path, "w", encoding="utf-8", newline="") as f:
                f.write(original)
        built = "could not compile" not in output and "error[E" not in output
        failed = sorted(set(re.findall(r"^test (\S+) \.\.\. FAILED$", output, re.M)))
        # libtest names a test that runs over 60 s ("test X has been running for over 60 seconds"); one of them that
        # never printed a result line is a test that hung under the mutant.
        finished = set(re.findall(r"^test (\S+) \.\.\. (?:ok|FAILED|ignored)", output, re.M))
        waiting = sorted(set(re.findall(r"^test (\S+) has been running for over \d+ seconds$", output, re.M)) - finished)
        hung_tests = ", ".join(waiting) or "none named by libtest"
        if timed_out and failed:
            # Some tests failed by an assertion before the run was killed: the mutant is caught. The tests that wait
            # for a state the mutant never reaches do not finish; list them, it is not a survivor.
            verdict = (
                "CAUGHT by "
                + ", ".join(failed[:4])
                + f" (hung and killed after {args.timeout}s: {hung_tests})"
            )
        elif timed_out:
            verdict = f"HUNG (killed after {args.timeout}s: the tests did not fail, they did not finish: {hung_tests})"
            hung += 1
        elif not built:
            verdict = "UNVIABLE (does not compile)"
            unviable += 1
        elif code != 0:
            verdict = "CAUGHT by " + (", ".join(failed[:4]) or "a failing test binary")
        else:
            verdict = "SURVIVED"
            survived += 1
        print(f"{name}: {verdict} [{time.time() - start:.0f}s] ({rule})", flush=True)
    print(f"{len(chosen)} mutants, {survived} survived, {hung} hung, {unviable} unviable")
    return 1 if survived or hung or unviable else 0


if __name__ == "__main__":
    sys.exit(main())
