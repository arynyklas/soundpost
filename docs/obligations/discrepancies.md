<!-- Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0 -->
# Discrepancies

Differences found between the frozen Go reference (a difference detector, decision D110) and the Rust build, each ruled against spec text. The format and the rules are in [README.md](README.md#discrepancies). A record is added when its ruling is made; `cargo xtask obligations check` fails on a record whose ruling is not one of the exact forms, whose spec text does not resolve, or whose obligation and regression test do not match (the regression test must be a test that cites the obligation, so the phase gate runs it).

No discrepancy has been recorded yet. Task 0.5 records the outcome of its Go source-digest comparison here, and Task 1.1 the outcome of running its canonical vectors through the Go reference.

| ID | observation | spec text | ruling | obligation | regression test |
|---|---|---|---|---|---|
