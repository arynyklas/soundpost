<!-- Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0 -->
# Soundpost Rust Rewrite — Phase 4 Detailed Implementation Plan

**Date:** 2026-12-05
**Predecessor gate:** Phase 3 exit gate PASSED (`f0196689`, all Phase 3 auth/ingest/HTTP/runtime/CLI/diffref/SDK/e2e gates green).
**Scope:** Replace Go query, primitive, rules, and conformance packages with Rust crates `sp-gofmt`, `sp-goregex`, `sp-gotemplate`, `sp-gojson`, `sp-query`, `sp-rules`, `sp-conformance`, and `soundpost-querycheck`, plus shared pinned timezone support in `sp-model::timezone`.

---

## Global Rules for Phase 4

- Full PromQL (`promql-prometheus-3.1.0`, `promql-prometheus-3.13.5`) and LogQL (`logql-loki-3.5.2`) language semantics behind Soundpost's own contracts and result envelopes (`R00-1`, `R04-1`).
- Independently authored Apache-2.0 implementation and test suites; zero AGPL Loki code or corpus translation (`R00-3`).
- Zero new third-party crates beyond the `R-43` locked vendored set; zero `unsafe` across all Phase 4 crates.
- All timezone formatting, parsing, and evaluation uses the pinned Go 1.24.5 `zoneinfo.zip` embedded in `sp-model::timezone` (`O68-1`), never host `/usr/share/zoneinfo`.
- Query and rule cores (`sp-gofmt`, `sp-goregex`, `sp-gotemplate`, `sp-gojson`, `sp-query`, `sp-rules`) keep pure sans-IO cores runnable under `sp-sim`.
- Per controller ruling `R-50`, Phase 1/2 lab re-qualification refreshes once after Phases 4–6 freeze the shared lower crates and again in Phase 8 without weakening `xtask/src/qualification.rs`.

---

## Phase 4 Tasks (4.1 – 4.9)

### Task 4.1: Phase 4 Foundation, `sp-model::timezone` & Obligation Itemization
- Embed pinned Go 1.24.5 `zoneinfo.zip` (SHA-256 `58b3770b2c2216eaa856c18464dcac90bcb8547764e40ef660ef3b0f19cd43d0`) in `crates/sp-model/src/timezone.rs` with zero-unsafe pure-Rust ZIP and TZif v1/v2/v3 + POSIX TZ footer parsing, `ZoneDb::global()`, `Zone::load()`, `Zone::offset_at()`, and `Zone::resolve_local()` distinguishing `Unique`, `Ambiguous` (DST fall-back fold), and `Gap` (DST spring-forward gap) (`O68-1`).
- Create workspace crate skeletons for `sp-gofmt`, `sp-goregex`, `sp-gotemplate`, `sp-gojson`, `sp-query`, `sp-rules`, `sp-conformance`, and `soundpost-querycheck`.
- Register `plan4` and ruling `R-50`, itemize all 29 `P4` inventory rows into `4.1`–`4.9`, and register Phase 4 exit-gate rows `I-g4-1`..`I-g4-3`.

### Task 4.2: Owned Go Compatibility Primitives (`sp-gofmt`, `sp-goregex`, `sp-gotemplate`, `sp-gojson`)
- Implement pure sans-IO Go-semantics primitives with zero AGPL code (`D8-2`, `R00-3`):
  - `sp-gofmt`: Go `strconv.FormatFloat` / `fmt.Sprintf` / duration / time formatting and parsing over `sp-model::timezone`.
  - `sp-goregex`: linear-time RE2 / Go `regexp` NFA engine with UTF-8 and syntax parity.
  - `sp-gotemplate`: Go `text/template` parser and evaluator with strict function whitelist and explicit output, step, and recursion limits (failing cleanly rather than fabricating output).
  - `sp-gojson`: Go `encoding/json` and LogQL `json`/`logfmt` extraction semantics.
- Differentially fuzz every primitive against the exact pinned upstream Go standard-library release (10^6 cases per primitive, 0 differences).

### Task 4.3: PromQL Lexer, Parser, Type Checker & Pinned Profile Manifests (`sp-query`)
- Implement owned PromQL lexer, parser, AST, and static type checker supporting versioned pinned manifests for `promql-prometheus-3.1.0`, `promql-prometheus-3.13.5`, and `logql-loki-3.5.2` (`D8-1`, `R00-1`).
- Ensure every profile declares exact features, flags, limits, and normalization rules; unimplemented gates fail closed.

### Task 4.4: PromQL Planner, Evaluator, Native Histograms & Exact Nanosecond Semantics (`sp-query`)
- Implement full PromQL evaluation: all functions, typing, native and classic histograms with the approved bounds table, exact nanosecond sample membership without rounding (`O6-2`), stale markers, counter resets, label matchers, lookback deltas, subqueries, `@` modifiers, offsets, gated extensions, version-specific answers (`D8-3`), and `count_values` multiset comparison semantics (`O71-1`).
- Prove shared range scans produce results identical to per-step evaluation.

### Task 4.5: LogQL Lexer, Parser, Pipeline Stages, Templates, Pattern/IP & Aggregations (`sp-query`)
- Independently author the LogQL lexer, parser, planner, and executor for `logql-loki-3.5.2` (`D8-4`): stream selectors, line filters, `json`/`logfmt`/`regexp`/`pattern`/`unpack` parsers, IP operators, `line_format`/`label_format` over `sp-gotemplate`, structured metadata, `unwrap`, range and vector aggregations, evaluation grids, and live-tail gaps.
- Implement limited-result merge using memory proportional to the limit (`O(limit)`) and map cancelled, timeout, and quota faults into owned LogQL fault-category error classes (`O22-1`).
- Track configuration-phase LogQL obligations against the separately pinned configuration-phase oracle (`O29-1`).

### Task 4.6: Query Admission, Budgets, Scoped Epoch Cache, Live Revalidation & `QueryBackend` (`sp-query`, `sp-httpapi`, `sp-app`)
- Implement sans-IO query admission and scheduler with defaults 16 running, 8 per organization, 4 per principal, and 1 GiB query memory pool (`O106-1`); default per-query budget of 30 s, 256 MiB, and 5 million returned samples or logs with cancellation releasing iterators, temp files, RPCs, and memory (`D13-5`).
- Enforce the `C06-1` contract envelope, project-local execution with immutable admission-rendered safe log lines (`D8-5`), deterministic project-ID result ordering and non-widening optional fields (`O24-1`).
- Implement bounded scoped query and index-block caches keyed by `(org, visibility_fingerprint, policy_epoch)` without shard topology, verified against current org policy epoch on every hit, isolating restricted-source caches (`D4-7`), labelling cached answers with computation timestamp (`O51-1`), and dropping affected entries on erasure.
- Prove live-event auth revalidation stays under 20% of one core at 1,000 events/s (`O25-1`) and plug `QueryBackend` into `sp-httpapi` and `sp-app`.

### Task 4.7: Fenced Rule Engine & Recording/Alert Scheduler (`sp-rules`, `sp-control`, `sp-httpapi`, `sp-app`)
- Implement sans-IO fenced rule scheduler and evaluator (`C07-6`, `D8-8`): immutable evaluation timestamps, leader fencing so only the first committed payload at `(rule, version, at)` produces effects, atomic persistence of recording and condition intents with fence and state, workers emitting through normal admission with stable IDs.
- Enforce `AllowPartial = false` for every alert rule (`D7.2-12`), alert states including `for`, recovery holds, and explicit `unknown`/`error` states rather than implicit recovery.
- Persist per-rule commits in `sp-control` whose bytes and decodes do not depend on total state, sustaining 100 evaluations/min under 100 rec/s ingest (`O108-1`), and plug `RulesBackend` into `sp-httpapi` and `sp-app`.

### Task 4.8: Conformance Adapter & CLI (`sp-conformance`, `soundpost-querycheck`)
- Build the semantic oracle conformance adapter (`C06-4`, `D8-9`, `R04-1`) enumerating every grammar construct, function, pipeline stage, and gated extension against isolated digest-locked upstream oracle binaries, with zero upstream production forwarding.
- Label any native-reference build observations explicitly so they never substitute for digest-locked OCI image campaign rows (`O63-1`).
- Implement the `soundpost-querycheck` CLI binary.

### Task 4.9: Phase 4 Exit Gate — Primitive Diff-Fuzz 10^6, 8/8 Locked OCI Oracle Matrix & Rules Under Ingest
- Run primitive differential fuzzing (10^6 cases per primitive, 0 diffs) and Phase 4 crates `cargo test --release` ×3 + ThreadSanitizer (`I-g4-1`).
- Execute the full 8/8 locked OCI oracle matrix (PromQL 3.1.0, 3.13.5, LogQL 3.5.2, and configuration-phase oracle) with 0 mismatches (`O109-11`, `I-g4-2`).
- Run 24-hour 1 GiB/signal scan under ingest with 10 interactive queries (p95 < 2 s) and 100 rules/min (`D13-3`, `I-g4-3`) plus `sp-diffref` over Phase 4 routes and `cargo xtask obligations run --phase 4`.
