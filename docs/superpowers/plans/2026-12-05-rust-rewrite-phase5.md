<!-- Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0 -->
# Soundpost Rust Rewrite — Phase 5 Detailed Implementation Plan

**Date:** 2026-12-05
**Predecessor gate:** Phase 3 exit gate PASSED (`f0196689`); executes in parallel with Phases 4 and 6 per controller ruling `R-49`.
**Scope:** Replace Go traces, error grouping, issues, jobs, incidents, notifications/outbox, private artifacts, sandboxed symbolication, session replay, retention/legal holds, encrypted S3 backup/restore, and full console APIs with Rust crates `sp-workflow`, `sp-artifacts`, and `soundpost-symbolicate`, plus TLA+ models `OutboxFencedClaim` and `BackupRestoreAuthority`.

---

## Global Rules for Phase 5

- Zero new third-party crates beyond the `R-43` locked vendored set (`ring` for HMAC-SHA256 webhooks/S3 SigV4 and AES-256-GCM encrypted backup bundles; `tokio-rustls` for owned SMTP/Telegram/S3 egress with SSRF IP-pinning).
- `#![forbid(unsafe_code)]` across `sp-workflow` and `sp-artifacts`; ONLY `soundpost-symbolicate` overrides `unsafe_code = "deny"` for scoped seccomp/rlimit sandboxing.
- Per controller ruling `R-49`, reuse Phase 2's `TwoSlotControl` (31.8M states) for quota-reservation and C12 deletion-barrier saga safety; author new TLC-verified TLA+ models `OutboxFencedClaim` and `BackupRestoreAuthority`.
- All schedule-key DST gap/fold handling (`C07-5`) and recipient-zone 09:00 digest scheduling (`C08-3`) use `sp-model::timezone` (`O68-1`), never host zoneinfo.
- Per controller ruling `R-50`, Phase 1/2 lab re-qualification refreshes once after Phases 4–6 freeze the shared lower crates and again in Phase 8 without weakening `xtask/src/qualification.rs`.

---

## Phase 5 Tasks (5.1 – 5.8)

### Task 5.1: Phase 5 Foundation, `sp-control` Per-Record Workflow Books & TLA+ Models (`OutboxFencedClaim`, `BackupRestoreAuthority`)
- Create workspace crate skeletons for `sp-workflow`, `sp-artifacts`, and `soundpost-symbolicate` (`unsafe_code = "deny"`), register `plan5` and itemize all 77 `P5` rows into `5.1`–`5.8`, and register exit-gate rows `I-g5-1`..`I-g5-3`.
- Extend `sp-control` per-record storage framework (`O84-2`, `O85-2`, `O46-2`) for rule, issue, job, incident, delivery, artifact, replay-index, and legal-hold tables so commit cost does not scale with total state.
- Author and verify TLA+ models `models/outbox/OutboxFencedClaim.tla` and `models/backup/BackupRestoreAuthority.tla` with invariants, mutants, and witnesses checked by `cargo xtask models check`.

### Task 5.2: Traces, Error Grouping v1, Issues & Deterministic Job Reducer (`sp-workflow`)
- Implement critical-path trace analysis accounting for concurrency, clock uncertainty, and missing spans, plus error occurrence export independent of trace sampling (`D9-3`, `R06-1`).
- Implement Error grouping v1 (SHA-256 over org, project, grouping version, exception class, up to 8 normalized in-app frames, and approved error code; no raw message grouping; audited migrations `D9-4`).
- Implement issue evidence, fingerprints, command-ID/versioned actions, release windows, partial-order release ancestry, and resolution frontier (`C07-4`, `D11-2`).
- Implement deterministic job reducer (`C07-5`, `D9-6`, `O26-1`, `P-ingest-2`): schedule keys `(utc_instant, zone, fold)` via `sp-model::timezone`, DST gaps/folds, overlap/grace/cancellation defaults, clock-skew rejection, immutable terminal attempts checked at proposal and apply, health separated from historical failure, and state bounds (`O37-1`).

### Task 5.3: Incident Reducer, Urgency Policy, Snooze/Maintenance & Service Health (`sp-workflow`)
- Implement pure incident reducer (`C08-1`, `D11-1`, `R12-1`, `R02-1`): separate human status, condition freshness, impact and ACK revisions, snooze and maintenance, stale-version conflict, idempotent command replay, monotonic sequence/epoch ordering, and condition severity mapping (`O27-1`).
- Implement default urgency and notification policy (`C08-3`, `D11-3`, `D11-4`, `R13-1`, `R14-1`): 5-minute window, critical code / >=5% rate with >=20 ops and >=5 occurrences / qualifying regression, missing-denominator count-based queue entry, 15-minute then hourly reminders, ACK pausing reminders only while worse impact re-notifies, recipient-zone 09:00 digest, visible missing-channel failures, and reasoned expiring <=7d snooze/maintenance (`D11-5`).
- Derive services, environments, health, and releases strictly from active source policies, linked rules, and stored conditions/incidents while keeping delivered data of revoked/retired/closing sources readable until deleted (`O9-1`, `O11-1`, `O17-1`, `O18-1`).

### Task 5.4: Durable Fenced Outbox, Lifecycle Evidence Journal & Notification Delivery (`sp-workflow`)
- Implement control-transaction outbox, atomic worker cursor checkpointing, and the 90-day lifecycle evidence journal with explicit durable gap before expiry and backpressure when a gap cannot commit (`C05-7`, `D12-9`, verified against `OutboxFencedClaim`).
- Implement scoped, leader-fenced outbox claim and completion with `accepted`, `retry`, `terminal`, and `unknown` outcomes where `unknown` stays visible with its delivery ID and repeats after provider acceptance are surfaced (`C08-2`, `D7.2-5`, `O110-9`, verified against `OutboxFencedClaim` and `sp-sim`).
- Implement bounded retries (12 attempts / 24 h, jittered 1 s–15 min honoring `Retry-After`, 408/5xx reusing delivery ID `O36-1`), HMAC-SHA256 signed webhooks (timestamp + delivery ID + exact body, 5-minute freshness window), owned SMTP and Telegram senders over SSRF-validating egress with redirects disabled (`C08-4`, `D11-6`), and org-admin destination management (`O30-1`).

### Task 5.5: Private Artifacts, Sandboxed Symbolicator & Session Replay (`sp-artifacts`, `soundpost-symbolicate`)
- Implement canonical private artifact upload/read endpoints (`C07-1`, `C11-3`, `D9-5`, `P-artifacts-1`..`P-artifacts-3`, `O34-1`): token or session+same-origin+CSRF auth, multipart upload (<=16 KiB strict manifest + exact file, size/hash verified before reservation, bounds, `sourcesContent` stripped by default / separate `raw.read` blob), closed JSON read (`read`/`sources`) revalidating before every stream release, and 256 KiB fragments in root owner's slot through replicated storage with durable quota tokens, terminal cancel fences without refund, and GC proofs (`C07-2`, `P-artifacts-4`).
- Implement seccomp-sandboxed `soundpost-symbolicate` subprocess resolving V8, JavaScriptCore, and SpiderMonkey stacks from uploaded source maps without fetching runtime URLs (`D9-5`, `O7-1`).
- Implement closed session replay pipeline (`C07-3`, `D10.1-1`, `O2-1`, `O6-6`, `O48-1`, `O76-1`, `O100-1`, `P-replay-1`..`P-replay-7`, `R07-1`): opt-in and pre-buffer masking, <=128 KiB canonical JSON closed chunk format, validation before durable/quota, idempotent <=1024-entry digest-sealed checkpoint index (rollback=`corrupt`), `Read` stream with uniform `not_found`, unbroken chain continuity vs explicit gaps, delta snap-back, and per-event release fencing with <=8 buffered chunks.

### Task 5.6: Retention, Legal Holds, Entity-Mode Deletion, Encrypted S3 Backup & Restore Authority (`sp-artifacts`, `sp-control`, `sp-workflow`)
- Implement default retention policies (`D12-1`), full `DeleteRequest` modes (`retire_org`, `retire_project`, `historical_range`, entity roots for replay/profile/artifact) with multi-voter protocol and legal holds (`C11-4`, `D12-7`, `O110-20`), exact range deletion and conservative over-erasure reporting (`O3-1`), restricted-raw clock expiry and free-text redaction (`O6-3`), and unredacted operator audit/gap reasons (`O45-1`).
- Implement encrypted immutable S3 backup bundles (`ring` AES-256-GCM + SigV4 + signed hash manifests, never evicting local replicas `D7.3-6`) with post-cut evidence and reservation pinning (`C12-4`), pre-intake quota reconciliation certificate (`C12-5`), separately durable restore-authority monotonic deletion-HEAD validation before any read (`C12-6`), and fresh bootstrap-only auth generation on disaster restore keeping pre-restore credentials/sessions/elevations/keys inactive and old keys decrypt-only (`C12-7`, `D12-8`, all five verified against `BackupRestoreAuthority` and `sp-sim`).

### Task 5.7: Full Console API & Backend Integration (`sp-httpapi`, `sp-app`, `sp-diffref`)
- Mount `WorkflowBackend`, `ArtifactsBackend`, and `ConsoleBackend` in `sp-httpapi` and `sp-app`, retiring Phase 3's `Unsupported` placeholders (`R-48`).
- Complete console redesign endpoints (`O92-1`, `O93-1`): error-issue owners, project-reader visibility, signed transition event webhooks with unique delivery IDs, incident timeline notes, GitLab link and one-way issue creation, configuration UI, list/search APIs, service RED metrics, deploy timestamps, narrow project-scoped `release.write` grant (server tokens never hold `org.admin`), and escaped copied Markdown mentions.

### Task 5.8: Phase 5 Exit Gate — TLC Models, Symbolicate Escape Tests, 31-Spec Chromium E2E & Phase 4/5 Diffref
- Verify `OutboxFencedClaim` and `BackupRestoreAuthority` TLC models (`cargo xtask models check`) and simulator replay campaigns (`I-g5-1`).
- Run `soundpost-symbolicate` seccomp sandbox escape tests (filesystem, network, process/rlimit) and Phase 5 crates `cargo test --release` ×3 + ThreadSanitizer (`I-g5-2`).
- Run full 31-spec Chromium Playwright E2E console suite and `sp-diffref` across all Phase 4 and Phase 5 routes with zero unruled differences (`I-g5-3`), and pass `cargo xtask obligations run --phase 5`.
