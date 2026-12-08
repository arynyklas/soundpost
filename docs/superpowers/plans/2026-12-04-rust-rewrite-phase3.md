<!-- Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0 -->
# Soundpost Rust Rewrite — Phase 3 Detailed Implementation Plan (with Master Plan Adjustments R-43 to R-49)

**Date:** 2026-12-04
**Predecessor gate:** Phase 2 exit gate PASSED (`2a7f33a761afa014bc3e53cd89713cba297589ed`, `cargo xtask obligations run --phase 2`: `1315/1315 pass`, 6 TLA+ models `123/123 pass` / `334.2M` states, all 8 offline CI gates green).
**Scope:** Replace Go `internal/{auth,egress,config,ingest,policy,sources,adapters,httpapi,uibundle,appcore,diagstat}` and `cmd/soundpost` with Rust crates `sp-auth` (full), `sp-ingest`, `sp-httpapi`, `sp-app`, `soundpost`, and `sp-diffref`, plus Phase 3 lower-crate bridges (`sp-model` wire DTOs, `C05-11` rowless own-receipt fence, `D7.2-7` peer-forwarded read).

---

## Plan Review & Adjustments (Controller Rulings R-43 to R-49)

The master plan (`docs/superpowers/plans/2026-11-29-rust-rewrite.md`) was reviewed before Phase 3 execution and adjusted as follows (no obligation weakened; every adjustment preserves all spec guarantees and gates):

- **R-43 (Minimal upfront dependency batch, rejecting advisory/license-conflicting candidates):**
  - Reject `openidconnect` (pulls `rsa` RUSTSEC-2023-0071 + `webpki-roots` CDLA-Permissive-2.0), `lettre` (pulls `quoted_printable` 0BSD), `rustls-pemfile` (RUSTSEC-2025-0134), and `rand`/`hmac`/`jsonwebtoken`.
  - Reuse already-locked `ring` (`hmac`, `signature`, `aead`, `rand::SystemRandom`), `rustls`, `tokio-rustls`, and `rustls-pki-types` for owned OIDC discovery/PKCE/JWKS verification (~500 LOC), owned SMTP client with SSRF IP-pinning (~400 LOC), HMAC-SHA256 webhooks/S3 SigV4, AES-256-GCM envelope/backup encryption, and Ed25519 capture-policy signatures. Keep `Cargo.lock` free of `rand` (`I-rep-3`).
  - Use an owned Go-flag-compatible CLI parser (`-flag` / `--flag` parity, zero proc-macro bloat).
  - Approve and vendor in one batch: `axum`, `hyper`, `hyper-util`, `http`, `http-body-util`, `tower`, `serde_json`, `argon2`, `flate2` (`rust_backend` / `miniz_oxide`, pure Rust), `serde-saphyr` (D111 YAML).
- **R-44 (Resolves R-10 / `P-replay-8` conflict between `replay-v1.md` and C01/C03/`sp-model::Fault`):**
  - `corrupt` -> HTTP 500 `retryable:false` (no `Retry-After`); `cancelled` -> HTTP 499/503 `retryable:false` (no `Retry-After`); `timeout` -> HTTP 504 `retryable:false` (consistent with `sp_model::Cause::DeadlineExceeded`); transient `unavailable` and `stale` -> HTTP 503 `retryable:true` with `Retry-After: 1–3 s`. Recorded in `docs/obligations/discrepancies.md`.
- **R-45 (`P-ingest-6` alignment with R-12 / `P-ingest-10` / `ingestion-v1.md`):**
  - Batch hash is computed over canonical rendering of the RECEIVED JSON document BEFORE normalization; unknown optional extensions are hashed as received and dropped during normalization before persistence. Amend `P-ingest-6` text in `docs/obligations/protocol.md`.
- **R-46 (`D7.1-15` `/readyz` wire contract):**
  - `GET /readyz` returns `{ready: true, version, applied_cursor}` when ready, and `{ready: false, reason, latched_domains: [...]}` when any write domain is latched, UNCERTAIN, hung, or closing — preserving compatibility with probes checking `ready` while satisfying `D7.1-15` (R-27) by naming every latched write domain.
- **R-47 (Source credential denial status on `/ingest/v1/*` vs `/api/v1/*`):**
  - All `/ingest/v1/*` routes return content-free `403 forbidden` on missing, invalid, or revoked source credentials (`ingestion-v1.md:70,74`); `/api/v1/*` session and server-token routes distinguish `401 unauthenticated` from `403 forbidden`.
- **R-48 (Honest cross-phase route and e2e staging):**
  - Phase 3 implements all auth, session, OIDC, token, elevation, audit, admin, source/policy/quota, ingest, input-adapter, health/readiness, SSE live-feed delivery, UI shell (`web/dist`), `sp-app` single+distributed runtime, `soundpost` CLI, and `sp-diffref` routes end-to-end.
  - Routes backed by Phase 4 (`QueryBackend`, `RulesBackend`) and Phase 5 (`WorkflowBackend`, `ArtifactsBackend`, `ConsoleBackend`) mount behind typed traits in `sp-httpapi` and return typed `Unsupported` until Phases 4 and 5 plug in their real engines.
  - Phase 3 exit gate verifies unchanged TS/Python SDK suites, `sp-diffref` across all Phase 3 routes (every difference ruled), Chromium e2e over auth/session/shell/onboarding/ingest flows, and `cargo xtask obligations run --phase 3`; full 31-spec console e2e and multi-browser headed suite execute once Phases 4–5 engines mount and again in Phase 8.
- **R-49 (Parallel Phases 4–6 execution & no duplicate TLA+ models):**
  - Phase 2's `TwoSlotControl` (31.8M states) already proves quota-reservation ambiguous outcomes and C12 deletion-barrier saga safety; Phase 5 writes new TLA+ models for `OutboxFencedClaim` and `BackupRestoreAuthority` instead of duplicating `TwoSlotControl`.
  - Immediately after Phase 3 passes its exit gate, Phases 4 (Query/Rules/Conformance), 5 (Workflow/Artifacts/Symbolicate), and 6 (Native Profiler/Agent) run as parallel lanes across the lab VM fleet, followed by Phase 7 (Tools) and Phase 8 (Qualification & Go Cutover).

---

## Phase 3 Tasks (3.1 – 3.10)

### Task 3.1: Upfront Dependency Batch, Workspace Skeleton & Phase 3 Obligation Itemization
- Approve and vendor the R-43 dependency batch (`axum`, `hyper`, `hyper-util`, `http`, `http-body-util`, `tower`, `serde_json`, `argon2`, `flate2`+`miniz_oxide`, `serde-saphyr`), update `docs/support/rust-dependencies.md` and `THIRD_PARTY_NOTICES-rust`, pass `cargo deny --offline check` and `cargo xtask deps check`.
- Create skeleton crates `sp-ingest`, `sp-httpapi`, `sp-app`, `sp-diffref`, `soundpost`.
- Register rulings `R-43`..`R-49` and alias `plan3` in `docs/obligations/README.md`; itemize all 73 `P3` inventory rows into concrete `3.1`..`3.10` evidence rows; set `Current phase: 3`.

### Task 3.2: `sp-model` Wire DTOs, Canonical Decimal/Float Codecs & Lower-Crate P3 Bridges
- `crates/sp-model`: 10 closed C04 wire payload DTOs (`MetricPoint`, `LogRecord`, `Span`, `ErrorOccurrence`, `JobAttemptEvent`, `ReplayChunk`, `ProfileChunk`, `Capability`, `LossReport`, `Condition`), wire `Batch`/`Resource`, canonical decimal-string `u64`/`i64`/ns codecs (`C01-3`, `C01-5`, `C01-6`), monotonic clock-domain guard, native histogram validation (`>2^53` never via `f64`).
- `crates/sp-storage` & `crates/sp-replica`: `C05-11` rowless own-receipt read fence (`a_rowless_own_receipt_fence_is_satisfied`), `D7.2-7` peer-forwarded read with cert-bound forwarded scope (never serializing raw `Scope`).

### Task 3.3: Full `sp-auth` — Identity, Sessions, OIDC, Elevation, Audit, Secrets, Egress & YAML Config
- Sans-IO core (`crates/sp-auth/src/`): Argon2id (64 MiB), TOTP + recovery codes, session rotation/revocation/CSRF, keyed-hash revocable expiring API tokens, one-time bootstrap admin token, OIDC PKCE/state/nonce/iss/aud/JWKS RS256/ES256/EdDSA verify (`ring`), 15m audited `instance.admin` elevation, append-only 365d audit log with gap detection on export, AES-256-GCM envelope sealing (`ring`), internal per-org worker principals (`O1-1`), login throttle (`O47-1`), pending OIDC caps + trusted proxy CIDR selection (`O6-4`), SSRF URL/IP egress validator, strict `serde-saphyr` `InstallConfig` YAML parser & `NodeConfig` renderer (`O111-1`), and `compile_fail` `Deserialize` guard (`C02-7`).

### Task 3.4: `sp-control` Auth, Org/Team/Token & Source-Policy Registry Commands
- Extend `sp-control` per-record tables (`Authority`, `Login`, `Policy`, `Audit`, `Instance`, `Book`) with deterministic commands for bootstrap, org/project/team/member CRUD, user/session/TOTP/token/elevation persistence, source onboarding/policy/revision/revocation/credential-hash, retention/quota overrides, and per-object optimistic conflict isolation (`O56-1`, `O14-1`, `O20-1`, `O21-1`).

### Task 3.5: `sp-ingest` — Admission, Normalization, Capture Policy, Templates & Input Adapters
- Closed 10-kind ingestion pipeline (`crates/sp-ingest/src/`): gzip/size/record/depth limits (`D6-9`), pre-normalization canonical batch hash (`P-ingest-10`, `R-12`, `R-45`), closed resource & template registry (`D5-1`, `D5-3`, `R15-1`, `R16-1`), `restricted_raw` named-source policy + <=7d retention (`D5-2`), Ed25519 signed capture policy envelope (`C09-2`, `D5-4`), 64-slot owner verification & mixed-slot terminal 422 (`P-ingest-7`, `D6-10`), receipt lookup without re-admission (`POST /ingest/v1/receipts`), and 4 isolated input adapters (`D8-7`, `O19-1`, `O23-1`, `O62-1`): OpenMetrics scrape, Prometheus remote-write, Loki push, condition webhook.

### Task 3.6: `sp-httpapi` — Complete HTTP/1.1+2 TLS 1.3 Surface, Fault Table, SSE Live & Embedded UI
- Author canonical per-operation status/fault/action table from contracts & protocol docs (including `R-44`, `R-46`, `R-47`, `O13-1`, `P-ingest-9`, `D6-9`).
- Implement TLS 1.3 server with mandatory security headers (`X-Request-ID`, `nosniff`, `CSP`, `HSTS`, 16 KiB max headers, reject HTTP), CORS (`P-ingest-5`, `C03-4`), CSRF, all Phase 3 routes (health `/readyz`, bootstrap/login/session/logout/reauth/TOTP/elevation/OIDC/restore/control/tokens/capabilities, admin commands/reads/deletions/holds/scrape-targets, ingest batches/receipts/source/sources/quotas/operations, input adapters, SSE live-tickets + `/api/v1/live` with <=5s poll revalidation `C05-10`/`C06-3`, embedded UI shell & 22 console prefixes `O33-1` + `web/dist`), and typed trait seams for Phase 4/5 routes (`R-48`).

### Task 3.7: `sp-app` — Production Runtime Driver (Single & Distributed) & Diagnostics
- Wire `ReplicatedNode` + `ControlDomain` + `PeerTransport` + `AuthorityPublisher` + `sp-auth` + `sp-ingest` + `sp-httpapi` into `sp-app` (`D3-2`, `D6-13`, `D7.2-7`, `C05-11`, `C04-2`).
- Support both `--mode=single` (1-voter unified Raft path per PR-6) and `--mode=distributed` (3-voter mTLS cluster), membership Unix domain socket (`<data-dir>/membership.sock`, keeping short path), background scrape/retention/watchdog loops with internal worker principals (`O1-1`), and optional diagnostics endpoint.

### Task 3.8: `soundpost` CLI Binary
- Implement `crates/soundpost` with Go-flag-compatible CLI matching documented flags: `serve`, `cluster-seed`, `version`, `ready`, `membership <status|add-learner|replace>`, plus `soundpost-config` validation/render subcommand (`validate`, `render`, `check`).

### Task 3.9: `sp-diffref` Differential Runner & Discrepancy Ledger Closure
- Build `crates/sp-diffref`: drives identical HTTP/HTTPS request corpora across every Phase 3 route against frozen Go reference (`/home/sp/goref/b0db3cb/soundpost`) and Rust `soundpost`, normalizing only opaque IDs, timestamps, and timing fields; rules every observed difference against spec in `docs/obligations/discrepancies.md` with regression tests.

### Task 3.10: Phase 3 Exit Gate — SDK Suites, Chromium E2E, Qualification & `obligations run --phase 3`
- Run unchanged TypeScript SDK (`packages/core`, `packages/browser`, policy smokes) and Python SDK (`sdk/python/tests`, live delivery smokes) against Rust `soundpost` (`C09-1`, `D6-12`, `D9-1`, `D9-2`, `O31-1`, `O77-1`, `R05-1`).
- Run Chromium Playwright e2e flows covering Phase 3 routes (`D14-1`, `O95-1`, `O109-2`).
- Run `sp-diffref` corpus with 0 unruled differences, release ×3 + TSan + fuzz targets on new HTTP/ingest/YAML/OIDC decoders, all 8 offline CI gates, and **`cargo xtask obligations run --phase 3` PASS** on clean signed & pushed HEAD.
