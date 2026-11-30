<!-- Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0 -->
# raft-rs audit and library decision (Phase 2, Task 2.1)

The audit is executable: every claim below is a test of `crates/sp-replica/tests/` against the vendored library, citing row `I-rep-2` (the contract claims) or `I-rep-3` (decision, lock hygiene, generated-code drift) of `docs/obligations/infrastructure.md`. This document records the decision, the result of every go/no-go criterion, the facts the audit found at the pin, and what each later task must do about them.

## Decision

**GO: raft-rs at upstream commit `9f7274caaed6a9c6e85fe3637eaadca43a81b8b0` (2026-11-26, `v0.7.0-30-g9f7274c`), vendored as an audited path crate under `third_party/raft-rs/`, with the two recorded patches P1 (generated code checked in, no `protoc`, no `protobuf`) and P2 (an injected election-timeout draw).** Owner decision D112 fixed the library and the patches; the criteria below were the condition on which the pin stays, and all of them hold. No criterion needed a patch beyond P1 and P2, so the owner decision to replace the library is not triggered.

What is vendored and how it is held: `third_party/raft-rs/UPSTREAM` (commit, date, fetch), `UPSTREAM.sha256` (the sha256 of every upstream file the tree vendors), `PATCHES.md` (every changed, added and removed file, each with the test that needs it), `TREE.sha256` (the sha256 of the tree as audited), `LICENSE` (Apache-2.0, byte for byte). `crates/sp-replica/tests/audit_lock.rs` fails when any file differs from upstream without a `PATCHES.md` entry, when a listed file does not differ, and when the tree differs from `TREE.sha256`. The unpatched part is upstream's own code, tests and test data: nothing under `raft/src` changed but the three files `lib.rs`, `raft.rs` and `raw_node.rs` (and the added `timeout.rs`).

## Go/no-go criteria

All run on the lab VM with egress and, for the test suites, on a second lab VM, with the 1.100.1 toolchain, `--locked --offline` everywhere except the vendoring and the regeneration.

| ID | Criterion (brief) | Result | Evidence |
|---|---|---|---|
| G1 | Items 1 to 5 and 11 hold on the pin with only patches P1 and P2 | pass | `audit_ready.rs` (1 to 4), `audit_storage.rs` (5), `seam.rs` (11): every test passes on the pin; none needed a change to the library beyond P1 and P2 |
| G2 | Item 6: Safe ReadIndex holds | pass | `audit_readindex.rs`: five tests (quorum heartbeat round in the leader's term; commit in term; partitioned and deposed leader; follower forwarding; `LeaseBased` answers with nobody reachable and is refused by the profile) |
| G3 | Items 7 and 8 hold with the adapter work named | pass | `audit_membership.rs`, `audit_snapshot.rs`; the adapter work is findings F3 to F7 and F10 below (Tasks 2.13, 2.14) |
| G4 | The upstream `harness` suites pass unchanged on a lab VM | pass | `cargo test --workspace` of `third_party/raft-rs` (the lab workspace): `harness` 200 integration tests, `raft` 48 unit and datadriven tests, `datadriven` 7 and 1 doc test, 14 doc tests of `raft`, 1 of `raft-proto`: 0 failed; `cargo test --tests --features failpoints --package harness`: 2 passed; `cargo test -p raft --no-default-features --features prost-codec`: 48 and 14 passed. Run on the lab VM with egress, 2026-11-30, against the tree whose hashes are in `TREE.sha256`; the test sources are upstream's, byte for byte (`audit_lock.rs`) |
| G5 | `cargo deny check` reports no advisory | pass | `cargo deny --offline check` on the lab VM with egress: `advisories ok, bans ok, licenses ok, sources ok`, against the RustSec copy at commit `8cfccd2c20916f01964332b40623bc7cb8e1f211` (2026-11-30T14:01:19+01:00); the only warnings are the duplicate `syn` 1 and 2 and four allow-list entries no crate uses. The same check on 0.7.0 fails with RUSTSEC-2024-0437 (the baseline below) |
| G6 | `Cargo.lock` has no `protobuf` | pass | `audit_lock.rs::the_product_lock_has_no_protobuf_no_prost_build_no_rand_and_no_protoc_crate`: no `protobuf`, `protobuf-build`, `protobuf-src`, `protobuf-codegen`, `prost-build`, `prost-types` and no `rand` in the product lock; none in the lab lock of the vendored tree either |
| G7 | No build step needs `protoc` | pass | `audit_lock.rs::no_build_script_and_no_protoc_reach_any_build_of_the_vendored_crates`: no `build.rs` in the tree or in `sp-replica`, no `[build-dependencies]` or `build =` in a vendored manifest, no workflow installs `protoc`; the product build ran on two lab VMs with no `protoc` on their `PATH` |
| G8 | The P1 regeneration check reproduces the checked-in code | pass | `third_party/raft-rs/regen/check.sh` with `protoc` 36.2 (archive and sha256 in `docs/support/rust-toolchain.md`) and `protobuf-build` 0.15.1: `same eraftpb.rs`, `same wrapper_eraftpb.rs`, `same mod.rs` (run on the lab VM with egress; `SP_PROTOC=... cargo test -p sp-replica --test audit_lock` runs it from the suite). Without `SP_PROTOC` the test checks that the pins are recorded and prints that the check was not run |
| G9 | Every audited feature profile resolves no protobuf codec and none re-enables the default codec | pass | `audit_lock.rs::no_audited_profile_resolves_the_protobuf_codec`: adapter profile (`cargo tree -p sp-replica -e normal,build,dev -i protobuf`: "did not match any packages"; `-e features -i raft-proto` shows `prost-codec` and no `protobuf-codec`; `default-logger` not enabled); harness and dev profiles of the lab workspace on the lab VM with egress: `cargo tree --workspace --all-features -e normal,build,dev -i protobuf` and the same without `--all-features`: "did not match any packages"; no vendored manifest offers `protobuf-codec` |
| G10 | Item 9: limits and drops map to typed outcomes | pass | `audit_limits.rs`: no entry size cap, `limit_size`, `max_size_per_msg` 0, the uncommitted limit, and every `ProposalDropped` condition distinguishable from state (finding F7) |
| G11 | Item 10: the configuration profile | pass | `seam.rs::the_profile_accepts_the_audited_configuration_and_refuses_everything_outside_it`: `validate_profile` refuses `LeaseBased`, a non-zero apply-before-persist limit, `pre_vote` or `check_quorum` off, `skip_bcast_commit` on, an unbounded `max_inflight_msgs` or `max_committed_size_per_ready`, and forwarding on |
| G12 | Item 12: unstable-buffer growth over 10^7 entries, recorded | pass | `audit_limits.rs::the_unstable_entry_buffer_shrinks_after_a_burst_over_ten_million_entries`: 100 bursts of 100,000 entries; the buffer peaks at 131,072 entries and is at most 64 entries of capacity after every drain on the pin; 0.7.0 keeps the peak (baseline below) |

## Facts about the pin the audit confirmed (brief, "audit facts")

- **The draw.** `Raft::reset_randomized_election_timeout` is the only place that draws, with exactly one call (`timeout_source.next`, patch P2); `reset_randomized_election_timeout` has one caller (`reset`); the hidden `rand` call and the `rand` dependency are gone (`seam.rs::the_draw_has_one_call_site_and_no_ambient_randomness_or_clock_remains`).
- **The consult.** The field `randomized_election_timeout` is read by `pass_election_timeout` (the consult), by the getter and by the debug log of the reset; `pass_election_timeout` has one caller, `tick_election` (`seam.rs::the_only_consult_of_the_randomized_timeout_is_pass_election_timeout_in_tick_election`). Between a reset and the next draw nothing consults a stale value, and a drawn value is the value used: the tick that reaches it campaigns, the one before does not (`the_timeout_drawn_is_the_timeout_used`, 200 seeds).
- **Maps and clock.** Every map and set of the library uses `FxHasher` (`type DefaultHashBuilder`); the one std map with the default hasher is the test-only `quorum::AckIndexer`. No `Instant`, `SystemTime` or `std::time` in the library's code (the crate documentation's doctest uses `Instant`; it is a comment block).
- **Visibility.** `RawNode.raft` and `Raft::set_randomized_election_timeout` are public (the latter `doc(hidden)`); the adapter uses neither: P2 replaces the draw instead of overwriting it (`seam.rs::raw_node_raft_and_the_hidden_override_are_public`).
- **Draw count and order** (`seam.rs`, `draw_count_and_order_*`): construction draws once, at the stored term; a same-term `become_follower` draws once more; becoming a pre-candidate draws nothing; becoming a candidate (term + 1) and becoming leader (same term) draw once each; a leader transfer gives the new leader two draws (candidate, leader, both at term + 1) and each other node one (the higher-term vote request); steady traffic from a live leader (heartbeats, appends, responses) draws nothing anywhere; a quiet follower draws nothing until it campaigns, and a pre-candidate that hears nothing never draws again (finding F2). The same seed gives the same message trace and the same draws over 1,000 seeds (`the_same_seed_gives_the_same_message_trace_over_1000_seeds`, 2.4 s), and different seeds draw differently.

## Truth table of a `Ready` (claim 3 and the amendment)

One row per (role, peer message, term); the Ready is the first after the input (Ready numbers count from 1 for a fresh node and by one per Ready of one node). `hs` is the hard-state delta against the last persisted hard state; "bucket" is where the outgoing messages are: `messages` (sendable at once) or `persisted_messages` (sendable after the Ready is persisted). Test: `audit_ready.rs::the_truth_table_by_role_message_term_ready_number_and_hard_state_delta`.

| role | peer message | term | Ready | hs delta | must_sync | entries | committed | bucket and messages |
|---|---|---|---|---|---|---|---|---|
| follower | `MsgAppend` with an entry | 1 | 1 | none | yes | 1 | 0 | persisted: `MsgAppendResponse` |
| follower | `MsgAppend` probe (no entry) | 1 | 1 | none | no | 0 | 0 | persisted: `MsgAppendResponse` |
| follower | `MsgHeartbeat`, commit + 1 | 1 | 1 | commit only | no | 0 | 1 | persisted: `MsgHeartbeatResponse` |
| follower | `MsgRequestPreVote`, granted | 2 | 1 | none | no | 0 | 0 | persisted: `MsgRequestPreVoteResponse` |
| follower | `MsgRequestVote`, granted | 2 | 1 | term and vote | yes | 0 | 0 | persisted: `MsgRequestVoteResponse` |
| follower | `MsgRequestVote`, refused (stale log) | 2 | 1 | term and vote | yes | 0 | 0 | persisted: `MsgRequestVoteResponse` (reject) |
| pre-candidate | `MsgHup` | 1 | 1 | none | no | 0 | 0 | persisted: `MsgRequestPreVote` x 2 |
| candidate | `MsgRequestPreVoteResponse`, granted | 2 | 2 | term and vote | yes | 0 | 0 | persisted: `MsgRequestVote` x 2 |
| leader | `MsgRequestVoteResponse`, granted | 2 | 3 | none | yes | 1 | 0 | messages: `MsgAppend` x 2 |
| leader | `MsgAppendResponse`, matched | 2 | 4 | commit only | no | 0 | 1 | messages: `MsgAppend` |

What the table says: all messages of a Ready are chosen by role when it is extracted, not by what the Ready writes. A leader's are in `messages` (it replicates while it persists; its own match index counts only after `on_persist_ready`); every other role's are in `persisted_messages`, including the response to a heartbeat or a pre-vote that wrote nothing. `must_sync` is true exactly when the Ready carries entries, a snapshot or a term or vote change; a pre-vote or no-write Ready need not sync, but its persisted messages are still sendable only after `on_persist_ready` of that number (and of every earlier one: the notification is cumulative). The adapter may therefore complete a `must_sync = false` Ready at once, in order.

## Claim by claim

| # | Claim | Tests | Result |
|---|---|---|---|
| 1 | `Ready`, `advance_append_async`, `on_persist_ready`, `LightReady`; the owner may tick and step while persistence runs elsewhere; cumulative; no `step` between `ready()` and `advance*` | `audit_ready.rs`: `ready_carries_every_documented_part_and_the_async_advance_returns_unit` (the signatures: `advance_append_async` and `on_persist_ready` return `()`, `advance` returns `LightReady`), `after_advance_append_async_the_owner_ticks_and_steps_while_persistence_runs_elsewhere`, `on_persist_ready_is_cumulative`, `stepping_between_ready_and_advance_breaks_the_library_so_the_adapter_never_does` (a higher-term message between them makes `advance` panic in the library) | pass |
| 2 | Committed entries up to `min(committed, persisted)`; the apply-before-persist switch stays 0 | `committed_entries_are_delivered_only_up_to_min_committed_and_persisted`, `committed_entries_of_a_leader_wait_for_its_own_persistence_and_the_profile_keeps_the_limit_at_0` (and, with the limit raised at run time, the unpersisted entry is delivered: why the profile refuses it, F1) | pass |
| 3 | Follower and vote durability; the leader counts only persisted entries | `a_follower_append_response_and_a_vote_response_wait_for_persistence`, the truth table, and the leader test of claim 1 (one follower plus an unpersisted leader entry is not a quorum; it commits at `on_persist_ready`) | pass |
| 4 | Conflicting suffix; the committed prefix is never truncated | `a_conflicting_suffix_starts_at_or_below_the_stable_last_index_and_append_truncates`, `the_committed_prefix_is_never_truncated` (an append whose previous index is below the follower's commit is answered with the commit and changes nothing; `AuditStorage::append` refuses to cut it) | pass |
| 5 | `Storage` | `audit_storage.rs`: every method is called from `new`, `tick`, `step`, `ready` or `advance` and from nowhere else (`initial_state` only at construction); `term(first_index - 1)` is asked and a compacted log serves a follower with no snapshot; `LogTemporarilyUnavailable` answered only to an async-capable caller and `on_entries_fetched` resumes the send; `SnapshotTemporarilyUnavailable` answered, nothing is sent, and the leader asks again | pass |
| 6 | ReadIndex | `audit_readindex.rs` (G2) | pass |
| 7 | Membership | `audit_membership.rs` (F3 to F5) | pass, adapter work named |
| 8 | Snapshots | `audit_snapshot.rs` (F6, F10) | pass, adapter work named |
| 9 | Limits and drops | `audit_limits.rs` (F7) | pass |
| 10 | Configuration | `seam.rs` profile test (G11); `disable_proposal_forwarding` exists only in the pin: with 0.7.0 a follower forwards a proposal (the baseline run shows it) | pass |
| 11 | Determinism | `seam.rs` (facts above) | pass |
| 12 | Memory | `audit_limits.rs` (G12) | pass |

## Findings that bind later tasks

- **F1: `max_apply_unpersisted_log_limit` (Task 2.11).** The config field is reset to 0 by `become_follower`, which `Raft::new` calls, so it has no effect at construction; the only way to raise it is `Raft::set_max_apply_unpersisted_log_limit` on a leader at run time. With it above 0 the leader delivers committed entries it has not been told are persisted. The profile refuses a non-zero field (`validate_profile`) and the adapter never calls the setter: `SeamedNode::raw_mut` is an audit and test seam, not an adapter API.
- **F2: a pre-candidate never re-draws (Task 2.11, 2.14).** Becoming a pre-candidate does not reset the timeout, so a pre-candidate that hears nothing retries every `d` ticks on the value it has until it becomes a follower again. Liveness is unaffected, but the simulator's election schedules must expect fixed retry periods per partition episode.
- **F3: the auto-leave entry is not broadcast (Task 2.14).** When the leader applies a joint change with `auto_leave`, the library appends the empty leave entry locally and does not send it: it travels with the next heartbeat round (`a_joint_change_takes_effect_at_the_applier_and_auto_leave_leaves_it`). The membership controller must not wait for the leave synchronously; it waits for the applied configuration.
- **F4: the `auto_leave` TODO case (Task 2.14).** The known case of `raft.rs` (`commit_apply_internal`: "it may never auto_leave if leader steps down before enter joint is applied") was **not reproduced**: a leader deposed between commit and apply, a leader deposed after applying and before the leave replicates (60 seeds each) and 400 seeded random schedules of partitions, heals, transfers, campaigns, held applies and one proposed joint change all ended with every node out of the joint state (`a_leader_deposed_around_an_auto_leave_change_and_the_controller_leave_that_covers_it`, which prints the stuck states it found: none). The reading of the code agrees: the new leader's `pending_conf_index` is its last index at election, which the first apply of its own term always crosses, so the leave fires there. The case is therefore not a failed criterion; the adapter's controller still proposes the leave itself when it sees a joint configuration with no leave in flight (it is also the only way out of an explicit joint state, which the library never leaves: `an_explicit_joint_state_stays_until_the_controller_proposes_the_leave`).
- **F5: promotion is not checked (Task 2.14).** A learner that never received an entry is promoted by a plain `AddNode` (`learners_are_added_by_a_simple_change_and_promotion_is_not_checked_for_catch_up`): the adapter must check progress before it proposes. A second conf change proposed while one is pending is **accepted** (`Ok`) and replaced by an empty normal entry (`one_change_at_a_time_a_second_is_replaced_by_an_empty_entry_and_not_dropped`): the controller must check `has_pending_conf` or the applied configuration itself, and must not read `Ok` as "will apply".
- **F6: snapshots (Tasks 2.13, 2.8).** `Snapshot.data` rides inside one message whatever its size (a 3 MiB token went in one `MsgSnapshot`, above `max_size_per_msg`): the adapter puts a transfer token and the metadata in it and moves the state by its own stream. `request_snapshot` can ask for a snapshot at the follower's own last index, which can equal the index of the snapshot it already holds: the follower's `Storage` install must accept an index equal to the stored snapshot index (the library's `MemStorage::apply_snapshot` refuses it as out of date; `AuditStorage` accepts it). `report_snapshot` returns the progress to probe in both outcomes.
- **F7: `ProposalDropped` (Task 2.15).** It is returned for: no leader known (a follower or a candidate), a follower that knows a leader when forwarding is disabled, a leader transferring leadership, and the uncommitted-size limit. Each is distinguishable from state at the moment of the drop (`every_proposal_dropped_condition_is_distinguishable_from_state`): role and `leader_id`, `lead_transferee`, `uncommitted_size`. A pending conf change is not a drop (F5). The library has no entry size cap and its codec decodes any length: the adapter refuses a proposal above the design section 6 limits before `propose`, and a message above them before decode.
- **F8: ReadIndex (Task 2.15).** A leader that has not committed in its term drops a read request silently (no error, no ReadState later); the caller's deadline is the only signal. A deposed leader forgets its pending requests with the term. A follower forwards `MsgReadIndex` to the leader and gets `MsgReadIndexResp`; the ReadState it then holds is not a leadership lease. `LeaseBased` answers with nobody reachable: refused by the profile.
- **F9: `Storage` calls inside `step`, `tick` and `ready` (Tasks 2.8, 2.11).** `term`, `entries`, `first_index`, `last_index` and `snapshot` are called from inside those entry points, so the storage handed to the node must answer from memory with no I/O; `entries` and `snapshot` have the `...TemporarilyUnavailable` answers for work that cannot be done at once.
- **F10: a `Ready` with a snapshot (Task 2.13).** The entries after the snapshot come in the same `Ready`: persist the snapshot first, then the entries; committed entries after it are delivered only after `on_persist_ready` of that Ready.
- **F11: the library's panics.** `advance` after a `step` that changed the hard state panics (`raw_node.rs` assertions); a leader that gets a `MsgHeartbeat` of a higher term between `ready()` and `advance()` does. The adapter's single owner thread never does that (Task 2.11).
- **F12: `Raft::new` and `RawNode::new` still exist.** They keep upstream's signatures (so upstream's suites run unchanged) and seed `DefaultTimeoutSource` from the node id. The product builds nodes only with `SeamedNode::new` (`with_timeout_source`); a lint for that belongs to Task 2.11.

## Baseline against 0.7.0 (brief, Step 1)

The same audit sources, built against crates.io `raft` 0.7.0 with `prost-codec` in a scratch crate on the lab VM with egress (`--cfg raft070`: the two config fields `max_apply_unpersisted_log_limit` and `disable_proposal_forwarding` are absent, the node is built with `RawNode::new`, and `raft::protocompat` is replaced by `prost::Message`). The seam tests do not exist there.

| What | On 0.7.0 | On the pin |
|---|---|---|
| Lock (`cargo generate-lockfile`) | 81 packages with `protobuf` 2.28.0, `protobuf-build`, `prost-build`, `prost-types` and `rand` 0.8.8 (`cargo tree -i rand`: `raft` 0.7.0 is its only user) | none of them (G6) |
| `cargo deny check advisories` | **FAILED**: RUSTSEC-2024-0437, crash due to uncontrolled recursion in the `protobuf` crate | ok (G5) |
| Build with `prost-codec`, no `protoc` | **fails**: "failed to run custom build command for `raft-proto` ... Could not find `protoc` installation"; it builds only with `PROTOC` set | builds with no `protoc` (G7) |
| Draw of the election timeout | hidden `rand` call: 200 identically built nodes show 10 distinct timeouts (10 to 19), so a run cannot be seeded or replayed; the seam tests cannot exist | one injected draw, same seed same trace over 1,000 seeds (item 11) |
| `audit_ready.rs` (claims 1 to 4) | 10 of 10 pass | 10 of 10 pass |
| `audit_storage.rs` (claim 5) | 4 of 4 pass | 4 of 4 pass |
| `audit_readindex.rs` (claim 6) | 5 of 5 pass | 5 of 5 pass |
| `audit_membership.rs` (claim 7) | 5 of 5 pass | 5 of 5 pass |
| `audit_snapshot.rs` (claim 8) | 3 of 3 pass | 3 of 3 pass |
| `audit_limits.rs` (claims 9 and 12) | 6 of 7 pass; **the memory test fails**: after every drain the unstable buffer still holds 131,072 entries of capacity (upstream fix #589 is after 0.7.0) | 7 of 7 pass: at most 64 |
| Follower proposal with a known leader | forwards (no `disable_proposal_forwarding`): the proposal test takes its `raft070` branch | dropped, the caller goes to the leader (item 10) |
| Apply before persist | no run-time switch to refuse (the field does not exist) | the switch exists, the profile keeps it at 0 (F1) |

What needs the pin, then: item 11 (the draw), item 12 (the buffer), the leader-only forwarding switch, the lock and build hygiene (`protobuf`, `protoc`, `rand`) and the advisory. Claims 1 to 9 hold on 0.7.0 as well: the pin changes none of the contract the adapter relies on, only what the project cannot accept in 0.7.0.

## Reproduce

```
# the audit (any lab VM, offline)
cargo test --locked --offline -p sp-replica
# upstream's suites on the lab workspace (the VM with egress: its dependencies are vendored into a scratch directory, not the repository)
cd third_party/raft-rs && cargo test --workspace --locked --offline --config <lab-vendor.toml>
# the regeneration check (the VM with egress; it needs the registry and the pinned protoc)
PROTOC=~/dist/tools/protoc-36.2/bin/protoc sh third_party/raft-rs/regen/check.sh
# dependency and notice checks
cargo deny --offline check; cargo xtask deps check; cargo xtask notices --check; cargo xtask obligations check
```
