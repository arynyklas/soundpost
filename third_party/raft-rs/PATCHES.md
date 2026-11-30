<!-- Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0 -->
# Patches to the vendored raft-rs

Upstream: `UPSTREAM` (commit `9f7274ca`). The tree is upstream's, byte for byte, except the files named below. There are
two patches (PR-1 of the Phase 2 plan, decision D112) and nothing else: the library's algorithm, its tests and its test
data are untouched, and `cargo test --workspace` of this directory's lab workspace passes with upstream's own suites
(`raft` unit and datadriven tests, the `harness` integration tests; evidence in `docs/support/raft-audit.md`).

`crates/sp-replica/tests/audit_lock.rs::the_vendored_tree_equals_upstream_plus_the_listed_patches` enforces this file:
every file of the tree is unchanged from `UPSTREAM.sha256`, or is under "Changed files", "Added files" or (for an upstream
file that is gone) "Removed files". Each entry names the tests that need it.

## P1: generated code checked in, no `protoc`, no `protobuf`

Upstream's `raft-proto` generates the `eraftpb` messages in `build.rs` with `protobuf-build`, which needs `protoc`
(or builds a bundled one) and, for the default codec, depends on `protobuf` 2 (RUSTSEC-2024-0437). The patch checks the
generated prost code in under `proto/src/generated/` and removes the build script, every `protobuf-build`/`protoc`
build edge and the `protobuf-codec` feature: `prost-codec` is the only codec and a marker feature with no effect, so no
default, harness or dev profile can re-enable the protobuf codec. `regen/` regenerates the three files with the pinned
`protoc` (`docs/support/rust-toolchain.md`) and the pinned generator (`protobuf-build` 0.15.1, `regen/Cargo.lock`) and
`regen/check.sh` requires the result to equal the checked-in files byte for byte. The product never runs it. The gate is
`cargo xtask raft regen-check --protoc <protoc 36.2>` on the lab VM with egress: it fails without a `protoc`, never skips,
and writes the record `qualification/evidence/phase2/raft-regen-check.json` that `audit_lock.rs` compares with this tree.

## P2: the election-timeout draw is injected

Upstream draws the randomized election timeout from `rand::rng()` inside `Raft::reset_randomized_election_timeout`, the
library's only use of randomness. The patch adds `TimeoutSource` (`raft/src/timeout.rs`) and calls it at that one place
with `(node, group, term, min, max)`; the `rand` call and the `rand` dependency are gone. `Raft::new` and `RawNode::new`
keep their signatures and use `DefaultTimeoutSource` (a splitmix64 stream seeded by the node id), so upstream's suites run
unchanged; `Raft::with_timeout_source` and `RawNode::with_timeout_source` inject the product's source. The returned value
must be in `min..max`; the library asserts it, as `set_randomized_election_timeout` already does.

## Changed files

- `proto/Cargo.toml`: P1. No `build`, no `[build-dependencies]`, no `protobuf-codec`, no `bytes`, no `protobuf`; `prost`
  and `lazy_static` are plain dependencies; `prost-codec` is an empty marker feature (default). Tests:
  `crates/sp-replica/tests/audit_lock.rs::no_build_script_and_no_protoc_reach_any_build_of_the_vendored_crates`,
  `crates/sp-replica/tests/audit_lock.rs::no_audited_profile_resolves_the_protobuf_codec`.
- `proto/src/lib.rs`: P1. The prost `protoimpl` is unconditional, the `protobuf` one and the two codec `compile_error!`
  guards are removed, and `protos` includes `generated/mod.rs` instead of `OUT_DIR`. Tests:
  `crates/sp-replica/tests/audit_lock.rs::the_regeneration_pins_are_recorded_and_the_lab_evidence_describes_this_tree`.
- `raft/Cargo.toml`: P1 and P2, and the relocation to this layout. Features are `prost-codec` (a marker, the only
  default) and `default-logger` (not a default: it pulls the `slog-*` terminal crates, which no product build wants); no
  `protobuf-codec`, no `bytes`, no `rand`, no `criterion`. The relocation: upstream's root manifest (the `raft` package
  next to the `[workspace]` of `proto`, `harness` and `datadriven`) becomes `raft/Cargo.toml` of the vendored layout, so
  its `[workspace]` table is gone (this directory's `Cargo.toml` is the lab workspace), the path dependencies read
  `../proto` and `../datadriven`, `readme` and the obsolete `[badges]` table are removed, and so are the `[[bench]]` and
  both `[[example]]` targets together with their directories (not vendored, see "Not vendored"). Tests:
  `crates/sp-replica/tests/audit_lock.rs::the_product_lock_has_no_protobuf_no_prost_build_no_rand_and_no_protoc_crate`,
  `crates/sp-replica/tests/seam.rs::the_draw_has_one_call_site_and_no_ambient_randomness_or_clock_remains`.
- `raft/src/lib.rs`: P2. `mod timeout;` and `pub use timeout::{DefaultTimeoutSource, TimeoutSource};`. Tests:
  `crates/sp-replica/tests/seam.rs::the_same_seed_gives_the_same_message_trace_over_1000_seeds`.
- `raft/src/raft.rs`: P2. The `timeout_source` and `timeout_group` fields, `Raft::with_timeout_source`, `Raft::new` through
  it, and the draw (and its range assertion) in `reset_randomized_election_timeout`. Tests:
  `crates/sp-replica/tests/seam.rs::draw_count_and_order_across_construction_same_term_reset_and_campaign`,
  `crates/sp-replica/tests/seam.rs::draw_count_and_order_across_leader_transfer_repeated_traffic_and_a_quiet_tick`,
  `crates/sp-replica/tests/seam.rs::the_timeout_drawn_is_the_timeout_used`,
  `crates/sp-replica/tests/seam.rs::a_draw_outside_its_range_is_refused_inside_the_library`.
- `raft/src/raw_node.rs`: P1 and P2. `type Bytes = Vec<u8>;` (the `bytes` alias is gone with the protobuf codec) and
  `RawNode::with_timeout_source` (with `RawNode::new` sharing `from_raft`). Tests:
  `crates/sp-replica/tests/seam.rs::draw_count_and_order_across_construction_same_term_reset_and_campaign`,
  `crates/sp-replica/tests/audit_ready.rs::ready_carries_every_documented_part_and_the_async_advance_returns_unit`.
- `harness/Cargo.toml`: lab only (the harness is never in a product graph). Paths of the vendored layout (`../raft`),
  `prost-codec` as the only codec, no `protobuf` and no `criterion` dev-dependency, no `readme`. The harness sources and
  tests are upstream's. Tests: `crates/sp-replica/tests/audit_lock.rs::no_audited_profile_resolves_the_protobuf_codec`.

## Added files

- `raft/src/timeout.rs`: P2, the seam. Tests: `crates/sp-replica/tests/seam.rs::the_same_seed_gives_the_same_message_trace_over_1000_seeds`.
- `proto/src/generated/eraftpb.rs`: P1, generated with `protoc` 36.2 by `regen/`. Tests:
  `crates/sp-replica/tests/audit_lock.rs::the_regeneration_pins_are_recorded_and_the_lab_evidence_describes_this_tree`.
- `proto/src/generated/mod.rs`: P1, generated with `protoc` 36.2 by `regen/`. Tests:
  `crates/sp-replica/tests/audit_lock.rs::the_regeneration_pins_are_recorded_and_the_lab_evidence_describes_this_tree`.
- `proto/src/generated/wrapper_eraftpb.rs`: P1, generated with `protoc` 36.2 by `regen/`. Tests:
  `crates/sp-replica/tests/audit_lock.rs::the_regeneration_pins_are_recorded_and_the_lab_evidence_describes_this_tree`.
- `regen/Cargo.toml`: P1, the regeneration tool (lab only, a workspace of its own, no build script). Tests:
  `crates/sp-replica/tests/audit_lock.rs::the_regeneration_pins_are_recorded_and_the_lab_evidence_describes_this_tree`.
- `regen/Cargo.lock`: P1, the pinned generator and its dependencies. Tests:
  `crates/sp-replica/tests/audit_lock.rs::the_product_lock_has_no_protobuf_no_prost_build_no_rand_and_no_protoc_crate`.
- `regen/check.sh`: P1, the regeneration check. Tests:
  `crates/sp-replica/tests/audit_lock.rs::the_regeneration_pins_are_recorded_and_the_lab_evidence_describes_this_tree`.
- `regen/src/main.rs`: P1, upstream's `build.rs` options as a binary. Tests:
  `crates/sp-replica/tests/audit_lock.rs::the_regeneration_pins_are_recorded_and_the_lab_evidence_describes_this_tree`.
- `Cargo.toml`: the lab workspace of this directory (`raft`, `proto`, `harness`, `datadriven`), to run upstream's suites
  with `--locked`; not in the product graph (the repository workspace excludes this directory). Tests:
  `crates/sp-replica/tests/audit_lock.rs::the_product_lock_has_no_protobuf_no_prost_build_no_rand_and_no_protoc_crate`.
- `Cargo.lock`: the lock of that lab workspace. Tests:
  `crates/sp-replica/tests/audit_lock.rs::the_product_lock_has_no_protobuf_no_prost_build_no_rand_and_no_protoc_crate`.

## Removed files

- `proto/build.rs`: P1. Tests: `crates/sp-replica/tests/audit_lock.rs::no_build_script_and_no_protoc_reach_any_build_of_the_vendored_crates`.

## Not vendored

Upstream's `benches/`, `examples/`, `.github/`, `media/`, `CHANGELOG.md`, `README.md`, `CONTRIBUTING.md`,
`CODE_OF_CONDUCT.md`, `bors.toml`, `.gitignore`: not code any build needs. Nothing under `datadriven/`, `harness/` or
`raft/src/` is omitted.
