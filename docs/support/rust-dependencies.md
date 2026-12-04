<!-- Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0 -->
# Rust dependencies: ledger, vendoring, license policy

Every third-party crate in `Cargo.lock` has a row in the ledger below, and `cargo xtask deps check` fails when one does not. This document is the only place a crate is approved; adding a dependency means adding its row (with the license read from the crate's own source, not from a registry page) in the same commit that changes `Cargo.lock`.

## Rules

- **Licenses.** First-party code is Apache-2.0. A third-party crate may be MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Unicode-3.0 or Zlib (alone, in an `OR` choice that contains one of them, or in an `AND` of them). GPL, AGPL, LGPL, unknown and missing licenses are refused. [`deny.toml`](../../deny.toml) states this as the `cargo deny` allow list; the table below is checked against it by hand when a row is added.
- **Source.** The build never touches a registry. `vendor-rust/` holds the sources of every `Cargo.lock` package (`cargo vendor`), `.cargo/config.toml` replaces `crates-io` with it, and `.gitattributes` keeps it byte for byte (`.cargo-checksum.json` carries a sha256 of every file). `cargo build --locked --offline` is the only build form. The directory is not named `vendor/`: Go's vendor mode treats a `vendor/` directory at the module root as its own (`go: inconsistent vendoring`).
- **Vendoring** happens on a lab VM with internet access, and only there: `cargo vendor vendor-rust` in the repository (before the source replacement is in place, or with `--config` pointing at an empty config), then copy `vendor-rust/` and `Cargo.lock` back. Verification is on a VM without a network: `cargo deny --offline check`, `cargo xtask deps check`, `cargo xtask notices --check`, `cargo build --locked --offline`.
- **Advisories.** The RustSec database is fetched on the VM with internet access (`cargo deny fetch`, into `~/.cargo/advisory-dbs`) and copied (`tar`, `scp`) to the build VMs, where `cargo deny --offline check` reads it. The check passes against the database as copied; its commit is recorded in the Task 0.4 report and must be refreshed with each dependency change. Yanked-crate checks need the registry index and run only where it is reachable (`yanked = "warn"` in `deny.toml`).
- **Advisories in CI.** The `deny` job of `.github/workflows/rust.yml` does not copy a database: a hosted runner has network, so `cargo deny --locked check` fetches the RustSec database online on every run, and an advisory published against a locked dependency turns the next run red (the lab VMs keep the copied database above, which only changes when it is refreshed). `cargo-deny` is installed there with `cargo install --locked --version 0.22.2`, from outside the checkout (the repository's source replacement holds no `cargo-deny`), and cached by version.
- **Tools.** `cargo deny` is a lab tool (`docs/support/rust-toolchain.md`), not part of any build.
- **Testing features.** No feature named `testing` may be enabled in the resolved non-dev feature graph of any product package, for any product target of `rust-toolchain.toml`: not directly, not by forwarding from another feature, not by default. `cargo xtask deps check` lists the packages of each product package's graph with `cargo tree -e features,no-dev --target <target> -p <package>`, then runs the same command with `-i <name>@<version>` for every one of them: the forward tree never shows the features of the root package, nor those of a dependency that a root feature enables, while an inverted tree shows every enabled feature of a package and the features that enable it. Any enabled `testing` feature fails the check, naming what enables it. Dev-dependency edges are excluded by `no-dev`. `cargo xtask release` refuses `--all-features` and any `testing` feature on its command line.
- **Notices.** `cargo xtask notices` regenerates [`THIRD_PARTY_NOTICES-rust`](../../THIRD_PARTY_NOTICES-rust) from `Cargo.lock` and the license files inside each vendored crate: license-named files at the top level (not source or data files such as `license_table.json`), every file of a top-level `LICENSE`/`LICENSES` directory, license-named files under `src/`, and the manifest's `license-file` (which must stay inside the crate; a path with `..` or a root fails the command). The packages of `Cargo.lock` without a `source` that live under `third_party/` (the audited path crates, today `raft` and `raft-proto`) are listed too, with the license files of their own directory and of the directories above them up to their vendor directory (`third_party/raft-rs/LICENSE`, listed once for both); the workspace members are the project's code and are not. `--check` fails when the committed file differs. The Go notices file `THIRD_PARTY_NOTICES` stays owned by `go run ./build notices` and is untouched; the two are merged at the Phase 8 cutover.
- **Release plan.** The release is one canonical invocation: every product package, every target of `rust-toolchain.toml`, default features only (`ReleasePlan` in `xtask/src/deps.rs`; `cargo build --release --locked --offline -p <package>... --target <target>...`). `xtask release` refuses `--all-features`, `--no-default-features`, `--features` and `-F`, and `deps check` resolves the graph of exactly that plan. It fails when the plan has no package or no target, or when a `cargo tree` output lacks the roots it was asked for.

## Ledger

One row per `Cargo.lock` package that has a registry source; workspace members (first-party, Apache-2.0) need none. The license is the SPDX expression of the crate's own `Cargo.toml` (checked against the vendored manifest by `deps check`, compared as an expression). Status `locked` means the exact version is in `Cargo.lock`. A `locked` row must have a purpose and an approver (`deps check` fails on an empty cell): who approved the crate, under what authority, when and in which task. Candidate rows carry `candidate, not approved`.

### Locked

Locked at Task 0.4 for `xtask`, which parses `Cargo.lock` and the vendored manifests with `toml` (features `parse`, `serde`, `std`; `serde` is the feature that provides `toml::Table`, and it needs `serde_core` only, not the derive crates). `cargo tree` shows six crates compiled into `xtask`: `toml`, `toml_parser`, `toml_datetime`, `serde_spanned`, `serde_core`, `winnow`. The other nine are optional dependencies that Cargo records in the lock for every feature of `toml` and `serde`; they are vendored and licensed but not compiled. Fourteen carry the standard MIT and Apache-2.0 texts (`unicode-ident` also the Unicode license, version 3); `winnow` carries only `LICENSE-MIT`, which is all its `MIT` license needs. Read in `vendor/`.

| Crate | Version | License | Status | Purpose | Approver |
|---|---|---|---|---|---|
| `equivalent` | 1.0.3 | Apache-2.0 OR MIT | locked | lock only: `indexmap` (optional dependency of `toml`); not compiled | controller under owner delegation, 2026-11-29, Task 0.4 |
| `hashbrown` | 0.17.2 | MIT OR Apache-2.0 | locked | lock only: `indexmap`; not compiled | controller under owner delegation, 2026-11-29, Task 0.4 |
| `indexmap` | 2.14.2 | Apache-2.0 OR MIT | locked | lock only: optional `toml` dependency (`preserve_order`); not compiled | controller under owner delegation, 2026-11-29, Task 0.4 |
| `proc-macro2` | 1.0.107 | MIT OR Apache-2.0 | locked | lock only: `serde_derive`; not compiled | controller under owner delegation, 2026-11-29, Task 0.4 |
| `quote` | 1.0.47 | MIT OR Apache-2.0 | locked | lock only: `serde_derive`; not compiled | controller under owner delegation, 2026-11-29, Task 0.4 |
| `serde_core` | 1.0.229 | MIT OR Apache-2.0 | locked | `toml::Table` and `toml::Value` data model | controller under owner delegation, 2026-11-29, Task 0.4 |
| `serde_derive` | 1.0.229 | MIT OR Apache-2.0 | locked | lock only: optional `serde_core` companion; not compiled | controller under owner delegation, 2026-11-29, Task 0.4 |
| `serde_spanned` | 1.1.3 | MIT OR Apache-2.0 | locked | `toml` span wrapper | controller under owner delegation, 2026-11-29, Task 0.4 |
| `syn` | 3.0.10 | MIT OR Apache-2.0 | locked | lock only: `serde_derive`; not compiled | controller under owner delegation, 2026-11-29, Task 0.4 |
| `toml` | 1.2.3+spec-1.1.0 | MIT OR Apache-2.0 | locked | parses `Cargo.lock`, vendored `Cargo.toml` and `rust-toolchain.toml` in `xtask deps` and `xtask notices` | controller under owner delegation, 2026-11-29, Task 0.4 |
| `toml_datetime` | 1.1.3+spec-1.1.0 | MIT OR Apache-2.0 | locked | `toml` date and time values | controller under owner delegation, 2026-11-29, Task 0.4 |
| `toml_parser` | 1.1.7+spec-1.1.0 | MIT OR Apache-2.0 | locked | `toml` parser front end | controller under owner delegation, 2026-11-29, Task 0.4 |
| `toml_writer` | 1.2.0+spec-1.1.0 | MIT OR Apache-2.0 | locked | lock only: `toml` `display` feature; not compiled | controller under owner delegation, 2026-11-29, Task 0.4 |
| `unicode-ident` | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 | locked | lock only: `proc-macro2`; not compiled | controller under owner delegation, 2026-11-29, Task 0.4 |
| `winnow` | 1.0.5 | MIT | locked | parser combinators under `toml_parser` | controller under owner delegation, 2026-11-29, Task 0.4 |

### Locked at Task 1.1

`sha2` (default features off) for the batch hash on the ACK path (`sp-model`: SHA-256 of up to a 4 MiB canonical document; the crate uses the CPU's SHA extensions where present) and for the tool digests of `xtask`, replacing the two owned SHA-256 implementations, so one implementation remains. `cargo tree -p sp-model --target x86_64-unknown-linux-musl` shows these compiled: `sha2`, `digest`, `block-buffer`, `crypto-common`, `hybrid-array`, `typenum`, `cpufeatures`, `cfg-if`; `libc` is in the lock for `cpufeatures` on other targets only. Licenses read from each vendored crate's own manifest and files: every crate has `license = "MIT OR Apache-2.0"` with `LICENSE-APACHE` and `LICENSE-MIT` (`typenum` also a `LICENSE`). Vendored on the egress VM with `cargo vendor vendor-rust` (the source replacement moved aside for the run), then `cargo deny --offline check`, `cargo xtask deps check` and `cargo xtask notices --check` rerun.

| Crate | Version | License | Status | Purpose | Approver |
|---|---|---|---|---|---|
| `block-buffer` | 0.12.1 | MIT OR Apache-2.0 | locked | block buffering under `digest` | controller under owner delegation, 2026-11-29, Task 1.1 |
| `cfg-if` | 1.0.5 | MIT OR Apache-2.0 | locked | `cfg` macro under `sha2` | controller under owner delegation, 2026-11-29, Task 1.1 |
| `cpufeatures` | 0.3.1 | MIT OR Apache-2.0 | locked | run-time CPU feature detection (SHA extensions) under `sha2` | controller under owner delegation, 2026-11-29, Task 1.1 |
| `crypto-common` | 0.2.2 | MIT OR Apache-2.0 | locked | shared traits under `digest` | controller under owner delegation, 2026-11-29, Task 1.1 |
| `digest` | 0.11.3 | MIT OR Apache-2.0 | locked | `Digest` trait under `sha2` | controller under owner delegation, 2026-11-29, Task 1.1 |
| `hybrid-array` | 0.4.15 | MIT OR Apache-2.0 | locked | fixed-size array types under `digest` | controller under owner delegation, 2026-11-29, Task 1.1 |
| `libc` | 0.2.191 | MIT OR Apache-2.0 | locked | `cpufeatures` on non-x86 targets (Task 1.1); compiled on Linux since Task 1.5 as the dependency of `redb` (its `FileBackend`, which `sp-storage` never uses; the `StorageBackend` of the metadata store is `sp-storage`'s own) | controller under owner delegation, 2026-11-29, Task 1.5 (first approved at Task 1.1) |
| `sha2` | 0.11.2 | MIT OR Apache-2.0 | locked | SHA-256 of the batch hash (`sp-model`), of the tool digests (`xtask`) and, streaming, of the sealed files, generation roots and verified-set records (`sp-durablefs`, Task 1.3: no new crate) | controller under owner delegation, 2026-11-29, Task 1.1 |
| `typenum` | 1.20.1 | MIT OR Apache-2.0 | locked | type-level numbers under `hybrid-array` | controller under owner delegation, 2026-11-29, Task 1.1 |

### Locked at Task 1.5

`redb` 5.0.0 with its default features (`std`; `logging`, `cache_metrics` and the `uuid` and `log` optional dependencies are off) for the typed metadata store of `sp-storage` (`meta`): four typed tables with fixed-width keys and values, opened with immediate durability through `sp-storage`'s own `redb::StorageBackend` over the `sp_sim::Disk` primitives (the audit below, against 5.0.0 itself). The only transitive package is `libc` (already locked at Task 1.1; its row above records the Linux use). `redb` ships `LICENSE-APACHE` and `LICENSE-MIT` (Apache-2.0 and MIT texts), license `MIT OR Apache-2.0` read from its own `Cargo.toml`. Vendored on the egress VM with `cargo vendor vendor-rust` (the source replacement moved aside for the run): only `vendor-rust/redb` is new and `Cargo.lock` gains the `redb` entry and the two new dependency edges of `sp-storage` (`redb`, `sp-model`); `cargo deny --offline check`, `cargo xtask deps check` and `cargo xtask notices --check` rerun on a build VM.

| Crate | Version | License | Status | Purpose | Approver |
|---|---|---|---|---|---|
| `redb` | 5.0.0 | MIT OR Apache-2.0 | locked | typed metadata store of `sp-storage` (`applied`, `receipts`, `tombstones`, `deny`); `StorageBackend` is the simulation seam | controller under owner delegation, 2026-11-29, Task 1.5 |

### Lab-only fuzz crate (Task 1.9 Step 4; not in `Cargo.lock`)

`fuzz/` is the cargo-fuzz crate of the Task 1.9 fuzz targets. It is its own workspace (an empty `[workspace]` table in `fuzz/Cargo.toml`) with its own `fuzz/Cargo.lock`, so no `cargo build --workspace`, no `ReleasePlan` invocation and no `xtask deps check` product graph contains it, and nothing in the repository workspace depends on it; the fuzz targets enable the `testing` feature of `sp-storage` and `sp-durablefs`, which the feature rule allows because the edge belongs to a package outside the product graph. Its one new third-party crate is `libfuzzer-sys` (what `cargo fuzz` links the targets with) and what that pulls in. The sources are in `vendor-rust/` beside the others, vendored on the egress VM with `cargo vendor --manifest-path Cargo.toml --sync fuzz/Cargo.toml vendor-rust` (the source replacement moved aside for the run; the root crates came out unchanged and eight directories were added), and `fuzz/Cargo.lock` was written by that run from the repository's own lock. Licenses are read from each vendored crate's own manifest.

`cargo deny --manifest-path fuzz/Cargo.toml --config fuzz/deny.toml check` is the check of this crate (advisories, bans, licenses and sources all pass against the RustSec copy of 2026-11-28). The repository policy `deny.toml` refuses `libfuzzer-sys`: its license is `(MIT OR Apache-2.0) AND NCSA` because it carries LLVM's libFuzzer source (`libfuzzer/`, which its README states is NCSA), and NCSA, the University of Illinois/NCSA Open Source License (permissive, BSD-style; OSI approved), is not on the allow list. `fuzz/deny.toml` is the repository policy plus one exception that allows NCSA for `libfuzzer-sys` alone. The crate ships `LICENSE-APACHE` and `LICENSE-MIT` and no NCSA text file. Nothing links `libfuzzer-sys` into a shipped binary. **Controller ruling R-32 accepts the NCSA license of `libfuzzer-sys` as a scoped exception, only in the lab-only `fuzz/` crate (excluded from the release set and from the product `cargo deny` check); the owner may veto.** The other crates are on the allow list. `getrandom` and `r-efi` are only dependencies of `jobserver` on Windows and of `getrandom` on UEFI (`r-efi` is `MIT OR Apache-2.0 OR LGPL-2.1-or-later`, an `OR` choice with allowed licenses); `find-msvc-tools` is compiled on Linux but only acts for the MSVC target.

| Crate | Version | License | Scope | Purpose | Approver |
|---|---|---|---|---|---|
| `libfuzzer-sys` | 0.4.13 | (MIT OR Apache-2.0) AND NCSA | lab only (`fuzz/`) | links the fuzz targets with libFuzzer (`cargo fuzz`) | controller ruling R-32 (NCSA accepted for `fuzz/` only; the owner may veto), Task 1.9 Step 4 |
| `arbitrary` | 1.5.0 | MIT OR Apache-2.0 | lab only (`fuzz/`) | structured inputs from the fuzzer's bytes (`libfuzzer-sys` re-exports it; the targets use `Unstructured`) | proposed by Task 1.9 Step 4 |
| `cc` | 1.12.0 | MIT OR Apache-2.0 | lab only (`fuzz/`, build script of `libfuzzer-sys`) | compiles the vendored libFuzzer C++ | proposed by Task 1.9 Step 4 |
| `find-msvc-tools` | 0.1.16 | MIT OR Apache-2.0 | lab only (`fuzz/`, under `cc`) | locates MSVC tools; inert on Linux | proposed by Task 1.9 Step 4 |
| `jobserver` | 0.1.35 | MIT OR Apache-2.0 | lab only (`fuzz/`, under `cc`) | GNU jobserver client of `cc` | proposed by Task 1.9 Step 4 |
| `shlex` | 2.0.1 | MIT OR Apache-2.0 | lab only (`fuzz/`, under `cc`) | shell-word splitting of `cc` flags | proposed by Task 1.9 Step 4 |
| `getrandom` | 0.4.3 | MIT OR Apache-2.0 | lab only (`fuzz/`, under `jobserver` on Windows) | not compiled on Linux | proposed by Task 1.9 Step 4 |
| `r-efi` | 6.0.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later | lab only (`fuzz/`, under `getrandom` on UEFI) | not compiled on Linux | proposed by Task 1.9 Step 4 |
### Locked at Task 1.9 (ruling R-34)

`rustix` 1.1.6 with `default-features = false` and the features `process` and `std`, in `sp-durablefs` (the I/O crate; no core crate depends on it; Linux targets only), for `getrlimit` and `setrlimit` of `RLIMIT_NOFILE` in the descriptor ceiling of `Engine::open`. It replaces the `prlimit(1)` subprocess that raised the soft limit (a PATH dependency and a child process on the open path); the call is safe Rust, so `sp-durablefs` keeps its zero `unsafe` blocks. The earlier candidate row of `rustix` (syscalls for `perf_event_open` and ring mmap) is replaced by the row below; that other use, and any other `rustix` feature, is not approved. On Linux (its `linux_raw` backend, used without `libc` on x86_64 and aarch64) it brings `bitflags`, `linux-raw-sys` and `errno`; `libc` (already locked) and `windows-sys` with `windows-link` are in the lock for other targets and the `libc` backend only. Licenses read from each vendored crate's own `Cargo.toml` and license files: `rustix` and `linux-raw-sys` are `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` (`LICENSE-APACHE`, `LICENSE-Apache-2.0_WITH_LLVM-exception`, `LICENSE-MIT`); `bitflags` and `errno` are `MIT OR Apache-2.0` (`LICENSE-APACHE`, `LICENSE-MIT`); `windows-sys` and `windows-link` are `MIT OR Apache-2.0` (`license-apache-2.0`, `license-mit`). Vendored on the egress VM with `cargo vendor vendor-rust` (the source replacement moved aside for the run): only the six directories below are new and `Cargo.lock` gains the six entries and the `rustix` edge of `sp-durablefs`; `cargo deny --offline --locked check`, `cargo xtask deps check` and `cargo xtask notices --check` rerun on a build VM.

| Crate | Version | License | Status | Purpose | Approver |
|---|---|---|---|---|---|
| `rustix` | 1.1.6 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | locked | `getrlimit`/`setrlimit` and `statvfs` (features `fs`, `process`, `std`) in `sp-durablefs` | controller under owner delegation, 2026-11-30, Task 1.9 R-34; Task 2.19 |
| `bitflags` | 2.13.2 | MIT OR Apache-2.0 | locked | flag types under `rustix` | controller under owner delegation, 2026-11-30, Task 1.9 R-34 |
| `linux-raw-sys` | 0.12.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | locked | Linux system call numbers and types under `rustix` | controller under owner delegation, 2026-11-30, Task 1.9 R-34 |
| `errno` | 0.3.15 | MIT OR Apache-2.0 | locked | `errno` access under `rustix` | controller under owner delegation, 2026-11-30, Task 1.9 R-34 |
| `windows-sys` | 0.61.2 | MIT OR Apache-2.0 | locked | Windows bindings under `errno` and `rustix` (not compiled on Linux) | controller under owner delegation, 2026-11-30, Task 1.9 R-34 |
| `windows-link` | 0.2.1 | MIT OR Apache-2.0 | locked | linking macro under `windows-sys` (not compiled on Linux) | controller under owner delegation, 2026-11-30, Task 1.9 R-34 |

### Locked at Task 2.1 (owner decision D112)

`raft` and `raft-proto` 0.7.0 are **path crates** (`third_party/raft-rs/raft`, `.../proto`: upstream raft-rs at commit `9f7274caaed6a9c6e85fe3637eaadca43a81b8b0`, two recorded patches, `third_party/raft-rs/{UPSTREAM,PATCHES.md}`, `docs/support/raft-audit.md`). Even though path crates carry no `source` in `Cargo.lock`, crates under `third_party/` are third-party code that ships: `cargo xtask deps check` requires a `locked` ledger row and verifies their manifest licenses just like vendored registry crates, and `cargo xtask notices` lists both in `THIRD_PARTY_NOTICES-rust` with `third_party/raft-rs/LICENSE`; their license is Apache-2.0 (that file, byte for byte upstream's, and `license = "Apache-2.0"` in both manifests). `raft` is built with `default-features = false` and `prost-codec` (a no-op marker): no `bytes`, no `rand`, no `protobuf`, no `protoc`, no `slog-*` terminal crates. The 0.7.0 candidate row and its `protoc`/`protobuf` audit note (below, Task 0.4) are superseded by this decision.

Everything `cargo tree -p sp-replica` compiles for them is in the table: `raft` and `raft-proto` 0.7.0 (audited path crates under `third_party/raft-rs/`), `prost` 0.11.9 with `prost-derive` (the one prost; `bytes`, `anyhow`, `itertools`, `either`, `syn` 1 and 2 under them), `lazy_static`, `fxhash` (with `byteorder`: the map hasher whose iteration order the same-seed trace test depends on), `getset`, `thiserror` 1 with `thiserror-impl`, `slog` (a discarding drain only; its default features bring `erased-serde`, `serde` and `rustversion`). Licenses are the `license` of each vendored manifest, read in `vendor-rust/` (the vendored copies are `cargo vendor` output of the egress VM, 2026-11-30): `byteorder` is `Unlicense OR MIT`, `slog` is `MPL-2.0 OR MIT OR Apache-2.0`, `fxhash` and `itertools` write `/` for `OR`; every crate has an allowed alternative. `cargo deny check` and the feature rule: `docs/support/raft-audit.md`.

| Crate | Version | License | Status | Purpose | Approver |
|---|---|---|---|---|---|
| `anyhow` | 1.0.105 | MIT OR Apache-2.0 | locked | build-time dependency of `prost-derive` (proc macro); no product use | owner decision D112, Task 2.1 |
| `byteorder` | 1.5.0 | Unlicense OR MIT | locked | `fxhash` | owner decision D112, Task 2.1 |
| `bytes` | 1.12.2 | MIT | locked | `prost` message buffers | owner decision D112, Task 2.1 |
| `either` | 1.19.0 | MIT OR Apache-2.0 | locked | `itertools` (`prost-derive`) | owner decision D112, Task 2.1 |
| `erased-serde` | 0.3.31 | MIT OR Apache-2.0 | locked | `slog` (default features) | owner decision D112, Task 2.1 |
| `fxhash` | 0.2.1 | Apache-2.0/MIT | locked | the hasher of every map of the vendored raft (deterministic iteration order) | owner decision D112, Task 2.1 |
| `getset` | 0.1.7 | MIT | locked | field getters of `raft` (proc macro) | owner decision D112, Task 2.1 |
| `itertools` | 0.10.5 | MIT/Apache-2.0 | locked | `prost-derive` (proc macro) | owner decision D112, Task 2.1 |
| `lazy_static` | 1.5.1 | MIT OR Apache-2.0 | locked | default instances of the generated `eraftpb` wrappers (`raft-proto`) | owner decision D112, Task 2.1 |
| `prost` | 0.11.9 | Apache-2.0 | locked | the `eraftpb` messages of the Raft wire format (generated code checked in, P1); the only prost | owner decision D112, Task 2.1 |
| `prost-derive` | 0.11.9 | Apache-2.0 | locked | `#[derive(prost::Message)]` of the checked-in generated code (proc macro) | owner decision D112, Task 2.1 |
| `raft` | 0.7.0 | Apache-2.0 | locked | audited vendored Raft consensus engine (`third_party/raft-rs/raft`, patches P1 and P2) | owner decision D112, Task 2.1 |
| `raft-proto` | 0.7.0 | Apache-2.0 | locked | checked-in `eraftpb` protobuf definitions of `raft` (`third_party/raft-rs/proto`, patch P1) | owner decision D112, Task 2.1 |
| `rustversion` | 1.0.23 | MIT OR Apache-2.0 | locked | `slog` (default features) | owner decision D112, Task 2.1 |
| `serde` | 1.0.229 | MIT OR Apache-2.0 | locked | `erased-serde` under `slog`; no derive | owner decision D112, Task 2.1 |
| `slog` | 2.8.2 | MPL-2.0 OR MIT OR Apache-2.0 | locked | the logger `raft` takes (a discarding drain; `slog::Discard`) | owner decision D112, Task 2.1 |
| `syn` | 1.0.109 | MIT OR Apache-2.0 | locked | `prost-derive` (proc macro) | owner decision D112, Task 2.1 |
| `syn` | 2.0.119 | MIT OR Apache-2.0 | locked | `thiserror-impl`, `getset` (proc macros) | owner decision D112, Task 2.1 |
| `thiserror` | 1.0.69 | MIT OR Apache-2.0 | locked | `raft::Error` | owner decision D112, Task 2.1 |
| `thiserror-impl` | 1.0.69 | MIT OR Apache-2.0 | locked | `#[derive(Error)]` of `thiserror` (proc macro) | owner decision D112, Task 2.1 |

### Locked at Task 2.12 (D111)

Peer transport mTLS shell (`crates/sp-replica/src/net/{tls,conn,server}.rs`, host-side files exempt from `lint-seams`, while `net/{wire,flow,x509}.rs` stay strict sans-IO). Per owner-delegated decision D111, TLS uses `rustls` 0.23.47 with `default-features = false`, `ring` and `std` (TLS 1.3 mutual TLS; `ring` 0.17.14 builds statically for `x86_64-unknown-linux-musl` with `CC_x86_64_unknown_linux_musl=cc`), bridged to `tokio` 1.54.1 via `tokio-rustls` 0.26.6 and `rustls-pki-types` 1.16.0. Neither `x509-parser` nor `rcgen` was adopted: peer SAN/CN extraction uses an owned, zero-unsafe, fuzzed DER X.509 reader (`crates/sp-replica/src/net/x509.rs`), and test PKI generation uses an owned deterministic Ed25519 X.509 v3 builder on `ring` so `Cargo.lock` stays completely free of `rand` (row `I-rep-3`). Vendored on the egress VM (`cargo vendor --manifest-path Cargo.toml --sync fuzz/Cargo.toml vendor-rust`); licenses read from each vendored crate's own `Cargo.toml` and license files.

| Crate | Version | License | Status | Purpose | Approver |
|---|---|---|---|---|---|
| `cc` | 1.12.0 | MIT OR Apache-2.0 | locked | build-time C/asm compiler for `ring` | controller under owner delegation (D111), 2026-12-02, Task 2.12 |
| `find-msvc-tools` | 0.1.16 | MIT OR Apache-2.0 | locked | MSVC tool discovery under `cc` (inert on Linux) | controller under owner delegation (D111), 2026-12-02, Task 2.12 |
| `getrandom` | 0.2.17 | MIT OR Apache-2.0 | locked | OS CSPRNG under `ring` (host TLS shell only; forbidden in sans-IO cores by `lint-seams`) | controller under owner delegation (D111), 2026-12-02, Task 2.12 |
| `mio` | 1.2.5 | MIT | locked | non-blocking I/O reactor under `tokio` | controller under owner delegation (D111), 2026-12-02, Task 2.12 |
| `once_cell` | 1.21.4 | MIT OR Apache-2.0 | locked | one-time initialization under `rustls` | controller under owner delegation (D111), 2026-12-02, Task 2.12 |
| `pin-project-lite` | 0.2.18 | Apache-2.0 OR MIT | locked | pin projection under `tokio` | controller under owner delegation (D111), 2026-12-02, Task 2.12 |
| `ring` | 0.17.14 | Apache-2.0 AND ISC | locked | D111 crypto provider for `rustls` (and deterministic Ed25519 test-PKI signing without `rand`) | controller under owner delegation (D111), 2026-12-02, Task 2.12 |
| `rustls` | 0.23.47 | Apache-2.0 OR ISC OR MIT | locked | TLS 1.3 mutual-TLS peer transport (`default-features = false`, `ring`, `std`) | controller under owner delegation (D111), 2026-12-02, Task 2.12 |
| `rustls-pki-types` | 1.16.0 | MIT OR Apache-2.0 | locked | X.509 certificate and private key types for `rustls` | controller under owner delegation (D111), 2026-12-02, Task 2.12 |
| `rustls-webpki` | 0.103.17 | ISC | locked | X.509 certificate chain and validity verifier under `rustls` | controller under owner delegation (D111), 2026-12-02, Task 2.12 |
| `shlex` | 2.0.1 | MIT OR Apache-2.0 | locked | shell-word splitting under `cc` | controller under owner delegation (D111), 2026-12-02, Task 2.12 |
| `socket2` | 0.6.5 | MIT OR Apache-2.0 | locked | socket options under `tokio` | controller under owner delegation (D111), 2026-12-02, Task 2.12 |
| `subtle` | 2.6.1 | BSD-3-Clause | locked | constant-time primitives under `rustls` | controller under owner delegation (D111), 2026-12-02, Task 2.12 |
| `tokio` | 1.54.1 | MIT | locked | async runtime for the host-side peer transport shell (`rt-multi-thread`, `net`, `io-util`, `sync`, `time`, `macros`) | controller under owner delegation (D111), 2026-12-02, Task 2.12 |
| `tokio-macros` | 2.7.2 | MIT | locked | async macros under `tokio` | controller under owner delegation (D111), 2026-12-02, Task 2.12 |
| `tokio-rustls` | 0.26.6 | MIT OR Apache-2.0 | locked | async TLS stream adapter between `tokio` and `rustls` | controller under owner delegation (D111), 2026-12-02, Task 2.12 |
| `untrusted` | 0.9.0 | ISC | locked | zero-copy slice reader under `ring` and `rustls-webpki` | controller under owner delegation (D111), 2026-12-02, Task 2.12 |
| `wasi` | 0.11.1+wasi-snapshot-preview1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | locked | WASI bindings under `getrandom` (not compiled on Linux) | controller under owner delegation (D111), 2026-12-02, Task 2.12 |
| `windows-sys` | 0.52.0 | MIT OR Apache-2.0 | locked | Windows bindings under `mio`, `socket2`, `tokio` (not compiled on Linux) | controller under owner delegation (D111), 2026-12-02, Task 2.12 |
| `windows-targets` | 0.52.6 | MIT OR Apache-2.0 | locked | Windows import library selector under `windows-sys` 0.52.0 (not compiled on Linux) | controller under owner delegation (D111), 2026-12-02, Task 2.12 |
| `windows_aarch64_gnullvm` | 0.52.6 | MIT OR Apache-2.0 | locked | Windows target bindings under `windows-targets` (not compiled on Linux) | controller under owner delegation (D111), 2026-12-02, Task 2.12 |
| `windows_aarch64_msvc` | 0.52.6 | MIT OR Apache-2.0 | locked | Windows target bindings under `windows-targets` (not compiled on Linux) | controller under owner delegation (D111), 2026-12-02, Task 2.12 |
| `windows_i686_gnu` | 0.52.6 | MIT OR Apache-2.0 | locked | Windows target bindings under `windows-targets` (not compiled on Linux) | controller under owner delegation (D111), 2026-12-02, Task 2.12 |
| `windows_i686_gnullvm` | 0.52.6 | MIT OR Apache-2.0 | locked | Windows target bindings under `windows-targets` (not compiled on Linux) | controller under owner delegation (D111), 2026-12-02, Task 2.12 |
| `windows_i686_msvc` | 0.52.6 | MIT OR Apache-2.0 | locked | Windows target bindings under `windows-targets` (not compiled on Linux) | controller under owner delegation (D111), 2026-12-02, Task 2.12 |
| `windows_x86_64_gnu` | 0.52.6 | MIT OR Apache-2.0 | locked | Windows target bindings under `windows-targets` (not compiled on Linux) | controller under owner delegation (D111), 2026-12-02, Task 2.12 |
| `windows_x86_64_gnullvm` | 0.52.6 | MIT OR Apache-2.0 | locked | Windows target bindings under `windows-targets` (not compiled on Linux) | controller under owner delegation (D111), 2026-12-02, Task 2.12 |
| `windows_x86_64_msvc` | 0.52.6 | MIT OR Apache-2.0 | locked | Windows target bindings under `windows-targets` (not compiled on Linux) | controller under owner delegation (D111), 2026-12-02, Task 2.12 |
| `zeroize` | 1.9.2 | Apache-2.0 OR MIT | locked | secret-memory zeroing under `rustls` | controller under owner delegation (D111), 2026-12-02, Task 2.12 |

### Locked at Task 2.20

Optional RFC 8878 Zstandard compression for typed sealed pages (`crates/sp-storage/src/codec/zstd.rs`, `ENCODING_PAGES_ZSTD_V1 = 3`, obligation `D7.3-2`). Evaluated `zstd` (`zstd-safe` + `zstd-sys` C libzstd, which adds 12 crates including `cc`, `pkg-config`, `jobserver`, and `r-efi` plus C compiler sensitivity for reproducible `x86_64-unknown-linux-musl` builds) against `ruzstd` 0.9.1 (`default-features = false`, `features = ["std"]`): a single pure-Rust, MIT-licensed crate with **zero transitive dependencies**, zero `build.rs`, zero `rand`/`protobuf` edges, and byte-identical reproducible release builds. Decompression validates the RFC 8878 frame header (magic, reserved bit, no external dictionary, `window_size <= 16 MiB`, declared `Frame_Content_Size <= max_decoded`) before initializing the decoder ring buffer, enforces `Read::take(max_decoded + 1)` against decompression bombs, and requires frame completion with zero trailing bytes. License read directly from `vendor-rust/ruzstd/Cargo.toml` (`license = "MIT"`) and `vendor-rust/ruzstd/LICENSE` (MIT text). Vendored on the egress lab VM with `cargo vendor --manifest-path Cargo.toml --sync fuzz/Cargo.toml vendor-rust` and verified offline (`cargo deny --offline --locked check`, `cargo xtask deps check`, `cargo xtask notices --check`, and reproducible two-checkout release digest test).

Measured release-mode (`--release`, single core on Linux x86_64) sealed segment compression ratio and end-to-end encode/decode throughput (MiB/s of `RowsV1` baseline bytes, 1,024 rows/page, `CompressionLevel::Fastest`):

| Workload | Rows | `RowsV1` | `PagesV1` (ratio) | `PagesZstdV1` (ratio vs `RowsV1` / vs `PagesV1`) | Encode `PagesV1` / `PagesZstdV1` | Decode `PagesV1` / `PagesZstdV1` |
|---|---|---|---|---|---|---|
| Metrics (float + count, 32 series, 15 s) | 10,240 | 1,577,088 B | 79,648 B (19.80x) | 38,276 B (41.20x / 2.08x) | 733.3 / 471.9 MiB/s | 550.6 / 573.1 MiB/s |
| Native histograms (int delta + float, 16 series) | 4,096 | 1,015,936 B | 78,740 B (12.90x) | 9,239 B (109.96x / 8.52x) | 555.2 / 461.5 MiB/s | 339.5 / 371.7 MiB/s |
| Structured JSON logs (~140 B/row, 16 streams) | 8,192 | 2,071,064 B | 1,199,984 B (1.73x) | 122,825 B (16.86x / 9.77x) | 165.5 / 130.3 MiB/s | 181.8 / 275.4 MiB/s |
| Replay chunks (dependency checkpoints, 8 sessions) | 1,024 | 352,996 B | 258,911 B (1.36x) | 36,076 B (9.78x / 7.18x) | 143.8 / 107.6 MiB/s | 158.9 / 227.5 MiB/s |

| Crate | Version | License | Status | Purpose | Approver |
|---|---|---|---|---|---|
| `ruzstd` | 0.9.1 | MIT | locked | pure-Rust RFC 8878 zstd compression/decompression for typed sealed pages (`sp-storage`, `default-features = false`, `std`, zero transitive deps) | controller under owner delegation, 2026-12-03, Task 2.20 |

### Locked at Task 3.1 (R-43 / D111, Phases 3–7 upfront batch)

Single upfront dependency batch for Phases 3–7 (`R-43`, D111): HTTP/1.1+2 server and HTTPS client (`axum` 0.8.9, `hyper` 1.13.0, `hyper-util` 0.1.21, `http` 1.6.0, `http-body-util` 0.1.5, `tower` 0.5.3), standard JSON DTOs (`serde_json` 1.0.154; canonical JSON remains owned in `sp-model`), Argon2id password KDF (`argon2` 0.6.0, `default-features = false`, `alloc`), pure-Rust gzip decompression (`flate2` 1.1.11, `default-features = false`, `rust_backend` / `miniz_oxide`), and strict YAML configuration parsing (`serde-saphyr` 2.2.0, D111). `openidconnect`, `lettre`, `rustls-pemfile`, `hmac`, `rand`, and `jsonwebtoken` remain unadopted: OIDC/JWKS and SMTP are authored cleanly over already-locked `ring` + `tokio-rustls` + `hyper-util`, keeping `Cargo.lock` free of `rand` (`I-rep-3`), free of RustSec advisories, and free of license exceptions. Vendored on the egress lab VM (`cargo vendor --manifest-path Cargo.toml --sync fuzz/Cargo.toml vendor-rust`); licenses read directly from each vendored crate's own `Cargo.toml`.

| Crate | Version | License | Status | Purpose | Approver |
|---|---|---|---|---|---|
| `adler2` | 2.0.1 | 0BSD OR MIT OR Apache-2.0 | locked | Adler-32 checksum under `miniz_oxide` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `annotate-snippets` | 0.12.18 | MIT OR Apache-2.0 | locked | diagnostic formatting under `serde-saphyr` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `anstyle` | 1.0.15 | MIT OR Apache-2.0 | locked | ANSI styling types under `annotate-snippets` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `argon2` | 0.6.0 | MIT OR Apache-2.0 | locked | Argon2id password KDF in `sp-auth` (`default-features = false`, `alloc`) | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `arraydeque` | 0.5.1 | MIT/Apache-2.0 | locked | bounded ring buffer under `granit-parser` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `atomic-waker` | 1.1.2 | Apache-2.0 OR MIT | locked | async waker primitive under `h2` and `hyper` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `autocfg` | 1.5.1 | Apache-2.0 OR MIT | locked | build-time feature probe under `num-traits` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `axum` | 0.8.9 | MIT | locked | HTTPS router and extractors in `sp-httpapi` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `axum-core` | 0.5.6 | MIT | locked | core traits and response types under `axum` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `base64` | 0.23.1 | MIT OR Apache-2.0 | locked | base64 decoding under `serde-saphyr` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `base64ct` | 1.8.3 | Apache-2.0 OR MIT | locked | constant-time base64 under `phc` / `password-hash` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `blake2` | 0.11.0 | MIT OR Apache-2.0 | locked | BLAKE2b hash primitive under `argon2` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `cmov` | 0.5.4 | Apache-2.0 OR MIT | locked | constant-time conditional moves under `ctutils` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `core_detect` | 1.0.0 | MIT/Apache-2.0 | locked | CPU feature probe under `simd-adler32` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `crc32fast` | 1.5.6 | MIT OR Apache-2.0 | locked | CRC32 checksum under `flate2` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `ctutils` | 0.4.8 | Apache-2.0 OR MIT | locked | constant-time utilities under `argon2` / `password-hash` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `encoding_rs` | 0.8.44 | (Apache-2.0 OR MIT) AND BSD-3-Clause | locked | text decoding under `serde-saphyr` / `multer` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `encoding_rs_io` | 0.1.8 | MIT OR Apache-2.0 | locked | streaming decoder adapter under `serde-saphyr` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `flate2` | 1.1.11 | MIT OR Apache-2.0 | locked | pure-Rust gzip/deflate decompression in `sp-ingest` (`rust_backend` / `miniz_oxide`) | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `fnv` | 1.0.7 | Apache-2.0 / MIT | locked | fast non-crypto hasher under `http` / `h2` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `form_urlencoded` | 1.2.3 | MIT OR Apache-2.0 | locked | query string decoding under `serde_urlencoded` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `futures-channel` | 0.3.34 | MIT OR Apache-2.0 | locked | async channels under `hyper` / `futures-util` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `futures-core` | 0.3.34 | MIT OR Apache-2.0 | locked | `Stream` trait under `axum` / `hyper` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `futures-sink` | 0.3.34 | MIT OR Apache-2.0 | locked | `Sink` trait under `futures-util` / `h2` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `futures-task` | 0.3.34 | MIT OR Apache-2.0 | locked | task waker utilities under `futures-util` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `futures-util` | 0.3.34 | MIT OR Apache-2.0 | locked | async combinators under `axum` / `hyper` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `granit-parser` | 2.2.0 | MIT OR Apache-2.0 | locked | YAML 1.2 parser engine under `serde-saphyr` | controller under owner delegation (R-43 / D111), 2026-12-04, Task 3.1 |
| `h2` | 0.4.21 | MIT | locked | HTTP/2 framing under `hyper` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `http` | 1.6.0 | MIT OR Apache-2.0 | locked | HTTP request/response/status types in `sp-httpapi` and `sp-diffref` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `http-body` | 1.1.0 | MIT | locked | streaming HTTP body trait under `hyper` / `axum` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `http-body-util` | 0.1.5 | MIT | locked | HTTP body combinators and bounded collection in `sp-httpapi` and `sp-diffref` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `httparse` | 1.10.1 | MIT OR Apache-2.0 | locked | HTTP/1.x parser under `hyper` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `httpdate` | 1.0.3 | MIT OR Apache-2.0 | locked | IMF-fixdate formatting under `hyper` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `hyper` | 1.13.0 | MIT | locked | HTTP/1.1+2 server and client protocol implementation | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `hyper-util` | 0.1.21 | MIT | locked | Tokio HTTP/HTTPS server and client connectors | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `itoa` | 1.0.19 | MIT OR Apache-2.0 | locked | integer formatting under `serde_json` / `hyper` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `matchit` | 0.8.4 | MIT AND BSD-3-Clause | locked | radix-tree path router under `axum` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `memchr` | 2.8.3 | Unlicense OR MIT | locked | fast byte scanning under `serde_json` / `multer` / `axum` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `mime` | 0.3.18 | MIT OR Apache-2.0 | locked | MIME media types under `axum` / `multer` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `miniz_oxide` | 0.9.1 | MIT OR Zlib OR Apache-2.0 | locked | pure-Rust DEFLATE implementation under `flate2` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `multer` | 3.1.0 | MIT | locked | streaming multipart parser under `axum` (`multipart` feature) | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `multiversion_no_op` | 1.0.0 | Apache-2.0 OR MIT | locked | dispatch helper under `simd-adler32` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `nohash-hasher` | 0.2.0 | Apache-2.0 OR MIT | locked | identity hasher under `serde-saphyr` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `num-traits` | 0.2.19 | MIT OR Apache-2.0 | locked | numeric traits under `serde-saphyr` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `password-hash` | 0.6.1 | MIT OR Apache-2.0 | locked | PHC password-hash format under `argon2` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `percent-encoding` | 2.3.2 | MIT OR Apache-2.0 | locked | URL percent-encoding under `axum` / `form_urlencoded` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `phc` | 0.6.1 | Apache-2.0 OR MIT | locked | PHC string format parser under `password-hash` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `ryu` | 1.0.23 | Apache-2.0 OR BSL-1.0 | locked | float formatting under `serde-saphyr` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `scopeguard` | 1.2.0 | MIT OR Apache-2.0 | locked | scope guard utility under `serde-saphyr` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `serde-saphyr` | 2.2.0 | MIT OR Apache-2.0 | locked | strict YAML config parser in `sp-auth` (D111) | controller under owner delegation (R-43 / D111), 2026-12-04, Task 3.1 |
| `serde_json` | 1.0.154 | MIT OR Apache-2.0 | locked | standard JSON DTO codecs (canonical JSON remains owned in `sp-model`) | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `serde_path_to_error` | 0.1.20 | MIT OR Apache-2.0 | locked | structured error path reporting under `axum` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `serde_urlencoded` | 0.7.1 | MIT/Apache-2.0 | locked | query string deserialization under `axum` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `signal-hook-registry` | 1.4.8 | MIT OR Apache-2.0 | locked | Unix signal registration under `tokio` (`signal` feature) | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `simd-adler32` | 0.3.10 | MIT | locked | accelerated Adler-32 under `miniz_oxide` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `simdutf8` | 0.1.5 | MIT OR Apache-2.0 | locked | UTF-8 validation under `granit-parser` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `slab` | 0.4.12 | MIT | locked | slab allocator under `h2` / `futures-util` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `smallvec` | 1.16.6 | MIT OR Apache-2.0 | locked | stack-allocated small vectors under `hyper` / `granit-parser` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `spin` | 0.9.9 | MIT | locked | spinlock primitive under `multer` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `sync_wrapper` | 1.0.2 | Apache-2.0 | locked | `Sync` wrapper under `axum` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `tokio-util` | 0.7.20 | MIT | locked | `tokio` stream/codec utilities under `h2` / `hyper-util` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `tower` | 0.5.3 | MIT | locked | HTTP service combinators in `sp-httpapi` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `tower-layer` | 0.3.3 | MIT | locked | service layer trait under `tower` / `axum` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `tower-service` | 0.3.3 | MIT | locked | `Service` trait under `tower` / `hyper-util` / `axum` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `tracing` | 0.1.44 | MIT | locked | instrumentation hooks under `h2` / `axum` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `tracing-core` | 0.1.36 | MIT | locked | core types under `tracing` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `try-lock` | 0.2.5 | MIT | locked | lightweight lock under `want` / `hyper` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `unicode-width` | 0.2.3 | MIT OR Apache-2.0 | locked | column width under `annotate-snippets` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `version_check` | 0.9.5 | MIT/Apache-2.0 | locked | rustc version probe under `serde-saphyr` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `want` | 0.3.2 | MIT | locked | readiness signalling under `hyper` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |
| `zmij` | 1.0.23 | MIT | locked | float formatting under `serde_json` | controller under owner delegation (R-43), 2026-12-04, Task 3.1 |

### Candidates (proposed, not in `Cargo.lock`)

The plan's candidate table, resolved on a lab VM with internet access at the versions below (latest stable; `rustls` 0.24-dev and `libc` 1.0-alpha excluded), license read from each crate's own manifest and license files. A candidate becomes `locked` only in the task that first uses it, with `cargo deny`, the license texts and the feature rule rerun then. Transitive packages get their own rows then; the notes record what the probe found.

| Crate | Version | License | Status | Purpose | Approver |
|---|---|---|---|---|---|
| `rustls-pemfile` | 2.2.0 | Apache-2.0 OR ISC OR MIT | candidate, not locked | do not adopt: RUSTSEC-2025-0134, unmaintained; `rustls-pki-types` parses PEM | candidate, not approved |
| `aws-lc-rs` | 1.19.0 | ISC AND (Apache-2.0 OR ISC) | candidate, not locked | rustls crypto provider option B (D111); `aws-lc-sys` 0.47.0 carries the C library | candidate, not approved |
| `crc32c` | 0.6.9 | MIT OR Apache-2.0 | candidate, not locked | WAL and segment frame checksums | candidate, not approved |
| `hmac` | 0.13.0 | MIT OR Apache-2.0 | candidate, not locked | HMAC (superseded by locked `ring::hmac` under R-43) | candidate, not approved |
| `rand` | 0.10.4 | MIT OR Apache-2.0 | candidate, not locked | randomness (superseded by locked `ring::rand::SystemRandom` under R-43) | candidate, not approved |
| `openidconnect` | 4.1.0 | MIT | candidate, not locked | OIDC; do not adopt (R-43): pulls `rsa` 0.9.10 (RUSTSEC-2023-0071) and `webpki-roots` (CDLA-Permissive-2.0); owned code on `ring` + `hyper-util` | candidate, not approved |
| `jsonwebtoken` | 12.0.0 | MIT | candidate, not locked | ID-token signature checks (superseded by owned verifier on locked `ring` under R-43) | candidate, not approved |
| `lettre` | 0.11.24 | MIT | candidate, not locked | SMTP provider; do not adopt (R-43): pulls `quoted_printable` 0.5.2 (0BSD); owned SMTP on `tokio` + `tokio-rustls` | candidate, not approved |
| `seccompiler` | 0.5.0 | Apache-2.0 OR BSD-3-Clause | candidate, not locked | seccomp filters | candidate, not approved |
| `clap` | 4.6.10 | MIT OR Apache-2.0 | candidate, not locked | command line (superseded by owned Go-flag-compatible parser under R-43) | candidate, not approved |
| `proptest` | 1.12.0 | MIT OR Apache-2.0 | candidate, not locked | property tests, dev only | candidate, not approved |
| `tempfile` | 3.27.0 | MIT OR Apache-2.0 | candidate, not locked | test directories, dev only | candidate, not approved |

License texts read in each crate's source (Task 0.4):

| Crates | Files found |
|---|---|
| `redb`, `serde`, `serde_json`, `clap`, `rand`, `sha2`, `hmac`, `argon2`, `crc32c`, `libc`, `proptest`, `tempfile`, `rustls-pki-types` | `LICENSE-APACHE` (Apache-2.0 text) and `LICENSE-MIT` (MIT text) |
| `tokio`, `hyper`, `hyper-util`, `axum`, `tower`, `openidconnect`, `jsonwebtoken`, `lettre` | `LICENSE` (MIT text) |
| `raft`, `prost` | `LICENSE` (Apache-2.0 text); the path crates `raft` and `raft-proto` 0.7.0 carry no license file in their own directories: the Apache-2.0 text is `third_party/raft-rs/LICENSE` one level up (byte for byte upstream's), which `cargo xtask notices` lists for both |
| `rustls`, `rustls-pemfile` | `LICENSE-APACHE`, `LICENSE-MIT`, `LICENSE-ISC` (rustls-pemfile also a `LICENSE` preamble naming the three) |
| `seccompiler` | `LICENSE-APACHE`, `LICENSE-BSD-3-Clause` |
| `rustix` | `LICENSE-APACHE`, `LICENSE-Apache-2.0_WITH_LLVM-exception`, `LICENSE-MIT`, `COPYRIGHT` |
| `ring` | `LICENSE` (preamble), `LICENSE-other-bits` (ISC, Brian Smith), `LICENSE-BoringSSL` (Apache-2.0 text, for code taken from BoringSSL; some BoringSSL-sourced files are ISC, the licence is at the top of each file), and `src/polyfill/once_cell/LICENSE-APACHE` and `LICENSE-MIT` for code from `once_cell` |
| `aws-lc-rs`, `aws-lc-sys` | `LICENSE`: new AWS-LC files Apache-2.0 OR ISC; BoringSSL-derived code ISC (older) or Apache-2.0 (newer); OpenSSL-derived code Apache-2.0 (the OpenSSL project relicensed to Apache-2.0, so no OpenSSL/SSLeay advertising-clause licence remains); `third_party/fiat/LICENSE`; `third_party/s2n-bignum` and `third_party/jitterentropy` carry no file named like a license in the crate (the manifest expression covers them: `Apache-2.0 OR ISC OR MIT-0` for s2n-bignum; confirm jitterentropy upstream, BSD-3-Clause OR GPL-2.0, at adoption) |
| `serde-saphyr` | `LICENSE-APACHE`, `LICENSE-MIT`; its parser `granit-parser` 2.2.0 `LICENSE` |

## Audits recorded at Task 0.4 (no code)

**`raft` 0.7.0, codec and entry size, against design section 6** (ingest batch: 1 MiB compressed, 4 MiB decompressed, record at most 256 KiB, up to 512 records; a Raft entry carries one batch, D110).

- **The prost codec needs `protoc` at build time.** `raft-proto` 0.7.0's `build.rs` runs `protobuf-build` 0.14, which with `prost-codec` runs `prost-build` 0.11.9; that panics with "Could not find `protoc`" unless `protoc` is installed or `PROTOC` names one. The lab VMs have none and no root. With the default `protobuf-codec` the same crate builds with no `protoc` (pure-Rust code generation).
- **Both codecs depend on `protobuf` 2.28.0**, which is a non-optional dependency of `raft` and `raft-proto`: RUSTSEC-2024-0437 (crash on uncontrolled recursion) applies to the lock either way, and `cargo deny` reports it. `prost-codec` additionally brings `prost` 0.11.9 beside the 0.14.6 candidate, and `raft` brings `rand` 0.8.8 beside `rand` 0.10.4 (`raft` draws election timeouts from it, the reason for the deterministic timeout seam in the plan).
- **No entry-size cap in the library.** `limit_size` always keeps at least the first entry whatever its size; `max_size_per_msg` is 0 by default (one entry per message, no byte bound); `max_uncommitted_size` defaults to unlimited and, when set, still always admits a proposal while the uncommitted size is zero (`maybe_increase_uncommitted_size`); the codec bounds a message by its input length only. A 4 MiB decompressed batch is therefore not refused by the library, and neither is a larger one: the adapter must reject a proposal above the section 6 limits before `propose` and a received message above them before decode.
- Consequence for the Phase 2 plan: the audit that starts that phase decides between the default codec with a recorded `RUSTSEC-2024-0437` exception, a vendored `protoc` lab tool (BSD-3-Clause, archive plus sha256 in `docs/support/rust-toolchain.md`), and replacing the library.

**`redb` 5.0.0, `StorageBackend`.** `pub trait StorageBackend: 'static + Debug + Send + Sync` with `len(&self) -> Result<u64, BackendError>`, `read(&self, offset: u64, out: &mut [u8]) -> Result<(), BackendError>`, `set_len(&self, len: u64) -> Result<(), BackendError>`, `sync_data(&self) -> Result<(), BackendError>`, `write(&self, offset: u64, data: &[u8]) -> Result<(), BackendError>`, and defaulted `close(&self)` and byte-range lock methods (`try_lock_range` and its release, default `BackendError::Unsupported`). All methods take `&self`, so an implementation must synchronise internally. New positions after `set_len` must read as zero. `close` is called exactly once, when the database drops (or when the last live write transaction completes). This is the seam the simulator implements; the Phase 1 plan confirms it again against the version it pins.

**`redb` 5.0.0 at Task 1.5 (read in the vendored source, used through `sp-storage`'s `meta::backend`).** Confirmed against 5.0.0 itself, and what the adapter does about it:

- The backend trait is `StorageBackend: 'static + Debug + Send + Sync`, so a disk behind it must be `Send + Sync`: `sp_sim::SimDisk` (its trace and clock were `Rc`/`Cell`) and `sp_durablefs::DomainDisk` (its owner lock was not `Sync`) were made so at this task, with no other change. The adapter holds the disk behind its own mutex, taken before the domain's.
- **Locking.** The byte-range lock methods keep the default `BackendError::Unsupported` (level 3 of the trait's documentation: the exclusive-writer mode, whole-file lock unsupported): the domain's `flock` on `<domain>/LOCK`, held for the domain's lifetime, is the lock (controller ruling R-13). No offset near `1 << 62` (the reserved lock range) is ever read or written.
- **Close.** `close` is called once, when the `Database` drops or the open fails; before it, `redb` records a clean shutdown and its allocator state with writes and syncs (`close_database`). After a latch the adapter refuses those writes and syncs, and `close` itself only releases the file handle.
- **Commit protocol.** The default for this mode, `Durability::Immediate`, is "1-phase commit with checksums" (`docs/design.md`): pages and the commit slot written, the primary bit flipped, one flush. After a crash it accepts the primary slot only if its transaction ID is newer and its checksums verify, and otherwise falls back to the other slot (`header.rs` `select_primary_slot`, `db.rs` `do_repair`): it cannot tell a torn attempt from damage to the last durable commit, and it can serve the previous commit silently. The store therefore calls **`WriteTransaction::set_two_phase_commit(true)` on every write transaction**, the schema bootstrap included: the pages and the inactive slot are flushed first, then the selector (and the two-phase flag, in the same god byte) is written and flushed. With the flag in the selected slot `redb` refuses a corrupt selected slot or selected tree (`Primary is corrupted despite 2-phase commit`) and never looks at the other slot; its own shutdown commit is two-phase too (`quick_repair` forces it). `Durability::Paranoid` is, per `transactions.rs`, `Immediate` plus the two-phase commit, i.e. the same protocol. The selector write is a write inside the 512-byte super-header, which relies on an atomic 512-byte write (stated in `docs/storage/format-v1.md`). **No checksum covers the selector itself**: flipping only the primary bit of the god byte after A then B selects the valid older slot A and `redb` serves it without an error (controller ruling R-20 accepts this; Task 1.6's open replays the certified WAL tail beyond the metadata's applied cut, row `I-meta-15`). Cost: two `sync_data` calls per commit instead of one, and about 320 more bytes.
- **Unclean shutdown.** An open after a crash rebuilds the allocator state by walking every tree (`set_check_integrity_on_open` also verifies every page checksum and reports damage as `StorageError::Corrupted` instead of panicking); the cost of a restart is proportional to the size of the metadata. A file that is not a database is an `Io` error of kind `InvalidData`, which the store reports as corrupt.
- **Fixed-width tables.** A table of `&[u8; N]` keys and values keeps no length arrays, so `TableStats::stored_bytes` is exactly entries x (key + value) (asserted by `meta_bounds.rs`).
- **Threads and clock.** `redb` spawns no thread and reads no clock on the paths used here; its `FileBackend` (the only user of `libc`, and of `std::fs`) is compiled in but never constructed.

## D111 proposal (YAML crate and TLS crypto provider)

Evidence gathered at Task 0.4; the controller records the decision.

**YAML.** `serde_yaml` is archived and excluded. Candidates: `serde-saphyr` 2.2.0 (stable; 3.0.0-rc.1 is a prerelease; newest release 2026-11-18; parser `granit-parser`; `#![forbid(unsafe_code)]` in its own source; deserialisation budgets), `serde_norway` 0.9.42 and `serde_yaml_ng` 0.10.0 (both serde_yaml forks on the transpiled C libyaml, `unsafe-libyaml-norway` has 238 lines of `unsafe`; last releases 2024-12 and 2024-05), `yaml-rust2` 0.13.2 and `saphyr` 0.4.1 (maintained parsers, no serde layer). On the config shapes `internal/config` decodes today (strict unknown-field rejection, duplicate-key rejection, scalar-or-map values, a serialiser for generated config), `serde-saphyr` rejected an unknown field and a duplicate key with line and column, refused `yes` for an integer, round-tripped a struct through its serialiser, and stopped a 9^9-leaf alias expansion with "budget breached" in 75 ms; `serde_norway` gave the same answers for unknown field, duplicate key and `yes` (the alias probe was not comparable). Licenses: `serde-saphyr`, `granit-parser`, `annotate-snippets`, `num-traits`, `smallvec`, `base64`, `encoding_rs_io` MIT OR Apache-2.0; `zmij`, `ordered-float` MIT; `nohash-hasher` Apache-2.0 OR MIT; `encoding_rs` (Apache-2.0 OR MIT) AND BSD-3-Clause; `cargo deny check licenses sources advisories` on the probe is clean. Risk: the crate is young (first release 2025-09) and its 3.0 line is in release-candidate; the fallback is an owned parser for the config subset.

**TLS provider.** Both providers were tried in a throwaway probe (`rustls` 0.23.46, TLS 1.3, in-process mutual-TLS handshake with an ECDSA P-256 chain, `rustls-pki-types` PEM parsing) for `x86_64-unknown-linux-musl` on a build VM with no network, using that VM's `cc` 14.2 (Debian gcc; no `musl-gcc`, no `cmake`, no `nasm`).

| | `ring` 0.17.14 | `aws-lc-rs` 1.19.0 (`aws-lc-sys` 0.47.0) |
|---|---|---|
| musl build with the VM's tools | builds in 21 s with `CC_x86_64_unknown_linux_musl=cc`; static-pie, 2.0 MB; handshake runs and passes | fails at link: `undefined reference to __isoc23_sscanf`, `__isoc23_strtol`: the C is compiled against glibc headers (no musl headers on the VM); `-U_GNU_SOURCE` and POSIX-source variants fail the same way |
| without `CC_..._musl` set | fails: `cc-rs` looks for `x86_64-linux-musl-gcc` | same |
| license of the crate | `Apache-2.0 AND ISC` | `ISC AND (Apache-2.0 OR ISC)` (`aws-lc-sys`: `ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0)`) |
| license texts | ISC, Apache-2.0 (BoringSSL part) and the `once_cell` MIT/Apache-2.0 polyfill, all on the allow list | ISC, Apache-2.0, MIT, BSD-3-Clause; the OpenSSL-derived code is Apache-2.0 now, so there is no advertising-clause licence; `third_party/jitterentropy` ships with no license file in the crate (upstream is BSD-3-Clause OR GPL-2.0, to be confirmed when adopted) |
| advisories (RustSec copy of 2026-11-28) | RUSTSEC-2025-0007 (unmaintained) is withdrawn: the rustls team maintains it; RUSTSEC-2025-0009 fixed in 0.17.12 | five 2026 advisories against `aws-lc-sys` < 0.38/0.39; 0.47.0 is outside all of them |
| vendored size | small | `aws-lc-sys` 69 MB of C source |

Recommendation: `ring` 0.17.14 for the build VMs and the musl release (the only one of the two that builds there today), with the `CC_x86_64_unknown_linux_musl=cc` setting recorded in the toolchain document; revisit `aws-lc-rs` when a lab build host gets musl headers (`musl-tools`) or cmake. Not decided here; adoption adds `ring` and its transitive crates to the ledger.
