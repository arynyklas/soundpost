<!-- Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0 -->
# Rust toolchain: pin, offline install, lab-only tools

The Rust workspace builds with exactly one stable toolchain, named in [`rust-toolchain.toml`](../../rust-toolchain.toml). Lab VMs have no internet and no rustup, so the toolchain is installed from the standalone archives below and `cargo xtask toolchain verify` checks the result:

- `rustc --version` must report the version pinned in `rust-toolchain.toml` (an exact `x.y.z`, never a channel name);
- the installation must carry the receipt `lib/rustlib/soundpost-receipt.sha256` (written by the install step below), and every archive in it, plus the host archive and the std archive of each Linux target in `rust-toolchain.toml`, must have the sha256 recorded in the next section, with the installer's `manifest-*` files present.

It prints `ok <version>` and exits 0, or prints `error: ...` to stderr and exits 1. `RUSTC` overrides the `rustc` looked up on `PATH`.

## Stable 1.100.1 archives

`rustc 1.100.1 (20ddd0171 2026-11-25)`, LLVM 23.1.5, stable channel manifest dated 2026-11-27 (`https://static.rust-lang.org/dist/channel-rust-1.100.1.toml`). Each sha256 was computed on the downloaded file, matches the `.sha256` published next to it, and matches `xz_hash` in the channel manifest.

```
cf0d1dc00dbccc0bc63ec0bdb3da8bafe3e969cb3fbfa36dc5e6205467a50fea  rust-1.100.1-x86_64-unknown-linux-gnu.tar.xz
077a34ee391534782ff4b33e7d47f9517f694b92ae7c60e2a8526cce043da8ad  rust-std-1.100.1-x86_64-unknown-linux-musl.tar.xz
```

URL of each: `https://static.rust-lang.org/dist/<archive name>`. The release is linux/amd64 only (decision D10): the Windows target and its std archive are out_of_release_scope and are neither pinned nor installed; `verify` checks the installation of each pinned target.

## Offline install (user level, under `/home/sp`)

1. On a VM with egress, download the two archives and their `.sha256` files into `~/dist/rust/1.100.1/`; compare with the table above (`sha256sum -c *.sha256`). Copy them to the other VMs by `scp` through a workstation.
2. On each VM, as the build user, with `V=1.100.1`, `H=x86_64-unknown-linux-gnu`, `M=x86_64-unknown-linux-musl`, `D=$HOME/dist/rust/$V`, `P=$HOME/.rust/$V`:

```
cd "$D" && sha256sum -c rust-$V-$H.tar.xz.sha256 rust-std-$V-$M.tar.xz.sha256
T=$(mktemp -d)
tar -xJf rust-$V-$H.tar.xz -C "$T" && "$T/rust-$V-$H/install.sh" --prefix="$P" --disable-ldconfig
tar -xJf rust-std-$V-$M.tar.xz -C "$T" && "$T/rust-std-$V-$M/install.sh" --prefix="$P" --disable-ldconfig
cat rust-$V-$H.tar.xz.sha256 rust-std-$V-$M.tar.xz.sha256 > "$P/lib/rustlib/soundpost-receipt.sha256"
rm -rf "$T"
```

3. Put `$P/bin` first on `PATH` (`PATH=$HOME/.rust/1.100.1/bin:$PATH`) and run `cargo xtask toolchain verify` in the repository: `ok 1.100.1`.

Nothing needs root, apt or a network. A new pin means new archives, new sha256 lines here, a new prefix and a new `rust-toolchain.toml`; the old prefix is deleted, not edited.

## Linker

`x86_64-unknown-linux-gnu` links through the `rust-lld` that ships in the 1.100.1 archive by default: `rustc --print link-args` shows `cc -B<prefix>/lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld -fuse-ld=lld`, and a link error trace names `.../gcc-ld/ld.lld`. A hello-world build plus link at `opt-level=0` took 0.07 s on a lab VM (0.12 s with `-fuse-ld=bfd`). Debian's `mold` and `clang` packages therefore stay a dev/test-only option on `x86_64-unknown-linux-gnu`, are not installed on the lab VMs (no apt there), and are never used by `xtask release`, which builds the shipped binaries with the default linker of the pinned toolchain. Revisit only if a measured link of the real workspace is slow.

## Nightly for the ThreadSanitizer run (Task 1.9)

Used only for the ThreadSanitizer run (`-Zsanitizer=thread` with `-Zbuild-std`), never for a shipped binary. Dated nightly **2026-11-28** (`rustc 1.102.0-nightly (c82ce1563 2026-11-27)`), archives from `https://static.rust-lang.org/dist/2026-11-28/`; sha256 equals the `.sha256` published there and `xz_hash` in that day's `channel-rust-nightly.toml`. Downloaded, not installed; kept in `~/dist/rust/nightly-2026-11-28/` on a build VM, together with the channel manifest.

```
468a1f206e2c4e548b2fc7190769cbc1842cb3256221e5d1449e73353db642c9  rust-nightly-x86_64-unknown-linux-gnu.tar.xz
d496cbd3caa1bbab32f31fc28b464f16ca4cb66c0d1b53a9825a3ea6aa90d260  rust-src-nightly.tar.xz
```

Install with the same recipe into `$HOME/.rust/nightly-2026-11-28` (`rust-nightly-x86_64-unknown-linux-gnu` and `rust-src-nightly` directories; the second install adds `rust-src`). The nightly prefix is never put on `PATH` for ordinary builds; the sanitizer task invokes its `cargo` explicitly.

### ThreadSanitizer run, offline

`-Zbuild-std` builds the standard library from `rust-src`, and the 31 registry crates that library depends on (the `[[package]]` entries with a `source` in `lib/rustlib/src/rust/library/Cargo.lock` of the nightly prefix) are not in `vendor-rust/`. They are fetched once, outside the repository, on a machine with egress: for each entry download `https://static.crates.io/crates/<name>/<name>-<version>.crate`, refuse it unless its sha256 equals the `checksum` of the lock entry, unpack it to `<scratch>/vendor-all/<name>-<version>/` beside a copy of `vendor-rust/`, and write `{"files":{},"package":"<checksum>"}` as `.cargo-checksum.json` in each new directory. The run names that directory through `--config`, so `.cargo/config.toml` and `Cargo.lock` stay as they are; the target is given explicitly so that build scripts and proc macros are not instrumented:

```
NB=$HOME/.rust/nightly-2026-11-28/bin
PATH=$NB:$PATH RUSTC=$NB/rustc RUSTFLAGS=-Zsanitizer=thread RUSTDOCFLAGS=-Zsanitizer=thread CARGO_TARGET_DIR=<scratch>/target \
  cargo test -Zbuild-std --target x86_64-unknown-linux-gnu --release --locked --offline \
  --config 'source.vendored-sources.directory="<scratch>/vendor-all"' -p sp-storage
```

The same for `-p sp-durablefs`. `RUSTDOCFLAGS` carries the flag to the doctests: without it rustdoc builds them uninstrumented and fails with an ABI-mismatch error. A run is clean when the output holds no `WARNING: ThreadSanitizer` line and every test passes.

## Lab-only verification tools

Not part of any shipped build. Archives are fetched on a VM with egress, kept in `~/dist/tools/` on a build VM, and installed by the task that uses them, at user level only.

| Tool | Version | Source | sha256 |
|---|---|---|---|
| Java runtime (Eclipse Temurin JDK, for TLA+) | 21.0.13.1+2 | `https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13.1%2B2/OpenJDK21U-jdk_x64_linux_hotspot_21.0.13.1_2.tar.gz` | `bb8a93f9ae6e7a693b2b721e85dbeff26ae1a77447985a8d7afcdd9c7cf6222e` (equals the published `.sha256.txt`) |
| TLA+ tools jar | v1.7.4 (release, not the 1.8 prerelease) | `https://github.com/tlaplus/tlaplus/releases/download/v1.7.4/tla2tools.jar` | `936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88` (release publishes none; computed on download) |
| `cargo-fuzz` | 0.13.2 | `https://static.crates.io/crates/cargo-fuzz/cargo-fuzz-0.13.2.crate` | `5acfd01930e49823e58c30dd8012d3338a620377d7c7d4cc140ca4b2169400e2` (crates.io checksum, verified) |
| `cargo-mutants` | 27.1.0 | `https://static.crates.io/crates/cargo-mutants/cargo-mutants-27.1.0.crate` | `07072e7bcdeb425d5e5fdbfd9f15a2c749e23cb2edf5ef40aee5876760ae1cf9` (crates.io checksum, verified) |
| `cargo-deny` | 0.22.2 | `https://static.crates.io/crates/cargo-deny/cargo-deny-0.22.2.crate` | `6ef2a6eee946dfa9dc44116568fd24130418e314c8b42b0a4cccd36425ee6121` (crates.io checksum, verified) |
| `protoc` (regeneration only, PR-1 patch P1) | 36.2 (`libprotoc 36.2`) | `https://github.com/protocolbuffers/protobuf/releases/download/v36.2/protoc-36.2-linux-x86_64.zip` | `121f6c7afe1d4d0e3ea6aab9432038599250134cbf4474cb1167d2c7decd4278` (computed on the downloaded `protoc-36.2-linux-x86_64.zip`, 3 681 545 bytes; the release publishes no checksum file) |

`protoc` is used for one thing: regenerating the checked-in `eraftpb` code of the vendored raft-rs (`third_party/raft-rs/PATCHES.md`, P1) and checking that the checked-in code equals the regeneration. It is never in a build step of any profile and never on a build VM's `PATH`: on the one VM with egress, `unzip` the archive into `~/dist/tools/protoc-36.2/` (after `sha256sum -c` against the row above) and run `PROTOC=~/dist/tools/protoc-36.2/bin/protoc sh third_party/raft-rs/regen/check.sh`; the script refuses any `protoc` that does not print `libprotoc 36.2` and fetches the pinned generator (`protobuf-build` 0.15.1, `third_party/raft-rs/regen/Cargo.lock`) from the registry, which is why it runs only there. `SP_PROTOC=<that binary> cargo test -p sp-replica --test audit_lock` runs the same check from the test suite.

Install steps (no root, no network on the build VM):

- **Java and TLA+.** `mkdir -p ~/opt && tar -xzf ~/dist/tools/jdk/OpenJDK21U-jdk_x64_linux_hotspot_21.0.13.1_2.tar.gz -C ~/opt`, then run `~/opt/jdk-21.0.13.1+2/bin/java -cp ~/dist/tools/tla/tla2tools.jar tlc2.TLC <spec>` (SANY: `tla2sany.SANY`). Verify the sha256 of both files against this table first. `cargo xtask models check` (Task 0.10, [models/README.md](../../models/README.md)) installs nothing: it takes the JDK from `~/opt/jdk-<version>/bin/java` (the version of the table's Java row, `SP_TLA_JAVA` names another `java`) and the jar from `~/dist/tools/tla/tla2tools.jar` (`SP_TLA2TOOLS`), verifies the jar's sha256 against the table and the JDK's `release` file against its version, and refuses to run otherwise.
- **Cargo tools.** Their dependencies are vendored on the egress VM from the verified `.crate` (`tar -xzf <crate>`, then `cargo vendor --locked vendor` inside it, using that crate's own `Cargo.lock`) and tarred as `~/dist/tools/crates/<name>-<version>-vendored-src.tar.gz` (the tar itself is not reproducible; the `.crate` checksum above is what is pinned). On a build VM:

```
mkdir -p ~/opt/build/$N-$VER && tar -xzf ~/dist/tools/crates/$N-$VER-vendored-src.tar.gz -C ~/opt/build/$N-$VER
cd ~/opt/build/$N-$VER && mkdir .cargo
printf '[source.crates-io]\nreplace-with = "vendored-sources"\n\n[source.vendored-sources]\ndirectory = "vendor"\n' > .cargo/config.toml
PATH=$HOME/.rust/1.100.1/bin:$PATH cargo install --locked --offline --path . --root ~/opt/cargo-tools
```

  with `N`/`VER` as in the table; binaries land in `~/opt/cargo-tools/bin`. `cargo-fuzz` runs fuzz targets with the nightly above, not with the stable toolchain.

### Installing the nightly and running the lab tools (Task 1.9 Step 4)

- **Nightly.** Same recipe as the stable install above, with the archives of the nightly section (`rust-nightly-x86_64-unknown-linux-gnu.tar.xz` and `rust-src-nightly.tar.xz`, sha256 checked first), into `$HOME/.rust/nightly-2026-11-28`: `tar -xJf rust-nightly-x86_64-unknown-linux-gnu.tar.xz -C "$T" && "$T/rust-nightly-x86_64-unknown-linux-gnu/install.sh" --prefix="$HOME/.rust/nightly-2026-11-28" --disable-ldconfig`, then the same for `rust-src-nightly`. It is used by `cargo-fuzz` (the libFuzzer coverage instrumentation takes nightly-only compiler flags) and by the sanitizer run, and by nothing else; it is never first on `PATH` for an ordinary build. No `-Zbuild-std` is used by the fuzz runs (the VMs are offline), so the standard library is not instrumented.
- **`cargo-fuzz` and `cargo-mutants`.** Built from their vendored sources with the stable toolchain (recipe above, `N`/`VER` from the table), into `~/opt/cargo-tools/bin`.
- **The `cargo` wrapper for `cargo-fuzz`.** `cargo-fuzz` runs the `cargo` on `PATH` and takes no `--locked`/`--offline`, so it needs a `cargo` that is the nightly one and locked and offline (a lab rule: every cargo command is). Put this script, executable, in a directory that comes first on `PATH` (`/home/sp/t/<lane>/bin/cargo`, outside the repository):

```
#!/bin/sh
# cargo wrapper for cargo-fuzz: nightly cargo, every build-like subcommand locked and offline.
real=$HOME/.rust/nightly-2026-11-28/bin/cargo
cmd="$1"; shift
case "$cmd" in
  build|run|test|check|metadata|fetch|tree) exec $real "$cmd" --locked --offline "$@" ;;
  *) exec $real "$cmd" "$@" ;;
esac
```

- **Fuzzing** (crate `fuzz/`, own workspace and lock; targets `wal_frame`, `frontier_slot`, `segment_decode`, `snapshot_decode`, `generation_decode`, `wal_recover`). From the repository root on a lab VM:

```
export PATH=/home/sp/t/<lane>/bin:$HOME/.rust/nightly-2026-11-28/bin:$HOME/opt/cargo-tools/bin:$PATH
cd fuzz && cargo-fuzz fuzz run <target> -- -max_total_time=2160 -max_len=8192 -use_value_profile=1 -artifact_prefix=<dir>/
```

  `-max_len 4096` for `wal_recover`. A crash leaves `crash-<hash>` in the artifact directory; minimize it with `cargo-fuzz fuzz tmin <target> <file>` and turn it into a regression test before fixing. `cargo deny --manifest-path fuzz/Cargo.toml --config fuzz/deny.toml check` is the dependency check of this crate (ruling R-32 for its one NCSA exception).
- **Mutation testing** (`cargo-mutants`, stable toolchain, debug profile; it copies the tree into `$TMPDIR` for each worker):

```
export PATH=$HOME/.rust/1.100.1/bin:$HOME/opt/cargo-tools/bin:$PATH TMPDIR=/home/sp/t/<lane>/tmp
cargo mutants --cargo-arg=--locked --cargo-arg=--offline --output /home/sp/t/<lane>/mut/<run> --no-times \
  -p sp-storage --file 'crates/sp-storage/src/wal/*.rs' --file crates/sp-storage/src/group.rs \
  --file crates/sp-storage/src/apply.rs --file crates/sp-storage/src/handoff.rs --file crates/sp-storage/src/erase.rs \
  -j 8 --minimum-test-timeout 120 --timeout 450
cargo mutants ... -p sp-durablefs --file crates/sp-durablefs/src/generation.rs --test-package sp-durablefs
```

  A mutant is MISSED when the tests of the package pass with it, TIMEOUT when they do not finish in `--timeout` seconds, UNVIABLE when it does not compile. `--iterate` skips what an earlier run in the same output directory caught. To check one fix, restrict the tests and the mutants: `-F '<regex on the mutant name>' --cargo-test-arg=--test --cargo-test-arg=<test file>`. The hand-written ordering mutants (`qualification/mutants/ordering.py`) run the same way in a scratch lane: `python3 qualification/mutants/ordering.py` (stable toolchain on `PATH`; it replaces a text in the source, runs `cargo test -p sp-storage --release --locked --offline`, restores the file).

  Ruling R-35 splits the `wal/*.rs` run. The reduced pass (a gate: `recover.rs`, `frontier.rs` and the certification path of `core.rs`, with the test targets that exercise them, and every viable survivor killed or proven equivalent) and the full pass (a lab nightly, run id `wfull1` of 2026-11-30, outcomes in `.superpowers/sdd/rust/phase1-step4.md`):

```
cargo mutants ... -p sp-storage --file crates/sp-storage/src/wal/recover.rs --file crates/sp-storage/src/wal/frontier.rs \
  --file crates/sp-storage/src/wal/core.rs -E 'fmt|WalCore::(status|dropped_completions|incarnation|is_idle|is_empty)' \
  -j 6 --minimum-test-timeout 120 --timeout 450 -- --lib --test wal --test group_sim --test group_core --test group \
  --test append --test domain_loss --test erase_sim --test snapshot_codec --test format --test gap_limits --test bounds
cargo mutants ... -p sp-storage --file 'crates/sp-storage/src/wal/*.rs' -j 4 -v -V --minimum-test-timeout 120 --timeout 450
```

  A survivor of a subset of the test targets is not a surviving mutant until it is re-run with the whole package. A TIMEOUT of `generation.rs` under the whole suite can be nothing but the 10 000-commit test (133 s in debug): `-- -- --skip over_ten_thousand_commits_none_is_refused_and_the_bytes_per_commit_are_amortized` finds the real outcome of such a mutant; one that still times out is a loop that does not end (ruling R-35 classifies it).
