<!-- Copyright 2026 Aryn Yklas; SPDX-License-Identifier: Apache-2.0 -->
# Source digest (decision D60)

Evidence is bound to the digest of the source tree it ran on (D60): every producer stamps its report with it, the gate compares the stamp with the digest of the tree it evaluates, and an auditor recomputes it on a clean checkout of the release commit and must get the same value. This document is the definition. The code is `xtask/src/digest.rs` (`cargo xtask source-digest`); the Go build's `go run ./build source-digest` is a difference detector only (decision D110), and its differences are ruled in [`docs/obligations/discrepancies.md`](../obligations/discrepancies.md).

The rule is versioned (`v1`): a change of any choice below changes the header of the hashed stream and so every digest; it is never edited in place without a new version.

The rule is defined for Unix file semantics: the owner-execute bit, symbolic links and paths that are byte strings. On a host that has none of them (Windows) `xtask` computes no digest: it refuses with an error naming the unix-only rule instead of guessing a value, so no digest from such a checkout can disagree with the Unix one. Evidence is produced and audited on Linux hosts.

## Rule

Let `root` be the top directory of a git work tree. The digest is `SHA-256` of the byte string

```
"soundpost-source-digest v1\n"  record(p1)  record(p2)  ...  record(pn)
record(p) = kind  " "  sha256(content(p)) as 64 lowercase hex digits  " "  p  NUL
```

where `p1 < p2 < ... < pn` are the paths of the [included files](#included-files) in ascending byte order of their path bytes (`memcmp` order, no collation), `kind` and `content` are defined under [entry kinds](#entry-kinds), and the digest is printed as 64 lowercase hex digits.

## Included files

A path is included when it is in the git index of `root` **or** is untracked and not ignored by the `.gitignore` files inside the tree, and it exists on disk. In git terms the set is `git ls-files -z --cached --others --exclude-per-directory=.gitignore`, minus the paths that are not on disk. Each choice, and why it binds the evaluated tree:

- **Index and untracked, not only the commit.** The gate evaluates the files on disk, so the digest must describe them: a modified, added or removed file changes it, committed or not. On a clean checkout of a commit the set is exactly the tree of that commit, so the auditor's recomputation agrees with the producer's. (`cargo xtask release` additionally refuses a tree that is not clean, so a release digest always equals the digest of its commit.)
- **Untracked files count.** A new, never-added test, fixture or source file changes what runs; leaving it out would let evidence be stamped for a tree that is not the one that ran.
- **Only the tree's own `.gitignore` files decide what is ignored.** `$GIT_DIR/info/exclude`, `core.excludesFile` and every other per-machine setting are not read: two machines would otherwise disagree about the same tree. Changing an ignore rule is a tracked edit and changes the digest.
- **A tracked file is included even when an ignore rule matches it** (a force-added file): the index says it is part of the tree.
- **Content is read from disk, never from the index or from git objects.** The bytes that ran are the bytes on disk; a staged-but-edited file is hashed as edited.
- **A tracked path that is absent on disk is not included** (a deletion, or a `skip-worktree` entry): the digest then differs from the digest of the full tree, which is the safe side.
- **Not included:** `.git` itself; every ignored untracked path (build output such as `target/`, `node_modules/`, `web/dist/`, scratch directories such as `.superpowers/` and `.tools/`, local secrets); empty directories (git does not record them).
- **Nested repositories and submodules are refused.** A path that git lists but that is a directory on disk (a gitlink or a nested repository) has no content the digest can hash; `source-digest` fails instead of skipping it.
- **A file that records the results of a run on the tree must be ignored.** If it were tracked or untracked-not-ignored it would change the tree it describes; evidence lives under `target/` or outside the tree.
- **Ignored inputs are outside the digest.** A build that consumes an ignored, generated file (the embedded `web/dist` bundle, Phase 3) must reproduce it from tracked sources and record that file set's own digest next to the source digest in the release record. The source digest alone says nothing about such a file.

## Entry kinds

| kind | what it is | `content(p)` |
|---|---|---|
| `f` | regular file, owner-execute bit clear | the bytes of the file |
| `x` | regular file, owner-execute bit set | the bytes of the file |
| `l` | symbolic link | the bytes of the link target as stored (`readlink`), never followed |

- **Bytes are exactly the bytes on disk.** There is no line-ending conversion, no BOM handling and no filter. `.gitattributes` (`* text=auto eol=lf`) makes every checkout LF; a work tree that holds CRLF instead holds other bytes and has another digest, as it should: those are the bytes a test would read.
- **The owner-execute bit is part of the identity** (`x` versus `f`): git records it, and a script that is no longer executable changes what runs. Every other permission bit is ignored: git does not record them and the umask differs by machine.
- **A symlink is identified by its target, not followed.** Following would read outside the tree (or loop) and make the digest depend on files the tree does not contain. A dangling link is fine.
- **A listed path that is none of these (socket, fifo, device) is an error.** Git itself lists no untracked socket, fifo or device, so one of those is not part of the tree.
- Timestamps, owners and group are never read.

Paths are relative to `root`, `/`-separated, with no leading `./`, exactly the bytes git reports with `-z` (no quoting, no Unicode normalization, non-UTF-8 allowed). Because the record ends with `NUL`, which no path contains, and the first two fields have fixed form, the record stream is unambiguous even for paths with spaces or newlines.

## Release build

`cargo xtask release --version V --out DIR` builds the canonical release plan (`ReleasePlan` in `xtask/src/deps.rs`: every product package, default features only, `cargo build --release --locked --offline`) for the one release target, `x86_64-unknown-linux-musl` (decision D10), and writes `DIR/bin/<name>` for every bin target and `DIR/BUILD.txt`.

- **Flags.** `-C target-feature=+crt-static` and `--remap-path-prefix=<checkout>=/build`, set through `CARGO_ENCODED_RUSTFLAGS`, which outranks `RUSTFLAGS` and every `rustflags` setting of a Cargo configuration; no environment of the machine adds a flag. The binary carries no path of the checkout it was built in.
- **Toolchain.** `rustc` must report the version `rust-toolchain.toml` pins (the check of `cargo xtask toolchain verify`).
- **Clean tree.** A release of a tree that is not clean is refused (see [Commands](#commands)), so the digest it records is the digest of `HEAD`. The digest is taken before the build and again after it; a build that changed the tree is refused.
- **Static.** Every binary is checked before it is copied: a program interpreter in its ELF program headers (dynamic linking) is refused.
- **Bin targets.** Every `bin` target of the product packages. While no product package has one (Phase 0), the tool `xtask` stands in as the only bin target, so the reproducibility check has a binary to compare; `BUILD.txt` says so in a `note:` line. Embedding `web/dist` is wired in Phase 3, with the digest of that ignored input recorded beside the source digest (see [Included files](#included-files)).
- **`BUILD.txt`.** `version`, `commit` (`HEAD`), `source-digest`, `target`, the compiler's `rustc -vV` fields, `cargo -V`, the flags, the cargo arguments and the sha256 of each binary in `sha256sum` format. It names no path of the machine and no time, so two builds of one commit with one toolchain write the same file.
- **Reproducibility.** Two releases of one commit with one toolchain must give the same binary sha256. The Phase 0 smoke compares the `xtask` binary built from two checkouts at different paths (a test) and from two machines (a lab run, recorded in the task report); it becomes a gate once product binaries exist (`I-release-1`).

## Commands

- `cargo xtask source-digest [--root DIR]` prints the digest and a newline. It needs `git` on `PATH` and `root` to be the top directory of a work tree (a subdirectory of a larger repository is refused: its ignore rules would come from outside). Git is run without `GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE` and without the user's or system's configuration.
- `cargo xtask obligations run --phase N` computes the digest of the tree it evaluates itself and writes it to the result file; a `--build-digest` or `SP_BUILD_DIGEST` that is given must equal it. It computes the digest again when the run ends and fails, writing no result, when the tree then differs from the one it started with (a change that is reverted before the end is not seen).
- `cargo xtask models check` stamps its record (`target/models/result.json`) with the digest of the tree it runs on, computed the same way; a `--build-digest` or `SP_BUILD_DIGEST` that is given must equal it. The gate refuses a record bound to any other digest.
- `cargo xtask release --version V --out DIR` refuses a tree that is not clean: any modified, staged, deleted or mode-changed tracked file, or any untracked file that is not ignored by the tree's `.gitignore` files. It records the digest and `HEAD` in `BUILD.txt`.

## Worked example

`xtask/tests/digest.rs` builds the D60 fixture tree (tracked, tracked-and-ignored, untracked, ignored, deleted, executable, symlinked, CRLF, empty and non-ASCII-named files) and compares the digest with the value computed there by hand from this rule: the per-file `sha256sum` lines, the record stream they form and its `sha256sum`.
