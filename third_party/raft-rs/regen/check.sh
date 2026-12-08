#!/bin/sh
# Patch P1 regeneration check: regenerate the eraftpb code from proto/proto/eraftpb.proto with the pinned `protoc` and
# the pinned generator, and require it to equal proto/src/generated/ byte for byte.
#
#   PROTOC=/path/to/protoc-36.2/bin/protoc sh third_party/raft-rs/regen/check.sh
#
# Needs a registry (the generator's dependencies are fetched, locked by regen/Cargo.lock): run it on the lab VM that has
# egress. The `protoc` archive, its URL and its sha256 are in docs/support/rust-toolchain.md; this script refuses any
# other version. Nothing else in the repository runs `protoc`. A scratch directory is used and removed.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
raft=$(dirname "$here")
: "${PROTOC:?set PROTOC to the pinned protoc binary}"
want="libprotoc 36.2"
got=$("$PROTOC" --version)
[ "$got" = "$want" ] || { echo "error: protoc is '$got', the pin is '$want'" >&2; exit 1; }
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
mkdir -p "$scratch/out" "$scratch/regen"
# The generator is built from a copy outside the repository: the repository's `.cargo/config.toml` replaces crates-io
# with the vendored sources, which do not hold the generator.
cp -R "$here/Cargo.toml" "$here/Cargo.lock" "$here/src" "$scratch/regen/"
(cd "$scratch/regen" && CARGO_TARGET_DIR="$scratch/target" OUT_DIR="$scratch/out" PROTOC="$PROTOC" \
  cargo run --locked --quiet -- "$raft/proto/proto" >/dev/null)
status=0
for f in eraftpb.rs wrapper_eraftpb.rs mod.rs; do
  if cmp -s "$scratch/out/protos/$f" "$raft/proto/src/generated/$f"; then
    echo "same $f"
  else
    echo "DIFFERENT $f" >&2
    status=1
  fi
done
extra=$(ls "$scratch/out/protos" | grep -v -e '^eraftpb.rs$' -e '^wrapper_eraftpb.rs$' -e '^mod.rs$' || true)
[ -z "$extra" ] || { echo "error: unexpected generated files: $extra" >&2; status=1; }
exit $status
