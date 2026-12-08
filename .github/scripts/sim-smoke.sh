#!/usr/bin/env bash
# Copyright 2026 Aryn Yklas
# SPDX-License-Identifier: Apache-2.0
#
# The `sim-smoke` job of .github/workflows/rust.yml: every `sim` suite registered in docs/obligations/suites.md runs at
# its registered seed budget (the `seeds` column is the least number of seeds a campaign runs), on the commit under test.
#
# A registered test is run the way the phase gate runs it (`cargo xtask obligations run`): alone in its own Cargo
# invocation, with SP_BUILD_DIGEST set to the source digest, SP_SIM_SEED and SP_SIM_SUITE removed, and the campaigns it
# ran recorded in SP_SIM_EVIDENCE. The test passes only if Cargo exits 0 and the evidence file records a campaign of its
# suite with at least `seeds` runs under that digest. The phase gate stays the authority; this is its per-commit part.
#
# With no registered `sim` suite the job has nothing to run and says so; it does not pass silently.
#
# SUITES_FILE overrides the registry path (the job's own check of this script uses it).
set -euo pipefail

suites_file="${SUITES_FILE:-docs/obligations/suites.md}"

# Row shapes (docs/obligations/suites.md): `| suite | kind | crate | seeds |` and `| suite | test |`.
suite_rows=$(awk -F'|' '
  NF == 6 { for (i = 2; i <= 5; i++) { gsub(/[` \t]/, "", $i) }
            if ($3 == "sim") print $2, $4, $5 }' "$suites_file")

if [ -z "$suite_rows" ]; then
  echo "sim-smoke: no sim suite is registered in $suites_file; nothing to run."
  exit 0
fi

digest=$(cargo xtask source-digest)
evidence="$(mktemp)"
trap 'rm -f "$evidence"' EXIT
failures=0

while read -r suite crate seeds; do
  case "$seeds" in
    '' | *[!0-9]* | 0) echo "sim-smoke: suite $suite has no positive seed budget ($seeds)"; exit 1 ;;
  esac
  tests=$(awk -F'|' -v suite="$suite" '
    NF == 4 { gsub(/[` \t]/, "", $2); gsub(/[` \t]/, "", $3); if ($2 == suite) print $3 }' "$suites_file")
  if [ -z "$tests" ]; then
    echo "sim-smoke: suite $suite lists no test in the registry"
    failures=$((failures + 1))
    continue
  fi
  listed=$(cargo test --locked --offline -p "$crate" -- --list 2>/dev/null | sed -n 's/: test$//p')
  for test in $tests; do
    # `path/to/file.rs::module::name`: libtest names the test by its module path inside the target.
    filter="${test#*.rs::}"
    matches=$(printf '%s\n' "$listed" | awk -v f="$filter" '$0 == f || substr($0, length($0) - length(f) - 1) == "::" f')
    if [ -z "$matches" ]; then
      echo "sim-smoke: $suite: $test is not in the compiled test list of $crate"
      failures=$((failures + 1))
      continue
    fi
    : >"$evidence"
    # shellcheck disable=SC2086 # one argument per matched test name
    if ! env -u SP_SIM_SEED -u SP_SIM_SUITE SP_BUILD_DIGEST="$digest" SP_SIM_EVIDENCE="$evidence" \
      cargo test --locked --offline -p "$crate" -- --exact $matches; then
      echo "sim-smoke: $suite: $test failed"
      failures=$((failures + 1))
      continue
    fi
    runs=$(awk -v s="$suite" -v d="$digest" '
      { r = ""; ok = 0; sn = 0
        for (i = 1; i <= NF; i++) {
          if ($i == "suite=" s) sn = 1
          if ($i == "digest=" d) ok = 1
          if (index($i, "runs=") == 1) r = substr($i, 6)
        }
        if (sn && ok && r + 0 > best) best = r + 0 }
      END { print best + 0 }' "$evidence")
    if [ "$runs" -lt "$seeds" ]; then
      echo "sim-smoke: $suite: $test recorded $runs runs under digest $digest, the budget is $seeds"
      failures=$((failures + 1))
      continue
    fi
    echo "sim-smoke: $suite: $test ok ($runs runs, budget $seeds)"
  done
done <<<"$suite_rows"

if [ "$failures" -ne 0 ]; then
  echo "sim-smoke: $failures failure(s)"
  exit 1
fi
echo "sim-smoke: all registered sim suites ran at their budget"
