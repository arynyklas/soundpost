#!/bin/bash
# Copyright 2026 Aryn Yklas
# SPDX-License-Identifier: Apache-2.0
# The autonomous drill loop for power cuts that nobody orchestrates (the hypervisor hard-stop cycles of Task 1.9 Step 5).
# Run at boot by the `drill-auto.service` unit. Every start: if a load was running when the VM went down (state
# `phase=loading`), verify first (raw frontier check of both slots of all 64 files, reopen, FULL read-back of every ACKed
# record held by the recorder on another host, by receipt and by scan), record the verdict, and only on PASS resume the
# load under the next cycle number. A load that ends for any reason is followed by the same verification. A FAIL stops
# the loop and leaves the evidence as it is.
#
# Config (EnvironmentFile /srv/drill/hs/env): RUN STORE RECORDER BIN RATE
set -u
H=/srv/drill/hs
. "$H/env"
mkdir -p "$H"
BOOT=$(cut -c1-8 /proc/sys/kernel/random/boot_id)

note() {
  echo "$(date -u +%FT%TZ) boot=$BOOT $*" >>"$H/events.log"
  sync "$H/events.log"
}

durable_state() { # cycle phase
  echo "cycle=$1 phase=$2" >"$H/state.tmp"
  sync "$H/state.tmp"
  mv "$H/state.tmp" "$H/state"
  sync "$H"
}

recorder_up() {
  python3 - "$RECORDER" <<'EOF'
import socket, sys
h, p = sys.argv[1].rsplit(":", 1)
socket.create_connection((h, int(p)), 3).close()
EOF
}

note "autoloop start"
until recorder_up 2>/dev/null; do sleep 2; done

if [ ! -f "$STORE/drill.state" ]; then
  rm -rf "$STORE"
  "$BIN" init --dir "$STORE" >>"$H/events.log" 2>&1
  sync
  durable_state 0 verified
  note "store created"
fi

while true; do
  # shellcheck disable=SC2046
  eval $(tr ' ' '\n' <"$H/state")
  if [ "$phase" = loading ]; then
    note "verifying after cycle $cycle"
    "$BIN" verify --dir "$STORE" --run "$RUN" --recorder "$RECORDER" --cycle "$cycle" >"$H/verify-$cycle-$BOOT.log" 2>&1
    rc=$?
    sync "$H/verify-$cycle-$BOOT.log"
    note "verify cycle $cycle rc=$rc $(grep '^RESULT' "$H/verify-$cycle-$BOOT.log" | tail -n1)"
    if [ $rc -ne 0 ]; then
      durable_state "$cycle" failed
      note "VERIFY FAILED: the loop stops"
      exit 1
    fi
    durable_state "$cycle" verified
  fi
  if [ -e "$H/STOP" ]; then
    note "STOP file: the loop ends"
    exit 0
  fi
  cycle=$((cycle + 1))
  durable_state "$cycle" loading
  note "load cycle $cycle starts"
  "$BIN" load --dir "$STORE" --run "$RUN" --recorder "$RECORDER" --cycle "$cycle" --rate "$RATE" >"$H/load-$cycle.log" 2>&1
  note "load cycle $cycle ended rc=$? (not a power cut)"
  sleep 5
done
