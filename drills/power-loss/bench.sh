#!/bin/bash
# Copyright 2026 Aryn Yklas
# SPDX-License-Identifier: Apache-2.0
# Task 1.9 Step 5b on the drill VM: append-to-ACK latency at the design §13 single-host load with the frontier sync
# (./drill-sync) and without it (./drill-nosync, built with --features measure-no-frontier-sync: a measurement build
# that certifies nothing), the fsync calls per ACK counted by the kernel (perf stat on the syscall tracepoints) and by the
# probe, the block device's flush counter, and the latency of scans started under the load (ruling R-30).
#
#   bench.sh <out dir> <secs> <rounds>
#
# Every run is pinned to 8 CPUs (`taskset -c 0-7`, the 8-vCPU fixture of design §13) on a fresh store under
# /srv/drill/bench-store, after a sync and a pause so that the removal of the previous store (the file system is mounted
# with `discard`) does not run into the next measurement.
set -u
# a store with sealed files needs far more descriptors than the usual soft limit of 1024 (the drill finding recorded in
# the Step 5 report): reads fail as `corrupt` once the process runs out
ulimit -n 1048576
OUT=${1:?out dir}
SECS=${2:-180}
ROUNDS=${3:-3}
cd /srv/drill || exit 2
mkdir -p "$OUT"
STORE=/srv/drill/bench-store
EVENTS=syscalls:sys_enter_fdatasync,syscalls:sys_enter_fsync,syscalls:sys_enter_sync_file_range

run() { # label binary extra-args...
  local label=$1 bin=$2
  shift 2
  if [ -z "${KEEP:-}" ]; then
    rm -rf "$STORE"
  fi
  sync
  sleep 20
  echo "== $label $(date +%T)" | tee -a "$OUT/index.log"
  perf stat -x, -e "$EVENTS" -o "$OUT/$label.perf" -- \
    taskset -c 0-7 "./$bin" bench --dir "$STORE" --label "$label" "$@" >"$OUT/$label.out" 2>&1
  echo "rc=$? $(date +%T)" | tee -a "$OUT/index.log"
}

# the fixed cost of the store's creation, open and close (counted by perf, subtracted from every run)
run baseline drill-sync --rate 0 --secs 1
for r in $(seq 1 "$ROUNDS"); do
  run "sync-$r" drill-sync --secs "$SECS"
  run "nosync-$r" drill-nosync --secs "$SECS"
done
# the sync calls by file kind (the probe wraps the disk; latencies of these two runs are not the headline numbers)
run probe-sync drill-sync --secs 60 --probe
run probe-nosync drill-nosync --secs 60 --probe
# R-30: scans of whole orgs under the load; cuts every 32 commands of a group so that sealed files appear throughout
run scan-load-sync drill-sync --secs "$SECS" --scan-threads 2 --cut-commands 32
# a fresh process over the populated store, no appends: the cold first open of every file, then warm scans
KEEP=1 run scan-idle-sync drill-sync --reuse --rate 0 --secs 60 --scan-threads 1 --scan-start-secs 0 --cut-commands 32
run scan-base-sync drill-sync --secs "$SECS" --cut-commands 32
run scan-load-nosync drill-nosync --secs "$SECS" --scan-threads 2 --cut-commands 32
echo "all runs done $(date +%T)" | tee -a "$OUT/index.log"
