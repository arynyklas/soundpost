#!/usr/bin/env python3
# Copyright 2026 Aryn Yklas
# SPDX-License-Identifier: Apache-2.0
"""Drives the sysrq power-loss drill of Task 1.9 Step 5 from a third host (the machine that holds the ssh keys).

Per cycle: start the load on the drill VM (`drill load`, detached, ACK lines streamed to the recorder on another host),
wait a random time inside the load, `echo b > /proc/sysrq-trigger` on the VM (an immediate reboot: no sync, no unmount),
wait until the VM is back (new boot id), run `drill verify` (raw frontier check, reopen, FULL read-back of every ACKed
record the recorder holds, by receipt and by scan). A failing cycle stops the series: its evidence stays as it is.

  orchestrate.py --vm DRILL_VM --run A --store /srv/drill/store-A --recorder RECORDER_IP:47911 --out DIR \
                 --cycles 10 [--first-cycle 1] [--init] [--cut-commands N] [--seed S]

The binary is `--binary` (default /srv/drill/drill) on the VM. Output: one log per cycle and `summary.jsonl` in --out.
"""
import argparse
import json
import random
import re
import subprocess
import sys
import time

SSH = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=3"]


def ssh(vm, cmd, timeout=60):
    try:
        r = subprocess.run(SSH + [vm, cmd], capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired as e:
        return 124, (e.stdout or b"").decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or ""), "timeout"


def log(out, text):
    line = "%s %s" % (time.strftime("%FT%T"), text)
    print(line, flush=True)
    with open(out + "/orchestrate.log", "a") as f:
        f.write(line + "\n")


def boot_id(vm):
    rc, out, _ = ssh(vm, "cat /proc/sys/kernel/random/boot_id", timeout=15)
    return out.strip() if rc == 0 else None


def last_acked(vm, path):
    rc, out, _ = ssh(vm, "tail -n 4 %s" % path, timeout=20)
    n = None
    for m in re.finditer(r"^T secs=(\d+) sent=(\d+) acked=(\d+)", out, re.M):
        n = (int(m.group(1)), int(m.group(3)))
    return rc, out, n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--vm", required=True)
    ap.add_argument("--run", required=True)
    ap.add_argument("--store", required=True)
    ap.add_argument("--recorder", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--cycles", type=int, default=10)
    ap.add_argument("--first-cycle", type=int, default=1)
    ap.add_argument("--init", action="store_true")
    ap.add_argument("--cut-commands", type=int, default=None)
    ap.add_argument("--rate", type=int, default=50)
    ap.add_argument("--min-delay", type=float, default=20.0)
    ap.add_argument("--max-delay", type=float, default=70.0)
    ap.add_argument("--seed", type=int, default=1)
    # The engine keeps up to 16 sealed-segment and 16 WAL handles open per group (64 groups) besides the files of the
    # write domains: a store with sealed files needs far more descriptors than the usual soft limit of 1024.
    ap.add_argument("--nofile", type=int, default=1048576)
    ap.add_argument("--binary", default="/srv/drill/drill")
    a = ap.parse_args()
    out = a.out
    rng = random.Random(a.seed)
    binary = a.binary
    cut = "" if a.cut_commands is None else " --cut-commands %d" % a.cut_commands
    common = "--dir %s --run %s --recorder %s%s" % (a.store, a.run, a.recorder, cut)
    if a.init:
        rc, so, se = ssh(a.vm, "rm -rf %s && %s init --dir %s%s" % (a.store, binary, a.store, cut), timeout=600)
        log(out, "init rc=%d %s %s" % (rc, so.strip(), se.strip()))
        if rc != 0:
            sys.exit(1)
    results = []
    for cycle in range(a.first_cycle, a.first_cycle + a.cycles):
        before = boot_id(a.vm)
        if before is None:
            log(out, "VM unreachable before cycle %d" % cycle)
            sys.exit(1)
        logfile = "/srv/drill/%s-load-%d.log" % (a.run, cycle)
        cmd = "cd /srv/drill && ulimit -n %d && (setsid nohup %s load %s --cycle %d --rate %d > %s 2>&1 < /dev/null &) ; sleep 0.2; echo started" % (
            a.nofile, binary, common, cycle, a.rate, logfile)
        rc, so, se = ssh(a.vm, cmd)
        log(out, "cycle %d: load started rc=%d boot_id=%s" % (cycle, rc, before))
        ready = None
        for _ in range(150):
            time.sleep(2)
            rc, text, n = last_acked(a.vm, logfile)
            m = re.search(r"READY cycle=\d+ open_ms=(\d+)", subprocess.run(SSH + [a.vm, "head -n 3 %s" % logfile], capture_output=True, text=True).stdout)
            if m:
                ready = int(m.group(1))
                break
        if ready is None:
            log(out, "cycle %d: the load never became ready" % cycle)
            sys.exit(1)
        delay = rng.uniform(a.min_delay, a.max_delay)
        log(out, "cycle %d: load ready (open %d ms); the crash comes %.1f s into the load" % (cycle, ready, delay))
        time.sleep(delay)
        rc, text, n = last_acked(a.vm, logfile)
        t0 = time.time()
        crash_rc, _, _ = ssh(a.vm, "echo b > /proc/sysrq-trigger", timeout=12)
        log(out, "cycle %d: sysrq b sent (ssh rc=%s); last load report before it: %s" % (cycle, crash_rc, n))
        # wait for the new boot
        after = None
        for _ in range(400):
            time.sleep(3)
            b = boot_id(a.vm)
            if b is not None and b != before:
                after = b
                break
        if after is None:
            log(out, "cycle %d: the VM did not come back" % cycle)
            sys.exit(1)
        back = time.time() - t0
        time.sleep(5)
        rc, kmsg, _ = ssh(a.vm, "journalctl -k -b 0 --no-pager 2>/dev/null | grep -iE 'ext4|orphan|journal|recover' | head -n 12; uptime -s", timeout=30)
        log(out, "cycle %d: back after %.0f s, boot_id=%s\n%s" % (cycle, back, after, kmsg.strip()))
        began = time.time()
        rc, vout, verr = ssh(a.vm, "cd /srv/drill && ulimit -n %d && %s verify %s --cycle %d" % (a.nofile, binary, common, cycle), timeout=3600)
        took = time.time() - began
        with open("%s/%s-cycle-%02d-verify.log" % (out, a.run, cycle), "w") as f:
            f.write("# boot_id before=%s after=%s reboot_s=%.0f\n# journal: %s\n%s\n%s" % (before, after, back, kmsg.strip().replace("\n", " | "), vout, verr))
        result = re.search(r"^RESULT .*$", vout, re.M)
        verdict = "PASS" if rc == 0 and result and "verdict=PASS" in result.group(0) else "FAIL"
        log(out, "cycle %d: verify rc=%d %.0f s %s\n%s" % (cycle, rc, took, verdict, result.group(0) if result else vout[-600:]))
        # keep the load log of the crashed run
        rc2, lo, _ = ssh(a.vm, "tail -n 3 %s" % logfile, timeout=20)
        row = {"cycle": cycle, "verdict": verdict, "reboot_s": round(back), "delay_s": round(delay, 1),
               "last_report_before_crash": n, "result": result.group(0) if result else None, "load_log_tail": lo}
        results.append(row)
        with open(out + "/summary.jsonl", "a") as f:
            f.write(json.dumps(row) + "\n")
        if verdict != "PASS":
            log(out, "cycle %d FAILED: the series stops here" % cycle)
            sys.exit(1)
    log(out, "series %s: %d cycles, all PASS" % (a.run, len(results)))


if __name__ == "__main__":
    main()
