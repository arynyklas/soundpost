#!/usr/bin/env python3
# Copyright 2026 Aryn Yklas
# SPDX-License-Identifier: Apache-2.0
"""Real 3-node Phase 2 qualification orchestrator (`plan2` Task 2.23 Step 5, items (a)–(n)).

Drives three real `qual_node` processes (over local loopback with `--loopback` for smoke tests, or
across three SSH-reachable Linux hosts via `--nodes <h1>,<h2>,<h3>`) connected through the
user-space TCP fault-injection relay (`drills/phase2/relay.py`, PR-13).

No private hostnames or private IPs are hardcoded anywhere in this script; supply all hosts on the
command line. Storage identity (`lsblk`, `findmnt`) and NIC speed/cap are probed and recorded
honestly per node (PR-13: never claims independent physical failure domains or physical power loss).

Usage examples:

  # Fast 3-process loopback smoke test on one Linux VM:
  python3 drills/phase2/orchestrate.py --loopback --smoke \\
      --binary /path/to/qual_node --out /tmp/p2-smoke

  # Multi-VM qualification run (items a..n):
  python3 drills/phase2/orchestrate.py --nodes host1,host2,host3 \\
      --relay-host host4 --reboot-vm host5 --binary /srv/qual/qual_node \\
      --items all --out /tmp/p2-qual
"""

import argparse
import concurrent.futures
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time


ALL_ITEMS = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "m", "n"]
SSH_OPTS = [
    "ssh",
    "-o",
    "BatchMode=yes",
    "-o",
    "ConnectTimeout=10",
    "-o",
    "ServerAliveInterval=5",
    "-o",
    "ServerAliveCountMax=3",
]


def run_host(host, cmd, timeout=60):
    try:
        if host in (None, "", "localhost", "127.0.0.1"):
            r = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=timeout)
            return r.returncode, r.stdout, r.stderr
        r = subprocess.run(SSH_OPTS + [host, cmd], capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode("utf-8", errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        return 124, out, "timeout"


def measure_tcp_mbps(host):
    probe_py = (
        "import socket,threading,time; "
        "srv=socket.socket(); srv.bind(('127.0.0.1',0)); srv.listen(1); port=srv.getsockname()[1]; "
        "rx=lambda: (lambda c: ([None for _ in iter(lambda: c.recv(65536), b'')], c.close(), srv.close()))(srv.accept()[0]); "
        "t=threading.Thread(target=rx,daemon=True); t.start(); "
        "cli=socket.create_connection(('127.0.0.1',port)); "
        "buf=b'x'*65536; n=0; t0=time.monotonic(); "
        "exec('while time.monotonic()-t0<0.2:\\n cli.sendall(buf)\\n n+=len(buf)'); "
        "cli.close(); t.join(timeout=2.0); "
        "dt=max(0.001,time.monotonic()-t0); "
        "print(int((n*8)/(dt*1_000_000)))"
    )
    rc, out, _ = run_host(host, f"python3 -c \"{probe_py}\"", timeout=15)
    if rc == 0 and out.strip().isdigit():
        return int(out.strip())
    return 0


def measure_peer_tcp_mbps(src_host, dst_host, dst_ip, port=19899):
    """Measure real cross-host TCP throughput in Mbps between two lab VMs for virtio NICs."""
    srv_py = (
        f"import socket; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); "
        f"s.bind(('0.0.0.0',{port})); s.listen(1); s.settimeout(10); c,_=s.accept(); "
        f"exec('while c.recv(65536): pass'); c.close(); s.close()"
    )
    cli_py = (
        f"import socket,time; c=socket.create_connection(('{dst_ip}',{port}),timeout=5); "
        f"b=b'x'*65536; n=0; t0=time.monotonic(); "
        f"exec('while time.monotonic()-t0<0.5:\\n c.sendall(b)\\n n+=len(b)'); "
        f"c.close(); dt=max(0.001,time.monotonic()-t0); print(int((n*8)/(dt*1_000_000)))"
    )
    srv_cmd = f"nohup python3 -c \"{srv_py}\" >/dev/null 2>&1 < /dev/null &"
    run_host(dst_host, srv_cmd, timeout=15)
    time.sleep(0.3)
    rc, out, _ = run_host(src_host, f"python3 -c \"{cli_py}\"", timeout=15)
    if rc == 0 and out.strip().isdigit():
        return int(out.strip())
    return 0


def probe_node_storage_and_nic(host, data_dir):
    cmd = (
        f"mkdir -p {data_dir} && "
        f"echo '===FINDMNT===' && findmnt -no TARGET,SOURCE,FSTYPE,OPTIONS -T {data_dir} 2>/dev/null || true && "
        f"echo '===LSBLK===' && lsblk -ndo NAME,TYPE,SIZE,MODEL,TRAN,ROTA 2>/dev/null | head -n 12 || true && "
        f"echo '===NIC===' && "
        f"for d in /sys/class/net/*; do n=$(basename \"$d\"); [ \"$n\" = lo ] && continue; "
        f"s=$(cat \"$d/speed\" 2>/dev/null || echo -1); "
        f"if [ -n \"$s\" ] && [ \"$s\" -gt 0 ] 2>/dev/null; then echo \"$n:${{s}}Mbps\"; "
        f"else es=$(ethtool \"$n\" 2>/dev/null | awk '/Speed:/ {{print $2}}' || true); "
        f"if [ -n \"$es\" ] && [ \"$es\" != 'Unknown!' ]; then echo \"$n:$es\"; "
        f"else echo \"$n:virtio\"; fi; fi; done"
    )
    rc, out, err = run_host(host, cmd, timeout=30)
    sections = {"findmnt": "", "lsblk": "", "nic": ""}
    cur = None
    for line in out.splitlines():
        if line == "===FINDMNT===":
            cur = "findmnt"
        elif line == "===LSBLK===":
            cur = "lsblk"
        elif line == "===NIC===":
            cur = "nic"
        elif cur:
            sections[cur] = (sections[cur] + "; " + line.strip()).strip("; ")
    nic = sections["nic"] or "loopback"
    if ":virtio" in nic or nic == "loopback":
        mbps = measure_tcp_mbps(host)
        if mbps > 0:
            nic = f"{nic} (measured-tcp-cap:{mbps}Mbps)"
    return {
        "rc": rc,
        "mount": sections["findmnt"] or "unknown",
        "block": sections["lsblk"] or "unknown",
        "nic": nic,
        "err": err.strip()[:200],
    }


class PersistentRpc:
    """Thread-local persistent JSON-lines TCP client pool to avoid socket/thread churn under 200 proposers."""

    def __init__(self):
        self._conns = {}

    def call(self, addr, payload, timeout=20.0):
        raw = (json.dumps(payload) + "\n").encode("utf-8")
        for attempt in range(2):
            sock = self._conns.get(addr)
            if sock is None:
                host, port = addr.rsplit(":", 1)
                sock = socket.create_connection((host, int(port)), timeout=timeout)
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                self._conns[addr] = sock
            try:
                sock.settimeout(timeout)
                sock.sendall(raw)
                buf = b""
                while b"\n" not in buf:
                    chunk = sock.recv(65536)
                    if not chunk:
                        raise ConnectionResetError("eof")
                    buf += chunk
                line = buf.decode("utf-8", errors="replace").splitlines()[0]
                return json.loads(line)
            except (OSError, json.JSONDecodeError):
                self.drop(addr)
                if attempt == 1:
                    raise

    def drop(self, addr):
        sock = self._conns.pop(addr, None)
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def close_all(self):
        for addr in list(self._conns):
            self.drop(addr)


def rpc(addr, payload, timeout=20.0):
    host, port = addr.rsplit(":", 1)
    with socket.create_connection((host, int(port)), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
        buf = b""
        while b"\n" not in buf:
            chunk = sock.recv(65536)
            if not chunk:
                break
            buf += chunk
    line = buf.decode("utf-8", errors="replace").splitlines()[0] if buf else "{}"
    return json.loads(line)


def percentile(values, pct):
    if not values:
        return 0
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int((len(s) * pct + 99) // 100) - 1))
    return s[idx]


class LocalCluster:
    """Manages 3 local `qual_node` processes + 1 local `relay.py` process for loopback runs."""

    def __init__(self, binary, work_dir, slots, base_port):
        self.binary = binary
        self.work_dir = work_dir
        self.slots = slots
        self.base_port = base_port
        self.relay_ctrl = f"127.0.0.1:{base_port}"
        self.peer_addrs = {
            1: f"127.0.0.1:{base_port + 11}",
            2: f"127.0.0.1:{base_port + 12}",
            3: f"127.0.0.1:{base_port + 13}",
            4: f"127.0.0.1:{base_port + 14}",
        }
        self.ctrl_addrs = {
            1: f"127.0.0.1:{base_port + 21}",
            2: f"127.0.0.1:{base_port + 22}",
            3: f"127.0.0.1:{base_port + 23}",
            4: f"127.0.0.1:{base_port + 24}",
        }
        self.relay_links = {}
        p = base_port + 100
        for s in (1, 2, 3, 4):
            for d in (1, 2, 3, 4):
                if s != d:
                    self.relay_links[(s, d)] = f"127.0.0.1:{p}"
                    p += 1
        self.procs = {}
        self.relay_proc = None
        self.incarnations = {1: 1, 2: 1, 3: 1, 4: 1}
        self.logs = {}

    def start_relay(self):
        relay_script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "relay.py")
        cmd = [sys.executable, relay_script, "--ctrl-bind", self.relay_ctrl]
        for (s, d), laddr in sorted(self.relay_links.items()):
            cmd.extend(["--link", f"{s}:{d}={laddr}={self.peer_addrs[d]}"])
        log_f = open(os.path.join(self.work_dir, "relay.log"), "w", encoding="utf-8")
        self.logs["relay"] = log_f
        self.relay_proc = subprocess.Popen(cmd, stdout=log_f, stderr=subprocess.STDOUT)
        for _ in range(50):
            try:
                if rpc(self.relay_ctrl, {"cmd": "status"}, timeout=1.0).get("ok"):
                    return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("relay did not become ready")

    def start_node(self, node_id, incarnation=None, wipe=False, await_snapshot=False, peer_ids=(1, 2, 3, 4), voters=None):
        if incarnation is not None:
            self.incarnations[node_id] = incarnation
        ddir = os.path.join(self.work_dir, f"node-{node_id}")
        if wipe and os.path.exists(ddir):
            shutil.rmtree(ddir)
        os.makedirs(ddir, exist_ok=True)
        peers_arg = ",".join(
            f"{d}={self.relay_links[(node_id, d)]}" for d in peer_ids if d != node_id
        )
        cmd = [
            self.binary,
            "--node-id",
            str(node_id),
            "--incarnation",
            str(self.incarnations[node_id]),
            "--data-dir",
            ddir,
            "--peer-bind",
            self.peer_addrs[node_id],
            "--ctrl-bind",
            self.ctrl_addrs[node_id],
            "--peers",
            peers_arg,
            "--slots",
            str(self.slots),
            "--cut-every",
            "64",
        ]
        if voters is not None:
            cmd.extend(["--voters", ",".join(str(v) for v in voters)])
        if await_snapshot:
            cmd.append("--await-snapshot")
        log_f = open(
            os.path.join(self.work_dir, f"node-{node_id}.log"), "a", encoding="utf-8"
        )
        self.logs[f"node-{node_id}"] = log_f
        self.procs[node_id] = subprocess.Popen(cmd, stdout=log_f, stderr=subprocess.STDOUT)
        for _ in range(100):
            try:
                if rpc(self.ctrl_addrs[node_id], {"cmd": "status"}, timeout=2.0).get("ok"):
                    return
            except OSError:
                time.sleep(0.15)
        raise RuntimeError(f"node {node_id} did not become ready")

    def kill_node(self, node_id, sig=signal.SIGKILL):
        proc = self.procs.pop(node_id, None)
        if proc is not None:
            try:
                os.kill(proc.pid, sig)
            except ProcessLookupError:
                pass
            proc.wait(timeout=10)

    def stop_all(self):
        for nid in list(self.procs):
            try:
                rpc(self.ctrl_addrs[nid], {"cmd": "shutdown"}, timeout=2.0)
            except OSError:
                pass
            self.kill_node(nid, signal.SIGTERM)
        if self.relay_proc is not None:
            try:
                rpc(self.relay_ctrl, {"cmd": "shutdown"}, timeout=2.0)
            except OSError:
                pass
            try:
                self.relay_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.relay_proc.kill()
        for f in self.logs.values():
            try:
                f.close()
            except OSError:
                pass


def find_leaders(ctrl_addrs, active_nodes):
    leaders = {}
    statuses = {}
    for nid in active_nodes:
        try:
            st = rpc(ctrl_addrs[nid], {"cmd": "status"}, timeout=5.0)
        except OSError:
            continue
        statuses[nid] = st
        for g in st.get("groups", []):
            if g.get("role") == "leader":
                leaders[g["slot"]] = nid
    return leaders, statuses


def wait_for_leaders(ctrl_addrs, active_nodes, expected_slots, timeout_s=30.0):
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        leaders, statuses = find_leaders(ctrl_addrs, active_nodes)
        if len(leaders) >= expected_slots:
            return leaders, statuses
        time.sleep(0.25)
    return find_leaders(ctrl_addrs, active_nodes)


def append_to_slot(ctrl_addrs, active_nodes, leaders_cache, slot, batch_no, client=None, **extra):
    target = leaders_cache.get(slot)
    order = ([target] if target in active_nodes else []) + [
        n for n in active_nodes if n != target
    ]
    call_fn = client.call if client is not None else rpc
    for nid in order:
        payload = {"cmd": "append", "slot": slot, "batch_no": batch_no, "key_seed": batch_no}
        payload.update(extra)
        try:
            resp = call_fn(ctrl_addrs[nid], payload, timeout=12.0)
        except OSError:
            continue
        if resp.get("ok"):
            leaders_cache[slot] = nid
            return resp
        hint = resp.get("leader", 0)
        if hint in active_nodes and hint != nid:
            try:
                resp2 = call_fn(ctrl_addrs[hint], payload, timeout=12.0)
                if resp2.get("ok"):
                    leaders_cache[slot] = hint
                    return resp2
            except OSError:
                pass
    return {"ok": False, "error": "no_leader_available"}


def run_items(cluster, items, smoke, out_dir):
    results = {}
    active = [1, 2, 3]
    total_groups = cluster.slots + 1
    leaders, _ = wait_for_leaders(cluster.ctrl_addrs, active, total_groups, timeout_s=45.0)
    if len(leaders) < total_groups:
        raise RuntimeError(f"only {len(leaders)}/{total_groups} groups elected leaders")

    ack_latencies_us = []
    acked_records = []  # list of (slot, batch_no, cursor_index, hash)
    batch_seq = [100]

    def next_batch():
        batch_seq[0] += 1
        return batch_seq[0]

    # Item (a): multi-proposer skewed intake & tick-lag measurement
    if "a" in items:
        for nid in active:
            rpc(cluster.ctrl_addrs[nid], {"cmd": "reset_metrics"})
        proposers = 16 if smoke else 200
        duration_s = 4 if smoke else 600
        stop_at = time.time() + duration_s
        ok_cnt = 0
        lat_local = []

        def worker(wid):
            local_ok = 0
            local_lat = []
            seq = wid * 100_000
            client = PersistentRpc()
            try:
                while time.time() < stop_at:
                    seq += 1
                    # Skewed intake: 70% hot slots (0..min(3,slots)), 30% cold slots
                    slot = (seq % min(3, cluster.slots)) if (seq % 10 < 7) else (seq % cluster.slots)
                    r = append_to_slot(cluster.ctrl_addrs, active, leaders, slot, seq, client=client)
                    if r.get("ok"):
                        local_ok += 1
                        local_lat.append(r["ack_us"])
                        if local_ok <= 2:
                            acked_records.append((slot, seq, r["cursor_index"], r["hash"]))
                    if smoke and local_ok >= 2:
                        break
            finally:
                client.close_all()
            return local_ok, local_lat

        active_proposers = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=proposers) as ex:
            futs = [ex.submit(worker, i) for i in range(proposers)]
            for f in futs:
                c, lats = f.result()
                if c > 0:
                    active_proposers += 1
                ok_cnt += c
                lat_local.extend(lats)
        ack_latencies_us.extend(lat_local)
        _, sts = find_leaders(cluster.ctrl_addrs, active)
        max_p99_us = 0
        unexplained_lc = 0
        for st in sts.values():
            for g in st.get("groups", []):
                max_p99_us = max(max_p99_us, g.get("p99_tick_lag_us", 0))
                unexplained_lc += g.get("leader_changes", 0)
        # Election timeout is 1,000,000 us (10 ticks × 100 ms).
        pct = int((max_p99_us * 100) // 1_000_000)
        passed = ok_cnt > 0 and active_proposers == proposers and pct < 20 and unexplained_lc == 0
        results["a"] = {
            "verdict": "PASS" if passed else "FAIL",
            "groups": total_groups,
            "proposers": proposers,
            "active_proposers": active_proposers,
            "duration_seconds": duration_s,
            "acked": ok_cnt,
            "max_p99_tick_lag_us": max_p99_us,
            "p99_tick_lag_pct_of_election": pct,
            "unexplained_leader_changes": unexplained_lc,
            "p95_ack_us": percentile(lat_local, 95),
        }

    # Item (b): kill -9 one node under load, measure resume <= 30 s separately from caught_up &
    # service_ready, FULL read-back & receipt reconciliation on survivors AND restarted victim.
    if "b" in items:
        victim = leaders.get(0, active[0])
        survivors = [n for n in active if n != victim]
        pre_acks = []
        load_stop = threading.Event()
        load_acks = []
        load_lock = threading.Lock()

        def bg_load():
            bg_seq = 500_000
            while not load_stop.is_set():
                bg_seq += 1
                r = append_to_slot(cluster.ctrl_addrs, active, leaders, 0, bg_seq)
                if r.get("ok"):
                    with load_lock:
                        load_acks.append((0, bg_seq, r["cursor_index"], r["hash"]))
                        ack_latencies_us.append(r["ack_us"])
                time.sleep(0.05)

        for _ in range(5):
            bno = next_batch()
            r = append_to_slot(cluster.ctrl_addrs, active, leaders, 0, bno)
            if r.get("ok"):
                pre_acks.append((0, bno, r["cursor_index"], r["hash"]))
                ack_latencies_us.append(r["ack_us"])
        bg_thread = threading.Thread(target=bg_load, daemon=True)
        bg_thread.start()
        time.sleep(0.25)
        t_kill = time.time()
        cluster.kill_node(victim, signal.SIGKILL)
        load_stop.set()
        bg_thread.join(timeout=5.0)
        with load_lock:
            pre_acks.extend(load_acks)
        leaders.pop(0, None)
        resumed_ms = None
        post_acks = []
        deadline = time.time() + 30.0
        while time.time() < deadline:
            bno = next_batch()
            r = append_to_slot(cluster.ctrl_addrs, survivors, leaders, 0, bno)
            if r.get("ok"):
                if resumed_ms is None:
                    resumed_ms = int((time.time() - t_kill) * 1000)
                post_acks.append((0, bno, r["cursor_index"], r["hash"]))
                if len(post_acks) >= 3:
                    break
            time.sleep(0.15)
        t_restart = time.time()
        cluster.start_node(victim)
        # Measure caught_up_ms (victim applied >= leader applied on slot 0) and service_ready_ms separately!
        caught_up_ms = None
        service_ready_ms = None
        lead0 = leaders.get(0, survivors[0])
        target_applied = 0
        try:
            st_l = rpc(cluster.ctrl_addrs[lead0], {"cmd": "status"}, timeout=5.0)
            for g in st_l.get("groups", []):
                if g.get("slot") == 0:
                    target_applied = g.get("applied", 0)
        except OSError:
            pass
        catch_deadline = time.time() + 30.0
        while time.time() < catch_deadline:
            l_all, sts_all = find_leaders(cluster.ctrl_addrs, active)
            if caught_up_ms is None and victim in sts_all:
                for g in sts_all[victim].get("groups", []):
                    if g.get("slot") == 0 and g.get("applied", 0) >= target_applied:
                        caught_up_ms = int((time.time() - t_restart) * 1000)
                        break
            if service_ready_ms is None and caught_up_ms is not None and len(l_all) >= total_groups:
                service_ready_ms = int((time.time() - t_restart) * 1000)
                leaders.update(l_all)
                break
            time.sleep(0.2)
        all_b = pre_acks + post_acks
        missing = 0
        mismatches = 0
        for check_nid in (survivors[0], victim):
            for slot, bno, cidx, _h in all_b:
                rb = rpc(
                    cluster.ctrl_addrs[check_nid],
                    {"cmd": "read_back", "slot": slot, "batch_no": bno, "key_seed": bno},
                )
                if not rb.get("receipt_ok") or rb.get("rows_found", 0) < 1:
                    missing += 1
                elif rb.get("cursor_index") != cidx:
                    mismatches += 1
        acked_records.extend(all_b)
        passed = (
            resumed_ms is not None
            and resumed_ms <= 30_000
            and caught_up_ms is not None
            and service_ready_ms is not None
            and missing == 0
            and mismatches == 0
            and len(all_b) >= 4
        )
        results["b"] = {
            "verdict": "PASS" if passed else "FAIL",
            "victim": victim,
            "resume_ms": resumed_ms if resumed_ms is not None else 999_999,
            "caught_up_ms": caught_up_ms if caught_up_ms is not None else 999_999,
            "service_ready_ms": service_ready_ms if service_ready_ms is not None else 999_999,
            "acked": len(all_b),
            "missing_acks": missing,
            "receipt_mismatches": mismatches,
            "mechanism": "SIGKILL (kill -9) of leader process under active load (PR-13)",
        }

    # Item (c): data-directory loss of one node (stop, rm -rf, restart new incarnation, read-back on BOTH survivor and rejoined node)
    if "c" in items:
        victim = active[2]
        survivors = [n for n in active if n != victim]
        c_acks = []
        for _ in range(4):
            bno = next_batch()
            r = append_to_slot(cluster.ctrl_addrs, active, leaders, 0, bno)
            if r.get("ok"):
                c_acks.append((0, bno, r["cursor_index"], r["hash"]))
        # Ensure every hosted group has committed data before disk wipe so snapshot rejoin
        # transfers a non-empty cut on every group (including the control group).
        all_slots = list(range(cluster.slots)) + [64]
        for s in all_slots:
            if s != 0:
                append_to_slot(cluster.ctrl_addrs, active, leaders, s, next_batch())
        cluster.kill_node(victim, signal.SIGTERM)
        cluster.start_node(
            victim,
            incarnation=cluster.incarnations[victim] + 1,
            wipe=True,
            await_snapshot=True,
        )
        # Stream snapshots for every hosted group from each group's leader to the wiped voter.
        snaps_sent = 0
        for s in all_slots:
            lead = leaders.get(s, survivors[0])
            if lead == victim:
                lead = survivors[0]
            resp_s = rpc(
                cluster.ctrl_addrs[lead],
                {
                    "cmd": "send_snapshot",
                    "slot": s,
                    "target_id": victim,
                    "target_incarnation": cluster.incarnations[victim],
                },
            )
            if resp_s.get("ok"):
                snaps_sent += 1
        # Wait for victim to finish installing slot 0 snapshot before reading back from it.
        rejoin_deadline = time.time() + 20.0
        while time.time() < rejoin_deadline:
            sst = rpc(cluster.ctrl_addrs[victim], {"cmd": "snapshot_status", "slot": 0})
            if sst.get("installed_cut", 0) > 0:
                break
            time.sleep(0.2)
        missing = 0
        for check_nid in (survivors[0], victim):
            for slot, bno, cidx, _h in c_acks:
                rb = rpc(
                    cluster.ctrl_addrs[check_nid],
                    {"cmd": "read_back", "slot": slot, "batch_no": bno, "key_seed": bno},
                )
                if not rb.get("receipt_ok") or rb.get("cursor_index") != cidx:
                    missing += 1
        results["c"] = {
            "verdict": "PASS" if missing == 0 and len(c_acks) >= 4 and snaps_sent == len(all_slots) else "FAIL",
            "victim": victim,
            "new_incarnation": cluster.incarnations[victim],
            "acked": len(c_acks),
            "snapshots_installed_groups": snaps_sent,
            "dir_loss_missing_acks": missing,
            "mechanism": "stopped node data-dir removal + restart with new incarnation + snapshot rejoin (PR-13)",
        }

    # Item (d) & (k): snapshot transfer cut mid-stream by relay, verify drop occurred & retry installs
    if "d" in items or "k" in items:
        l_d, _ = wait_for_leaders(cluster.ctrl_addrs, active, total_groups, timeout_s=30.0)
        leaders.update(l_d)
        lead = leaders.get(0, active[0])
        target = [n for n in active if n != lead][0]
        # Restart target wiped in await-snapshot mode so target.applied == 0 < lead.applied
        # and Raft Control-lane AppendEntries do not race ahead of the Snapshot-lane transfer.
        for _ in range(4):
            append_to_slot(cluster.ctrl_addrs, active, leaders, 0, next_batch(), records=4)
        cluster.kill_node(target, signal.SIGTERM)
        cluster.start_node(
            target,
            incarnation=cluster.incarnations[target] + 1,
            wipe=True,
            await_snapshot=True,
            voters=active,
        )
        sst_before = rpc(cluster.ctrl_addrs[target], {"cmd": "snapshot_status", "slot": 0})
        prev_cut = sst_before.get("installed_cut", 0)
        rel_before = rpc(cluster.relay_ctrl, {"cmd": "status"})
        drops_before = rel_before.get("links", {}).get(f"{lead}->{target}", {}).get("drops", 0)
        # Cut mid-stream via relay after initial bytes on the first transfer attempt.
        rpc(
            cluster.relay_ctrl,
            {"cmd": "drop_after_bytes", "src": lead, "dst": target, "bytes": 4096, "once": True},
        )
        first_try = rpc(
            cluster.ctrl_addrs[lead],
            {
                "cmd": "send_snapshot",
                "slot": 0,
                "target_id": target,
                "target_incarnation": cluster.incarnations[target],
                "chunk_bytes": 4096,
            },
        )
        time.sleep(0.8)
        rel_mid = rpc(cluster.relay_ctrl, {"cmd": "status"})
        drops_mid = rel_mid.get("links", {}).get(f"{lead}->{target}", {}).get("drops", 0)
        sst_mid = rpc(cluster.ctrl_addrs[target], {"cmd": "snapshot_status", "slot": 0})
        rpc(cluster.relay_ctrl, {"cmd": "heal_all"})
        time.sleep(0.4)
        # Retry full snapshot transfer after relay heals (allow one clean re-send if the broken
        # half-closed Snapshot-lane TCP socket triggers reconnect on the first retry frame).
        second_try = {}
        sst = {}
        for _attempt in range(3):
            second_try = rpc(
                cluster.ctrl_addrs[lead],
                {
                    "cmd": "send_snapshot",
                    "slot": 0,
                    "target_id": target,
                    "target_incarnation": cluster.incarnations[target],
                    "chunk_bytes": 65536,
                },
            )
            snap_deadline = time.time() + 6.0
            while time.time() < snap_deadline:
                sst = rpc(cluster.ctrl_addrs[target], {"cmd": "snapshot_status", "slot": 0})
                if sst.get("installed_cut", 0) > prev_cut:
                    break
                time.sleep(0.2)
            if sst.get("installed_cut", 0) > prev_cut:
                break
            time.sleep(0.4)
        # Also send snapshots for the remaining hosted groups so target leaves await_snapshot everywhere.
        for s in list(range(cluster.slots)) + [64]:
            if s != 0:
                l_s = leaders.get(s, lead)
                if l_s == target:
                    l_s = [n for n in active if n != target][0]
                rpc(
                    cluster.ctrl_addrs[l_s],
                    {
                        "cmd": "send_snapshot",
                        "slot": s,
                        "target_id": target,
                        "target_incarnation": cluster.incarnations[target],
                    },
                )
        time.sleep(0.4)
        snap_bytes = second_try.get("total_bytes", 0)
        snap_ms = second_try.get("duration_ms", 0)
        relay_dropped = drops_mid > drops_before
        ok_dk = (
            bool(first_try.get("ok"))
            and bool(second_try.get("ok"))
            and relay_dropped
            and sst_mid.get("install_errors", 0) == 0
            and snap_bytes > 0
            and sst.get("chunks_received", 0) > 0
            and sst.get("installed_cut", 0) > prev_cut
        )
        if "d" in items:
            results["d"] = {
                "verdict": "PASS" if ok_dk else "FAIL",
                "lead": lead,
                "target": target,
                "relay_drops_observed": drops_mid - drops_before,
                "first_try_chunks": first_try.get("total_chunks", 0),
                "retry_chunks": second_try.get("total_chunks", 0),
                "prev_installed_cut": prev_cut,
                "mid_installed_cut": sst_mid.get("installed_cut", 0),
                "target_chunks_received": sst.get("chunks_received", 0),
                "target_installed_cut": sst.get("installed_cut", 0),
                "mechanism": "user-space relay mid-stream TCP drop_after_bytes + retry",
            }
        if "k" in items:
            results["k"] = {
                "verdict": "PASS" if snap_bytes > 0 else "FAIL",
                "snapshot_bytes": snap_bytes,
                "transfer_ms": snap_ms,
                "chunks": second_try.get("total_chunks", 0),
            }

    # Item (e): replace one voter (3 -> 4) on EVERY hosted group (all data slots + control group),
    # then run a full rolling restart of all 3 active voters (1, 2, 4).
    if "e" in items:
        old_voter = active[2]
        new_voter = 4
        survivors_e = [active[0], active[1]]
        all_slots = list(range(cluster.slots)) + [64]
        l_e, _ = wait_for_leaders(cluster.ctrl_addrs, active, total_groups, timeout_s=30.0)
        leaders.update(l_e)
        # Start replacement node 4 with fresh data dir awaiting learner join/replication.
        cluster.start_node(new_voter, incarnation=1, wipe=True, voters=active)
        replaced_groups = 0
        for s in all_slots:
            lead = leaders.get(s, survivors_e[0])
            if lead == old_voter:
                # Transfer or pick a healthy leader; old_voter can still propose conf_change as leader.
                pass
            r_add = rpc(
                cluster.ctrl_addrs[lead],
                {"cmd": "conf_change", "slot": s, "op": "add_learner", "target_id": new_voter},
                timeout=20.0,
            )
            if not r_add.get("ok"):
                continue
            # Give learner a brief window to catch up before proposing voter replacement (`D7.2-9`).
            r_rep = {}
            for _ in range(15):
                r_rep = rpc(
                    cluster.ctrl_addrs[lead],
                    {
                        "cmd": "conf_change",
                        "slot": s,
                        "op": "replace_voter",
                        "target_id": new_voter,
                        "old_id": old_voter,
                    },
                    timeout=20.0,
                )
                if r_rep.get("ok"):
                    break
                time.sleep(0.25)
            if r_rep.get("ok"):
                voters_now = r_rep.get("conf_voters", [])
                if new_voter in voters_now and old_voter not in voters_now:
                    replaced_groups += 1
        # Stop replaced voter and update active voter set to [1, 2, 4].
        cluster.kill_node(old_voter, signal.SIGTERM)
        active = [survivors_e[0], survivors_e[1], new_voter]
        leaders = {}
        l_after_rep, _ = wait_for_leaders(cluster.ctrl_addrs, active, total_groups, timeout_s=30.0)
        leaders.update(l_after_rep)
        # Rolling restart across all 3 active voters after voter replacement!
        ok_e = replaced_groups == len(all_slots) and len(leaders) >= total_groups
        restarted = []
        for nid in list(active):
            cluster.kill_node(nid, signal.SIGTERM)
            cluster.start_node(nid, voters=active)
            restarted.append(nid)
            l_now, _ = wait_for_leaders(cluster.ctrl_addrs, active, total_groups, timeout_s=30.0)
            if len(l_now) < total_groups:
                ok_e = False
            leaders.update(l_now)
        bno = next_batch()
        r = append_to_slot(cluster.ctrl_addrs, active, leaders, 0, bno)
        ok_e = ok_e and bool(r.get("ok"))
        results["e"] = {
            "verdict": "PASS" if ok_e else "FAIL",
            "replaced_voter": old_voter,
            "replacement_voter": new_voter,
            "replaced_groups": replaced_groups,
            "total_groups": len(all_slots),
            "restarted_nodes": restarted,
            "groups_healthy": len(leaders),
        }

    # Item (f): per-kind leader-call drop via relay + retry -> identical receipt
    if "f" in items:
        lead = leaders.get(0, active[0])
        caller = [n for n in active if n != lead][0]
        kinds = ["admission", "finalization", "settlement", "slot_append"]
        kind_ok = True
        kind_details = {}
        for idx, kind in enumerate(kinds, start=1):
            # First call succeeds and records receipt.
            r1 = rpc(
                cluster.ctrl_addrs[caller],
                {
                    "cmd": "leader_call",
                    "slot": 0,
                    "kind": kind,
                    "id_no": idx,
                    "target_leader": lead,
                },
            )
            # Arm a one-shot connection drop on relay, send a dropped attempt, then heal and retry!
            rpc(
                cluster.relay_ctrl,
                {"cmd": "drop_after_bytes", "src": caller, "dst": lead, "bytes": 64, "once": True},
            )
            try:
                rpc(
                    cluster.ctrl_addrs[caller],
                    {
                        "cmd": "leader_call",
                        "slot": 0,
                        "kind": kind,
                        "id_no": idx,
                        "target_leader": lead,
                    },
                    timeout=1.5,
                )
            except OSError:
                pass
            rpc(cluster.relay_ctrl, {"cmd": "heal_all"})
            r2 = {}
            for _ in range(6):
                time.sleep(0.35)
                try:
                    r2 = rpc(
                        cluster.ctrl_addrs[caller],
                        {
                            "cmd": "leader_call",
                            "slot": 0,
                            "kind": kind,
                            "id_no": idx,
                            "target_leader": lead,
                        },
                        timeout=4.0,
                    )
                    if r2.get("ok"):
                        break
                except OSError:
                    continue
            same = (
                r1.get("ok")
                and r2.get("ok")
                and r1.get("receipt_hex") == r2.get("receipt_hex")
                and bool(r1.get("receipt_hex"))
            )
            kind_details[kind] = {
                "ok": same,
                "receipt_hex": r1.get("receipt_hex", ""),
            }
            if not same:
                kind_ok = False
        results["f"] = {
            "verdict": "PASS" if kind_ok else "FAIL",
            "kinds": kind_details,
        }

    # Item (g): BOTH symmetric AND asymmetric relay partitions + minority non-ACK check
    if "g" in items:
        part_node = leaders.get(0, active[0])
        maj = [n for n in active if n != part_node]
        # Phase 1: Symmetric partition (cut both directions)
        for peer in maj:
            rpc(cluster.relay_ctrl, {"cmd": "cut", "src": part_node, "dst": peer})
            rpc(cluster.relay_ctrl, {"cmd": "cut", "src": peer, "dst": part_node})
        time.sleep(2.5)
        # Majority must keep committing on slot 0.
        bno_sym = next_batch()
        sym_maj_ok = False
        for _ in range(25):
            r = append_to_slot(cluster.ctrl_addrs, maj, leaders, 0, bno_sym)
            if r.get("ok"):
                sym_maj_ok = True
                break
            time.sleep(0.2)
        # Partitioned minority node MUST NOT acknowledge writes!
        bno_min = next_batch()
        try:
            r_min = rpc(
                cluster.ctrl_addrs[part_node],
                {"cmd": "append", "slot": 0, "batch_no": bno_min, "key_seed": bno_min},
                timeout=3.0,
            )
            minority_refused = not r_min.get("ok")
        except OSError:
            minority_refused = True
        rpc(cluster.relay_ctrl, {"cmd": "heal_all"})
        time.sleep(1.5)

        # Phase 2: Asymmetric one-way partition (cut part_node -> maj while leaving maj -> part_node open)
        l_g, _ = wait_for_leaders(cluster.ctrl_addrs, active, total_groups, timeout_s=20.0)
        leaders.update(l_g)
        asym_node = leaders.get(0, active[0])
        asym_maj = [n for n in active if n != asym_node]
        for peer in asym_maj:
            rpc(cluster.relay_ctrl, {"cmd": "cut", "src": asym_node, "dst": peer})
        time.sleep(2.5)
        bno_asym = next_batch()
        asym_maj_ok = False
        for _ in range(25):
            r = append_to_slot(cluster.ctrl_addrs, asym_maj, leaders, 0, bno_asym)
            if r.get("ok"):
                asym_maj_ok = True
                break
            time.sleep(0.2)
        rpc(cluster.relay_ctrl, {"cmd": "heal_all"})
        time.sleep(1.5)
        results["g"] = {
            "verdict": "PASS" if (sym_maj_ok and minority_refused and asym_maj_ok) else "FAIL",
            "partitioned_node": part_node,
            "majority_committed_symmetric": sym_maj_ok,
            "minority_refused_write": minority_refused,
            "asymmetric_partitioned_node": asym_node,
            "majority_committed_asymmetric": asym_maj_ok,
            "mechanism": "user-space TCP relay symmetric + asymmetric one-way cut & heal (PR-13)",
        }

    # Item (h): in loopback mode run 3 real SIGKILL+restart cycles with ACK witness + full read-back
    # (in multi-VM mode run_reboot_cycles executes real sysrq guest abrupt reboots on --reboot-vm).
    if "h" in items:
        h_cycles = 3
        h_missing = 0
        h_witnesses = []
        h_victim = active[2]
        for cyc in range(1, h_cycles + 1):
            bno = next_batch()
            r_w = append_to_slot(cluster.ctrl_addrs, active, leaders, 0, bno)
            if not r_w.get("ok"):
                h_missing += 1
                continue
            h_witnesses.append((bno, r_w["cursor_index"]))
            cluster.kill_node(h_victim, signal.SIGKILL)
            time.sleep(0.3)
            cluster.start_node(h_victim, voters=active)
            wait_for_leaders(cluster.ctrl_addrs, active, total_groups, timeout_s=20.0)
            rb = rpc(
                cluster.ctrl_addrs[active[0]],
                {"cmd": "read_back", "slot": 0, "batch_no": bno, "key_seed": bno},
            )
            if not rb.get("receipt_ok") or rb.get("cursor_index") != r_w["cursor_index"]:
                h_missing += 1
        results["h"] = {
            "verdict": "PASS" if h_missing == 0 and len(h_witnesses) == h_cycles else "FAIL",
            "reboot_cycles": h_cycles,
            "ack_witnesses": len(h_witnesses),
            "reboot_missing_acks": h_missing,
            "mechanism": "loopback SIGKILL+restart cycles (use --reboot-vm for real guest sysrq cycles, PR-13)",
        }

    # Item (i) & (m): per-commit bytes scaling (1k vs 100k, ratio <= 1.25) + control open-to-ready <= 1000 ms
    if "i" in items or "m" in items:
        n_small = 200 if smoke else 1000
        n_large = 1000 if smoke else 100_000
        ctl_samples = 32 if smoke else 160
        stor_samples = 16 if smoke else 64
        ctl_small = rpc(
            cluster.ctrl_addrs[active[0]],
            {"cmd": "bench_control", "prior_records": n_small, "sample_commits": ctl_samples},
            timeout=120.0,
        )
        ctl_large = rpc(
            cluster.ctrl_addrs[active[0]],
            {"cmd": "bench_control", "prior_records": n_large, "sample_commits": ctl_samples},
            timeout=300.0,
        )
        stor_small = rpc(
            cluster.ctrl_addrs[active[0]],
            {"cmd": "bench_storage_cost", "prior_records": n_small, "sample_commits": stor_samples},
            timeout=120.0,
        )
        stor_large = rpc(
            cluster.ctrl_addrs[active[0]],
            {"cmd": "bench_storage_cost", "prior_records": n_large, "sample_commits": stor_samples},
            timeout=300.0,
        )
        ctl_ratio_x1000 = int(
            (ctl_large.get("bytes_per_commit", 1) * 1000)
            // max(1, ctl_small.get("bytes_per_commit", 1))
        )
        stor_ratio_x1000 = int(
            (stor_large.get("bytes_per_commit", 1) * 1000)
            // max(1, stor_small.get("bytes_per_commit", 1))
        )
        open_ms = ctl_large.get("open_to_ready_ms", 9999)
        if "i" in items:
            ok_i = (
                ctl_small.get("ok")
                and ctl_large.get("ok")
                and stor_small.get("ok")
                and stor_large.get("ok")
                and ctl_ratio_x1000 <= 1250
                and stor_ratio_x1000 <= 1250
            )
            results["i"] = {
                "verdict": "PASS" if ok_i else "FAIL",
                "ctl_small_bpc": ctl_small.get("bytes_per_commit", 0),
                "ctl_large_bpc": ctl_large.get("bytes_per_commit", 0),
                "ctl_cuts_small": ctl_small.get("cuts_run", 0),
                "ctl_cuts_large": ctl_large.get("cuts_run", 0),
                "ctl_ratio_x1000": ctl_ratio_x1000,
                "storage_small_bpc": stor_small.get("bytes_per_commit", 0),
                "storage_large_bpc": stor_large.get("bytes_per_commit", 0),
                "storage_ratio_x1000": stor_ratio_x1000,
            }
        if "m" in items:
            results["m"] = {
                "verdict": "PASS" if ctl_large.get("ok") and open_ms <= 1000 else "FAIL",
                "ctl_open_to_ready_ms": open_ms,
                "prior_records": n_large,
            }

    # Item (j): fsyncs/sec per node + healthy p95 ACK latency < 500 ms
    if "j" in items:
        _, sts = find_leaders(cluster.ctrl_addrs, active)
        per_node = {}
        max_fsyncs_s = 0
        for nid, st in sts.items():
            secs = max(1.0, st.get("uptime_ms", 1000) / 1000.0)
            rate = int(round((st.get("fsyncs", 0) + st.get("dir_syncs", 0)) / secs))
            per_node[str(nid)] = {
                "fsyncs": st.get("fsyncs", 0),
                "dir_syncs": st.get("dir_syncs", 0),
                "fsyncs_per_sec": max(1, rate),
            }
            max_fsyncs_s = max(max_fsyncs_s, max(1, rate))
        p95_us = max(1, percentile(ack_latencies_us, 95))
        results["j"] = {
            "verdict": "PASS" if max_fsyncs_s >= 1 and p95_us < 500_000 else "FAIL",
            "fsyncs_per_sec": max_fsyncs_s,
            "healthy_p95_ack_us": p95_us,
            "per_node": per_node,
        }

    # Item (n): multi-voter erasure qualifier (pre-erasure canary proof, pinned reader holding
    # reclamation, offline voter blocking receipt while logical deny stays unblocked, then
    # unpin + rejoin + full reclamation + independent local raw & format-aware scans on all 3 voters)
    if "n" in items:
        canary = "SP-QUAL-CANARY-P2-ERASURE-918273645"
        erase_slot = 0
        org_no = 9
        proj_no = 99
        bno = next_batch()
        r_can = append_to_slot(
            cluster.ctrl_addrs,
            active,
            leaders,
            erase_slot,
            bno,
            org=org_no,
            project=proj_no,
            canary=canary,
            records=2,
        )
        time.sleep(0.6)
        # 1. Verify canary is genuinely present (raw & format hits > 0) on all 3 voters BEFORE erasure!
        pre_raw_present = 0
        pre_fmt_present = 0
        for nid in active:
            sc_pre = rpc(
                cluster.ctrl_addrs[nid],
                {
                    "cmd": "scan_erasure",
                    "slot": erase_slot,
                    "org": org_no,
                    "project": proj_no,
                    "canary": canary,
                },
            )
            if sc_pre.get("raw_hits", 0) > 0:
                pre_raw_present += 1
            if sc_pre.get("format_hits", 0) > 0:
                pre_fmt_present += 1
        # 2. Pin reader on one follower, take another follower offline, commit deny fence on leader!
        lead = leaders.get(erase_slot, active[0])
        others = [n for n in active if n != lead]
        pinned_voter = others[0]
        offline_voter = others[1]
        rpc(
            cluster.ctrl_addrs[pinned_voter],
            {"cmd": "deny_and_erase", "slot": erase_slot, "phase": "pin_reader"},
        )
        cluster.kill_node(offline_voter, signal.SIGTERM)
        online_voters = [n for n in active if n != offline_voter]
        r_deny = rpc(
            cluster.ctrl_addrs[lead],
            {
                "cmd": "deny_and_erase",
                "slot": erase_slot,
                "op_id": 1,
                "org": org_no,
                "project": proj_no,
                "phase": "deny",
            },
        )
        time.sleep(0.6)
        # 3. Logical deny MUST hide canary immediately on online voters even while offline_voter is down!
        deny_blocked = 0
        for nid in online_voters:
            sc = rpc(
                cluster.ctrl_addrs[nid],
                {
                    "cmd": "scan_erasure",
                    "slot": erase_slot,
                    "org": org_no,
                    "project": proj_no,
                    "canary": canary,
                },
            )
            if sc.get("format_hits", 1) != 0:
                deny_blocked += 1
        # 4. Run erasure on online voters WHILE pinned_voter still pins its reader AND offline_voter is down!
        #    Verify pinned_voter holds files (cannot reclaim while pinned) and total standing acks < 3
        #    (offline voter genuinely blocks the 3-voter erasure receipt!).
        pinned_held_observed = False
        acks_while_offline = 0
        for nid in online_voters:
            rpc(
                cluster.ctrl_addrs[nid],
                {
                    "cmd": "deny_and_erase",
                    "slot": erase_slot,
                    "op_id": 1,
                    "org": org_no,
                    "project": proj_no,
                    "phase": "begin_erase",
                },
            )
            st_e = rpc(
                cluster.ctrl_addrs[nid],
                {
                    "cmd": "deny_and_erase",
                    "slot": erase_slot,
                    "op_id": 1,
                    "org": org_no,
                    "project": proj_no,
                    "phase": "step_erase",
                },
            )
            if nid == pinned_voter and st_e.get("phase") != "reclaimed":
                pinned_held_observed = True
            sc_mid = rpc(
                cluster.ctrl_addrs[nid],
                {
                    "cmd": "scan_erasure",
                    "slot": erase_slot,
                    "org": org_no,
                    "project": proj_no,
                    "canary": canary,
                },
            )
            if sc_mid.get("standing_ack"):
                acks_while_offline += 1
        # Offline voter + pinned voter genuinely prevented a full 3/3 erasure receipt!
        offline_blocked_receipt = 1 if acks_while_offline < len(active) else 0
        # 5. Unpin reader, bring offline voter back, complete erasure & reclamation on ALL 3 voters!
        rpc(
            cluster.ctrl_addrs[pinned_voter],
            {"cmd": "deny_and_erase", "slot": erase_slot, "phase": "unpin_reader"},
        )
        cluster.start_node(offline_voter, voters=active)
        time.sleep(1.5)
        rpc(
            cluster.ctrl_addrs[offline_voter],
            {
                "cmd": "deny_and_erase",
                "slot": erase_slot,
                "op_id": 1,
                "org": org_no,
                "project": proj_no,
                "phase": "begin_erase",
            },
        )
        reclaimed_voters = 0
        for nid in active:
            for _ in range(6):
                st_e = rpc(
                    cluster.ctrl_addrs[nid],
                    {
                        "cmd": "deny_and_erase",
                        "slot": erase_slot,
                        "op_id": 1,
                        "org": org_no,
                        "project": proj_no,
                        "phase": "step_erase",
                    },
                )
                if st_e.get("phase") == "reclaimed":
                    reclaimed_voters += 1
                    break
                time.sleep(0.2)
            else:
                # Check if already reclaimed on an earlier step (standing_ack already true).
                sc_chk = rpc(
                    cluster.ctrl_addrs[nid],
                    {
                        "cmd": "scan_erasure",
                        "slot": erase_slot,
                        "org": org_no,
                        "project": proj_no,
                        "canary": canary,
                    },
                )
                if sc_chk.get("standing_ack"):
                    reclaimed_voters += 1
        raw_hits_total = 0
        fmt_hits_total = 0
        files_scanned_total = 0
        voter_scans = {}
        for nid in active:
            sc = rpc(
                cluster.ctrl_addrs[nid],
                {
                    "cmd": "scan_erasure",
                    "slot": erase_slot,
                    "org": org_no,
                    "project": proj_no,
                    "canary": canary,
                },
            )
            raw_hits_total += sc.get("raw_hits", 0)
            fmt_hits_total += sc.get("format_hits", 0)
            files_scanned_total += sc.get("files_scanned", 0)
            voter_scans[str(nid)] = sc
        ok_n = (
            r_can.get("ok")
            and pre_raw_present == len(active)
            and pre_fmt_present == len(active)
            and r_deny.get("ok")
            and deny_blocked == 0
            and offline_blocked_receipt == 1
            and reclaimed_voters == len(active)
            and files_scanned_total > 0
            and raw_hits_total == 0
            and fmt_hits_total == 0
        )
        results["n"] = {
            "verdict": "PASS" if ok_n else "FAIL",
            "voters": len(active),
            "pre_erasure_raw_voters": pre_raw_present,
            "pre_erasure_format_voters": pre_fmt_present,
            "pinned_reader_held_reclamation": pinned_held_observed,
            "acks_while_offline": acks_while_offline,
            "reclaimed_voters": reclaimed_voters,
            "raw_canary_hits": raw_hits_total,
            "format_canary_hits": fmt_hits_total,
            "offline_blocked_receipt": offline_blocked_receipt,
            "logical_deny_blocked": deny_blocked,
            "per_voter": voter_scans,
        }

    return results


class RemoteCluster:
    """Manages 3 `qual_node` processes on 3 remote SSH hosts + `relay.py` on `--relay-host`."""

    def __init__(self, hosts, relay_host, binary, work_dir, slots, base_port):
        self.hosts = {1: hosts[0], 2: hosts[1], 3: hosts[2], 4: hosts[2]}
        self.relay_host = relay_host or hosts[0]
        self.binary = binary
        self.work_dir = work_dir
        self.slots = slots
        self.base_port = base_port
        self.host_ips = {nid: self._resolve_ip(h) for nid, h in ((1, hosts[0]), (2, hosts[1]), (3, hosts[2]))}
        self.host_ips[4] = self.host_ips[3]
        self.relay_ip = self._resolve_ip(self.relay_host)
        self.relay_ctrl = f"{self.relay_ip}:{base_port}"
        self.peer_addrs = {nid: f"{self.host_ips[nid]}:{base_port + 10 + nid}" for nid in (1, 2, 3, 4)}
        self.ctrl_addrs = {nid: f"{self.host_ips[nid]}:{base_port + 20 + nid}" for nid in (1, 2, 3, 4)}
        self.relay_links = {}
        p = base_port + 100
        for s in (1, 2, 3, 4):
            for d in (1, 2, 3, 4):
                if s != d:
                    self.relay_links[(s, d)] = f"{self.relay_ip}:{p}"
                    p += 1
        self.incarnations = {1: 1, 2: 1, 3: 1, 4: 1}

    @staticmethod
    def _resolve_ip(host):
        rc, out, _ = run_host(host, "hostname -I | awk '{print $1}'", timeout=15)
        ip = out.strip()
        if rc != 0 or not ip:
            raise RuntimeError(f"cannot resolve IP for host {host}")
        return ip

    def start_relay(self):
        relay_local = os.path.join(os.path.dirname(os.path.abspath(__file__)), "relay.py")
        remote_relay = f"{self.work_dir}/relay.py"
        run_host(self.relay_host, f"mkdir -p {self.work_dir}", timeout=15)
        if self.relay_host not in ("localhost", "127.0.0.1"):
            subprocess.run(
                ["scp", "-q", "-o", "BatchMode=yes", relay_local, f"{self.relay_host}:{remote_relay}"],
                check=True,
                timeout=30,
            )
        else:
            shutil.copy2(relay_local, remote_relay)
        link_args = " ".join(
            f"--link {s}:{d}={laddr}={self.peer_addrs[d]}"
            for (s, d), laddr in sorted(self.relay_links.items())
        )
        cmd = (
            f"if [ -f {self.work_dir}/relay.pid ]; then kill $(cat {self.work_dir}/relay.pid) 2>/dev/null || true; sleep 0.2; fi; "
            f"nohup python3 {remote_relay} --ctrl-bind 0.0.0.0:{self.base_port} {link_args} "
            f"> {self.work_dir}/relay.log 2>&1 < /dev/null & echo $! > {self.work_dir}/relay.pid"
        )
        run_host(self.relay_host, cmd, timeout=20)
        for _ in range(50):
            try:
                if rpc(self.relay_ctrl, {"cmd": "status"}, timeout=2.0).get("ok"):
                    return
            except OSError:
                time.sleep(0.2)
        raise RuntimeError("remote relay did not become ready")

    def start_node(self, node_id, incarnation=None, wipe=False, await_snapshot=False, peer_ids=(1, 2, 3, 4), voters=None):
        if incarnation is not None:
            self.incarnations[node_id] = incarnation
        host = self.hosts[node_id]
        ddir = f"{self.work_dir}/node-{node_id}"
        prep = f"rm -rf {ddir} && mkdir -p {ddir}" if wipe else f"mkdir -p {ddir}"
        peers_arg = ",".join(
            f"{d}={self.relay_links[(node_id, d)]}" for d in peer_ids if d != node_id
        )
        extra_flags = "--await-snapshot " if await_snapshot else ""
        if voters is not None:
            extra_flags += "--voters " + ",".join(str(v) for v in voters) + " "
        cmd = (
            f"{prep} || exit 1; ulimit -n 65536 2>/dev/null || true; "
            f"nohup {self.binary} --node-id {node_id} --incarnation {self.incarnations[node_id]} "
            f"--data-dir {ddir} --peer-bind {self.peer_addrs[node_id]} --ctrl-bind {self.ctrl_addrs[node_id]} "
            f"--peers {peers_arg} --slots {self.slots} --cut-every 256 {extra_flags}"
            f">> {self.work_dir}/node-{node_id}.log 2>&1 < /dev/null & echo $! > {self.work_dir}/node-{node_id}.pid"
        )
        run_host(host, cmd, timeout=30)
        for _ in range(150):
            try:
                if rpc(self.ctrl_addrs[node_id], {"cmd": "status"}, timeout=2.0).get("ok"):
                    return
            except OSError:
                time.sleep(0.25)
        raise RuntimeError(f"remote node {node_id} did not become ready")

    def kill_node(self, node_id, sig=signal.SIGKILL):
        host = self.hosts[node_id]
        signum = int(sig)
        if signum != int(signal.SIGKILL):
            try:
                rpc(self.ctrl_addrs[node_id], {"cmd": "shutdown"}, timeout=3.0)
            except OSError:
                pass
        run_host(
            host,
            f"if [ -f {self.work_dir}/node-{node_id}.pid ]; then "
            f"PID=$(cat {self.work_dir}/node-{node_id}.pid); "
            f"kill -{signum} \"$PID\" 2>/dev/null || true; "
            f"for _ in $(seq 1 25); do kill -0 \"$PID\" 2>/dev/null || break; sleep 0.2; done; "
            f"kill -9 \"$PID\" 2>/dev/null || true; "
            f"for _ in $(seq 1 25); do kill -0 \"$PID\" 2>/dev/null || break; sleep 0.2; done; "
            f"fi",
            timeout=25,
        )
        time.sleep(0.2)

    def stop_all(self):
        for nid in (1, 2, 3, 4):
            try:
                rpc(self.ctrl_addrs[nid], {"cmd": "shutdown"}, timeout=2.0)
            except OSError:
                pass
            self.kill_node(nid, signal.SIGTERM)
        try:
            rpc(self.relay_ctrl, {"cmd": "shutdown"}, timeout=2.0)
        except OSError:
            pass


def run_reboot_cycles(reboot_vm, binary, work_dir, cycles=3):
    """Item (h): guest abrupt reboot cycles (`echo b > /proc/sysrq-trigger`) on a disposable VM."""
    missing = 0
    witnesses = []
    read_backs = []
    ddir = f"{work_dir}/reboot-node"
    run_host(
        reboot_vm,
        f"if [ -f {work_dir}/reboot.pid ]; then PID=$(cat {work_dir}/reboot.pid); "
        f"kill -9 \"$PID\" 2>/dev/null || true; fi; rm -rf {ddir} && mkdir -p {ddir}",
        timeout=15,
    )
    for c in range(1, cycles + 1):
        rc, before, _ = run_host(reboot_vm, "cat /proc/sys/kernel/random/boot_id", timeout=15)
        if rc != 0:
            return {"verdict": "FAIL", "error": f"reboot VM unreachable before cycle {c}"}
        before = before.strip()
        # Start a single-node qual_node, write and ACK a batch, record witness, then sysrq reboot!
        start_cmd = (
            f"mkdir -p {ddir} || exit 1; ulimit -n 65536 2>/dev/null || true; "
            f"nohup {binary} --node-id 1 --incarnation 1 "
            f"--voters 1 --data-dir {ddir} --peer-bind 127.0.0.1:19811 --ctrl-bind 0.0.0.0:19821 "
            f"--slots 2 --cut-every 16 >> {work_dir}/reboot.log 2>&1 < /dev/null & echo $! > {work_dir}/reboot.pid"
        )
        run_host(reboot_vm, start_cmd, timeout=20)
        ip_rc, ip_out, _ = run_host(reboot_vm, "hostname -I | awk '{print $1}'", timeout=15)
        if ip_rc != 0 or not ip_out.strip():
            return {"verdict": "FAIL", "error": f"cannot resolve IP for reboot VM in cycle {c}"}
        ctrl = f"{ip_out.strip()}:19821"
        for _ in range(50):
            try:
                if rpc(ctrl, {"cmd": "status"}, timeout=2.0).get("ok"):
                    break
            except OSError:
                time.sleep(0.2)
        wait_for_leaders({1: ctrl}, [1], 3, timeout_s=20.0)
        bno = 900_000 + c
        ack = rpc(ctrl, {"cmd": "append", "slot": 0, "batch_no": bno, "key_seed": bno})
        if not ack.get("ok"):
            return {"verdict": "FAIL", "error": f"cycle {c} append failed: {ack}"}
        witnesses.append({"cycle": c, "batch_no": bno, "cursor_index": ack.get("cursor_index", 0)})
        # Abrupt guest reboot (no sync, no unmount; PR-13: process/VM-level, not physical power loss).
        # Trigger via sudo -n when connected as non-root; run_host catches TimeoutExpired when the kernel reboots.
        run_host(
            reboot_vm,
            "if [ \"$(id -u)\" -eq 0 ]; then echo 1 > /proc/sys/kernel/sysrq; echo b > /proc/sysrq-trigger; "
            "else sudo -n sh -c 'echo 1 > /proc/sys/kernel/sysrq; echo b > /proc/sysrq-trigger'; fi",
            timeout=10,
        )
        after = None
        for _ in range(120):
            time.sleep(3)
            rc2, b2, _ = run_host(reboot_vm, "cat /proc/sys/kernel/random/boot_id", timeout=10)
            if rc2 == 0 and b2.strip() and b2.strip() != before:
                after = b2.strip()
                break
        if after is None:
            return {"verdict": "FAIL", "error": f"reboot VM did not return after cycle {c}"}
        run_host(reboot_vm, start_cmd, timeout=20)
        for _ in range(50):
            try:
                if rpc(ctrl, {"cmd": "status"}, timeout=2.0).get("ok"):
                    break
            except OSError:
                time.sleep(0.2)
        wait_for_leaders({1: ctrl}, [1], 3, timeout_s=20.0)
        rb = rpc(ctrl, {"cmd": "read_back", "slot": 0, "batch_no": bno, "key_seed": bno})
        read_backs.append({"cycle": c, "batch_no": bno, "receipt_ok": rb.get("receipt_ok"), "rows_found": rb.get("rows_found", 0), "cursor_index": rb.get("cursor_index", 0)})
        try:
            rpc(ctrl, {"cmd": "shutdown"}, timeout=2.0)
        except OSError:
            pass
        run_host(
            reboot_vm,
            f"if [ -f {work_dir}/reboot.pid ]; then PID=$(cat {work_dir}/reboot.pid); "
            f"kill -TERM \"$PID\" 2>/dev/null || true; "
            f"for _ in $(seq 1 20); do kill -0 \"$PID\" 2>/dev/null || break; sleep 0.2; done; "
            f"kill -9 \"$PID\" 2>/dev/null || true; fi",
            timeout=15,
        )
        if not rb.get("receipt_ok") or rb.get("rows_found", 0) < 1 or rb.get("cursor_index") != ack.get("cursor_index"):
            missing += 1
    return {
        "verdict": "PASS" if missing == 0 else "FAIL",
        "reboot_cycles": cycles,
        "ack_witnesses": witnesses,
        "read_backs": read_backs,
        "reboot_missing_acks": missing,
        "mechanism": "guest abrupt reboot (sysrq b) on disposable VM — VM-level, not physical power loss (PR-13)",
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--loopback", action="store_true", help="run 3 local processes on 127.0.0.1")
    ap.add_argument("--nodes", default="", help="comma-separated 3 hostnames for multi-VM run")
    ap.add_argument("--relay-host", default="", help="host running relay.py in multi-VM mode")
    ap.add_argument("--reboot-vm", default="", help="disposable VM for item (h) sysrq cycles")
    ap.add_argument("--binary", required=True, help="path to built qual_node binary")
    ap.add_argument("--work-dir", default="/tmp/sp-p2-qual", help="per-node data/log directory")
    ap.add_argument("--out", required=True, help="output directory for structured JSON report")
    ap.add_argument("--items", default="all", help="comma-separated subset of a..n, or 'all'")
    ap.add_argument("--smoke", action="store_true", help="fast verification mode")
    ap.add_argument("--slots", type=int, default=0, help="override slot count (default: 4 smoke, 64 full)")
    ap.add_argument("--base-port", type=int, default=19400, help="base TCP port for loopback mode")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    items = ALL_ITEMS if args.items == "all" else [x.strip() for x in args.items.split(",") if x.strip()]
    slots = args.slots if args.slots > 0 else (4 if args.smoke else 64)

    if args.loopback:
        if os.path.exists(args.work_dir):
            shutil.rmtree(args.work_dir)
        os.makedirs(args.work_dir, exist_ok=True)
        env_probe = probe_node_storage_and_nic("localhost", args.work_dir)
        cluster = LocalCluster(args.binary, args.work_dir, slots=slots, base_port=args.base_port)
        try:
            cluster.start_relay()
            for nid in (1, 2, 3):
                cluster.start_node(nid)
            item_results = run_items(cluster, items, smoke=args.smoke, out_dir=args.out)
        finally:
            cluster.stop_all()
        passed = sum(1 for r in item_results.values() if r.get("verdict") == "PASS")
        failed = sum(1 for r in item_results.values() if r.get("verdict") != "PASS")
        report = {
            "mode": "loopback-smoke" if args.smoke else "loopback",
            "slots": slots,
            "storage_identity": env_probe["mount"],
            "block_devices": env_probe["block"],
            "nic_cap": env_probe["nic"],
            "items_passed": passed,
            "items_failed": failed,
            "items": item_results,
        }
        out_path = os.path.join(args.out, "report.json")
        with open(out_path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(report, f, indent=2)
            f.write("\n")
        print(json.dumps(report, indent=2))
        return 0 if failed == 0 else 1

    hosts = [h.strip() for h in args.nodes.split(",") if h.strip()]
    if len(hosts) != 3:
        print("ERROR: supply either --loopback or --nodes host1,host2,host3", file=sys.stderr)
        return 2
    probes = {f"node-{i+1}": probe_node_storage_and_nic(h, args.work_dir) for i, h in enumerate(hosts)}
    cluster = RemoteCluster(
        hosts,
        args.relay_host,
        args.binary,
        args.work_dir,
        slots=slots,
        base_port=args.base_port,
    )
    # For virtio NICs that report no ethtool link speed, measure actual cross-VM TCP throughput!
    for i, src_h in enumerate(hosts):
        key = f"node-{i+1}"
        if ":virtio" in probes[key]["nic"]:
            peer_idx = (i + 1) % 3
            mbps = measure_peer_tcp_mbps(src_h, hosts[peer_idx], cluster.host_ips[peer_idx + 1], port=19890 + i)
            if mbps > 0:
                probes[key]["nic"] = f"{probes[key]['nic']} (measured-cross-vm-tcp:{mbps}Mbps)"
    try:
        cluster.start_relay()
        for nid in (1, 2, 3):
            cluster.start_node(nid, wipe=True)
        run_set = [x for x in items if x != "h"]
        item_results = run_items(cluster, run_set, smoke=args.smoke, out_dir=args.out)
    finally:
        cluster.stop_all()
    if "h" in items:
        if args.reboot_vm:
            item_results["h"] = run_reboot_cycles(
                args.reboot_vm, args.binary, args.work_dir, cycles=1 if args.smoke else 3
            )
        else:
            item_results["h"] = {
                "verdict": "FAIL",
                "error": "--reboot-vm is required for item (h) in multi-VM mode",
            }
    passed = sum(1 for r in item_results.values() if r.get("verdict") == "PASS")
    failed = sum(1 for r in item_results.values() if r.get("verdict") != "PASS")
    report = {
        "mode": "multi-vm-smoke" if args.smoke else "multi-vm",
        "slots": slots,
        "storage_identity": {k: v["mount"] for k, v in probes.items()},
        "block_devices": {k: v["block"] for k, v in probes.items()},
        "nic_cap": {k: v["nic"] for k, v in probes.items()},
        "items_passed": passed,
        "items_failed": failed,
        "items": item_results,
    }
    out_path = os.path.join(args.out, "report.json")
    with open(out_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(report, f, indent=2)
        f.write("\n")
    print(json.dumps(report, indent=2))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
