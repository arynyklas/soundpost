#!/usr/bin/env python3
# Copyright 2026 Aryn Yklas
# SPDX-License-Identifier: Apache-2.0
"""User-space TCP fault-injection relay for Phase 2 qualification (PR-13, Task 2.23 Step 5).

Sits transparently between Soundpost peer mTLS endpoints with zero host firewall or iptables
changes. Each directed peer link `src->dst` gets its own local listening socket so the relay can
inject:

  * Symmetric and asymmetric partitions (`cut`, `heal`, `heal_all`) — item (g)
  * Mid-stream snapshot transfer cuts (`drop_after_bytes`, one-shot or repeating) — item (d)
  * Per-kind leader-call connection drops (`drop_after_bytes` / `drop_next_conn`) — item (f)

Usage:

    python3 drills/phase2/relay.py --ctrl-bind 127.0.0.1:19000 \\
        --link 1:2=127.0.0.1:19102=127.0.0.1:18002 \\
        --link 2:1=127.0.0.1:19201=127.0.0.1:18001 ...
"""

import argparse
import json
import socket
import sys
import threading


class LinkState:
    def __init__(self, src: int, dst: int, listen_addr, target_addr):
        self.src = src
        self.dst = dst
        self.listen_addr = listen_addr
        self.target_addr = target_addr
        self.lock = threading.Lock()
        self.cut = False
        self.drop_after_bytes = None  # Optional[int]
        self.drop_once = True
        self.bytes_forwarded = 0
        self.connections = 0
        self.drops = 0
        self.active_sockets = set()

    def close_all(self):
        with self.lock:
            socks = list(self.active_sockets)
        for s in socks:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                s.close()
            except OSError:
                pass


def parse_host_port(spec: str):
    host, port = spec.rsplit(":", 1)
    return host, int(port)


def parse_link(spec: str):
    # Format: "<src>:<dst>=<listen_host>:<listen_port>=<target_host>:<target_port>"
    pair, listen_s, target_s = spec.split("=", 2)
    src_s, dst_s = pair.split(":", 1)
    return LinkState(int(src_s), int(dst_s), parse_host_port(listen_s), parse_host_port(target_s))


def pump(src_sock: socket.socket, dst_sock: socket.socket, link: LinkState, count_drop: bool):
    sent_on_conn = 0
    try:
        while True:
            data = src_sock.recv(16384)
            if not data:
                break
            should_drop = False
            with link.lock:
                if link.cut:
                    should_drop = True
                elif count_drop and link.drop_after_bytes is not None:
                    if sent_on_conn + len(data) >= link.drop_after_bytes:
                        # Forward a partial prefix so the peer observes a real mid-stream cut.
                        allow = max(0, link.drop_after_bytes - sent_on_conn)
                        if allow > 0:
                            try:
                                dst_sock.sendall(data[:allow])
                                link.bytes_forwarded += allow
                            except OSError:
                                pass
                        link.drops += 1
                        if link.drop_once:
                            link.drop_after_bytes = None
                        should_drop = True
                if not should_drop:
                    link.bytes_forwarded += len(data)
            if should_drop:
                try:
                    dst_sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    src_sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                break
            dst_sock.sendall(data)
            sent_on_conn += len(data)
    except OSError:
        pass
    finally:
        for s in (src_sock, dst_sock):
            try:
                s.close()
            except OSError:
                pass


def handle_conn(client: socket.socket, link: LinkState):
    with link.lock:
        if link.cut:
            link.drops += 1
            client.close()
            return
        link.connections += 1
    try:
        upstream = socket.create_connection(link.target_addr, timeout=5.0)
        upstream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        client.close()
        return

    with link.lock:
        if link.cut:
            link.drops += 1
            client.close()
            upstream.close()
            return
        link.active_sockets.add(client)
        link.active_sockets.add(upstream)

    t1 = threading.Thread(target=pump, args=(client, upstream, link, True), daemon=True)
    t2 = threading.Thread(target=pump, args=(upstream, client, link, False), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    with link.lock:
        link.active_sockets.discard(client)
        link.active_sockets.discard(upstream)


def run_listener(link: LinkState, stop_event: threading.Event):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(link.listen_addr)
    srv.listen(64)
    srv.settimeout(0.2)
    try:
        while not stop_event.is_set():
            try:
                client, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handle_conn, args=(client, link), daemon=True).start()
    finally:
        srv.close()
        link.close_all()


def handle_ctrl(conn: socket.socket, links: dict, stop_event: threading.Event):
    f_in = conn.makefile("r", encoding="utf-8")
    f_out = conn.makefile("w", encoding="utf-8")
    try:
        for line in f_in:
            line = line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except json.JSONDecodeError as e:
                f_out.write(json.dumps({"ok": False, "error": str(e)}) + "\n")
                f_out.flush()
                continue
            cmd = req.get("cmd", "")
            resp = {"ok": False, "error": f"unknown cmd {cmd}"}
            if cmd == "cut":
                key = (int(req["src"]), int(req["dst"]))
                if key in links:
                    with links[key].lock:
                        links[key].cut = True
                    links[key].close_all()
                    resp = {"ok": True, "cut": list(key)}
                else:
                    resp = {"ok": False, "error": f"unknown link {key}"}
            elif cmd == "heal":
                key = (int(req["src"]), int(req["dst"]))
                if key in links:
                    with links[key].lock:
                        links[key].cut = False
                        links[key].drop_after_bytes = None
                    resp = {"ok": True, "healed": list(key)}
                else:
                    resp = {"ok": False, "error": f"unknown link {key}"}
            elif cmd == "heal_all":
                for lnk in links.values():
                    with lnk.lock:
                        lnk.cut = False
                        lnk.drop_after_bytes = None
                resp = {"ok": True}
            elif cmd == "drop_after_bytes":
                key = (int(req["src"]), int(req["dst"]))
                if key in links:
                    with links[key].lock:
                        links[key].drop_after_bytes = int(req.get("bytes", 2048))
                        links[key].drop_once = bool(req.get("once", True))
                    resp = {"ok": True, "armed": list(key)}
                else:
                    resp = {"ok": False, "error": f"unknown link {key}"}
            elif cmd == "status":
                st = {}
                for (s, d), lnk in sorted(links.items()):
                    with lnk.lock:
                        st[f"{s}->{d}"] = {
                            "cut": lnk.cut,
                            "bytes_forwarded": lnk.bytes_forwarded,
                            "connections": lnk.connections,
                            "drops": lnk.drops,
                            "drop_after_bytes": lnk.drop_after_bytes,
                        }
                resp = {"ok": True, "links": st}
            elif cmd == "shutdown":
                stop_event.set()
                resp = {"ok": True, "shutting_down": True}
                f_out.write(json.dumps(resp) + "\n")
                f_out.flush()
                break
            f_out.write(json.dumps(resp) + "\n")
            f_out.flush()
    finally:
        f_in.close()
        f_out.close()
        conn.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ctrl-bind", required=True, help="host:port for JSON-lines control socket")
    ap.add_argument(
        "--link",
        action="append",
        default=[],
        help="directed link: <src>:<dst>=<listen_host>:<listen_port>=<target_host>:<target_port>",
    )
    args = ap.parse_args()

    links = {}
    for spec in args.link:
        lnk = parse_link(spec)
        links[(lnk.src, lnk.dst)] = lnk

    stop_event = threading.Event()
    threads = []
    for lnk in links.values():
        t = threading.Thread(target=run_listener, args=(lnk, stop_event), daemon=True)
        t.start()
        threads.append(t)

    ctrl = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ctrl.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ctrl.bind(parse_host_port(args.ctrl_bind))
    ctrl.listen(16)
    ctrl.settimeout(0.2)
    print(f"RELAY_READY ctrl={args.ctrl_bind} links={len(links)}", flush=True)
    try:
        while not stop_event.is_set():
            try:
                conn, _ = ctrl.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(
                target=handle_ctrl, args=(conn, links, stop_event), daemon=True
            ).start()
    except KeyboardInterrupt:
        stop_event.set()
    finally:
        ctrl.close()
        for t in threads:
            t.join(timeout=2.0)
    return 0


if __name__ == "__main__":
    sys.exit(main())
