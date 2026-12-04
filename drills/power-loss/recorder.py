#!/usr/bin/env python3
# Copyright 2026 Aryn Yklas
# SPDX-License-Identifier: Apache-2.0
"""The ACK recorder of the power-loss drill (Task 1.9 Step 5): runs on a host OTHER than the drill VM.

The drill harness (`crates/sp-storage/examples/drill.rs`, mode `load`) connects and sends one line per ACKed receipt.
This process appends every COMPLETE line to `<dir>/<run>.acks` and calls fsync before it reads the next chunk, so a
receipt the recorder holds survives the loss of the drill VM and of this process. A line cut short by the death of the
drill VM is not recorded (it was not an ACK this process saw whole). The verifier reads the file back with
`GET <token> <run>`.

  recorder.py --dir DIR --bind HOST --port PORT --token TOKEN

Protocol (one line, then the stream):
  HELLO <token> <run> <cycle>      the rest of the connection is ACK lines, appended to <run>.acks
  GET <token> <run>                the complete lines of <run>.acks, then the connection closes
"""
import argparse
import os
import socketserver
import threading
import time

LOCKS = {}
LOCKS_GUARD = threading.Lock()


def lock_of(run):
    with LOCKS_GUARD:
        return LOCKS.setdefault(run, threading.Lock())


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        server = self.server
        head = self.rfile.readline(512).decode("ascii", "replace").split()
        if len(head) < 3 or head[1] != server.token or not head[2].replace("-", "").replace("_", "").isalnum():
            return
        run = head[2]
        path = os.path.join(server.dir, run + ".acks")
        if head[0] == "GET":
            with lock_of(run):
                data = open(path, "rb").read() if os.path.exists(path) else b""
            self.wfile.write(data)
            return
        if head[0] != "HELLO":
            return
        cycle = head[3] if len(head) > 3 else "?"
        peer = self.client_address[0]
        events = os.path.join(server.dir, run + ".events")
        with lock_of(run):
            with open(events, "a") as ev:
                ev.write("%s connect cycle=%s from=%s\n" % (time.strftime("%FT%T"), cycle, peer))
                ev.flush()
                os.fsync(ev.fileno())
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
        dfd = os.open(server.dir, os.O_RDONLY)
        os.fsync(dfd)
        os.close(dfd)
        pending = b""
        lines = 0
        try:
            while True:
                chunk = self.request.recv(65536)
                if not chunk:
                    break
                pending += chunk
                cut = pending.rfind(b"\n")
                if cut < 0:
                    continue
                whole, pending = pending[: cut + 1], pending[cut + 1 :]
                with lock_of(run):
                    os.write(fd, whole)
                    os.fsync(fd)
                lines += whole.count(b"\n")
        except OSError:
            pass
        finally:
            os.close(fd)
            with lock_of(run):
                with open(events, "a") as ev:
                    ev.write(
                        "%s closed cycle=%s lines=%d dropped_partial_bytes=%d\n"
                        % (time.strftime("%FT%T"), cycle, lines, len(pending))
                    )
                    ev.flush()
                    os.fsync(ev.fileno())


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--bind", required=True)
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--token", required=True)
    a = ap.parse_args()
    os.makedirs(a.dir, exist_ok=True)
    server = Server((a.bind, a.port), Handler)
    server.dir = a.dir
    server.token = a.token
    server.serve_forever()


if __name__ == "__main__":
    main()
