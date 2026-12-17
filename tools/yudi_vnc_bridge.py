#!/usr/bin/env python3
"""RFB compatibility bridge for macOS 13.x Screen Sharing.app -> macOS 27.3 screensharingd.

macOS 27.3 advertises security types [30, 33, 36, 35]. Older macOS clients (e.g. 13.7.8)
fail on the newer 33/35/36 auth types with a generic firewall error, while Apple DH (30 / 0x1e)
works cleanly. This bridge rewrites ONLY the initial security-type list to [30] and pipes
all remaining RFB traffic verbatim.
"""
from __future__ import annotations

import argparse
import select
import socket
import threading


def read_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("socket closed")
        buf.extend(chunk)
    return bytes(buf)


def handle_client(client: socket.socket, upstream_host: str, upstream_port: int) -> None:
    upstream = None
    try:
        upstream = socket.create_connection((upstream_host, upstream_port), timeout=8.0)
        client.settimeout(15.0)
        upstream.settimeout(15.0)

        # 1. Server banner -> Client
        banner = read_exact(upstream, 12)
        client.sendall(banner)

        # 2. Client banner -> Server (force RFB 003.889 if client sent 003.889, else pass through)
        cbanner = read_exact(client, 12)
        upstream.sendall(cbanner)

        # 3. Server security types -> filter to ONLY Apple DH (30 / 0x1e) if offered
        cnt_b = read_exact(upstream, 1)
        cnt = cnt_b[0]
        if cnt == 0:
            # Error message from server; forward verbatim
            client.sendall(cnt_b)
        else:
            types = read_exact(upstream, cnt)
            if 30 in types:
                client.sendall(bytes([1, 30]))
            else:
                client.sendall(cnt_b + types)

        # 4. Transparent full-duplex byte pipe
        client.setblocking(False)
        upstream.setblocking(False)
        while True:
            r, _, _ = select.select([client, upstream], [], [], 30.0)
            if not r:
                continue
            for src in r:
                dst = upstream if src is client else client
                try:
                    data = src.recv(65536)
                except BlockingIOError:
                    continue
                if not data:
                    return
                dst.setblocking(True)
                dst.sendall(data)
                dst.setblocking(False)
    except Exception:
        return
    finally:
        for s in (client, upstream):
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen-port", type=int, default=5905)
    ap.add_argument("--upstream-port", type=int, default=5901)
    args = ap.parse_args()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", args.listen_port))
    srv.listen(16)
    print(f"[yudi-vnc-bridge] Listening on 127.0.0.1:{args.listen_port} -> 127.0.0.1:{args.upstream_port} (Apple DH 0x1e)", flush=True)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle_client, args=(c, "127.0.0.1", args.upstream_port), daemon=True).start()


if __name__ == "__main__":
    raise SystemExit(main())
