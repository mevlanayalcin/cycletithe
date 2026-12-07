#!/usr/bin/env python3
"""Persistent FastAPI HTTP reveal Axon servers for NetUID 673 miners (UIDs 1, 3, 4)."""

from __future__ import annotations

import json
import signal
import sys
import threading
import time
from pathlib import Path

import uvicorn

from cycletithe.subnet.protocol import create_miner_http_app

REVEALS_PATH = Path("/home/dell/.local/share/cycletithe/live_reveals.json")

MINER_PORTS = [
    ("5DUd5iusjRrEPJr18FQnfBEXTGSASieHLyajN7RiQfY7tDHC", "miner:honest_v1", 8091),
    ("5CHxAPJJCwU2yuMD52jMeDcxDAy6WtA5NW7qmZZCngAgbMy7", "miner:honest_v2", 8093),
    ("5CcT4sKq4dzdAeZ33TZLLydKrGpvDvt2B276hw8YrWNTFixN", "miner:overfitter", 8094),
]


def main() -> None:
    raw_all = json.loads(REVEALS_PATH.read_text(encoding="utf-8")) if REVEALS_PATH.exists() else {}
    servers: list[uvicorn.Server] = []
    for hk, role, port in MINER_PORTS:
        store = {ch: item for ch, item in raw_all.items() if item.get("hotkey") == hk}
        app = create_miner_http_app(reveal_store=store, hotkey=hk, role=role)
        srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
        threading.Thread(target=srv.run, daemon=True).start()
        servers.append(srv)
        print(f"[axon-serve] {role} hk={hk[:10]}... port={port} commits={len(store)}", flush=True)

    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    while not stop.is_set():
        time.sleep(1.0)
    for srv in servers:
        srv.should_exit = True
    sys.exit(0)


if __name__ == "__main__":
    main()
