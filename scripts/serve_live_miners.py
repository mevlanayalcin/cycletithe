#!/usr/bin/env python3
"""Persistent FastAPI HTTP reveal Axon servers for NetUID 673 miners (UIDs 1, 3, 4)."""

from __future__ import annotations

import json
import os
import signal
import sys
import threading
import time
from pathlib import Path

import uvicorn

from cycletithe.subnet.chain import CycleTitheChainClient
from cycletithe.subnet.miner import load_staged_reveal_by_hash, load_staged_reveals
from cycletithe.subnet.protocol import RevealPayload, create_miner_http_app
from cycletithe.subnet.validator import default_state_dir

REVEALS_PATH = Path(os.environ.get("CYCLETITHE_REVEALS_PATH", str(default_state_dir() / "live_reveals.json")))
BIND_HOST = os.environ.get("CYCLETITHE_MINER_BIND_HOST", "127.0.0.1")
NETUID = int(os.environ.get("CYCLETITHE_NETUID", "673"))
NETWORK = os.environ.get("CYCLETITHE_NETWORK", "test")

MINER_PORTS = [
    ("5DUd5iusjRrEPJr18FQnfBEXTGSASieHLyajN7RiQfY7tDHC", "miner:honest_v1", 8091),
    ("5CHxAPJJCwU2yuMD52jMeDcxDAy6WtA5NW7qmZZCngAgbMy7", "miner:honest_v2", 8093),
    ("5CcT4sKq4dzdAeZ33TZLLydKrGpvDvt2B276hw8YrWNTFixN", "miner:overfitter", 8094),
]


def _make_cached_finalized_getter(ttl_s: float = 6.0):
    """Fail-closed finalized block height provider for HTTP 425 preimage phase gating."""
    lock = threading.Lock()
    state = {"ts": 0.0, "block": 0}
    client = CycleTitheChainClient(network=NETWORK, netuid=NETUID, offline=False)

    def _get_block() -> int:
        now = time.monotonic()
        with lock:
            if now - state["ts"] < ttl_s and state["block"] > 0:
                return state["block"]
            try:
                blk = int(client.finalized_block())
                state["block"] = blk
                state["ts"] = now
                return blk
            except Exception:
                # Fail closed (return 0) so pending reveals remain locked (HTTP 425) if RPC drops
                return 0

    return _get_block, client


def _discover_stage_dirs(
    state_dir: Path | None = None,
    extra_stage_dirs: list[Path] | None = None,
    max_epoch_dirs: int = 16,
) -> list[Path]:
    base_dir = state_dir if state_dir is not None else default_state_dir()
    stage_dirs: list[Path] = []
    if base_dir.exists() and base_dir.is_dir():
        default_stage = base_dir / "miner_staged_reveals"
        if default_stage.exists():
            stage_dirs.append(default_stage)
        ep_candidates: list[tuple[int, str, Path]] = []
        with os.scandir(base_dir) as it:
            for entry in it:
                name = entry.name
                if not name.startswith("staged_reveals_ep") or not entry.is_dir(follow_symlinks=False):
                    continue
                suffix = name[len("staged_reveals_ep") :]
                ep_num = int(suffix) if suffix.isdigit() else -1
                ep_candidates.append((ep_num, name, Path(entry.path)))
        ep_candidates.sort(key=lambda t: (t[0], t[1]), reverse=True)
        stage_dirs.extend(p for _, _, p in ep_candidates[: max(1, int(max_epoch_dirs))])
    if extra_stage_dirs:
        stage_dirs.extend(extra_stage_dirs)
    env_stage = os.environ.get("CYCLETITHE_STAGED_REVEALS_DIR", "").strip()
    if env_stage:
        stage_dirs.append(Path(env_stage))
    return stage_dirs


def _make_cached_stage_dir_provider(state_dir: Path, ttl_s: float = 5.0):
    lock = threading.Lock()
    cache: dict[str, object] = {"ts": 0.0, "initialized": False, "dirs": []}

    def _get() -> list[Path]:
        now = time.monotonic()
        with lock:
            if bool(cache["initialized"]) and (now - float(cache["ts"])) < ttl_s:
                return list(cache["dirs"])  # type: ignore[arg-type]
            dirs = _discover_stage_dirs(state_dir=state_dir)
            cache["dirs"] = dirs
            cache["ts"] = now
            cache["initialized"] = True
            return list(dirs)

    return _get


def load_miner_reveal_stores(
    reveals_path: Path = REVEALS_PATH,
    state_dir: Path | None = None,
    extra_stage_dirs: list[Path] | None = None,
) -> dict[str, dict[str, object]]:
    """Reload BOTH archived `live_reveals.json` AND durably staged pre-post reveals (`miner_staged_reveals`,
    `staged_reveals_ep*`) so a process crash or corrupt/conflicting `live_reveals.json` NEVER strands
    or shadows an already-posted commitment. Validated staged reveals strictly take precedence over
    conflicting archive entries.
    """
    merged: dict[str, dict[str, object]] = {}
    if reveals_path.exists():
        try:
            raw_all = json.loads(reveals_path.read_text(encoding="utf-8"))
            if isinstance(raw_all, dict):
                for ch, item in raw_all.items():
                    if not isinstance(item, dict):
                        continue
                    try:
                        rev = RevealPayload(**item)
                    except Exception:
                        continue
                    if rev.commit_hash == str(ch).strip().lower():
                        merged[rev.commit_hash] = rev.model_dump()
        except Exception as exc:
            print(f"[axon-serve] warning: ignoring unreadable {reveals_path}: {exc}", file=sys.stderr, flush=True)
    stage_dirs = _discover_stage_dirs(state_dir=state_dir, extra_stage_dirs=extra_stage_dirs)
    # Validated content-addressed staged reveals ALWAYS win over conflicting archive records!
    for ch, rev in load_staged_reveals(stage_dirs).items():
        merged[rev.commit_hash] = rev.model_dump()
    return merged


def main() -> None:
    sdir = default_state_dir()
    raw_all = load_miner_reveal_stores(REVEALS_PATH, state_dir=sdir)
    get_finalized_block, chain_client = _make_cached_finalized_getter()
    get_stage_dirs = _make_cached_stage_dir_provider(sdir, ttl_s=5.0)
    servers: list[uvicorn.Server] = []
    for hk, role, port in MINER_PORTS:
        store = {ch: item for ch, item in raw_all.items() if item.get("hotkey") == hk}
        hk_bound = hk
        app = create_miner_http_app(
            reveal_store=store,
            hotkey=hk,
            role=role,
            get_current_block=get_finalized_block,
            require_phase_gate=True,
            fallback_lookup=lambda norm_hash, _hk=hk_bound, _get_dirs=get_stage_dirs: load_staged_reveal_by_hash(
                _get_dirs(), norm_hash, hotkey=_hk
            ),
        )
        srv = uvicorn.Server(uvicorn.Config(app, host=BIND_HOST, port=port, log_level="warning"))
        threading.Thread(target=srv.run, daemon=True).start()
        servers.append(srv)
        print(f"[axon-serve] {role} hk={hk[:10]}... host={BIND_HOST} port={port} commits={len(store)}", flush=True)

    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    while not stop.is_set():
        time.sleep(1.0)
    for srv in servers:
        srv.should_exit = True
    chain_client.close()
    sys.exit(0)


if __name__ == "__main__":
    main()
