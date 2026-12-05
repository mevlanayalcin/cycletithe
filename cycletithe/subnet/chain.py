"""Bittensor 11.3.8 Subtensor + Drand client with deterministic offline fallback."""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any

import httpx

from cycletithe.subnet.protocol import CommitPayload

QUICKNET_CHAIN_HASH = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"
QUICKNET_BASE_URL = f"https://api.drand.sh/{QUICKNET_CHAIN_HASH}/public"
QUICKNET_LATEST_URL = f"{QUICKNET_BASE_URL}/latest"

TASK_CHANNELS: dict[str, int] = {
    "int8_quant_dot": 0,
    "json_ndjson_scan": 1,
    "merkle_blake3_batch": 2,
    "rle_delta_codec": 3,
}


def _to_json_safe(obj: Any) -> Any:
    if obj is None or isinstance(obj, (bool, int, float, str)):
        return obj
    if isinstance(obj, bytes):
        return obj.hex()
    if isinstance(obj, (list, tuple)):
        return [_to_json_safe(x) for x in obj]
    if isinstance(obj, dict):
        return {str(k): _to_json_safe(v) for k, v in obj.items()}
    if hasattr(obj, "model_dump"):
        return _to_json_safe(obj.model_dump())
    if hasattr(obj, "__dict__"):
        return _to_json_safe(vars(obj))
    return str(obj)


def fetch_drand_beacon(
    offline: bool = False,
    epoch_hint: int = 0,
    target_round: int | None = None,
    timeout_s: float = 4.0,
) -> dict[str, Any]:
    """Fetch Drand Quicknet beacon for a pinned round (or latest). Fails closed when live."""
    if not offline:
        url = f"{QUICKNET_BASE_URL}/{int(target_round)}" if target_round is not None else QUICKNET_LATEST_URL
        try:
            resp = httpx.get(url, timeout=timeout_s)
            resp.raise_for_status()
            data = resp.json()
            return {
                "round": int(data["round"]),
                "randomness": str(data["randomness"]),
                "signature": str(data["signature"]),
                "source": "drand_quicknet_pinned" if target_round is not None else "drand_quicknet_live",
            }
        except Exception as exc:
            raise RuntimeError(f"drand_beacon_unavailable:{exc}") from exc

    sig = hashlib.sha256(f"cycletithe-drand-epoch-{epoch_hint}".encode("utf-8")).hexdigest()
    sig96 = (sig * 2)[:96]
    return {
        "round": int(target_round) if target_round is not None else (10_000_000 + int(epoch_hint)),
        "randomness": sig,
        "signature": sig96,
        "source": "offline_fallback",
    }


class CycleTitheChainClient:
    """Thin wrapper over bittensor==11.3.8 Subtensor + offline simulation ledger."""

    def __init__(self, network: str = "test", netuid: int = 1, offline: bool = False) -> None:
        self.network = network
        self.netuid = int(netuid)
        self.offline = bool(offline)
        self._subtensor: Any = None
        self._offline_block = 8_600_000
        self._offline_commitments: dict[str, dict[str, Any]] = {}
        self._offline_axons: dict[str, dict[str, Any]] = {}
        self._offline_weights_log: list[dict[str, Any]] = []

    def _sub(self) -> Any:
        if self.offline:
            return None
        if self._subtensor is None:
            import bittensor as bt

            self._subtensor = bt.Subtensor(self.network)
        return self._subtensor

    def close(self) -> None:
        if self._subtensor is not None:
            try:
                self._subtensor.close()
            except Exception:
                pass
            self._subtensor = None

    def current_block(self) -> int:
        if self.offline:
            return self._offline_block
        return int(self._sub().block)

    def advance_offline_block(self, delta: int = 1) -> int:
        self._offline_block += int(delta)
        return self._offline_block

    def subnet_status(self) -> dict[str, Any]:
        if self.offline:
            return {
                "network": f"offline:{self.network}",
                "netuid": self.netuid,
                "block": self._offline_block,
                "registration_cost": 1.0,
                "commit_reveal_enabled": True,
                "epoch_status": None,
                "source": "offline_sim",
            }
        sub = self._sub()
        block = int(sub.block)
        reg_cost = _to_json_safe(sub.read("subnet_registration_cost"))
        try:
            cr = _to_json_safe(sub.read("commit_reveal_enabled", netuid=self.netuid))
        except Exception as exc:
            cr = {"unavailable": str(exc)}
        try:
            ep = _to_json_safe(sub.read("epoch_status", netuid=self.netuid))
        except Exception as exc:
            ep = {"unavailable": str(exc)}
        return {
            "network": self.network,
            "netuid": self.netuid,
            "block": block,
            "registration_cost": reg_cost,
            "commit_reveal_enabled": cr,
            "epoch_status": ep,
            "source": "live_subtensor",
        }

    def serve_axon_endpoint(
        self,
        wallet: Any,
        ip: str,
        port: int,
        protocol: int = 4,
        version: int = 1,
    ) -> dict[str, Any]:
        hotkey = wallet.hotkey.ss58_address if wallet is not None else "offline-hk"
        if self.offline:
            rec = {
                "netuid": self.netuid,
                "hotkey": hotkey,
                "ip": ip,
                "port": int(port),
                "protocol": int(protocol),
                "version": int(version),
            }
            self._offline_axons[hotkey] = rec
            return {"success": True, "offline": True, "record": rec}
        sub = self._sub()
        res = sub.execute_tool(
            "serve_axon",
            {
                "netuid": self.netuid,
                "ip": str(ip),
                "port": int(port),
                "protocol": int(protocol),
                "version": int(version),
            },
            wallet=wallet,
        )
        return {"success": True, "offline": False, "result": _to_json_safe(res)}

    def post_commitment(
        self,
        wallet: Any,
        payload: CommitPayload,
        reveal_round: int | None = None,
        max_burn_tao: float = 0.1,
    ) -> dict[str, Any]:
        channel = TASK_CHANNELS.get(payload.task_id, 0)
        data_str = json.dumps(payload.model_dump(), sort_keys=True, separators=(",", ":"))
        if self.offline:
            key = f"{payload.hotkey}:{channel}:{payload.task_id}"
            self._offline_commitments[key] = {
                "hotkey": payload.hotkey,
                "channel": channel,
                "task_id": payload.task_id,
                "block": payload.commit_block,
                "reveal_round": reveal_round,
                "data": data_str,
            }
            return {"success": True, "offline": True, "key": key, "channel": channel}
        sub = self._sub()
        hk = wallet.hotkey.ss58_address
        args: dict[str, Any] = {
            "netuid": self.netuid,
            "mechid": 0,
            "channel": channel,
            "data": data_str,
            "max_burn_tao": float(max_burn_tao),
            "hotkey_ss58": hk,
            "encoding": "utf8",
        }
        if reveal_round is not None:
            args["reveal_round"] = int(reveal_round)
        res = sub.execute_tool("set_channel_commitment", args, wallet=wallet)
        return {"success": True, "offline": False, "channel": channel, "result": _to_json_safe(res)}

    def _parse_commitment_entry(
        self,
        entry: Any,
        chain_hotkey: str | None = None,
        hotkeys_to_uids: dict[str, int] | None = None,
    ) -> CommitPayload | None:
        if isinstance(entry, dict):
            blob = entry.get("commitment") or entry.get("data")
            entry_hk = entry.get("hotkey") or chain_hotkey
            entry_block = entry.get("block")
        else:
            blob = entry
            entry_hk = chain_hotkey
            entry_block = None
        if isinstance(blob, dict) and "data" in blob:
            blob = blob["data"]
        if not isinstance(blob, str):
            return None
        parsed = json.loads(blob)
        if not isinstance(parsed, dict):
            return None
        # Always trust chain-authenticated metadata over self-authored JSON claims
        if entry_hk:
            parsed["hotkey"] = str(entry_hk)
            if hotkeys_to_uids and entry_hk in hotkeys_to_uids:
                parsed["uid"] = int(hotkeys_to_uids[entry_hk])
        if entry_block is not None:
            parsed["commit_block"] = int(entry_block)
        return CommitPayload(**parsed)

    def read_commitments(self, hotkeys_to_uids: dict[str, int] | None = None) -> list[CommitPayload]:
        out: list[CommitPayload] = []
        seen_keys: set[tuple[str, str, str]] = set()
        if self.offline:
            for item in self._offline_commitments.values():
                try:
                    cp = self._parse_commitment_entry(
                        item,
                        chain_hotkey=str(item.get("hotkey", "")),
                        hotkeys_to_uids=hotkeys_to_uids,
                    )
                    if cp is not None:
                        out.append(cp)
                except Exception:
                    continue
            return out

        sub = self._sub()
        if hotkeys_to_uids:
            for hk in hotkeys_to_uids:
                for ch in TASK_CHANNELS.values():
                    try:
                        entry = _to_json_safe(
                            sub.read(
                                "channel_commitment",
                                netuid=self.netuid,
                                mechid=0,
                                channel=ch,
                                hotkey_ss58=hk,
                            )
                        )
                        cp = self._parse_commitment_entry(
                            entry, chain_hotkey=hk, hotkeys_to_uids=hotkeys_to_uids
                        )
                        if cp is not None:
                            k = (cp.hotkey, cp.task_id, cp.commit_hash)
                            if k not in seen_keys:
                                seen_keys.add(k)
                                out.append(cp)
                    except Exception:
                        continue

        try:
            raw_commits = _to_json_safe(sub.read("commitments", netuid=self.netuid))
            candidates = raw_commits.values() if isinstance(raw_commits, dict) else (raw_commits or [])
            for entry in candidates:
                cp = self._parse_commitment_entry(entry, hotkeys_to_uids=hotkeys_to_uids)
                if cp is not None:
                    k = (cp.hotkey, cp.task_id, cp.commit_hash)
                    if k not in seen_keys:
                        seen_keys.add(k)
                        out.append(cp)
        except Exception:
            pass
        return out

    def submit_weights(
        self,
        wallet: Any,
        uids: list[int],
        weights: list[float],
        dry_run: bool = False,
        use_commit_weights: bool = True,
    ) -> dict[str, Any]:
        if len(uids) != len(weights):
            raise ValueError("uids and weights must match in length")
        clean_w = [max(0.0, float(w)) for w in weights]
        total = sum(clean_w)
        if total > 0:
            clean_w = [round(w / total, 6) for w in clean_w]
        record = {
            "netuid": self.netuid,
            "uids": [int(u) for u in uids],
            "weights": clean_w,
            "dry_run": bool(dry_run),
            "timestamp": round(time.time(), 3),
        }
        if dry_run or self.offline:
            self._offline_weights_log.append(record)
            return {"success": True, "offline": self.offline, "dry_run": dry_run, "record": record}

        import bittensor as bt

        sub = self._sub()
        cr_enabled = False
        try:
            cr_enabled = bool(sub.read("commit_reveal_enabled", netuid=self.netuid))
        except Exception:
            cr_enabled = False

        if cr_enabled and use_commit_weights:
            res = sub.execute_tool(
                "commit_weights",
                {
                    "netuid": self.netuid,
                    "uids": record["uids"],
                    "weights": record["weights"],
                    "mechid": 0,
                    "version_key": 0,
                },
                wallet=wallet,
            )
            return {"success": True, "mode": "commit_weights", "result": _to_json_safe(res)}

        res = bt.set_weights(
            self.netuid,
            record["weights"],
            uids=record["uids"],
            wallet=wallet,
            network=self.network,
        )
        return {"success": True, "mode": "set_weights", "result": _to_json_safe(res)}
