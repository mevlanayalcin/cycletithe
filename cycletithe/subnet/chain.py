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
QUICKNET_GENESIS_TS = 1692803367
QUICKNET_PERIOD_S = 3
MAX_RAW_COMMITMENT_BYTES = 128

TASK_CHANNELS: dict[str, int] = {
    "int8_quant_dot": 0,
    "json_ndjson_scan": 1,
    "merkle_blake3_batch": 2,
    "rle_delta_codec": 3,
    "int4_kv_cache_dequant": 4,
}
CHANNEL_TASKS: dict[int, str] = {v: k for k, v in TASK_CHANNELS.items()}


def drand_round_for_timestamp(unix_ts: float) -> int:
    """Map a UNIX timestamp (seconds) deterministically to a Drand Quicknet round."""
    if unix_ts <= QUICKNET_GENESIS_TS:
        return 1
    return int((unix_ts - QUICKNET_GENESIS_TS) // QUICKNET_PERIOD_S) + 1


def encode_compact_commitment(payload: CommitPayload) -> str:
    """Encode on-chain commitment strictly within Substrate's 128-byte Raw data cap (~71B)."""
    if payload.task_id not in TASK_CHANNELS:
        raise ValueError(f"unknown_task_id:{payload.task_id}")
    ch = TASK_CHANNELS[payload.task_id]
    wire = f"ct1|{ch}|{int(payload.epoch)}|{payload.commit_hash.lower().strip()}"
    if len(wire.encode("utf-8")) > MAX_RAW_COMMITMENT_BYTES:
        raise ValueError(f"commitment_exceeds_raw_cap:{len(wire)}>{MAX_RAW_COMMITMENT_BYTES}")
    return wire


def decode_compact_commitment(
    blob: str,
    chain_hotkey: str,
    chain_uid: int = 0,
    chain_block: int = 0,
    endpoint_url: str = "",
) -> CommitPayload | None:
    """Decode compact ct1|<ch>|<epoch>|<commit_hash> wire format into CommitPayload."""
    parts = blob.strip().split("|")
    if len(parts) != 4 or parts[0] != "ct1":
        return None
    try:
        ch = int(parts[1])
        epoch = int(parts[2])
    except ValueError:
        return None
    task_id = CHANNEL_TASKS.get(ch)
    commit_hash = parts[3].strip().lower()
    if task_id is None or len(commit_hash) != 64:
        return None
    return CommitPayload(
        hotkey=str(chain_hotkey),
        uid=int(chain_uid),
        task_id=task_id,
        commit_hash=commit_hash,
        commit_block=int(chain_block),
        epoch=epoch,
        endpoint_url=endpoint_url,
    )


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

    def block_timestamp_s(self, block_number: int) -> float | None:
        """Query immutable on-chain Timestamp.Now (UTC seconds) at block_number for pinned Drand."""
        if self.offline:
            return float(QUICKNET_GENESIS_TS + (int(block_number) * 12))
        sub = self._sub()
        try:
            async def _fetch_ts() -> float | None:
                s = sub._client._substrate
                bh = await s.block_hash(int(block_number))
                if not bh:
                    return None
                raw_ms = await s.query("Timestamp", "Now", [], block_hash=bh)
                return float(int(str(raw_ms))) / 1000.0

            return sub._call(_fetch_ts())
        except Exception:
            return None

    def pin_drand_round_for_block(self, target_block: int, safety_lag_rounds: int = 2) -> int:
        """Deterministically derive the Drand Quicknet round for an epoch boundary block."""
        if self.offline:
            return 10_000_000 + int(target_block)
        ts = self.block_timestamp_s(target_block)
        if ts is None:
            cur_blk = self.current_block()
            ts = time.time() - max(0, cur_blk - int(target_block)) * 12.0
        return max(1, drand_round_for_timestamp(ts) - int(safety_lag_rounds))

    def read_metagraph(self) -> dict[str, Any]:
        """Fetch active UIDs, hotkey map, and on-chain Axon HTTP endpoints for self.netuid."""
        if self.offline:
            uid_to_hk: dict[int, str] = {}
            axon_endpoints: dict[str, str] = {}
            for hk, rec in self._offline_axons.items():
                ip = str(rec.get("ip", "")).strip()
                port = int(rec.get("port", 0))
                if ip and ip != "0.0.0.0" and port > 0:
                    axon_endpoints[hk] = f"http://{ip}:{port}"
            for item in self._offline_commitments.values():
                u = item.get("uid")
                hk = item.get("hotkey")
                if u is not None and hk:
                    uid_to_hk[int(u)] = str(hk)
                ep = item.get("endpoint_url")
                if hk and ep and hk not in axon_endpoints:
                    axon_endpoints[str(hk)] = str(ep)
            active_uids = sorted(set(uid_to_hk.keys()) | {0})
            return {
                "active_uids": active_uids,
                "active_hotkeys": uid_to_hk,
                "axon_endpoints": axon_endpoints,
                "neurons": [],
            }

        import ipaddress

        sub = self._sub()
        neurons = sub.read("neurons", netuid=self.netuid, lite=False)
        active_uids: list[int] = []
        active_hotkeys: dict[int, str] = {}
        axon_endpoints: dict[str, str] = {}
        neuron_rows: list[dict[str, Any]] = []
        for n in neurons:
            uid = int(n.uid)
            hk = str(n.hotkey)
            active_uids.append(uid)
            active_hotkeys[uid] = hk
            raw_dict = getattr(n, "raw", None)
            if not isinstance(raw_dict, dict):
                raw_dict = {}
            axon = (
                getattr(n, "axon", None)
                or getattr(n, "axon_info", None)
                or raw_dict.get("axon_info")
                or raw_dict.get("axon")
            )
            axon_ip = ""
            axon_port = 0
            if axon is not None:
                raw_ip = getattr(axon, "ip", None)
                if raw_ip is None and isinstance(axon, dict):
                    raw_ip = axon.get("ip")
                raw_port = getattr(axon, "port", 0)
                if not raw_port and isinstance(axon, dict):
                    raw_port = axon.get("port", 0)
                axon_port = int(raw_port or 0)
                if isinstance(raw_ip, int) and raw_ip > 0:
                    axon_ip = str(ipaddress.ip_address(raw_ip))
                elif isinstance(raw_ip, str) and raw_ip and raw_ip != "0.0.0.0":
                    axon_ip = raw_ip.strip()
                if axon_ip and axon_port > 0:
                    axon_endpoints[hk] = f"http://{axon_ip}:{axon_port}"
            neuron_rows.append(
                {
                    "uid": uid,
                    "hotkey": hk,
                    "coldkey": str(getattr(n, "coldkey", "")),
                    "validator_permit": bool(getattr(n, "validator_permit", False)),
                    "total_stake": str(getattr(n, "total_stake", "")),
                    "emission": int(raw_dict.get("emission", 0) or 0),
                    "incentive": int(raw_dict.get("incentive", 0) or 0),
                    "dividends": int(raw_dict.get("dividends", 0) or 0),
                    "last_update": int(getattr(n, "last_update", 0)),
                    "axon_endpoint": axon_endpoints.get(hk, ""),
                }
            )
        return {
            "active_uids": sorted(active_uids),
            "active_hotkeys": active_hotkeys,
            "axon_endpoints": axon_endpoints,
            "neurons": neuron_rows,
        }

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
            policy=None,
        )
        ok = bool(getattr(res, "success", False))
        return {
            "success": ok,
            "offline": False,
            "extrinsic_id": getattr(res, "extrinsic_id", None),
            "block_hash": getattr(res, "block_hash", None),
            "error": str(res.error) if getattr(res, "error", None) else None,
            "result": _to_json_safe(res),
        }

    def post_commitment(
        self,
        wallet: Any,
        payload: CommitPayload,
        reveal_round: int | None = None,
        max_burn_tao: float = 0.1,
    ) -> dict[str, Any]:
        channel = TASK_CHANNELS.get(payload.task_id, 0)
        wire_str = encode_compact_commitment(payload)
        if self.offline:
            key = f"{payload.hotkey}:{channel}:{payload.task_id}"
            self._offline_commitments[key] = {
                "uid": int(payload.uid),
                "hotkey": payload.hotkey,
                "channel": channel,
                "task_id": payload.task_id,
                "block": payload.commit_block,
                "reveal_round": reveal_round,
                "endpoint_url": payload.endpoint_url,
                "data": wire_str,
            }
            return {
                "success": True,
                "offline": True,
                "key": key,
                "channel": channel,
                "wire_bytes": len(wire_str.encode("utf-8")),
            }
        sub = self._sub()
        hk = wallet.hotkey.ss58_address
        args: dict[str, Any] = {
            "netuid": self.netuid,
            "mechid": 0,
            "channel": channel,
            "data": wire_str,
            "max_burn_tao": float(max_burn_tao),
            "hotkey_ss58": hk,
            "encoding": "utf8",
        }
        if reveal_round is not None:
            args["reveal_round"] = int(reveal_round)
        res = sub.execute_tool("set_channel_commitment", args, wallet=wallet, policy=None)
        ok = bool(getattr(res, "success", False))
        return {
            "success": ok,
            "offline": False,
            "channel": channel,
            "wire_bytes": len(wire_str.encode("utf-8")),
            "extrinsic_id": getattr(res, "extrinsic_id", None),
            "block_hash": getattr(res, "block_hash", None),
            "error": str(res.error) if getattr(res, "error", None) else None,
            "result": _to_json_safe(res),
        }

    def _parse_commitment_entry(
        self,
        entry: Any,
        chain_hotkey: str | None = None,
        hotkeys_to_uids: dict[str, int] | None = None,
        axon_endpoints: dict[str, str] | None = None,
    ) -> CommitPayload | None:
        entry_endpoint = ""
        entry_uid = 0
        if isinstance(entry, dict):
            blob = entry.get("commitment") or entry.get("data")
            entry_hk = entry.get("hotkey") or chain_hotkey
            entry_block = entry.get("block")
            entry_endpoint = str(entry.get("endpoint_url") or "")
            if entry.get("uid") is not None:
                entry_uid = int(entry["uid"])
        else:
            blob = entry
            entry_hk = chain_hotkey
            entry_block = None
        if isinstance(blob, dict) and "data" in blob:
            blob = blob["data"]
        if not isinstance(blob, str):
            return None

        resolved_hk = str(entry_hk or "")
        resolved_uid = (
            int(hotkeys_to_uids[resolved_hk])
            if (hotkeys_to_uids and resolved_hk in hotkeys_to_uids)
            else entry_uid
        )
        resolved_ep = entry_endpoint or ((axon_endpoints or {}).get(resolved_hk, ""))

        if blob.startswith("ct1|"):
            if not resolved_hk:
                return None
            return decode_compact_commitment(
                blob,
                chain_hotkey=resolved_hk,
                chain_uid=resolved_uid,
                chain_block=int(entry_block) if entry_block is not None else 0,
                endpoint_url=resolved_ep,
            )

        parsed = json.loads(blob)
        if not isinstance(parsed, dict):
            return None
        # Always trust chain-authenticated metadata over self-authored JSON claims
        if resolved_hk:
            parsed["hotkey"] = resolved_hk
            if hotkeys_to_uids and resolved_hk in hotkeys_to_uids:
                parsed["uid"] = int(hotkeys_to_uids[resolved_hk])
        if entry_block is not None:
            parsed["commit_block"] = int(entry_block)
        if not parsed.get("endpoint_url") and resolved_ep:
            parsed["endpoint_url"] = resolved_ep
        return CommitPayload(**parsed)

    def read_commitments(
        self,
        hotkeys_to_uids: dict[str, int] | None = None,
        axon_endpoints: dict[str, str] | None = None,
    ) -> list[CommitPayload]:
        out: list[CommitPayload] = []
        seen_keys: set[tuple[str, str, str]] = set()
        if self.offline:
            for item in self._offline_commitments.values():
                try:
                    cp = self._parse_commitment_entry(
                        item,
                        chain_hotkey=str(item.get("hotkey", "")),
                        hotkeys_to_uids=hotkeys_to_uids,
                        axon_endpoints=axon_endpoints,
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
                            entry,
                            chain_hotkey=hk,
                            hotkeys_to_uids=hotkeys_to_uids,
                            axon_endpoints=axon_endpoints,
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
                cp = self._parse_commitment_entry(
                    entry,
                    hotkeys_to_uids=hotkeys_to_uids,
                    axon_endpoints=axon_endpoints,
                )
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

        sub = self._sub()
        # bittensor==11.3.8 set_weights auto-selects Drand timelock commit-reveal
        # when commit_reveal_weights_enabled=True, or plaintext when disabled.
        res = sub.execute_tool(
            "set_weights",
            {
                "netuid": self.netuid,
                "uids": record["uids"],
                "weights": record["weights"],
                "mechid": 0,
                "version_key": 0,
            },
            wallet=wallet,
            policy=None,
        )
        ok = bool(getattr(res, "success", False))
        res_data = getattr(res, "data", None) or {}
        return {
            "success": ok,
            "mode": "timelocked_set_weights" if res_data.get("reveal_round") else "set_weights",
            "extrinsic_id": getattr(res, "extrinsic_id", None),
            "block_hash": getattr(res, "block_hash", None),
            "reveal_round": res_data.get("reveal_round"),
            "error": str(res.error) if getattr(res, "error", None) else None,
            "result": _to_json_safe(res),
        }
