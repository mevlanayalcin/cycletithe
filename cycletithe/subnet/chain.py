"""Bittensor 11.3.8 Subtensor + Drand client with deterministic offline fallback."""

from __future__ import annotations

import hashlib
import json
import math
import time
from typing import Any

import httpx

from cycletithe.scoring import canonical_simplex_weights, encode_u16_weights, verify_u16_wire_parity
from cycletithe.subnet.protocol import CommitPayload

QUICKNET_CHAIN_HASH = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"
QUICKNET_RELAYS: tuple[str, ...] = (
    f"https://api.drand.sh/{QUICKNET_CHAIN_HASH}/public",
    f"https://api2.drand.sh/{QUICKNET_CHAIN_HASH}/public",
    f"https://api3.drand.sh/{QUICKNET_CHAIN_HASH}/public",
)
QUICKNET_BASE_URL = QUICKNET_RELAYS[0]
QUICKNET_LATEST_URL = f"{QUICKNET_BASE_URL}/latest"
QUICKNET_GENESIS_TS = 1692803367
QUICKNET_PERIOD_S = 3
MIN_POST_DEADLINE_LEAD_ROUNDS = 10  # >= 30s strictly AFTER commit deadline block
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


def drand_round_timestamp_s(round_number: int) -> int:
    """Return scheduled Quicknet publication UNIX timestamp (seconds) for round_number."""
    return QUICKNET_GENESIS_TS + max(0, int(round_number) - 1) * QUICKNET_PERIOD_S


def epoch_schedule_window(
    epoch: int,
    genesis_block: int = 8_596_581,
    tempo: int = 360,
) -> tuple[int, int]:
    """Deterministically derive (start_block, deadline_block) from chain schedule."""
    if epoch < 1:
        raise ValueError("epoch must be >= 1")
    start_blk = int(genesis_block) + (int(epoch) - 1) * int(tempo)
    deadline_blk = start_blk + int(tempo) - 1
    return start_blk, deadline_blk


def epoch_for_block(
    block_number: int,
    genesis_block: int = 8_596_581,
    tempo: int = 360,
) -> int:
    """Map chain block height deterministically to scheduled subnet epoch number."""
    if int(block_number) < int(genesis_block):
        return 1
    return ((int(block_number) - int(genesis_block)) // int(tempo)) + 1


def verify_drand_beacon(
    beacon: dict[str, Any],
    *,
    expected_round: int | None = None,
    verify_bls: bool = True,
) -> dict[str, Any]:
    """Cryptographically verify Quicknet round equality, SHA-256 randomness, and BLS12-381 signature."""
    rnd = int(beacon["round"])
    if rnd <= 0:
        raise ValueError(f"invalid_drand_round:{rnd}")
    if expected_round is not None and rnd != int(expected_round):
        raise ValueError(f"drand_round_mismatch:{rnd}!={expected_round}")
    sig_hex = str(beacon["signature"]).removeprefix("0x").strip().lower()
    rand_hex = str(beacon["randomness"]).removeprefix("0x").strip().lower()
    try:
        sig_bytes = bytes.fromhex(sig_hex)
    except ValueError as exc:
        raise ValueError("malformed_drand_signature_hex") from exc
    if len(sig_bytes) != 48:
        raise ValueError(f"invalid_quicknet_signature_len:{len(sig_bytes)}")
    expected_rand = hashlib.sha256(sig_bytes).hexdigest()
    if expected_rand != rand_hex:
        raise ValueError("drand_randomness_hash_mismatch")

    bls_verified = False
    if verify_bls:
        import bittensor_drand

        probe = b"cycletithe-quicknet-bls-verify-v1"
        ct, ct_rnd = bittensor_drand.encrypt_at_round(probe, rnd)
        if int(ct_rnd) != rnd:
            raise ValueError(f"drand_bls_round_binding_failed:{ct_rnd}!={rnd}")
        try:
            pt = bittensor_drand.decrypt_with_signature(ct, sig_hex)
        except Exception as exc:
            raise ValueError(f"drand_bls_signature_invalid:{exc}") from exc
        if pt != probe:
            raise ValueError("drand_bls_signature_mismatch")
        bls_verified = True

    return {
        "round": rnd,
        "randomness": rand_hex,
        "signature": sig_hex,
        "source": str(beacon.get("source", "drand_quicknet_verified")),
        "bls_verified": bls_verified,
        "published_at_s": drand_round_timestamp_s(rnd),
    }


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
    if (
        task_id is None
        or epoch < 0
        or len(commit_hash) != 64
        or any(c not in "0123456789abcdef" for c in commit_hash)
    ):
        return None
    try:
        return CommitPayload(
            hotkey=str(chain_hotkey),
            uid=int(chain_uid),
            task_id=task_id,
            commit_hash=commit_hash,
            commit_block=max(0, int(chain_block)),
            epoch=epoch,
            endpoint_url=endpoint_url,
        )
    except ValueError:
        return None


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
    *,
    allow_latest: bool = False,
    wait_until_available: bool = False,
    max_wait_s: float = 90.0,
) -> dict[str, Any]:
    """Fetch and cryptographically verify a Quicknet beacon for a pinned post-commit round.

    In live mode, fails closed if target_round is omitted (unless allow_latest=True),
    if all relays fail, or if Quicknet BLS12-381 signature verification fails.
    """
    if not offline:
        if target_round is None and not allow_latest:
            raise RuntimeError("live_drand_requires_pinned_target_round")
        deadline_t = time.monotonic() + (max_wait_s if wait_until_available else 0.0)
        last_err: Exception | None = None
        while True:
            for base_url in QUICKNET_RELAYS:
                url = f"{base_url}/{int(target_round)}" if target_round is not None else f"{base_url}/latest"
                try:
                    with httpx.Client(trust_env=False, follow_redirects=False, timeout=timeout_s) as client:
                        resp = client.get(url)
                        resp.raise_for_status()
                        data = resp.json()
                    verified = verify_drand_beacon(
                        {
                            "round": int(data["round"]),
                            "randomness": str(data["randomness"]),
                            "signature": str(data["signature"]),
                            "source": "drand_quicknet_pinned_bls" if target_round is not None else "drand_quicknet_live_bls",
                        },
                        expected_round=int(target_round) if target_round is not None else None,
                        verify_bls=True,
                    )
                    return verified
                except Exception as exc:
                    last_err = exc
                    continue
            if not wait_until_available or time.monotonic() >= deadline_t:
                break
            time.sleep(2.0)
        raise RuntimeError(f"drand_beacon_unavailable:{last_err}") from last_err

    sig = hashlib.sha256(f"cycletithe-drand-epoch-{epoch_hint}".encode("utf-8")).hexdigest()
    sig96 = (sig * 2)[:96]
    rnd = int(target_round) if target_round is not None else (10_000_000 + int(epoch_hint))
    return {
        "round": rnd,
        "randomness": hashlib.sha256(bytes.fromhex(sig96)).hexdigest(),
        "signature": sig96,
        "source": "offline_fallback",
        "bls_verified": False,
        "published_at_s": drand_round_timestamp_s(rnd),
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

    def finalized_block(self) -> int:
        """Query the latest finalized Substrate block number (offline returns current_block)."""
        if self.offline:
            return self._offline_block
        sub = self._sub()
        return int(sub._call(sub._client.finalized_block()))

    def block_hash(self, block_number: int) -> str | None:
        """Resolve canonical 0x-prefixed Substrate block hash for block_number."""
        if self.offline:
            return "0x" + hashlib.sha256(f"offline-block-{int(block_number)}".encode("utf-8")).hexdigest()
        sub = self._sub()
        try:
            async def _fetch_bh() -> str | None:
                bh = await sub._client._substrate.block_hash(int(block_number))
                return str(bh) if bh else None

            return sub._call(_fetch_bh())
        except Exception:
            return None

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

    def pin_drand_round_for_block(
        self,
        target_block: int,
        safety_lead_rounds: int = MIN_POST_DEADLINE_LEAD_ROUNDS,
    ) -> int:
        """Deterministically derive the first Quicknet round strictly >= 30s AFTER target_block.

        Uses `math.ceil` on `(ts_deadline + lead_s - genesis) / 3` so the scheduled publication
        timestamp `drand_round_timestamp_s(rnd)` is mathematically guaranteed `>= ts + 30.0s`.
        Fails closed in live mode if on-chain Timestamp.Now cannot be queried (no wall-clock fallback).
        """
        lead = max(MIN_POST_DEADLINE_LEAD_ROUNDS, int(safety_lead_rounds))
        min_lead_s = float(lead * QUICKNET_PERIOD_S)
        if self.offline:
            ts = float(QUICKNET_GENESIS_TS + (int(target_block) * 12))
        else:
            ts_opt = self.block_timestamp_s(target_block)
            if ts_opt is None:
                raise RuntimeError(f"block_timestamp_unavailable:{target_block}")
            ts = float(ts_opt)
        min_pub_ts = ts + min_lead_s
        if min_pub_ts <= QUICKNET_GENESIS_TS:
            return 1 + lead
        return int(math.ceil((min_pub_ts - QUICKNET_GENESIS_TS) / float(QUICKNET_PERIOD_S))) + 1

    def read_metagraph(self, at_block: int | None = None) -> dict[str, Any]:
        """Fetch registered UIDs, hotkey map, activity flags, and on-chain Axon endpoints."""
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
            registered_uids = sorted(set(uid_to_hk.keys()) | {0})
            return {
                "observed_block": int(at_block if at_block is not None else self._offline_block),
                "registered_uids": registered_uids,
                "active_uids": registered_uids,
                "active_hotkeys": uid_to_hk,
                "axon_endpoints": axon_endpoints,
                "neurons": [],
            }

        import ipaddress

        sub = self._sub()
        obs_block = int(at_block) if at_block is not None else int(getattr(sub, "block", 0))
        if at_block is not None:
            if not hasattr(sub, "at"):
                raise RuntimeError("subtensor_missing_historical_snapshot_api")
            reader = sub.at(int(at_block))
        else:
            reader = sub
        neurons = reader.read("neurons", netuid=self.netuid, lite=False)
        obs_block_hash = self.block_hash(obs_block) if (at_block is not None and hasattr(sub, "_call")) else None
        registered_uids: list[int] = []
        active_hotkeys: dict[int, str] = {}
        axon_endpoints: dict[str, str] = {}
        neuron_rows: list[dict[str, Any]] = []
        for n in neurons:
            uid = int(n.uid)
            hk = str(n.hotkey)
            registered_uids.append(uid)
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
                    try:
                        ip_obj = ipaddress.ip_address(raw_ip)
                        axon_ip = f"[{ip_obj}]" if ip_obj.version == 6 else str(ip_obj)
                    except ValueError:
                        axon_ip = ""
                elif isinstance(raw_ip, str) and raw_ip and raw_ip != "0.0.0.0":
                    try:
                        ip_obj = ipaddress.ip_address(raw_ip.strip().strip("[]"))
                        axon_ip = f"[{ip_obj}]" if ip_obj.version == 6 else str(ip_obj)
                    except ValueError:
                        axon_ip = ""
                if axon_ip and 1 <= axon_port <= 65535:
                    axon_endpoints[hk] = f"http://{axon_ip}:{axon_port}"
            chain_active = bool(raw_dict.get("active", getattr(n, "active", False)))
            neuron_rows.append(
                {
                    "uid": uid,
                    "hotkey": hk,
                    "coldkey": str(getattr(n, "coldkey", "")),
                    "validator_permit": bool(getattr(n, "validator_permit", False)),
                    "chain_active": chain_active,
                    "total_stake": str(getattr(n, "total_stake", "")),
                    "emission": int(raw_dict.get("emission", 0) or 0),
                    "incentive": int(raw_dict.get("incentive", 0) or 0),
                    "dividends": int(raw_dict.get("dividends", 0) or 0),
                    "last_update": int(getattr(n, "last_update", 0)),
                    "axon_endpoint": axon_endpoints.get(hk, ""),
                }
            )
        return {
            "observed_block": obs_block,
            "observed_block_hash": obs_block_hash,
            "registered_uids": sorted(registered_uids),
            "active_uids": sorted(registered_uids),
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
        *,
        chain_hotkey: str,
        expected_channel: int | None = None,
        hotkeys_to_uids: dict[str, int] | None = None,
        axon_endpoints: dict[str, str] | None = None,
    ) -> CommitPayload | None:
        """Strictly parse authenticated compact `ct1|<ch>|<epoch>|<64hex>` channel entries.

        Rejects self-authored legacy JSON blobs, verifies chain_hotkey membership, and
        verifies decoded task matches the queried storage channel.
        """
        if entry is None or not chain_hotkey:
            return None
        entry_endpoint = ""
        entry_uid: int | None = None
        if isinstance(entry, dict):
            blob = entry.get("commitment") or entry.get("data")
            entry_block = entry.get("block")
            if self.offline:
                entry_endpoint = str(entry.get("endpoint_url") or "")
                if entry.get("uid") is not None:
                    entry_uid = int(entry["uid"])
        else:
            blob = entry
            entry_block = None
        if isinstance(blob, dict) and "data" in blob:
            blob = blob["data"]
        if not isinstance(blob, str) or not blob.strip().startswith("ct1|"):
            return None
        if entry_block is None and not self.offline:
            return None

        if hotkeys_to_uids is not None:
            if chain_hotkey not in hotkeys_to_uids:
                return None
            resolved_uid = int(hotkeys_to_uids[chain_hotkey])
        elif entry_uid is not None:
            resolved_uid = entry_uid
        else:
            return None

        resolved_ep = (axon_endpoints or {}).get(chain_hotkey, "") or (entry_endpoint if self.offline else "")
        cp = decode_compact_commitment(
            blob,
            chain_hotkey=chain_hotkey,
            chain_uid=resolved_uid,
            chain_block=int(entry_block) if entry_block is not None else 0,
            endpoint_url=resolved_ep,
        )
        if cp is None:
            return None
        if expected_channel is not None and TASK_CHANNELS.get(cp.task_id) != int(expected_channel):
            return None
        return cp

    def read_commitments(
        self,
        hotkeys_to_uids: dict[str, int] | None = None,
        axon_endpoints: dict[str, str] | None = None,
        *,
        at_block: int | None = None,
    ) -> list[CommitPayload]:
        """Read authenticated per-channel commitments; fails closed on live RPC errors."""
        out: list[CommitPayload] = []
        seen_slots: set[tuple[str, str, int]] = set()
        if self.offline:
            for item in self._offline_commitments.values():
                hk = str(item.get("hotkey", ""))
                ch = item.get("channel")
                cp = self._parse_commitment_entry(
                    item,
                    chain_hotkey=hk,
                    expected_channel=int(ch) if ch is not None else None,
                    hotkeys_to_uids=hotkeys_to_uids,
                    axon_endpoints=axon_endpoints,
                )
                if cp is not None:
                    if at_block is not None and cp.commit_block > int(at_block):
                        continue
                    slot = (cp.hotkey, cp.task_id, cp.epoch)
                    if slot not in seen_slots:
                        seen_slots.add(slot)
                        out.append(cp)
            return out

        if not hotkeys_to_uids:
            raise RuntimeError("live_read_commitments_requires_metagraph_hotkeys")
        sub = self._sub()
        if at_block is not None:
            if not hasattr(sub, "at"):
                raise RuntimeError("subtensor_missing_historical_snapshot_api")
            reader = sub.at(int(at_block))
        else:
            reader = sub
        for hk in sorted(hotkeys_to_uids.keys()):
            for ch in sorted(TASK_CHANNELS.values()):
                try:
                    raw = reader.read(
                        "channel_commitment",
                        netuid=self.netuid,
                        mechid=0,
                        channel=ch,
                        hotkey_ss58=hk,
                    )
                except Exception as exc:
                    raise RuntimeError(f"channel_commitment_rpc_error:hk={hk[:10]}:ch={ch}:{exc}") from exc
                if raw is None:
                    continue
                entry = _to_json_safe(raw)
                cp = self._parse_commitment_entry(
                    entry,
                    chain_hotkey=hk,
                    expected_channel=ch,
                    hotkeys_to_uids=hotkeys_to_uids,
                    axon_endpoints=axon_endpoints,
                )
                if cp is not None:
                    if at_block is not None and cp.commit_block > int(at_block):
                        continue
                    slot = (cp.hotkey, cp.task_id, cp.epoch)
                    if slot not in seen_slots:
                        seen_slots.add(slot)
                        out.append(cp)
        return out

    def submit_weights(
        self,
        wallet: Any,
        uids: list[int],
        weights: list[float],
        dry_run: bool = False,
        use_commit_weights: bool = True,
        version_key: int = 0,
    ) -> dict[str, Any]:
        if len(uids) != len(weights):
            raise ValueError("uids and weights must match in length")
        if not dry_run and not self.offline:
            # Validate raw UID/weight types BEFORE any int()/float() coercion!
            raw_map: dict[int, float] = {}
            for raw_u, raw_w in zip(uids, weights):
                if isinstance(raw_u, bool) or not isinstance(raw_u, int) or not (0 <= raw_u <= 65535):
                    raise ValueError(f"invalid_uid_value:{raw_u!r}")
                if raw_u in raw_map:
                    raise ValueError(f"duplicate_uid_value:{raw_u}")
                if isinstance(raw_w, bool) or not isinstance(raw_w, (int, float)):
                    raise ValueError(f"invalid_weight_type:uid={raw_u}:val={raw_w!r}")
                raw_map[raw_u] = float(raw_w)
            sorted_uids = sorted(raw_map.keys())
            u16_uids, u16_vals = verify_u16_wire_parity(
                raw_map, sorted_uids, require_sealed=False, require_sdk_check=True
            )
            clean_w = [raw_map[u] for u in sorted_uids]
        else:
            sorted_pairs = sorted(zip([int(u) for u in uids], [float(w) for w in weights]), key=lambda x: x[0])
            sorted_uids = [u for u, _ in sorted_pairs]
            clamped = {u: max(0.0, w) for u, w in sorted_pairs}
            canon_map = canonical_simplex_weights(clamped, sorted_uids, scale=1_000_000)
            u16_uids, u16_vals = encode_u16_weights(canon_map, sorted_uids)
            clean_w = [canon_map[u] for u in sorted_uids]
        record = {
            "netuid": self.netuid,
            "uids": sorted_uids,
            "weights": clean_w,
            "u16_uids": u16_uids,
            "u16_weights": u16_vals,
            "version_key": int(version_key),
            "dry_run": bool(dry_run),
            "timestamp": round(time.time(), 3),
        }
        if dry_run or self.offline:
            self._offline_weights_log.append(record)
            return {
                "outcome": "dry_run" if dry_run else "submitted",
                "success": True,
                "offline": self.offline,
                "dry_run": dry_run,
                "record": record,
            }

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
                "version_key": int(version_key),
            },
            wallet=wallet,
            policy=None,
        )
        # Preserve strict three-way outcome: only explicit boolean True/False may resolve
        # `pending` into `submitted` or `failed`; missing/None/non-bool stays `ambiguous`.
        raw_success = getattr(res, "success", None) if res is not None else None
        if raw_success is True:
            outcome = "submitted"
            ok: bool | None = True
        elif raw_success is False:
            outcome = "failed"
            ok = False
        else:
            outcome = "ambiguous"
            ok = None
        res_data = getattr(res, "data", None) or {}
        if not isinstance(res_data, dict):
            res_data = {}
        return {
            "outcome": outcome,
            "success": ok,
            "mode": "timelocked_set_weights" if res_data.get("reveal_round") else "set_weights",
            "extrinsic_id": getattr(res, "extrinsic_id", None) if res is not None else None,
            "block_hash": getattr(res, "block_hash", None) if res is not None else None,
            "reveal_round": res_data.get("reveal_round"),
            "u16_uids": u16_uids,
            "u16_weights": u16_vals,
            "error": str(res.error) if (res is not None and getattr(res, "error", None)) else None,
            "result": _to_json_safe(res),
        }
