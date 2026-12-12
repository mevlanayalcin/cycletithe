"""CycleTithe Validator: Drand-seeded WASM evaluation, sealed SQLite ledger, and weights."""

from __future__ import annotations

import argparse
import asyncio
import concurrent.futures
import contextlib
import copy
import fcntl
import hashlib
import importlib.metadata
import ipaddress
import json
import math
import os
import sqlite3
import time
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

import httpx

from cycletithe.meter import DeterministicWasmMeter, GuestFailure, MeterInfraError, verify_reference_startup
from cycletithe.sandbox import SandboxBuildError, SandboxInfraError, SandboxSecurityError, compile_kernel_to_wasm
from cycletithe.scoring import (
    FrontierAdvance,
    MinerEvalResult,
    canonical_simplex_weights,
    compute_log_gain,
    compute_validator_digest,
    derive_epoch_seed,
    encode_u16_weights,
    fingerprint_artifact,
    parse_and_verify_manifest_weights,
    score_epoch_deltas,
    update_ledger_and_weights,
    verify_commit_hash,
    verify_u16_wire_parity,
)
from cycletithe.subnet.chain import (
    TASK_CHANNELS,
    CycleTitheChainClient,
    epoch_for_block,
    epoch_schedule_window,
    fetch_drand_beacon,
    verify_drand_beacon,
)
from cycletithe.subnet.protocol import (
    MAX_KERNEL_UTF8_BYTES,
    MAX_REVEAL_HTTP_BYTES,
    CommitPayload,
    RevealPayload,
)
from cycletithe.subnet.window import list_committed_epoch_windows, resolve_live_committed_window
from cycletithe.tasks import CONTRACTS_PATH, TaskSpec, load_tasks

SCHEMA_VERSION = "3"
MAX_CHAMPION_ARCHIVE_SIZE = 8
REVEAL_GRACE_BLOCKS = 2
MAX_PREPARED_TRANSITIONS = 8
COMPILE_BOMB_STRIKE_LIMIT = 2
VALID_SUBMISSION_STATUSES: frozenset[str] = frozenset(
    {"ready", "pending", "submitted", "failed", "dry_run", "stale_uid_ownership"}
)
TERMINAL_SUBMISSION_STATUSES: frozenset[str] = frozenset({"submitted", "stale_uid_ownership"})
STATE_BEARING_TABLES: tuple[str, ...] = (
    "epochs",
    "advances",
    "evaluations",
    "seen_commits",
    "hotkey_cooldowns",
    "cooldowns",
    "champions",
    "champion_archive",
    "paid_binaries",
    "weights_history",
    "joint_decisions",
)
_SQLITE_INT64_MAX = (1 << 63) - 1


def _is_valid_utf8_text(val: Any) -> bool:
    """Return True iff `val` is a `str` encodable as strict UTF-8 (rejecting lone UTF-16 surrogates
    that `json.loads` decodes but Python's SQLite adapter rejects with `UnicodeEncodeError`).
    """
    if not isinstance(val, str):
        return False
    try:
        val.encode("utf-8", errors="strict")
        return True
    except UnicodeEncodeError:
        return False


class RevealPhaseEarlyError(RuntimeError):
    """Raised when a miner axon returns HTTP 425 Too Early inside the bounded reveal grace window."""


def _hash_manifest_body(body: dict[str, Any]) -> str:
    """Canonical SHA-256 hash over the immutable epoch transition manifest body."""
    return hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _fsync_dir(dir_path: Path) -> None:
    """Fsync parent directory after atomic os.replace; propagate real durability errors."""
    dir_fd = os.open(str(dir_path), os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _atomic_write_json(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".{os.getpid()}.tmp")
    payload = json.dumps(record, sort_keys=True, indent=2).encode("utf-8")
    with open(tmp, "wb") as f:
        f.write(payload)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)
    _fsync_dir(path.parent)


def write_paired_decision(
    decision_path: Path,
    *,
    peer_dbs: list[Path],
    epoch: int,
    epoch_manifest_digest: str,
    commit_start_block: int,
    deadline_block: int,
) -> dict[str, Any]:
    """Atomically persist a durable joint peer-consensus decision AFTER both peers are staged `ready`."""
    record = {
        "peer_dbs": sorted(str(Path(p).resolve()) for p in peer_dbs),
        "epoch": int(epoch),
        "epoch_manifest_digest": str(epoch_manifest_digest),
        "commit_start_block": int(commit_start_block),
        "deadline_block": int(deadline_block),
    }
    peers = record["peer_dbs"]
    if len(set(peers)) != len(peers) or len(peers) < 2:
        raise ValueError("invalid_paired_decision_roster")
    payload = json.dumps(record, sort_keys=True)
    # Hold both write locks throughout verification and publication. A JSON
    # decision may be copied or recreated, but can never grant submission rights.
    with contextlib.closing(sqlite3.connect(peers[0], isolation_level=None)) as conn:
        aliases = ["main"]
        for idx, peer in enumerate(peers[1:], 1):
            alias = f"peer_{idx}"
            conn.execute(f"ATTACH DATABASE ? AS {alias}", (peer,))
            aliases.append(alias)
        for alias in aliases:
            if conn.execute(f"PRAGMA {alias}.journal_mode").fetchone()[0] not in ("delete", "truncate", "persist"):
                raise RuntimeError("paired_decision_requires_rollback_journal")
            conn.execute(f"PRAGMA {alias}.synchronous = FULL")
        conn.execute("BEGIN IMMEDIATE")
        for alias in aliases:
            row = conn.execute(
                f"SELECT submission_status, receipt_json, paired_roster_json FROM {alias}.epochs WHERE epoch=?",
                (epoch,),
            ).fetchone()
            if not row or row[0] not in ("ready", "failed", "submitted", "stale_uid_ownership"):
                raise RuntimeError("paired_decision_peer_not_staged")
            policy_row = conn.execute(f"SELECT value FROM {alias}.meta WHERE key='paired_policy_json'").fetchone()
            if not policy_row:
                raise RuntimeError("paired_decision_missing_policy")
            policy = json.loads(policy_row[0])
            if sorted(policy["peer_dbs"]) != peers or policy["decision_dir"] != str(decision_path.resolve().parent):
                raise RuntimeError("paired_decision_policy_mismatch")
            receipt = json.loads(row[1])
            # Standalone seals acquired before pairing inherit the bound DB policy.
            roster = json.loads(row[2]) if row[2] else {
                "peer_dbs": peers,
                "decision_path": str(Path(policy["decision_dir"]) / f"paired_decision_ep{epoch}.json"),
            }
            body = receipt["manifest_body"]
            if (sorted(roster["peer_dbs"]) != peers or roster["decision_path"] != str(decision_path.resolve())
                    or receipt["epoch_manifest_digest"] != epoch_manifest_digest
                    or _hash_manifest_body(body) != epoch_manifest_digest or body["epoch"] != epoch
                    or body["commit_start_block"] != commit_start_block or body["deadline_block"] != deadline_block):
                raise RuntimeError("paired_decision_inconsistent_seal")
            conn.execute(f"CREATE TABLE IF NOT EXISTS {alias}.joint_decisions(epoch INTEGER PRIMARY KEY, payload TEXT NOT NULL)")
            conn.execute(f"INSERT OR IGNORE INTO {alias}.joint_decisions VALUES (?, ?)", (epoch, payload))
            if conn.execute(f"SELECT payload FROM {alias}.joint_decisions WHERE epoch=?", (epoch,)).fetchone()[0] != payload:
                raise RuntimeError("paired_decision_conflict")
        conn.execute("COMMIT")
    _atomic_write_json(decision_path, record)
    return record


def verify_paired_decision(
    decision_path: Path,
    *,
    db_path: Path,
    epoch: int,
    epoch_manifest_digest: str,
    commit_start_block: int | None = None,
    deadline_block: int | None = None,
    expected_peer_dbs: list[str] | None = None,
) -> dict[str, Any]:
    """Require an authentic durable joint decision record matching this validator DB, roster, epoch, window & digest."""
    if not decision_path.exists():
        raise RuntimeError(f"paired_decision_missing:{decision_path}:epoch={epoch}")
    try:
        rec = json.loads(decision_path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise RuntimeError(f"paired_decision_corrupt:{decision_path}:{exc}") from exc
    if not isinstance(rec, dict):
        raise RuntimeError(f"paired_decision_invalid:{decision_path}")
    peer_dbs = sorted(str(p) for p in (rec.get("peer_dbs") or []))
    resolved = str(Path(db_path).resolve())
    if resolved not in peer_dbs or len(peer_dbs) < 2:
        raise ValueError(f"paired_decision_peer_mismatch:{resolved} not in {peer_dbs}")
    if expected_peer_dbs is not None and peer_dbs != sorted(str(p) for p in expected_peer_dbs):
        raise ValueError(f"paired_decision_roster_mismatch:{peer_dbs}!={sorted(expected_peer_dbs)}")
    if int(rec.get("epoch", -1)) != int(epoch):
        raise ValueError(f"paired_decision_epoch_mismatch:{rec.get('epoch')}!={epoch}")
    if str(rec.get("epoch_manifest_digest") or "") != str(epoch_manifest_digest):
        raise ValueError(
            f"paired_decision_digest_mismatch:{rec.get('epoch_manifest_digest')}!={epoch_manifest_digest}"
        )
    if commit_start_block is not None and int(rec.get("commit_start_block", -1)) != int(commit_start_block):
        raise ValueError(
            f"paired_decision_window_mismatch:start={rec.get('commit_start_block')}!={commit_start_block}"
        )
    if deadline_block is not None and int(rec.get("deadline_block", -1)) != int(deadline_block):
        raise ValueError(
            f"paired_decision_window_mismatch:deadline={rec.get('deadline_block')}!={deadline_block}"
        )
    with contextlib.closing(sqlite3.connect(db_path)) as conn:
        if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='joint_decisions'").fetchone():
            raise RuntimeError("paired_decision_missing:trusted_record")
        trusted = conn.execute("SELECT payload FROM joint_decisions WHERE epoch=?", (epoch,)).fetchone()
    if not trusted or trusted[0] != json.dumps(rec, sort_keys=True):
        raise RuntimeError("paired_decision_missing:trusted_record")
    return rec


_UNSET: Any = object()


def _credit_revocations(body: dict[str, Any]) -> set[tuple[str, str]]:
    """Only revoke previously paid binaries that have left the active archive."""
    revoked = set()
    raw = body.get("revoked_wasm", [])
    if not isinstance(raw, list):
        raise ValueError("invalid_revoked_wasm")
    for pair in raw:
        if not isinstance(pair, list) or len(pair) != 2 or not all(isinstance(x, str) for x in pair):
            raise ValueError("invalid_revoked_wasm")
        tid, sha = pair
        if (len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha)
                or sha not in body["paid_binaries"].get(tid, [])
                or sha in body["archive_hashes"].get(tid, []) or (tid, sha) in revoked):
            raise ValueError("invalid_revoked_wasm")
        revoked.add((tid, sha))
    return revoked


def _active_credits(history: list[FrontierAdvance], revoked: set[tuple[str, str]]) -> list[FrontierAdvance]:
    return [a for a in history if (a.task_id, a.wasm_sha256) not in revoked]


def _validate_manifest_consensus_collections(
    m_body: dict[str, Any],
    *,
    expected_task_ids: set[str] | None = None,
    expected_burn_uid: int | None = None,
    require_live_ownership_coverage: bool = False,
) -> tuple[list[FrontierAdvance], dict[str, dict[str, int]], dict[str, set[str]], dict[str, tuple[str, str, str]]]:
    """Derive and strictly validate all four modern manifest consensus collections (`advances`,
    `hotkey_cooldowns`, `paid_binaries`, `terminal_seen`), requiring finite positive `bounty_weight`
    and `advance.epoch == manifest.epoch` on every modern advance, unexpired cooldown epochs
    (`blocked_through > manifest.epoch`), registered task IDs across ALL collections, valid
    `open_external`/`burn_uid`/`rewarded_uid_hotkeys` coverage, and rejecting missing keys or
    explicit JSON `null` collections.
    """
    if not isinstance(m_body, dict):
        raise ValueError(f"invalid_manifest_body:{type(m_body).__name__}")
    has_manifest_ep = "epoch" in m_body
    manifest_ep: int | None = None
    if has_manifest_ep:
        raw_mep = m_body["epoch"]
        if type(raw_mep) is not int or raw_mep < 0 or raw_mep > _SQLITE_INT64_MAX:
            raise ValueError(f"invalid_manifest_epoch:{raw_mep!r}")
        manifest_ep = raw_mep
    if "open_external" in m_body and type(m_body["open_external"]) is not bool:
        raise ValueError(f"invalid_manifest_open_external:{m_body['open_external']!r}")
    manifest_burn_uid: int | None = None
    if "burn_uid" in m_body:
        raw_buid = m_body["burn_uid"]
        if type(raw_buid) is not int or raw_buid < 0 or raw_buid > 65535:
            raise ValueError(f"invalid_manifest_burn_uid:{raw_buid!r}")
        if expected_burn_uid is not None and raw_buid != int(expected_burn_uid):
            raise ValueError(f"manifest_burn_uid_mismatch:manifest={raw_buid}!=validator={expected_burn_uid}")
        manifest_burn_uid = raw_buid
    elif require_live_ownership_coverage:
        raise ValueError("manifest_missing_burn_uid")
    if "rewarded_uid_hotkeys" in m_body:
        raw_rhk = m_body["rewarded_uid_hotkeys"]
        if not isinstance(raw_rhk, dict):
            raise ValueError(f"invalid_manifest_rewarded_uid_hotkeys:{type(raw_rhk).__name__}")
        seen_r_uids: set[int] = set()
        for k, v in raw_rhk.items():
            if not isinstance(k, str) or not (k.isascii() and k.isdigit() and (k == "0" or not k.startswith("0"))):
                raise ValueError(f"invalid_manifest_rewarded_uid_key:{k!r}")
            uid_r = int(k)
            if uid_r < 0 or uid_r > 65535 or uid_r in seen_r_uids:
                raise ValueError(f"invalid_manifest_rewarded_uid_key:{k!r}")
            seen_r_uids.add(uid_r)
            if not _is_valid_utf8_text(v) or not v:
                raise ValueError(f"invalid_manifest_rewarded_hotkey:{k!r}:{v!r}")
        if require_live_ownership_coverage:
            assert manifest_burn_uid is not None
            raw_w_map = m_body.get("weights")
            if not isinstance(raw_w_map, dict):
                raise ValueError("manifest_missing_weights_for_ownership_coverage")
            exp_r_keys = {
                str(int(u))
                for u, w in raw_w_map.items()
                if int(u) != manifest_burn_uid and float(w) > 0.0
            }
            if set(raw_rhk.keys()) != exp_r_keys:
                raise ValueError(
                    f"manifest_rewarded_uid_hotkeys_coverage_mismatch:"
                    f"keys={sorted(raw_rhk.keys())}!={sorted(exp_r_keys)}"
                )
    elif require_live_ownership_coverage:
        raise ValueError("manifest_missing_rewarded_uid_hotkeys")
    if expected_task_ids is not None and "cost_matrix" in m_body:
        cm = m_body["cost_matrix"]
        if not isinstance(cm, dict):
            raise ValueError(f"invalid_manifest_cost_matrix:{type(cm).__name__}")
        for cm_tid in cm.keys():
            if not isinstance(cm_tid, str) or cm_tid not in expected_task_ids:
                raise ValueError(f"manifest_unknown_cost_matrix_task:{cm_tid!r}")
    for req_k in ("advances", "hotkey_cooldowns", "paid_binaries", "terminal_seen"):
        if req_k not in m_body:
            raise ValueError(f"missing_manifest_{req_k}")

    raw_advs = m_body["advances"]
    if not isinstance(raw_advs, list):
        raise ValueError(f"invalid_manifest_advances:{type(raw_advs).__name__}")
    advances: list[FrontierAdvance] = []
    for a in raw_advs:
        if not isinstance(a, dict):
            raise ValueError(f"invalid_manifest_advance_entry:{type(a).__name__}")
        a_ep = a.get("epoch")
        a_uid = a.get("uid")
        a_blk = a.get("commit_block")
        a_tid = a.get("task_id")
        a_hk = a.get("hotkey")
        a_ch = a.get("commit_hash")
        a_art = a.get("artifact_hash")
        a_pf = a.get("prev_frontier")
        a_nf = a.get("new_frontier")
        a_dl = a.get("delta")
        a_bw = a.get("bounty_weight")
        if (
            type(a_ep) is not int
            or a_ep < 0
            or a_ep > _SQLITE_INT64_MAX
            or type(a_uid) is not int
            or a_uid < 0
            or a_uid > 65535
            or type(a_blk) is not int
            or a_blk < 0
            or a_blk > _SQLITE_INT64_MAX
            or not _is_valid_utf8_text(a_tid)
            or not a_tid
            or not _is_valid_utf8_text(a_hk)
            or not a_hk
            or not _is_valid_utf8_text(a_ch)
            or not a_ch
            or not _is_valid_utf8_text(a_art)
            or type(a_pf) not in (int, float)
            or not math.isfinite(float(a_pf))
            or type(a_nf) not in (int, float)
            or not math.isfinite(float(a_nf))
            or type(a_dl) not in (int, float)
            or not math.isfinite(float(a_dl))
            or type(a_bw) not in (int, float)
            or not math.isfinite(float(a_bw))
            or float(a_bw) <= 0.0
        ):
            raise ValueError(f"invalid_manifest_advance_fields:{a!r}")
        if manifest_ep is not None and a_ep != manifest_ep:
            raise ValueError(f"manifest_advance_epoch_mismatch:advance={a_ep}!=manifest={manifest_ep}")
        if expected_task_ids is not None and a_tid not in expected_task_ids:
            raise ValueError(f"manifest_unknown_advance_task:{a_tid!r}")
        wasm_sha = a.get("wasm_sha256", "")
        if "receipt_fields_sha256" in m_body or wasm_sha:
            paid = m_body["paid_binaries"]
            if (not isinstance(paid, dict) or not isinstance(paid.get(a_tid), list)
                    or not isinstance(wasm_sha, str) or len(wasm_sha) != 64
                    or any(c not in "0123456789abcdef" for c in wasm_sha)
                    or wasm_sha not in paid[a_tid]):
                raise ValueError("invalid_advance_wasm_binding")
        advances.append(
            FrontierAdvance(
                epoch=a_ep,
                task_id=a_tid,
                uid=a_uid,
                hotkey=a_hk,
                commit_block=a_blk,
                commit_hash=a_ch,
                artifact_hash=a_art,
                wasm_sha256=wasm_sha,
                prev_frontier=float(a_pf),
                new_frontier=float(a_nf),
                delta=float(a_dl),
                mean_log_gain=float(a_nf),
                mean_speedup=math.exp(float(a_nf)),
                bounty_weight=float(a_bw),
            )
        )

    raw_hcd = m_body["hotkey_cooldowns"]
    if not isinstance(raw_hcd, dict):
        raise ValueError(f"invalid_manifest_hotkey_cooldowns:{type(raw_hcd).__name__}")
    hotkey_cd: dict[str, dict[str, int]] = {}
    for tid, cd_map in raw_hcd.items():
        if not _is_valid_utf8_text(tid) or not tid or not isinstance(cd_map, dict):
            raise ValueError(f"invalid_manifest_hotkey_cooldown_entry:{tid!r}")
        if expected_task_ids is not None and tid not in expected_task_ids:
            raise ValueError(f"manifest_unknown_hotkey_cooldown_task:{tid!r}")
        inner: dict[str, int] = {}
        for hk, b in cd_map.items():
            if not _is_valid_utf8_text(hk) or not hk or type(b) is not int or b < 0 or b > _SQLITE_INT64_MAX:
                raise ValueError(f"invalid_manifest_hotkey_cooldown_value:{tid}:{hk!r}={b!r}")
            if manifest_ep is not None and b <= manifest_ep:
                raise ValueError(f"manifest_hotkey_cooldown_expired:{tid}:{hk}={b}<={manifest_ep}")
            inner[hk] = b
        hotkey_cd[tid] = inner

    raw_pb = m_body["paid_binaries"]
    if not isinstance(raw_pb, dict):
        raise ValueError(f"invalid_manifest_paid_binaries:{type(raw_pb).__name__}")
    paid_bins: dict[str, set[str]] = {}
    for tid, shas in raw_pb.items():
        if not _is_valid_utf8_text(tid) or not tid or not isinstance(shas, list):
            raise ValueError(f"invalid_manifest_paid_binaries_entry:{tid!r}")
        if expected_task_ids is not None and tid not in expected_task_ids:
            raise ValueError(f"manifest_unknown_paid_binary_task:{tid!r}")
        sha_set: set[str] = set()
        for sha in shas:
            if not _is_valid_utf8_text(sha) or not sha:
                raise ValueError(f"invalid_manifest_paid_binary_sha:{tid}:{sha!r}")
            sha_set.add(sha)
        paid_bins[tid] = sha_set

    raw_tseen = m_body["terminal_seen"]
    if not isinstance(raw_tseen, list):
        raise ValueError(f"invalid_manifest_terminal_seen:{type(raw_tseen).__name__}")
    terminal_seen: dict[str, tuple[str, str, str]] = {}
    for entry in raw_tseen:
        if not isinstance(entry, (list, tuple)) or len(entry) != 4:
            raise ValueError(f"invalid_manifest_terminal_seen_entry:{entry!r}")
        ch_raw, tid_raw, hk_raw, out_raw = entry
        if (
            not _is_valid_utf8_text(ch_raw)
            or not ch_raw
            or not _is_valid_utf8_text(tid_raw)
            or not _is_valid_utf8_text(hk_raw)
            or not _is_valid_utf8_text(out_raw)
        ):
            raise ValueError(f"invalid_manifest_terminal_seen_types:{entry!r}")
        if expected_task_ids is not None and tid_raw not in expected_task_ids:
            raise ValueError(f"manifest_unknown_terminal_seen_task:{tid_raw!r}")
        if ch_raw in terminal_seen:
            raise ValueError(f"duplicate_manifest_terminal_seen_key:{ch_raw}")
        terminal_seen[ch_raw] = (tid_raw, hk_raw, out_raw)
    _credit_revocations(m_body)
    return advances, hotkey_cd, paid_bins, terminal_seen


def verify_sealed_receipt_window(
    db_path: Path | str,
    epoch: int,
    *,
    receipt_json: Any,
    deadline_block_col: Any = _UNSET,
    legacy_cutoff: int = 0,
    require_usable_window: bool = True,
    expected_netuid: int | None = None,
    expected_execution_mode: str | None = None,
    expected_burn_uid: int | None = None,
    expected_task_ids: set[str] | None = None,
) -> tuple[int, int, str, dict[str, Any]]:
    """Verify a surviving `epochs.receipt_json` row and return `(start_block, deadline_block, digest, rec)`.

    Modern rows (`epoch > legacy_cutoff` or carrying `manifest_body`) MUST carry a dict
    `manifest_body` whose canonical SHA-256 equals `epoch_manifest_digest`, matching `netuid` and
    `execution_mode` (when expected), valid positive integer window bounds inside `manifest_body`,
    matching outer receipt bounds, and matching non-NULL SQL `deadline_block` column when that
    column exists. When `require_usable_window=True` (unsubmitted recovery seal authorizing window
    publication), enforces the FULL unified modern manifest+summary validator (weights, consensus
    collections, registered tasks, `burn_uid`, ownership coverage, `open_external`, Drand equality,
    and evaluation-to-cost-matrix correspondence). Any corruption raises `RuntimeError`.
    """
    if not isinstance(receipt_json, str) or not receipt_json.strip():
        raise RuntimeError(f"corrupt_surviving_seal_receipt:{db_path}:epoch={epoch}")
    try:
        rec = json.loads(receipt_json)
    except Exception as exc:
        raise RuntimeError(f"corrupt_surviving_seal_receipt:{db_path}:epoch={epoch}:{exc}") from exc
    if not isinstance(rec, dict):
        raise RuntimeError(f"corrupt_surviving_seal_receipt:{db_path}:epoch={epoch}:not_dict")

    is_modern = (int(epoch) > int(legacy_cutoff)) or ("manifest_body" in rec)
    if is_modern:
        m_body = rec.get("manifest_body")
        if not isinstance(m_body, dict):
            raise RuntimeError(f"corrupt_surviving_modern_seal_missing_manifest:{db_path}:epoch={epoch}")
        adv_dig = rec.get("epoch_manifest_digest")
        recomputed_dig = _hash_manifest_body(m_body)
        if not isinstance(adv_dig, str) or not adv_dig or adv_dig != recomputed_dig:
            raise RuntimeError(
                f"corrupt_surviving_seal_manifest_digest:{db_path}:epoch={epoch}:stored={adv_dig!r}!=recomputed={recomputed_dig}"
            )
        m_ep = m_body.get("epoch")
        if type(m_ep) is not int or m_ep != int(epoch):
            raise RuntimeError(f"corrupt_surviving_seal_manifest_epoch:{db_path}:epoch={epoch}:manifest_ep={m_ep!r}")
        if expected_netuid is not None:
            m_netuid = m_body.get("netuid")
            if type(m_netuid) is not int or m_netuid != int(expected_netuid):
                raise RuntimeError(
                    f"surviving_seal_netuid_mismatch:{db_path}:epoch={epoch}:netuid={m_netuid!r}!={expected_netuid}"
                )
        if expected_execution_mode is not None:
            m_mode = m_body.get("execution_mode")
            if m_mode != str(expected_execution_mode):
                raise RuntimeError(
                    f"surviving_seal_mode_mismatch:{db_path}:epoch={epoch}:mode={m_mode!r}!={expected_execution_mode!r}"
                )
        m_st = m_body.get("commit_start_block")
        m_dl = m_body.get("deadline_block")
        if type(m_st) is not int or type(m_dl) is not int or m_st <= 0 or m_dl < m_st:
            raise RuntimeError(
                f"corrupt_surviving_seal_manifest_window:{db_path}:epoch={epoch}:window={(m_st, m_dl)!r}"
            )
        o_st = rec.get("commit_start_block")
        o_dl = rec.get("deadline_block")
        if type(o_st) is not int or type(o_dl) is not int or (o_st, o_dl) != (m_st, m_dl):
            raise RuntimeError(
                f"surviving_seal_outer_window_mismatch:{db_path}:epoch={epoch}:outer={(o_st, o_dl)!r}!=manifest={(m_st, m_dl)!r}"
            )
        if deadline_block_col is not _UNSET and (type(deadline_block_col) is not int or deadline_block_col != m_dl):
            raise RuntimeError(
                f"surviving_seal_sql_deadline_mismatch:{db_path}:epoch={epoch}:sql={deadline_block_col!r}!=manifest={m_dl}"
            )
        if require_usable_window:
            eff_mode = str(m_body.get("execution_mode") or expected_execution_mode or "")
            exp_tids = set(expected_task_ids) if expected_task_ids is not None else set(TASK_CHANNELS.keys())
            try:
                if "open_external" not in m_body or type(m_body["open_external"]) is not bool:
                    raise ValueError(f"surviving_seal_missing_open_external:{m_body.get('open_external')!r}")
                parse_and_verify_manifest_weights(
                    m_body.get("weights"),
                    m_body.get("u16_weights"),
                    require_sealed=True,
                    require_sdk_check=(eff_mode == "live"),
                )
                _validate_manifest_consensus_collections(
                    m_body,
                    expected_task_ids=exp_tids,
                    expected_burn_uid=expected_burn_uid,
                    require_live_ownership_coverage=(eff_mode == "live"),
                )
                _canonicalize_and_validate_export_summary(
                    rec,
                    m_body,
                    epoch=int(epoch),
                    verified_digest=recomputed_dig,
                    expected_task_ids=exp_tids,
                    require_modern_drand=True,
                    require_eval_cost_correspondence=True,
                )
            except ValueError as exc:
                raise RuntimeError(f"corrupt_surviving_seal_manifest:{db_path}:epoch={epoch}:{exc}") from exc
        return m_st, m_dl, recomputed_dig, rec

    o_st = rec.get("commit_start_block")
    o_dl = rec.get("deadline_block")
    if require_usable_window:
        if type(o_st) is not int or type(o_dl) is not int or o_st <= 0 or o_dl < o_st:
            raise RuntimeError(
                f"unusable_surviving_legacy_seal_window:{db_path}:epoch={epoch}:window={(o_st, o_dl)!r}"
            )
        if (
            deadline_block_col is not _UNSET
            and deadline_block_col is not None
            and (type(deadline_block_col) is not int or (deadline_block_col > 0 and deadline_block_col != o_dl))
        ):
            raise RuntimeError(
                f"surviving_seal_sql_deadline_mismatch:{db_path}:epoch={epoch}:sql={deadline_block_col!r}!=receipt={o_dl}"
            )
        return o_st, o_dl, str(rec.get("epoch_manifest_digest") or ""), rec
    norm_st = o_st if (type(o_st) is int and o_st > 0) else 0
    norm_dl = o_dl if (type(o_dl) is int and o_dl > 0) else 0
    return norm_st, norm_dl, str(rec.get("epoch_manifest_digest") or ""), rec


def validate_db_cutoff_and_identity(
    conn: sqlite3.Connection,
    db_path: Path | str,
    *,
    expected_network: str | None = None,
    expected_netuid: int | None = None,
    expected_execution_mode: str | None = None,
    expected_validator_hotkey: str | None = None,
    require_populated_identity: bool = False,
) -> int:
    """Validate DB identity metadata (requiring presence when populated if requested),
    empty-tip residual-state absence across ALL `STATE_BEARING_TABLES`, and
    `legacy_manifest_cutoff_epoch` against tip and covered receipts (rejecting unreadable covered
    receipts and ANY covered receipt containing a `manifest_body` key, dict or non-dict).
    Returns the validated non-negative integer `legacy_cutoff`.
    """
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    meta: dict[str, str] = {}
    if "meta" in tables:
        meta = {str(k): str(v) for k, v in conn.execute("SELECT key, value FROM meta").fetchall() if k is not None}

    populated_tables: list[str] = []
    for tbl in STATE_BEARING_TABLES:
        if tbl in tables and int(conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]) > 0:
            populated_tables.append(tbl)
    populated = bool(populated_tables)

    if require_populated_identity and populated:
        req_keys: list[str] = ["validator_hotkey"]
        if expected_network is not None:
            req_keys.append("network")
        if expected_netuid is not None:
            req_keys.append("netuid")
        if expected_execution_mode is not None:
            req_keys.append("execution_mode")
        missing = [k for k in req_keys if not meta.get(k)]
        if missing:
            raise RuntimeError(f"db_missing_identity_metadata:{db_path}:{','.join(sorted(missing))}")

    if expected_network is not None and "network" in meta and meta["network"] != str(expected_network):
        raise RuntimeError(f"db_network_mismatch:{db_path}:db={meta['network']}!=expected={expected_network}")
    if expected_netuid is not None and "netuid" in meta:
        try:
            db_netuid = int(str(meta["netuid"]).strip())
        except Exception as exc:
            raise RuntimeError(f"corrupt_db_netuid:{db_path}:{meta['netuid']!r}") from exc
        if db_netuid != int(expected_netuid):
            raise RuntimeError(f"db_netuid_mismatch:{db_path}:db={db_netuid}!=expected={expected_netuid}")
    if (
        expected_execution_mode is not None
        and "execution_mode" in meta
        and meta["execution_mode"] != str(expected_execution_mode)
    ):
        raise RuntimeError(
            f"db_mode_mismatch:{db_path}:db={meta['execution_mode']}!=expected={expected_execution_mode}"
        )
    if expected_validator_hotkey is not None and "validator_hotkey" in meta:
        if meta["validator_hotkey"] != str(expected_validator_hotkey):
            raise RuntimeError(
                f"db_hotkey_mismatch:{db_path}:db={meta['validator_hotkey']}!=expected={expected_validator_hotkey}"
            )

    legacy_cutoff = 0
    if "legacy_manifest_cutoff_epoch" in meta:
        raw_cut = meta["legacy_manifest_cutoff_epoch"]
        try:
            legacy_cutoff = int(str(raw_cut).strip())
        except Exception as exc:
            raise RuntimeError(f"hydrated_corrupt_legacy_cutoff:{db_path}:{raw_cut!r}") from exc
        if legacy_cutoff < 0:
            raise RuntimeError(f"hydrated_corrupt_legacy_cutoff:{db_path}:{legacy_cutoff}")
    elif require_populated_identity and populated:
        raise RuntimeError(f"hydrated_missing_legacy_cutoff_checkpoint:{db_path}")

    epochs_count = (
        int(conn.execute("SELECT COUNT(*) FROM epochs").fetchone()[0])
        if "epochs" in tables
        else 0
    )
    if populated and epochs_count == 0:
        if "advances" in populated_tables:
            raise RuntimeError(f"hydrated_residual_state_at_empty_tip:hydrated_orphan_advance_row:{db_path}")
        if "seen_commits" in populated_tables:
            raise RuntimeError(f"hydrated_residual_state_at_empty_tip:hydrated_orphan_seen_commit:{db_path}")
        raise RuntimeError(
            f"hydrated_residual_state_at_empty_tip:{db_path}:tables={','.join(populated_tables)}"
        )

    if legacy_cutoff > 0:
        max_tip_ep = 0
        if "epochs" in tables:
            tip_row = conn.execute("SELECT MAX(epoch) FROM epochs").fetchone()
            max_tip_ep = int(tip_row[0]) if tip_row and tip_row[0] is not None else 0
        if legacy_cutoff > max_tip_ep:
            raise RuntimeError(
                f"hydrated_corrupt_legacy_cutoff_exceeds_tip:{db_path}:cutoff={legacy_cutoff}>tip={max_tip_ep}"
            )
        ep_cols = {row[1] for row in conn.execute("PRAGMA table_info(epochs)")} if "epochs" in tables else set()
        if "receipt_json" in ep_cols:
            for ep_chk, rj_chk in conn.execute(
                "SELECT epoch, receipt_json FROM epochs WHERE epoch <= ? ORDER BY epoch ASC",
                (legacy_cutoff,),
            ):
                if not isinstance(rj_chk, str) or not rj_chk.strip():
                    raise RuntimeError(f"hydrated_corrupt_covered_receipt:{db_path}:epoch={ep_chk}")
                try:
                    rec_chk = json.loads(rj_chk)
                except Exception as exc:
                    raise RuntimeError(f"hydrated_corrupt_covered_receipt:{db_path}:epoch={ep_chk}:{exc}") from exc
                if not isinstance(rec_chk, dict):
                    raise RuntimeError(f"hydrated_corrupt_covered_receipt:{db_path}:epoch={ep_chk}:not_dict")
                if "manifest_body" in rec_chk:
                    raise RuntimeError(
                        f"hydrated_legacy_cutoff_covers_modern_epoch:{db_path}:{ep_chk}<=cutoff={legacy_cutoff}"
                    )
    return legacy_cutoff


def _extract_persisted_evaluation_tuple(ev: Any, *, epoch: int) -> tuple[Any, ...]:
    """Single shared typed evaluation-row validator & SQLite row builder used by BOTH
    journal preflight/import (`validate_journal_entry_recoverable`) AND `_persist_epoch_atomic()`.
    Guarantees any journal accepted for publication or import can be persisted without KeyError/TypeError.
    """
    if not isinstance(ev, dict):
        raise ValueError(f"invalid_evaluation_row_type:{type(ev).__name__}")
    req_keys = (
        "task_id",
        "uid",
        "hotkey",
        "commit_hash",
        "parity_ok",
        "mean_log_gain",
        "min_log_gain",
        "accepted_gate",
        "reject_reason",
        "cand_costs",
        "cand_fuel_sum",
        "ref_fuel_sum",
        "peak_pages",
    )
    missing = [k for k in req_keys if k not in ev]
    if missing:
        raise ValueError(f"invalid_evaluation_row_missing_keys:{','.join(missing)}")
    tid = ev["task_id"]
    uid = ev["uid"]
    hk = ev["hotkey"]
    chash = ev["commit_hash"]
    p_ok = ev["parity_ok"]
    mg = ev["mean_log_gain"]
    ming = ev["min_log_gain"]
    ag = ev["accepted_gate"]
    rr = ev["reject_reason"]
    cc = ev["cand_costs"]
    cfs = ev["cand_fuel_sum"]
    rfs = ev["ref_fuel_sum"]
    pp = ev["peak_pages"]
    if (
        type(epoch) is not int
        or epoch < 0
        or epoch > _SQLITE_INT64_MAX
        or not _is_valid_utf8_text(tid)
        or not tid
        or type(uid) is not int
        or uid < 0
        or uid > 65535
        or not _is_valid_utf8_text(hk)
        or not _is_valid_utf8_text(chash)
        or type(p_ok) not in (int, bool)
        or int(p_ok) not in (0, 1)
        or type(mg) not in (int, float)
        or not math.isfinite(float(mg))
        or type(ming) not in (int, float)
        or not math.isfinite(float(ming))
        or type(ag) not in (int, bool)
        or int(ag) not in (0, 1)
        or not _is_valid_utf8_text(rr)
        or not isinstance(cc, list)
        or any(
            type(x) not in (int, float)
            or not math.isfinite(float(x))
            or float(x) < 0.0
            or (type(x) is int and x > _SQLITE_INT64_MAX)
            for x in cc
        )
        or type(cfs) is not int
        or cfs < 0
        or cfs > _SQLITE_INT64_MAX
        or type(rfs) is not int
        or rfs < 0
        or rfs > _SQLITE_INT64_MAX
        or type(pp) is not int
        or pp < 0
        or pp > _SQLITE_INT64_MAX
    ):
        raise ValueError(f"invalid_evaluation_row_field_types:{ev!r}")
    return (
        int(epoch),
        tid,
        uid,
        hk,
        chash,
        int(p_ok),
        float(mg),
        float(ming),
        int(ag),
        rr,
        json.dumps(cc),
        cfs,
        rfs,
        pp,
    )


def parse_stage_journal_header(
    jdata: Any,
    *,
    target_ep: int,
    journal_file: Path | str,
) -> tuple[int, int, str, dict[str, Any]]:
    """Single shared stage-journal header parser used by BOTH pre-publication verification AND
    recovery import (`run_live_testnet_round.py`). Requires strict non-bool ints for `epoch`,
    `commit_start_block`, and `deadline_block` (no divergent alias fallback!), non-empty
    `epoch_manifest_digest`, and `entries` dict with `>= 2` peers.
    """
    if not isinstance(jdata, dict):
        raise RuntimeError(f"corrupt_or_mismatched_stage_journal:{journal_file}")
    raw_ep = jdata.get("epoch")
    if type(raw_ep) is not int or raw_ep != int(target_ep) or raw_ep < 1 or raw_ep > _SQLITE_INT64_MAX:
        raise RuntimeError(f"corrupt_or_mismatched_stage_journal:{journal_file}")
    if "deadline_block" not in jdata:
        raise RuntimeError(f"corrupt_stage_journal_window:{journal_file}:missing_deadline")
    raw_st = jdata.get("commit_start_block")
    raw_dl = jdata["deadline_block"]
    if (
        type(raw_st) is not int
        or type(raw_dl) is not int
        or raw_st <= 0
        or raw_dl < raw_st
        or raw_dl > _SQLITE_INT64_MAX
    ):
        raise RuntimeError(f"corrupt_stage_journal_window:{journal_file}")
    top_dig = jdata.get("epoch_manifest_digest")
    if not _is_valid_utf8_text(top_dig) or not top_dig:
        raise RuntimeError(f"corrupt_stage_journal_digest:{journal_file}")
    entries = jdata.get("entries")
    if not isinstance(entries, dict) or len(entries) < 2:
        raise RuntimeError(
            f"corrupt_stage_journal_entries:{journal_file}:count={len(entries) if isinstance(entries, dict) else -1}"
        )
    return int(raw_st), int(raw_dl), top_dig, entries


def _canonicalize_and_validate_export_summary(
    summary: dict[str, Any],
    m_body: dict[str, Any],
    *,
    epoch: int,
    verified_digest: str,
    expected_task_ids: set[str] | None = None,
    require_modern_drand: bool = False,
    require_eval_cost_correspondence: bool = False,
) -> dict[str, Any]:
    """Rebuild duplicated outer summary fields authoritatively from the verified `manifest_body`
    (rejecting contradictory outer values if present) and validate remaining export fields
    (`drand` presence & equality with manifest, `audit_digest`, `w_burn`, `rejections`, typed
    `evaluations` rows, and evaluation-to-cost-matrix correspondence) BEFORE paired decision or broadcast.
    """
    if not isinstance(summary, dict):
        raise ValueError("export_summary_not_dict")
    drand_obj = summary.get("drand")
    if (
        not isinstance(drand_obj, dict)
        or type(drand_obj.get("round")) is not int
        or drand_obj["round"] < 0
        or drand_obj["round"] > _SQLITE_INT64_MAX
        or not _is_valid_utf8_text(drand_obj.get("signature"))
    ):
        raise ValueError("export_summary_invalid_drand")
    if require_modern_drand:
        if "drand_round" not in m_body or type(m_body["drand_round"]) is not int or m_body["drand_round"] < 0 or m_body["drand_round"] > _SQLITE_INT64_MAX:
            raise ValueError("manifest_missing_drand_round")
        if "drand_signature" not in m_body or not _is_valid_utf8_text(m_body["drand_signature"]) or not m_body["drand_signature"]:
            raise ValueError("manifest_missing_drand_signature")
    if "drand_round" in m_body:
        if type(m_body["drand_round"]) is not int or drand_obj["round"] != m_body["drand_round"]:
            raise ValueError(
                f"export_summary_drand_round_mismatch:summary={drand_obj['round']!r}!=manifest={m_body['drand_round']!r}"
            )
    if "drand_signature" in m_body:
        if not _is_valid_utf8_text(m_body["drand_signature"]) or drand_obj["signature"] != m_body["drand_signature"]:
            raise ValueError("export_summary_drand_signature_mismatch")
    if not _is_valid_utf8_text(summary.get("audit_digest")):
        raise ValueError("export_summary_invalid_audit_digest")
    wb_val = summary.get("w_burn")
    if type(wb_val) not in (int, float) or not math.isfinite(float(wb_val)) or not (0.0 <= float(wb_val) <= 1.0):
        raise ValueError("export_summary_invalid_w_burn")
    rejs = summary.get("rejections")
    if not isinstance(rejs, list) or any(not isinstance(r, dict) for r in rejs):
        raise ValueError("export_summary_invalid_rejections")
    evals = summary.get("evaluations")
    if not isinstance(evals, list):
        raise ValueError("export_summary_invalid_evaluations")
    for ev_row in evals:
        _extract_persisted_evaluation_tuple(ev_row, epoch=int(epoch))
        if expected_task_ids is not None and ev_row["task_id"] not in expected_task_ids:
            raise ValueError(f"export_summary_unknown_evaluation_task:{ev_row['task_id']!r}")
    cm_body = m_body.get("cost_matrix")
    if not isinstance(cm_body, dict):
        raise ValueError("manifest_missing_cost_matrix")
    if require_eval_cost_correspondence or "receipt_fields_sha256" in m_body:
        by_key = {(r["task_id"], r["hotkey"]): r for r in evals}
        if len(by_key) != len(evals):
            raise ValueError("export_summary_duplicate_evaluation")
        for cm_tid, cm_entries in cm_body.items():
            if not isinstance(cm_entries, dict):
                raise ValueError(f"invalid_manifest_cost_matrix_entry:{cm_tid!r}")
            for cm_hk, entry in cm_entries.items():
                row = by_key.pop((cm_tid, cm_hk), None)
                if row is None:
                    raise ValueError(f"export_summary_missing_evaluation_for_cost_matrix:{cm_tid}:{cm_hk}")
                fuels = entry.get("cand_fuels") if isinstance(entry, dict) else None
                if (not isinstance(fuels, list) or any(type(n) is not int or n < 0 for n in fuels)
                        or type(entry.get("uid")) is not int or type(entry.get("parity_ok")) is not bool
                        or type(entry.get("peak_pages")) is not int
                        or row["cand_fuel_sum"] != sum(fuels)
                        or bool(row["parity_ok"]) != entry["parity_ok"]
                        or any(row[k] != entry.get(k) for k in ("uid", "commit_hash", "cand_costs", "peak_pages"))):
                    raise ValueError(f"export_summary_evaluation_mismatch:{cm_tid}:{cm_hk}")
        if by_key:
            raise ValueError("export_summary_extra_evaluation")
        bound_fields = {"evaluations": evals, "rejections": rejs, "w_burn": wb_val}
        if m_body.get("receipt_fields_sha256") != _hash_manifest_body(bound_fields):
            raise ValueError("export_summary_receipt_fields_mismatch")
        hk = summary.get("validator_hotkey")
        if not isinstance(hk, str) or summary["audit_digest"] != compute_validator_digest(hk, cm_body):
            raise ValueError("export_summary_audit_digest_mismatch")
    for dup_key in ("cost_matrix", "weights", "u16_weights", "advances"):
        if dup_key in summary and summary[dup_key] != m_body[dup_key]:
            raise ValueError(f"summary_manifest_{dup_key}_mismatch")
    rebuilt = copy.deepcopy(summary)
    rebuilt["epoch"] = int(epoch)
    rebuilt["commit_start_block"] = int(m_body["commit_start_block"])
    rebuilt["deadline_block"] = int(m_body["deadline_block"])
    rebuilt["deadline_block_hash"] = str(m_body.get("deadline_block_hash") or "")
    rebuilt["epoch_manifest_digest"] = str(verified_digest)
    rebuilt["manifest_body"] = copy.deepcopy(m_body)
    rebuilt["cost_matrix"] = copy.deepcopy(m_body["cost_matrix"])
    rebuilt["weights"] = copy.deepcopy(m_body["weights"])
    rebuilt["u16_weights"] = copy.deepcopy(m_body["u16_weights"])
    rebuilt["advances"] = copy.deepcopy(m_body["advances"])
    if "open_external" in m_body:
        rebuilt["open_external"] = bool(m_body["open_external"])
    if "submit_result" not in rebuilt or not isinstance(rebuilt["submit_result"], dict):
        rebuilt["submit_result"] = {"ready": True}
    return rebuilt


def validate_journal_entry_recoverable(
    entry: dict[str, Any],
    *,
    epoch: int,
    commit_start_block: int,
    commit_deadline_block: int,
    expected_manifest_digest: str,
    expected_task_ids: set[str] | None = None,
    expected_parent_epoch: int | None = None,
    expected_parent_manifest_digest: str | None = None,
    expected_netuid: int | None = None,
    expected_execution_mode: str | None = None,
    expected_open_external: bool | None = None,
    expected_burn_uid: int | None = None,
) -> tuple[
    str,
    dict[str, Any],
    dict[str, Any],
    dict[str, bytes],
    dict[str, list[tuple[str, bytes]]],
    dict[str, float],
    dict[int, str] | None,
]:
    """Single shared read-only validator for a journaled `"fresh"` preparation used by BOTH
    pre-publication window verification (`verify_stage_journal_window`) AND actual recovery import
    (`import_journaled_preparation`). Verifies persistence-required summary fields, canonical
    manifest hash, parent lineage, task registry, weights, consensus collections, and WASM blobs.
    """
    if not isinstance(entry, dict) or entry.get("mode") != "fresh":
        raise ValueError(f"journal_entry_not_fresh:mode={entry.get('mode') if isinstance(entry, dict) else None!r}")
    if type(entry.get("epoch")) is not int or entry["epoch"] != int(epoch):
        raise ValueError(f"journal_entry_epoch_mismatch:{entry.get('epoch')!r}!={epoch}")
    e_st = entry.get("commit_start_block")
    e_dl = entry.get("commit_deadline_block")
    if type(e_st) is not int or type(e_dl) is not int or (e_st, e_dl) != (int(commit_start_block), int(commit_deadline_block)):
        raise ValueError(
            f"journal_entry_window_mismatch:{(e_st, e_dl)!r}!={(commit_start_block, commit_deadline_block)}"
        )
    summary = entry.get("summary")
    if not isinstance(summary, dict):
        raise ValueError("journal_missing_summary")
    if entry.get("validator_hotkey") != summary.get("validator_hotkey"):
        raise ValueError("journal_validator_identity_mismatch")
    if type(summary.get("epoch")) is not int or summary["epoch"] != int(epoch):
        raise ValueError(f"journal_summary_epoch_mismatch:{summary.get('epoch')!r}!={epoch}")
    if type(summary.get("commit_start_block")) is not int or summary["commit_start_block"] != int(commit_start_block):
        raise ValueError(f"journal_summary_start_mismatch:{summary.get('commit_start_block')!r}!={commit_start_block}")
    if type(summary.get("deadline_block")) is not int or summary["deadline_block"] != int(commit_deadline_block):
        raise ValueError(f"journal_summary_deadline_mismatch:{summary.get('deadline_block')!r}!={commit_deadline_block}")
    drand_obj = summary.get("drand")
    if (
        not isinstance(drand_obj, dict)
        or type(drand_obj.get("round")) is not int
        or drand_obj["round"] < 0
        or drand_obj["round"] > _SQLITE_INT64_MAX
        or not _is_valid_utf8_text(drand_obj.get("signature"))
    ):
        raise ValueError("journal_summary_invalid_drand")
    if not _is_valid_utf8_text(summary.get("audit_digest")):
        raise ValueError("journal_summary_invalid_audit_digest")
    wb_val = summary.get("w_burn")
    if type(wb_val) not in (int, float) or not math.isfinite(float(wb_val)) or not (0.0 <= float(wb_val) <= 1.0):
        raise ValueError("journal_summary_invalid_w_burn")
    if not isinstance(summary.get("evaluations"), list):
        raise ValueError("journal_summary_invalid_evaluations")
    for ev_row in summary["evaluations"]:
        _extract_persisted_evaluation_tuple(ev_row, epoch=int(epoch))

    m_body = summary.get("manifest_body")
    if not isinstance(m_body, dict) or entry.get("manifest_body") != m_body:
        raise ValueError("journal_missing_or_mismatched_manifest_body")
    recomputed = _hash_manifest_body(m_body)
    if (
        summary.get("epoch_manifest_digest") != expected_manifest_digest
        or entry.get("epoch_manifest_digest") != expected_manifest_digest
        or recomputed != expected_manifest_digest
    ):
        raise ValueError(
            f"journal_manifest_digest_mismatch:recomputed={recomputed}!=expected={expected_manifest_digest}"
        )
    if type(m_body.get("epoch")) is not int or m_body["epoch"] != int(epoch):
        raise ValueError(f"journal_manifest_epoch_mismatch:{m_body.get('epoch')!r}!={epoch}")
    if (
        type(m_body.get("commit_start_block")) is not int
        or type(m_body.get("deadline_block")) is not int
        or (m_body["commit_start_block"], m_body["deadline_block"]) != (int(commit_start_block), int(commit_deadline_block))
    ):
        raise ValueError("journal_manifest_window_mismatch")
    if expected_netuid is not None:
        m_netuid = m_body.get("netuid")
        if type(m_netuid) is not int or m_netuid != int(expected_netuid):
            raise ValueError(f"journal_manifest_netuid_mismatch:{m_netuid!r}!={expected_netuid}")
    if expected_execution_mode is not None:
        m_mode = m_body.get("execution_mode")
        if m_mode != str(expected_execution_mode):
            raise ValueError(f"journal_manifest_mode_mismatch:{m_mode!r}!={expected_execution_mode!r}")

    j_parent_ep = m_body.get("parent_epoch")
    j_parent_dig = m_body.get("parent_manifest_digest")
    if (
        type(j_parent_ep) is not int
        or j_parent_ep < 0
        or j_parent_ep > _SQLITE_INT64_MAX
        or not _is_valid_utf8_text(j_parent_dig)
    ):
        raise ValueError(f"journal_invalid_parent_fields:ep={j_parent_ep!r}:dig={j_parent_dig!r}")
    if expected_parent_epoch is not None and j_parent_ep != int(expected_parent_epoch):
        raise ValueError(f"journal_parent_mismatch:journal_ep={j_parent_ep}!=db_ep={expected_parent_epoch}")
    if expected_parent_manifest_digest is not None and j_parent_dig != str(expected_parent_manifest_digest):
        raise ValueError(
            f"journal_parent_mismatch:journal_dig={j_parent_dig}!=db_dig={expected_parent_manifest_digest}"
        )

    eff_mode = str(m_body.get("execution_mode") or expected_execution_mode or "")
    if "open_external" not in m_body or type(m_body["open_external"]) is not bool:
        raise ValueError(f"journal_manifest_missing_open_external:{m_body.get('open_external')!r}")
    if expected_open_external is not None and m_body["open_external"] != bool(expected_open_external):
        raise ValueError(
            f"journal_manifest_open_external_mismatch:{m_body['open_external']!r}!={expected_open_external!r}"
        )
    if "burn_uid" not in m_body or type(m_body["burn_uid"]) is not int or not (0 <= m_body["burn_uid"] <= 65535):
        raise ValueError(f"journal_manifest_missing_burn_uid:{m_body.get('burn_uid')!r}")
    if "rewarded_uid_hotkeys" not in m_body or not isinstance(m_body["rewarded_uid_hotkeys"], dict):
        raise ValueError("journal_manifest_missing_rewarded_uid_hotkeys")
    parse_and_verify_manifest_weights(
        m_body.get("weights"),
        m_body.get("u16_weights"),
        require_sealed=True,
        require_sdk_check=(eff_mode == "live"),
    )
    expected_tids = set(expected_task_ids) if expected_task_ids is not None else set(TASK_CHANNELS.keys())
    _validate_manifest_consensus_collections(
        m_body,
        expected_task_ids=expected_tids,
        expected_burn_uid=expected_burn_uid,
        require_live_ownership_coverage=(eff_mode == "live"),
    )
    rebuilt_summary = _canonicalize_and_validate_export_summary(
        summary,
        m_body,
        epoch=int(epoch),
        verified_digest=recomputed,
        expected_task_ids=expected_tids,
        require_modern_drand=True,
        require_eval_cost_correspondence=True,
    )

    raw_c_hex = entry.get("champion_wasm_hex")
    raw_a_hex = entry.get("champion_archive_hex")
    arch_hashes = m_body.get("archive_hashes")
    champ_hashes = m_body.get("champion_hashes")
    if (
        not isinstance(raw_c_hex, dict)
        or not isinstance(raw_a_hex, dict)
        or not isinstance(arch_hashes, dict)
        or not isinstance(champ_hashes, dict)
    ):
        raise ValueError("journal_missing_manifest_archive_or_champion_hashes")
    if (
        set(raw_c_hex.keys()) != expected_tids
        or set(raw_a_hex.keys()) != expected_tids
        or set(arch_hashes.keys()) != expected_tids
        or set(champ_hashes.keys()) != expected_tids
    ):
        raise ValueError("journal_task_set_mismatch")
    champ_wasm: dict[str, bytes] = {}
    champ_archive: dict[str, list[tuple[str, bytes]]] = {}
    for tid in expected_tids:
        if not isinstance(raw_c_hex[tid], str):
            raise ValueError(f"journal_champion_hex_invalid:{tid}")
        wb_c = bytes.fromhex(raw_c_hex[tid])
        if hashlib.sha256(wb_c).hexdigest() != str(champ_hashes[tid]):
            raise ValueError(f"journal_champion_hash_mismatch:{tid}")
        champ_wasm[tid] = wb_c
        raw_items = raw_a_hex[tid]
        expected_order = arch_hashes[tid]
        if not isinstance(raw_items, list) or not isinstance(expected_order, list) or len(raw_items) != len(expected_order):
            raise ValueError(f"journal_archive_len_mismatch:{tid}")
        decoded_items: list[tuple[str, bytes]] = []
        for item, exp_sha in zip(raw_items, expected_order):
            if not isinstance(item, (list, tuple)) or len(item) != 2 or not isinstance(item[0], str) or not isinstance(item[1], str):
                raise ValueError(f"journal_archive_entry_invalid:{tid}")
            lbl_sha, hx = item
            wb_a = bytes.fromhex(hx)
            actual_sha = hashlib.sha256(wb_a).hexdigest()
            if lbl_sha != actual_sha or actual_sha != str(exp_sha):
                raise ValueError(f"journal_archive_hash_mismatch:{tid}")
            decoded_items.append((lbl_sha, wb_a))
        champ_archive[tid] = decoded_items

    raw_pf = entry.get("prior_frontiers")
    if not isinstance(raw_pf, dict) or set(raw_pf.keys()) != expected_tids:
        raise ValueError("journal_invalid_prior_frontiers")
    prior_frontiers: dict[str, float] = {}
    for tid, val in raw_pf.items():
        if type(val) not in (int, float) or not math.isfinite(float(val)):
            raise ValueError(f"journal_invalid_prior_frontier_value:{tid}:{val!r}")
        prior_frontiers[str(tid)] = float(val)

    raw_ah = entry.get("active_hotkeys")
    active_hotkeys: dict[int, str] | None = None
    if raw_ah is not None:
        if not isinstance(raw_ah, dict):
            raise ValueError("journal_invalid_active_hotkeys")
        active_hotkeys = {}
        for k, v in raw_ah.items():
            if type(k) is int:
                uid_k = k
            elif isinstance(k, str) and k.isascii() and k.isdigit() and (k == "0" or not k.startswith("0")):
                uid_k = int(k)
            else:
                raise ValueError(f"journal_invalid_active_hotkey_uid:{k!r}")
            if uid_k < 0 or uid_k > 65535:
                raise ValueError(f"journal_invalid_active_hotkey_uid:{k!r}")
            if uid_k in active_hotkeys:
                raise ValueError(f"journal_duplicate_active_hotkey_uid:{uid_k}")
            if not _is_valid_utf8_text(v) or not v:
                raise ValueError(f"journal_invalid_active_hotkey:{k!r}:{v!r}")
            active_hotkeys[uid_k] = v

    return recomputed, copy.deepcopy(m_body), rebuilt_summary, champ_wasm, champ_archive, prior_frontiers, active_hotkeys


def _stage_attestation_message(
    *,
    network: str,
    netuid: int,
    execution_mode: str,
    epoch: int,
    commit_start_block: int,
    deadline_block: int,
    epoch_manifest_digest: str,
    open_external: bool,
    burn_uid: int,
    validator_hotkey: str,
) -> bytes:
    return (
        f"ct-stage-v1|{network}|{int(netuid)}|{execution_mode}|{int(epoch)}|"
        f"{int(commit_start_block)}|{int(deadline_block)}|{epoch_manifest_digest}|"
        f"{int(bool(open_external))}|{int(burn_uid)}|{validator_hotkey}"
    ).encode("utf-8")


def sign_stage_attestation(
    wallet: Any,
    *,
    network: str,
    netuid: int,
    execution_mode: str,
    epoch: int,
    commit_start_block: int,
    deadline_block: int,
    epoch_manifest_digest: str,
    open_external: bool,
    burn_uid: int,
) -> str | None:
    """Cryptographically sign a pre-stage attestation using the Bittensor hotkey when available."""
    hk_obj = getattr(wallet, "hotkey", None)
    if hk_obj is None or not callable(getattr(hk_obj, "sign", None)):
        return None
    ss58 = getattr(hk_obj, "ss58_address", "")
    if not isinstance(ss58, str) or not ss58:
        return None
    msg = _stage_attestation_message(
        network=network,
        netuid=netuid,
        execution_mode=execution_mode,
        epoch=epoch,
        commit_start_block=commit_start_block,
        deadline_block=deadline_block,
        epoch_manifest_digest=epoch_manifest_digest,
        open_external=open_external,
        burn_uid=burn_uid,
        validator_hotkey=ss58,
    )
    sig = hk_obj.sign(msg)
    return sig.hex() if isinstance(sig, (bytes, bytearray)) else str(sig)


def verify_stage_attestation_signature(
    hotkey_ss58: str,
    sig_hex: str,
    *,
    network: str,
    netuid: int,
    execution_mode: str,
    epoch: int,
    commit_start_block: int,
    deadline_block: int,
    epoch_manifest_digest: str,
    open_external: bool,
    burn_uid: int,
) -> bool:
    """Verify a Bittensor SR25519 hotkey signature over a pre-stage attestation payload."""
    try:
        try:
            from bittensor.keyfiles import Keypair
        except ImportError:
            from bittensor_wallet import Keypair  # type: ignore[import-not-found]

        kp = Keypair(ss58_address=str(hotkey_ss58))
        msg = _stage_attestation_message(
            network=network,
            netuid=netuid,
            execution_mode=execution_mode,
            epoch=epoch,
            commit_start_block=commit_start_block,
            deadline_block=deadline_block,
            epoch_manifest_digest=epoch_manifest_digest,
            open_external=open_external,
            burn_uid=burn_uid,
            validator_hotkey=str(hotkey_ss58),
        )
        return bool(kp.verify(msg, bytes.fromhex(str(sig_hex))))
    except Exception:
        return False


def load_db_stage_attestation(db_path: Path | str, epoch: int) -> dict[str, Any] | None:
    """Read and validate a trusted pre-stage attestation persisted inside a validator's SQLite DB."""
    p = Path(db_path)
    if not p.exists():
        return None
    with sqlite3.connect(p) as conn:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "stage_attestations" not in tables:
            return None
        cols = {r[1] for r in conn.execute("PRAGMA table_info(stage_attestations)")}
        if "signature_required" in cols:
            row = conn.execute(
                """
                SELECT commit_start_block, deadline_block, epoch_manifest_digest, open_external, burn_uid, signature_required
                FROM stage_attestations
                WHERE epoch = ?
                """,
                (int(epoch),),
            ).fetchone()
        else:
            row_legacy = conn.execute(
                """
                SELECT commit_start_block, deadline_block, epoch_manifest_digest, open_external, burn_uid
                FROM stage_attestations
                WHERE epoch = ?
                """,
                (int(epoch),),
            ).fetchone()
            row = (*row_legacy, 0) if row_legacy is not None else None
    if row is None:
        return None
    st, dl, dig, oext, buid, sig_req = row
    if (
        type(st) is not int
        or type(dl) is not int
        or st <= 0
        or dl < st
        or dl > _SQLITE_INT64_MAX
        or not _is_valid_utf8_text(dig)
        or not dig
        or type(oext) is not int
        or oext not in (0, 1)
        or type(buid) is not int
        or not (0 <= buid <= 65535)
        or type(sig_req) is not int
        or sig_req not in (0, 1)
    ):
        raise RuntimeError(f"corrupt_stage_attestation:{p}:epoch={epoch}")
    return {
        "epoch": int(epoch),
        "commit_start_block": int(st),
        "deadline_block": int(dl),
        "epoch_manifest_digest": str(dig),
        "open_external": bool(oext),
        "burn_uid": int(buid),
        "signature_required": bool(sig_req),
    }


def snapshot_stage_journal(path: Path, epoch: int, peer_dbs) -> dict[str, Any] | None:
    """Select one immutable recovery snapshot. Modern DB copies supersede the JSON mirror."""
    copies = set()
    for db in peer_dbs or ():
        if not Path(db).is_file():
            continue
        with contextlib.closing(sqlite3.connect(Path(db).resolve().as_uri() + "?mode=ro", uri=True)) as conn:
            conn.execute("BEGIN")
            if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='stage_payloads'").fetchone():
                row = conn.execute("SELECT payload FROM stage_payloads WHERE epoch=?", (epoch,)).fetchone()
                if row:
                    copies.add(row[0])
    if len(copies) > 1:
        raise RuntimeError("stage_journal_conflicting_db_snapshots")
    try:
        raw = copies.pop() if copies else path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise RuntimeError(f"corrupt_stage_journal:{path}:{exc}") from exc
    if not isinstance(data, dict):
        raise RuntimeError(f"corrupt_stage_journal:{path}")
    return data


def record_paired_stage_attestations(
    validators: list["CycleTitheValidator"],
    *,
    epoch: int,
    commit_start_block: int,
    deadline_block: int,
    epoch_manifest_digest: str,
    open_external: bool,
    burn_uid: int,
    recovery_payload: dict[str, Any] | None = None,
    paired_lock_grant: "_PairedLockGrant | None" = None,
) -> None:
    """Atomically persist trusted pre-stage digest attestations into EVERY peer validator's SQLite
    DB in ONE multi-DB transaction (`ATTACH DATABASE` + `BEGIN IMMEDIATE ... COMMIT`) BEFORE
    writing the mutable `paired_stage_journal_ep<N>.json` file!
    """
    ordered = sorted(validators, key=lambda v: str(v.db_path.resolve()))
    resolved_peers = tuple(str(v.db_path.resolve()) for v in ordered)
    if len(set(resolved_peers)) != len(resolved_peers) or len(resolved_peers) < 2:
        raise ValueError(f"invalid_paired_attestation_peers:{resolved_peers}")
    lock_ctx = (
        contextlib.nullcontext()
        if (
            isinstance(paired_lock_grant, _PairedLockGrant)
            and paired_lock_grant.active
            and paired_lock_grant.resolved_peers == resolved_peers
        )
        else coordinated_paired_locks(ordered)
    )
    with lock_ctx:
        conn = sqlite3.connect(ordered[0].db_path, isolation_level=None)
        try:
            aliases: list[tuple[str, str]] = [("main", resolved_peers[0])]
            for idx, v in enumerate(ordered[1:], start=1):
                alias = f"peer_{idx}"
                conn.execute(f"ATTACH DATABASE ? AS {alias}", (str(v.db_path),))
                aliases.append((alias, resolved_peers[idx]))
            for alias, peer_path in aliases:
                jm_row = conn.execute(f"PRAGMA {alias}.journal_mode").fetchone()
                jm = str(jm_row[0]).strip().lower() if jm_row and jm_row[0] is not None else ""
                if jm not in ("delete", "truncate", "persist"):
                    raise RuntimeError(f"paired_attestation_requires_rollback_journal_mode:{peer_path}:mode={jm!r}")
                conn.execute(f"PRAGMA {alias}.synchronous = FULL")
            conn.execute("BEGIN IMMEDIATE")
            for idx_a, (alias, peer_path) in enumerate(aliases):
                if conn.execute(f"SELECT 1 FROM {alias}.epochs WHERE epoch=?", (epoch,)).fetchone():
                    continue  # A partial retry must not resurrect a consumed attestation.
                peer_val_obj = ordered[idx_a]
                peer_can_sign = int(callable(getattr(getattr(peer_val_obj.wallet, "hotkey", None), "sign", None)))
                conn.execute(
                    f"""
                    CREATE TABLE IF NOT EXISTS {alias}.stage_attestations (
                        epoch INTEGER PRIMARY KEY,
                        commit_start_block INTEGER NOT NULL,
                        deadline_block INTEGER NOT NULL,
                        epoch_manifest_digest TEXT NOT NULL,
                        open_external INTEGER NOT NULL,
                        burn_uid INTEGER NOT NULL,
                        signature_required INTEGER NOT NULL DEFAULT 0,
                        created_at REAL NOT NULL
                    )
                    """
                )
                att_cols = {r[1] for r in conn.execute(f"PRAGMA {alias}.table_info(stage_attestations)")}
                if "signature_required" not in att_cols:
                    conn.execute(
                        f"ALTER TABLE {alias}.stage_attestations ADD COLUMN signature_required INTEGER NOT NULL DEFAULT 0"
                    )
                existing = conn.execute(
                    f"""
                    SELECT commit_start_block, deadline_block, epoch_manifest_digest, open_external, burn_uid
                    FROM {alias}.stage_attestations WHERE epoch = ?
                    """,
                    (int(epoch),),
                ).fetchone()
                want = (int(commit_start_block), int(deadline_block), str(epoch_manifest_digest), int(bool(open_external)), int(burn_uid))
                if existing is not None:
                    if tuple(existing) != want:
                        raise RuntimeError(f"conflicting_stage_attestation:{peer_path}:epoch={epoch}:{existing}!={want}")
                else:
                    conn.execute(
                        f"""
                        INSERT INTO {alias}.stage_attestations (
                            epoch, commit_start_block, deadline_block, epoch_manifest_digest,
                            open_external, burn_uid, signature_required, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (int(epoch), *want, peer_can_sign, time.time()),
                    )
                if recovery_payload is not None:
                    conn.execute(f"CREATE TABLE IF NOT EXISTS {alias}.stage_payloads(epoch INTEGER PRIMARY KEY, payload TEXT NOT NULL)")
                    conn.execute(f"INSERT OR IGNORE INTO {alias}.stage_payloads VALUES (?, ?)",
                                 (epoch, json.dumps(recovery_payload, sort_keys=True, allow_nan=False)))
                    saved = json.loads(conn.execute(f"SELECT payload FROM {alias}.stage_payloads WHERE epoch=?", (epoch,)).fetchone()[0])
                    if saved["epoch_manifest_digest"] != epoch_manifest_digest:
                        raise RuntimeError("conflicting_stage_payload")
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()


def verify_stage_journal_evidence(
    journal_file: Path,
    target_ep: int,
    *,
    expected_peer_dbs: list[Path | str] | None = None,
    expected_netuid: int | None = None,
    expected_execution_mode: str | None = "live",
    sealed_peer_dbs: set[str] | None = None,
    peer_parent_states: dict[str, tuple[int, str]] | None = None,
    sealed_peer_digests: dict[str, str] | None = None,
    sealed_peer_parents: dict[str, tuple[int, str]] | None = None,
    expected_manifest_digest: str | None = None,
    expected_task_ids: set[str] | None = None,
    expected_open_external: bool | None = None,
    expected_burn_uid: int | None = None,
    peer_trusted_attestations: dict[str, dict[str, Any]] | None = None,
    require_trusted_attestation: bool = False,
    expected_network: str | None = None,
    expected_peer_hotkeys: dict[str, str] | None = None,
) -> tuple[int, int, bool] | None:
    """Verify a runner-written `paired_stage_journal_ep<N>.json` via the SAME read-only recovery
    validator used by `import_journaled_preparation()` BEFORE authorizing `(start, deadline)` and
    manifest-bound `open_external` for write-once `scheduled_windows` publication!
    Returns `(start_block, deadline_block, open_external)` or `None` if no journal exists.
    An unsealed peer with an attestation needs its preparation payload
    before either live entry point can authorize a window.
    """
    jdata = snapshot_stage_journal(journal_file, target_ep, expected_peer_dbs if require_trusted_attestation else ())
    if jdata is None:
        if set(peer_trusted_attestations or {}) - (sealed_peer_dbs or set()):
            raise RuntimeError("missing_attested_stage_payload")
        return None
    jst, jdl, top_dig, entries = parse_stage_journal_header(jdata, target_ep=int(target_ep), journal_file=journal_file)
    if expected_manifest_digest is not None and top_dig != str(expected_manifest_digest):
        raise RuntimeError(
            f"conflicting_seal_and_journal_digest:{journal_file}:journal={top_dig}!=seal={expected_manifest_digest}"
        )
    if expected_peer_dbs is not None:
        exp_keys = sorted(str(Path(p).resolve()) for p in expected_peer_dbs)
        if sorted(str(k) for k in entries.keys()) != exp_keys:
            raise RuntimeError(
                f"stage_journal_roster_mismatch:{journal_file}:entries={sorted(entries.keys())}!={exp_keys}"
            )
    observed_open_ext: bool | None = None
    for peer_k, entry in entries.items():
        if not isinstance(peer_k, str) or not peer_k or not isinstance(entry, dict):
            raise RuntimeError(f"corrupt_stage_journal_entry:{journal_file}:peer={peer_k!r}")
        mode = entry.get("mode")
        if mode not in ("fresh", "sealed"):
            raise RuntimeError(f"corrupt_stage_journal_mode:{journal_file}:peer={peer_k}")
        is_peer_sealed = sealed_peer_dbs is not None and peer_k in sealed_peer_dbs
        if not is_peer_sealed and mode != "fresh":
            raise RuntimeError(f"stage_journal_unusable_for_unsealed_peer:{journal_file}:peer={peer_k}:mode={mode!r}")
        expected_peer_dig = top_dig
        sealed_p_tuple: tuple[int, str] | None = None
        if is_peer_sealed:
            if sealed_peer_digests is None or peer_k not in sealed_peer_digests:
                raise RuntimeError(f"stage_journal_missing_sealed_peer_digest:{journal_file}:peer={peer_k}")
            s_dig_p = sealed_peer_digests[peer_k]
            if not _is_valid_utf8_text(s_dig_p) or not s_dig_p:
                raise RuntimeError(f"stage_journal_missing_sealed_peer_digest:{journal_file}:peer={peer_k}")
            if s_dig_p != top_dig or entry.get("epoch_manifest_digest") != s_dig_p:
                raise RuntimeError(
                    f"conflicting_seal_and_journal_digest:{journal_file}:peer={peer_k}:journal={entry.get('epoch_manifest_digest')}!=seal={s_dig_p}"
                )
            expected_peer_dig = s_dig_p
            if sealed_peer_parents is None or peer_k not in sealed_peer_parents:
                raise RuntimeError(f"stage_journal_missing_sealed_peer_parent:{journal_file}:peer={peer_k}")
            sp = sealed_peer_parents[peer_k]
            if (
                not isinstance(sp, tuple)
                or len(sp) != 2
                or type(sp[0]) is not int
                or sp[0] < 0
                or sp[0] > _SQLITE_INT64_MAX
                or not _is_valid_utf8_text(sp[1])
            ):
                raise RuntimeError(f"stage_journal_invalid_sealed_peer_parent:{journal_file}:peer={peer_k}:{sp!r}")
            sealed_p_tuple = sp
        if mode == "fresh":
            expected_hk = (expected_peer_hotkeys or {}).get(peer_k)
            if expected_hk and entry.get("validator_hotkey") != expected_hk:
                raise RuntimeError(f"stage_journal_validator_identity_mismatch:{peer_k}")
            exp_p_ep: int | None = None
            exp_p_dig: str | None = None
            if not is_peer_sealed:
                if peer_parent_states is not None:
                    if peer_k not in peer_parent_states:
                        raise RuntimeError(f"stage_journal_missing_peer_parent_state:{journal_file}:peer={peer_k}")
                    exp_p_ep, exp_p_dig = peer_parent_states[peer_k]
            else:
                assert sealed_p_tuple is not None
                exp_p_ep, exp_p_dig = sealed_p_tuple
            try:
                _, m_body_v, _, _, _, _, _ = validate_journal_entry_recoverable(
                    entry,
                    epoch=int(target_ep),
                    commit_start_block=jst,
                    commit_deadline_block=jdl,
                    expected_manifest_digest=expected_peer_dig,
                    expected_task_ids=expected_task_ids,
                    expected_parent_epoch=exp_p_ep,
                    expected_parent_manifest_digest=exp_p_dig,
                    expected_netuid=expected_netuid,
                    expected_execution_mode=expected_execution_mode,
                    expected_open_external=expected_open_external,
                    expected_burn_uid=expected_burn_uid,
                )
            except (ValueError, RuntimeError) as exc:
                raise RuntimeError(f"corrupt_stage_journal_entry:{journal_file}:peer={peer_k}:{exc}") from exc
            peer_open = bool(m_body_v["open_external"])
        else:
            if type(entry.get("epoch")) is not int or entry["epoch"] != int(target_ep):
                raise RuntimeError(f"corrupt_stage_journal_entry_epoch:{journal_file}:peer={peer_k}")
            m_body = entry.get("manifest_body")
            if not isinstance(m_body, dict):
                raise RuntimeError(f"corrupt_stage_journal_missing_manifest:{journal_file}:peer={peer_k}")
            recomputed = _hash_manifest_body(m_body)
            if entry.get("epoch_manifest_digest") != expected_peer_dig or recomputed != expected_peer_dig:
                raise RuntimeError(
                    f"corrupt_stage_journal_manifest_digest:{journal_file}:peer={peer_k}:recomputed={recomputed}!=top={expected_peer_dig}"
                )
            if type(m_body.get("epoch")) is not int or m_body["epoch"] != int(target_ep):
                raise RuntimeError(f"corrupt_stage_journal_manifest_epoch:{journal_file}:peer={peer_k}")
            if expected_netuid is not None and (type(m_body.get("netuid")) is not int or m_body["netuid"] != int(expected_netuid)):
                raise RuntimeError(f"stage_journal_netuid_mismatch:{journal_file}:peer={peer_k}")
            if expected_execution_mode is not None and m_body.get("execution_mode") != str(expected_execution_mode):
                raise RuntimeError(f"stage_journal_mode_mismatch:{journal_file}:peer={peer_k}")
            if (m_body.get("commit_start_block"), m_body.get("deadline_block")) != (jst, jdl):
                raise RuntimeError(f"corrupt_stage_journal_manifest_window:{journal_file}:peer={peer_k}")
            if "open_external" not in m_body or type(m_body["open_external"]) is not bool:
                raise RuntimeError(f"corrupt_stage_journal_missing_open_external:{journal_file}:peer={peer_k}")
            peer_open = bool(m_body["open_external"])
            if expected_open_external is not None and peer_open != bool(expected_open_external):
                raise RuntimeError(
                    f"conflicting_seal_and_journal_policy:{journal_file}:peer={peer_k}:journal={peer_open}!=seal={expected_open_external}"
                )
            if expected_burn_uid is not None and (
                type(m_body.get("burn_uid")) is not int or m_body["burn_uid"] != int(expected_burn_uid)
            ):
                raise RuntimeError(f"stage_journal_burn_uid_mismatch:{journal_file}:peer={peer_k}")
            if is_peer_sealed:
                assert sealed_p_tuple is not None
                if (m_body.get("parent_epoch"), m_body.get("parent_manifest_digest")) != sealed_p_tuple:
                    raise RuntimeError(f"stage_journal_sealed_parent_mismatch:{journal_file}:peer={peer_k}")
        if observed_open_ext is None:
            observed_open_ext = peer_open
        elif observed_open_ext != peer_open:
            raise RuntimeError(f"stage_journal_peer_policy_disagreement:{journal_file}:peer={peer_k}")
        # Authenticate unsealed journal entries against SQLite-persisted `stage_attestations`
        # (and cryptographic hotkey signature when present) so a mutable JSON file alone can NEVER
        # authorize fabricated rewards or write-once window publication!
        peer_burn_uid = int(entry["manifest_body"]["burn_uid"])
        att_sig_required = False
        if not is_peer_sealed and (require_trusted_attestation or peer_trusted_attestations is not None):
            att = (peer_trusted_attestations or {}).get(peer_k)
            if att is None:
                raise RuntimeError(f"stage_journal_unauthenticated_digest:{journal_file}:peer={peer_k}")
            if (
                int(att["commit_start_block"]) != jst
                or int(att["deadline_block"]) != jdl
                or str(att["epoch_manifest_digest"]) != top_dig
                or bool(att["open_external"]) != peer_open
                or int(att["burn_uid"]) != peer_burn_uid
            ):
                raise RuntimeError(
                    f"stage_journal_attestation_mismatch:{journal_file}:peer={peer_k}:att={att}"
                )
            att_sig_required = bool(att.get("signature_required", False))
        raw_sig = entry.get("hotkey_signature")
        if raw_sig is None and att_sig_required:
            raise RuntimeError(f"stage_journal_missing_signature:{journal_file}:peer={peer_k}")
        if raw_sig is not None:
            if not isinstance(raw_sig, str) or not raw_sig:
                raise RuntimeError(f"stage_journal_invalid_signature:{journal_file}:peer={peer_k}")
            sig_hk = (expected_peer_hotkeys or {}).get(peer_k) or str(entry.get("validator_hotkey") or "")
            if att_sig_required and (not sig_hk or expected_network is None or expected_netuid is None or expected_execution_mode is None):
                raise RuntimeError(f"stage_journal_invalid_signature:{journal_file}:peer={peer_k}")
            if sig_hk and expected_network is not None and expected_netuid is not None and expected_execution_mode is not None:
                if not verify_stage_attestation_signature(
                    sig_hk,
                    raw_sig,
                    network=str(expected_network),
                    netuid=int(expected_netuid),
                    execution_mode=str(expected_execution_mode),
                    epoch=int(target_ep),
                    commit_start_block=jst,
                    deadline_block=jdl,
                    epoch_manifest_digest=top_dig,
                    open_external=peer_open,
                    burn_uid=peer_burn_uid,
                ):
                    raise RuntimeError(f"stage_journal_invalid_signature:{journal_file}:peer={peer_k}")
    assert observed_open_ext is not None
    return jst, jdl, observed_open_ext


def verify_stage_journal_window(
    journal_file: Path,
    target_ep: int,
    *,
    expected_peer_dbs: list[Path | str] | None = None,
    expected_netuid: int | None = None,
    expected_execution_mode: str | None = "live",
    sealed_peer_dbs: set[str] | None = None,
    peer_parent_states: dict[str, tuple[int, str]] | None = None,
    sealed_peer_digests: dict[str, str] | None = None,
    sealed_peer_parents: dict[str, tuple[int, str]] | None = None,
    expected_manifest_digest: str | None = None,
    expected_task_ids: set[str] | None = None,
    expected_open_external: bool | None = None,
    expected_burn_uid: int | None = None,
) -> tuple[int, int] | None:
    """Verify a runner-written `paired_stage_journal_ep<N>.json` and return `(start, deadline)`."""
    ev = verify_stage_journal_evidence(
        journal_file,
        target_ep,
        expected_peer_dbs=expected_peer_dbs,
        expected_netuid=expected_netuid,
        expected_execution_mode=expected_execution_mode,
        sealed_peer_dbs=sealed_peer_dbs,
        peer_parent_states=peer_parent_states,
        sealed_peer_digests=sealed_peer_digests,
        sealed_peer_parents=sealed_peer_parents,
        expected_manifest_digest=expected_manifest_digest,
        expected_task_ids=expected_task_ids,
        expected_open_external=expected_open_external,
        expected_burn_uid=expected_burn_uid,
    )
    return (ev[0], ev[1]) if ev is not None else None


class _PairedLockGrant:
    """Opaque live coordinator token proving ALL paired peer submit locks are currently held."""

    __slots__ = ("resolved_peers", "active")

    def __init__(self, resolved_peers: tuple[str, ...]) -> None:
        self.resolved_peers = tuple(resolved_peers)
        self.active = True


@contextlib.contextmanager
def coordinated_paired_locks(validators: list["CycleTitheValidator"]):
    """Acquire ALL paired validators' submit locks in canonical path order (deadlock-free)
    and yield an active `_PairedLockGrant` valid ONLY while every peer lock is held.
    """
    if len(validators) < 2:
        raise ValueError("paired_coordination_requires_at_least_two_validators")
    ordered = sorted(validators, key=lambda v: str(v.db_path.resolve()))
    resolved = tuple(str(v.db_path.resolve()) for v in ordered)
    if len(set(resolved)) != len(resolved):
        raise ValueError(f"paired_round_requires_distinct_peer_dbs:{resolved}")
    grant = _PairedLockGrant(resolved_peers=resolved)
    with contextlib.ExitStack() as stack:
        for v in ordered:
            stack.enter_context(v._validator_submit_lock())
        try:
            yield grant
        finally:
            grant.active = False


def bind_paired_validators(validators: list["CycleTitheValidator"], decision_dir: Path | str) -> dict[str, Any]:
    """Atomically install/verify durable paired roster policy across ALL peer SQLite DBs in ONE
    multi-database SQLite transaction (`ATTACH DATABASE` + `BEGIN IMMEDIATE ... COMMIT`, atomic
    master-journal commit) while holding ALL peer submit locks in canonical path order.

    Enforces SQLite's crash-atomicity preconditions on EVERY attached DB BEFORE starting the
    transaction: durable rollback journal mode (`delete`/`truncate`/`persist` — rejecting WAL,
    memory, or off) AND `synchronous >= FULL` (`>= 2`).
    """
    ordered = sorted(validators, key=lambda v: str(v.db_path.resolve()))
    resolved_peers = [str(v.db_path.resolve()) for v in ordered]
    if len(set(resolved_peers)) != len(resolved_peers) or len(resolved_peers) < 2:
        raise ValueError(f"invalid_paired_policy_distinct_peers:{resolved_peers}")
    if any(not v.chain.offline for v in ordered):
        peer_hotkeys = [str(v.validator_hotkey or "") for v in ordered]
        if any(not hk for hk in peer_hotkeys) or len(set(peer_hotkeys)) != len(peer_hotkeys):
            raise ValueError(f"paired_validators_require_distinct_hotkeys:{peer_hotkeys}")
    policy = {
        "peer_dbs": resolved_peers,
        "decision_dir": str(Path(decision_dir).resolve()),
    }
    policy_json = json.dumps(policy, sort_keys=True)
    with coordinated_paired_locks(ordered):
        conn = sqlite3.connect(ordered[0].db_path, isolation_level=None)
        try:
            aliases: list[tuple[str, str]] = [("main", resolved_peers[0])]
            for idx, v in enumerate(ordered[1:], start=1):
                alias = f"peer_{idx}"
                conn.execute(f"ATTACH DATABASE ? AS {alias}", (str(v.db_path),))
                aliases.append((alias, resolved_peers[idx]))
            # Verify crash-atomicity preconditions on EVERY attached DB BEFORE BEGIN IMMEDIATE:
            # SQLite cross-file master-journal atomicity requires rollback journal mode (NOT WAL/memory/off)
            # and synchronous >= FULL (2).
            for alias, peer_path in aliases:
                jm_row = conn.execute(f"PRAGMA {alias}.journal_mode").fetchone()
                jm = str(jm_row[0]).strip().lower() if jm_row and jm_row[0] is not None else ""
                if jm not in ("delete", "truncate", "persist"):
                    raise RuntimeError(
                        f"paired_bind_requires_rollback_journal_mode:{peer_path}:mode={jm!r}"
                    )
                conn.execute(f"PRAGMA {alias}.synchronous = FULL")
                sync_row = conn.execute(f"PRAGMA {alias}.synchronous").fetchone()
                sync_val = int(sync_row[0]) if sync_row and sync_row[0] is not None else -1
                if sync_val < 2:
                    raise RuntimeError(
                        f"paired_bind_requires_full_synchronous:{peer_path}:synchronous={sync_val}"
                    )
            conn.execute("BEGIN IMMEDIATE")
            for alias, peer_path in aliases:
                row = conn.execute(f"SELECT value FROM {alias}.meta WHERE key = 'paired_policy_json'").fetchone()
                if row is not None:
                    if not row[0]:
                        raise RuntimeError(f"corrupt_paired_policy_metadata:{peer_path}:empty_value")
                    try:
                        prev = json.loads(row[0])
                    except Exception as exc:
                        raise RuntimeError(f"corrupt_paired_policy_metadata:{peer_path}:{exc}") from exc
                    if (
                        not isinstance(prev, dict)
                        or not isinstance(prev.get("peer_dbs"), list)
                        or len(set(str(p) for p in prev["peer_dbs"])) != len(prev["peer_dbs"])
                        or len(prev["peer_dbs"]) < 2
                        or peer_path not in [str(p) for p in prev["peer_dbs"]]
                        or not prev.get("decision_dir")
                    ):
                        raise RuntimeError(f"invalid_paired_policy_metadata:{peer_path}")
                    if (
                        sorted(str(p) for p in prev["peer_dbs"]) != policy["peer_dbs"]
                        or str(prev["decision_dir"]) != policy["decision_dir"]
                    ):
                        raise ValueError(f"paired_policy_roster_conflict:{peer_path}:existing={prev}!=new={policy}")
                else:
                    conn.execute(
                        f"INSERT INTO {alias}.meta (key, value) VALUES ('paired_policy_json', ?)",
                        (policy_json,),
                    )
            conn.execute("COMMIT")
            return policy
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()


def _normalize_terminal_outcome(raw: str | Exception) -> str:
    """Map any rejection/exception to a fixed, host-independent deterministic outcome code.

    Never export raw compiler output, temporary paths, trap backtraces or
    formatted score details into consensus records or signed receipt fields.
    """
    if isinstance(raw, SandboxSecurityError):
        prefix = str(raw).split(":", 1)[0].strip()
        if prefix and all(ch.isascii() and (ch.islower() or ch.isdigit() or ch == "_") for ch in prefix):
            return prefix
        return "sandbox_security_error"
    if isinstance(raw, SandboxBuildError):
        prefix = str(raw).split(":", 1)[0].strip()
        known_build = {
            "cargo_failed": "cargo_failed",
            "cargo_timeout": "cargo_timeout",
            "missing_wasm_output": "missing_wasm_output",
            "wasm_output_too_large": "wasm_output_too_large",
            "cached_wasm_too_large": "wasm_output_too_large",
        }
        return known_build.get(prefix, "sandbox_build_error")
    text = str(raw or "").strip()
    head = text.split(":", 1)[0].split("(", 1)[0].strip().lower()
    cleaned = "".join(ch if (ch.isascii() and (ch.isalnum() or ch == "_")) else "_" for ch in head).strip("_")
    return cleaned or "rejected"


def _seal_receipt_fields(evaluations: list[dict], rejections: list[dict], reserve: float) -> dict:
    """Canonicalize every reason at the last boundary before signing.

    Normalize copies once for both the exported summary and the digest. On read
    the validator hashes the stored fields verbatim, so edits are never silently
    normalized away.
    """
    return {
        "evaluations": [
            {**r, "reject_reason": _normalize_terminal_outcome(r["reject_reason"]) if r["reject_reason"] else ""}
            for r in evaluations
        ],
        "rejections": [{**r, "reason": _normalize_terminal_outcome(r["reason"])} for r in rejections],
        "w_burn": round(reserve, 6),
    }


def default_state_dir() -> Path:
    env_dir = os.environ.get("CYCLETITHE_STATE_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    xdg = os.environ.get("XDG_DATA_HOME", "").strip()
    base = Path(xdg) if xdg else (Path.home() / ".local" / "share")
    return base / "cycletithe"


def _is_public_ip_host(host: str) -> bool:
    clean = host.strip().strip("[]")
    try:
        ip = ipaddress.ip_address(clean)
    except ValueError:
        return False
    return bool(ip.is_global)


class CycleTitheValidator:
    """Bittensor validator enforcing verifiable WASM frontier improvements."""

    def __init__(
        self,
        chain: CycleTitheChainClient,
        wallet: Any = None,
        db_path: Path | str | None = None,
        s_target: float = 2.0,
        decay: float = 0.97,
        tick_eps: float = 0.005,
        delta_floor: float = 0.02,
        cooldown_epochs: int = 2,
        burn_uid: int = 0,
        tasks_root: Path | None = None,
        cache_dir: Path | str | None = None,
        local_axon_host_map: dict[str, str] | None = None,
        local_axon_allowlist: dict[tuple[str, str, int], str] | None = None,
        allow_private_axons: bool = False,
        require_pinned_contracts: bool | None = None,
        allow_host_compile: bool | None = None,
        trusted_compile_hotkeys: set[str] | list[str] | None = None,
        open_external: bool | None = None,
        compile_timeout_sec: int = 60,
        paired_decision_path: Path | str | None = None,
        require_paired_policy: bool | None = None,
        legacy_migration_cutoff: int | None = None,
    ) -> None:
        self.chain = chain
        self.wallet = wallet
        self.validator_hotkey = (
            wallet.hotkey.ss58_address if wallet is not None else "validator-offline"
        )
        self.execution_mode = "offline" if self.chain.offline else "live"
        if db_path is not None:
            self.db_path = Path(db_path)
        elif self.chain.offline:
            self.db_path = default_state_dir() / f"validator_offline_n{self.chain.netuid}.db"
        else:
            hk_tag = hashlib.sha256(self.validator_hotkey.encode("utf-8")).hexdigest()[:8]
            self.db_path = default_state_dir() / f"validator_live_{self.chain.network}_n{self.chain.netuid}_{hk_tag}.db"
        self.s_target = float(s_target)
        self.decay = float(decay)
        self.tick_eps = float(tick_eps)
        self.delta_floor = float(delta_floor)
        self.cooldown_epochs = int(cooldown_epochs)
        self.burn_uid = int(burn_uid)
        self.local_axon_host_map = dict(local_axon_host_map or {})
        self.local_axon_allowlist: dict[tuple[str, str, int], str] = {
            (str(hk), str(ip), int(port)): str(target)
            for (hk, ip, port), target in (local_axon_allowlist or {}).items()
        }
        self.allow_private_axons = bool(allow_private_axons or self.chain.offline)
        self.require_pinned_contracts = (
            bool(require_pinned_contracts)
            if require_pinned_contracts is not None
            else (not self.chain.offline and tasks_root is None)
        )
        self.allow_host_compile = (
            bool(allow_host_compile)
            if allow_host_compile is not None
            else (self.chain.offline or os.environ.get("CYCLETITHE_ALLOW_HOST_COMPILE", "").strip() == "1")
        )
        env_trusted = [h.strip() for h in os.environ.get("CYCLETITHE_TRUSTED_COMPILE_HOTKEYS", "").split(",") if h.strip()]
        self.trusted_compile_hotkeys: set[str] | None = (
            set(trusted_compile_hotkeys)
            if trusted_compile_hotkeys is not None
            else (set(env_trusted) if env_trusted else None)
        )
        # Resolve build wrapper backend ONCE at initialization (never silently fall back to host later)
        self._resolved_build_wrapper: str = os.environ.get("CYCLETITHE_BUILD_WRAPPER", "").strip()
        if open_external is not None and not isinstance(open_external, bool):
            raise TypeError(f"invalid_boolean_flag:open_external={open_external!r}")
        self.open_external: bool | None = open_external
        self.compile_timeout_sec: int = max(1, int(compile_timeout_sec))
        self.paired_decision_path: Path | None = Path(paired_decision_path) if paired_decision_path is not None else None
        self.require_paired_policy: bool = (
            bool(require_paired_policy)
            if require_paired_policy is not None
            else (os.environ.get("CYCLETITHE_REQUIRE_PAIRED_POLICY", "").strip() == "1")
        )
        if legacy_migration_cutoff is not None and (
            isinstance(legacy_migration_cutoff, bool)
            or not isinstance(legacy_migration_cutoff, int)
            or legacy_migration_cutoff < 0
        ):
            raise ValueError(f"invalid_legacy_migration_cutoff:{legacy_migration_cutoff!r}")
        self._legacy_migration_cutoff: int | None = legacy_migration_cutoff
        self._hydrated_parent_manifest_digest: str = ""
        self._hydration_integrity_error: Exception | None = None
        # Private bounded validator-local registry of opaque prepared transitions bound to DB identity & mode
        self._prepared_transitions: dict[str, dict[str, Any]] = {}
        self.cache_dir = (
            Path(cache_dir)
            if cache_dir is not None
            else (Path(__file__).resolve().parent.parent.parent / ".cache_wasm")
        )

        self.tasks: dict[str, TaskSpec] = (
            load_tasks(tasks_root, require_pinned=self.require_pinned_contracts)
            if tasks_root is not None
            else load_tasks(require_pinned=self.require_pinned_contracts)
        )
        self.meter = DeterministicWasmMeter()
        self.ref_wasm: dict[str, bytes] = {}
        self.champion_wasm: dict[str, bytes] = {}
        # Archive of distinct admitted champion WASM binaries per task (blocks cross-epoch A/B ping-pong)
        self.champion_archive: dict[str, list[tuple[str, bytes]]] = {tid: [] for tid in self.tasks}
        # Permanent set of previously paid (task_id -> set[wasm_sha256]) separate from bounded K=8 archive
        self.paid_binaries: dict[str, set[str]] = {tid: set() for tid in self.tasks}
        self.prior_frontiers: dict[str, float] = {tid: 0.0 for tid in self.tasks}
        # Authoritative cooldowns keyed by (task_id -> {hotkey: blocked_through_epoch})
        self.hotkey_cooldowns: dict[str, dict[str, int]] = {tid: {} for tid in self.tasks}
        # Legacy UID view kept for inspection compatibility
        self.cooldowns: dict[str, dict[int, int]] = {tid: {} for tid in self.tasks}
        self.history_advances: list[FrontierAdvance] = []
        # Map commit_hash -> first epoch where this commit was finalized
        self.seen_commit_epochs: dict[str, int] = {}
        self.seen_commit_hashes: set[str] = set()
        self._hydrated_parent_epoch: int = 0

        self._init_db()
        self._hydrate_from_db()

    def _init_db(self) -> None:
        """Initialize/migrate schema, bind identity metadata, validate cutoff & covered receipts,
        and apply legacy NULL `bounty_weight` backfill strictly inside ONE `BEGIN IMMEDIATE`
        transaction (NEVER using `executescript`, which implicitly commits). Any validation failure
        rolls back BOTH DDL schema changes AND row mutations cleanly!
        """
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.db_path, isolation_level=None)
        try:
            conn.execute("BEGIN IMMEDIATE")
            for ddl_stmt in (
                """
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS epochs (
                    epoch INTEGER PRIMARY KEY,
                    drand_round INTEGER,
                    drand_sig TEXT,
                    audit_digest TEXT,
                    w_burn REAL,
                    receipt_json TEXT,
                    created_at REAL,
                    deadline_block INTEGER DEFAULT 0,
                    submission_status TEXT DEFAULT 'submitted',
                    submit_result_json TEXT DEFAULT '{}',
                    u16_weights_json TEXT DEFAULT '{}',
                    paired_roster_json TEXT DEFAULT ''
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS evaluations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    epoch INTEGER,
                    task_id TEXT,
                    uid INTEGER,
                    hotkey TEXT,
                    commit_hash TEXT,
                    parity_ok INTEGER,
                    mean_log_gain REAL,
                    min_log_gain REAL,
                    accepted_gate INTEGER,
                    reject_reason TEXT,
                    cand_costs_json TEXT,
                    cand_fuel_sum INTEGER,
                    ref_fuel_sum INTEGER,
                    peak_pages INTEGER
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS advances (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    epoch INTEGER,
                    task_id TEXT,
                    uid INTEGER,
                    hotkey TEXT,
                    commit_block INTEGER DEFAULT 0,
                    artifact_hash TEXT DEFAULT '',
                    delta REAL,
                    commit_hash TEXT,
                    prev_frontier REAL,
                    new_frontier REAL,
                    bounty_weight REAL
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS cooldowns (
                    task_id TEXT,
                    uid INTEGER,
                    remaining INTEGER,
                    PRIMARY KEY (task_id, uid)
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS hotkey_cooldowns (
                    task_id TEXT,
                    hotkey TEXT,
                    blocked_through_epoch INTEGER,
                    PRIMARY KEY (task_id, hotkey)
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS seen_commits (
                    commit_hash TEXT PRIMARY KEY,
                    epoch INTEGER,
                    task_id TEXT,
                    hotkey TEXT,
                    outcome TEXT
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS champions (
                    task_id TEXT PRIMARY KEY,
                    wasm_bytes BLOB
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS champion_archive (
                    task_id TEXT,
                    wasm_sha256 TEXT,
                    first_epoch INTEGER,
                    wasm_bytes BLOB,
                    PRIMARY KEY (task_id, wasm_sha256)
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS paid_binaries (
                    task_id TEXT,
                    wasm_sha256 TEXT,
                    first_epoch INTEGER,
                    PRIMARY KEY (task_id, wasm_sha256)
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS weights_history (
                    epoch INTEGER,
                    uid INTEGER,
                    weight REAL,
                    PRIMARY KEY (epoch, uid)
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS compile_strikes (
                    commit_hash TEXT PRIMARY KEY,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT NOT NULL DEFAULT ''
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS joint_decisions (
                    epoch INTEGER PRIMARY KEY,
                    payload TEXT NOT NULL
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS stage_payloads (
                    epoch INTEGER PRIMARY KEY,
                    payload TEXT NOT NULL
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS stage_attestations (
                    epoch INTEGER PRIMARY KEY,
                    commit_start_block INTEGER NOT NULL,
                    deadline_block INTEGER NOT NULL,
                    epoch_manifest_digest TEXT NOT NULL,
                    open_external INTEGER NOT NULL,
                    burn_uid INTEGER NOT NULL,
                    signature_required INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL
                )
                """,
            ):
                conn.execute(ddl_stmt)

            # Forward-migrate existing DBs inside the SAME transactional DDL scope
            ep_cols = {row[1] for row in conn.execute("PRAGMA table_info(epochs)")}
            for col, ddl in (
                ("deadline_block", "INTEGER DEFAULT 0"),
                ("submission_status", "TEXT DEFAULT 'submitted'"),
                ("submit_result_json", "TEXT DEFAULT '{}'"),
                ("u16_weights_json", "TEXT DEFAULT '{}'"),
                ("paired_roster_json", "TEXT DEFAULT ''"),
            ):
                if col not in ep_cols:
                    conn.execute(f"ALTER TABLE epochs ADD COLUMN {col} {ddl}")

            adv_cols = {row[1] for row in conn.execute("PRAGMA table_info(advances)")}
            if "bounty_weight" not in adv_cols:
                conn.execute("ALTER TABLE advances ADD COLUMN bounty_weight REAL")

            # Bind DB strictly to (network, netuid, execution_mode, validator_hotkey) before hydration.
            # Populated legacy DBs (ANY state-bearing table nonempty) missing ANY identity key MUST NOT be adopted.
            meta = dict(conn.execute("SELECT key, value FROM meta").fetchall())
            row_counts = sum(
                int(conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])
                for tbl in STATE_BEARING_TABLES
            )
            required_identity = {
                "network": str(self.chain.network),
                "netuid": str(self.chain.netuid),
                "execution_mode": self.execution_mode,
                "validator_hotkey": self.validator_hotkey,
            }
            if row_counts > 0:
                missing_keys = [k for k in required_identity if k not in meta]
                if missing_keys:
                    raise RuntimeError(f"db_missing_identity_metadata:{','.join(sorted(missing_keys))}")
            if "netuid" in meta and int(meta["netuid"]) != int(self.chain.netuid):
                raise RuntimeError(
                    f"db_netuid_mismatch:db={meta['netuid']}!=client={self.chain.netuid}"
                )
            if "network" in meta and meta["network"] != str(self.chain.network):
                raise RuntimeError(
                    f"db_network_mismatch:db={meta['network']}!=client={self.chain.network}"
                )
            if "execution_mode" in meta and meta["execution_mode"] != self.execution_mode:
                raise RuntimeError(
                    f"db_mode_mismatch:db={meta['execution_mode']}!=client={self.execution_mode}"
                )
            if "validator_hotkey" in meta and meta["validator_hotkey"] != self.validator_hotkey:
                raise RuntimeError(
                    f"db_hotkey_mismatch:db={meta['validator_hotkey']}!=client={self.validator_hotkey}"
                )
            if row_counts == 0:
                for k_id, v_id in required_identity.items():
                    conn.execute("INSERT OR IGNORE INTO meta (key, value) VALUES (?, ?)", (k_id, v_id))
                conn.execute(
                    "INSERT OR IGNORE INTO meta (key, value) VALUES ('legacy_manifest_cutoff_epoch', '0')"
                )
            elif "legacy_manifest_cutoff_epoch" not in meta:
                # NEVER infer a legacy cutoff from missing `manifest_body` rows!
                # Reject missing checkpoint INSIDE `BEGIN IMMEDIATE` so DDL & metadata roll back cleanly!
                if self._legacy_migration_cutoff is None:
                    raise RuntimeError(f"hydrated_missing_legacy_cutoff_checkpoint:{self.db_path}")
                prev_schema = str(meta.get("schema_version") or "")
                if prev_schema not in ("", "1", "2"):
                    raise RuntimeError(
                        f"legacy_migration_not_allowed_on_schema_v{prev_schema}:{self.db_path}"
                    )
                tip_row = conn.execute("SELECT MAX(epoch) FROM epochs").fetchone()
                max_sealed_ep = int(tip_row[0]) if tip_row and tip_row[0] is not None else 0
                if self._legacy_migration_cutoff > max_sealed_ep:
                    raise ValueError(
                        f"legacy_migration_cutoff_exceeds_tip:{self._legacy_migration_cutoff}>{max_sealed_ep}"
                    )
                for ep_r, rj_r in conn.execute(
                    "SELECT epoch, receipt_json FROM epochs WHERE epoch <= ? ORDER BY epoch ASC",
                    (int(self._legacy_migration_cutoff),),
                ):
                    if not isinstance(rj_r, str) or not rj_r.strip():
                        raise RuntimeError(f"hydrated_corrupt_covered_receipt:{self.db_path}:epoch={ep_r}")
                    try:
                        p_rec = json.loads(rj_r)
                    except Exception as exc:
                        raise RuntimeError(f"hydrated_corrupt_covered_receipt:{self.db_path}:epoch={ep_r}:{exc}") from exc
                    if not isinstance(p_rec, dict):
                        raise RuntimeError(f"hydrated_corrupt_covered_receipt:{self.db_path}:epoch={ep_r}:not_dict")
                    if "manifest_body" in p_rec:
                        raise ValueError(f"legacy_migration_cutoff_covers_modern_epoch:{ep_r}")
                conn.execute(
                    "INSERT INTO meta (key, value) VALUES ('legacy_manifest_cutoff_epoch', ?)",
                    (str(int(self._legacy_migration_cutoff)),),
                )
            conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('schema_version', ?)", (SCHEMA_VERSION,))
            # Validate stored/migrated `legacy_manifest_cutoff_epoch`, tip, and EVERY covered receipt
            # strictly inside THIS single `BEGIN IMMEDIATE` transaction BEFORE any legacy backfill!
            eff_cutoff_int = validate_db_cutoff_and_identity(
                conn,
                self.db_path,
                expected_network=str(self.chain.network),
                expected_netuid=int(self.chain.netuid),
                expected_execution_mode=self.execution_mode,
                expected_validator_hotkey=self.validator_hotkey,
                require_populated_identity=True,
            )
            if eff_cutoff_int > 0:
                legacy_freeze = {
                    "int8_quant_dot": 0.25,
                    "json_ndjson_scan": 0.20,
                    "merkle_blake3_batch": 0.15,
                    "rle_delta_codec": 0.15,
                    "int4_kv_cache_dequant": 0.25,
                }
                for tid_l, bw_l in legacy_freeze.items():
                    conn.execute(
                        "UPDATE advances SET bounty_weight = ? WHERE task_id = ? AND bounty_weight IS NULL AND epoch <= ?",
                        (bw_l, tid_l, eff_cutoff_int),
                    )
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def _hydrate_from_db(self) -> None:
        """Recover full-precision ledger history, archive, cooldowns, seen commits, and parent epoch in ONE read tx,
        enforcing the explicit `legacy_manifest_cutoff_epoch` checkpoint and verifying materialized consensus rows
        (`advances`, full 5-tuple `seen_commits`, `hotkey_cooldowns`, `paid_binaries`, `champions`, `champion_archive`)
        against cryptographically verified sealed `manifest_body` digests.
        """
        conn = sqlite3.connect(self.db_path, isolation_level=None)
        try:
            conn.execute("BEGIN DEFERRED")
            cutoff_row = conn.execute(
                "SELECT value FROM meta WHERE key = 'legacy_manifest_cutoff_epoch'"
            ).fetchone()
            if cutoff_row is None or cutoff_row[0] is None:
                raise RuntimeError(f"hydrated_missing_legacy_cutoff_checkpoint:{self.db_path}")
            try:
                legacy_cutoff = int(str(cutoff_row[0]))
            except Exception as exc:
                raise RuntimeError(f"hydrated_corrupt_legacy_cutoff_checkpoint:{cutoff_row[0]!r}") from exc
            if legacy_cutoff < 0:
                raise RuntimeError(f"hydrated_corrupt_legacy_cutoff_checkpoint:{legacy_cutoff}")

            epoch_rows = conn.execute(
                "SELECT epoch, receipt_json FROM epochs ORDER BY epoch ASC"
            ).fetchall()
            # Validate stored `legacy_manifest_cutoff_epoch` against the retained tip AND modern receipts
            # on EVERY startup BEFORE classifying any epoch as legacy!
            for ep_r, _ in epoch_rows:
                if type(ep_r) is not int:
                    raise RuntimeError(f"hydrated_invalid_epoch_key_type:{ep_r!r}")
            max_retained_ep = max((ep_r for ep_r, _ in epoch_rows), default=0)
            if legacy_cutoff > max_retained_ep:
                raise RuntimeError(
                    f"hydrated_corrupt_legacy_cutoff_exceeds_tip:{legacy_cutoff}>{max_retained_ep}"
                )
            for ep_r, rj_r in epoch_rows:
                if ep_r <= legacy_cutoff:
                    if not isinstance(rj_r, str) or not rj_r.strip():
                        raise RuntimeError(f"hydrated_corrupt_covered_receipt:{self.db_path}:epoch={ep_r}")
                    try:
                        p_chk = json.loads(rj_r)
                    except Exception as exc:
                        raise RuntimeError(f"hydrated_corrupt_covered_receipt:{self.db_path}:epoch={ep_r}:{exc}") from exc
                    if not isinstance(p_chk, dict):
                        raise RuntimeError(f"hydrated_corrupt_covered_receipt:{self.db_path}:epoch={ep_r}:not_dict")
                    if "manifest_body" in p_chk:
                        raise RuntimeError(
                            f"hydrated_legacy_cutoff_covers_modern_epoch:{ep_r}<={legacy_cutoff}"
                        )
            all_sealed_epochs: set[int] = set()
            verified_advances_by_ep: dict[int, list[FrontierAdvance]] = {}
            verified_seen_rows_by_ep: dict[int, dict[str, tuple[str, str, str]]] = {}
            latest_verified_ep = 0
            latest_verified_hcd: dict[str, dict[str, int]] | None = None
            latest_verified_pb: dict[str, set[str]] | None = None
            latest_verified_champ_hashes: dict[str, str] | None = None
            latest_verified_archive_hashes: dict[str, list[str]] | None = None
            prev_ep = 0
            prev_dig = ""

            revoked_history: set[tuple[str, str]] = set()
            for ep_raw, rj in epoch_rows:
                ep = int(ep_raw)
                all_sealed_epochs.add(ep)
                is_modern = ep > legacy_cutoff
                rec: dict[str, Any] = {}
                if rj:
                    try:
                        parsed = json.loads(rj)
                        if isinstance(parsed, dict):
                            rec = parsed
                        elif is_modern:
                            raise ValueError("receipt_json_not_object")
                    except Exception as exc:
                        err = RuntimeError(f"hydrated_corrupt_receipt_json:epoch={ep}:{exc}")
                        if not self.chain.offline:
                            raise err from exc
                        self._hydration_integrity_error = self._hydration_integrity_error or err
                stored_dig = str(rec.get("epoch_manifest_digest") or "")
                m_body = rec.get("manifest_body")
                verified_dig_this_ep = ""

                if is_modern and not isinstance(m_body, dict):
                    err = RuntimeError(f"hydrated_missing_manifest_body:epoch={ep}:cutoff={legacy_cutoff}")
                    if not self.chain.offline:
                        raise err
                    self._hydration_integrity_error = self._hydration_integrity_error or err
                elif isinstance(m_body, dict):
                    re_dig = _hash_manifest_body(m_body)
                    manifest_ok = True
                    if not stored_dig or re_dig != stored_dig:
                        manifest_ok = False
                        err = ValueError(
                            f"hydrated_manifest_integrity_mismatch:epoch={ep}:recomputed={re_dig}!=stored={stored_dig or '<missing>'}"
                        )
                        if not self.chain.offline:
                            raise err
                        self._hydration_integrity_error = self._hydration_integrity_error or err
                    elif (
                        isinstance(m_body.get("epoch"), bool)
                        or not isinstance(m_body.get("epoch"), int)
                        or int(m_body["epoch"]) != ep
                    ):
                        manifest_ok = False
                        err = ValueError(f"hydrated_manifest_epoch_mismatch:epoch={ep}:body={m_body.get('epoch')}")
                        if not self.chain.offline:
                            raise err
                        self._hydration_integrity_error = self._hydration_integrity_error or err
                    else:
                        m_parent_ep = m_body.get("parent_epoch", -1)
                        m_parent_dig = str(m_body.get("parent_manifest_digest") or "")
                        if prev_ep == 0:
                            # First retained modern receipt MUST have genesis parent `(0, "")` (blocks deleted prefix!).
                            if (
                                isinstance(m_parent_ep, bool)
                                or not isinstance(m_parent_ep, int)
                                or int(m_parent_ep) != 0
                                or m_parent_dig != ""
                            ):
                                manifest_ok = False
                                err = RuntimeError(
                                    f"hydrated_parent_chain_mismatch:epoch={ep}:missing_prefix:manifest=({m_parent_ep},{m_parent_dig})"
                                )
                                if not self.chain.offline:
                                    raise err
                                self._hydration_integrity_error = self._hydration_integrity_error or err
                        else:
                            # Require exact parent link whenever predecessor is modern, predecessor had a digest,
                            # OR successor declares a non-empty parent_manifest_digest (blocks digest-strip downgrade!).
                            need_parent_dig = (prev_ep > legacy_cutoff) or bool(prev_dig) or bool(m_parent_dig)
                            if (
                                isinstance(m_parent_ep, bool)
                                or not isinstance(m_parent_ep, int)
                                or int(m_parent_ep) != prev_ep
                                or (need_parent_dig and (not prev_dig or m_parent_dig != prev_dig))
                            ):
                                manifest_ok = False
                                err = RuntimeError(
                                    f"hydrated_parent_chain_mismatch:epoch={ep}:manifest=({m_parent_ep},{m_parent_dig})!=prev=({prev_ep},{prev_dig})"
                                )
                                if not self.chain.offline:
                                    raise err
                                self._hydration_integrity_error = self._hydration_integrity_error or err

                    if manifest_ok:
                        verified_dig_this_ep = re_dig
                        ep_advs, ep_hcd, ep_pb, ep_tseen = self._derive_consensus_state_from_manifest(m_body)
                        revoked_history.update(_credit_revocations(m_body))
                        verified_advances_by_ep[ep] = ep_advs
                        verified_seen_rows_by_ep[ep] = ep_tseen
                        latest_verified_ep = ep
                        latest_verified_hcd = ep_hcd
                        latest_verified_pb = ep_pb
                        latest_verified_champ_hashes = (
                            dict(m_body["champion_hashes"])
                            if isinstance(m_body.get("champion_hashes"), dict)
                            else None
                        )
                        latest_verified_archive_hashes = (
                            {str(k): [str(x) for x in v] for k, v in m_body["archive_hashes"].items()}
                            if isinstance(m_body.get("archive_hashes"), dict)
                            else None
                        )
                else:
                    # Legitimate pre-v0.2 legacy epoch (ep <= legacy_cutoff)
                    verified_dig_this_ep = stored_dig

                prev_ep = ep
                # Never retain an unverified outer digest for a modern epoch!
                prev_dig = verified_dig_this_ep if is_modern else stored_dig

            self._hydrated_parent_epoch = prev_ep
            self._hydrated_parent_manifest_digest = prev_dig

            # Load materialized advances: ALWAYS reject orphan rows (even at empty tip!) and validate raw SQLite types!
            db_advances_by_ep: dict[int, list[FrontierAdvance]] = {}
            for row in conn.execute(
                """
                SELECT epoch, task_id, uid, hotkey, commit_block, artifact_hash,
                       delta, commit_hash, prev_frontier, new_frontier, bounty_weight
                FROM advances ORDER BY id ASC
                """
            ):
                ep, tid, uid, hk, blk, art, delta, chash, prev_f, new_f, bw = row
                if type(ep) is not int or type(uid) is not int:
                    raise RuntimeError(f"hydrated_invalid_advance_row_types:epoch={ep!r}:uid={uid!r}")
                if blk is not None and type(blk) is not int:
                    raise RuntimeError(f"hydrated_invalid_advance_commit_block_type:epoch={ep}:blk={blk!r}")
                if not isinstance(tid, str) or not tid or not isinstance(hk, str) or not hk or not isinstance(chash, str) or not chash:
                    raise RuntimeError(f"hydrated_invalid_advance_row_keys:epoch={ep}:tid={tid!r}:hk={hk!r}:chash={chash!r}")
                if art is not None and not isinstance(art, str):
                    raise RuntimeError(f"hydrated_invalid_advance_artifact_type:epoch={ep}:art={art!r}")
                if (
                    type(delta) not in (int, float)
                    or type(prev_f) not in (int, float)
                    or type(new_f) not in (int, float)
                    or not (math.isfinite(float(delta)) and math.isfinite(float(prev_f)) and math.isfinite(float(new_f)))
                    or (bw is not None and (type(bw) not in (int, float) or not math.isfinite(float(bw))))
                ):
                    raise RuntimeError(f"hydrated_invalid_advance_numeric_types:epoch={ep}")
                ep_i = int(ep)
                if ep_i not in all_sealed_epochs:
                    raise RuntimeError(f"hydrated_orphan_advance_row:epoch={ep_i}")
                if ep_i > legacy_cutoff and (bw is None or float(bw) <= 0.0):
                    raise RuntimeError(f"hydrated_missing_modern_advance_bounty_weight:epoch={ep_i}:bw={bw!r}")
                db_advances_by_ep.setdefault(ep_i, []).append(
                    FrontierAdvance(
                        epoch=ep_i,
                        task_id=tid,
                        uid=int(uid),
                        hotkey=hk,
                        commit_block=0 if blk is None else blk,
                        commit_hash=chash,
                        artifact_hash="" if art is None else art,
                        prev_frontier=float(prev_f),
                        new_frontier=float(new_f),
                        delta=float(delta),
                        mean_log_gain=float(new_f),
                        mean_speedup=math.exp(float(new_f)),
                        bounty_weight=float(bw) if bw is not None else None,
                    )
                )

            def _adv_canon(advs: list[FrontierAdvance]) -> list[tuple[Any, ...]]:
                return sorted(
                    (
                        int(a.epoch),
                        str(a.task_id),
                        int(a.uid),
                        str(a.hotkey),
                        int(a.commit_block),
                        str(a.artifact_hash),
                        str(a.commit_hash),
                        repr(float(a.delta)),
                        repr(float(a.prev_frontier)),
                        repr(float(a.new_frontier)),
                        None if a.bounty_weight is None else repr(float(a.bounty_weight)),
                    )
                    for a in advs
                )

            for v_ep, v_advs in verified_advances_by_ep.items():
                if _adv_canon(db_advances_by_ep.get(v_ep, [])) != _adv_canon(v_advs):
                    raise RuntimeError(f"hydrated_advances_seal_mismatch:epoch={v_ep}")

            # Hydrate history_advances in epoch order (authoritative verified manifest rows where available)
            for ep_i in sorted(set(db_advances_by_ep.keys()) | set(verified_advances_by_ep.keys())):
                ep_list = verified_advances_by_ep[ep_i] if ep_i in verified_advances_by_ep else db_advances_by_ep[ep_i]
                for adv in _active_credits(ep_list, revoked_history):
                    self.history_advances.append(adv)
                    if adv.task_id in self.prior_frontiers:
                        self.prior_frontiers[adv.task_id] = max(
                            self.prior_frontiers[adv.task_id], float(adv.new_frontier)
                        )

            # Load materialized seen_commits: unconditionally reject NULL/empty keys, non-int SQLite epoch types,
            # and orphan rows (even at empty tip!), and verify FULL 5-tuple `(commit_hash, epoch, task_id, hotkey, outcome)`!
            db_seen_rows: dict[str, tuple[int, str, str, str]] = {}
            db_seen_by_ep: dict[int, set[str]] = {}
            for chash, ep, tid, hk, outcome in conn.execute(
                "SELECT commit_hash, epoch, task_id, hotkey, outcome FROM seen_commits"
            ):
                if not isinstance(chash, str) or not chash:
                    raise RuntimeError(f"hydrated_invalid_seen_commit_key:{chash!r}")
                if type(ep) is not int:
                    raise RuntimeError(f"hydrated_invalid_seen_commit_epoch_type:commit={chash}:epoch={ep!r}")
                if ep not in all_sealed_epochs:
                    raise RuntimeError(f"hydrated_orphan_seen_commit:epoch={ep}:commit={chash}")
                if ep > legacy_cutoff and (
                    not isinstance(tid, str) or not isinstance(hk, str) or not isinstance(outcome, str)
                ):
                    raise RuntimeError(
                        f"hydrated_invalid_seen_commit_field_types:epoch={ep}:commit={chash}:{(tid, hk, outcome)!r}"
                    )
                db_seen_rows[chash] = (ep, str(tid or ""), str(hk or ""), str(outcome or ""))
                db_seen_by_ep.setdefault(ep, set()).add(chash)

            # Modern `terminal_seen` is strictly a new-only delta per epoch: require exact 1-to-1
            # 5-tuple `(commit_hash, epoch, task_id, hotkey, outcome)` equality against SQLite `seen_commits`
            # independently of any materialized row's claimed epoch (non-circular!).
            for v_ep in sorted(verified_seen_rows_by_ep.keys()):
                v_map = verified_seen_rows_by_ep[v_ep]
                for ch, (exp_tid, exp_hk, exp_out) in v_map.items():
                    if ch not in db_seen_rows:
                        raise RuntimeError(f"hydrated_seen_commits_seal_mismatch:epoch={v_ep}:missing={ch}")
                    db_ep, db_tid, db_hk, db_out = db_seen_rows[ch]
                    if (db_ep, db_tid, db_hk, db_out) != (v_ep, exp_tid, exp_hk, exp_out):
                        raise RuntimeError(
                            f"hydrated_seen_commits_seal_mismatch:epoch={v_ep}:commit={ch}:"
                            f"db={(db_ep, db_tid, db_hk, db_out)}!=sealed={(v_ep, exp_tid, exp_hk, exp_out)}"
                        )
                extra_in_ep = db_seen_by_ep.get(v_ep, set()) - set(v_map.keys())
                if extra_in_ep:
                    raise RuntimeError(f"hydrated_seen_commits_seal_mismatch:epoch={v_ep}:extra={sorted(extra_in_ep)}")

            for chash, (ep_i, _, _, _) in db_seen_rows.items():
                self.seen_commit_epochs[chash] = ep_i
                self.seen_commit_hashes.add(chash)

            # Reject ANY residual state across ALL state-bearing tables when `epochs` is empty!
            if not all_sealed_epochs:
                for res_tbl in (
                    "hotkey_cooldowns",
                    "cooldowns",
                    "champion_archive",
                    "paid_binaries",
                    "champions",
                    "evaluations",
                    "weights_history",
                ):
                    cnt = int(conn.execute(f"SELECT COUNT(*) FROM {res_tbl}").fetchone()[0])
                    if cnt > 0:
                        raise RuntimeError(f"hydrated_residual_state_at_empty_tip:{res_tbl}:rows={cnt}")

            db_hotkey_cd: dict[str, dict[str, int]] = {tid: {} for tid in self.tasks}
            for tid, hk, blocked_until in conn.execute(
                "SELECT task_id, hotkey, blocked_through_epoch FROM hotkey_cooldowns"
            ):
                if (
                    not isinstance(tid, str)
                    or not tid
                    or not isinstance(hk, str)
                    or not hk
                    or type(blocked_until) is not int
                    or blocked_until <= 0
                ):
                    raise RuntimeError(
                        f"hydrated_invalid_hotkey_cooldown_row:tid={tid!r}:hk={hk!r}:blocked={blocked_until!r}"
                    )
                if tid not in db_hotkey_cd:
                    raise RuntimeError(f"hydrated_unknown_hotkey_cooldown_task:{tid!r}")
                db_hotkey_cd[tid][hk] = blocked_until

            if latest_verified_ep == self._hydrated_parent_epoch and latest_verified_hcd is not None:
                expected_hcd = {
                    tid: {hk: int(b) for hk, b in latest_verified_hcd.get(tid, {}).items() if int(b) > latest_verified_ep}
                    for tid in self.tasks
                }
                if db_hotkey_cd != expected_hcd:
                    raise RuntimeError(f"hydrated_cooldowns_seal_mismatch:epoch={latest_verified_ep}")
                self.hotkey_cooldowns = expected_hcd
            else:
                self.hotkey_cooldowns = db_hotkey_cd

            for tid, uid, rem in conn.execute("SELECT task_id, uid, remaining FROM cooldowns"):
                if (
                    not isinstance(tid, str)
                    or not tid
                    or type(uid) is not int
                    or uid < 0
                    or type(rem) is not int
                    or rem < 0
                ):
                    raise RuntimeError(
                        f"hydrated_invalid_cooldown_row:tid={tid!r}:uid={uid!r}:rem={rem!r}"
                    )
                if tid not in self.cooldowns:
                    raise RuntimeError(f"hydrated_unknown_cooldown_task:{tid!r}")
                if rem > 0:
                    self.cooldowns[tid][uid] = rem

            db_paid_binaries: dict[str, set[str]] = {tid: set() for tid in self.tasks}
            for tid, sha, first_ep, blob in conn.execute(
                "SELECT task_id, wasm_sha256, first_epoch, wasm_bytes FROM champion_archive ORDER BY first_epoch ASC"
            ):
                if (
                    not isinstance(tid, str)
                    or not tid
                    or not isinstance(sha, str)
                    or not sha
                    or type(first_ep) is not int
                    or first_ep < 0
                    or not isinstance(blob, (bytes, bytearray))
                    or len(blob) == 0
                ):
                    raise RuntimeError(
                        f"hydrated_invalid_champion_archive_row:tid={tid!r}:sha={sha!r}:ep={first_ep!r}"
                    )
                if tid not in self.champion_archive:
                    raise RuntimeError(f"hydrated_unknown_champion_archive_task:{tid!r}")
                self.champion_archive[tid].append((sha, bytes(blob)))
                self.paid_binaries[tid].add(sha)

            for tid, sha, first_ep in conn.execute("SELECT task_id, wasm_sha256, first_epoch FROM paid_binaries"):
                if (
                    not isinstance(tid, str)
                    or not tid
                    or not isinstance(sha, str)
                    or not sha
                    or type(first_ep) is not int
                ):
                    raise RuntimeError(
                        f"hydrated_invalid_paid_binary_row:tid={tid!r}:sha={sha!r}:ep={first_ep!r}"
                    )
                if tid not in self.paid_binaries:
                    raise RuntimeError(f"hydrated_unknown_paid_binary_task:{tid!r}")
                if first_ep not in all_sealed_epochs:
                    raise RuntimeError(f"hydrated_orphan_paid_binary_row:epoch={first_ep}:tid={tid}")
                self.paid_binaries[tid].add(sha)
                db_paid_binaries[tid].add(sha)

            for tid, blob in conn.execute("SELECT task_id, wasm_bytes FROM champions"):
                if not isinstance(tid, str) or not tid or not isinstance(blob, (bytes, bytearray)) or len(blob) == 0:
                    raise RuntimeError(f"hydrated_invalid_champion_row:tid={tid!r}")
                if tid not in self.tasks:
                    raise RuntimeError(f"hydrated_unknown_champion_task:{tid!r}")
                self.champion_wasm[tid] = bytes(blob)
                # Never add `champions` fallback (which may hold the canonical reference WASM
                # when no champion has won) into `paid_binaries` or `champion_archive`.

            if latest_verified_ep == self._hydrated_parent_epoch and latest_verified_ep > 0:
                enforce_binary_seals = (not self.chain.offline) or any(
                    db_paid_binaries[t] or self.champion_archive[t] for t in self.tasks
                )
                if enforce_binary_seals and latest_verified_pb is not None:
                    expected_pb = {tid: set(latest_verified_pb.get(tid, set())) for tid in self.tasks}
                    if db_paid_binaries != expected_pb or self.paid_binaries != expected_pb:
                        raise RuntimeError(f"hydrated_paid_binaries_seal_mismatch:epoch={latest_verified_ep}")
                if enforce_binary_seals and latest_verified_champ_hashes is not None:
                    for tid, exp_sha in latest_verified_champ_hashes.items():
                        if tid in self.tasks:
                            wb = self.champion_wasm.get(tid)
                            if wb is None or hashlib.sha256(wb).hexdigest() != str(exp_sha):
                                raise RuntimeError(f"hydrated_champion_hash_seal_mismatch:epoch={latest_verified_ep}:task={tid}")
                if enforce_binary_seals and latest_verified_archive_hashes is not None:
                    for tid, exp_list in latest_verified_archive_hashes.items():
                        if tid in self.tasks:
                            items = self.champion_archive.get(tid, [])
                            if len(items) != len(exp_list) or any(
                                lbl != hashlib.sha256(wb).hexdigest() or lbl != str(exp)
                                for (lbl, wb), exp in zip(items, exp_list)
                            ):
                                raise RuntimeError(f"hydrated_archive_hash_seal_mismatch:epoch={latest_verified_ep}:task={tid}")

            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def _max_sealed_epoch(self) -> int:
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute("SELECT MAX(epoch) FROM epochs").fetchone()
        return int(row[0]) if row and row[0] is not None else 0

    @contextlib.contextmanager
    def _validator_submit_lock(self):
        """Serialize seal-to-submit and retry operations per validator DB across processes."""
        lock_path = self.db_path.with_suffix(self.db_path.suffix + ".lock")
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        with open(lock_path, "a+", encoding="utf-8") as lock_file:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)

    def _load_sealed_epoch(self, epoch: int) -> tuple[dict[str, Any], str] | None:
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT receipt_json, submission_status, submit_result_json FROM epochs WHERE epoch = ?",
                (int(epoch),),
            ).fetchone()
        if not row or not row[0]:
            return None
        summary = json.loads(row[0])
        if row[2] and row[2] != "{}":
            try:
                summary["submit_result"] = json.loads(row[2])
            except Exception:
                pass
        return summary, (str(row[1]) if row[1] is not None else "")

    def _transition_submission_status_conditional(
        self,
        epoch: int,
        allowed_from: tuple[str, ...],
        new_status: str,
        submit_res: dict[str, Any],
    ) -> None:
        """Atomically transition submission_status ONLY from explicitly allowed prior states."""
        if not allowed_from:
            raise ValueError("allowed_from_must_be_nonempty")
        placeholders = ",".join("?" for _ in allowed_from)
        conn = sqlite3.connect(self.db_path, isolation_level=None)
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT receipt_json, submission_status FROM epochs WHERE epoch = ?",
                (int(epoch),),
            ).fetchone()
            if not row:
                raise RuntimeError(f"sealed_epoch_vanished:{epoch}")
            cur_status = str(row[1]) if row[1] is not None else ""
            if cur_status not in allowed_from:
                raise RuntimeError(
                    f"invalid_submission_status_transition:epoch={epoch}:from={cur_status!r}:to={new_status!r}"
                )
            updated_json = None
            if row[0]:
                rec = json.loads(row[0])
                rec["submit_result"] = submit_res
                updated_json = json.dumps(rec, sort_keys=True)
            if updated_json is not None:
                cur = conn.execute(
                    f"UPDATE epochs SET submission_status = ?, submit_result_json = ?, receipt_json = ? "
                    f"WHERE epoch = ? AND submission_status IN ({placeholders})",
                    (new_status, json.dumps(submit_res, sort_keys=True), updated_json, int(epoch), *allowed_from),
                )
            else:
                cur = conn.execute(
                    f"UPDATE epochs SET submission_status = ?, submit_result_json = ? "
                    f"WHERE epoch = ? AND submission_status IN ({placeholders})",
                    (new_status, json.dumps(submit_res, sort_keys=True), int(epoch), *allowed_from),
                )
            if cur.rowcount != 1:
                raise RuntimeError(
                    f"conditional_status_transition_failed:epoch={epoch}:rowcount={cur.rowcount}:to={new_status!r}"
                )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def _validator_binding_tuple(self) -> tuple[str, int, str, str, str]:
        """Immutable identity binding preventing cross-validator or cross-mode preparation commit."""
        return (
            str(self.chain.network),
            int(self.chain.netuid),
            "offline" if self.chain.offline else "live",
            str(self.validator_hotkey),
            str(self.db_path.resolve()),
        )

    @staticmethod
    def _classify_submit_outcome(submit_res: Any) -> str:
        """Strictly classify three-way submission response: 'submitted', 'failed', or 'ambiguous'."""
        if not isinstance(submit_res, dict):
            return "ambiguous"
        if "outcome" in submit_res:
            out = str(submit_res.get("outcome") or "")
            if out == "submitted" and submit_res.get("success") is True:
                return "submitted"
            if out == "failed" and submit_res.get("success") is False:
                return "failed"
            return "ambiguous"
        raw_ok = submit_res.get("success")
        if raw_ok is True:
            return "submitted"
        if raw_ok is False:
            return "failed"
        return "ambiguous"

    def _verify_manifest_integrity(
        self,
        summary: dict[str, Any],
        *,
        epoch: int,
        commit_start_block: int | None = None,
        commit_deadline_block: int | None = None,
        expected_manifest_digest: str | None = None,
        label: str = "sealed",
    ) -> tuple[str, dict[str, Any]]:
        """Verify window bindings, execution mode, and recompute canonical SHA-256 over `manifest_body`."""
        sealed_dl = int(summary.get("deadline_block") or 0)
        sealed_st = int(summary.get("commit_start_block") or 0)
        if commit_deadline_block is not None and sealed_dl > 0 and int(commit_deadline_block) != sealed_dl:
            raise ValueError(f"sealed_epoch_window_mismatch:deadline={commit_deadline_block}!={sealed_dl}")
        if commit_start_block is not None and sealed_st > 0 and int(commit_start_block) != sealed_st:
            raise ValueError(f"sealed_epoch_window_mismatch:start={commit_start_block}!={sealed_st}")
        stored_digest = str(summary.get("epoch_manifest_digest") or "")
        if expected_manifest_digest is not None:
            if not stored_digest or stored_digest != expected_manifest_digest:
                raise ValueError(
                    f"expected_manifest_digest_mismatch:{label}={stored_digest or '<missing>'}!={expected_manifest_digest}"
                )
        m_body = summary.get("manifest_body")
        if not isinstance(m_body, dict) or not isinstance(m_body.get("weights"), dict):
            raise RuntimeError(f"sealed_manifest_body_missing:epoch={epoch}")
        if int(m_body.get("epoch", -1)) != int(epoch):
            raise ValueError(f"sealed_manifest_epoch_mismatch:{m_body.get('epoch')}!={epoch}")
        if int(m_body.get("netuid", -1)) != int(self.chain.netuid):
            raise ValueError(f"sealed_manifest_netuid_mismatch:{m_body.get('netuid')}!={self.chain.netuid}")
        expected_mode = "offline" if self.chain.offline else "live"
        body_mode = m_body.get("execution_mode")
        if body_mode is None or str(body_mode) == "":
            raise ValueError("sealed_manifest_missing_execution_mode")
        if str(body_mode) != expected_mode:
            raise ValueError(f"sealed_manifest_mode_mismatch:{body_mode}!={expected_mode}")
        body_dl = int(m_body.get("deadline_block") or 0)
        body_st = int(m_body.get("commit_start_block") or 0)
        if commit_deadline_block is not None and (not self.chain.offline or body_dl > 0) and body_dl != int(commit_deadline_block):
            raise ValueError(f"sealed_epoch_window_mismatch:body_deadline={commit_deadline_block}!={body_dl}")
        if commit_start_block is not None and (not self.chain.offline or body_st > 0) and body_st != int(commit_start_block):
            raise ValueError(f"sealed_epoch_window_mismatch:body_start={commit_start_block}!={body_st}")
        recomputed_digest = _hash_manifest_body(m_body)
        if not stored_digest or recomputed_digest != stored_digest:
            raise ValueError(
                f"sealed_manifest_integrity_mismatch:recomputed={recomputed_digest}!=stored={stored_digest or '<missing>'}"
            )
        if expected_manifest_digest is not None and recomputed_digest != expected_manifest_digest:
            raise ValueError(
                f"expected_manifest_digest_mismatch:recomputed={recomputed_digest}!={expected_manifest_digest}"
            )
        if not self.chain.offline:
            parse_and_verify_manifest_weights(
                m_body["weights"], m_body.get("u16_weights"), require_sealed=True, require_sdk_check=True
            )
            self._derive_consensus_state_from_manifest(m_body, require_live_ownership_coverage=True)
            if summary.get("validator_hotkey") != self.validator_hotkey:
                raise ValueError("export_summary_validator_mismatch")
            _canonicalize_and_validate_export_summary(
                summary, m_body, epoch=epoch, verified_digest=recomputed_digest,
                expected_task_ids=set(self.tasks), require_modern_drand=True, require_eval_cost_correspondence=True,
            )
        return recomputed_digest, m_body

    def verify_sealed_epoch_integrity(
        self,
        epoch: int,
        *,
        commit_start_block: int | None = None,
        commit_deadline_block: int | None = None,
        expected_manifest_digest: str | None = None,
        reject_pending: bool = True,
    ) -> tuple[dict[str, Any], str, str]:
        """Load an already-sealed epoch and verify window, non-pending status, and canonical rehash."""
        sealed = self._load_sealed_epoch(epoch)
        if sealed is None:
            raise RuntimeError(f"sealed_epoch_missing:{epoch}")
        sealed_summary, sub_status = sealed
        if sub_status not in VALID_SUBMISSION_STATUSES:
            raise RuntimeError(f"unknown_submission_status:epoch={epoch}:status={sub_status!r}")
        # Check window and expected digest before pending guard, then pending guard before body rehash
        sealed_dl = int(sealed_summary.get("deadline_block") or 0)
        sealed_st = int(sealed_summary.get("commit_start_block") or 0)
        if commit_deadline_block is not None and sealed_dl > 0 and int(commit_deadline_block) != sealed_dl:
            raise ValueError(f"sealed_epoch_window_mismatch:deadline={commit_deadline_block}!={sealed_dl}")
        if commit_start_block is not None and sealed_st > 0 and int(commit_start_block) != sealed_st:
            raise ValueError(f"sealed_epoch_window_mismatch:start={commit_start_block}!={sealed_st}")
        if expected_manifest_digest is not None:
            sd = str(sealed_summary.get("epoch_manifest_digest") or "")
            if not sd or sd != expected_manifest_digest:
                raise ValueError(
                    f"expected_manifest_digest_mismatch:sealed={sd or '<missing>'}!={expected_manifest_digest}"
                )
        if reject_pending and sub_status == "pending" and not self.chain.offline:
            raise RuntimeError(f"ambiguous_pending_submission_blocked:epoch={epoch}")
        if reject_pending and sub_status not in TERMINAL_SUBMISSION_STATUSES:
            cur_max = self._max_sealed_epoch()
            if epoch < cur_max:
                raise ValueError(f"cannot_retry_superseded_epoch:{epoch}<{cur_max}")
        recomputed, _ = self._verify_manifest_integrity(
            sealed_summary,
            epoch=epoch,
            commit_start_block=commit_start_block,
            commit_deadline_block=commit_deadline_block,
            expected_manifest_digest=expected_manifest_digest,
            label="sealed",
        )
        return sealed_summary, sub_status, recomputed

    def startup_check(self) -> dict[str, str]:
        """Compile reference kernels and verify isolated worker policy, pinned hashes, and fuel vectors."""
        if (
            not self.chain.offline
            and not self._resolved_build_wrapper
            and not self.allow_host_compile
        ):
            raise RuntimeError("live_compile_requires_isolated_worker_or_explicit_allow_host_compile")
        contracts: dict[str, Any] = {}
        if CONTRACTS_PATH.exists():
            contracts = json.loads(CONTRACTS_PATH.read_text(encoding="utf-8"))
        elif self.require_pinned_contracts:
            raise RuntimeError(f"missing_contracts_file:{CONTRACTS_PATH}")
        if not self.tasks:
            raise RuntimeError("empty_task_registry")

        self.cache_dir.mkdir(parents=True, exist_ok=True)
        hashes: dict[str, str] = {}
        for tid, tspec in self.tasks.items():
            ref_bytes = tspec.reference_kernel_bytes()
            wasm = compile_kernel_to_wasm(
                tspec.task_dir,
                ref_bytes,
                max_wasm_bytes=tspec.contract.max_wasm_bytes,
                cache_dir=self.cache_dir,
                build_wrapper=self._resolved_build_wrapper if not self.chain.offline else None,
                allow_host_fallback=self.allow_host_compile or self.chain.offline,
            )
            ref_file = self.cache_dir / f"{tid}_canonical_ref.wasm"
            tmp_ref = self.cache_dir / f".{tid}_canonical_ref.{os.getpid()}.tmp"
            tmp_ref.write_bytes(wasm)
            os.replace(tmp_ref, ref_file)

            actual_sha = hashlib.sha256(wasm).hexdigest()
            expected_sha = contracts.get(tid, {}).get("canonical_ref_wasm_sha256")
            if self.require_pinned_contracts and not expected_sha:
                raise RuntimeError(f"missing_pinned_reference_sha:{tid}")
            pinned_wt = contracts.get(tid, {}).get("wasmtime_version")
            if self.require_pinned_contracts and pinned_wt:
                actual_wt = importlib.metadata.version("wasmtime")
                if actual_wt != str(pinned_wt):
                    raise RuntimeError(f"wasmtime_version_mismatch:{actual_wt}!={pinned_wt}")
            if expected_sha:
                actual_sha = verify_reference_startup(ref_file, expected_sha)
            sample_inputs = tspec.generate_inputs(derive_epoch_seed("00" * 48, tid, strict_hex=True), 4)
            ok, _, _, rf_vec, _, _, _, err = self.meter.evaluate_candidate(
                wasm, wasm, sample_inputs, contract=tspec.contract
            )
            if not ok or err is not None:
                raise RuntimeError(f"Reference self-check failed on {tid}: {err}")
            expected_fuel_vec = contracts.get(tid, {}).get("startup_ref_fuel_vector")
            if self.require_pinned_contracts and not expected_fuel_vec:
                raise RuntimeError(f"missing_pinned_reference_fuel_vector:{tid}")
            if expected_fuel_vec and [int(x) for x in rf_vec] != [int(x) for x in expected_fuel_vec]:
                raise RuntimeError(
                    f"reference_fuel_vector_mismatch:{tid}:got={list(rf_vec)}!=pin={expected_fuel_vec}"
                )
            self.ref_wasm[tid] = wasm
            existing_ch = self.champion_wasm.get(tid)
            if existing_ch is not None and existing_ch != wasm:
                # Promote verified legacy non-reference winner from `champions` into archive & paid_binaries
                # without ever marking canonical reference WASM as paid.
                ch_sha = hashlib.sha256(existing_ch).hexdigest()
                if not any(s == ch_sha for s, _ in self.champion_archive[tid]):
                    self.champion_archive[tid].append((ch_sha, existing_ch))
                self.paid_binaries[tid].add(ch_sha)
            else:
                self.champion_wasm.setdefault(tid, wasm)
            hashes[tid] = actual_sha
        return hashes

    def _resolve_reveal_url(
        self,
        endpoint_url: str,
        commit_hash: str,
        *,
        hotkey: str | None = None,
        open_external: bool = False,
    ) -> str | None:
        """Validate scheme/IP/port (blocking SSRF to private ranges unless explicitly allowed).

        In `open_external` mode, broad `local_axon_host_map` loopback rewriting is DISABLED
        (returning `None` for any unpinned request targeting a local-mapped IP) so untrusted
        external miners can NEVER redirect validator HTTP traffic to arbitrary localhost ports;
        loopback rewriting is permitted ONLY for explicitly pinned `(hotkey, IP, port)` entries
        in `local_axon_allowlist` (or closed host-demo mode).
        """
        parsed = urlparse(endpoint_url.strip())
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return None
        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if not (1 <= port <= 65535):
            return None

        is_open_ctx = (not self.chain.offline) and bool(open_external or self.open_external is True)
        if hotkey is not None and (hotkey, host, port) in self.local_axon_allowlist:
            host = self.local_axon_allowlist[(hotkey, host, port)]
        elif host in self.local_axon_host_map:
            if is_open_ctx:
                return None
            host = self.local_axon_host_map[host]
        elif (is_open_ctx or not self.allow_private_axons) and not _is_public_ip_host(host):
            # In open-external mode unconditionally block private/loopback/link-local/metadata/hostname SSRF
            # destinations EVEN if `allow_private_axons=True` (only exact pinned allowlist tuples permitted)!
            return None

        formatted_host = f"[{host}]" if ":" in host else host
        clean_hash = commit_hash.strip().lower()
        if len(clean_hash) != 64 or any(c not in "0123456789abcdef" for c in clean_hash):
            return None
        base_path = parsed.path.rstrip("/")
        return f"{parsed.scheme}://{formatted_host}:{port}{base_path}/reveal/{clean_hash}"

    def _fetch_reveal_http_status(
        self,
        commit: CommitPayload,
        axon_endpoints: dict[str, str] | None = None,
        *,
        retries: int = 2,
        timeout_s: float = 5.0,
        open_external: bool = False,
    ) -> tuple[RevealPayload | None, str]:
        """Bounded, SSRF-guarded, proxy-free HTTP reveal fetch under a hard cancellable deadline.

        Returns `(payload, status)` where status is one of `ok`, `early_425`, `timeout`, `missing`.
        Preserves `early_425` across outer timeout cancellation and uses non-blocking pool shutdown
        when invoked inside an already-running event loop.
        """
        if self.chain.offline:
            endpoint = (axon_endpoints or {}).get(commit.hotkey, "") or commit.endpoint_url
        else:
            endpoint = (axon_endpoints or {}).get(commit.hotkey, "")
        if not endpoint:
            return None, "missing"
        url = self._resolve_reveal_url(
            endpoint, commit.commit_hash, hotkey=commit.hotkey, open_external=open_external
        )
        if url is None:
            return None, "missing"

        total_budget = float(timeout_s) * max(1, int(retries))
        state = {"saw_425": False}

        async def _exchange_with_hard_deadline() -> tuple[RevealPayload | None, str]:
            deadline_t = time.monotonic() + total_budget
            for attempt in range(max(1, int(retries))):
                rem = deadline_t - time.monotonic()
                if rem <= 0:
                    break
                try:
                    async with httpx.AsyncClient(
                        trust_env=False,
                        follow_redirects=False,
                        timeout=httpx.Timeout(min(float(timeout_s), rem)),
                    ) as client:
                        async with client.stream("GET", url, headers={"Accept-Encoding": "identity"}) as resp:
                            if resp.status_code == 425:
                                state["saw_425"] = True
                                if attempt + 1 < retries:
                                    backoff = min(0.25 if float(timeout_s) < 1.0 else 1.0, max(0.0, deadline_t - time.monotonic()))
                                    await asyncio.sleep(backoff)
                                    continue
                                return None, "early_425"
                            if resp.status_code != 200:
                                if resp.status_code == 404 and attempt + 1 < retries:
                                    await asyncio.sleep(min(0.4, max(0.0, deadline_t - time.monotonic())))
                                    continue
                                return None, ("early_425" if state["saw_425"] else "missing")
                            ce = (resp.headers.get("content-encoding") or "").strip().lower()
                            if ce and ce != "identity":
                                return None, "missing"
                            cl = resp.headers.get("content-length")
                            if cl is not None:
                                try:
                                    if int(cl) > MAX_REVEAL_HTTP_BYTES:
                                        return None, "missing"
                                except ValueError:
                                    return None, "missing"
                            buf = bytearray()
                            async for chunk in resp.aiter_raw():
                                if len(buf) + len(chunk) > MAX_REVEAL_HTTP_BYTES:
                                    return None, "missing"
                                buf.extend(chunk)
                    data = json.loads(buf.decode("utf-8"))
                    return RevealPayload(**data), "ok"
                except asyncio.CancelledError:
                    raise
                except Exception:
                    if attempt + 1 < retries and time.monotonic() < deadline_t:
                        await asyncio.sleep(min(0.4, max(0.0, deadline_t - time.monotonic())))
                        continue
                    return None, ("early_425" if state["saw_425"] else "missing")
            return None, ("early_425" if state["saw_425"] else "timeout")

        async def _guarded() -> tuple[RevealPayload | None, str]:
            try:
                return await asyncio.wait_for(_exchange_with_hard_deadline(), timeout=total_budget)
            except asyncio.TimeoutError:
                return None, ("early_425" if state["saw_425"] else "timeout")

        try:
            asyncio.get_running_loop()
            has_running_loop = True
        except RuntimeError:
            has_running_loop = False

        if not has_running_loop:
            return asyncio.run(_guarded())

        pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        fut = pool.submit(asyncio.run, _guarded())
        try:
            return fut.result(timeout=total_budget + 0.5)
        except concurrent.futures.TimeoutError:
            fut.cancel()
            return None, ("early_425" if state["saw_425"] else "timeout")
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

    def _fetch_reveal_http(
        self,
        commit: CommitPayload,
        axon_endpoints: dict[str, str] | None = None,
        *,
        retries: int = 2,
        timeout_s: float = 5.0,
        raise_on_425: bool = True,
    ) -> RevealPayload | None:
        rev, status = self._fetch_reveal_http_status(
            commit,
            axon_endpoints=axon_endpoints,
            retries=retries,
            timeout_s=timeout_s,
        )
        if status == "early_425" and raise_on_425:
            raise RevealPhaseEarlyError(f"reveal_phase_early_425:{commit.commit_hash}")
        return rev

    def _record_champion_in_archive(
        self,
        archive: dict[str, list[tuple[str, bytes]]],
        tid: str,
        wasm_bytes: bytes,
    ) -> None:
        sha = hashlib.sha256(wasm_bytes).hexdigest()
        entries = archive.setdefault(tid, [])
        if any(s == sha for s, _ in entries):
            return
        entries.append((sha, wasm_bytes))
        if len(entries) > MAX_CHAMPION_ARCHIVE_SIZE:
            del entries[: len(entries) - MAX_CHAMPION_ARCHIVE_SIZE]

    def _register_prepared_transition(self, prep_id: str, entry: dict[str, Any]) -> None:
        """Store opaque transition privately and enforce strict bounded cache size."""
        self._prepared_transitions[prep_id] = entry
        while len(self._prepared_transitions) > MAX_PREPARED_TRANSITIONS:
            oldest_key = next(iter(self._prepared_transitions))
            if oldest_key == prep_id:
                break
            self._prepared_transitions.pop(oldest_key, None)

    def _increment_compile_strike(self, commit_hash: str, err_text: str) -> int:
        conn = sqlite3.connect(self.db_path, isolation_level=None)
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT attempts FROM compile_strikes WHERE commit_hash = ?",
                (str(commit_hash),),
            ).fetchone()
            attempts = (int(row[0]) if row else 0) + 1
            conn.execute(
                "INSERT OR REPLACE INTO compile_strikes (commit_hash, attempts, last_error) VALUES (?, ?, ?)",
                (str(commit_hash), attempts, str(err_text)[:400]),
            )
            conn.execute("COMMIT")
            return attempts
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def _clear_compile_strike(self, commit_hash: str) -> None:
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute("DELETE FROM compile_strikes WHERE commit_hash = ?", (str(commit_hash),))
        except Exception:
            pass

    def check_parent_ready(self, epoch: int) -> None:
        """Fast local SQLite readiness check (ZERO chain RPCs) before preparing an unsealed epoch."""
        if self.require_paired_policy and not self.chain.offline and self._load_db_paired_policy() is None:
            raise RuntimeError(f"live_validator_requires_bound_paired_policy:{self.db_path}")
        if self._load_sealed_epoch(epoch) is not None:
            return
        if self._hydration_integrity_error is not None:
            raise self._hydration_integrity_error
        max_sealed = self._max_sealed_epoch()
        if max_sealed > 0:
            if epoch < max_sealed:
                raise ValueError(f"out_of_order_epoch:{epoch}<{max_sealed}")
            if not self.chain.offline:
                if epoch != max_sealed + 1:
                    raise ValueError(f"noncontiguous_live_epoch:{epoch}!={max_sealed + 1}")
                parent_sealed = self._load_sealed_epoch(max_sealed)
                parent_status = parent_sealed[1] if parent_sealed is not None else ""
                if parent_status not in TERMINAL_SUBMISSION_STATUSES:
                    raise RuntimeError(f"parent_epoch_not_submitted:parent={max_sealed}:status={parent_status}")
        elif not self.chain.offline and epoch < 1:
            raise ValueError(f"invalid_bootstrap_epoch:{epoch}")

    def _load_db_paired_policy(self) -> dict[str, Any] | None:
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute("SELECT value FROM meta WHERE key = 'paired_policy_json'").fetchone()
        if row is None:
            return None
        # A PRESENT row with NULL/empty value is corruption, NEVER absence!
        if not row[0]:
            raise RuntimeError(f"corrupt_paired_policy_metadata:{self.db_path}:empty_value")
        try:
            data = json.loads(row[0])
        except Exception as exc:
            raise RuntimeError(f"corrupt_paired_policy_metadata:{self.db_path}:{exc}") from exc
        if (
            not isinstance(data, dict)
            or not isinstance(data.get("peer_dbs"), list)
            or len(set(str(p) for p in data["peer_dbs"])) != len(data["peer_dbs"])
            or len(data["peer_dbs"]) < 2
            or str(self.db_path.resolve()) not in [str(p) for p in data["peer_dbs"]]
            or not data.get("decision_dir")
        ):
            raise RuntimeError(f"invalid_paired_policy_metadata:{self.db_path}")
        return data

    def _load_paired_roster(self, epoch: int) -> dict[str, Any] | None:
        # Always validate DB-level paired policy metadata first so corrupt `meta` fails closed!
        db_pol = self._load_db_paired_policy()
        with sqlite3.connect(self.db_path) as conn:
            cols = {row[1] for row in conn.execute("PRAGMA table_info(epochs)")}
            row = (
                conn.execute("SELECT paired_roster_json FROM epochs WHERE epoch = ?", (int(epoch),)).fetchone()
                if "paired_roster_json" in cols
                else None
            )
        if row is not None and row[0] is not None and str(row[0]) != "":
            try:
                data = json.loads(row[0])
            except Exception as exc:
                raise RuntimeError(f"corrupt_paired_roster_metadata:epoch={epoch}:{exc}") from exc
            if (
                not isinstance(data, dict)
                or not isinstance(data.get("peer_dbs"), list)
                or len(set(str(p) for p in data["peer_dbs"])) != len(data["peer_dbs"])
                or len(data["peer_dbs"]) < 2
                or str(self.db_path.resolve()) not in [str(p) for p in data["peer_dbs"]]
                or not data.get("decision_path")
            ):
                raise RuntimeError(f"invalid_paired_roster_metadata:epoch={epoch}")
            return data
        if db_pol is not None:
            return {
                "peer_dbs": [str(p) for p in db_pol["peer_dbs"]],
                "decision_path": str(Path(str(db_pol["decision_dir"])) / f"paired_decision_ep{int(epoch)}.json"),
            }
        return None

    def export_prepared_journal_entry(self, prepared: str | dict[str, Any]) -> dict[str, Any]:
        """Serialize a verified fresh preparation (including archive/champion WASM blobs) so
        paired-mode staging can recover peer 2 cleanly with ZERO miner reads if interrupted.
        """
        internal, verified_digest, m_body = self._resolve_prepared_transition(prepared)
        if internal["mode"] != "fresh":
            return {
                "mode": "sealed",
                "epoch": int(internal["epoch"]),
                "epoch_manifest_digest": verified_digest,
                "manifest_body": copy.deepcopy(m_body),
            }
        sig_hex = sign_stage_attestation(
            self.wallet,
            network=str(self.chain.network),
            netuid=int(self.chain.netuid),
            execution_mode=self.execution_mode,
            epoch=int(internal["epoch"]),
            commit_start_block=int(internal["commit_start_block"] or 0),
            deadline_block=int(internal["commit_deadline_block"] or 0),
            epoch_manifest_digest=verified_digest,
            open_external=bool(m_body["open_external"]),
            burn_uid=int(m_body["burn_uid"]),
        )
        out_entry = {
            "mode": "fresh",
            "epoch": int(internal["epoch"]),
            "commit_start_block": internal.get("commit_start_block"),
            "commit_deadline_block": internal.get("commit_deadline_block"),
            "parent_epoch": int(internal["parent_epoch"]),
            "parent_manifest_digest": str(internal["parent_manifest_digest"]),
            "epoch_manifest_digest": verified_digest,
            "validator_hotkey": self.validator_hotkey,
            "manifest_body": copy.deepcopy(m_body),
            "summary": copy.deepcopy(internal["summary"]),
            "champion_wasm_hex": {tid: wb.hex() for tid, wb in internal["champion_wasm"].items()},
            "champion_archive_hex": {
                tid: [[sha, wb.hex()] for sha, wb in items]
                for tid, items in internal["champion_archive"].items()
            },
            "prior_frontiers": dict(internal["prior_frontiers"]),
            "active_hotkeys": (
                {str(k): v for k, v in internal["active_hotkeys"].items()}
                if internal["active_hotkeys"] is not None
                else None
            ),
        }
        if sig_hex is not None:
            out_entry["hotkey_signature"] = sig_hex
        return out_entry

    def import_journaled_preparation(
        self,
        entry: dict[str, Any],
        *,
        epoch: int,
        commit_start_block: int,
        commit_deadline_block: int,
        expected_manifest_digest: str,
        open_external: bool | None = None,
    ) -> dict[str, Any]:
        """Import and cryptographically verify a journaled fresh preparation without touching miners,
        using the EXACT same shared read-only validator (`validate_journal_entry_recoverable`) enforced
        before write-once `scheduled_windows` publication.
        """
        if open_external is not None and not isinstance(open_external, bool):
            raise TypeError(f"invalid_boolean_flag:open_external={open_external!r}")
        eff_caller_open = open_external if open_external is not None else self.open_external
        self._resolve_live_admission_policy(open_external=eff_caller_open)
        if not self.ref_wasm:
            self.startup_check()
        self.check_parent_ready(epoch)
        (
            verified_digest,
            m_body,
            summary,
            champ_wasm,
            champ_archive,
            prior_frontiers,
            active_hotkeys,
        ) = validate_journal_entry_recoverable(
            entry,
            epoch=epoch,
            commit_start_block=commit_start_block,
            commit_deadline_block=commit_deadline_block,
            expected_manifest_digest=expected_manifest_digest,
            expected_task_ids=set(self.tasks.keys()),
            expected_parent_epoch=int(self._hydrated_parent_epoch),
            expected_parent_manifest_digest=str(self._hydrated_parent_manifest_digest),
            expected_netuid=int(self.chain.netuid),
            expected_execution_mode=self.execution_mode,
            expected_open_external=eff_caller_open,
            expected_burn_uid=int(self.burn_uid),
        )
        if summary.get("validator_hotkey") != self.validator_hotkey:
            raise ValueError("journal_validator_identity_mismatch")
        # Enforce the manifest-bound `open_external` policy even when the caller omitted `open_external`!
        bound_open = self._resolve_manifest_open_external(
            m_body, caller_open_external=open_external, epoch=epoch, require_for_live_broadcast=True
        )
        self._resolve_live_admission_policy(open_external=bound_open)
        # Authenticate journal digest against THIS validator's own SQLite `stage_attestations`
        # (and cryptographic hotkey signature if present) so an unauthenticated mutable JSON file
        # can NEVER fabricate weights or authorize recovery!
        att = load_db_stage_attestation(self.db_path, epoch)
        if att is None:
            raise RuntimeError(f"stage_journal_unauthenticated_digest:{self.db_path}:epoch={epoch}")
        if (
            int(att["commit_start_block"]) != int(commit_start_block)
            or int(att["deadline_block"]) != int(commit_deadline_block)
            or str(att["epoch_manifest_digest"]) != str(verified_digest)
            or bool(att["open_external"]) != bool(m_body["open_external"])
            or int(att["burn_uid"]) != int(m_body["burn_uid"])
        ):
            raise RuntimeError(f"stage_journal_attestation_mismatch:{self.db_path}:epoch={epoch}")
        raw_sig = entry.get("hotkey_signature")
        sig_must_exist = bool(att.get("signature_required", False)) or callable(
            getattr(getattr(self.wallet, "hotkey", None), "sign", None)
        )
        if raw_sig is None and sig_must_exist:
            raise RuntimeError(f"stage_journal_missing_signature:{self.db_path}:epoch={epoch}")
        if raw_sig is not None:
            if not isinstance(raw_sig, str) or not raw_sig or not verify_stage_attestation_signature(
                self.validator_hotkey,
                raw_sig,
                network=str(self.chain.network),
                netuid=int(self.chain.netuid),
                execution_mode=self.execution_mode,
                epoch=int(epoch),
                commit_start_block=int(commit_start_block),
                deadline_block=int(commit_deadline_block),
                epoch_manifest_digest=str(verified_digest),
                open_external=bool(m_body["open_external"]),
                burn_uid=int(m_body["burn_uid"]),
            ):
                raise RuntimeError(f"stage_journal_invalid_signature:{self.db_path}:epoch={epoch}")
        # Enforce replay-set disjointness & paid-set monotonicity against current hydrated ledger!
        _, _, j_paid, j_tseen = _validate_manifest_consensus_collections(
            m_body,
            expected_task_ids=set(self.tasks.keys()),
            expected_burn_uid=int(self.burn_uid),
            require_live_ownership_coverage=(not self.chain.offline),
        )
        for ch_seen in j_tseen:
            if ch_seen in self.seen_commit_epochs:
                raise ValueError(f"journal_duplicate_historical_terminal_seen:{ch_seen}")
        for tid_p, prev_shas in self.paid_binaries.items():
            cur_shas = j_paid.get(tid_p, set())
            missing_shas = prev_shas - cur_shas
            if missing_shas:
                raise ValueError(f"journal_paid_binaries_regression:{tid_p}:{sorted(missing_shas)}")
        j_parent_ep = int(m_body["parent_epoch"])
        j_parent_dig = str(m_body["parent_manifest_digest"])
        prep_id = os.urandom(16).hex()
        self._register_prepared_transition(
            prep_id,
            {
                "prep_id": prep_id,
                "binding": self._validator_binding_tuple(),
                "mode": "fresh",
                "epoch": int(epoch),
                "commit_start_block": commit_start_block,
                "commit_deadline_block": commit_deadline_block,
                "parent_epoch": j_parent_ep,
                "parent_manifest_digest": j_parent_dig,
                "epoch_manifest_digest": verified_digest,
                "manifest_body": copy.deepcopy(m_body),
                "summary": summary,
                "champion_wasm": champ_wasm,
                "champion_archive": champ_archive,
                "prior_frontiers": prior_frontiers,
                "active_hotkeys": active_hotkeys,
            },
        )
        return {
            "prep_id": prep_id,
            "mode": "fresh",
            "epoch": int(epoch),
            "commit_start_block": commit_start_block,
            "commit_deadline_block": commit_deadline_block,
            "parent_epoch": j_parent_ep,
            "parent_manifest_digest": j_parent_dig,
            "epoch_manifest_digest": verified_digest,
            "manifest_body": copy.deepcopy(m_body),
            "summary": copy.deepcopy(summary),
        }

    def _is_valid_reveal_for_commit(self, c: CommitPayload, rev: RevealPayload, *, epoch: int) -> bool:
        """Return True ONLY when `rev` matches `c`'s metadata, UTF-8 size cap, and cryptographic commit hash."""
        if rev.hotkey != c.hotkey or rev.task_id != c.task_id or rev.commit_hash.lower() != c.commit_hash.lower():
            return False
        patch_bytes = rev.kernel_rs.encode("utf-8")
        if len(patch_bytes) > MAX_KERNEL_UTF8_BYTES:
            return False
        return verify_commit_hash(
            c.commit_hash,
            patch_bytes,
            c.hotkey,
            rev.salt.encode("utf-8"),
            netuid=self.chain.netuid,
            task_id=c.task_id,
            epoch=epoch,
            allow_legacy=self.chain.offline,
        )

    def _resolve_live_admission_policy(
        self, open_external: bool | None = None
    ) -> tuple[bool, bool, bool]:
        """Resolve `(is_open_external, enforce_trusted_allowlist, has_wrapper)` independently of compiler backend.

        - Explicit `open_external=True` requires an isolated build wrapper, failing closed with
          `committed_open_external_window_requires_isolated_worker` instead of silently downgrading.
        - Explicit `open_external=False` ALWAYS enforces `trusted_compile_hotkeys` even when an
          isolated build wrapper is installed (and still uses the wrapper backend for trusted keys!).
        - `open_external=None` preserves default behavior (open if wrapper present, else host allowlist).
        """
        if open_external is not None and not isinstance(open_external, bool):
            raise TypeError(f"invalid_boolean_flag:open_external={open_external!r}")
        if (
            open_external is not None
            and self.open_external is not None
            and open_external != self.open_external
        ):
            raise ValueError(
                f"admission_policy_conflict:validator={self.open_external!r}!=caller={open_external!r}"
            )
        if self.chain.offline:
            return True, False, False
        eff_open = open_external if open_external is not None else self.open_external
        has_wrapper = bool(self._resolved_build_wrapper)
        if eff_open is True:
            if self.allow_private_axons:
                raise ValueError("open_external_forbids_allow_private_axons")
            if not has_wrapper:
                raise RuntimeError("committed_open_external_window_requires_isolated_worker")
            return True, False, True
        if eff_open is False:
            return False, True, has_wrapper
        if has_wrapper:
            if self.allow_private_axons:
                raise ValueError("open_external_forbids_allow_private_axons")
            return True, False, True
        return False, True, False

    def _resolve_manifest_open_external(
        self,
        m_body: dict[str, Any],
        *,
        caller_open_external: bool | None,
        epoch: int,
        require_for_live_broadcast: bool = False,
    ) -> bool | None:
        """Read `open_external` bound inside `manifest_body`, treating any caller/validator flag as
        a strict equality assertion. For older seals lacking `open_external`, require explicit
        committed window evidence on live broadcast rather than inferring from local backend!
        """
        if caller_open_external is not None and not isinstance(caller_open_external, bool):
            raise TypeError(f"invalid_boolean_flag:open_external={caller_open_external!r}")
        if "open_external" in m_body:
            raw_mb = m_body["open_external"]
            if type(raw_mb) is not bool:
                raise ValueError(f"invalid_manifest_open_external:epoch={epoch}:{raw_mb!r}")
            if caller_open_external is not None and caller_open_external != raw_mb:
                raise ValueError(
                    f"manifest_open_external_mismatch:epoch={epoch}:manifest={raw_mb!r}!=caller={caller_open_external!r}"
                )
            if self.open_external is not None and self.open_external != raw_mb:
                raise ValueError(
                    f"manifest_open_external_mismatch:epoch={epoch}:manifest={raw_mb!r}!=validator={self.open_external!r}"
                )
            return raw_mb
        eff_caller = caller_open_external if caller_open_external is not None else self.open_external
        if require_for_live_broadcast and not self.chain.offline and eff_caller is None:
            raise RuntimeError(f"legacy_seal_requires_explicit_window_policy:epoch={epoch}")
        return eff_caller

    def collect_verified_reveals(
        self,
        *,
        epoch: int,
        commit_start_block: int | None = None,
        commit_deadline_block: int | None = None,
        active_hotkeys: dict[int, str] | None = None,
        axon_endpoints: dict[str, str] | None = None,
        existing_reveals: dict[str, RevealPayload] | None = None,
        preimage_cache_dir: Path | None = None,
        open_external: bool | None = None,
    ) -> dict[str, RevealPayload]:
        """Collect and cryptographically verify preimage reveals BEFORE scoring so paired validators
        freeze ONE common verified-preimage + unavailable snapshot and score with ZERO HTTP reads.
        """
        eff_open, enforce_trusted, has_wrapper = self._resolve_live_admission_policy(open_external=open_external)
        if not self.chain.offline:
            if commit_start_block is None or commit_deadline_block is None:
                raise RuntimeError("live_epoch_requires_commit_start_and_deadline_block")
            fin_blk = self.chain.finalized_block()
            if fin_blk <= int(commit_deadline_block):
                raise RuntimeError(f"deadline_not_strictly_finalized:finalized={fin_blk}<=deadline={commit_deadline_block}")
        if active_hotkeys is None and not self.chain.offline:
            meta = self.chain.read_metagraph(at_block=commit_deadline_block)
            active_hotkeys = meta["active_hotkeys"]
            if axon_endpoints is None:
                axon_endpoints = meta.get("axon_endpoints", {})
        hk_to_uid = {hk: u for u, hk in (active_hotkeys or {}).items()}
        all_commits = self.chain.read_commitments(
            hotkeys_to_uids=hk_to_uid or None,
            axon_endpoints=axon_endpoints,
            at_block=commit_deadline_block,
        )
        commits = [c for c in all_commits if c.epoch == epoch]
        collected: dict[str, RevealPayload] = {
            str(k).strip().lower(): v for k, v in (existing_reveals or {}).items()
        }
        seen_slot: set[tuple[str, str]] = set()
        for c in sorted(commits, key=lambda x: (x.commit_block, x.hotkey, x.task_id, x.commit_hash)):
            if c.task_id not in self.tasks or c.uid == self.burn_uid:
                continue
            if active_hotkeys is not None and c.hotkey not in hk_to_uid:
                continue
            slot_key = (c.hotkey, c.task_id)
            if slot_key in seen_slot:
                continue
            seen_slot.add(slot_key)
            if self.hotkey_cooldowns.get(c.task_id, {}).get(c.hotkey, 0) >= epoch:
                continue
            prev_ep = self.seen_commit_epochs.get(c.commit_hash)
            if prev_ep is not None and prev_ep < epoch:
                continue
            if commit_start_block is not None and c.commit_block < commit_start_block:
                continue
            if commit_deadline_block is not None and c.commit_block > commit_deadline_block:
                continue
            if not self.chain.offline and enforce_trusted:
                if (
                    (not has_wrapper and not self.allow_host_compile)
                    or not self.trusted_compile_hotkeys
                    or c.hotkey not in self.trusted_compile_hotkeys
                ):
                    continue
            if c.commit_hash in collected and self._is_valid_reveal_for_commit(c, collected[c.commit_hash], epoch=epoch):
                continue
            rev: RevealPayload | None = None
            fetch_status = "ok"
            if preimage_cache_dir is not None and (preimage_cache_dir / f"{c.commit_hash}.json").exists():
                try:
                    cand_rev = RevealPayload(
                        **json.loads((preimage_cache_dir / f"{c.commit_hash}.json").read_text(encoding="utf-8"))
                    )
                    if self._is_valid_reveal_for_commit(c, cand_rev, epoch=epoch):
                        rev = cand_rev
                except Exception:
                    rev = None
            if rev is None:
                rev, fetch_status = self._fetch_reveal_http_status(
                    c, axon_endpoints=axon_endpoints, open_external=eff_open
                )
            if rev is None:
                if fetch_status == "early_425":
                    try:
                        fin_now = int(self.chain.finalized_block())
                    except Exception as exc:
                        raise RevealPhaseEarlyError(f"finalized_block_unavailable_on_425:{exc}") from exc
                    if commit_deadline_block is not None and fin_now <= int(commit_deadline_block) + REVEAL_GRACE_BLOCKS:
                        raise RevealPhaseEarlyError(f"reveal_phase_early_425:{c.commit_hash}")
                continue
            if not self._is_valid_reveal_for_commit(c, rev, epoch=epoch):
                continue
            collected[c.commit_hash] = copy.deepcopy(rev)
            if preimage_cache_dir is not None:
                cache_file = preimage_cache_dir / f"{c.commit_hash}.json"
                _atomic_write_json(cache_file, rev.model_dump())
        return collected

    def prepare_epoch(
        self,
        epoch: int,
        drand_beacon: dict[str, Any] | None = None,
        reveals: dict[str, RevealPayload] | None = None,
        reveal_fetcher: Callable[[CommitPayload], RevealPayload | None] | None = None,
        active_uids: list[int] | None = None,
        active_hotkeys: dict[int, str] | None = None,
        axon_endpoints: dict[str, str] | None = None,
        commit_start_block: int | None = None,
        commit_deadline_block: int | None = None,
        pinned_drand_round: int | None = None,
        expected_manifest_digest: str | None = None,
        wait_for_drand: bool = True,
        reject_pending: bool = True,
        allow_strike_mutations: bool = False,
        retry_compile_strikes_inline: bool = False,
        verified_preimage_cache: dict[str, RevealPayload] | None = None,
        preimage_cache_dir: Path | None = None,
        forbid_http_reveal_fetch: bool = False,
        open_external: bool | None = None,
    ) -> dict[str, Any]:
        """Prepare and verify an immutable epoch transition WITHOUT persisting or broadcasting.

        For an already-sealed epoch, verifies window compatibility, non-pending live status,
        and recomputes the canonical SHA-256 over `manifest_body`. For an unsealed epoch,
        executes deterministic evaluation and returns the exact transition bundle to be
        consumed directly by `commit_prepared_epoch` without re-fetching or re-scoring.
        """
        if not self.ref_wasm:
            self.startup_check()
        if self.require_paired_policy and not self.chain.offline and self._load_db_paired_policy() is None:
            raise RuntimeError(f"live_validator_requires_bound_paired_policy:{self.db_path}")

        run_parent_epoch = self._hydrated_parent_epoch
        run_parent_digest = self._hydrated_parent_manifest_digest
        max_sealed = self._max_sealed_epoch()
        sealed = self._load_sealed_epoch(epoch)
        if sealed is None and self._hydration_integrity_error is not None:
            raise self._hydration_integrity_error
        if sealed is not None:
            sealed_summary, sub_status, verified_digest = self.verify_sealed_epoch_integrity(
                epoch,
                commit_start_block=commit_start_block,
                commit_deadline_block=commit_deadline_block,
                expected_manifest_digest=expected_manifest_digest,
                reject_pending=reject_pending,
            )
            m_body_snap = copy.deepcopy(sealed_summary["manifest_body"])
            if "burn_uid" in m_body_snap:
                if type(m_body_snap["burn_uid"]) is not int or m_body_snap["burn_uid"] != int(self.burn_uid):
                    raise ValueError(
                        f"manifest_burn_uid_mismatch:epoch={epoch}:manifest={m_body_snap['burn_uid']!r}!=validator={self.burn_uid}"
                    )
            elif not self.chain.offline and sub_status not in TERMINAL_SUBMISSION_STATUSES:
                raise RuntimeError(f"legacy_seal_missing_burn_uid:epoch={epoch}")
            bound_open = self._resolve_manifest_open_external(
                m_body_snap,
                caller_open_external=open_external,
                epoch=epoch,
                require_for_live_broadcast=(sub_status not in TERMINAL_SUBMISSION_STATUSES),
            )
            if sub_status not in TERMINAL_SUBMISSION_STATUSES:
                self._resolve_live_admission_policy(open_external=bound_open)
                self._derive_consensus_state_from_manifest(
                    m_body_snap, require_live_ownership_coverage=(not self.chain.offline)
                )
            prep_id = os.urandom(16).hex()
            summary_snap = _canonicalize_and_validate_export_summary(
                sealed_summary,
                m_body_snap,
                epoch=int(epoch),
                verified_digest=verified_digest,
                expected_task_ids=set(self.tasks.keys()),
                require_modern_drand=(not self.chain.offline and sub_status not in TERMINAL_SUBMISSION_STATUSES),
                require_eval_cost_correspondence=(not self.chain.offline and sub_status not in TERMINAL_SUBMISSION_STATUSES),
            )
            self._register_prepared_transition(
                prep_id,
                {
                    "prep_id": prep_id,
                    "binding": self._validator_binding_tuple(),
                    "mode": "sealed",
                    "epoch": int(epoch),
                    "commit_start_block": commit_start_block,
                    "commit_deadline_block": commit_deadline_block,
                    "parent_epoch": int(m_body_snap.get("parent_epoch", 0)),
                    "parent_manifest_digest": str(m_body_snap.get("parent_manifest_digest") or ""),
                    "epoch_manifest_digest": verified_digest,
                    "manifest_body": m_body_snap,
                    "summary": summary_snap,
                    "submission_status": sub_status,
                },
            )
            return {
                "prep_id": prep_id,
                "mode": "sealed",
                "epoch": int(epoch),
                "commit_start_block": commit_start_block,
                "commit_deadline_block": commit_deadline_block,
                "parent_epoch": int(m_body_snap.get("parent_epoch", 0)),
                "parent_manifest_digest": str(m_body_snap.get("parent_manifest_digest") or ""),
                "epoch_manifest_digest": verified_digest,
                "manifest_body": copy.deepcopy(m_body_snap),
                "summary": copy.deepcopy(summary_snap),
                "submission_status": sub_status,
            }

        # Enforce committed open/closed window admission policy BEFORE fresh chain reads or settlement!
        eff_is_open, enforce_trusted, has_wrapper = self._resolve_live_admission_policy(open_external=open_external)

        if max_sealed > 0:
            if epoch < max_sealed:
                raise ValueError(f"out_of_order_epoch:{epoch}<{max_sealed}")
            if not self.chain.offline:
                if epoch != max_sealed + 1:
                    raise ValueError(f"noncontiguous_live_epoch:{epoch}!={max_sealed + 1}")
                parent_sealed = self._load_sealed_epoch(max_sealed)
                parent_status = parent_sealed[1] if parent_sealed is not None else ""
                if parent_status not in TERMINAL_SUBMISSION_STATUSES:
                    raise RuntimeError(f"parent_epoch_not_submitted:parent={max_sealed}:status={parent_status}")
        elif not self.chain.offline and epoch < 1:
            raise ValueError(f"invalid_bootstrap_epoch:{epoch}")

        # In live mode, enforce complete two-sided window, strict finality (finalized_block > deadline_block),
        # and non-null deadline block hash BEFORE reading any chain snapshot or fetching reveals.
        deadline_block_hash: str | None = None
        observed_finalized_block: int | None = None
        if not self.chain.offline:
            if commit_start_block is None or commit_deadline_block is None:
                raise RuntimeError("live_epoch_requires_commit_start_and_deadline_block")
            if int(commit_start_block) > int(commit_deadline_block):
                raise ValueError(f"invalid_commit_window:{commit_start_block}>{commit_deadline_block}")
            observed_finalized_block = int(self.chain.finalized_block())
            if observed_finalized_block <= int(commit_deadline_block):
                raise RuntimeError(
                    f"deadline_not_strictly_finalized:{observed_finalized_block}<={commit_deadline_block}"
                )
            deadline_block_hash = self.chain.block_hash(int(commit_deadline_block))
            if not deadline_block_hash:
                raise RuntimeError(f"deadline_block_hash_unavailable:{commit_deadline_block}")

        # Work on isolated copies so dry_run / failed runs NEVER corrupt live in-memory state
        work_history = list(self.history_advances)
        work_hotkey_cd = {tid: dict(m) for tid, m in self.hotkey_cooldowns.items()}
        work_champion_wasm = dict(self.champion_wasm)
        work_champion_archive = {tid: list(items) for tid, items in self.champion_archive.items()}
        work_paid_binaries = {tid: set(shas) for tid, shas in self.paid_binaries.items()}
        work_prior_frontiers = dict(self.prior_frontiers)
        work_seen_epochs = dict(self.seen_commit_epochs)

        if (active_uids is None or active_hotkeys is None) and not self.chain.offline:
            meta = self.chain.read_metagraph(at_block=commit_deadline_block)
            if active_uids is None:
                active_uids = meta["registered_uids"]
            if active_hotkeys is None:
                active_hotkeys = meta["active_hotkeys"]
            if axon_endpoints is None:
                axon_endpoints = meta["axon_endpoints"]

        hk_to_uid = {hk: u for u, hk in (active_hotkeys or {}).items()}
        all_commits = self.chain.read_commitments(
            hotkeys_to_uids=hk_to_uid or None,
            axon_endpoints=axon_endpoints,
            at_block=commit_deadline_block,
        )
        commits = [c for c in all_commits if c.epoch == epoch]

        target_round = pinned_drand_round
        if not self.chain.offline:
            if commit_deadline_block is None:
                raise RuntimeError("live_epoch_requires_commit_deadline_block")
            expected_round = self.chain.pin_drand_round_for_block(commit_deadline_block)
            if target_round is not None and int(target_round) != int(expected_round):
                raise ValueError(f"pinned_drand_round_mismatch:{target_round}!={expected_round}")
            target_round = expected_round
            if drand_beacon is None:
                beacon = fetch_drand_beacon(
                    offline=False,
                    epoch_hint=epoch,
                    target_round=target_round,
                    wait_until_available=wait_for_drand,
                )
            else:
                beacon = verify_drand_beacon(
                    drand_beacon,
                    expected_round=target_round,
                    verify_bls=True,
                )
        else:
            beacon = drand_beacon or fetch_drand_beacon(
                offline=True,
                epoch_hint=epoch,
                target_round=target_round,
            )

        sig_hex = str(beacon["signature"])
        strict_sig = not self.chain.offline

        uid_set = set(active_uids or [])
        uid_set.add(self.burn_uid)
        sorted_uids = sorted(uid_set)

        evals_by_task: dict[str, list[MinerEvalResult]] = {tid: [] for tid in self.tasks}
        eval_wasm_map: dict[tuple[str, str], bytes] = {}
        inputs_by_task: dict[str, list[bytes]] = {}
        ref_stats_by_task: dict[str, list[Any]] = {}
        champ_costs_by_task: dict[str, list[int] | None] = {tid: None for tid in self.tasks}
        cost_matrix: dict[str, Any] = {tid: {} for tid in self.tasks}
        eval_rows: list[dict[str, Any]] = []
        eval_row_by_key: dict[tuple[str, str], dict[str, Any]] = {}
        pre_rejections: list[dict[str, Any]] = []
        terminal_seen_this_epoch: dict[str, tuple[str, str, str]] = {}

        credited = {(a.task_id, a.wasm_sha256) for a in work_history if a.wasm_sha256}
        revoked: set[tuple[str, str]] = set()
        # Defensive consistency guard: (tid, sha) -> last observed pass/fail.
        recheck_status: dict[tuple[str, str], bool] = {}

        def _record_recheck(tid: str, sha: str, passed: bool) -> None:
            key = (tid, sha)
            prev = recheck_status.get(key)
            if prev is not None and prev != passed:
                raise MeterInfraError("inconsistent_binary_recheck")
            recheck_status[key] = passed

        # Phase 2 & 4a: Generate Drand-seeded inputs, evaluate reference once, and re-meter champion archive
        for tid, tspec in self.tasks.items():
            seed = derive_epoch_seed(sig_hex, tid, strict_hex=strict_sig)
            inputs_by_task[tid] = tspec.generate_inputs(seed, 12)
            ref_stats_by_task[tid] = self.meter.evaluate_reference_batch(
                self.ref_wasm[tid], inputs_by_task[tid], contract=tspec.contract
            )

            # Re-meter ALL archived champions on X_e (anti-ping-pong + broken-champion recovery)
            best_gain = 0.0
            best_costs: list[int] | None = None
            best_wasm: bytes = self.ref_wasm[tid]
            valid_archive: list[tuple[str, bytes]] = []
            for sha, ch_wasm in work_champion_archive.get(tid, []):
                if ch_wasm == self.ref_wasm[tid]:
                    continue
                ch_ok, ch_rc, ch_cc, _, _, _, _, ch_err = self.meter.evaluate_candidate(
                    self.ref_wasm[tid],
                    ch_wasm,
                    inputs_by_task[tid],
                    contract=tspec.contract,
                    ref_stats=ref_stats_by_task[tid],
                )
                if not ch_ok or ch_err is not None:
                    if not isinstance(ch_err, GuestFailure):
                        raise MeterInfraError("inconclusive_champion_recheck")
                    _record_recheck(tid, sha, False)
                    # Legacy archive membership alone is not proof of credit.
                    if sha in work_paid_binaries[tid] and (tid, sha) in credited:
                        revoked.add((tid, sha))
                    continue
                if ch_ok and ch_err is None:
                    _record_recheck(tid, sha, True)
                    valid_archive.append((sha, ch_wasm))
                    _, ch_mg, _, _ = compute_log_gain(ch_rc, ch_cc, delta_floor=self.delta_floor)
                    if ch_mg > best_gain:
                        best_gain = ch_mg
                        best_costs = list(ch_cc)
                        best_wasm = ch_wasm
            work_champion_archive[tid] = valid_archive
            work_champion_wasm[tid] = best_wasm
            work_prior_frontiers[tid] = best_gain
            champ_costs_by_task[tid] = best_costs

        # Phase 3: Filter & compile commits (strict cooldown-first, prior-epoch duplicate check)
        seen_slot_this_epoch: set[tuple[str, str]] = set()
        for c in sorted(commits, key=lambda x: (x.commit_block, x.hotkey, x.task_id, x.commit_hash)):
            if c.task_id not in self.tasks:
                continue
            if active_hotkeys is not None and c.hotkey not in hk_to_uid:
                pre_rejections.append(
                    {"uid": c.uid, "hotkey": c.hotkey, "task_id": c.task_id, "reason": "unregistered_hotkey"}
                )
                continue
            if c.uid == self.burn_uid:
                pre_rejections.append(
                    {"uid": c.uid, "hotkey": c.hotkey, "task_id": c.task_id, "reason": "reserved_burn_uid"}
                )
                continue
            slot_key = (c.hotkey, c.task_id)
            if slot_key in seen_slot_this_epoch:
                pre_rejections.append(
                    {"uid": c.uid, "hotkey": c.hotkey, "task_id": c.task_id, "reason": "duplicate_epoch_slot"}
                )
                continue
            seen_slot_this_epoch.add(slot_key)

            # Check hotkey cooldown BEFORE any HTTP fetch, compilation, or WASM execution
            if work_hotkey_cd[c.task_id].get(c.hotkey, 0) >= epoch:
                pre_rejections.append(
                    {"uid": c.uid, "hotkey": c.hotkey, "task_id": c.task_id, "reason": "cooldown_active"}
                )
                terminal_seen_this_epoch[c.commit_hash] = (c.task_id, c.hotkey, "cooldown_active")
                continue

            # Only reject commit_hashes seen in strictly PRIOR epochs
            prev_ep = work_seen_epochs.get(c.commit_hash)
            if prev_ep is not None and prev_ep < epoch:
                pre_rejections.append(
                    {"uid": c.uid, "hotkey": c.hotkey, "task_id": c.task_id, "reason": "duplicate_commit_hash"}
                )
                continue

            if commit_start_block is not None and c.commit_block < commit_start_block:
                pre_rejections.append(
                    {"uid": c.uid, "hotkey": c.hotkey, "task_id": c.task_id, "reason": "commit_before_epoch_start"}
                )
                terminal_seen_this_epoch[c.commit_hash] = (c.task_id, c.hotkey, "commit_before_epoch_start")
                continue

            if commit_deadline_block is not None and c.commit_block > commit_deadline_block:
                work_hotkey_cd[c.task_id][c.hotkey] = epoch + self.cooldown_epochs
                pre_rejections.append(
                    {"uid": c.uid, "hotkey": c.hotkey, "task_id": c.task_id, "reason": "late_commit_after_deadline"}
                )
                terminal_seen_this_epoch[c.commit_hash] = (c.task_id, c.hotkey, "late_commit_after_deadline")
                continue

            # Enforce committed admission allowlist BEFORE reveal fetch or compilation independently of
            # compiler backend so a closed (`open_external=False`) window STILL restricts to
            # `trusted_compile_hotkeys` even when `CYCLETITHE_BUILD_WRAPPER` is installed!
            if not self.chain.offline and enforce_trusted:
                if not has_wrapper and not self.allow_host_compile:
                    raise RuntimeError("live_compile_requires_isolated_worker_or_explicit_allow_host_compile")
                if not self.trusted_compile_hotkeys or c.hotkey not in self.trusted_compile_hotkeys:
                    pre_rejections.append(
                        {"uid": c.uid, "hotkey": c.hotkey, "task_id": c.task_id, "reason": "untrusted_host_compile_hotkey"}
                    )
                    terminal_seen_this_epoch[c.commit_hash] = (c.task_id, c.hotkey, "untrusted_host_compile_hotkey")
                    continue

            tspec = self.tasks[c.task_id]
            inputs = inputs_by_task[c.task_id]

            rev: RevealPayload | None = None
            fetch_status = "ok"
            loaded_from_disk_cache = False
            if forbid_http_reveal_fetch:
                # Frozen-snapshot mode: consult ONLY the immutable `reveals` map (NEVER mutable
                # disk cache, memory cache, fetcher, or live HTTP) so absence produces the exact
                # same unavailable outcome on both paired validators!
                if reveals is not None and c.commit_hash in reveals:
                    rev = reveals[c.commit_hash]
                else:
                    rev, fetch_status = None, "missing"
            else:
                if reveals is not None and c.commit_hash in reveals:
                    rev = reveals[c.commit_hash]
                elif verified_preimage_cache is not None and c.commit_hash in verified_preimage_cache:
                    cand_mem = verified_preimage_cache[c.commit_hash]
                    if self._is_valid_reveal_for_commit(c, cand_mem, epoch=epoch):
                        rev = cand_mem
                if rev is None and preimage_cache_dir is not None and (preimage_cache_dir / f"{c.commit_hash}.json").exists():
                    try:
                        cached_data = json.loads((preimage_cache_dir / f"{c.commit_hash}.json").read_text(encoding="utf-8"))
                        cand_disk = RevealPayload(**cached_data)
                        if self._is_valid_reveal_for_commit(c, cand_disk, epoch=epoch):
                            rev = cand_disk
                            loaded_from_disk_cache = True
                    except Exception:
                        rev = None
                if rev is None:
                    if reveal_fetcher is not None:
                        rev = reveal_fetcher(c)
                    else:
                        rev, fetch_status = self._fetch_reveal_http_status(
                            c, axon_endpoints=axon_endpoints, open_external=eff_is_open
                        )

            if rev is None:
                if fetch_status == "early_425":
                    # Read FRESH finalized height at the 425 decision point (never reuse stale pre-Drand height);
                    # treat RPC read failure as retryable early phase rather than penalizing an honest miner.
                    try:
                        fin_now = int(self.chain.finalized_block())
                    except Exception as exc:
                        raise RevealPhaseEarlyError(f"finalized_block_unavailable_on_425:{exc}") from exc
                    if commit_deadline_block is not None and fin_now <= int(commit_deadline_block) + REVEAL_GRACE_BLOCKS:
                        raise RevealPhaseEarlyError(f"reveal_phase_early_425:{c.commit_hash}")
                work_hotkey_cd[c.task_id][c.hotkey] = epoch + self.cooldown_epochs
                pre_rejections.append({"uid": c.uid, "hotkey": c.hotkey, "task_id": c.task_id, "reason": "missing_reveal"})
                terminal_seen_this_epoch[c.commit_hash] = (c.task_id, c.hotkey, "missing_reveal")
                continue

            if rev.hotkey != c.hotkey or rev.task_id != c.task_id or rev.commit_hash.lower() != c.commit_hash.lower():
                work_hotkey_cd[c.task_id][c.hotkey] = epoch + self.cooldown_epochs
                pre_rejections.append({"uid": c.uid, "hotkey": c.hotkey, "task_id": c.task_id, "reason": "reveal_metadata_mismatch"})
                terminal_seen_this_epoch[c.commit_hash] = (c.task_id, c.hotkey, "reveal_metadata_mismatch")
                continue

            patch_bytes = rev.kernel_rs.encode("utf-8")
            if len(patch_bytes) > MAX_KERNEL_UTF8_BYTES:
                work_hotkey_cd[c.task_id][c.hotkey] = epoch + self.cooldown_epochs
                pre_rejections.append({"uid": c.uid, "hotkey": c.hotkey, "task_id": c.task_id, "reason": "patch_too_large"})
                terminal_seen_this_epoch[c.commit_hash] = (c.task_id, c.hotkey, "patch_too_large")
                continue

            if not verify_commit_hash(
                c.commit_hash,
                patch_bytes,
                c.hotkey,
                rev.salt.encode("utf-8"),
                netuid=self.chain.netuid,
                task_id=c.task_id,
                epoch=epoch,
                allow_legacy=self.chain.offline,
            ):
                work_hotkey_cd[c.task_id][c.hotkey] = epoch + self.cooldown_epochs
                pre_rejections.append({"uid": c.uid, "hotkey": c.hotkey, "task_id": c.task_id, "reason": "commit_hash_mismatch"})
                terminal_seen_this_epoch[c.commit_hash] = (c.task_id, c.hotkey, "commit_hash_mismatch")
                continue

            # Persist self-authenticating hash-verified preimage by commitment when NOT in
            # frozen-snapshot mode, atomically replacing any rejected/poisoned disk cache entry!
            if not forbid_http_reveal_fetch:
                if verified_preimage_cache is not None:
                    verified_preimage_cache[c.commit_hash] = rev
                if preimage_cache_dir is not None and not loaded_from_disk_cache:
                    cache_file = preimage_cache_dir / f"{c.commit_hash}.json"
                    _atomic_write_json(cache_file, rev.model_dump())

            cand_wasm: bytes | None = None
            while True:
                try:
                    cand_wasm = compile_kernel_to_wasm(
                        tspec.task_dir,
                        patch_bytes,
                        max_patch_bytes=tspec.contract.max_patch_bytes,
                        max_wasm_bytes=tspec.contract.max_wasm_bytes,
                        timeout_sec=self.compile_timeout_sec,
                        cache_dir=self.cache_dir,
                        build_wrapper=self._resolved_build_wrapper if not self.chain.offline else None,
                        allow_host_fallback=(self.chain.offline or ((not eff_is_open) and self.allow_host_compile)),
                    )
                    break
                except SandboxInfraError as infra_exc:
                    # Strictly require typed `canary_eligible` AND `streams_complete` (NEVER brittle
                    # substring parsing; incomplete reads, launch errors, cleanup errors abort immediately),
                    # and NEVER mutate persistent `compile_strikes` during read-only dry_run!
                    if not (allow_strike_mutations and infra_exc.canary_eligible and infra_exc.streams_complete):
                        raise
                    err_msg = str(infra_exc)
                    try:
                        compile_kernel_to_wasm(
                            tspec.task_dir,
                            tspec.reference_kernel_bytes(),
                            max_wasm_bytes=tspec.contract.max_wasm_bytes,
                            timeout_sec=self.compile_timeout_sec,
                            cache_dir=None,
                            build_wrapper=self._resolved_build_wrapper if not self.chain.offline else None,
                            allow_host_fallback=self.allow_host_compile or self.chain.offline,
                        )
                    except Exception:
                        # Canary failed in the same worker/toolchain -> confirmed infrastructure outage!
                        raise infra_exc
                    # Canary succeeded cleanly while candidate exhausted compile budget / triggered ICE.
                    strikes = self._increment_compile_strike(c.commit_hash, err_msg)
                    if strikes < COMPILE_BOMB_STRIKE_LIMIT:
                        if retry_compile_strikes_inline:
                            # Retry ONLY this commit inline (O(N) rather than restarting whole prepare_epoch!)
                            continue
                        raise SandboxInfraError(
                            f"candidate_compile_strike_{strikes}_retrying:{c.commit_hash}:{err_msg}",
                            canary_eligible=False,
                            streams_complete=True,
                        ) from infra_exc
                    # Exclude this single commit with deterministic `compile_budget_exceeded` (zero credit,
                    # NO multi-epoch cooldown penalty on wall-clock timeout) so the epoch settles cleanly.
                    pre_rejections.append(
                        {"uid": c.uid, "hotkey": c.hotkey, "task_id": c.task_id, "reason": "compile_budget_exceeded"}
                    )
                    terminal_seen_this_epoch[c.commit_hash] = (c.task_id, c.hotkey, "compile_budget_exceeded")
                    cand_wasm = None
                    break
                except (SandboxSecurityError, SandboxBuildError) as exc:
                    work_hotkey_cd[c.task_id][c.hotkey] = epoch + self.cooldown_epochs
                    code = _normalize_terminal_outcome(exc)
                    pre_rejections.append({"uid": c.uid, "hotkey": c.hotkey, "task_id": c.task_id, "reason": code})
                    terminal_seen_this_epoch[c.commit_hash] = (c.task_id, c.hotkey, code)
                    cand_wasm = None
                    break
            if cand_wasm is None:
                continue
            if allow_strike_mutations:
                self._clear_compile_strike(c.commit_hash)

            ok, rc, cc, rf, cf, peak_p, grows, err = self.meter.evaluate_candidate(
                self.ref_wasm[c.task_id],
                cand_wasm,
                inputs,
                contract=tspec.contract,
                ref_stats=ref_stats_by_task[c.task_id],
            )
            cand_sha = hashlib.sha256(cand_wasm).hexdigest()
            _record_recheck(c.task_id, cand_sha, bool(ok and err is None))
            mean_g = 0.0
            min_g = 0.0
            gate_ok = False
            # A typed guest fault on a previously paid, actively credited binary
            # revokes that bound advance exactly once. Host errors, legacy unbound
            # awards and ordinary eviction never revoke.
            if isinstance(err, GuestFailure):
                if cand_sha in work_paid_binaries[c.task_id] and (c.task_id, cand_sha) in credited:
                    revoked.add((c.task_id, cand_sha))
            # A trap can carry paths, runtime-specific backtraces and instance IDs.
            # Keep only the outcome code before either scoring or receipt export.
            if err:
                err = _normalize_terminal_outcome(err)
            gate_reason = err or "ok"
            if ok and err is None:
                gate_ok, mean_g, min_g, gate_reason = compute_log_gain(rc, cc, delta_floor=self.delta_floor)

            ev = MinerEvalResult(
                uid=c.uid,
                hotkey=c.hotkey,
                task_id=c.task_id,
                epoch=epoch,
                commit_block=c.commit_block,
                commit_hash=c.commit_hash,
                artifact_hash=fingerprint_artifact(patch_bytes),
                wasm_hash=cand_sha,
                parity_ok=bool(ok and err is None),
                ref_costs=list(rc),
                cand_costs=list(cc),
                ref_fuels=list(rf),
                cand_fuels=list(cf),
                peak_pages=peak_p,
                grow_calls=grows,
                error=err,
                mean_log_gain=mean_g,
                min_log_gain=min_g,
                no_regression_ok=gate_ok,
                champion_costs=champ_costs_by_task[c.task_id],
            )
            evals_by_task[c.task_id].append(ev)
            eval_wasm_map[(c.task_id, c.commit_hash)] = cand_wasm
            cost_matrix[c.task_id][c.hotkey] = {
                "uid": c.uid,
                "commit_hash": c.commit_hash,
                "parity_ok": ev.parity_ok,
                "cand_costs": ev.cand_costs,
                "cand_fuels": ev.cand_fuels,
                "peak_pages": ev.peak_pages,
            }
            row_dict = {
                "task_id": c.task_id,
                "uid": c.uid,
                "hotkey": c.hotkey,
                "commit_hash": c.commit_hash,
                "parity_ok": int(ev.parity_ok),
                "mean_log_gain": round(mean_g, 6),
                "min_log_gain": round(min_g, 6),
                "accepted_gate": int(gate_ok),
                "reject_reason": "" if gate_ok else _normalize_terminal_outcome(gate_reason),
                "cand_costs": ev.cand_costs,
                "cand_fuel_sum": sum(ev.cand_fuels),
                "ref_fuel_sum": sum(ev.ref_fuels),
                "peak_pages": ev.peak_pages,
            }
            eval_rows.append(row_dict)
            eval_row_by_key[(c.task_id, c.commit_hash)] = row_dict
            terminal_seen_this_epoch[c.commit_hash] = (c.task_id, c.hotkey, "evaluated")

        # Phase 5: Telescoping frontier attribution, permanent paid-binary filter & archive updates
        epoch_advances: list[FrontierAdvance] = []
        epoch_rejections: list[dict[str, Any]] = list(pre_rejections)
        for tid, tspec in self.tasks.items():
            eligible_evals: list[MinerEvalResult] = list(evals_by_task[tid])

            new_f, advs, rej, _ = score_epoch_deltas(
                prior_frontier=work_prior_frontiers[tid],
                evals=eligible_evals,
                epoch=epoch,
                task_id=tid,
                tick_eps=self.tick_eps,
                delta_floor=self.delta_floor,
                cooldown_epochs=self.cooldown_epochs,
                hotkey_cooldowns=work_hotkey_cd[tid],
                task_bounty_weight=tspec.bounty_weight,
                burn_uid=self.burn_uid,
                paid_binaries=work_paid_binaries[tid],
            )
            work_prior_frontiers[tid] = new_f
            # Sync final adjudicated outcomes back onto eval_rows
            adv_hashes = {a.commit_hash for a in advs}
            rej_by_hk = {r["hotkey"]: r["reason"] for r in rej}
            for ev in eligible_evals:
                row_d = eval_row_by_key.get((tid, ev.commit_hash))
                if row_d is None:
                    continue
                if ev.commit_hash in adv_hashes:
                    row_d["accepted_gate"] = 1
                    row_d["reject_reason"] = ""
                    terminal_seen_this_epoch[ev.commit_hash] = (tid, ev.hotkey, "advanced")
                elif ev.hotkey in rej_by_hk:
                    row_d["accepted_gate"] = 0
                    row_d["reject_reason"] = rej_by_hk[ev.hotkey]
                    terminal_seen_this_epoch[ev.commit_hash] = (
                        tid,
                        ev.hotkey,
                        _normalize_terminal_outcome(rej_by_hk[ev.hotkey]),
                    )

            for adv in advs:
                cw = eval_wasm_map[(tid, adv.commit_hash)]
                cw_sha = hashlib.sha256(cw).hexdigest()
                work_champion_wasm[tid] = cw
                work_paid_binaries[tid].add(cw_sha)
                self._record_champion_in_archive(work_champion_archive, tid, cw)

            epoch_advances.extend(advs)
            epoch_rejections.extend(rej)

        work_history = _active_credits([a for a in work_history if a.epoch != epoch], revoked)
        work_history.extend(epoch_advances)

        task_weights = {tid: t.bounty_weight for tid, t in self.tasks.items()}
        _, raw_weights, w_burn = update_ledger_and_weights(
            history_advances=work_history,
            task_weights=task_weights,
            active_uids=sorted_uids,
            current_epoch=epoch,
            decay=self.decay,
            s_target=self.s_target,
            burn_uid=self.burn_uid,
            active_hotkeys=active_hotkeys,
        )

        # Prune expired cooldown entries ONCE right after adjudication so continuous and restarted
        # validators hash, persist, and retain the exact same active cooldown state.
        work_hotkey_cd = {
            tid: {hk: int(b) for hk, b in m.items() if int(b) > epoch}
            for tid, m in work_hotkey_cd.items()
        }

        adv_dicts = [
            {
                "epoch": a.epoch,
                "task_id": a.task_id,
                "uid": a.uid,
                "hotkey": a.hotkey,
                "commit_block": a.commit_block,
                "artifact_hash": a.artifact_hash,
                "wasm_sha256": a.wasm_sha256,
                "delta": a.delta,
                "commit_hash": a.commit_hash,
                "prev_frontier": a.prev_frontier,
                "new_frontier": a.new_frontier,
                "bounty_weight": a.bounty_weight,
            }
            for a in epoch_advances
        ]
        # Single canonical simplex vector shared by receipt, SQLite, and Subtensor wire call
        canon_weights = canonical_simplex_weights(raw_weights, sorted_uids, scale=1_000_000)
        u16_uids, u16_vals = encode_u16_weights(canon_weights, sorted_uids)
        audit_digest = compute_validator_digest(self.validator_hotkey, cost_matrix)
        rounded_weights = {str(u): canon_weights[u] for u in sorted_uids}
        # Bind complete canonical state transition (parent digest, exact awards, archive order, paid set,
        # pruned cooldowns, and sorted effective replay-ledger delta `terminal_seen`).
        effective_terminal_seen = [
            [ch, tid, hk, out]
            for ch, (tid, hk, out) in sorted(terminal_seen_this_epoch.items())
            if ch not in work_seen_epochs
        ]
        rewarded_uid_hotkeys = {
            str(u): str(active_hotkeys[u])
            for u in sorted_uids
            if u != self.burn_uid and canon_weights[u] > 0.0 and active_hotkeys and u in active_hotkeys
        }
        receipt_fields = _seal_receipt_fields(eval_rows, epoch_rejections, w_burn)
        manifest_body = {
            "netuid": self.chain.netuid,
            "execution_mode": self.execution_mode,
            "open_external": bool(eff_is_open),
            "burn_uid": int(self.burn_uid),
            "epoch": epoch,
            "parent_epoch": run_parent_epoch,
            "parent_manifest_digest": run_parent_digest,
            "commit_start_block": int(commit_start_block or 0),
            "deadline_block": int(commit_deadline_block or 0),
            "deadline_block_hash": deadline_block_hash or "",
            "drand_round": int(beacon["round"]),
            "drand_signature": str(beacon["signature"]),
            "cost_matrix": cost_matrix,
            "advances": adv_dicts,
            "revoked_wasm": [list(pair) for pair in sorted(revoked)],
            "receipt_fields_sha256": _hash_manifest_body(receipt_fields),
            "weights": rounded_weights,
            "u16_weights": {"uids": u16_uids, "values": u16_vals},
            "rewarded_uid_hotkeys": rewarded_uid_hotkeys,
            "hotkey_cooldowns": work_hotkey_cd,
            "archive_hashes": {tid: [sha for sha, _ in items] for tid, items in work_champion_archive.items()},
            "champion_hashes": {tid: hashlib.sha256(wb).hexdigest() for tid, wb in work_champion_wasm.items()},
            "paid_binaries": {tid: sorted(shas) for tid, shas in work_paid_binaries.items()},
            "terminal_seen": effective_terminal_seen,
        }
        epoch_manifest_digest = _hash_manifest_body(manifest_body)

        summary = {
            "epoch": epoch,
            "commit_start_block": int(commit_start_block or 0),
            "deadline_block": int(commit_deadline_block or 0),
            "deadline_block_hash": deadline_block_hash,
            "validator_hotkey": self.validator_hotkey,
            "drand": beacon,
            "audit_digest": audit_digest,
            "epoch_manifest_digest": epoch_manifest_digest,
            "manifest_body": manifest_body,
            "cost_matrix": cost_matrix,
            **receipt_fields,
            "weights": rounded_weights,
            "u16_weights": {"uids": u16_uids, "values": u16_vals},
            "advances": adv_dicts,
            "submit_result": {"ready": True},
        }

        if expected_manifest_digest is not None and epoch_manifest_digest != expected_manifest_digest:
            raise ValueError(
                f"expected_manifest_digest_mismatch:computed={epoch_manifest_digest}!={expected_manifest_digest}"
            )

        prep_id = os.urandom(16).hex()
        m_body_snap = copy.deepcopy(manifest_body)
        summary_snap = copy.deepcopy(summary)
        # Store opaque validator-local preparation bound to DB identity, mode, parent digest & manifest digest;
        # commit/stage derives all persisted consensus state strictly from the verified manifest_body.
        self._register_prepared_transition(
            prep_id,
            {
                "prep_id": prep_id,
                "binding": self._validator_binding_tuple(),
                "mode": "fresh",
                "epoch": int(epoch),
                "commit_start_block": commit_start_block,
                "commit_deadline_block": commit_deadline_block,
                "parent_epoch": run_parent_epoch,
                "parent_manifest_digest": run_parent_digest,
                "epoch_manifest_digest": epoch_manifest_digest,
                "manifest_body": m_body_snap,
                "summary": summary_snap,
                "champion_wasm": dict(work_champion_wasm),
                "champion_archive": {tid: list(items) for tid, items in work_champion_archive.items()},
                "prior_frontiers": dict(work_prior_frontiers),
                "active_hotkeys": dict(active_hotkeys) if active_hotkeys is not None else None,
            },
        )
        return {
            "prep_id": prep_id,
            "mode": "fresh",
            "epoch": int(epoch),
            "commit_start_block": commit_start_block,
            "commit_deadline_block": commit_deadline_block,
            "parent_epoch": run_parent_epoch,
            "parent_manifest_digest": run_parent_digest,
            "epoch_manifest_digest": epoch_manifest_digest,
            "manifest_body": copy.deepcopy(m_body_snap),
            "summary": copy.deepcopy(summary_snap),
        }

    def _resolve_prepared_transition(
        self,
        prepared: str | dict[str, Any],
        *,
        expected_manifest_digest: str | None = None,
    ) -> tuple[dict[str, Any], str, dict[str, Any]]:
        """Resolve an opaque validator-local preparation ID and verify binding + canonical hash."""
        prep_id = prepared if isinstance(prepared, str) else str((prepared or {}).get("prep_id") or "")
        internal = self._prepared_transitions.get(prep_id)
        if internal is None:
            raise ValueError(f"unknown_or_foreign_preparation_id:{prep_id or '<missing>'}")
        if internal["binding"] != self._validator_binding_tuple():
            raise ValueError(
                f"preparation_validator_binding_mismatch:{internal['binding']}!={self._validator_binding_tuple()}"
            )
        epoch = int(internal["epoch"])
        verified_digest, m_body = self._verify_manifest_integrity(
            internal["summary"],
            epoch=epoch,
            commit_start_block=internal.get("commit_start_block"),
            commit_deadline_block=internal.get("commit_deadline_block"),
            expected_manifest_digest=expected_manifest_digest,
            label="prepared",
        )
        if verified_digest != str(internal.get("epoch_manifest_digest") or ""):
            raise ValueError(
                f"prepared_manifest_integrity_mismatch:recomputed={verified_digest}!=prepared={internal.get('epoch_manifest_digest')}"
            )
        if internal["mode"] == "fresh":
            if int(internal["parent_epoch"]) != int(self._hydrated_parent_epoch) or str(
                internal["parent_manifest_digest"]
            ) != str(self._hydrated_parent_manifest_digest):
                raise RuntimeError(
                    f"stale_preparation_parent:prep=({internal['parent_epoch']},{internal['parent_manifest_digest']})"
                    f"!=cur=({self._hydrated_parent_epoch},{self._hydrated_parent_manifest_digest})"
                )
            # Verify EXACT task sets, ordered (sha, blob) archive agreement, and manifest-bound champion hashes!
            expected_tids = set(self.tasks.keys())
            arch_hashes = m_body.get("archive_hashes") or {}
            champ_hashes = m_body.get("champion_hashes") or {}
            if (
                set(internal["champion_archive"].keys()) != expected_tids
                or set(internal["champion_wasm"].keys()) != expected_tids
                or set(arch_hashes.keys()) != expected_tids
                or set(champ_hashes.keys()) != expected_tids
            ):
                raise ValueError("prepared_task_set_mismatch")
            for tid in expected_tids:
                items = internal["champion_archive"][tid]
                exp_arch = list(arch_hashes[tid])
                if len(items) != len(exp_arch):
                    raise ValueError(f"prepared_archive_len_mismatch:{tid}")
                for (lbl_sha, wb), exp_sha in zip(items, exp_arch):
                    act_sha = hashlib.sha256(wb).hexdigest()
                    if lbl_sha != act_sha or act_sha != str(exp_sha):
                        raise ValueError(f"prepared_archive_hash_mismatch:{tid}")
                if hashlib.sha256(internal["champion_wasm"][tid]).hexdigest() != str(champ_hashes[tid]):
                    raise ValueError(f"prepared_champion_hash_mismatch:{tid}")
        return internal, verified_digest, m_body

    def _derive_consensus_state_from_manifest(
        self,
        m_body: dict[str, Any],
        *,
        require_live_ownership_coverage: bool = False,
    ) -> tuple[list[FrontierAdvance], dict[str, dict[str, int]], dict[str, set[str]], dict[str, tuple[str, str, str]]]:
        """Derive all persisted consensus rows strictly from the hash-verified `manifest_body`."""
        return _validate_manifest_consensus_collections(
            m_body,
            expected_task_ids=set(self.tasks.keys()),
            expected_burn_uid=int(self.burn_uid),
            require_live_ownership_coverage=require_live_ownership_coverage,
        )

    def _check_stage_ready_locked(
        self,
        prepared: str | dict[str, Any],
        *,
        expected_manifest_digest: str | None = None,
    ) -> tuple[dict[str, Any], str, dict[str, Any]]:
        """Under validator submit lock, verify all preconditions to stage/keep durable `ready` state."""
        internal, verified_digest, m_body = self._resolve_prepared_transition(
            prepared, expected_manifest_digest=expected_manifest_digest
        )
        epoch = int(internal["epoch"])
        if internal["mode"] == "sealed":
            self.verify_sealed_epoch_integrity(
                epoch,
                commit_start_block=internal.get("commit_start_block"),
                commit_deadline_block=internal.get("commit_deadline_block"),
                expected_manifest_digest=verified_digest,
                reject_pending=True,
            )
            return internal, verified_digest, m_body
        if internal["mode"] != "fresh":
            raise ValueError(f"invalid_prepared_epoch_mode:{internal['mode']}")
        cur_max = self._max_sealed_epoch()
        if cur_max != int(internal["parent_epoch"]):
            raise RuntimeError(f"stale_parent_epoch:hydrated={internal['parent_epoch']}!=db={cur_max}")
        if cur_max > 0 and epoch < cur_max:
            raise ValueError(f"out_of_order_epoch:{epoch}<{cur_max}")
        if not self.chain.offline:
            if cur_max > 0:
                if epoch != cur_max + 1:
                    raise ValueError(f"noncontiguous_live_epoch:{epoch}!={cur_max + 1}")
                parent_row = self._load_sealed_epoch(cur_max)
                p_status = parent_row[1] if parent_row is not None else ""
                if p_status not in TERMINAL_SUBMISSION_STATUSES:
                    raise RuntimeError(f"parent_epoch_not_submitted:parent={cur_max}:status={p_status}")
            elif epoch < 1:
                raise ValueError(f"invalid_bootstrap_epoch:{epoch}")
        return internal, verified_digest, m_body

    def _retire_preparations_through(self, epoch: int, prep_id: str | None = None) -> None:
        if prep_id:
            self._prepared_transitions.pop(prep_id, None)
        for k in [k for k, v in self._prepared_transitions.items() if int(v.get("epoch", -1)) <= int(epoch)]:
            self._prepared_transitions.pop(k, None)

    def stage_prepared_epoch(
        self,
        prepared: str | dict[str, Any],
        *,
        expected_manifest_digest: str | None = None,
        assume_locked: bool = False,
        paired_peer_dbs: list[Path] | None = None,
        paired_decision_path: Path | str | None = None,
        paired_lock_grant: _PairedLockGrant | None = None,
    ) -> dict[str, Any]:
        """Durably seal a verified prepared transition into SQLite as `ready` (NEVER `pending`)."""
        if self.require_paired_policy and not self.chain.offline and self._load_db_paired_policy() is None:
            raise RuntimeError(f"live_validator_requires_bound_paired_policy:{self.db_path}")
        lock_ctx = contextlib.nullcontext() if assume_locked else self._validator_submit_lock()
        with lock_ctx:
            internal, verified_digest, m_body = self._check_stage_ready_locked(
                prepared, expected_manifest_digest=expected_manifest_digest
            )
            epoch = int(internal["epoch"])
            if internal["mode"] == "sealed":
                sealed_summary, s_stat, _ = self.verify_sealed_epoch_integrity(
                    epoch,
                    commit_start_block=internal.get("commit_start_block"),
                    commit_deadline_block=internal.get("commit_deadline_block"),
                    expected_manifest_digest=verified_digest,
                    reject_pending=True,
                )
                if s_stat not in TERMINAL_SUBMISSION_STATUSES:
                    self._derive_consensus_state_from_manifest(
                        sealed_summary["manifest_body"],
                        require_live_ownership_coverage=(not self.chain.offline),
                    )
                    _canonicalize_and_validate_export_summary(
                        sealed_summary,
                        sealed_summary["manifest_body"],
                        epoch=epoch,
                        verified_digest=verified_digest,
                        expected_task_ids=set(self.tasks.keys()),
                        require_modern_drand=(not self.chain.offline),
                        require_eval_cost_correspondence=(not self.chain.offline),
                    )
                self._retire_preparations_through(epoch, internal["prep_id"])
                return sealed_summary

            paired_roster_json = ""
            db_pol = self._load_db_paired_policy()
            if paired_peer_dbs or db_pol is not None:
                if db_pol is None:
                    # Fresh paired staging REQUIRES an already-bound durable roster installed atomically
                    # via `bind_paired_validators()` (never accepting caller-supplied peers on an unbound DB!).
                    raise RuntimeError(f"paired_staging_requires_bound_policy:epoch={epoch}")
                if not paired_peer_dbs:
                    # Reject standalone fresh staging on a paired DB so an unstaged peer restarted
                    # alone can NEVER write a conflicting write-once `ready` seal!
                    raise RuntimeError(f"paired_staging_requires_coordinated_round:epoch={epoch}")
                dec_p = Path(paired_decision_path) if paired_decision_path is not None else self.paired_decision_path
                if dec_p is None:
                    raise ValueError("paired_staging_requires_decision_path")
                resolved_peers = sorted({str(Path(p).resolve()) for p in paired_peer_dbs})
                if len(resolved_peers) != len(paired_peer_dbs) or len(resolved_peers) < 2:
                    raise ValueError(f"invalid_paired_roster_peers:{paired_peer_dbs}")
                if str(self.db_path.resolve()) not in resolved_peers:
                    raise ValueError(f"invalid_paired_roster_self_missing:{resolved_peers}")
                # Require active coordinated lock grant proving ALL peers' submit locks are held!
                if (
                    not assume_locked
                    or not isinstance(paired_lock_grant, _PairedLockGrant)
                    or not paired_lock_grant.active
                    or list(paired_lock_grant.resolved_peers) != resolved_peers
                ):
                    raise RuntimeError(f"paired_staging_requires_coordinated_locks:epoch={epoch}")
                if sorted(str(p) for p in db_pol["peer_dbs"]) != resolved_peers:
                    raise ValueError(f"paired_staging_roster_mismatch:policy={db_pol['peer_dbs']}!=stage={resolved_peers}")
                if Path(dec_p).resolve().parent != Path(str(db_pol["decision_dir"])).resolve():
                    raise ValueError(
                        f"paired_staging_decision_dir_mismatch:dec={Path(dec_p).resolve().parent}!=policy={db_pol['decision_dir']}"
                    )
                paired_roster_json = json.dumps(
                    {
                        "peer_dbs": resolved_peers,
                        "decision_path": str(dec_p.resolve()),
                    },
                    sort_keys=True,
                )

            # Validate raw JSON UID keys & weight types BEFORE any float/int coercion AND before writing `ready`!
            parse_and_verify_manifest_weights(
                m_body["weights"],
                m_body.get("u16_weights"),
                require_sealed=True,
                require_sdk_check=(not self.chain.offline),
            )
            self._resolve_manifest_open_external(
                m_body, caller_open_external=None, epoch=epoch, require_for_live_broadcast=False
            )

            advances, hotkey_cd, paid_bins, terminal_seen = self._derive_consensus_state_from_manifest(
                m_body, require_live_ownership_coverage=(not self.chain.offline)
            )
            summary = _canonicalize_and_validate_export_summary(
                internal["summary"], m_body, epoch=epoch, verified_digest=verified_digest,
                expected_task_ids=set(self.tasks), require_modern_drand=not self.chain.offline,
                require_eval_cost_correspondence=not self.chain.offline,
            )
            self._persist_epoch_atomic(
                summary=summary,
                epoch_advances=advances,
                hotkey_cooldowns=hotkey_cd,
                champion_wasm=internal["champion_wasm"],
                champion_archive=internal["champion_archive"],
                paid_binaries=paid_bins,
                terminal_seen=terminal_seen,
                active_hotkeys=internal["active_hotkeys"],
                expected_parent_epoch=int(internal["parent_epoch"]),
                initial_status="ready",
                paired_roster_json=paired_roster_json,
            )
            new_history = [a for a in self.history_advances if a.epoch != epoch]
            new_history.extend(advances)
            self.history_advances = _active_credits(new_history, _credit_revocations(m_body))
            self.hotkey_cooldowns = {tid: dict(m) for tid, m in hotkey_cd.items()}
            self.champion_wasm = dict(internal["champion_wasm"])
            self.champion_archive = {tid: list(items) for tid, items in internal["champion_archive"].items()}
            self.paid_binaries = {tid: set(shas) for tid, shas in paid_bins.items()}
            self.prior_frontiers = dict(internal["prior_frontiers"])
            for chash in terminal_seen:
                self.seen_commit_epochs.setdefault(chash, epoch)
            self.seen_commit_hashes = set(self.seen_commit_epochs.keys())
            self._hydrated_parent_epoch = max(self._hydrated_parent_epoch, epoch)
            self._hydrated_parent_manifest_digest = verified_digest
            self._sync_uid_cooldown_view(epoch, internal["active_hotkeys"])
            self._retire_preparations_through(epoch, internal["prep_id"])
            return summary

    def broadcast_staged_epoch(
        self,
        epoch: int,
        *,
        commit_start_block: int | None = None,
        commit_deadline_block: int | None = None,
        expected_manifest_digest: str | None = None,
        dry_run: bool = False,
        paired_decision_path: Path | str | None = None,
        open_external: bool | None = None,
    ) -> dict[str, Any]:
        """Broadcast a durably staged (`ready` or `failed`) epoch strictly under lock.

        Verifies committed `open_external` worker policy, paired joint decision (when configured),
        and exact wire u16 parity with the pinned Bittensor SDK normalizer BEFORE transitioning
        `ready/failed -> pending`, and resolves out of `pending` ONLY on explicit three-way
        `submitted` or `failed` outcomes.
        """
        if not isinstance(dry_run, bool):
            raise TypeError(f"invalid_boolean_flag:dry_run={dry_run!r}")
        if open_external is not None and not isinstance(open_external, bool):
            raise TypeError(f"invalid_boolean_flag:open_external={open_external!r}")
        decision_p = Path(paired_decision_path) if paired_decision_path is not None else self.paired_decision_path
        if self.require_paired_policy and not self.chain.offline and self._load_db_paired_policy() is None:
            raise RuntimeError(f"live_validator_requires_bound_paired_policy:{self.db_path}")
        with self._validator_submit_lock():
            recheck = self._load_sealed_epoch(epoch)
            if recheck is None:
                raise RuntimeError(f"sealed_epoch_vanished:{epoch}")
            recheck_summary, recheck_status = recheck
            if recheck_status not in VALID_SUBMISSION_STATUSES:
                raise RuntimeError(f"unknown_submission_status:epoch={epoch}:status={recheck_status!r}")
            if recheck_status in TERMINAL_SUBMISSION_STATUSES:
                term_dig, term_body = self._verify_manifest_integrity(
                    recheck_summary,
                    epoch=epoch,
                    commit_start_block=commit_start_block,
                    commit_deadline_block=commit_deadline_block,
                    expected_manifest_digest=expected_manifest_digest,
                    label="locked",
                )
                return _canonicalize_and_validate_export_summary(
                    recheck_summary,
                    term_body,
                    epoch=epoch,
                    verified_digest=term_dig,
                    expected_task_ids=set(self.tasks.keys()),
                )
            if recheck_status == "pending" and not self.chain.offline:
                raise RuntimeError(f"ambiguous_pending_submission_blocked:epoch={epoch}")
            if not dry_run and recheck_status not in ("ready", "failed"):
                raise RuntimeError(f"invalid_live_broadcast_status:epoch={epoch}:status={recheck_status!r}")
            locked_max = self._max_sealed_epoch()
            if epoch < locked_max:
                raise ValueError(f"cannot_retry_superseded_epoch:{epoch}<{locked_max}")
            verified_digest, locked_body = self._verify_manifest_integrity(
                recheck_summary,
                epoch=epoch,
                commit_start_block=commit_start_block,
                commit_deadline_block=commit_deadline_block,
                expected_manifest_digest=expected_manifest_digest,
                label="locked",
            )
            recheck_summary = _canonicalize_and_validate_export_summary(
                recheck_summary,
                locked_body,
                epoch=epoch,
                verified_digest=verified_digest,
                expected_task_ids=set(self.tasks.keys()),
                require_modern_drand=(not self.chain.offline and not dry_run),
                require_eval_cost_correspondence=(not self.chain.offline and not dry_run),
            )
            # Enforce manifest-bound `open_external` AND `burn_uid` policy BEFORE `pending`!
            bound_open = self._resolve_manifest_open_external(
                locked_body,
                caller_open_external=open_external,
                epoch=epoch,
                require_for_live_broadcast=(not dry_run),
            )
            self._resolve_live_admission_policy(open_external=bound_open)
            if "burn_uid" in locked_body:
                if type(locked_body["burn_uid"]) is not int or locked_body["burn_uid"] != int(self.burn_uid):
                    raise ValueError(
                        f"manifest_burn_uid_mismatch:epoch={epoch}:manifest={locked_body['burn_uid']!r}!=validator={self.burn_uid}"
                    )
            elif not self.chain.offline and not dry_run:
                raise RuntimeError(f"legacy_seal_missing_burn_uid:epoch={epoch}")
            # Enforce durable SQLite-persisted paired roster (survives ordinary restart even if
            # caller omits paired_decision_path!) OR explicit configured paired_decision_path.
            persisted_roster = self._load_paired_roster(epoch)
            effective_dec_path = decision_p
            expected_roster: list[str] | None = None
            if persisted_roster is not None:
                expected_roster = [str(p) for p in (persisted_roster.get("peer_dbs") or [])]
                persisted_dec_str = persisted_roster.get("decision_path")
                if persisted_dec_str:
                    persisted_dec_path = Path(str(persisted_dec_str)).resolve()
                    if effective_dec_path is not None and Path(effective_dec_path).resolve() != persisted_dec_path:
                        raise ValueError(
                            f"paired_decision_path_override_mismatch:caller={Path(effective_dec_path).resolve()}!=persisted={persisted_dec_path}"
                        )
                    effective_dec_path = persisted_dec_path
            if effective_dec_path is not None and not dry_run:
                verify_paired_decision(
                    effective_dec_path,
                    db_path=self.db_path,
                    epoch=epoch,
                    epoch_manifest_digest=verified_digest,
                    commit_start_block=commit_start_block,
                    deadline_block=commit_deadline_block,
                    expected_peer_dbs=expected_roster,
                )
            elif expected_roster is not None and not dry_run:
                raise RuntimeError(f"paired_decision_missing:persisted_roster:epoch={epoch}")
            # Validate raw JSON UID keys & weight types BEFORE any float/int coercion AND BEFORE `pending`!
            sealed_uids, sealed_w, _, _ = parse_and_verify_manifest_weights(
                locked_body["weights"],
                locked_body.get("u16_weights"),
                require_sealed=True,
                require_sdk_check=(not self.chain.offline and not dry_run),
            )
            if dry_run:
                if not self.chain.offline:
                    raise ValueError("live_dry_run_cannot_broadcast_staged")
                submit_res = self.chain.submit_weights(self.wallet, sealed_uids, sealed_w, dry_run=True)
                self._transition_submission_status_conditional(epoch, ("ready", "failed", "dry_run"), "dry_run", submit_res)
                recheck_summary["submit_result"] = submit_res
                return recheck_summary
            # Live ownership guard: recheck every positively rewarded non-burn `(uid, hotkey)` against
            # the CURRENT finalized metagraph BEFORE `pending` so recycled/reassigned UIDs NEVER receive
            # stale weights (recording terminal `stale_uid_ownership` outcome with ZERO RPCs!).
            if not self.chain.offline:
                eff_burn_uid = int(locked_body["burn_uid"])
                non_burn_rewarded = [
                    int(u) for u, w in zip(sealed_uids, sealed_w) if int(u) != eff_burn_uid and float(w) > 0.0
                ]
                r_map = locked_body.get("rewarded_uid_hotkeys")
                if not isinstance(r_map, dict):
                    if non_burn_rewarded:
                        raise RuntimeError(f"legacy_seal_missing_rewarded_uid_hotkeys:epoch={epoch}")
                else:
                    exp_r_set = {str(u_chk) for u_chk in non_burn_rewarded}
                    if set(r_map.keys()) != exp_r_set:
                        raise RuntimeError(
                            f"sealed_manifest_rewarded_coverage_mismatch:epoch={epoch}:"
                            f"keys={sorted(r_map.keys())}!={sorted(exp_r_set)}"
                        )
                if non_burn_rewarded:
                    assert isinstance(r_map, dict)
                    for u_chk in non_burn_rewarded:
                        exp_hk = r_map.get(str(u_chk))
                        if not _is_valid_utf8_text(exp_hk) or not exp_hk:
                            raise RuntimeError(f"sealed_manifest_missing_rewarded_hotkey:epoch={epoch}:uid={u_chk}")
                    cur_fin_blk = int(self.chain.finalized_block())
                    cur_meta = self.chain.read_metagraph(at_block=cur_fin_blk)
                    cur_hks = cur_meta.get("active_hotkeys") or {}
                    drifted = {
                        str(u_chk): {
                            "expected_hotkey": str(r_map[str(u_chk)]),
                            "current_hotkey": cur_hks.get(u_chk),
                        }
                        for u_chk in non_burn_rewarded
                        if cur_hks.get(u_chk) != str(r_map[str(u_chk)])
                    }
                    if drifted:
                        stale_res = {
                            "outcome": "stale_uid_ownership",
                            "success": False,
                            "finalized_block": cur_fin_blk,
                            "drifted_uids": drifted,
                        }
                        self._transition_submission_status_conditional(
                            epoch, ("ready", "failed"), "stale_uid_ownership", stale_res
                        )
                        recheck_summary["submit_result"] = stale_res
                        return recheck_summary
            # Conditional SQL state transition: ONLY `ready`/`failed` may enter `pending` (rowcount == 1)!
            self._transition_submission_status_conditional(epoch, ("ready", "failed"), "pending", {"pending": True})
            submit_res = self.chain.submit_weights(self.wallet, sealed_uids, sealed_w, dry_run=False)
            outcome = self._classify_submit_outcome(submit_res)
            if outcome in ("submitted", "failed"):
                self._transition_submission_status_conditional(epoch, ("pending",), outcome, submit_res)
            else:
                # Ambiguous SDK response: leave row durably `pending` (fail closed)!
                raise RuntimeError(f"ambiguous_submit_weights_result:epoch={epoch}")
            recheck_summary["submit_result"] = submit_res
            return recheck_summary

    def commit_prepared_epoch(
        self,
        prepared: str | dict[str, Any],
        *,
        expected_manifest_digest: str | None = None,
        dry_run: bool = False,
        persist: bool | None = None,
        paired_decision_path: Path | str | None = None,
        open_external: bool | None = None,
    ) -> dict[str, Any]:
        """Stage as `ready` and broadcast an opaque validator-bound prepared transition."""
        if not isinstance(dry_run, bool):
            raise TypeError(f"invalid_boolean_flag:dry_run={dry_run!r}")
        if persist is not None and not isinstance(persist, bool):
            raise TypeError(f"invalid_boolean_flag:persist={persist!r}")
        self._resolve_live_admission_policy(open_external=open_external)
        if not self.chain.offline:
            if not dry_run and persist is False:
                raise ValueError("live_broadcast_requires_persistence")
            if dry_run and persist is True:
                raise ValueError("live_dry_run_cannot_persist")
        should_persist: bool = persist if persist is not None else (self.chain.offline or not dry_run)

        internal, verified_digest, m_body = self._resolve_prepared_transition(
            prepared, expected_manifest_digest=expected_manifest_digest
        )
        epoch = int(internal["epoch"])
        mode = str(internal["mode"])
        prep_id = str(internal["prep_id"])
        # Compare caller's `open_external` flag against the prepared manifest BEFORE staging
        # so a contradictory prepare/commit policy can NEVER leave a durable wrong-policy seal!
        is_already_terminal = (mode == "sealed") and (
            str(internal.get("submission_status") or "") in TERMINAL_SUBMISSION_STATUSES
        )
        if not is_already_terminal:
            bound_open = self._resolve_manifest_open_external(
                m_body,
                caller_open_external=open_external,
                epoch=epoch,
                require_for_live_broadcast=(should_persist and not dry_run),
            )
            self._resolve_live_admission_policy(open_external=bound_open)
        if mode == "sealed":
            self._retire_preparations_through(epoch, prep_id)
            raw_st = internal.get("submission_status")
            sub_status = str(raw_st) if raw_st is not None else ""
            if sub_status not in VALID_SUBMISSION_STATUSES:
                raise RuntimeError(f"unknown_submission_status:epoch={epoch}:status={sub_status!r}")
            if not should_persist or dry_run or sub_status in TERMINAL_SUBMISSION_STATUSES:
                return copy.deepcopy(internal["summary"])
            return self.broadcast_staged_epoch(
                epoch,
                commit_start_block=internal.get("commit_start_block"),
                commit_deadline_block=internal.get("commit_deadline_block"),
                expected_manifest_digest=verified_digest,
                dry_run=False,
                paired_decision_path=paired_decision_path,
                open_external=open_external,
            )

        if not should_persist:
            # Non-persistent live execution is strictly preview-only by construction: NEVER sends live RPCs!
            if not self.chain.offline and not dry_run:
                raise ValueError("live_broadcast_requires_persistence")
            self._prepared_transitions.pop(prep_id, None)
            sorted_uids = sorted(int(u) for u in m_body["weights"].keys())
            ordered_weights = [float(m_body["weights"][str(u)]) for u in sorted_uids]
            summary = copy.deepcopy(internal["summary"])
            effective_dry_run = True if not self.chain.offline else dry_run
            summary["submit_result"] = self.chain.submit_weights(
                self.wallet, sorted_uids, ordered_weights, dry_run=effective_dry_run
            )
            return summary

        self.stage_prepared_epoch(prep_id, expected_manifest_digest=verified_digest)
        return self.broadcast_staged_epoch(
            epoch,
            commit_start_block=internal.get("commit_start_block"),
            commit_deadline_block=internal.get("commit_deadline_block"),
            expected_manifest_digest=verified_digest,
            dry_run=dry_run,
            paired_decision_path=paired_decision_path,
            open_external=open_external,
        )

    def run_epoch(
        self,
        epoch: int,
        drand_beacon: dict[str, Any] | None = None,
        reveals: dict[str, RevealPayload] | None = None,
        reveal_fetcher: Callable[[CommitPayload], RevealPayload | None] | None = None,
        active_uids: list[int] | None = None,
        active_hotkeys: dict[int, str] | None = None,
        axon_endpoints: dict[str, str] | None = None,
        commit_start_block: int | None = None,
        commit_deadline_block: int | None = None,
        pinned_drand_round: int | None = None,
        expected_manifest_digest: str | None = None,
        dry_run: bool = True,
        persist: bool | None = None,
        wait_for_drand: bool = True,
        open_external: bool | None = None,
        retry_compile_strikes_inline: bool | None = None,
    ) -> dict[str, Any]:
        """Execute 6-phase deterministic CycleTithe epoch with sealed idempotent persistence."""
        if not isinstance(dry_run, bool):
            raise TypeError(f"invalid_boolean_flag:dry_run={dry_run!r}")
        if persist is not None and not isinstance(persist, bool):
            raise TypeError(f"invalid_boolean_flag:persist={persist!r}")
        if not isinstance(wait_for_drand, bool):
            raise TypeError(f"invalid_boolean_flag:wait_for_drand={wait_for_drand!r}")
        if retry_compile_strikes_inline is not None and not isinstance(retry_compile_strikes_inline, bool):
            raise TypeError(f"invalid_boolean_flag:retry_compile_strikes_inline={retry_compile_strikes_inline!r}")
        if not self.chain.offline:
            if not dry_run and persist is False:
                raise ValueError("live_broadcast_requires_persistence")
            if dry_run and persist is True:
                raise ValueError("live_dry_run_cannot_persist")
        should_persist: bool = persist if persist is not None else (self.chain.offline or not dry_run)
        eff_inline_retry: bool = (
            (should_persist and not dry_run and not self.chain.offline)
            if retry_compile_strikes_inline is None
            else retry_compile_strikes_inline
        )
        prepared = self.prepare_epoch(
            epoch=epoch,
            drand_beacon=drand_beacon,
            reveals=reveals,
            reveal_fetcher=reveal_fetcher,
            active_uids=active_uids,
            active_hotkeys=active_hotkeys,
            axon_endpoints=axon_endpoints,
            commit_start_block=commit_start_block,
            commit_deadline_block=commit_deadline_block,
            pinned_drand_round=pinned_drand_round,
            expected_manifest_digest=expected_manifest_digest,
            wait_for_drand=wait_for_drand,
            reject_pending=(should_persist and not dry_run),
            allow_strike_mutations=(should_persist and not dry_run),
            retry_compile_strikes_inline=eff_inline_retry,
            open_external=open_external,
        )
        return self.commit_prepared_epoch(
            prepared,
            expected_manifest_digest=expected_manifest_digest,
            dry_run=dry_run,
            persist=should_persist,
            open_external=open_external,
        )

    def _sync_uid_cooldown_view(self, current_epoch: int, active_hotkeys: dict[int, str] | None) -> None:
        hk_to_uid = {hk: u for u, hk in (active_hotkeys or {}).items()}
        for tid in self.tasks:
            uid_cd: dict[int, int] = {}
            for hk, blocked_until in self.hotkey_cooldowns.get(tid, {}).items():
                rem = int(blocked_until) - int(current_epoch)
                if rem > 0 and hk in hk_to_uid:
                    uid_cd[hk_to_uid[hk]] = rem
            self.cooldowns[tid] = uid_cd

    def _persist_epoch_atomic(
        self,
        summary: dict[str, Any],
        epoch_advances: list[FrontierAdvance],
        hotkey_cooldowns: dict[str, dict[str, int]],
        champion_wasm: dict[str, bytes],
        champion_archive: dict[str, list[tuple[str, bytes]]],
        paid_binaries: dict[str, set[str]],
        terminal_seen: dict[str, tuple[str, str, str]],
        active_hotkeys: dict[int, str] | None,
        expected_parent_epoch: int,
        initial_status: str = "ready",
        paired_roster_json: str = "",
    ) -> None:
        # Derive authoritative SQLite epoch key strictly from verified manifest_body when present.
        if self._hydration_integrity_error is not None:
            raise self._hydration_integrity_error
        m_body = summary.get("manifest_body")
        if isinstance(m_body, dict) and "epoch" in m_body:
            if isinstance(m_body.get("epoch"), bool) or not isinstance(m_body.get("epoch"), int):
                raise RuntimeError(f"persist_requires_verified_manifest_body:invalid_epoch:{m_body.get('epoch')!r}")
            epoch = int(m_body["epoch"])
            if isinstance(summary.get("epoch"), bool) or int(summary["epoch"]) != epoch:
                raise ValueError(f"persist_epoch_key_mismatch:summary={summary['epoch']}!=manifest={epoch}")
        else:
            epoch = int(summary["epoch"])
        hk_to_uid = {hk: u for u, hk in (active_hotkeys or {}).items()}
        conn = sqlite3.connect(self.db_path, isolation_level=None)
        try:
            conn.execute("BEGIN IMMEDIATE")
            row_max = conn.execute("SELECT MAX(epoch) FROM epochs").fetchone()
            cur_max = int(row_max[0]) if row_max and row_max[0] is not None else 0
            if cur_max != int(expected_parent_epoch):
                raise RuntimeError(
                    f"stale_parent_epoch:hydrated={expected_parent_epoch}!=db={cur_max}"
                )
            if cur_max > 0 and epoch < cur_max:
                raise ValueError(f"out_of_order_epoch:{epoch}<{cur_max}")
            if not self.chain.offline:
                if cur_max > 0:
                    if epoch != cur_max + 1:
                        raise ValueError(f"noncontiguous_live_epoch:{epoch}!={cur_max + 1}")
                    prow = conn.execute(
                        "SELECT submission_status, receipt_json FROM epochs WHERE epoch = ?",
                        (cur_max,),
                    ).fetchone()
                    p_status = str(prow[0]) if (prow and prow[0] is not None) else ""
                    if p_status not in TERMINAL_SUBMISSION_STATUSES:
                        raise RuntimeError(f"parent_epoch_not_submitted:parent={cur_max}:status={p_status}")
                    if not isinstance(m_body, dict):
                        raise RuntimeError(f"persist_requires_verified_manifest_body:epoch={epoch}")
                    p_rec = json.loads(prow[1]) if (prow and prow[1]) else {}
                    db_parent_dig = str(p_rec.get("epoch_manifest_digest") or "")
                    if not db_parent_dig:
                        raise RuntimeError(f"missing_parent_manifest_digest:parent={cur_max}")
                    if str(m_body.get("parent_manifest_digest") or "") != db_parent_dig:
                        raise RuntimeError(
                            f"stale_parent_manifest_digest:manifest={m_body.get('parent_manifest_digest')}!=db={db_parent_dig}"
                        )
                elif epoch < 1:
                    raise ValueError(f"invalid_bootstrap_epoch:{epoch}")
            # Derive BOTH persisted weight tables AND authoritative epoch key strictly from verified manifest_body (NO outer fallback).
            if (
                not isinstance(m_body, dict)
                or "epoch" not in m_body
                or isinstance(m_body.get("epoch"), bool)
                or not isinstance(m_body.get("epoch"), int)
                or not isinstance(m_body.get("weights"), dict)
                or not isinstance(m_body.get("u16_weights"), dict)
            ):
                raise RuntimeError(f"persist_requires_verified_manifest_body:epoch={epoch}")
            epoch = int(m_body["epoch"])
            # Validate raw JSON UID keys & weight types BEFORE any float/int coercion AND BEFORE write-once INSERT!
            parse_and_verify_manifest_weights(
                m_body["weights"],
                m_body.get("u16_weights"),
                require_sealed=True,
                require_sdk_check=(not self.chain.offline),
            )
            # Enforce exact manifest-bound champion & archive hashes if present in manifest_body
            if isinstance(m_body.get("champion_hashes"), dict):
                for tid, exp_ch_sha in m_body["champion_hashes"].items():
                    if tid not in champion_wasm or hashlib.sha256(champion_wasm[tid]).hexdigest() != str(exp_ch_sha):
                        raise ValueError(f"persist_champion_hash_mismatch:{tid}")
            if isinstance(m_body.get("archive_hashes"), dict):
                for tid, exp_list in m_body["archive_hashes"].items():
                    items = champion_archive.get(tid, [])
                    if len(items) != len(exp_list) or any(
                        lbl != hashlib.sha256(wb).hexdigest() or lbl != str(exp)
                        for (lbl, wb), exp in zip(items, exp_list)
                    ):
                        raise ValueError(f"persist_archive_hash_mismatch:{tid}")
            persist_weights = m_body["weights"]
            persist_u16 = m_body["u16_weights"]
            # Write-once INSERT (raises IntegrityError if concurrent writer already sealed epoch)
            conn.execute(
                """
                INSERT INTO epochs (
                    epoch, drand_round, drand_sig, audit_digest, w_burn,
                    receipt_json, created_at, deadline_block, submission_status,
                    submit_result_json, u16_weights_json, paired_roster_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    epoch,
                    int(summary["drand"]["round"]),
                    str(summary["drand"]["signature"]),
                    str(summary["audit_digest"]),
                    float(summary["w_burn"]),
                    json.dumps(summary, sort_keys=True),
                    time.time(),
                    int(summary.get("deadline_block", 0)),
                    str(initial_status),
                    "{}",
                    json.dumps(persist_u16, sort_keys=True),
                    str(paired_roster_json or ""),
                ),
            )
            for ev in summary["evaluations"]:
                conn.execute(
                    """
                    INSERT INTO evaluations (
                        epoch, task_id, uid, hotkey, commit_hash, parity_ok,
                        mean_log_gain, min_log_gain, accepted_gate, reject_reason,
                        cand_costs_json, cand_fuel_sum, ref_fuel_sum, peak_pages
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    _extract_persisted_evaluation_tuple(ev, epoch=epoch),
                )
            for adv in epoch_advances:
                # Persist exact full-precision IEEE-754 floats & locked bounty_weight
                conn.execute(
                    """
                    INSERT INTO advances (
                        epoch, task_id, uid, hotkey, commit_block, artifact_hash,
                        delta, commit_hash, prev_frontier, new_frontier, bounty_weight
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        epoch,
                        adv.task_id,
                        adv.uid,
                        adv.hotkey,
                        adv.commit_block,
                        adv.artifact_hash,
                        float(adv.delta),
                        adv.commit_hash,
                        float(adv.prev_frontier),
                        float(adv.new_frontier),
                        float(adv.bounty_weight) if adv.bounty_weight is not None else None,
                    ),
                )
            # Transactionally enforce replay-set disjointness (`seen_commits`) BEFORE insert
            # so reintroducing a historical `terminal_seen` hash NEVER silently diverges via INSERT OR IGNORE!
            for chash, (tid, hk, outcome) in terminal_seen.items():
                if conn.execute("SELECT 1 FROM seen_commits WHERE commit_hash = ?", (chash,)).fetchone() is not None:
                    raise RuntimeError(f"persist_duplicate_terminal_seen:epoch={epoch}:commit={chash}")
                conn.execute(
                    "INSERT INTO seen_commits (commit_hash, epoch, task_id, hotkey, outcome) VALUES (?, ?, ?, ?, ?)",
                    (chash, epoch, tid, hk, outcome),
                )
            conn.execute("DELETE FROM hotkey_cooldowns")
            conn.execute("DELETE FROM cooldowns")
            for tid, cd_map in hotkey_cooldowns.items():
                for hk, blocked_until in cd_map.items():
                    if int(blocked_until) > epoch:
                        conn.execute(
                            "INSERT OR REPLACE INTO hotkey_cooldowns (task_id, hotkey, blocked_through_epoch) VALUES (?, ?, ?)",
                            (tid, hk, int(blocked_until)),
                        )
                        if hk in hk_to_uid:
                            conn.execute(
                                "INSERT OR REPLACE INTO cooldowns (task_id, uid, remaining) VALUES (?, ?, ?)",
                                (tid, int(hk_to_uid[hk]), int(blocked_until) - epoch),
                            )
            for tid, wbytes in champion_wasm.items():
                conn.execute(
                    "INSERT OR REPLACE INTO champions (task_id, wasm_bytes) VALUES (?, ?)",
                    (tid, wbytes),
                )
            conn.execute("DELETE FROM champion_archive")
            for tid, items in champion_archive.items():
                for idx, (sha, wb) in enumerate(items):
                    conn.execute(
                        "INSERT OR REPLACE INTO champion_archive (task_id, wasm_sha256, first_epoch, wasm_bytes) VALUES (?, ?, ?, ?)",
                        (tid, sha, idx, wb),
                    )
            # Transactionally enforce paid-set monotonicity: NEVER allow a transition/recovery to
            # drop ANY previously persisted `(task_id, wasm_sha256)` entry from `paid_binaries`!
            existing_paid_rows = conn.execute("SELECT task_id, wasm_sha256 FROM paid_binaries").fetchall()
            for ex_tid, ex_sha in existing_paid_rows:
                if str(ex_sha) not in paid_binaries.get(str(ex_tid), set()):
                    raise RuntimeError(f"persist_paid_binaries_regression:epoch={epoch}:{ex_tid}:{ex_sha}")
            for tid, shas in paid_binaries.items():
                for sha in sorted(shas):
                    conn.execute(
                        "INSERT OR IGNORE INTO paid_binaries (task_id, wasm_sha256, first_epoch) VALUES (?, ?, ?)",
                        (tid, sha, epoch),
                    )
            for uid_str, w in persist_weights.items():
                conn.execute(
                    "INSERT INTO weights_history (epoch, uid, weight) VALUES (?, ?, ?)",
                    (epoch, int(uid_str), float(w)),
                )
            # Prune ALL compile strikes & consumed pre-stage attestations once the epoch seals!
            conn.execute("DELETE FROM compile_strikes")
            conn.execute("DELETE FROM stage_attestations WHERE epoch <= ?", (epoch,))
            if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='stage_payloads'").fetchone():
                conn.execute("DELETE FROM stage_payloads WHERE epoch <= ?", (epoch,))
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="CycleTithe Validator Runner")
    parser.add_argument("--network", default="test")
    parser.add_argument("--netuid", type=int, default=673)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--epochs", type=int, default=1)
    parser.add_argument("--start-epoch", type=int, default=1)
    parser.add_argument("--genesis-block", type=int, default=8_596_581)
    parser.add_argument("--tempo", type=int, default=360)
    parser.add_argument("--drand-round", type=int, default=None)
    parser.add_argument("--commit-start-block", type=int, default=None)
    parser.add_argument("--commit-deadline-block", type=int, default=None)
    parser.add_argument("--wallet-name", default=None)
    parser.add_argument("--wallet-hotkey", default="default")
    parser.add_argument("--wallet-path", default=str(Path.home() / ".bittensor" / "wallets"))
    parser.add_argument("--local-axon-ip", default=None, help="Public IP to rewrite to 127.0.0.1 for local hairpin demo")
    parser.add_argument("--allow-private-axons", action="store_true")
    parser.add_argument("--allow-host-compile", action="store_true", help="Explicit opt-in for single-operator host builds without CYCLETITHE_BUILD_WRAPPER")
    parser.add_argument("--db-path", default=None)
    parser.add_argument("--legacy-migration-cutoff", type=int, default=None, help="Explicit one-time pre-v3 legacy epoch cutoff for DB migration")
    parser.add_argument("--window-db", default=None, help="Path to write-once scheduled_windows.db")
    parser.add_argument(
        "--allow-tempo-calendar",
        action="store_true",
        help="Explicitly allow genesis/tempo calendar in live daemon mode when no committed window DB is used",
    )
    parser.add_argument("--export-live-json", default=None)
    parser.add_argument("--daemon", action="store_true")
    parser.add_argument("--poll-sec", type=int, default=60)
    args = parser.parse_args()

    wallet = None
    if args.wallet_name and not args.offline:
        import bittensor as bt

        wallet = bt.Wallet(name=args.wallet_name, hotkey=args.wallet_hotkey, path=args.wallet_path)

    host_map = {args.local_axon_ip: "127.0.0.1"} if args.local_axon_ip else None
    chain = CycleTitheChainClient(network=args.network, netuid=args.netuid, offline=args.offline)
    val = CycleTitheValidator(
        chain=chain,
        wallet=wallet,
        db_path=args.db_path,
        local_axon_host_map=host_map,
        allow_private_axons=args.allow_private_axons,
        allow_host_compile=(True if (args.allow_host_compile or args.offline) else None),
        legacy_migration_cutoff=args.legacy_migration_cutoff,
    )
    hashes = val.startup_check()
    print(f"Reference self-check passed ({len(hashes)} tasks): {hashes}", flush=True)

    if args.daemon:
        last_logged_epoch = -1
        win_db_path = Path(args.window_db) if args.window_db else (default_state_dir() / "scheduled_windows.db")
        while True:
            try:
                cur_blk = chain.finalized_block()
                # Retry any failed/pending sealed tip FIRST; on an empty DB start from explicit --start-epoch
                # (never silently skip historical credit by jumping ahead).
                tip_ep = val._max_sealed_epoch()
                if tip_ep > 0:
                    tip_sealed = val._load_sealed_epoch(tip_ep)
                    next_ep = tip_ep if (tip_sealed is not None and tip_sealed[1] not in TERMINAL_SUBMISSION_STATUSES) else (tip_ep + 1)
                else:
                    next_ep = max(1, int(args.start_epoch))
                # Use the single authoritative committed window DB in live scheduled operation;
                # fall back to genesis/tempo calendar ONLY in offline mode or when --allow-tempo-calendar is set.
                scheduled_runs: list[tuple[int, int, int, bool | None]] = []
                if not args.offline and (args.window_db or win_db_path.exists() or not args.allow_tempo_calendar):
                    for w_rec in list_committed_epoch_windows(
                        win_db_path, network=args.network, netuid=args.netuid, min_epoch=next_ep
                    ):
                        scheduled_runs.append(
                            (
                                int(w_rec["epoch"]),
                                int(w_rec["commit_start_block"]),
                                int(w_rec["commit_deadline_block"]),
                                bool(w_rec["open_external"]),
                            )
                        )
                else:
                    latest_sched_ep = max(1, epoch_for_block(cur_blk, args.genesis_block, args.tempo) - 1)
                    for sched_ep in range(next_ep, latest_sched_ep + 1):
                        st_b, dl_b = epoch_schedule_window(sched_ep, args.genesis_block, args.tempo)
                        scheduled_runs.append((sched_ep, st_b, dl_b, None))
                for sched_ep, start_blk, deadline_blk, win_open_external in scheduled_runs:
                    if cur_blk <= deadline_blk:
                        break
                    res = val.run_epoch(
                        epoch=sched_ep,
                        commit_start_block=start_blk,
                        commit_deadline_block=deadline_blk,
                        dry_run=args.dry_run or args.offline,
                        open_external=win_open_external,
                    )
                    if sched_ep != last_logged_epoch:
                        last_logged_epoch = sched_ep
                        print(
                            json.dumps(
                                {
                                    "epoch": sched_ep,
                                    "deadline_block": deadline_blk,
                                    "drand_round": res["drand"]["round"],
                                    "w_burn": res["w_burn"],
                                    "advances": len(res["advances"]),
                                    "weights": res["weights"],
                                    "submit": res["submit_result"].get("extrinsic_id"),
                                    "audit_digest": res["audit_digest"],
                                    "epoch_manifest_digest": res.get("epoch_manifest_digest"),
                                }
                            ),
                            flush=True,
                        )
                    if args.export_live_json:
                        Path(args.export_live_json).write_text(json.dumps(res, indent=2), encoding="utf-8")
                    if not (args.dry_run or args.offline) and not res["submit_result"].get("success"):
                        break
            except Exception as exc:
                print(f"[daemon-error] {exc!r}", flush=True)
            time.sleep(max(15, int(args.poll_sec)))
    else:
        last_res: dict[str, Any] = {}
        win_db_path = Path(args.window_db) if args.window_db else (default_state_dir() / "scheduled_windows.db")
        for i in range(args.epochs):
            ep = args.start_epoch + i
            if not args.offline and (args.window_db or win_db_path.exists() or not args.allow_tempo_calendar):
                # One-shot live runs resolve from the exact same committed window store as daemon/miner,
                # treating explicit CLI bounds strictly as equality assertions!
                committed_win = resolve_live_committed_window(
                    network=args.network,
                    netuid=args.netuid,
                    epoch=ep,
                    default_window_db=win_db_path,
                    window_db=args.window_db,
                    override_start_block=args.commit_start_block,
                    override_deadline_block=args.commit_deadline_block,
                )
                use_start = int(committed_win["commit_start_block"])
                use_deadline = int(committed_win["commit_deadline_block"])
                use_open_external: bool | None = bool(committed_win["open_external"])
            else:
                s_blk, d_blk = epoch_schedule_window(ep, args.genesis_block, args.tempo)
                use_deadline = args.commit_deadline_block if args.commit_deadline_block is not None else d_blk
                if args.commit_start_block is not None:
                    use_start = int(args.commit_start_block)
                else:
                    use_start = s_blk if args.commit_deadline_block is None else max(0, int(use_deadline) - args.tempo + 1)
                use_open_external = None
            res = val.run_epoch(
                epoch=ep,
                commit_start_block=use_start,
                commit_deadline_block=use_deadline,
                pinned_drand_round=args.drand_round,
                dry_run=args.dry_run or args.offline,
                open_external=use_open_external,
            )
            last_res = res
            print(
                json.dumps(
                    {
                        "epoch": ep,
                        "w_burn": res["w_burn"],
                        "advances": len(res["advances"]),
                        "weights": res["weights"],
                        "submit": res["submit_result"].get("extrinsic_id"),
                        "audit_digest": res["audit_digest"],
                    }
                ),
                flush=True,
            )
            if not (args.dry_run or args.offline) and not res["submit_result"].get("success"):
                break
        if args.export_live_json and last_res:
            Path(args.export_live_json).write_text(json.dumps(last_res, indent=2), encoding="utf-8")
    chain.close()


if __name__ == "__main__":
    main()
