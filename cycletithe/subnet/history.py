"""Shared receipt history helpers for scheduled epoch reconciliation."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from cycletithe.subnet.validator import (
    TERMINAL_SUBMISSION_STATUSES,
    VALID_SUBMISSION_STATUSES,
    verify_sealed_receipt_window,
)

# Exact immutable, already-submitted Finney test-network (netuid 673, live, epoch 5) receipts
# written by the immediately prior software version without `receipt_fields_sha256`.
_SUBMITTED_V1_RECEIPT_HASHES = frozenset(
    {
        "74c62388388ce752b16f5422e7907e7f5dc6a8736c50a17bc34f1e307b4aabdf",
        "f8c95f4ea606cb865a503bf2060cb8718f9401a3a7f0d13242f327f28edd5860",
    }
)
_SUBMITTED_V1_EPOCH = 5
_SUBMITTED_V1_NETUID = 673
_SUBMITTED_V1_NETWORK = "test"
_SUBMITTED_V1_EXECUTION_MODE = "live"


def _submitted_history_digest(
    ep: int, status: str, raw: str, meta: dict[str, Any],
) -> str | None:
    """Recognize immutable submitted history only. No usable recovery window is granted."""
    if ep != _SUBMITTED_V1_EPOCH or status != "submitted" or not isinstance(raw, str):
        return None
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    if digest not in _SUBMITTED_V1_RECEIPT_HASHES:
        return None
    receipt = json.loads(raw)
    body = receipt["manifest_body"]
    if (meta.get("network") != _SUBMITTED_V1_NETWORK
            or str(meta.get("netuid")) != str(_SUBMITTED_V1_NETUID)
            or meta.get("execution_mode") != _SUBMITTED_V1_EXECUTION_MODE
            or not meta.get("validator_hotkey")
            or receipt.get("validator_hotkey") != meta["validator_hotkey"]
            or receipt["submit_result"].get("success") is not True
            or "receipt_fields_sha256" in body or "revoked_wasm" in body):
        raise RuntimeError("submitted_v1_history_identity_mismatch")
    return digest


def _validate_epoch_row(
    db_path: Path,
    epoch: int,
    *,
    row: tuple[Any, Any, Any],
    legacy_cutoff: int,
    db_meta: dict[str, Any],
    expected_netuid: int | None = None,
    expected_execution_mode: str | None = None,
    expected_burn_uid: int | None = 0,
) -> dict[str, Any]:
    """Apply identical status, receipt and window rules to a single SQLite snapshot."""
    st, rj, dl_col = row
    raw_st = str(st) if st is not None else ""
    if raw_st not in VALID_SUBMISSION_STATUSES:
        raise RuntimeError(f"unknown_submission_status:db={db_path}:epoch={epoch}:status={raw_st!r}")
    history_digest = _submitted_history_digest(int(epoch), raw_st, rj, db_meta)
    require_usable = int(epoch) > legacy_cutoff or raw_st not in TERMINAL_SUBMISSION_STATUSES
    w_st, w_dl, w_dig, rec = verify_sealed_receipt_window(
        db_path,
        int(epoch),
        receipt_json=rj,
        deadline_block_col=dl_col,
        legacy_cutoff=legacy_cutoff,
        require_usable_window=require_usable and history_digest is None,
        expected_netuid=expected_netuid,
        expected_execution_mode=expected_execution_mode,
        expected_burn_uid=expected_burn_uid,
    )
    m_b = rec.get("manifest_body")
    p_ep = m_b.get("parent_epoch") if isinstance(m_b, dict) else None
    p_dig = m_b.get("parent_manifest_digest") if isinstance(m_b, dict) else None
    mb_open = m_b.get("open_external") if (isinstance(m_b, dict) and "open_external" in m_b) else None
    if mb_open is not None and type(mb_open) is not bool:
        raise RuntimeError(f"corrupt_surviving_seal_open_external:{db_path}:epoch={epoch}")
    return {
        "status": raw_st,
        "commit_start_block": w_st,
        "deadline_block": w_dl,
        "epoch_manifest_digest": w_dig,
        "parent_epoch": int(p_ep) if type(p_ep) is int else None,
        "parent_manifest_digest": str(p_dig) if isinstance(p_dig, str) else None,
        "open_external": mb_open,
        "weights": rec.get("weights"),
        "history_receipt_sha256": history_digest,
    }


def _verify_submitted_v1_pair(
    owner: dict[int, dict[str, Any]], val1: dict[int, dict[str, Any]],
) -> bool:
    """A pinned receipt can only be read as one half of the completed pair."""
    peers = [rows.get(_SUBMITTED_V1_EPOCH, {}) for rows in (owner, val1)]
    digests = {row.get("history_receipt_sha256") for row in peers}
    if digests == {None}:
        return False
    if digests != _SUBMITTED_V1_RECEIPT_HASHES or any(row.get("status") != "submitted" for row in peers):
        raise RuntimeError("submitted_v1_history_peer_mismatch")
    return True
