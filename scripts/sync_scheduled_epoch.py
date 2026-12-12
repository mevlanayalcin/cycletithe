#!/usr/bin/env python3
"""Scheduled NetUID 673 epoch sync: reconciles BOTH validator DBs (UID 0 & UID 2) in order,
recovering the exact sealed commit window from SQLite when one validator lags or has an
unsubmitted seal, refusing disagreement before advancing, and never mutating committed docs.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

from cycletithe.subnet.chain import CycleTitheChainClient
from cycletithe.subnet.validator import (
    TERMINAL_SUBMISSION_STATUSES,
    VALID_SUBMISSION_STATUSES,
    _UNSET,
    _atomic_write_json,
    default_state_dir,
    load_db_stage_attestation,
    validate_db_cutoff_and_identity,
    verify_sealed_receipt_window,
    verify_stage_journal_evidence,
    verify_stage_journal_window,
)
from cycletithe.subnet.window import (
    FUTURE_WINDOW_LEAD_BLOCKS,
    FUTURE_WINDOW_LEN_BLOCKS,
    commit_or_load_scheduled_window,
    parse_same_epoch_persisted_window as _parse_same_epoch_persisted_window,
    publish_or_load_live_epoch_window,
    select_scheduled_window,
    validate_window_tuple as _validate_window_tuple,
)

REPO = Path(__file__).resolve().parent.parent
MIN_BLOCKS_INTERVAL = 1800  # ~6 hours (< 5000 activity_cutoff)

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


def _load_db_epochs(
    db_path: Path,
    *,
    expected_network: str | None = None,
    expected_netuid: int | None = None,
    expected_execution_mode: str | None = None,
    expected_validator_hotkey: str | None = None,
    require_populated_identity: bool = False,
    expected_burn_uid: int | None = 0,
) -> dict[int, dict[str, Any]]:
    if not db_path.exists():
        return {}
    out: dict[int, dict[str, Any]] = {}
    with sqlite3.connect(db_path) as conn:
        conn.execute("BEGIN")
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        legacy_cutoff = validate_db_cutoff_and_identity(
            conn,
            db_path,
            expected_network=expected_network,
            expected_netuid=expected_netuid,
            expected_execution_mode=expected_execution_mode,
            expected_validator_hotkey=expected_validator_hotkey,
            require_populated_identity=require_populated_identity,
        )
        if "epochs" not in tables:
            return {}
        cols = {row[1] for row in conn.execute("PRAGMA table_info(epochs)")}
        if "receipt_json" not in cols:
            cnt = int(conn.execute("SELECT COUNT(*) FROM epochs").fetchone()[0])
            if cnt > 0:
                raise RuntimeError(f"corrupt_epochs_schema_missing_receipt_json:{db_path}:rows={cnt}")
            return {}
        db_meta: dict[str, Any] = {}
        if "meta" in tables:
            db_meta = {str(k): v for k, v in conn.execute("SELECT key, value FROM meta").fetchall()}
        has_dl_col = "deadline_block" in cols
        sql = (
            "SELECT epoch, submission_status, receipt_json, deadline_block FROM epochs ORDER BY epoch ASC"
            if has_dl_col
            else "SELECT epoch, submission_status, receipt_json, NULL FROM epochs ORDER BY epoch ASC"
        )
        rows = conn.execute(sql).fetchall()
        for ep, st, rj, dl in rows:
            out[int(ep)] = _validate_epoch_row(
                db_path,
                int(ep),
                row=(st, rj, dl if has_dl_col else _UNSET),
                legacy_cutoff=legacy_cutoff,
                db_meta=db_meta,
                expected_netuid=expected_netuid,
                expected_execution_mode=expected_execution_mode,
                expected_burn_uid=expected_burn_uid,
            )
    return out


def _reconcile_target_epoch(
    db_owner: Path,
    db_val1: Path,
    *,
    expected_network: str | None = None,
    expected_netuid: int | None = None,
    expected_execution_mode: str | None = None,
    expected_owner_hotkey: str | None = None,
    expected_val1_hotkey: str | None = None,
    require_populated_identity: bool = False,
) -> tuple[int, bool, tuple[int, int] | None]:
    """Return (target_epoch, is_recovery, sealed_window_or_none) reconciling BOTH DBs in order.

    Replays the earliest missing or unsubmitted epoch across both DBs, recovers the exact
    `(commit_start_block, deadline_block)` from any already-sealed peer receipt, and raises
    on duplicate configured hotkeys or manifest/window disagreement between already-sealed peers.
    """
    if expected_owner_hotkey is not None and expected_val1_hotkey is not None:
        if not expected_owner_hotkey or not expected_val1_hotkey or expected_owner_hotkey == expected_val1_hotkey:
            raise RuntimeError(f"dual_validator_duplicate_hotkey:{expected_owner_hotkey}")
    o_eps = _load_db_epochs(
        db_owner,
        expected_network=expected_network,
        expected_netuid=expected_netuid,
        expected_execution_mode=expected_execution_mode,
        expected_validator_hotkey=expected_owner_hotkey,
        require_populated_identity=require_populated_identity,
    )
    v_eps = _load_db_epochs(
        db_val1,
        expected_network=expected_network,
        expected_netuid=expected_netuid,
        expected_execution_mode=expected_execution_mode,
        expected_validator_hotkey=expected_val1_hotkey,
        require_populated_identity=require_populated_identity,
    )
    _verify_submitted_v1_pair(o_eps, v_eps)
    all_eps = sorted(set(o_eps.keys()) | set(v_eps.keys()))
    if not all_eps:
        return 1, False, None

    for ep in range(min(all_eps), max(all_eps) + 1):
        rec_o = o_eps.get(ep)
        rec_v = v_eps.get(ep)
        if rec_o is None and rec_v is None:
            raise RuntimeError(f"noncontiguous_epoch_history:missing_epoch={ep}")
        if rec_o is not None and rec_v is not None:
            if (
                rec_o["epoch_manifest_digest"]
                and rec_v["epoch_manifest_digest"]
                and rec_o["epoch_manifest_digest"] != rec_v["epoch_manifest_digest"]
            ):
                raise RuntimeError(
                    f"dual_validator_manifest_disagreement:epoch={ep}:{rec_o['epoch_manifest_digest']}!={rec_v['epoch_manifest_digest']}"
                )
            if rec_o["deadline_block"] and rec_v["deadline_block"] and rec_o["deadline_block"] != rec_v["deadline_block"]:
                raise RuntimeError(
                    f"dual_validator_window_disagreement:epoch={ep}:deadline:{rec_o['deadline_block']}!={rec_v['deadline_block']}"
                )
            if (
                rec_o["commit_start_block"]
                and rec_v["commit_start_block"]
                and rec_o["commit_start_block"] != rec_v["commit_start_block"]
            ):
                raise RuntimeError(
                    f"dual_validator_window_disagreement:epoch={ep}:start:{rec_o['commit_start_block']}!={rec_v['commit_start_block']}"
                )
            if rec_o["status"] not in TERMINAL_SUBMISSION_STATUSES or rec_v["status"] not in TERMINAL_SUBMISSION_STATUSES:
                s_blk = rec_o["commit_start_block"] or rec_v["commit_start_block"]
                d_blk = rec_o["deadline_block"] or rec_v["deadline_block"]
                win = (s_blk, d_blk) if (s_blk > 0 and d_blk > 0) else None
                return ep, True, win
        elif rec_o is not None or rec_v is not None:
            peer = rec_o if rec_o is not None else rec_v
            assert peer is not None
            if not (peer["commit_start_block"] > 0 and peer["deadline_block"] > 0):
                win = None
            else:
                win = (peer["commit_start_block"], peer["deadline_block"])
            return ep, True, win

    return max(all_eps) + 1, False, None


def load_stage_journal_window(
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
) -> tuple[int, int] | None:
    """Parse and cryptographically verify a runner-written `paired_stage_journal_ep<N>.json` window."""
    return verify_stage_journal_window(
        journal_file,
        int(target_ep),
        expected_peer_dbs=expected_peer_dbs,
        expected_netuid=expected_netuid,
        expected_execution_mode=expected_execution_mode,
        sealed_peer_dbs=sealed_peer_dbs,
        peer_parent_states=peer_parent_states,
        sealed_peer_digests=sealed_peer_digests,
        sealed_peer_parents=sealed_peer_parents,
        expected_manifest_digest=expected_manifest_digest,
    )


def main() -> None:
    state_dir = default_state_dir()
    db_owner = state_dir / "val_owner_live.db"
    db_val1 = state_dir / "val_val1_live.db"
    export_path = Path(
        os.environ.get("CYCLETITHE_SYNC_EXPORT", str(state_dir / "latest_live_epoch.json"))
    )

    wallet_path = os.environ.get("CYCLETITHE_WALLET_PATH", str(Path.home() / ".bittensor" / "wallets"))
    import bittensor as bt

    exp_owner_hk = bt.Wallet(name="cycletithe_owner", hotkey="owner_hk", path=wallet_path).hotkey.ss58_address
    exp_val1_hk = bt.Wallet(name="cycletithe_val1", hotkey="val1_hk", path=wallet_path).hotkey.ss58_address
    if not exp_owner_hk or not exp_val1_hk or exp_owner_hk == exp_val1_hk:
        raise RuntimeError(f"dual_validator_duplicate_hotkey:{exp_owner_hk}")

    target_ep, is_recovery, sealed_window = _reconcile_target_epoch(
        db_owner,
        db_val1,
        expected_network="test",
        expected_netuid=673,
        expected_execution_mode="live",
        expected_owner_hotkey=exp_owner_hk,
        expected_val1_hotkey=exp_val1_hk,
        require_populated_identity=True,
    )
    o_eps_now = _load_db_epochs(
        db_owner,
        expected_network="test",
        expected_netuid=673,
        expected_execution_mode="live",
        expected_validator_hotkey=exp_owner_hk,
        require_populated_identity=True,
    )
    v_eps_now = _load_db_epochs(
        db_val1,
        expected_network="test",
        expected_netuid=673,
        expected_execution_mode="live",
        expected_validator_hotkey=exp_val1_hk,
        require_populated_identity=True,
    )
    if _verify_submitted_v1_pair(o_eps_now, v_eps_now) and target_ep == _SUBMITTED_V1_EPOCH:
        raise RuntimeError("submitted_v1_history_is_not_a_recovery_target")
    sealed_peers_now: set[str] = set()
    peer_parents_now: dict[str, tuple[int, str]] = {}
    sealed_peer_digests_now: dict[str, str] = {}
    sealed_peer_parents_now: dict[str, tuple[int, str]] = {}
    sealed_digests_now: list[str] = []
    sealed_policies_now: list[bool] = []
    for p, eps in ((db_owner, o_eps_now), (db_val1, v_eps_now)):
        pk = str(p.resolve())
        if target_ep in eps:
            sealed_peers_now.add(pk)
            if eps[target_ep]["epoch_manifest_digest"]:
                dig_s = str(eps[target_ep]["epoch_manifest_digest"])
                sealed_digests_now.append(dig_s)
                sealed_peer_digests_now[pk] = dig_s
            if eps[target_ep].get("parent_epoch") is not None and eps[target_ep].get("parent_manifest_digest") is not None:
                sealed_peer_parents_now[pk] = (
                    int(eps[target_ep]["parent_epoch"]),
                    str(eps[target_ep]["parent_manifest_digest"]),
                )
            if eps[target_ep].get("open_external") is not None:
                sealed_policies_now.append(bool(eps[target_ep]["open_external"]))
        else:
            max_ep = max(eps.keys()) if eps else 0
            peer_parents_now[pk] = (max_ep, str(eps[max_ep]["epoch_manifest_digest"]) if max_ep > 0 else "")
    if len(sealed_policies_now) == 2 and sealed_policies_now[0] != sealed_policies_now[1]:
        raise RuntimeError(f"dual_validator_policy_disagreement:epoch={target_ep}")
    sealed_digest_now = sealed_digests_now[0] if sealed_digests_now else None
    sealed_policy_now = sealed_policies_now[0] if sealed_policies_now else None

    chain = CycleTitheChainClient(network="test", netuid=673, offline=False)
    try:
        meta = chain.read_metagraph()
        fin_blk = chain.finalized_block()
        cur_blk = chain.current_block()
        val_updates = [int(n["last_update"]) for n in meta["neurons"] if n["uid"] in (0, 2)]
        min_last = min(val_updates) if val_updates else 0
        age = fin_blk - min_last
    finally:
        chain.close()

    journal_file = state_dir / f"paired_stage_journal_ep{int(target_ep)}.json"
    peer_att_now: dict[str, dict[str, Any]] = {}
    for p_att in (db_owner, db_val1):
        att_r = load_db_stage_attestation(p_att, int(target_ep))
        if att_r is not None:
            peer_att_now[str(p_att.resolve())] = att_r
    journal_ev = verify_stage_journal_evidence(
        journal_file,
        target_ep,
        expected_peer_dbs=[db_owner, db_val1],
        expected_netuid=673,
        expected_execution_mode="live",
        sealed_peer_dbs=sealed_peers_now,
        peer_parent_states=peer_parents_now,
        sealed_peer_digests=sealed_peer_digests_now,
        sealed_peer_parents=sealed_peer_parents_now,
        expected_manifest_digest=sealed_digest_now,
        expected_open_external=sealed_policy_now,
        expected_burn_uid=0,
        peer_trusted_attestations=peer_att_now,
        require_trusted_attestation=True,
        expected_network="test",
        expected_peer_hotkeys={str(db_owner.resolve()): exp_owner_hk, str(db_val1.resolve()): exp_val1_hk},
    )
    journal_win = (journal_ev[0], journal_ev[1]) if journal_ev is not None else None
    journal_pol = journal_ev[2] if journal_ev is not None else None
    if sealed_policy_now is not None and journal_pol is not None and sealed_policy_now != journal_pol:
        raise RuntimeError(f"conflicting_window_policy:sealed={sealed_policy_now}!=journal={journal_pol}")
    recovered_open_now = sealed_policy_now if sealed_policy_now is not None else journal_pol
    if journal_win is not None:
        is_recovery = True

    if not is_recovery and age < MIN_BLOCKS_INTERVAL:
        print(f"[epoch-sync] skip: finalized={fin_blk} min_val_last_update={min_last} age={age}<{MIN_BLOCKS_INTERVAL}")
        return

    shared_window = publish_or_load_live_epoch_window(
        state_dir,
        network="test",
        netuid=673,
        target_ep=target_ep,
        is_recovery=is_recovery,
        sealed_window=sealed_window,
        journal_window=journal_win,
        finalized_block=fin_blk,
        current_block=cur_blk,
        isolated_worker_configured=bool(os.environ.get("CYCLETITHE_BUILD_WRAPPER", "").strip()),
        recovered_open_external=recovered_open_now,
        require_explicit_recovery_policy=is_recovery,
    )

    print(
        f"[epoch-sync] running epoch={target_ep} recovery={is_recovery} "
        f"window={shared_window['commit_start_block']}..{shared_window['commit_deadline_block']} age={age}",
        flush=True,
    )
    subprocess.run(
        [
            sys.executable,
            str(REPO / "scripts" / "run_live_testnet_round.py"),
            "--netuid",
            "673",
            "--epoch",
            str(target_ep),
            "--no-demo-miners",
            "--commit-start-block",
            str(shared_window["commit_start_block"]),
            "--commit-deadline-block",
            str(shared_window["commit_deadline_block"]),
            "--export-json",
            str(export_path),
        ],
        cwd=str(REPO),
        check=True,
    )


if __name__ == "__main__":
    main()
