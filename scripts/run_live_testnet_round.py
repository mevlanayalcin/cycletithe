#!/usr/bin/env python3
"""Run a live multi-miner + dual-validator CycleTithe epoch on Bittensor Finney Testnet.

Demonstrates the hardened protocol on NetUID 673 across all 5 Rust->WASM tasks:
  1. Three live FastAPI HTTP reveal Axons (UID 1 honest_v1, UID 3 honest_v2, UID 4 adversary)
     advertise via `serve_axon`, post compact (<80B) `ct1|...` channel commitments, and
     phase-gate reveals (HTTP 425) until commit_deadline_block has finalized.
  2. Two separate CycleTitheValidator instances (UID 0 owner and UID 2 val1) using separate
     Subtensor clients and isolated cold WASM caches wait for a strictly FUTURE post-deadline
     Drand Quicknet round (`ceil` >= 30.0s after finalized deadline_block), verify Quicknet BLS12-381
     signatures cryptographically, evaluate all 5 WASM tasks in Wasmtime, verify identical
     consensus weights, and submit live Drand-timelocked `set_weights` on Finney Testnet.
"""

from __future__ import annotations

import argparse
import contextlib
import copy
import json
import os
import sqlite3
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

import bittensor as bt
import uvicorn

from cycletithe.sandbox import SandboxInfraError
from cycletithe.subnet.chain import TASK_CHANNELS, CycleTitheChainClient
from cycletithe.subnet.miner import CycleTitheMiner
from cycletithe.subnet.validator import (
    COMPILE_BOMB_STRIKE_LIMIT,
    REVEAL_GRACE_BLOCKS,
    TERMINAL_SUBMISSION_STATUSES,
    CycleTitheValidator,
    RevealPhaseEarlyError,
    _UNSET,
    _atomic_write_json,
    _canonicalize_and_validate_export_summary,
    _hash_manifest_body,
    bind_paired_validators,
    coordinated_paired_locks,
    default_state_dir,
    load_db_stage_attestation,
    parse_stage_journal_header,
    snapshot_stage_journal,
    record_paired_stage_attestations,
    validate_db_cutoff_and_identity,
    verify_sealed_receipt_window,
    verify_stage_journal_evidence,
    verify_stage_journal_window,
    write_paired_decision,
)
from cycletithe.subnet.window import commit_or_load_scheduled_window, publish_or_load_live_epoch_window
from cycletithe.subnet.history import (
    _SUBMITTED_V1_NETUID,
    _SUBMITTED_V1_NETWORK,
    _submitted_v1_pairs,
    _validate_epoch_row,
    _verify_submitted_v1_pair,
)


def _check_db_parent_ready_sqlite(db_path: Path, epoch: int) -> None:
    """Fast SQLite-only parent readiness check run BEFORE opening chain RPCs or posting extrinsics."""
    if not db_path.exists():
        if int(epoch) < 1:
            raise ValueError(f"invalid_bootstrap_epoch:{epoch}")
        return
    with sqlite3.connect(db_path) as conn:
        cols = {row[1] for row in conn.execute("PRAGMA table_info(epochs)")}
        if not cols:
            return
        if conn.execute("SELECT 1 FROM epochs WHERE epoch = ?", (int(epoch),)).fetchone() is not None:
            return
        row_max = conn.execute("SELECT MAX(epoch) FROM epochs").fetchone()
        cur_max = int(row_max[0]) if row_max and row_max[0] is not None else 0
        if cur_max > 0:
            if int(epoch) < cur_max:
                raise ValueError(f"out_of_order_epoch:{epoch}<{cur_max}")
            if int(epoch) != cur_max + 1:
                raise ValueError(f"noncontiguous_live_epoch:{epoch}!={cur_max + 1}")
            st_row = conn.execute("SELECT submission_status FROM epochs WHERE epoch = ?", (cur_max,)).fetchone()
            st = str(st_row[0] or "") if st_row else ""
            if st not in TERMINAL_SUBMISSION_STATUSES:
                raise RuntimeError(f"parent_epoch_not_submitted:parent={cur_max}:status={st}")
        elif int(epoch) < 1:
            raise ValueError(f"invalid_bootstrap_epoch:{epoch}")


def execute_dual_validator_consensus_round(
    v_owner: CycleTitheValidator,
    v_val1: CycleTitheValidator,
    *,
    epoch: int,
    commit_start_block: int,
    deadline_block: int,
    pinned_round: int | None = None,
    drand_beacon: dict[str, Any] | None = None,
    reveals: dict[str, Any] | None = None,
    active_uids: list[int] | None = None,
    active_hotkeys: dict[int, str] | None = None,
    axon_endpoints: dict[str, str] | None = None,
    decision_path: Path | None = None,
    max_early_retries: int = 0,
    early_retry_sleep_s: float = 3.0,
    open_external: bool | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Prepare, durably journal BOTH verified preparations BEFORE first stage commit, stage BOTH
    peers `ready` with persisted SQLite pairing roster + atomic `paired_decision` record, then
    broadcast both from the verified joint decision.
    """
    joint_path = (
        Path(decision_path)
        if decision_path is not None
        else (
            v_owner.paired_decision_path
            or v_val1.paired_decision_path
            or (v_owner.db_path.parent / f"paired_decision_ep{int(epoch)}.json")
        )
    )
    journal_path = joint_path.parent / f"paired_stage_journal_ep{int(epoch)}.json"
    peer_db_list = [v_owner.db_path, v_val1.db_path]

    # Verify committed admission policy on BOTH peers BEFORE binding DB metadata or running ANY
    # fresh, journal, sealed, or broadcast execution (ZERO metadata writes or submissions on failure)!
    pol_o = v_owner._resolve_live_admission_policy(open_external=open_external)
    pol_v = v_val1._resolve_live_admission_policy(open_external=open_external)
    if pol_o[0] != pol_v[0]:
        raise ValueError(f"paired_admission_policy_mismatch:owner={pol_o[0]!r}!=val1={pol_v[0]!r}")

    # Atomically bind paired roster policy onto BOTH DBs in ONE SQLite multi-DB transaction
    # under canonical-order dual submit locks BEFORE parent readiness check, prepare, or stage!
    expected_resolved_peers = sorted({str(p.resolve()) for p in peer_db_list})
    if len(expected_resolved_peers) != len(peer_db_list) or len(expected_resolved_peers) < 2:
        raise ValueError(f"paired_round_requires_distinct_peer_dbs:{peer_db_list}")
    bind_paired_validators([v_owner, v_val1], joint_path.parent)

    # Fast local parent readiness check on BOTH peers BEFORE ANY chain RPC on EITHER client!
    v_owner.check_parent_ready(epoch)
    v_val1.check_parent_ready(epoch)

    reveal_cache_dir = joint_path.parent / f"paired_reveal_cache_ep{int(epoch)}"
    # Phase A (separated reveal collection): freeze ONE immutable snapshot of verified preimages
    # BEFORE either validator scores, and ALWAYS score with `forbid_http_reveal_fetch=True` and
    # `preimage_cache_dir=None` so BOTH peers see the EXACT same available/unavailable outcome
    # (even when caller supplies a partial `reveals` dict or disk caches mutate concurrently!).
    snapshot = snapshot_stage_journal(journal_path, epoch, peer_db_list)
    unsealed = {v for v in (v_owner, v_val1) if v._load_sealed_epoch(epoch) is None}
    if snapshot is None and any(load_db_stage_attestation(v.db_path, epoch) for v in unsealed):
        raise RuntimeError("missing_attested_stage_payload")
    frozen_reveals: dict[str, Any]
    if reveals is not None:
        # Deep-copy EVERY payload value up front so neither caller nor peer 1 can mutate
        # RevealPayload fields between the two independent preparations!
        frozen_reveals = {str(k).strip().lower(): copy.deepcopy(v) for k, v in reveals.items()}
    elif snapshot is None and unsealed:
        attempt = 0
        while True:
            try:
                collected = v_owner.collect_verified_reveals(
                    epoch=epoch,
                    commit_start_block=commit_start_block,
                    commit_deadline_block=deadline_block,
                    active_hotkeys=active_hotkeys,
                    axon_endpoints=axon_endpoints,
                    preimage_cache_dir=reveal_cache_dir,
                    open_external=open_external,
                )
                collected = v_val1.collect_verified_reveals(
                    epoch=epoch,
                    commit_start_block=commit_start_block,
                    commit_deadline_block=deadline_block,
                    active_hotkeys=active_hotkeys,
                    axon_endpoints=axon_endpoints,
                    existing_reveals=collected,
                    preimage_cache_dir=reveal_cache_dir,
                    open_external=open_external,
                )
                break
            except RevealPhaseEarlyError:
                if attempt >= int(max_early_retries):
                    raise
                attempt += 1
                if early_retry_sleep_s > 0:
                    time.sleep(float(early_retry_sleep_s))
        frozen_reveals = {str(k).strip().lower(): copy.deepcopy(v) for k, v in collected.items()}
    else:
        frozen_reveals = {}
    forbid_http = True

    def _prepare_with_strike_retry(val_obj: CycleTitheValidator) -> dict[str, Any]:
        # If this peer is unsealed and a pre-stage journal exists for this epoch, import & verify
        # strictly (propagating any journal corruption/mismatch fail-closed; NEVER silently re-reading miners).
        if val_obj in unsealed and snapshot is not None:
            jdata = snapshot
            jst, jdl, top_dig, j_entries = parse_stage_journal_header(
                jdata, target_ep=int(epoch), journal_file=journal_path
            )
            if jst != int(commit_start_block) or jdl != int(deadline_block):
                raise ValueError(
                    f"stage_journal_window_mismatch:journal=({epoch},{jst},{jdl})"
                    f"!=req=({epoch},{commit_start_block},{deadline_block})"
                )
            my_key = str(val_obj.db_path.resolve())
            if my_key not in j_entries:
                raise RuntimeError(f"stage_journal_missing_peer:{my_key}")
            return val_obj.import_journaled_preparation(
                j_entries[my_key],
                epoch=epoch,
                commit_start_block=commit_start_block,
                commit_deadline_block=deadline_block,
                expected_manifest_digest=top_dig,
                open_external=open_external,
            )
        # Phase B (independent verification, compilation & metering): both peers independently verify
        # every commitment hash, compile in isolated cold caches, and meter in Wasmtime with ZERO HTTP reads!
        return val_obj.prepare_epoch(
            epoch=epoch,
            drand_beacon=drand_beacon,
            reveals=copy.deepcopy(frozen_reveals),
            active_uids=active_uids,
            active_hotkeys=active_hotkeys,
            axon_endpoints=axon_endpoints,
            commit_start_block=commit_start_block,
            commit_deadline_block=deadline_block,
            pinned_drand_round=pinned_round,
            reject_pending=True,
            allow_strike_mutations=True,
            retry_compile_strikes_inline=True,
            preimage_cache_dir=None,
            forbid_http_reveal_fetch=forbid_http,
            open_external=open_external,
        )

    prep_owner = _prepare_with_strike_retry(v_owner)
    prep_val1 = _prepare_with_strike_retry(v_val1)
    for label, prep in (("owner", prep_owner), ("val1", prep_val1)):
        m_body = prep.get("manifest_body")
        if not isinstance(m_body, dict) or not isinstance(m_body.get("weights"), dict):
            raise RuntimeError(f"pre_broadcast_missing_manifest_body:{label}:epoch={epoch}")
        if int(m_body.get("commit_start_block") or 0) != int(commit_start_block):
            raise ValueError(
                f"pre_broadcast_window_mismatch:{label}:start={m_body.get('commit_start_block')}!={commit_start_block}"
            )
        if int(m_body.get("deadline_block") or 0) != int(deadline_block):
            raise ValueError(
                f"pre_broadcast_window_mismatch:{label}:deadline={m_body.get('deadline_block')}!={deadline_block}"
            )
        recomputed = _hash_manifest_body(m_body)
        advertised = str(prep.get("epoch_manifest_digest") or "")
        if not advertised or recomputed != advertised:
            raise ValueError(
                f"sealed_manifest_integrity_mismatch:{label}:recomputed={recomputed}!=stored={advertised or '<missing>'}"
            )

    owner_digest = str(prep_owner["epoch_manifest_digest"])
    val1_digest = str(prep_val1["epoch_manifest_digest"])
    if owner_digest != val1_digest:
        raise RuntimeError(
            f"pre_broadcast_peer_disagreement:owner={owner_digest}!=val1={val1_digest}"
        )

    # Acquire BOTH validator submit locks in canonical path order (deadlock-free), pre-check
    # BOTH peers BEFORE mutating either DB, journal BOTH verified preparations atomically
    # BEFORE the first stage commit (so crash between stage 1 & stage 2 recovers with zero miner reads!),
    # durably stage BOTH as `ready` with persisted pairing roster, and ONLY THEN commit joint decision!
    ordered_peers = sorted(
        [(v_owner, prep_owner["prep_id"]), (v_val1, prep_val1["prep_id"])],
        key=lambda item: str(item[0].db_path.resolve()),
    )
    with coordinated_paired_locks([v_owner, v_val1]) as lock_grant:
        for peer_val, pid in ordered_peers:
            peer_val._check_stage_ready_locked(pid, expected_manifest_digest=owner_digest)
        # Atomically persist trusted SQLite pre-stage attestations on BOTH peers BEFORE writing
        # the mutable journal JSON (so an unauthenticated journal file can NEVER authorize recovery!)
        if any(p._load_sealed_epoch(epoch) is None for p, _ in ordered_peers):
            journal_entries = {
                str(peer_val.db_path.resolve()): peer_val.export_prepared_journal_entry(pid)
                for peer_val, pid in ordered_peers
            }
            recovery_payload = {
                "epoch": int(epoch),
                "commit_start_block": int(commit_start_block),
                "deadline_block": int(deadline_block),
                "epoch_manifest_digest": owner_digest,
                "entries": journal_entries,
            }
            record_paired_stage_attestations(
                [v_owner, v_val1],
                epoch=int(epoch),
                commit_start_block=int(commit_start_block),
                deadline_block=int(deadline_block),
                epoch_manifest_digest=owner_digest,
                open_external=bool(prep_owner["manifest_body"]["open_external"]),
                burn_uid=int(prep_owner["manifest_body"]["burn_uid"]),
                recovery_payload=snapshot or recovery_payload,
                paired_lock_grant=lock_grant,
            )
            _atomic_write_json(journal_path, snapshot or recovery_payload)
        for peer_val, pid in ordered_peers:
            peer_val.stage_prepared_epoch(
                pid,
                expected_manifest_digest=owner_digest,
                assume_locked=True,
                paired_peer_dbs=peer_db_list,
                paired_decision_path=joint_path,
                paired_lock_grant=lock_grant,
            )
        for peer_val, _ in ordered_peers:
            peer_summary, peer_status, re_dig = peer_val.verify_sealed_epoch_integrity(
                epoch,
                commit_start_block=commit_start_block,
                commit_deadline_block=deadline_block,
                expected_manifest_digest=owner_digest,
                reject_pending=True,
            )
            # Validate BOTH peers' live submission status AND export summary fields under both locks
            # BEFORE issuing paired_decision (so receipt export can NEVER KeyError after broadcast)!
            if peer_status not in ("ready", "failed", "submitted", "stale_uid_ownership"):
                raise RuntimeError(
                    f"invalid_paired_broadcast_status:peer={peer_val.db_path}:epoch={epoch}:status={peer_status!r}"
                )
            if re_dig != owner_digest:
                raise ValueError(f"staged_manifest_integrity_mismatch:{re_dig}!={owner_digest}")
            _canonicalize_and_validate_export_summary(
                peer_summary,
                peer_summary["manifest_body"],
                epoch=epoch,
                verified_digest=re_dig,
                expected_task_ids=set(peer_val.tasks.keys()),
                require_modern_drand=(not peer_val.chain.offline),
                require_eval_cost_correspondence=(not peer_val.chain.offline),
            )
            # Verify BOTH peers' DB policy AND persisted epoch roster & decision path BEFORE issuing decision!
            pol = peer_val._load_db_paired_policy()
            if pol is None or sorted(str(p) for p in pol["peer_dbs"]) != expected_resolved_peers:
                raise ValueError(f"paired_policy_verification_failed:{peer_val.db_path}")
            rost = peer_val._load_paired_roster(epoch)
            if (
                rost is None
                or sorted(str(p) for p in rost["peer_dbs"]) != expected_resolved_peers
                or str(Path(str(rost["decision_path"])).resolve()) != str(joint_path.resolve())
            ):
                raise ValueError(f"paired_roster_verification_failed:{peer_val.db_path}:roster={rost}")
        write_paired_decision(
            joint_path,
            peer_dbs=peer_db_list,
            epoch=epoch,
            epoch_manifest_digest=owner_digest,
            commit_start_block=commit_start_block,
            deadline_block=deadline_block,
        )
        if journal_path.exists():
            try:
                journal_path.unlink()
            except OSError:
                pass

    res_owner = v_owner.broadcast_staged_epoch(
        epoch,
        commit_start_block=commit_start_block,
        commit_deadline_block=deadline_block,
        expected_manifest_digest=owner_digest,
        dry_run=False,
        paired_decision_path=joint_path,
        open_external=open_external,
    )
    res_val1 = v_val1.broadcast_staged_epoch(
        epoch,
        commit_start_block=commit_start_block,
        commit_deadline_block=deadline_block,
        expected_manifest_digest=val1_digest,
        dry_run=False,
        paired_decision_path=joint_path,
        open_external=open_external,
    )
    return res_owner, res_val1

WALLET_PATH = os.environ.get("CYCLETITHE_WALLET_PATH", str(Path.home() / ".bittensor" / "wallets"))
PUBLIC_IP = os.environ.get("CYCLETITHE_PUBLIC_IP", "94.237.97.125")
STATE_DIR = default_state_dir()


def _load_hotkey_wallet(name: str, hotkey: str) -> bt.Wallet:
    w = bt.Wallet(name=name, hotkey=hotkey, path=WALLET_PATH)
    _ = w.hotkey  # Hotkey-only access; never unlock coldkey unnecessarily
    return w


def resolve_runner_host_compile_policy(
    committed_win: dict[str, Any],
    *,
    build_wrapper: str | None = None,
) -> bool:
    """Bind validator compilation admission strictly to the committed window policy.

    If the committed window promised `open_external=True` (`isolated_worker_open_external`),
    the isolated worker wrapper MUST be present (raising to pause settlement rather than
    silently downgrading to a narrower host-demo allowlist and rejecting external miners!).
    Returns `allow_host_compile` (`False` for open external windows, `True` for host-demo windows).
    """
    eff_wrapper = (
        build_wrapper if build_wrapper is not None else os.environ.get("CYCLETITHE_BUILD_WRAPPER", "")
    ).strip()
    is_open_external = bool(committed_win.get("open_external")) or (
        str(committed_win.get("compilation_policy") or "") == "isolated_worker_open_external"
    )
    if is_open_external:
        if not eff_wrapper:
            raise RuntimeError("committed_open_external_window_requires_isolated_worker")
        return False
    return True


def reconcile_runner_window_evidence_with_policy(
    state_dir: Path,
    epoch: int,
    *,
    expected_network: str = "test",
    expected_netuid: int = 673,
    expected_hotkeys: dict[str, str] | None = None,
    expected_burn_uid: int = 0,
) -> tuple[bool, tuple[int, int] | None, tuple[int, int] | None, bool | None]:
    """Reconcile any surviving sealed peer DB rows and/or pre-stage journal for `epoch`
    BEFORE `serve_axon`, write-once window publication, or posting any miner commitment!

    Also extracts and cross-checks the manifest-bound `open_external` admission policy from
    surviving modern seals and/or journals so DB+mirror loss recovery NEVER overwrites a
    previously committed open/closed policy from local worker availability!
    """
    peer_db_paths = [state_dir / "val_owner_live.db", state_dir / "val_val1_live.db"]
    if expected_hotkeys is not None:
        cfg_hks: list[str] = []
        for db_p in peer_db_paths:
            hk_c = expected_hotkeys.get(db_p.name) or expected_hotkeys.get(str(db_p.resolve()))
            if not hk_c or not isinstance(hk_c, str):
                raise RuntimeError(f"missing_configured_validator_hotkey:{db_p.name}")
            cfg_hks.append(hk_c)
        if len(set(cfg_hks)) != len(cfg_hks):
            raise RuntimeError(f"dual_validator_duplicate_hotkey:{cfg_hks[0]}")

    submitted_v1_rows: dict[str, dict[int, dict[str, Any]]] = {}
    prior_hist_epochs = tuple(ep_h for ep_h in sorted(_submitted_v1_pairs()) if ep_h < epoch)
    check_history = (
        bool(prior_hist_epochs) and expected_network == _SUBMITTED_V1_NETWORK
        and expected_netuid == _SUBMITTED_V1_NETUID
    )
    sealed_wins: list[tuple[int, int]] = []
    sealed_digests: list[str] = []
    sealed_policies: list[bool] = []
    sealed_peer_keys: set[str] = set()
    sealed_peer_digests: dict[str, str] = {}
    sealed_peer_parents: dict[str, tuple[int, str]] = {}
    peer_parent_states: dict[str, tuple[int, str]] = {}
    peer_trusted_attestations: dict[str, dict[str, Any]] = {}
    expected_peer_hotkeys_map: dict[str, str] = {}
    observed_hotkeys: list[str] = []
    for db_p in peer_db_paths:
        p_key = str(db_p.resolve())
        exp_hk = None
        if expected_hotkeys is not None:
            exp_hk = expected_hotkeys.get(db_p.name) or expected_hotkeys.get(p_key)
            if exp_hk:
                expected_peer_hotkeys_map[p_key] = str(exp_hk)
        if not db_p.exists():
            peer_parent_states[p_key] = (0, "")
            continue
        att_row = load_db_stage_attestation(db_p, int(epoch))
        if att_row is not None:
            peer_trusted_attestations[p_key] = att_row
        with sqlite3.connect(db_p) as conn:
            conn.execute("BEGIN")
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            legacy_cutoff = validate_db_cutoff_and_identity(
                conn,
                db_p,
                expected_network=expected_network,
                expected_netuid=expected_netuid,
                expected_execution_mode="live",
                expected_validator_hotkey=exp_hk,
                require_populated_identity=True,
            )
            if "meta" in tables:
                hk_r = conn.execute("SELECT value FROM meta WHERE key = 'validator_hotkey'").fetchone()
                if hk_r and hk_r[0]:
                    observed_hotkeys.append(str(hk_r[0]))
            if "epochs" not in tables:
                peer_parent_states[p_key] = (0, "")
                continue
            cols = {row[1] for row in conn.execute("PRAGMA table_info(epochs)")}
            if "receipt_json" not in cols:
                if "epoch" in cols and conn.execute("SELECT 1 FROM epochs WHERE epoch = ?", (int(epoch),)).fetchone() is not None:
                    raise RuntimeError(f"corrupt_surviving_seal_missing_receipt_column:{db_p}:epoch={epoch}")
                continue
            # Validate the old parent for each peer even during a partial stage,
            # when one peer already has a child seal. Use the scheduler's rules.
            if check_history:
                db_meta = dict(conn.execute("SELECT key, value FROM meta")) if "meta" in tables else {}
                for hist_ep in prior_hist_epochs:
                    if "submission_status" not in cols or "deadline_block" not in cols:
                        if conn.execute("SELECT 1 FROM epochs WHERE epoch=?", (hist_ep,)).fetchone():
                            raise RuntimeError(f"incomplete_epoch{hist_ep}_history_schema")
                    else:
                        historical = conn.execute(
                            "SELECT submission_status, receipt_json, deadline_block FROM epochs WHERE epoch=?",
                            (hist_ep,),
                        ).fetchone()
                        if historical is not None:
                            submitted_v1_rows.setdefault(p_key, {})[hist_ep] = _validate_epoch_row(
                                db_p, hist_ep, row=historical, legacy_cutoff=legacy_cutoff,
                                db_meta=db_meta, expected_netuid=expected_netuid,
                                expected_execution_mode="live", expected_burn_uid=expected_burn_uid,
                            )
            if "deadline_block" in cols:
                row = conn.execute(
                    "SELECT receipt_json, deadline_block FROM epochs WHERE epoch = ?", (int(epoch),)
                ).fetchone()
                has_dl_col = True
            else:
                r0 = conn.execute("SELECT receipt_json FROM epochs WHERE epoch = ?", (int(epoch),)).fetchone()
                row = (r0[0], _UNSET) if r0 is not None else None
                has_dl_col = False
            if row is None:
                # Record parent lineage for unsealed peer so journal verification checks exact parent!
                tip_r = conn.execute("SELECT MAX(epoch) FROM epochs").fetchone()
                max_ep = int(tip_r[0]) if tip_r and tip_r[0] is not None else 0
                if max_ep == 0:
                    peer_parent_states[p_key] = (0, "")
                elif max_ep in submitted_v1_rows.get(p_key, {}):
                    parent = submitted_v1_rows[p_key][max_ep]
                    peer_parent_states[p_key] = (max_ep, parent["epoch_manifest_digest"])
                else:
                    if has_dl_col:
                        pr = conn.execute("SELECT receipt_json, deadline_block FROM epochs WHERE epoch = ?", (max_ep,)).fetchone()
                    else:
                        pr0 = conn.execute("SELECT receipt_json FROM epochs WHERE epoch = ?", (max_ep,)).fetchone()
                        pr = (pr0[0], _UNSET) if pr0 is not None else None
                    if pr is None:
                        raise RuntimeError(f"corrupt_parent_row:{db_p}:epoch={max_ep}")
                    _, _, p_dig, _ = verify_sealed_receipt_window(
                        db_p,
                        max_ep,
                        receipt_json=pr[0],
                        deadline_block_col=pr[1] if has_dl_col else _UNSET,
                        legacy_cutoff=legacy_cutoff,
                        require_usable_window=max_ep > legacy_cutoff,
                        expected_netuid=expected_netuid,
                        expected_execution_mode="live",
                    )
                    peer_parent_states[p_key] = (max_ep, p_dig)
                continue
        st, dl, s_dig, s_rec = verify_sealed_receipt_window(
            db_p,
            int(epoch),
            receipt_json=row[0],
            deadline_block_col=row[1] if has_dl_col else _UNSET,
            legacy_cutoff=legacy_cutoff,
            require_usable_window=True,
            expected_netuid=expected_netuid,
            expected_execution_mode="live",
            expected_burn_uid=expected_burn_uid,
        )
        sealed_wins.append((st, dl))
        if s_dig:
            sealed_digests.append(s_dig)
            sealed_peer_digests[p_key] = s_dig
        s_mb = s_rec.get("manifest_body")
        if isinstance(s_mb, dict):
            if type(s_mb.get("parent_epoch")) is int and isinstance(s_mb.get("parent_manifest_digest"), str):
                sealed_peer_parents[p_key] = (int(s_mb["parent_epoch"]), str(s_mb["parent_manifest_digest"]))
            if "open_external" in s_mb:
                if type(s_mb["open_external"]) is not bool:
                    raise RuntimeError(f"corrupt_surviving_seal_open_external:{db_p}:epoch={epoch}")
                sealed_policies.append(bool(s_mb["open_external"]))
        sealed_peer_keys.add(p_key)

    if check_history:
        _verify_submitted_v1_pair(
            submitted_v1_rows.get(str(peer_db_paths[0].resolve()), {}),
            submitted_v1_rows.get(str(peer_db_paths[1].resolve()), {}),
        )
    if len(observed_hotkeys) == 2 and observed_hotkeys[0] == observed_hotkeys[1]:
        raise RuntimeError(f"dual_validator_duplicate_hotkey:{observed_hotkeys[0]}")
    if len(sealed_wins) == 2 and sealed_wins[0] != sealed_wins[1]:
        raise RuntimeError(f"dual_validator_window_disagreement:epoch={epoch}:{sealed_wins[0]}!={sealed_wins[1]}")
    if len(sealed_digests) == 2 and sealed_digests[0] != sealed_digests[1]:
        raise RuntimeError(f"dual_validator_manifest_disagreement:epoch={epoch}:{sealed_digests[0]}!={sealed_digests[1]}")
    if len(sealed_policies) == 2 and sealed_policies[0] != sealed_policies[1]:
        raise RuntimeError(f"dual_validator_policy_disagreement:epoch={epoch}:{sealed_policies[0]}!={sealed_policies[1]}")
    sealed_window = sealed_wins[0] if sealed_wins else None
    sealed_digest = sealed_digests[0] if sealed_digests else None
    sealed_policy = sealed_policies[0] if sealed_policies else None

    journal_file = state_dir / f"paired_stage_journal_ep{int(epoch)}.json"
    journal_ev = verify_stage_journal_evidence(
        journal_file,
        int(epoch),
        expected_peer_dbs=peer_db_paths,
        expected_netuid=expected_netuid,
        expected_execution_mode="live",
        sealed_peer_dbs=sealed_peer_keys,
        peer_parent_states=peer_parent_states,
        sealed_peer_digests=sealed_peer_digests,
        sealed_peer_parents=sealed_peer_parents,
        expected_manifest_digest=sealed_digest,
        expected_open_external=sealed_policy,
        expected_burn_uid=expected_burn_uid,
        peer_trusted_attestations=peer_trusted_attestations,
        require_trusted_attestation=True,
        expected_network=expected_network,
        expected_peer_hotkeys=expected_peer_hotkeys_map or None,
    )
    journal_window = (journal_ev[0], journal_ev[1]) if journal_ev is not None else None
    journal_policy = journal_ev[2] if journal_ev is not None else None

    if sealed_window is not None and journal_window is not None and sealed_window != journal_window:
        raise RuntimeError(f"conflicting_window_records:sealed={sealed_window}!=journal={journal_window}")
    if sealed_policy is not None and journal_policy is not None and sealed_policy != journal_policy:
        raise RuntimeError(f"conflicting_window_policy:sealed={sealed_policy}!=journal={journal_policy}")
    recovered_policy = sealed_policy if sealed_policy is not None else journal_policy
    is_recovery = (sealed_window is not None) or (journal_window is not None)
    return is_recovery, sealed_window, journal_window, recovered_policy


def reconcile_runner_window_evidence(
    state_dir: Path,
    epoch: int,
    *,
    expected_network: str = "test",
    expected_netuid: int = 673,
    expected_hotkeys: dict[str, str] | None = None,
) -> tuple[bool, tuple[int, int] | None, tuple[int, int] | None]:
    """Reconcile any surviving sealed peer DB rows and/or pre-stage journal for `epoch`."""
    is_rec, s_win, j_win, _ = reconcile_runner_window_evidence_with_policy(
        state_dir,
        epoch,
        expected_network=expected_network,
        expected_netuid=expected_netuid,
        expected_hotkeys=expected_hotkeys,
    )
    return is_rec, s_win, j_win


def post_runner_miner_commitment(
    miner: CycleTitheMiner,
    *,
    task_id: str,
    epoch: int,
    wallet: Any,
    commit_start_block: int,
    deadline_block: int,
    reveal_stage_dir: Path | str | None = None,
) -> tuple[Any, Any]:
    """Post one live runner miner commitment strictly bound to the committed `(start, deadline)` window,
    durably staging its phase-gated reveal BEFORE posting when `reveal_stage_dir` is provided.
    """
    return miner.prepare_and_commit(
        task_id=task_id,
        epoch=epoch,
        wallet=wallet,
        reveal_after_block=deadline_block,
        use_domain_hash=True,
        commit_window=(int(commit_start_block), int(deadline_block)),
        reveal_stage_dir=reveal_stage_dir,
    )


def run_runner_miner_commit_loop(
    miner_entries: list[tuple[str, CycleTitheMiner, Any, str, int]],
    *,
    task_ids: list[str],
    epoch: int,
    commit_start_block: int,
    deadline_block: int,
    reveal_stage_dir: Path,
    on_commit: Any = None,
) -> tuple[list[tuple[str, Any, Any, int]], bool]:
    """Post runner demo-miner commitments inside `[commit_start_block, deadline_block)`.

    Durably stages each phase-gated reveal BEFORE posting. If the window closes mid-loop
    (`commit_window_already_closed`), stops posting remaining tasks cleanly WITHOUT aborting
    so earlier committed preimages remain intact and validator settlement proceeds normally!
    """
    posted: list[tuple[str, Any, Any, int]] = []
    window_closed_early = False
    for label, miner, wallet, _strategy, port in miner_entries:
        if window_closed_early:
            break
        for tid in task_ids:
            try:
                commit, reveal = post_runner_miner_commitment(
                    miner,
                    task_id=tid,
                    epoch=epoch,
                    wallet=wallet,
                    commit_start_block=commit_start_block,
                    deadline_block=deadline_block,
                    reveal_stage_dir=reveal_stage_dir,
                )
            except (ValueError, RuntimeError) as exc:
                msg = str(exc)
                if msg.startswith(("commit_window_already_closed", "commit_window_not_open_yet", "commitment_failed:")):
                    print(
                        f"[commit-loop] stopping remaining posts ({label}/{tid}) without aborting settlement: {exc}",
                        flush=True,
                    )
                    window_closed_early = True
                    break
                raise
            posted.append((label, commit, reveal, port))
            if on_commit is not None:
                on_commit(label, wallet, tid, commit, reveal, port)
    return posted, window_closed_early


def _start_uvicorn_thread(app: Any, host: str, port: int) -> uvicorn.Server:
    config = uvicorn.Config(app, host=host, port=port, log_level="warning")
    server = uvicorn.Server(config)
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(40):
        if server.started:
            break
        time.sleep(0.1)
    return server


def main() -> None:
    parser = argparse.ArgumentParser(description="Live NetUID 673 Multi-Miner + Dual-Validator Runner")
    parser.add_argument("--netuid", type=int, default=673)
    parser.add_argument("--epoch", type=int, default=1)
    parser.add_argument("--export-json", default=str(Path(__file__).resolve().parent.parent / "docs" / "testnet_live_epochs.json"))
    parser.add_argument("--keep-serving", action="store_true")
    parser.add_argument("--stagnation-only", "--no-demo-miners", dest="stagnation_only", action="store_true", help="Skip spawning local demo miners (still reads all on-chain commitments in window)")
    parser.add_argument("--commit-window-blocks", type=int, default=20, help="Pre-announced commit window length (blocks) before deadline_block")
    parser.add_argument("--commit-start-block", type=int, default=None, help="Optional fixed commit_start_block (used by shared-window recovery)")
    parser.add_argument("--commit-deadline-block", type=int, default=None, help="Optional fixed commit_deadline_block (used by shared-window recovery)")
    parser.add_argument("--tasks", default="all", help="'all' or comma-separated task IDs to commit when not stagnation-only")
    args = parser.parse_args()

    STATE_DIR.mkdir(parents=True, exist_ok=True)
    # Load & verify distinct peer validator hotkeys BEFORE touching any DB file or chain RPC!
    owner = _load_hotkey_wallet("cycletithe_owner", "owner_hk")
    val1 = _load_hotkey_wallet("cycletithe_val1", "val1_hk")
    if not owner.hotkey.ss58_address or not val1.hotkey.ss58_address or owner.hotkey.ss58_address == val1.hotkey.ss58_address:
        raise RuntimeError(f"dual_validator_duplicate_hotkey:{owner.hotkey.ss58_address}")
    # Fail fast BEFORE any chain RPC, metagraph read, or miner extrinsic if either peer's parent is unsubmitted!
    _check_db_parent_ready_sqlite(STATE_DIR / "val_owner_live.db", args.epoch)
    _check_db_parent_ready_sqlite(STATE_DIR / "val_val1_live.db", args.epoch)
    # Reconcile ANY surviving sealed peer rows or stage journal (bound to exact peer hotkeys,
    # netuid, live mode, modern digests & usable recovery payload) BEFORE window publication or miner posts!
    is_recovery_run, recovered_sealed_win, recovered_journal_win, recovered_open_ext = reconcile_runner_window_evidence_with_policy(
        STATE_DIR,
        args.epoch,
        expected_network="test",
        expected_netuid=args.netuid,
        expected_hotkeys={
            "val_owner_live.db": owner.hotkey.ss58_address,
            "val_val1_live.db": val1.hotkey.ss58_address,
        },
    )
    skip_demo_posts = bool(args.stagnation_only or is_recovery_run)
    miner1 = _load_hotkey_wallet("cycletithe_miner1", "miner1_hk")
    miner2 = _load_hotkey_wallet("cycletithe_miner2", "miner2_hk")
    adv = _load_hotkey_wallet("cycletithe_adversary", "adv_hk")

    chain = CycleTitheChainClient(network="test", netuid=args.netuid, offline=False)
    chain_val1 = CycleTitheChainClient(network="test", netuid=args.netuid, offline=False)
    meta_pre = chain.read_metagraph()
    hk_to_uid = {hk: u for u, hk in meta_pre["active_hotkeys"].items()}
    print("Pre-epoch live metagraph:", json.dumps(meta_pre["neurons"], indent=2), flush=True)

    miner_specs = [
        ("miner1", miner1, "honest_v1", 8091),
        ("miner2", miner2, "honest_v2", 8093),
        ("adversary", adv, "overfitter", 8094),
    ]

    miners: dict[str, CycleTitheMiner] = {}
    servers: list[uvicorn.Server] = []
    axon_receipts: dict[str, Any] = {}
    commit_receipts: list[dict[str, Any]] = []
    reveal_archive: dict[str, dict[str, Any]] = {}

    pre_deadline_425_probe: dict[str, Any] | None = None
    task_ids: list[str] = []
    staged_reveals_dir = STATE_DIR / f"staged_reveals_ep{int(args.epoch)}"
    if not skip_demo_posts:
        # 1. Start real FastAPI HTTP reveal servers (reloading any staged reveals!) and run ALL `serve_axon`
        # calls BEFORE committing the epoch window so axon registration latency never consumes the commit window!
        for label, wallet, strategy, port in miner_specs:
            hk = wallet.hotkey.ss58_address
            uid = hk_to_uid[hk]
            miner = CycleTitheMiner(
                uid=uid,
                hotkey=hk,
                chain=chain,
                strategy=strategy,
                endpoint_url=f"http://{PUBLIC_IP}:{port}",
                reveal_stage_dir=staged_reveals_dir,
            )
            miners[label] = miner
            srv = _start_uvicorn_thread(miner.build_http_app(), "127.0.0.1", port)
            servers.append(srv)

            ax_res = chain.serve_axon_endpoint(wallet, ip=PUBLIC_IP, port=port)
            axon_receipts[label] = {
                "uid": uid,
                "hotkey": hk,
                "strategy": strategy,
                "endpoint": f"http://{PUBLIC_IP}:{port}",
                "success": ax_res["success"],
                "extrinsic_id": ax_res.get("extrinsic_id"),
                "block_hash": ax_res.get("block_hash"),
                "error": ax_res.get("error"),
            }
            print(f"[serve_axon] {label} UID={uid} port={port} ok={ax_res['success']} eid={ax_res.get('extrinsic_id')}", flush=True)
        all_tids = sorted(miners["miner1"].tasks.keys())
        task_ids = all_tids if args.tasks == "all" else [t.strip() for t in args.tasks.split(",") if t.strip()]

    # Durably commit (or verify equality against) the authoritative write-once scheduled window
    # AFTER serve_axon completes and reconciled against any surviving seal/journal BEFORE any miner posts!
    cur_blk_now = chain.current_block()
    fin_blk_now = chain.finalized_block()
    default_win_len = (
        max(6, int(args.commit_window_blocks))
        if skip_demo_posts
        else max(int(args.commit_window_blocks), len(miner_specs) * max(1, len(task_ids)) * 4 + 8)
    )
    req_win: tuple[int, int] | None = None
    if args.commit_start_block is not None or args.commit_deadline_block is not None:
        req_st = int(args.commit_start_block) if args.commit_start_block is not None else (max(cur_blk_now, fin_blk_now) + 2)
        req_dl = (
            int(args.commit_deadline_block)
            if args.commit_deadline_block is not None
            else (req_st if skip_demo_posts else req_st + default_win_len)
        )
        req_win = (req_st, req_dl)
    committed_win = publish_or_load_live_epoch_window(
        STATE_DIR,
        network="test",
        netuid=args.netuid,
        target_ep=args.epoch,
        is_recovery=is_recovery_run,
        sealed_window=recovered_sealed_win,
        journal_window=recovered_journal_win,
        finalized_block=fin_blk_now,
        current_block=cur_blk_now,
        isolated_worker_configured=bool(os.environ.get("CYCLETITHE_BUILD_WRAPPER", "").strip()),
        recovered_open_external=recovered_open_ext,
        require_explicit_recovery_policy=is_recovery_run,
        requested_window=req_win,
        window_blocks=default_win_len,
        refresh_heights=lambda: (chain.finalized_block(), chain.current_block()),
    )
    commit_start_block = int(committed_win["commit_start_block"])
    deadline_block = int(committed_win["commit_deadline_block"])
    print(f"[window-committed] epoch={args.epoch} start_block={commit_start_block} deadline_block={deadline_block} recovery={is_recovery_run}", flush=True)

    if not skip_demo_posts:
        # Wait for the committed strictly-future commit_start_block to open BEFORE posting any commitment!
        while chain.current_block() < commit_start_block:
            time.sleep(2.0)
        # 2. Post compact (<80B) domain-separated ct2 channel commitments strictly inside [commit_start_block, deadline_block),
        # durably staging each phase-gated reveal BEFORE post and stopping cleanly on window closure without aborting settlement!
        miner_entries = [
            (label, miners[label], wallet, strategy, port)
            for label, wallet, strategy, port in miner_specs
        ]

        def _record_commit(label: str, wallet: Any, tid: str, commit: Any, reveal: Any, port: int) -> None:
            nonlocal pre_deadline_425_probe
            miner = miners[label]
            strategy = next(s for lbl, _, s, _ in miner_specs if lbl == label)
            reveal_archive[commit.commit_hash] = reveal.model_dump()
            # Verify live pre-deadline HTTP 425 preimage lock on the very first commitment
            if pre_deadline_425_probe is None:
                import httpx

                probe_blk = chain.finalized_block()
                try:
                    with httpx.Client(trust_env=False, follow_redirects=False, timeout=5.0) as hc:
                        pr = hc.get(f"http://127.0.0.1:{port}/reveal/{commit.commit_hash}")
                    pre_deadline_425_probe = {
                        "commit_hash": commit.commit_hash,
                        "port": port,
                        "observed_finalized_block": probe_blk,
                        "deadline_block": deadline_block,
                        "status_code": pr.status_code,
                        "detail": pr.text[:200],
                    }
                    print(f"[phase-gate-probe] pre-deadline GET /reveal -> HTTP {pr.status_code} (finalized={probe_blk} <= {deadline_block})", flush=True)
                except Exception as exc:
                    pre_deadline_425_probe = {"error": str(exc)}
            readback = chain._sub().read(
                "channel_commitment",
                netuid=args.netuid,
                mechid=0,
                channel=TASK_CHANNELS[tid],
                hotkey_ss58=wallet.hotkey.ss58_address,
            )
            rb_data = getattr(readback, "data", None) if readback is not None else None
            rb_block = getattr(readback, "block", None) if readback is not None else None
            rec_item = {
                "miner": label,
                "uid": miner.uid,
                "hotkey": miner.hotkey,
                "strategy": strategy,
                "task_id": tid,
                "epoch": args.epoch,
                "commit_hash": commit.commit_hash,
                "wire_data": rb_data,
                "wire_bytes": len(rb_data.encode("utf-8")) if isinstance(rb_data, str) else 0,
                "onchain_block": rb_block,
            }
            commit_receipts.append(rec_item)
            print(
                f"[commit] {label} UID={miner.uid} task={tid} wire_bytes={rec_item['wire_bytes']} block={rb_block}",
                flush=True,
            )

        run_runner_miner_commit_loop(
            miner_entries,
            task_ids=task_ids,
            epoch=args.epoch,
            commit_start_block=commit_start_block,
            deadline_block=deadline_block,
            reveal_stage_dir=staged_reveals_dir,
            on_commit=_record_commit,
        )

    # 3. Wait until finalized_block > deadline_block (strictly matching miner HTTP 425 <= deadline release),
    #    then pin strictly FUTURE >=30.0s Quicknet round via ceil.
    while chain.finalized_block() <= deadline_block:
        time.sleep(3.0)
    finalized_after_deadline = chain.finalized_block()
    deadline_block_hash = chain.block_hash(deadline_block)
    deadline_timestamp_s = chain.block_timestamp_s(deadline_block)
    pinned_round = chain.pin_drand_round_for_block(deadline_block, safety_lead_rounds=10)
    print(
        f"[drand-pin-future] deadline_block={deadline_block} finalized={finalized_after_deadline} "
        f"hash={deadline_block_hash} ts={deadline_timestamp_s} pinned_future_drand_round={pinned_round}",
        flush=True,
    )

    # Publish reveals archive ONLY AFTER finalized_block > deadline_block (unified release invariant)
    if reveal_archive:
        for ch_key in reveal_archive:
            reveal_archive[ch_key]["published_after_finalized_block"] = finalized_after_deadline
        reveals_file = STATE_DIR / "live_reveals.json"
        if reveals_file.exists():
            try:
                existing_reveals = json.loads(reveals_file.read_text(encoding="utf-8"))
                if isinstance(existing_reveals, dict):
                    reveal_archive = {**existing_reveals, **reveal_archive}
            except Exception:
                pass
        _atomic_write_json(reveals_file, reveal_archive)

    # 4. Run BOTH validator keys with SEPARATE chain clients and SEPARATE isolated cold WASM caches
    val_owner_db = STATE_DIR / "val_owner_live.db"
    val_val1_db = STATE_DIR / "val_val1_live.db"
    cold_cache_owner = Path(tempfile.mkdtemp(prefix="ct_cold_owner_"))
    cold_cache_val1 = Path(tempfile.mkdtemp(prefix="ct_cold_val1_"))

    # Bind validator compilation admission strictly to the committed window's `open_external` policy,
    # independent of compiler backend (open_external=False STILL enforces trusted_compile_hotkeys
    # even if CYCLETITHE_BUILD_WRAPPER is installed; open_external=True pauses if wrapper vanished!).
    allow_host_compile_flag = resolve_runner_host_compile_policy(committed_win)
    is_open_ext = bool(committed_win["open_external"])
    extra_trusted = {h.strip() for h in os.environ.get("CYCLETITHE_TRUSTED_COMPILE_HOTKEYS", "").split(",") if h.strip()}
    trusted_hks = {w.hotkey.ss58_address for _, w, _, _ in miner_specs} | extra_trusted
    # Never install broad `local_axon_host_map`; retain narrowly pinned `(hotkey, PUBLIC_IP, port)`
    # loopback routes ONLY for locally spawned demo miners when active (`not skip_demo_posts`)!
    demo_loopback_allowlist = (
        None
        if skip_demo_posts
        else {(w.hotkey.ss58_address, PUBLIC_IP, int(port)): "127.0.0.1" for _, w, _, port in miner_specs}
    )
    paired_decision_file = STATE_DIR / f"paired_decision_ep{int(args.epoch)}.json"
    v_owner = CycleTitheValidator(
        chain=chain,
        wallet=owner,
        db_path=val_owner_db,
        cache_dir=cold_cache_owner,
        local_axon_allowlist=demo_loopback_allowlist,
        allow_host_compile=allow_host_compile_flag,
        trusted_compile_hotkeys=trusted_hks if not is_open_ext else None,
        open_external=is_open_ext,
        paired_decision_path=paired_decision_file,
        require_paired_policy=True,
    )
    v_val1 = CycleTitheValidator(
        chain=chain_val1,
        wallet=val1,
        db_path=val_val1_db,
        cache_dir=cold_cache_val1,
        local_axon_allowlist=demo_loopback_allowlist,
        allow_host_compile=allow_host_compile_flag,
        trusted_compile_hotkeys=trusted_hks if not is_open_ext else None,
        open_external=is_open_ext,
        paired_decision_path=paired_decision_file,
        require_paired_policy=True,
    )
    bind_paired_validators([v_owner, v_val1], STATE_DIR)

    print("[dual-validator] preparing & verifying both peer manifests before any broadcast...", flush=True)
    res_owner, res_val1 = execute_dual_validator_consensus_round(
        v_owner,
        v_val1,
        epoch=args.epoch,
        commit_start_block=commit_start_block,
        deadline_block=deadline_block,
        pinned_round=pinned_round,
        max_early_retries=6,
        early_retry_sleep_s=3.0,
        open_external=is_open_ext,
    )
    print(
        "[validator-owner] done:",
        json.dumps(
            {
                "drand_round": res_owner["drand"]["round"],
                "advances": len(res_owner["advances"]),
                "rejections": len(res_owner["rejections"]),
                "weights": res_owner["weights"],
                "w_burn": res_owner["w_burn"],
                "submit": {
                    k: res_owner["submit_result"].get(k)
                    for k in ("success", "mode", "extrinsic_id", "block_hash", "reveal_round", "error")
                },
            }
        ),
        flush=True,
    )
    print(
        "[validator-val1] done:",
        json.dumps(
            {
                "drand_round": res_val1["drand"]["round"],
                "advances": len(res_val1["advances"]),
                "rejections": len(res_val1["rejections"]),
                "weights": res_val1["weights"],
                "w_burn": res_val1["w_burn"],
                "submit": {
                    k: res_val1["submit_result"].get(k)
                    for k in ("success", "mode", "extrinsic_id", "block_hash", "reveal_round", "error")
                },
            }
        ),
        flush=True,
    )

    consensus_match = {
        "cost_matrix_identical": res_owner["cost_matrix"] == res_val1["cost_matrix"],
        "weights_identical": res_owner["weights"] == res_val1["weights"],
        "u16_weights_identical": res_owner.get("u16_weights") == res_val1.get("u16_weights"),
        "manifest_digest_identical": res_owner.get("epoch_manifest_digest") == res_val1.get("epoch_manifest_digest"),
        "advances_identical": res_owner["advances"] == res_val1["advances"],
        "w_burn_identical": res_owner["w_burn"] == res_val1["w_burn"],
        "adversary_uid4_zero_weight": float(res_owner["weights"].get("4", -1.0)) == 0.0,
        "honest_uid1_positive_weight": float(res_owner["weights"].get("1", 0.0)) > 0.0,
        "honest_uid3_positive_weight": float(res_owner["weights"].get("3", 0.0)) > 0.0,
    }
    print("[dual-validator-consensus]", json.dumps(consensus_match, indent=2), flush=True)

    meta_post = chain.read_metagraph()
    sub = chain._sub()
    subnet_info = sub.read("subnet", netuid=args.netuid)
    tl_commits = sub.read("timelocked_weight_commits", netuid=args.netuid)
    onchain_weights = sub.read("weights", netuid=args.netuid)

    export_payload = {
        "network": "finney_testnet",
        "endpoint": "wss://test.finney.opentensor.ai:443",
        "netuid": args.netuid,
        "execution_topology": "two_validator_hotkeys_separate_clients_cold_caches_single_operator_host",
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "block": int(sub.block),
        "subnet_info": repr(subnet_info),
        "metagraph": meta_post["neurons"],
        "onchain_weights_current": str(onchain_weights),
        "timelocked_weight_commits_count": sum(len(v) for v in tl_commits.values()) if isinstance(tl_commits, dict) else 0,
        "epoch": args.epoch,
        "commit_start_block": commit_start_block,
        "commit_deadline_block": deadline_block,
        "commit_deadline_block_hash": deadline_block_hash,
        "commit_deadline_timestamp_s": deadline_timestamp_s,
        "pre_deadline_425_probe": pre_deadline_425_probe,
        "drand_beacon": res_owner["drand"],
        "epoch_manifest_digest": res_owner.get("epoch_manifest_digest"),
        "axon_registrations": axon_receipts,
        "channel_commitments": commit_receipts,
        "dual_validator_consensus": consensus_match,
        "validator_owner": {
            "uid": 0,
            "hotkey": owner.hotkey.ss58_address,
            "audit_digest": res_owner["audit_digest"],
            "epoch_manifest_digest": res_owner.get("epoch_manifest_digest"),
            "w_burn": res_owner["w_burn"],
            "weights": res_owner["weights"],
            "u16_weights": res_owner.get("u16_weights"),
            "advances": res_owner["advances"],
            "rejections": res_owner["rejections"],
            "submit_result": {
                k: res_owner["submit_result"].get(k)
                for k in ("success", "mode", "extrinsic_id", "block_hash", "reveal_round", "error")
            },
        },
        "validator_val1": {
            "uid": 2,
            "hotkey": val1.hotkey.ss58_address,
            "audit_digest": res_val1["audit_digest"],
            "epoch_manifest_digest": res_val1.get("epoch_manifest_digest"),
            "w_burn": res_val1["w_burn"],
            "weights": res_val1["weights"],
            "u16_weights": res_val1.get("u16_weights"),
            "advances": res_val1["advances"],
            "rejections": res_val1["rejections"],
            "submit_result": {
                k: res_val1["submit_result"].get(k)
                for k in ("success", "mode", "extrinsic_id", "block_hash", "reveal_round", "error", "dry_run")
            },
            "live_submit_precondition": res_val1.get("live_submit_precondition"),
        },
        "evaluations": res_owner["evaluations"],
    }

    export_path = Path(args.export_json)
    export_path.parent.mkdir(parents=True, exist_ok=True)
    # Preserve prior live epochs history when exporting Epoch > 1
    prior_history: list[dict[str, Any]] = []
    if export_path.exists():
        try:
            prev = json.loads(export_path.read_text(encoding="utf-8"))
            if isinstance(prev, dict):
                prior_history = list(prev.get("prior_epochs", []))
                if prev.get("epoch") and int(prev["epoch"]) < int(args.epoch):
                    prev_summary = {
                        "epoch": prev.get("epoch"),
                        "block": prev.get("block"),
                        "commit_deadline_block": prev.get("commit_deadline_block"),
                        "drand_beacon": prev.get("drand_beacon"),
                        "dual_validator_consensus": prev.get("dual_validator_consensus"),
                        "observed_onchain_weights_at_next_epoch": str(onchain_weights),
                        "owner_submit": prev.get("validator_owner", {}).get("submit_result"),
                        "val1_submit": prev.get("validator_val1", {}).get("submit_result"),
                        "weights": prev.get("validator_owner", {}).get("weights"),
                        "advances_count": len(prev.get("validator_owner", {}).get("advances", [])),
                        "rejections_count": len(prev.get("validator_owner", {}).get("rejections", [])),
                    }
                    prior_history.append(prev_summary)
        except Exception:
            pass
    if prior_history:
        export_payload["prior_epochs"] = prior_history
    export_path.write_text(json.dumps(export_payload, indent=2, default=str), encoding="utf-8")
    print(f"EXPORTED {export_path}", flush=True)

    chain.close()
    chain_val1.close()
    if args.keep_serving:
        while True:
            time.sleep(60)
    else:
        for srv in servers:
            srv.should_exit = True


if __name__ == "__main__":
    main()
