"""FastAPI Receipt Explorer & Counterfactual Simulator (SIMULATION — NO CHAIN TRANSACTION)."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from cycletithe.scoring import (
    MinerEvalResult,
    score_epoch_deltas,
    simulate_sn83_naive_weights,
    update_ledger_and_weights,
)
from cycletithe.subnet.validator import default_state_dir

ROOT = Path(__file__).resolve().parent.parent
WEB_DIR = Path(__file__).resolve().parent
RECEIPTS_PATH = WEB_DIR / "data" / "epoch_receipts.json"
CORRELATION_PATH = ROOT / "docs" / "benchmarks" / "fuel_wallclock_correlation.json"
TESTNET_LIVE_PATH = Path(os.environ.get("CYCLETITHE_TESTNET_RECEIPT", str(ROOT / "docs" / "testnet_live_epochs.json")))
LIVE_REVEALS_PATH = Path(os.environ.get("CYCLETITHE_REVEALS_PATH", str(default_state_dir() / "live_reveals.json")))
SYNC_WINDOW_PATH = Path(os.environ.get("CYCLETITHE_WINDOW_PATH", str(default_state_dir() / "sync_window.json")))
SYNC_WINDOW_DB_PATH = Path(os.environ.get("CYCLETITHE_WINDOW_DB_PATH", str(default_state_dir() / "scheduled_windows.db")))
SYNC_WINDOW_NETWORK = os.environ.get("CYCLETITHE_NETWORK", "test").strip() or "test"
SYNC_WINDOW_NETUID = int(os.environ.get("CYCLETITHE_NETUID", "673"))

NOTICE = "SIMULATION — NO CHAIN TRANSACTION"


class SimulateRequest(BaseModel):
    sybil_clones: int = Field(default=20, ge=1, le=100)
    stagnant_epochs: int = Field(default=5, ge=0, le=30)
    decay: float = Field(default=0.97, ge=0.50, le=0.999)
    s_target: float = Field(default=2.0, ge=0.10, le=20.0)
    delta_floor: float = Field(default=0.02, ge=0.0, le=0.50)


def _load_json(path: Path) -> Any:
    if not path.exists():
        raise HTTPException(status_code=404, detail=f"Missing artifact: {path.name}")
    return json.loads(path.read_text(encoding="utf-8"))


app = FastAPI(title="CycleTithe Explorer & Simulator", version="0.2.0")


@app.get("/")
def index() -> FileResponse:
    idx = WEB_DIR / "index.html"
    if not idx.exists():
        raise HTTPException(status_code=404, detail="web/index.html not found")
    return FileResponse(idx)


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "simulation_only": True,
        "notice": NOTICE,
        "receipts_loaded": RECEIPTS_PATH.exists(),
        "correlation_loaded": CORRELATION_PATH.exists(),
        "testnet_live_loaded": TESTNET_LIVE_PATH.exists(),
        "netuid": 673,
    }


def _load_committed_window() -> dict[str, Any] | None:
    """Read latest write-once committed scheduled window strictly from SQLite filtered by `(network, netuid)`.

    Never serves an uncommitted JSON mirror file (`SYNC_WINDOW_PATH`).
    """
    if not SYNC_WINDOW_DB_PATH.exists():
        return None
    try:
        with sqlite3.connect(SYNC_WINDOW_DB_PATH) as conn:
            row = conn.execute(
                """
                SELECT network, netuid, epoch, commit_start_block, commit_deadline_block,
                       announced_at_block, open_external, compilation_policy, recovery
                FROM scheduled_windows
                WHERE network = ? AND netuid = ?
                ORDER BY epoch DESC LIMIT 1
                """,
                (str(SYNC_WINDOW_NETWORK), int(SYNC_WINDOW_NETUID)),
            ).fetchone()
        if row is not None:
            st, dl = int(row[3]), int(row[4])
            if st <= 0 or dl < st:
                raise ValueError(f"corrupt_scheduled_window_bounds:({st},{dl})")
            oext_raw, pol_raw = row[6], str(row[7])
            if (
                type(oext_raw) is not int
                or oext_raw not in (0, 1)
                or pol_raw not in ("isolated_worker_open_external", "trusted_hotkeys_only_host_demo")
                or bool(oext_raw) != (pol_raw == "isolated_worker_open_external")
            ):
                raise ValueError(f"corrupt_scheduled_window_policy:oext={oext_raw!r}:pol={pol_raw!r}")
            return {
                "network": str(row[0]),
                "netuid": int(row[1]),
                "epoch": int(row[2]),
                "commit_start_block": st,
                "commit_deadline_block": dl,
                "announced_at_block": int(row[5]),
                "open_external": bool(oext_raw),
                "compilation_policy": pol_raw,
                "recovery": bool(row[8]),
            }
        return None
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"scheduled_window_db_error:{exc}") from exc


@app.get("/api/window")
def get_active_window() -> dict[str, Any]:
    """Public read-only announcement of the active/scheduled commit window."""
    data = _load_committed_window()
    if data is None:
        return {"announced": False, "netuid": int(SYNC_WINDOW_NETUID), "network": str(SYNC_WINDOW_NETWORK)}
    return {"announced": True, **data}


@app.get("/api/testnet")
def get_testnet_live() -> dict[str, Any]:
    """Return archived Bittensor Finney Testnet NetUID 673 epoch & consensus receipts."""
    if not TESTNET_LIVE_PATH.exists():
        return {"live_available": False, "receipt_archive": True, "netuid": 673, "network": "finney_testnet"}
    data = _load_json(TESTNET_LIVE_PATH)
    if isinstance(data, dict):
        data["live_available"] = True
        data["receipt_archive"] = True
        try:
            win = _load_committed_window()
            if win is not None:
                data["active_window"] = win
        except HTTPException:
            pass
    return data


@app.get("/api/reveal/{commit_hash}")
def get_public_reveal(commit_hash: str) -> Any:
    """Public read-only reveal archive for independent BLAKE2b commitment verification."""
    if not LIVE_REVEALS_PATH.exists():
        raise HTTPException(status_code=404, detail="Reveal archive unavailable")
    store = _load_json(LIVE_REVEALS_PATH)
    item = store.get(commit_hash.lower().strip())
    if item is None:
        raise HTTPException(status_code=404, detail="commit_hash not found")
    # Fail closed unless valid integer release & publication heights satisfy finalized > reveal_after_block
    if not isinstance(item, dict):
        raise HTTPException(status_code=425, detail="preimage_release_metadata_missing")
    rev_after = item.get("reveal_after_block")
    pub_fin = item.get("published_after_finalized_block")
    if (
        isinstance(rev_after, bool)
        or isinstance(pub_fin, bool)
        or not isinstance(rev_after, int)
        or not isinstance(pub_fin, int)
        or rev_after < 0
        or pub_fin <= rev_after
    ):
        raise HTTPException(
            status_code=425,
            detail=f"preimage_locked_until_block:{rev_after}",
        )
    return item


@app.get("/api/receipts")
def get_receipts() -> Any:
    return _load_json(RECEIPTS_PATH)


@app.get("/api/correlation")
def get_correlation() -> Any:
    return _load_json(CORRELATION_PATH)


@app.post("/api/simulate")
def run_counterfactual_simulate(req: SimulateRequest) -> dict[str, Any]:
    """Run live Python counterfactual using cycletithe.scoring (no chain side effects)."""
    ref_costs = [10_000_000] * 6
    cand_costs = [3_500_000] * 6
    evals: list[MinerEvalResult] = [
        MinerEvalResult(
            uid=1,
            hotkey="sim-honest",
            task_id="int8_quant_dot",
            epoch=1,
            commit_block=100,
            commit_hash="0" * 64,
            artifact_hash="a" * 64,
            wasm_hash="b" * 64,
            parity_ok=True,
            ref_costs=ref_costs,
            cand_costs=cand_costs,
            ref_fuels=ref_costs,
            cand_fuels=cand_costs,
            peak_pages=18,
            grow_calls=0,
            error=None,
            mean_log_gain=1.0498,
            min_log_gain=1.0498,
            no_regression_ok=True,
        )
    ]
    clone_uids = list(range(10, 10 + req.sybil_clones))
    for i, cu in enumerate(clone_uids):
        obf = hashlib.blake2b(f"sybil-obf-{i}".encode("utf-8"), digest_size=32).hexdigest()
        evals.append(
            MinerEvalResult(
                uid=cu,
                hotkey=f"sim-sybil-{i}",
                task_id="int8_quant_dot",
                epoch=1,
                commit_block=101 + i,
                commit_hash=f"{i + 1:064x}",
                artifact_hash=obf,
                wasm_hash="b" * 64,
                parity_ok=True,
                ref_costs=ref_costs,
                cand_costs=cand_costs,
                ref_fuels=ref_costs,
                cand_fuels=cand_costs,
                peak_pages=18,
                grow_calls=0,
                error=None,
                mean_log_gain=1.0498,
                min_log_gain=1.0498,
                no_regression_ok=True,
            )
        )

    active_uids = [0, 1, *clone_uids]
    _, advs, _, _ = score_epoch_deltas(
        prior_frontier=0.0,
        evals=evals,
        epoch=1,
        task_id="int8_quant_dot",
        delta_floor=req.delta_floor,
    )
    task_weights = {"int8_quant_dot": 1.0}

    _, ct_ep1, w_burn0 = update_ledger_and_weights(
        history_advances=advs,
        task_weights=task_weights,
        active_uids=active_uids,
        current_epoch=1,
        decay=req.decay,
        s_target=req.s_target,
        burn_uid=0,
    )
    sn83 = simulate_sn83_naive_weights(evals, active_uids, gamma=32)

    burn_curve: list[dict[str, Any]] = []
    for k in range(0, req.stagnant_epochs + 1):
        ep = 1 + k
        _, w_k, wb_k = update_ledger_and_weights(
            history_advances=advs,
            task_weights=task_weights,
            active_uids=active_uids,
            current_epoch=ep,
            decay=req.decay,
            s_target=req.s_target,
            burn_uid=0,
        )
        burn_curve.append(
            {
                "stagnant_step": k,
                "epoch": ep,
                "w_burn": round(wb_k, 6),
                "honest_weight": round(w_k[1], 6),
                "sybil_weight": round(sum(w_k[u] for u in clone_uids), 6),
            }
        )

    return {
        "simulation_only": True,
        "notice": NOTICE,
        "params": req.model_dump(),
        "honest_weight_cycletithe": round(ct_ep1[1], 6),
        "sybil_total_cycletithe": round(sum(ct_ep1[u] for u in clone_uids), 6),
        "w_burn_initial": round(w_burn0, 6),
        "honest_weight_sn83": round(sn83[1], 6),
        "sybil_total_sn83": round(sum(sn83[u] for u in clone_uids), 6),
        "burn_curve": burn_curve,
    }
