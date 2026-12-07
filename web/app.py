"""FastAPI Receipt Explorer & Counterfactual Simulator (SIMULATION — NO CHAIN TRANSACTION)."""

from __future__ import annotations

import hashlib
import json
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

ROOT = Path(__file__).resolve().parent.parent
WEB_DIR = Path(__file__).resolve().parent
RECEIPTS_PATH = WEB_DIR / "data" / "epoch_receipts.json"
CORRELATION_PATH = ROOT / "docs" / "benchmarks" / "fuel_wallclock_correlation.json"
TESTNET_LIVE_PATH = ROOT / "docs" / "testnet_live_epochs.json"
LIVE_REVEALS_PATH = Path("/home/dell/.local/share/cycletithe/live_reveals.json")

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


app = FastAPI(title="CycleTithe Explorer & Simulator", version="0.1.0")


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


@app.get("/api/testnet")
def get_testnet_live() -> dict[str, Any]:
    """Return verified live Bittensor Finney Testnet NetUID 673 epoch & consensus receipts."""
    if not TESTNET_LIVE_PATH.exists():
        return {"live_available": False, "netuid": 673, "network": "finney_testnet"}
    data = _load_json(TESTNET_LIVE_PATH)
    if isinstance(data, dict):
        data["live_available"] = True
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
