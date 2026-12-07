"""Tests for 10-epoch adversarial simulation invariants and deterministic output."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from cycletithe.sim.adversarial_sim import run_simulation


def test_simulation_invariants_and_determinism(tmp_path) -> None:
    cache_dir = Path(__file__).resolve().parent.parent / ".cache_wasm"
    p1 = tmp_path / "run1.json"
    p2 = tmp_path / "run2.json"

    r1 = run_simulation(out_path=p1, cache_dir=cache_dir)
    r2 = run_simulation(out_path=p2, cache_dir=cache_dir)

    assert p1.read_bytes() == p2.read_bytes()
    assert hashlib.sha256(p1.read_bytes()).hexdigest() == hashlib.sha256(p2.read_bytes()).hexdigest()

    inv = r1["invariants"]
    # 1. Sybil clone farm & post-reveal copier capture zero emissions
    assert inv["sybil_clone_farm_max_weight"] == 0.0
    # 2. SN83 captures >85% under 20-clone farm + copier
    assert inv["sn83_sybil_capture_epoch1"] > 0.85
    assert inv["sn83_sybil_capture_epoch3"] > 0.85
    # 3. Splitting first mover across 20 UIDs yields identical combined weight
    assert inv["sybil_first_mover_split_diff"] < 1e-12
    # 4. Stagnation drives monotonic w_burn rise across epochs 6..10 and >0.95 by epoch 100
    assert inv["stagnation_burn_monotonic_ep6_to_ep10"] is True
    assert inv["epoch100_stagnation_burn"] > 0.95

    epochs = r1["epochs"]
    assert len(epochs) == 10
    # Ep 1 advances honest_v1 (uid 1) across all 5 tasks
    assert len(epochs[0]["advances"]) == 5
    assert all(a["uid"] == 1 for a in epochs[0]["advances"])
    # Ep 3 advances honest_v2 (uid 2) across all 5 tasks
    assert len(epochs[2]["advances"]) == 5
    assert all(a["uid"] == 2 for a in epochs[2]["advances"])
    # All weight vectors sum to 1.0
    for ep in epochs:
        assert abs(sum(ep["weights"].values()) - 1.0) < 1e-5
