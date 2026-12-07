"""Tests for web/app.py Receipt Explorer & Counterfactual Simulator endpoints."""

from __future__ import annotations

from fastapi.testclient import TestClient

from web.app import app

client = TestClient(app)


def test_health_and_static_index() -> None:
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["simulation_only"] is True
    assert "SIMULATION" in body["notice"]

    idx = client.get("/")
    assert idx.status_code == 200
    assert "CycleTithe" in idx.text


def test_simulate_sybil_invariance_and_stagnation_burn() -> None:
    r1 = client.post("/api/simulate", json={"sybil_clones": 1, "stagnant_epochs": 6})
    r50 = client.post("/api/simulate", json={"sybil_clones": 50, "stagnant_epochs": 6})
    assert r1.status_code == 200 and r50.status_code == 200
    d1, d50 = r1.json(), r50.json()

    assert d50["simulation_only"] is True
    assert "SIMULATION" in d50["notice"]
    # CycleTithe gives honest miner exact same weight regardless of 1 vs 50 Sybil clones
    assert d1["honest_weight_cycletithe"] == d50["honest_weight_cycletithe"]
    assert d1["sybil_total_cycletithe"] == 0.0
    assert d50["sybil_total_cycletithe"] == 0.0
    # SN83 gets overwhelmed by 50 clones (>98%)
    assert d50["sybil_total_sn83"] > 0.97

    burns = [pt["w_burn"] for pt in d50["burn_curve"]]
    assert all(burns[i] > burns[i - 1] for i in range(1, len(burns)))


def test_testnet_endpoint_returns_netuid_673_metadata() -> None:
    r = client.get("/api/testnet")
    assert r.status_code == 200
    body = r.json()
    assert body["netuid"] == 673
    assert "live_available" in body
