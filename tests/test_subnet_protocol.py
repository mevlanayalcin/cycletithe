"""Offline end-to-end tests for CycleTithe protocol, chain client, miner HTTP, and validator."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from cycletithe.subnet.chain import CycleTitheChainClient, fetch_drand_beacon
from cycletithe.subnet.miner import CycleTitheMiner
from cycletithe.subnet.protocol import CommitPayload, RevealPayload
from cycletithe.subnet.validator import CycleTitheValidator


def test_offline_commit_reveal_validator_sqlite_roundtrip(tmp_path) -> None:
    cache_dir = tmp_path / "wasm_cache"
    db_path = tmp_path / "val.sqlite"
    chain = CycleTitheChainClient(network="test", netuid=1, offline=True)

    # Miners commit BEFORE seed is revealed
    miner1 = CycleTitheMiner(
        uid=1,
        hotkey="hk-honest-1",
        chain=chain,
        strategy="honest_v1",
        endpoint_url="http://miner1.local:8091",
        cache_dir=cache_dir,
    )
    miner2 = CycleTitheMiner(
        uid=2,
        hotkey="hk-local-search",
        chain=chain,
        strategy="local_search",
        endpoint_url="http://miner2.local:8092",
        cache_dir=cache_dir,
    )
    miner3 = CycleTitheMiner(
        uid=3,
        hotkey="hk-copier",
        chain=chain,
        strategy="copier",
        endpoint_url="http://miner3.local:8093",
        cache_dir=cache_dir,
    )
    miner4 = CycleTitheMiner(
        uid=4,
        hotkey="hk-wrong",
        chain=chain,
        strategy="wrong",
        endpoint_url="http://miner4.local:8094",
        cache_dir=cache_dir,
    )

    blk = chain.current_block()
    c1, _ = miner1.prepare_and_commit("rle_delta_codec", epoch=1, salt="salt1", commit_block=blk)
    c2, r2 = miner2.prepare_and_commit("rle_delta_codec", epoch=1, salt="salt2", commit_block=blk + 1)
    c3, _ = miner3.prepare_and_commit(
        "rle_delta_codec",
        epoch=1,
        salt="salt3",
        commit_block=blk + 2,
        copied_kernel=r2.kernel_rs.encode("utf-8"),
    )
    c4, _ = miner4.prepare_and_commit("rle_delta_codec", epoch=1, salt="salt4", commit_block=blk + 3)

    # Verify HTTP reveal app via FastAPI TestClient
    clients = {
        c1.hotkey: TestClient(miner1.build_http_app()),
        c2.hotkey: TestClient(miner2.build_http_app()),
        c3.hotkey: TestClient(miner3.build_http_app()),
        c4.hotkey: TestClient(miner4.build_http_app()),
    }
    health = clients[c1.hotkey].get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    def fetch_via_testclient(commit: CommitPayload) -> RevealPayload | None:
        resp = clients[commit.hotkey].get(f"/reveal/{commit.commit_hash}")
        if resp.status_code != 200:
            return None
        return RevealPayload(**resp.json())

    validator = CycleTitheValidator(chain=chain, db_path=db_path, cache_dir=cache_dir)
    beacon = fetch_drand_beacon(offline=True, epoch_hint=1)
    summary = validator.run_epoch(
        epoch=1,
        drand_beacon=beacon,
        reveal_fetcher=fetch_via_testclient,
        active_uids=[0, 1, 2, 3, 4],
        dry_run=True,
    )

    assert len(summary["audit_digest"]) == 64
    assert summary["w_burn"] > 0.0
    # UID 1 (earliest honest_v1) + UID 2 (strictly better local_search=honest_v2) advance; copier & wrong get 0
    adv_uids = [a["uid"] for a in summary["advances"]]
    assert 1 in adv_uids and 2 in adv_uids
    assert 3 not in adv_uids and 4 not in adv_uids
    assert float(summary["weights"]["3"]) == 0.0
    assert float(summary["weights"]["4"]) == 0.0
    assert abs(sum(float(v) for v in summary["weights"].values()) - 1.0) < 1e-6

    # Re-run validator SQLite check: records persisted
    import sqlite3
    with sqlite3.connect(db_path) as conn:
        ep_rows = conn.execute("SELECT epoch, audit_digest FROM epochs").fetchall()
        ev_rows = conn.execute("SELECT uid, parity_ok FROM evaluations").fetchall()
    assert len(ep_rows) == 1
    assert len(ev_rows) == 4


def test_validator_restart_hydration_and_nonreveal_cooldown(tmp_path: Path) -> None:
    cache_dir = tmp_path / "wasm_cache"
    db_path = tmp_path / "restart.sqlite"
    chain = CycleTitheChainClient(network="test", netuid=1, offline=True)

    m1 = CycleTitheMiner(uid=1, hotkey="hk-1", chain=chain, strategy="honest_v1", cache_dir=cache_dir)
    m2 = CycleTitheMiner(uid=2, hotkey="hk-2", chain=chain, strategy="honest_v2", cache_dir=cache_dir)
    c1, _ = m1.prepare_and_commit("rle_delta_codec", epoch=1, salt="s1", commit_block=100)
    c2, _ = m2.prepare_and_commit("rle_delta_codec", epoch=1, salt="s2", commit_block=105)

    # Reveal only m1; m2 withholds reveal (free-option test)
    def only_m1(c: CommitPayload) -> RevealPayload | None:
        return m1.reveal_store.get(c.commit_hash) if c.uid == 1 else None

    b1 = fetch_drand_beacon(offline=True, epoch_hint=1)
    v1 = CycleTitheValidator(chain=chain, db_path=db_path, cache_dir=cache_dir)
    res1 = v1.run_epoch(
        epoch=1,
        drand_beacon=b1,
        reveal_fetcher=only_m1,
        active_uids=[0, 1, 2],
        active_hotkeys={1: "hk-1", 2: "hk-2"},
        dry_run=True,
    )
    assert any(r["reason"] == "missing_reveal" and r["uid"] == 2 for r in res1["rejections"])
    assert len(res1["advances"]) == 1

    # Simulate validator process restart on same SQLite DB
    v2 = CycleTitheValidator(chain=chain, db_path=db_path, cache_dir=cache_dir)
    assert len(v2.history_advances) == 1
    assert c1.commit_hash in v2.seen_commit_hashes
    assert v2.cooldowns["rle_delta_codec"].get(2, 0) == 2

    # In Epoch 2, m2 submits reveal on time, yet hydrated cooldown=2->1 still blocks it;
    # duplicate c1 commit re-posted in Epoch 2 is also rejected.
    c2_ep2, _ = m2.prepare_and_commit("rle_delta_codec", epoch=2, salt="s2b", commit_block=200)
    dup_c1 = CommitPayload(**{**c1.model_dump(), "epoch": 2})
    chain.post_commitment(None, dup_c1)

    b2 = fetch_drand_beacon(offline=True, epoch_hint=2)
    res2 = v2.run_epoch(
        epoch=2,
        drand_beacon=b2,
        reveal_fetcher=lambda c: m2.reveal_store.get(c.commit_hash),
        active_uids=[0, 1, 2],
        active_hotkeys={1: "hk-1", 2: "hk-2"},
        dry_run=True,
    )
    reasons = {(r["uid"], r["reason"]) for r in res2["rejections"]}
    assert (2, "cooldown_active") in reasons
    assert (1, "duplicate_commit_hash") in reasons


def test_compact_commitment_wire_cap_and_dual_validator_consensus_idempotency(tmp_path: Path) -> None:
    import sqlite3
    from cycletithe.subnet.chain import (
        MAX_RAW_COMMITMENT_BYTES,
        decode_compact_commitment,
        drand_round_for_timestamp,
        encode_compact_commitment,
    )

    sample = CommitPayload(
        hotkey="5DUd5iusjRrEPJr18FQnfBEXTGSASieHLyajN7RiQfY7tDHC",
        uid=1,
        task_id="merkle_blake3_batch",
        commit_hash="ab" * 32,
        commit_block=8596630,
        epoch=42,
        endpoint_url="http://94.237.97.125:8091",
    )
    wire = encode_compact_commitment(sample)
    assert len(wire.encode("utf-8")) <= MAX_RAW_COMMITMENT_BYTES
    decoded = decode_compact_commitment(
        wire,
        chain_hotkey=sample.hotkey,
        chain_uid=sample.uid,
        chain_block=sample.commit_block,
        endpoint_url="http://94.237.97.125:8091",
    )
    assert decoded is not None
    assert decoded.task_id == "merkle_blake3_batch"
    assert decoded.epoch == 42
    assert decoded.commit_hash == "ab" * 32
    assert decoded.endpoint_url == "http://94.237.97.125:8091"

    # Deterministic Drand round mapping
    assert drand_round_for_timestamp(1692803367 + 300) == 101

    # Dual independent validators evaluating same epoch + pinned Drand beacon produce
    # identical cost matrices, advances, and normalized weights; re-running epoch 1 is idempotent.
    cache_dir = tmp_path / "wasm_cache"
    chain = CycleTitheChainClient(network="test", netuid=673, offline=True)
    m1 = CycleTitheMiner(uid=1, hotkey="hk-honest-1", chain=chain, strategy="honest_v1", cache_dir=cache_dir)
    m2 = CycleTitheMiner(uid=3, hotkey="hk-honest-2", chain=chain, strategy="honest_v2", cache_dir=cache_dir)
    c1, r1 = m1.prepare_and_commit("rle_delta_codec", epoch=1, salt="s1", commit_block=100)
    c2, r2 = m2.prepare_and_commit("rle_delta_codec", epoch=1, salt="s2", commit_block=101)
    reveals = {c1.commit_hash: r1, c2.commit_hash: r2}
    beacon = fetch_drand_beacon(offline=True, epoch_hint=1, target_round=34_567_890)

    v_a = CycleTitheValidator(chain=chain, db_path=tmp_path / "va.db", cache_dir=cache_dir)
    v_b = CycleTitheValidator(chain=chain, db_path=tmp_path / "vb.db", cache_dir=cache_dir)
    v_a.validator_hotkey = "hk-val-A"
    v_b.validator_hotkey = "hk-val-B"

    res_a = v_a.run_epoch(
        epoch=1, drand_beacon=beacon, reveals=reveals, active_uids=[0, 1, 2, 3],
        active_hotkeys={0: "hk-val-A", 1: "hk-honest-1", 2: "hk-val-B", 3: "hk-honest-2"},
        dry_run=True,
    )
    res_b = v_b.run_epoch(
        epoch=1, drand_beacon=beacon, reveals=reveals, active_uids=[0, 1, 2, 3],
        active_hotkeys={0: "hk-val-A", 1: "hk-honest-1", 2: "hk-val-B", 3: "hk-honest-2"},
        dry_run=True,
    )
    assert res_a["cost_matrix"] == res_b["cost_matrix"]
    assert res_a["weights"] == res_b["weights"]
    assert res_a["w_burn"] == res_b["w_burn"]
    assert len(res_a["advances"]) == 2

    # Idempotent persistence check: force-replaying epoch 1 on v_a must NOT duplicate SQLite rows
    v_a.seen_commit_hashes.clear()
    v_a.prior_frontiers["rle_delta_codec"] = 0.0
    v_a.champion_wasm["rle_delta_codec"] = v_a.ref_wasm["rle_delta_codec"]
    res_a2 = v_a.run_epoch(
        epoch=1, drand_beacon=beacon, reveals=reveals, active_uids=[0, 1, 2, 3],
        active_hotkeys={0: "hk-val-A", 1: "hk-honest-1", 2: "hk-val-B", 3: "hk-honest-2"},
        dry_run=True,
    )
    assert res_a2["weights"] == res_a["weights"]
    with sqlite3.connect(tmp_path / "va.db") as conn:
        assert conn.execute("SELECT COUNT(*) FROM advances WHERE epoch = 1").fetchone()[0] == 2
        assert conn.execute("SELECT COUNT(*) FROM evaluations WHERE epoch = 1").fetchone()[0] == 2


def test_read_metagraph_parses_bittensor11_raw_integer_ipv4_axon() -> None:
    class _FakeNeuron:
        def __init__(self, uid: int, hk: str, ip_int: int, port: int) -> None:
            self.uid = uid
            self.hotkey = hk
            self.coldkey = f"ck-{uid}"
            self.validator_permit = uid == 0
            self.total_stake = "100.0"
            self.last_update = 8607422
            self.raw = {
                "axon_info": {"ip": ip_int, "port": port, "ip_type": 4, "protocol": 4},
                "emission": 12345,
                "incentive": 500,
                "dividends": 250,
            }

    class _FakeSub:
        def read(self, name: str, **kwargs):
            assert name == "neurons"
            # 1592615293 == 94.237.97.125
            return [
                _FakeNeuron(0, "hk-owner", 0, 0),
                _FakeNeuron(1, "hk-miner1", 1592615293, 8091),
            ]

    chain = CycleTitheChainClient(network="test", netuid=673, offline=False)
    chain._subtensor = _FakeSub()
    meta = chain.read_metagraph()
    assert meta["active_uids"] == [0, 1]
    assert meta["active_hotkeys"] == {0: "hk-owner", 1: "hk-miner1"}
    assert meta["axon_endpoints"] == {"hk-miner1": "http://94.237.97.125:8091"}
    assert meta["neurons"][1]["emission"] == 12345


def test_int4_kv_cache_channel4_wire_and_zero_point_hoisting_parity(tmp_path: Path) -> None:
    from cycletithe.meter import DeterministicWasmMeter
    from cycletithe.sandbox import compile_kernel_to_wasm
    from cycletithe.scoring import compute_log_gain, derive_epoch_seed
    from cycletithe.subnet.chain import (
        TASK_CHANNELS,
        decode_compact_commitment,
        encode_compact_commitment,
    )
    from cycletithe.tasks import load_tasks

    assert TASK_CHANNELS["int4_kv_cache_dequant"] == 4
    c = CommitPayload(
        hotkey="5DUd5iusjRrEPJr18FQnfBEXTGSASieHLyajN7RiQfY7tDHC",
        uid=1,
        task_id="int4_kv_cache_dequant",
        commit_hash="cd" * 32,
        commit_block=8608500,
        epoch=2,
        endpoint_url="http://94.237.97.125:8091",
    )
    wire = encode_compact_commitment(c)
    assert wire.startswith("ct1|4|2|") and len(wire) == 72
    dec = decode_compact_commitment(wire, chain_hotkey=c.hotkey, chain_uid=1, chain_block=8608500)
    assert dec is not None and dec.task_id == "int4_kv_cache_dequant" and dec.epoch == 2

    tspec = load_tasks()["int4_kv_cache_dequant"]
    cache_dir = Path(__file__).resolve().parent.parent / ".cache_wasm"
    ref_w = compile_kernel_to_wasm(tspec.task_dir, tspec.reference_kernel_bytes(), cache_dir=cache_dir)
    v1_w = compile_kernel_to_wasm(tspec.task_dir, tspec.miner_kernel_bytes("honest_v1"), cache_dir=cache_dir)
    v2_w = compile_kernel_to_wasm(tspec.task_dir, tspec.miner_kernel_bytes("honest_v2"), cache_dir=cache_dir)
    adv_w = compile_kernel_to_wasm(tspec.task_dir, tspec.miner_kernel_bytes("adversary_overfit"), cache_dir=cache_dir)

    inputs = tspec.generate_inputs(derive_epoch_seed("ef" * 32, "int4_kv_cache_dequant"), 6)
    meter = DeterministicWasmMeter()
    ok1, rc, c1, _, _, _, _, e1 = meter.evaluate_candidate(ref_w, v1_w, inputs, contract=tspec.contract)
    ok2, _, c2, _, _, _, _, e2 = meter.evaluate_candidate(ref_w, v2_w, inputs, contract=tspec.contract)
    ok3, _, c3, _, _, _, _, e3 = meter.evaluate_candidate(ref_w, adv_w, inputs, contract=tspec.contract)
    assert ok1 and e1 is None and ok2 and e2 is None and ok3 and e3 is None

    g1_ok, g1_mean, _, _ = compute_log_gain(rc, c1)
    g2_ok, g2_mean, _, _ = compute_log_gain(rc, c2)
    g3_ok, _, _, g3_reason = compute_log_gain(rc, c3)
    assert g1_ok and g2_ok and g2_mean > g1_mean
    assert not g3_ok and "tail_regression" in g3_reason
