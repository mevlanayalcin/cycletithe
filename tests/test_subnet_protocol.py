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
    import json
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
    # Full 2-epoch hotkey-keyed cooldown: rejected at epoch 1 -> blocked through epoch 3 (ep 2 & ep 3)
    assert v2.hotkey_cooldowns["rle_delta_codec"].get("hk-2", 0) == 3

    # In Epoch 2, m2 submits reveal on time, yet hydrated hotkey cooldown still blocks it BEFORE compile;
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

    # Epoch 3: hk-2 is STILL cooled down (full 2 subsequent epochs: ep 2 & ep 3),
    # whereas a brand-new hotkey reassigned to UID 2 is NOT blocked!
    c2_ep3, _ = m2.prepare_and_commit("rle_delta_codec", epoch=3, salt="s2c", commit_block=300)
    b3 = fetch_drand_beacon(offline=True, epoch_hint=3)
    res3 = v2.run_epoch(
        epoch=3,
        drand_beacon=b3,
        reveal_fetcher=lambda c: m2.reveal_store.get(c.commit_hash),
        active_uids=[0, 1, 2],
        active_hotkeys={1: "hk-1", 2: "hk-2"},
        dry_run=True,
    )
    assert (2, "cooldown_active") in {(r["uid"], r["reason"]) for r in res3["rejections"]}

    # Epoch 4: hk-2 cooldown expired (blocked_through_epoch == 3 < 4) -> advances cleanly!
    c2_ep4, _ = m2.prepare_and_commit("rle_delta_codec", epoch=4, salt="s2d", commit_block=400)
    b4 = fetch_drand_beacon(offline=True, epoch_hint=4)
    res4 = v2.run_epoch(
        epoch=4,
        drand_beacon=b4,
        reveal_fetcher=lambda c: m2.reveal_store.get(c.commit_hash),
        active_uids=[0, 1, 2],
        active_hotkeys={1: "hk-1", 2: "hk-2"},
        dry_run=True,
    )
    assert any(a["uid"] == 2 and a["task_id"] == "rle_delta_codec" for a in res4["advances"])


def test_compact_commitment_wire_cap_and_dual_validator_consensus_idempotency(tmp_path: Path) -> None:
    import json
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

    # Sealed epoch idempotency: re-calling run_epoch(1) MUST return identical weights & advances
    # without deleting SQLite rows or wiping earned credit!
    res_a2 = v_a.run_epoch(
        epoch=1, drand_beacon=beacon, reveals=reveals, active_uids=[0, 1, 2, 3],
        active_hotkeys={0: "hk-val-A", 1: "hk-honest-1", 2: "hk-val-B", 3: "hk-honest-2"},
        dry_run=True,
    )
    assert res_a2["weights"] == res_a["weights"]
    assert len(res_a2["advances"]) == 2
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


def test_p0_future_post_deadline_drand_pin_and_bls_and_fail_closed() -> None:
    import pytest
    from cycletithe.subnet.chain import (
        MIN_POST_DEADLINE_LEAD_ROUNDS,
        drand_round_for_timestamp,
        drand_round_timestamp_s,
        epoch_for_block,
        epoch_schedule_window,
        verify_drand_beacon,
    )

    chain = CycleTitheChainClient(network="test", netuid=673, offline=False)
    # Test fractional-second deadline right before a Drand slot boundary: must STILL guarantee >= 30.0s lead!
    for deadline_ts in (1_765_000_000.0, 1_692_803_367.0 + 2.95):
        chain.block_timestamp_s = lambda blk, t=deadline_ts: t  # type: ignore[method-assign]
        pinned = chain.pin_drand_round_for_block(8_608_500)
        assert pinned >= drand_round_for_timestamp(deadline_ts) + MIN_POST_DEADLINE_LEAD_ROUNDS
        assert drand_round_timestamp_s(pinned) >= deadline_ts + 30.0

    # Fail closed if on-chain timestamp is unavailable (no local wall-clock estimate!)
    chain.block_timestamp_s = lambda blk: None  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="block_timestamp_unavailable"):
        chain.pin_drand_round_for_block(8_608_500)

    # Known-good live Finney Quicknet round 34734642 beacon MUST pass cryptographic BLS12-381 check
    import hashlib

    known_good_sig = "ac5f8b0026d3a121573e23b344c5710eea8de0384d437c03d19d74cfc15fbf192d0ba91f7f913a5159a8a1e4ec2533a6"
    known_good_rand = hashlib.sha256(bytes.fromhex(known_good_sig)).hexdigest()
    verified_good = verify_drand_beacon(
        {"round": 34_734_642, "signature": known_good_sig, "randomness": known_good_rand},
        expected_round=34_734_642,
        verify_bls=True,
    )
    assert verified_good["bls_verified"] is True

    # Negative BLS test with MATCHING sha256(tampered_sig) so execution MUST reach & fail inside BLS12-381 check!
    tampered_sig = "11" * 48
    tampered_rand = hashlib.sha256(bytes.fromhex(tampered_sig)).hexdigest()
    with pytest.raises(ValueError, match="drand_bls_signature_invalid|drand_bls_signature_mismatch"):
        verify_drand_beacon(
            {"round": 34_734_642, "signature": tampered_sig, "randomness": tampered_rand},
            expected_round=34_734_642,
            verify_bls=True,
        )

    # Wrong-round replay of a valid signature MUST also fail BLS12-381 check
    with pytest.raises(ValueError, match="drand_bls_signature_invalid|drand_bls_signature_mismatch"):
        verify_drand_beacon(
            {"round": 34_734_643, "signature": known_good_sig, "randomness": known_good_rand},
            expected_round=34_734_643,
            verify_bls=True,
        )

    # Deterministic schedule windows
    s1, d1 = epoch_schedule_window(1, genesis_block=8_596_581, tempo=360)
    assert s1 == 8_596_581 and d1 == 8_596_581 + 359
    assert epoch_for_block(d1, genesis_block=8_596_581, tempo=360) == 1
    assert epoch_for_block(d1 + 1, genesis_block=8_596_581, tempo=360) == 2


def test_p0_dry_run_isolation_restart_equivalence_and_bounty_conservation(tmp_path: Path) -> None:
    cache_dir = Path(__file__).resolve().parent.parent / ".cache_wasm"
    chain = CycleTitheChainClient(network="test", netuid=673, offline=True)
    m1 = CycleTitheMiner(uid=1, hotkey="hk-m1", chain=chain, strategy="honest_v1", cache_dir=cache_dir)
    m2 = CycleTitheMiner(uid=2, hotkey="hk-m2", chain=chain, strategy="honest_v2", cache_dir=cache_dir)

    c1, r1 = m1.prepare_and_commit("rle_delta_codec", epoch=1, salt="s1", commit_block=100, use_domain_hash=True)
    c2, r2 = m2.prepare_and_commit("rle_delta_codec", epoch=2, salt="s2", commit_block=200, use_domain_hash=True)
    reveals = {c1.commit_hash: r1, c2.commit_hash: r2}
    b1 = fetch_drand_beacon(offline=True, epoch_hint=1)
    b2 = fetch_drand_beacon(offline=True, epoch_hint=2)

    # Non-destructive dry_run (persist=False) leaves SQLite & in-memory state completely clean
    v_cont = CycleTitheValidator(chain=chain, db_path=tmp_path / "cont.db", cache_dir=cache_dir)
    dry_res = v_cont.run_epoch(
        epoch=1, drand_beacon=b1, reveals=reveals, active_uids=[0, 1, 2],
        active_hotkeys={1: "hk-m1", 2: "hk-m2"}, dry_run=True, persist=False,
    )
    assert len(dry_res["advances"]) == 1
    assert len(v_cont.history_advances) == 0

    # Continuous 2-epoch run vs restart-after-epoch-1 run must yield BIT-IDENTICAL weights & u16 wire vectors
    c_ep1 = v_cont.run_epoch(
        epoch=1, drand_beacon=b1, reveals=reveals, active_uids=[0, 1, 2],
        active_hotkeys={1: "hk-m1", 2: "hk-m2"}, dry_run=True, persist=True,
    )
    c_ep2 = v_cont.run_epoch(
        epoch=2, drand_beacon=b2, reveals=reveals, active_uids=[0, 1, 2],
        active_hotkeys={1: "hk-m1", 2: "hk-m2"}, dry_run=True, persist=True,
    )

    v_r1 = CycleTitheValidator(chain=chain, db_path=tmp_path / "restart.db", cache_dir=cache_dir)
    v_r1.run_epoch(
        epoch=1, drand_beacon=b1, reveals=reveals, active_uids=[0, 1, 2],
        active_hotkeys={1: "hk-m1", 2: "hk-m2"}, dry_run=True, persist=True,
    )
    v_r2 = CycleTitheValidator(chain=chain, db_path=tmp_path / "restart.db", cache_dir=cache_dir)
    r_ep2 = v_r2.run_epoch(
        epoch=2, drand_beacon=b2, reveals=reveals, active_uids=[0, 1, 2],
        active_hotkeys={1: "hk-m1", 2: "hk-m2"}, dry_run=True, persist=True,
    )
    assert r_ep2["weights"] == c_ep2["weights"]
    assert r_ep2["u16_weights"] == c_ep2["u16_weights"]
    # Locked bounty_weight persisted at award time (repricing task later does NOT mutate historical credit)
    assert v_r2.history_advances[0].bounty_weight == v_r2.tasks["rle_delta_codec"].bounty_weight

    # Re-running sealed epoch 2 returns identical stored receipt without wiping credit
    r_ep2_retry = v_r2.run_epoch(
        epoch=2, drand_beacon=b2, reveals=reveals, active_uids=[0, 1, 2],
        active_hotkeys={1: "hk-m1", 2: "hk-m2"}, dry_run=True, persist=True,
    )
    assert r_ep2_retry["weights"] == r_ep2["weights"]
    assert len(r_ep2_retry["advances"]) == len(r_ep2["advances"])


def test_p0_cross_epoch_ab_ping_pong_blocked_by_champion_archive(tmp_path: Path) -> None:
    from cycletithe.scoring import make_commit_hash

    cache_dir = Path(__file__).resolve().parent.parent / ".cache_wasm"
    chain = CycleTitheChainClient(network="test", netuid=673, offline=True)
    v = CycleTitheValidator(chain=chain, db_path=tmp_path / "ab.db", cache_dir=cache_dir)
    v.startup_check()
    tspec = v.tasks["rle_delta_codec"]
    k_a = tspec.miner_kernel_bytes("honest_v1")
    k_b = tspec.miner_kernel_bytes("honest_v2")

    # Epoch 1: miner commits k_a -> advances; Epoch 2: commits k_b -> advances
    # Epoch 3: re-commits k_a with fresh salt; Epoch 4: re-commits k_b with fresh salt
    # Champion archive keeps BOTH k_a and k_b re-metered on X_e, so Ep 3 & Ep 4 earn 0.0 extra delta!
    all_reveals: dict[str, RevealPayload] = {}
    for ep, kbytes in ((1, k_a), (2, k_b), (3, k_a), (4, k_b)):
        salt = f"fresh-salt-ep{ep}"
        ch = make_commit_hash(kbytes, "hk-ab", salt.encode("utf-8"), netuid=673, task_id="rle_delta_codec", epoch=ep)
        cp = CommitPayload(hotkey="hk-ab", uid=1, task_id="rle_delta_codec", commit_hash=ch, commit_block=100 * ep, epoch=ep)
        chain.post_commitment(None, cp)
        all_reveals[ch] = RevealPayload(
            hotkey="hk-ab", uid=1, task_id="rle_delta_codec", commit_hash=ch,
            salt=salt, kernel_rs=kbytes.decode("utf-8"), commit_block=100 * ep,
        )
        res = v.run_epoch(
            epoch=ep,
            drand_beacon=fetch_drand_beacon(offline=True, epoch_hint=ep),
            reveals=all_reveals,
            active_uids=[0, 1],
            active_hotkeys={1: "hk-ab"},
            dry_run=True,
            persist=True,
        )
        if ep in (3, 4):
            assert res["advances"] == [], f"Ping-pong farming leaked credit at epoch {ep}: {res['advances']}"


def test_p0_reveal_phase_gate_ssrf_and_rpc_fail_closed(tmp_path: Path) -> None:
    import pytest

    chain = CycleTitheChainClient(network="test", netuid=673, offline=True)
    chain._offline_block = 500
    m = CycleTitheMiner(uid=1, hotkey="hk-phase", chain=chain, strategy="honest_v1", cache_dir=tmp_path)
    c, _ = m.prepare_and_commit("rle_delta_codec", epoch=1, salt="phase-s", reveal_after_block=505)
    client = TestClient(m.build_http_app())
    # Before deadline block 505 -> 425 Too Early (preimage stays private during commit window)
    assert client.get(f"/reveal/{c.commit_hash}").status_code == 425
    # After deadline block 505 -> 200 OK
    chain._offline_block = 506
    assert client.get(f"/reveal/{c.commit_hash}").status_code == 200

    # SSRF guard blocks loopback, metadata, RFC1918 when allow_private_axons=False
    live_chain = CycleTitheChainClient(network="test", netuid=673, offline=False)
    v = CycleTitheValidator(
        chain=live_chain, db_path=tmp_path / "ssrf.db", cache_dir=tmp_path,
        allow_private_axons=False, require_pinned_contracts=False,
    )
    for bad in ("http://127.0.0.1:8091", "http://169.254.169.254:80", "http://10.0.0.1:8091", "http://localhost:8091"):
        assert v._resolve_reveal_url(bad, "ab" * 32) is None
    assert v._resolve_reveal_url("http://94.237.97.125:8091", "ab" * 32) == f"http://94.237.97.125:8091/reveal/{'ab' * 32}"

    # Live read_commitments fails closed on RPC error instead of silently returning []
    class _BrokenSub:
        def read(self, *args, **kwargs):
            raise ConnectionError("simulated_rpc_drop")

    live_chain._subtensor = _BrokenSub()
    with pytest.raises(RuntimeError, match="channel_commitment_rpc_error"):
        live_chain.read_commitments(hotkeys_to_uids={"hk-1": 1})


def test_p0_block_pinned_snapshot_reads_out_of_order_guard_and_manifest_digest(tmp_path: Path) -> None:
    """Block-pinned sub.at(deadline_block) routing, out-of-order epoch rejection, and validator-invariant manifest digest."""
    import pytest

    pinned_blocks: list[int] = []

    class _FakeSnap:
        def __init__(self, blk: int) -> None:
            self.blk = blk

        def read(self, name: str, **kwargs):
            pinned_blocks.append(self.blk)
            if name == "neurons":
                return [
                    type(
                        "_N",
                        (),
                        {
                            "uid": 1,
                            "hotkey": "hk-snap-1",
                            "coldkey": "ck-1",
                            "validator_permit": False,
                            "active": True,
                            "total_stake": "10",
                            "last_update": self.blk,
                            "raw": {"active": True, "axon_info": {"ip": 1592615293, "port": 8091}},
                        },
                    )()
                ]
            if name == "channel_commitment":
                ch = kwargs.get("channel")
                if ch == 0:
                    return {"block": self.blk - 2, "data": f"ct1|0|2|{'ab' * 32}"}
                return None
            return None

    class _FakeSubWithAt:
        block = 9_000_000

        def at(self, blk: int):
            return _FakeSnap(blk)

    live_chain = CycleTitheChainClient(network="test", netuid=673, offline=False)
    live_chain._subtensor = _FakeSubWithAt()
    meta = live_chain.read_metagraph(at_block=8_638_662)
    commits = live_chain.read_commitments(
        hotkeys_to_uids={"hk-snap-1": 1},
        axon_endpoints=meta["axon_endpoints"],
        at_block=8_638_662,
    )
    assert meta["observed_block"] == 8_638_662
    assert len(pinned_blocks) == 6  # 1 metagraph + 5 channels all pinned to 8638662
    assert set(pinned_blocks) == {8_638_662}
    assert len(commits) == 1 and commits[0].commit_block == 8_638_660

    # Validator-invariant epoch_manifest_digest across 2 distinct hotkeys + out-of-order epoch rejection
    chain = CycleTitheChainClient(network="test", netuid=673, offline=True)
    w1 = type("_W", (), {"hotkey": type("_H", (), {"ss58_address": "hk-val-A"})()})()
    w2 = type("_W", (), {"hotkey": type("_H", (), {"ss58_address": "hk-val-B"})()})()
    v1 = CycleTitheValidator(
        chain=chain,
        wallet=w1,
        db_path=tmp_path / "v1.db",
        cache_dir=tmp_path / "c1",
    )
    v2 = CycleTitheValidator(
        chain=chain,
        wallet=w2,
        db_path=tmp_path / "v2.db",
        cache_dir=tmp_path / "c2",
    )
    r1 = v1.run_epoch(epoch=2, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-1"}, dry_run=False)
    r2 = v2.run_epoch(epoch=2, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-1"}, dry_run=False)
    assert r1["audit_digest"] != r2["audit_digest"]
    assert r1["epoch_manifest_digest"] == r2["epoch_manifest_digest"]
    with pytest.raises(ValueError, match="out_of_order_epoch"):
        v1.run_epoch(epoch=1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-1"}, dry_run=False)


def test_p0_db_mode_isolation_malformed_record_skip_sdk_u16_and_paid_binaries(tmp_path: Path) -> None:
    """Verify offline/live DB isolation, malformed miner commit skip, bit-exact SDK u16 encoding, and permanent paid_binaries."""
    import pytest
    from bittensor.intents.weights import normalize as bt_normalize
    from cycletithe.scoring import canonical_simplex_weights, encode_u16_weights

    # 1. Offline DB MUST NOT be accepted by a live validator (nor by a different hotkey)
    off_chain = CycleTitheChainClient(network="test", netuid=673, offline=True)
    shared_db = tmp_path / "isolated.db"
    w_a = type("_W", (), {"hotkey": type("_H", (), {"ss58_address": "hk-val-A"})()})()
    w_b = type("_W", (), {"hotkey": type("_H", (), {"ss58_address": "hk-val-B"})()})()
    _ = CycleTitheValidator(chain=off_chain, wallet=w_a, db_path=shared_db, cache_dir=tmp_path / "c1")

    live_chain = CycleTitheChainClient(network="test", netuid=673, offline=False)
    with pytest.raises(RuntimeError, match="db_mode_mismatch"):
        CycleTitheValidator(chain=live_chain, wallet=w_a, db_path=shared_db, cache_dir=tmp_path / "c1")
    with pytest.raises(RuntimeError, match="db_hotkey_mismatch"):
        CycleTitheValidator(chain=off_chain, wallet=w_b, db_path=shared_db, cache_dir=tmp_path / "c1")

    # 2. Malformed miner commitment record is deterministically skipped without aborting valid peers
    class _MixedSub:
        def read(self, name: str, **kwargs):
            hk = kwargs.get("hotkey_ss58")
            ch = kwargs.get("channel")
            if name == "channel_commitment" and ch == 0:
                if hk == "hk-bad":
                    return {"block": 100, "data": f"ct1|0|2|{'zz' * 32}"}  # non-hex!
                if hk == "hk-good":
                    return {"block": 100, "data": f"ct1|0|2|{'ab' * 32}"}
            return None

    live_chain._subtensor = _MixedSub()
    commits = live_chain.read_commitments(hotkeys_to_uids={"hk-bad": 4, "hk-good": 1})
    assert len(commits) == 1 and commits[0].hotkey == "hk-good"

    # 3. encode_u16_weights matches bittensor==11.3.8 intents.weights.normalize bit-for-bit
    uids = [0, 1, 2, 3, 4]
    canon = canonical_simplex_weights({0: 0.367362, 1: 0.499123, 2: 0.0, 3: 0.133515, 4: 0.0}, uids)
    our_u, our_v = encode_u16_weights(canon, uids)
    bt_u, bt_v = bt_normalize(uids, [canon[u] for u in uids])
    assert (our_u, our_v) == (bt_u, bt_v)

    # 4. Permanent paid_binaries blocks re-earning credit even if binary was evicted from champion_archive
    cache_dir = Path(__file__).resolve().parent.parent / ".cache_wasm"
    c_off = CycleTitheChainClient(network="test", netuid=673, offline=True)
    m1 = CycleTitheMiner(uid=1, hotkey="hk-m1", chain=c_off, strategy="honest_v1", cache_dir=cache_dir)
    cm1, rv1 = m1.prepare_and_commit("rle_delta_codec", epoch=1, salt="s1", commit_block=100)
    b1 = fetch_drand_beacon(offline=True, epoch_hint=1)
    v_paid = CycleTitheValidator(chain=c_off, db_path=tmp_path / "paid.db", cache_dir=cache_dir)
    res1 = v_paid.run_epoch(
        epoch=1, drand_beacon=b1, reveals={cm1.commit_hash: rv1},
        active_uids=[0, 1], active_hotkeys={1: "hk-m1"}, dry_run=False,
    )
    assert len(res1["advances"]) == 1
    # Simulate archive eviction (empty archive, reset frontier) — paid_binaries MUST STILL block re-payment!
    v_paid.champion_archive["rle_delta_codec"].clear()
    cm2, rv2 = m1.prepare_and_commit("rle_delta_codec", epoch=2, salt="s2", commit_block=200)
    b2 = fetch_drand_beacon(offline=True, epoch_hint=2)
    res2 = v_paid.run_epoch(
        epoch=2, drand_beacon=b2, reveals={cm2.commit_hash: rv2},
        active_uids=[0, 1], active_hotkeys={1: "hk-m1"}, dry_run=False,
    )
    assert len(res2["advances"]) == 0
    assert any(r["reason"] == "previously_paid_binary" for r in res2["rejections"])


def test_p0_r3_finality_strict_window_legacy_db_guard_425_retry_and_stale_parent(tmp_path: Path, monkeypatch) -> None:
    """Verify legacy DB identity rejection, live flag invariants, strict finalized>deadline window,
    HTTP 425 non-penalty error, parent-epoch CAS, dual-DB sync reconciliation, and archive 425 gate.
    """
    import json
    import sqlite3
    import threading
    import time
    import socket
    import uvicorn
    import pytest
    from fastapi.testclient import TestClient

    from cycletithe.subnet.protocol import CommitPayload, RevealPayload, create_miner_http_app
    from cycletithe.subnet.validator import RevealPhaseEarlyError
    from scripts.sync_scheduled_epoch import _reconcile_target_epoch
    import web.app as web_app

    # 1. Populated legacy DB missing execution_mode / validator_hotkey MUST be rejected (no silent live adoption)
    legacy_db = tmp_path / "legacy_populated.db"
    with sqlite3.connect(legacy_db) as conn:
        conn.executescript(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);"
            "CREATE TABLE epochs (epoch INTEGER PRIMARY KEY);"
            "INSERT INTO meta VALUES ('network', 'test'), ('netuid', '673');"
            "INSERT INTO epochs VALUES (1);"
        )
    live_chain = CycleTitheChainClient(network="test", netuid=673, offline=False)
    w_a = type("_W", (), {"hotkey": type("_H", (), {"ss58_address": "hk-val-A"})()})()
    with pytest.raises(RuntimeError, match="db_missing_identity_metadata"):
        CycleTitheValidator(chain=live_chain, wallet=w_a, db_path=legacy_db, cache_dir=tmp_path / "c1")

    # 2. Live inconsistent flag combinations (broadcast without seal; dry_run with persist) MUST fail
    v_live = CycleTitheValidator(chain=live_chain, wallet=w_a, db_path=tmp_path / "live_flags.db", cache_dir=tmp_path / "c1", require_pinned_contracts=False)
    v_live.ref_wasm = {tid: b"" for tid in v_live.tasks}
    with pytest.raises(ValueError, match="live_broadcast_requires_persistence"):
        v_live.run_epoch(epoch=1, commit_start_block=100, commit_deadline_block=110, dry_run=False, persist=False)
    with pytest.raises(ValueError, match="live_dry_run_cannot_persist"):
        v_live.run_epoch(epoch=1, commit_start_block=100, commit_deadline_block=110, dry_run=True, persist=True)

    # 3. Live run_epoch enforces BOTH commit_start_block & strict finalized_block() > deadline_block
    with pytest.raises(RuntimeError, match="live_epoch_requires_commit_start_and_deadline_block"):
        v_live.run_epoch(epoch=1, commit_deadline_block=110, dry_run=True)
    live_chain.finalized_block = lambda: 110  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="deadline_not_strictly_finalized"):
        v_live.run_epoch(epoch=1, commit_start_block=100, commit_deadline_block=110, dry_run=True)

    # 4. Live miner commit without reveal_after_block MUST fail
    live_miner = CycleTitheMiner(uid=1, hotkey="hk-m1", chain=live_chain, strategy="honest_v1", cache_dir=tmp_path / "c1")
    with pytest.raises(ValueError, match="live_commit_requires_reveal_after_block"):
        live_miner.prepare_and_commit("rle_delta_codec", epoch=1)

    # 5. HTTP 425 from miner fixed at finalized == deadline raises RevealPhaseEarlyError (NEVER cooldown penalty!)
    ch = "ab" * 32
    rev = RevealPayload(
        hotkey="hk-m1",
        uid=1,
        task_id="rle_delta_codec",
        commit_hash=ch,
        salt="s1",
        kernel_rs="pub fn solve(_i: &[u8], _o: &mut Vec<u8>) {}",
        commit_block=100,
        reveal_after_block=110,
    )
    app_425 = create_miner_http_app({ch: rev}, hotkey="hk-m1", get_current_block=lambda: 110)
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    srv = uvicorn.Server(uvicorn.Config(app_425, host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    for _ in range(30):
        if srv.started:
            break
        time.sleep(0.05)
    try:
        v_off = CycleTitheValidator(chain=CycleTitheChainClient(network="test", netuid=673, offline=True), db_path=tmp_path / "f425.db", cache_dir=tmp_path / "c1", allow_private_axons=True)
        cp = CommitPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch, commit_block=100, epoch=1, endpoint_url=f"http://127.0.0.1:{port}")
        with pytest.raises(RevealPhaseEarlyError, match="reveal_phase_early_425"):
            v_off._fetch_reveal_http(cp, axon_endpoints={"hk-m1": f"http://127.0.0.1:{port}"}, retries=1, timeout_s=2.0)
    finally:
        srv.should_exit = True
        t.join(timeout=2.0)

    # 6. Stale-parent CAS: two validator instances sharing one DB cannot silently overwrite/skip predecessor epoch
    c_cas = CycleTitheChainClient(network="test", netuid=673, offline=True)
    cas_db = tmp_path / "cas.db"
    v_writer1 = CycleTitheValidator(chain=c_cas, db_path=cas_db, cache_dir=Path(__file__).resolve().parent.parent / ".cache_wasm")
    v_writer2 = CycleTitheValidator(chain=c_cas, db_path=cas_db, cache_dir=Path(__file__).resolve().parent.parent / ".cache_wasm")
    v_writer1.run_epoch(epoch=1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-1"}, dry_run=False)
    with pytest.raises(RuntimeError, match="stale_parent_epoch"):
        v_writer2.run_epoch(epoch=2, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-1"}, dry_run=False)

    # 7. Dual-DB sync reconciliation recovers sealed window and refuses manifest disagreement
    db_o = tmp_path / "sync_o.db"
    db_v = tmp_path / "sync_v.db"
    sealed_rj = json.dumps({"commit_start_block": 8638755, "deadline_block": 8638769, "epoch_manifest_digest": "aaa"})
    for dbp, ep_val, st_val, rj in ((db_o, 4, "submitted", sealed_rj), (db_v, 4, "failed", sealed_rj)):
        with sqlite3.connect(dbp) as conn:
            conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)")
            conn.execute("INSERT INTO meta VALUES ('legacy_manifest_cutoff_epoch', '4')")
            conn.execute("CREATE TABLE epochs (epoch INTEGER PRIMARY KEY, submission_status TEXT, receipt_json TEXT)")
            conn.execute("INSERT INTO epochs VALUES (?, ?, ?)", (ep_val, st_val, rj))
    assert _reconcile_target_epoch(db_o, db_v) == (4, True, (8638755, 8638769))

    # 8. Public web archive /api/reveal fails closed (425) on missing/null release metadata or locked height
    arch_file = tmp_path / "reveals_locked.json"
    arch_file.write_text(json.dumps({ch: rev.model_dump()}), encoding="utf-8")
    monkeypatch.setattr(web_app, "LIVE_REVEALS_PATH", arch_file)
    tc = TestClient(web_app.app)
    assert tc.get(f"/api/reveal/{ch}").status_code == 425
    no_rel = rev.model_dump()
    no_rel["reveal_after_block"] = None
    arch_file.write_text(json.dumps({ch: no_rel}), encoding="utf-8")
    assert tc.get(f"/api/reveal/{ch}").status_code == 425
    unlocked = rev.model_dump()
    unlocked["published_after_finalized_block"] = 111
    arch_file.write_text(json.dumps({ch: unlocked}), encoding="utf-8")
    assert tc.get(f"/api/reveal/{ch}").status_code == 200


def test_p1_r4_425_grace_vs_nonhalting_running_loop_timeout_legacy_state_and_worker_policy(tmp_path: Path, monkeypatch) -> None:
    """Verify bounded 425 grace vs persistent-425 non-halting epoch settlement, 425->timeout status
    preservation, hard timeout inside a running event loop, legacy cooldown-only DB rejection,
    missing historical snapshot API rejection, and live isolated-worker startup policy.
    """
    import asyncio
    import http.server
    import json
    import socket
    import sqlite3
    import threading
    import time
    import pytest
    import uvicorn

    from cycletithe.subnet.protocol import CommitPayload, RevealPayload, create_miner_http_app
    from cycletithe.subnet.validator import RevealPhaseEarlyError

    # 1. Populated legacy DB with ONLY a cooldowns row (0 epochs) MUST be rejected before adoption
    cd_legacy = tmp_path / "legacy_cd_only.db"
    with sqlite3.connect(cd_legacy) as conn:
        conn.executescript(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);"
            "CREATE TABLE cooldowns (task_id TEXT, uid INTEGER, remaining INTEGER, PRIMARY KEY (task_id, uid));"
            "INSERT INTO meta VALUES ('network', 'test'), ('netuid', '673');"
            "INSERT INTO cooldowns VALUES ('rle_delta_codec', 1, 2);"
        )
    live_chain = CycleTitheChainClient(network="test", netuid=673, offline=False)
    w_a = type("_W", (), {"hotkey": type("_H", (), {"ss58_address": "hk-val-A"})()})()
    with pytest.raises(RuntimeError, match="db_missing_identity_metadata"):
        CycleTitheValidator(chain=live_chain, wallet=w_a, db_path=cd_legacy, cache_dir=tmp_path / "c1")

    # 2. Live startup without CYCLETITHE_BUILD_WRAPPER and without allow_host_compile MUST fail closed
    monkeypatch.delenv("CYCLETITHE_BUILD_WRAPPER", raising=False)
    monkeypatch.delenv("CYCLETITHE_ALLOW_HOST_COMPILE", raising=False)
    v_strict = CycleTitheValidator(
        chain=live_chain, wallet=w_a, db_path=tmp_path / "strict_worker.db", cache_dir=tmp_path / "c1"
    )
    with pytest.raises(RuntimeError, match="live_compile_requires_isolated_worker"):
        v_strict.startup_check()

    # 3. Live read_metagraph(at_block=...) fails closed if Subtensor lacks .at()
    live_chain._subtensor = type("_NoAtSub", (), {"block": 100})()
    with pytest.raises(RuntimeError, match="subtensor_missing_historical_snapshot_api"):
        live_chain.read_metagraph(at_block=99)

    # 4. 425 followed by stalled retry preserves "early_425" AND hard timeout works from a running event loop!
    calls = {"n": 0}

    class _Flaky425Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            calls["n"] += 1
            if calls["n"] == 1:
                self.send_response(425)
                self.end_headers()
                self.wfile.write(b'{"detail":"early"}')
            else:
                # Stall headers past timeout budget
                time.sleep(3.0)

        def log_message(self, fmt, *args):
            return

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Flaky425Handler)
    flaky_port = httpd.server_address[1]
    t_http = threading.Thread(target=httpd.serve_forever, daemon=True)
    t_http.start()
    try:
        v_off = CycleTitheValidator(
            chain=CycleTitheChainClient(network="test", netuid=673, offline=True),
            db_path=tmp_path / "loop_to.db",
            cache_dir=tmp_path / "c1",
            allow_private_axons=True,
        )
        cp_flaky = CommitPayload(
            hotkey="hk-flaky",
            uid=2,
            task_id="rle_delta_codec",
            commit_hash="cd" * 32,
            commit_block=100,
            epoch=1,
            endpoint_url=f"http://127.0.0.1:{flaky_port}",
        )

        async def _call_inside_running_loop():
            t0 = time.monotonic()
            res = v_off._fetch_reveal_http_status(
                cp_flaky, axon_endpoints={"hk-flaky": f"http://127.0.0.1:{flaky_port}"}, retries=2, timeout_s=0.35
            )
            return res, time.monotonic() - t0

        (payload_out, status_out), elapsed = asyncio.run(_call_inside_running_loop())
        assert calls["n"] == 2  # Confirms stalled second request fired and was cancelled by hard deadline
        assert payload_out is None
        assert status_out == "early_425"
        assert elapsed < 1.8  # Hard deadline must not wait for 3.0s stalled handler!
    finally:
        httpd.shutdown()
        httpd.server_close()

    # 5. Persistent 425 past grace does NOT halt epoch; unrelated honest commit settles normally!
    #    Also test miner HTTP route fails closed (425) when reveal_after_block is None under require_phase_gate=True.
    from fastapi.testclient import TestClient

    ungated_rev = RevealPayload(
        hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash="ef" * 32,
        salt="s", kernel_rs="pub fn solve(_i: &[u8], _o: &mut Vec<u8>) {}", commit_block=100, reveal_after_block=None,
    )
    tc_miner = TestClient(create_miner_http_app({"ef" * 32: ungated_rev}, hotkey="hk-m1", get_current_block=lambda: 999, require_phase_gate=True))
    assert tc_miner.get(f"/reveal/{'ef' * 32}").status_code == 425

    cache_dir = Path(__file__).resolve().parent.parent / ".cache_wasm"
    c_off = CycleTitheChainClient(network="test", netuid=673, offline=True)
    c_off._offline_block = 100
    m_good = CycleTitheMiner(uid=1, hotkey="hk-good", chain=c_off, strategy="honest_v1", cache_dir=cache_dir)
    m_bad425 = CycleTitheMiner(uid=2, hotkey="hk-bad425", chain=c_off, strategy="honest_v2", cache_dir=cache_dir)
    cm_good, rv_good = m_good.prepare_and_commit("rle_delta_codec", epoch=1, salt="sg", commit_block=100, reveal_after_block=110)
    cm_bad, rv_bad = m_bad425.prepare_and_commit("rle_delta_codec", epoch=1, salt="sb", commit_block=101, reveal_after_block=999999)

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    p_bad = sock.getsockname()[1]
    sock.close()
    app_bad = create_miner_http_app({cm_bad.commit_hash: rv_bad}, hotkey="hk-bad425", get_current_block=lambda: 115)
    srv_bad = uvicorn.Server(uvicorn.Config(app_bad, host="127.0.0.1", port=p_bad, log_level="error"))
    t_bad = threading.Thread(target=srv_bad.run, daemon=True)
    t_bad.start()
    for _ in range(30):
        if srv_bad.started:
            break
        time.sleep(0.05)
    try:
        v_settle = CycleTitheValidator(chain=c_off, db_path=tmp_path / "settle425.db", cache_dir=cache_dir, allow_private_axons=True)
        # Inside grace (finalized = 112 <= deadline 110 + 2): MUST raise RevealPhaseEarlyError without sealing
        c_off._offline_block = 112
        with pytest.raises(RevealPhaseEarlyError):
            v_settle.run_epoch(
                epoch=1,
                reveals={cm_good.commit_hash: rv_good},
                active_uids=[0, 1, 2],
                active_hotkeys={1: "hk-good", 2: "hk-bad425"},
                axon_endpoints={"hk-bad425": f"http://127.0.0.1:{p_bad}"},
                commit_start_block=95,
                commit_deadline_block=110,
                dry_run=False,
            )
        assert v_settle._max_sealed_epoch() == 0

        # Past grace (finalized = 115 > deadline 110 + 2): bad miner sealed as missing_reveal; good miner settles!
        c_off._offline_block = 115
        res_settled = v_settle.run_epoch(
            epoch=1,
            reveals={cm_good.commit_hash: rv_good},
            active_uids=[0, 1, 2],
            active_hotkeys={1: "hk-good", 2: "hk-bad425"},
            axon_endpoints={"hk-bad425": f"http://127.0.0.1:{p_bad}"},
            commit_start_block=95,
            commit_deadline_block=110,
            dry_run=False,
        )
        assert len(res_settled["advances"]) == 1 and res_settled["advances"][0]["uid"] == 1
        assert any(r["uid"] == 2 and r["reason"] == "missing_reveal" for r in res_settled["rejections"])

        # 6. Continuous vs restarted validator MUST produce bit-identical digest, u16, paid_binaries (excluding unwon
        #    reference fallback), rejections, and cooldowns across cooldown expiry (Ep 1 -> Ep 4)!
        v_cont_db = tmp_path / "cd_cont.db"
        v_rest_db = tmp_path / "cd_rest.db"
        v_cont_db.write_bytes((tmp_path / "settle425.db").read_bytes())
        v_rest_db.write_bytes((tmp_path / "settle425.db").read_bytes())
        v_a = CycleTitheValidator(chain=c_off, db_path=v_cont_db, cache_dir=cache_dir)
        for ep_step in (2, 3, 4):
            res_a = v_a.run_epoch(epoch=ep_step, active_uids=[0, 1, 2], active_hotkeys={1: "hk-good", 2: "hk-bad425"}, dry_run=False)
            v_b = CycleTitheValidator(chain=c_off, db_path=v_rest_db, cache_dir=cache_dir)
            assert v_b.paid_binaries["int8_quant_dot"] == set()  # Unwon ref fallback MUST NOT be marked paid!
            res_b = v_b.run_epoch(epoch=ep_step, active_uids=[0, 1, 2], active_hotkeys={1: "hk-good", 2: "hk-bad425"}, dry_run=False)
            assert res_a["u16_weights"] == res_b["u16_weights"]
            assert res_a["epoch_manifest_digest"] == res_b["epoch_manifest_digest"]
            assert res_a["rejections"] == res_b["rejections"]
            assert v_a.paid_binaries == v_b.paid_binaries
            assert v_a.hotkey_cooldowns == v_b.hotkey_cooldowns

        # 6b. expected_manifest_digest mismatch MUST abort before sealing/broadcasting AND reject absent sealed digest!
        before_logs = len(c_off._offline_weights_log)
        with pytest.raises(ValueError, match="expected_manifest_digest_mismatch"):
            v_a.run_epoch(
                epoch=5,
                active_uids=[0, 1, 2],
                active_hotkeys={1: "hk-good", 2: "hk-bad425"},
                expected_manifest_digest="00" * 32,
                dry_run=False,
            )
        assert v_a._max_sealed_epoch() == 4
        assert len(c_off._offline_weights_log) == before_logs

        # Absent/empty sealed digest MUST fail closed when expected_manifest_digest is supplied on recovery
        nodig_db = tmp_path / "no_digest_seal.db"
        nodig_db.write_bytes(v_cont_db.read_bytes())
        with sqlite3.connect(nodig_db) as conn:
            rj_ep4 = json.loads(conn.execute("SELECT receipt_json FROM epochs WHERE epoch = 4").fetchone()[0])
            rj_ep4["epoch_manifest_digest"] = ""
            conn.execute("UPDATE epochs SET receipt_json = ?, submission_status = 'failed' WHERE epoch = 4", (json.dumps(rj_ep4),))
        v_nodig = CycleTitheValidator(chain=c_off, db_path=nodig_db, cache_dir=cache_dir)
        with pytest.raises(ValueError, match="expected_manifest_digest_mismatch:sealed=<missing>"):
            v_nodig.run_epoch(
                epoch=4,
                active_uids=[0, 1, 2],
                active_hotkeys={1: "hk-good", 2: "hk-bad425"},
                expected_manifest_digest="ff" * 32,
                dry_run=False,
            )

        # Legacy non-reference winner present ONLY in `champions` is promoted on startup_check without marking ref paid
        leg_win_db = tmp_path / "legacy_winner_only.db"
        leg_win_db.write_bytes(v_cont_db.read_bytes())
        with sqlite3.connect(leg_win_db) as conn:
            conn.execute("DELETE FROM champion_archive WHERE task_id = 'rle_delta_codec'")
            conn.execute("DELETE FROM paid_binaries WHERE task_id = 'rle_delta_codec'")
        v_leg_win = CycleTitheValidator(chain=c_off, db_path=leg_win_db, cache_dir=cache_dir)
        v_leg_win.startup_check()
        assert len(v_leg_win.champion_archive["rle_delta_codec"]) == 1
        assert len(v_leg_win.paid_binaries["rle_delta_codec"]) == 1
        assert v_leg_win.paid_binaries["int8_quant_dot"] == set()

        # Live _persist_epoch_atomic rejects sealing successor epoch when parent submission_status != 'submitted'
        unsub_db = tmp_path / "unsubmitted_parent.db"
        v_unsub = CycleTitheValidator(
            chain=live_chain, wallet=w_a, db_path=unsub_db, cache_dir=cache_dir,
            require_pinned_contracts=False, allow_host_compile=True,
        )
        with sqlite3.connect(unsub_db) as conn:
            conn.execute(
                "INSERT INTO epochs (epoch, drand_round, drand_sig, audit_digest, w_burn, receipt_json, created_at, deadline_block, submission_status, submit_result_json, u16_weights_json) "
                "VALUES (1, 1, 'aa', 'bb', 1.0, '{}', 0.0, 100, 'failed', '{}', '{}')"
            )
        with pytest.raises(RuntimeError, match="parent_epoch_not_submitted"):
            v_unsub._persist_epoch_atomic(
                summary={"epoch": 2, "drand": {"round": 2, "signature": "aa"}, "audit_digest": "cc", "w_burn": 1.0, "evaluations": [], "weights": {"0": 1.0}, "u16_weights": {"uids": [0], "values": [65535]}},
                epoch_advances=[], hotkey_cooldowns={}, champion_wasm={}, champion_archive={}, paid_binaries={},
                terminal_seen={}, active_hotkeys={}, expected_parent_epoch=1,
            )

        # Ambiguous live `pending` seal fails closed on retry (never blindly rebroadcasts or marks submitted)
        pend_db = tmp_path / "ambig_pending.db"
        v_pend = CycleTitheValidator(
            chain=live_chain, wallet=w_a, db_path=pend_db, cache_dir=cache_dir,
            require_pinned_contracts=False, allow_host_compile=True,
        )
        v_pend.ref_wasm = dict(v_a.ref_wasm)
        with sqlite3.connect(pend_db) as conn:
            conn.execute(
                "INSERT INTO epochs (epoch, drand_round, drand_sig, audit_digest, w_burn, receipt_json, created_at, deadline_block, submission_status, submit_result_json, u16_weights_json) "
                "VALUES (1, 1, 'aa', 'bb', 1.0, ?, 0.0, 100, 'pending', '{}', '{}')",
                (json.dumps({"epoch": 1, "commit_start_block": 90, "deadline_block": 100, "epoch_manifest_digest": "aa" * 32, "weights": {"0": 1.0}}),),
            )
        with pytest.raises(RuntimeError, match="ambiguous_pending_submission_blocked"):
            v_pend.run_epoch(epoch=1, commit_start_block=90, commit_deadline_block=100, dry_run=False)

        # Tampered manifest_body weights under retry lock MUST be rejected by canonical rehash!
        tamp_db = tmp_path / "tampered_manifest.db"
        tamp_db.write_bytes(v_cont_db.read_bytes())
        with sqlite3.connect(tamp_db) as conn:
            rj4 = json.loads(conn.execute("SELECT receipt_json FROM epochs WHERE epoch = 4").fetchone()[0])
            rj4["manifest_body"]["weights"]["0"] = 0.999999
            conn.execute("UPDATE epochs SET receipt_json = ?, submission_status = 'failed' WHERE epoch = 4", (json.dumps(rj4),))
        v_tamp = CycleTitheValidator(chain=c_off, db_path=tamp_db, cache_dir=cache_dir)
        with pytest.raises(ValueError, match="sealed_manifest_integrity_mismatch"):
            v_tamp.run_epoch(epoch=4, active_uids=[0, 1, 2], active_hotkeys={1: "hk-good", 2: "hk-bad425"}, dry_run=False)

        # SandboxInfraError (worker/cleanup outage) MUST NOT seal epoch or penalize miner with cooldown!
        from cycletithe.sandbox import SandboxInfraError
        import cycletithe.subnet.validator as val_mod_infra

        c_infra = CycleTitheChainClient(network="test", netuid=673, offline=True)
        m_inf = CycleTitheMiner(uid=1, hotkey="hk-inf", chain=c_infra, strategy="honest_v1", cache_dir=cache_dir)
        cm_inf, rv_inf = m_inf.prepare_and_commit("rle_delta_codec", epoch=1, salt="si", commit_block=100, reveal_after_block=110)
        v_inf = CycleTitheValidator(chain=c_infra, db_path=tmp_path / "infra_outage.db", cache_dir=cache_dir)
        v_inf.startup_check()
        with monkeypatch.context() as mp_infra:
            mp_infra.setattr(val_mod_infra, "compile_kernel_to_wasm", lambda *a, **kw: (_ for _ in ()).throw(SandboxInfraError("cargo_timeout:cleanup_failed:7")))
            with pytest.raises(SandboxInfraError, match="cleanup_failed:7"):
                v_inf.run_epoch(
                    epoch=1, reveals={cm_inf.commit_hash: rv_inf},
                    active_uids=[0, 1], active_hotkeys={1: "hk-inf"}, dry_run=False,
                )
        assert v_inf._max_sealed_epoch() == 0
        assert v_inf.hotkey_cooldowns["rle_delta_codec"] == {}

        # 6c. Host-demo allow_host_compile MUST skip untrusted submitter BEFORE reveal fetch/compile
        #     WITHOUT halting eligible allowlisted miners in the same epoch!
        from cycletithe.scoring import make_commit_hash

        live_host = CycleTitheChainClient(network="test", netuid=673, offline=False)
        live_host.finalized_block = lambda: 120  # type: ignore[method-assign]
        live_host.block_hash = lambda blk: "0x" + "aa" * 32  # type: ignore[method-assign]
        live_host.block_timestamp_s = lambda blk: 1_765_000_000.0  # type: ignore[method-assign]
        c_untrusted_hash = make_commit_hash(
            b"pub fn solve(_i: &[u8], _o: &mut Vec<u8>) {}", "hk-stranger", b"s1",
            netuid=673, task_id="rle_delta_codec", epoch=1,
        )
        c_untrusted = CommitPayload(
            hotkey="hk-stranger", uid=9, task_id="rle_delta_codec",
            commit_hash=c_untrusted_hash, commit_block=105, epoch=1,
        )
        hon_src_6c = (Path(__file__).resolve().parent.parent / "tasks" / "rle_delta_codec" / "miners" / "honest_v1.rs").read_text(encoding="utf-8")
        c_trusted_hash = make_commit_hash(
            hon_src_6c.encode("utf-8"), "hk-only-trusted", b"s2",
            netuid=673, task_id="rle_delta_codec", epoch=1,
        )
        c_trusted = CommitPayload(
            hotkey="hk-only-trusted", uid=1, task_id="rle_delta_codec",
            commit_hash=c_trusted_hash, commit_block=106, epoch=1,
        )
        r_trusted = RevealPayload(
            hotkey="hk-only-trusted", uid=1, task_id="rle_delta_codec",
            commit_hash=c_trusted_hash, salt="s2", kernel_rs=hon_src_6c,
            commit_block=106, reveal_after_block=110,
        )
        live_host.read_commitments = lambda hotkeys_to_uids=None, axon_endpoints=None, *, at_block=None: [c_untrusted, c_trusted]  # type: ignore[method-assign]
        v_host_guard = CycleTitheValidator(
            chain=live_host,
            wallet=w_a,
            db_path=tmp_path / "host_guard.db",
            cache_dir=cache_dir,
            require_pinned_contracts=False,
            allow_host_compile=True,
            trusted_compile_hotkeys={"hk-only-trusted"},
        )
        v_host_guard.ref_wasm = dict(v_a.ref_wasm)
        exp_rnd = live_host.pin_drand_round_for_block(110)
        import cycletithe.subnet.validator as val_mod
        monkeypatch.setattr(val_mod, "verify_drand_beacon", lambda b, **kw: {"round": exp_rnd, "signature": "11" * 48, "randomness": "22" * 32, "bls_verified": True})
        fetched_for: list[str] = []

        def _spy_fetch(cm: CommitPayload) -> RevealPayload | None:
            fetched_for.append(cm.hotkey)
            return r_trusted if cm.commit_hash == c_trusted_hash else None

        res_host = v_host_guard.run_epoch(
            epoch=1,
            drand_beacon={"round": exp_rnd, "signature": "11" * 48, "randomness": "22" * 32},
            reveal_fetcher=_spy_fetch,
            active_uids=[0, 1, 9],
            active_hotkeys={0: "hk-0", 1: "hk-only-trusted", 9: "hk-stranger"},
            commit_start_block=100,
            commit_deadline_block=110,
            dry_run=True,
        )
        # Untrusted hotkey MUST be skipped BEFORE reveal fetch; eligible trusted UID 1 MUST advance!
        assert fetched_for == ["hk-only-trusted"]
        assert any(r["hotkey"] == "hk-stranger" and r["reason"] == "untrusted_host_compile_hotkey" for r in res_host["rejections"])
        assert len(res_host["advances"]) == 1 and res_host["advances"][0]["uid"] == 1

        # 7. sync_scheduled_epoch rejects non-contiguous epoch gaps missing from BOTH DBs
        from scripts.sync_scheduled_epoch import _reconcile_target_epoch

        gap_o = tmp_path / "gap_o.db"
        gap_v = tmp_path / "gap_v.db"
        for gp in (gap_o, gap_v):
            with sqlite3.connect(gp) as conn:
                conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)")
                conn.execute("INSERT INTO meta VALUES ('legacy_manifest_cutoff_epoch', '3')")
                conn.execute("CREATE TABLE epochs (epoch INTEGER PRIMARY KEY, submission_status TEXT, receipt_json TEXT)")
                conn.execute("INSERT INTO epochs VALUES (1, 'submitted', '{}')")
                conn.execute("INSERT INTO epochs VALUES (3, 'submitted', '{}')")
        with pytest.raises(RuntimeError, match="noncontiguous_epoch_history"):
            _reconcile_target_epoch(gap_o, gap_v)
    finally:
        srv_bad.should_exit = True
        t_bad.join(timeout=2.0)


def test_r10_peer_gate_stable_outcome_retry_crash_worker_exit_and_continuity(tmp_path: Path, monkeypatch) -> None:
    """Verify Round-10 P1 closures:
    1. Runner pre-broadcast peer verification rehashes BOTH peers' bodies & windows BEFORE either
       client broadcasts (zero submit_weights calls across BOTH clients when peer 2 fails integrity),
       and commits the exact prepared transitions without re-fetching from miners.
    2. Consensus `terminal_seen` & SQLite `seen_commits` hash fixed deterministic outcome codes
       (never Cargo stderr or temp build paths): two cold-cache validators evaluating the same
       non-compiling kernel produce bit-identical `epoch_manifest_digest`.
    3. Retry from `failed` commits durable `failed -> pending` under the submit lock BEFORE RPC,
       leaving `pending` on mid-RPC crash (blocking double broadcast) and returning `failed` only
       on confirmed `success=False`.
    4. Real wrapper exit-125 through `compile_kernel_to_wasm` + validator adjudication raises
       `SandboxInfraError` without sealing or applying any cooldown penalty.
    5. Live epoch continuity enforces `epoch == cur_max + 1` for nonempty ledgers while allowing
       bootstrap on empty ledgers (and rejecting `epoch < 1`).
    """
    import json
    import sqlite3
    import sys
    import pytest

    from cycletithe.sandbox import SandboxInfraError
    from cycletithe.scoring import make_commit_hash
    from cycletithe.subnet.protocol import CommitPayload, RevealPayload
    import cycletithe.subnet.validator as val_mod
    from scripts.run_live_testnet_round import execute_dual_validator_consensus_round

    cache_dir = Path(__file__).resolve().parent.parent / ".cache_wasm"
    w_o = type("_WO", (), {"hotkey": type("_H", (), {"ss58_address": "hk-val-owner"})()})()
    w_v = type("_WV", (), {"hotkey": type("_H", (), {"ss58_address": "hk-val-peer"})()})()

    def _make_live_chain(submit_fn, commits_list=None):
        ch = CycleTitheChainClient(network="test", netuid=673, offline=False)
        ch.finalized_block = lambda: 120  # type: ignore[method-assign]
        ch.block_hash = lambda blk: "0x" + "ab" * 32  # type: ignore[method-assign]
        ch.block_timestamp_s = lambda blk: 1_765_000_000.0  # type: ignore[method-assign]
        ch.read_commitments = lambda hotkeys_to_uids=None, axon_endpoints=None, *, at_block=None: list(commits_list or [])  # type: ignore[method-assign]
        ch.submit_weights = submit_fn  # type: ignore[method-assign]
        return ch

    # Shared deterministic reference WASM map so test runs fast without recompiling all 5 refs repeatedly
    c_seed = CycleTitheChainClient(network="test", netuid=673, offline=True)
    v_seed = CycleTitheValidator(chain=c_seed, db_path=tmp_path / "seed.db", cache_dir=cache_dir)
    v_seed.startup_check()
    ref_wasm_map = dict(v_seed.ref_wasm)

    exp_rnd = _make_live_chain(lambda *a, **k: {"success": True}).pin_drand_round_for_block(110)
    fake_beacon = {"round": exp_rnd, "signature": "33" * 48, "randomness": "44" * 32, "bls_verified": True}
    monkeypatch.setattr(val_mod, "verify_drand_beacon", lambda b, **kw: dict(fake_beacon))

    # --- 1a. Runner pre-broadcast peer integrity: ONLY peer 2's sealed manifest_body is tampered ->
    #         ZERO live submit_weights calls across BOTH clients! ---
    calls_owner: list[Any] = []
    calls_val1: list[Any] = []
    c_o = _make_live_chain(lambda *a, **k: (calls_owner.append(a), {"success": False, "error": "init_fail"})[1])
    c_v = _make_live_chain(lambda *a, **k: (calls_val1.append(a), {"success": False, "error": "init_fail"})[1])
    db_o = tmp_path / "peer_owner.db"
    db_v = tmp_path / "peer_val1.db"
    v_o = CycleTitheValidator(chain=c_o, wallet=w_o, db_path=db_o, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_v = CycleTitheValidator(chain=c_v, wallet=w_v, db_path=db_v, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_o.ref_wasm = dict(ref_wasm_map)
    v_v.ref_wasm = dict(ref_wasm_map)

    # First create genuine failed seals for epoch 1 on both validators
    v_o.run_epoch(epoch=1, drand_beacon=fake_beacon, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd, dry_run=False)
    v_v.run_epoch(epoch=1, drand_beacon=fake_beacon, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd, dry_run=False)
    calls_owner.clear()
    calls_val1.clear()

    # Reload validators cleanly, then tamper ONLY peer 2's stored manifest_body weights on disk:
    # 1) runner gate MUST fail BEFORE either validator broadcasts;
    # 2) restarting a fresh validator on the tampered DB MUST ALSO fail closed during `_hydrate_from_db()`!
    v_o2 = CycleTitheValidator(chain=c_o, wallet=w_o, db_path=db_o, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_v2 = CycleTitheValidator(chain=c_v, wallet=w_v, db_path=db_v, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_o2.ref_wasm = dict(ref_wasm_map)
    v_v2.ref_wasm = dict(ref_wasm_map)
    with sqlite3.connect(db_v) as conn:
        rj = json.loads(conn.execute("SELECT receipt_json FROM epochs WHERE epoch = 1").fetchone()[0])
        rj["manifest_body"]["weights"]["0"] = 0.5
        conn.execute("UPDATE epochs SET receipt_json = ? WHERE epoch = 1", (json.dumps(rj),))
    with pytest.raises(ValueError, match="sealed_manifest_integrity_mismatch"):
        execute_dual_validator_consensus_round(
            v_o2, v_v2, epoch=1, commit_start_block=100, deadline_block=110, pinned_round=exp_rnd,
            drand_beacon=fake_beacon, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"},
        )
    assert calls_owner == [] and calls_val1 == []
    with pytest.raises(ValueError, match="hydrated_manifest_integrity_mismatch"):
        CycleTitheValidator(chain=c_v, wallet=w_v, db_path=db_v, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)

    # --- 1b. Prepared transitions submit WITHOUT re-fetching or re-scoring even if reveals vanish mid-round! ---
    good_kernel = (Path(__file__).resolve().parent.parent / "tasks" / "rle_delta_codec" / "src" / "kernel.rs").read_text(encoding="utf-8")
    ch_good = make_commit_hash(good_kernel.encode("utf-8"), "hk-m1", b"salt10", netuid=673, task_id="rle_delta_codec", epoch=1)
    cp_good = CommitPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch_good, commit_block=105, epoch=1)
    rv_good = RevealPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch_good, salt="salt10", kernel_rs=good_kernel, commit_block=105, reveal_after_block=110)
    live_reveals: dict[str, RevealPayload] = {ch_good: rv_good}
    commit_reads = {"owner": 0, "val1": 0}

    def _owner_submit_and_withhold(*a, **k):
        # Simulate adversarial miner pulling its reveal offline immediately after owner broadcasts!
        live_reveals.clear()
        return {"success": True, "mode": "test_ok"}

    c_fr_o = _make_live_chain(_owner_submit_and_withhold, [cp_good])
    c_fr_v = _make_live_chain(lambda *a, **k: {"success": True, "mode": "test_ok"}, [cp_good])
    orig_ro = c_fr_o.read_commitments
    orig_rv = c_fr_v.read_commitments
    c_fr_o.read_commitments = lambda hotkeys_to_uids=None, axon_endpoints=None, *, at_block=None: (commit_reads.__setitem__("owner", commit_reads["owner"] + 1), orig_ro(hotkeys_to_uids=hotkeys_to_uids, axon_endpoints=axon_endpoints, at_block=at_block))[1]  # type: ignore[method-assign]
    c_fr_v.read_commitments = lambda hotkeys_to_uids=None, axon_endpoints=None, *, at_block=None: (commit_reads.__setitem__("val1", commit_reads["val1"] + 1), orig_rv(hotkeys_to_uids=hotkeys_to_uids, axon_endpoints=axon_endpoints, at_block=at_block))[1]  # type: ignore[method-assign]

    v_fo = CycleTitheValidator(chain=c_fr_o, wallet=w_o, db_path=tmp_path / "fr_o.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1"})
    v_fv = CycleTitheValidator(chain=c_fr_v, wallet=w_v, db_path=tmp_path / "fr_v.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1"})
    v_fo.ref_wasm = dict(ref_wasm_map)
    v_fv.ref_wasm = dict(ref_wasm_map)

    ro_res, rv_res = execute_dual_validator_consensus_round(
        v_fo, v_fv, epoch=1, commit_start_block=100, deadline_block=110, pinned_round=exp_rnd,
        drand_beacon=fake_beacon, reveals=live_reveals, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"},
    )
    assert ro_res["epoch_manifest_digest"] == rv_res["epoch_manifest_digest"]
    assert ro_res["submit_result"]["success"] is True and rv_res["submit_result"]["success"] is True
    # Each peer read chain commitments exactly ONCE (during prepare); commit_prepared_epoch did ZERO re-fetch!
    assert commit_reads == {"owner": 1, "val1": 1}

    # --- 2. Stable deterministic outcome codes across two distinct cold build directories ---
    bad_kernel = 'pub fn solve(_i: &[u8], _o: &mut Vec<u8>) { let _bad: u32 = "wrong_type_err"; }\n'
    ch_bad = make_commit_hash(bad_kernel.encode("utf-8"), "hk-badbuild", b"sb10", netuid=673, task_id="rle_delta_codec", epoch=1)
    cp_bad = CommitPayload(hotkey="hk-badbuild", uid=1, task_id="rle_delta_codec", commit_hash=ch_bad, commit_block=105, epoch=1)
    rv_bad = RevealPayload(hotkey="hk-badbuild", uid=1, task_id="rle_delta_codec", commit_hash=ch_bad, salt="sb10", kernel_rs=bad_kernel, commit_block=105, reveal_after_block=110)

    c_b1 = _make_live_chain(lambda *a, **k: {"success": True}, [cp_bad])
    c_b2 = _make_live_chain(lambda *a, **k: {"success": True}, [cp_bad])
    db_b1 = tmp_path / "cold_err_1.db"
    db_b2 = tmp_path / "cold_err_2.db"
    v_b1 = CycleTitheValidator(chain=c_b1, wallet=w_o, db_path=db_b1, cache_dir=tmp_path / "cold_cache_alpha", require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-badbuild"})
    v_b2 = CycleTitheValidator(chain=c_b2, wallet=w_v, db_path=db_b2, cache_dir=tmp_path / "cold_cache_beta_different", require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-badbuild"})
    v_b1.ref_wasm = dict(ref_wasm_map)
    v_b2.ref_wasm = dict(ref_wasm_map)

    # Preserve the real Cargo failure, but make the two diagnostic tails
    # unconditionally different, including when rustc remaps both source paths.
    compile_real = val_mod.compile_kernel_to_wasm
    error_dirs = iter(("/tmp/worker-alpha", "/tmp/worker-beta"))
    observed = []

    def compile_in_distinct_dir(*args, **kwargs):
        try:
            return compile_real(*args, **kwargs)
        except val_mod.SandboxBuildError as exc:
            diagnostic = f"{exc}: {next(error_dirs)}/src/kernel.rs"
            observed.append(diagnostic)
            raise val_mod.SandboxBuildError(diagnostic) from exc

    with monkeypatch.context() as mp:
        mp.setattr(val_mod, "compile_kernel_to_wasm", compile_in_distinct_dir)
        rb1 = v_b1.run_epoch(epoch=1, drand_beacon=fake_beacon, reveals={ch_bad: rv_bad}, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-badbuild"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd, dry_run=False)
        rb2 = v_b2.run_epoch(epoch=1, drand_beacon=fake_beacon, reveals={ch_bad: rv_bad}, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-badbuild"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd, dry_run=False)
    assert len(observed) == 2 and observed[0] != observed[1]
    assert rb1["rejections"] == rb2["rejections"]
    assert rb1["manifest_body"]["receipt_fields_sha256"] == rb2["manifest_body"]["receipt_fields_sha256"]
    assert rb1["epoch_manifest_digest"] == rb2["epoch_manifest_digest"]
    assert rb1["manifest_body"]["terminal_seen"] == [[ch_bad, "rle_delta_codec", "hk-badbuild", "cargo_failed"]]
    assert rb2["manifest_body"]["terminal_seen"] == [[ch_bad, "rle_delta_codec", "hk-badbuild", "cargo_failed"]]
    assert [r["reason"] for r in rb1["rejections"]] == ["cargo_failed"]
    with sqlite3.connect(db_b1) as conn:
        assert conn.execute("SELECT outcome FROM seen_commits WHERE commit_hash = ?", (ch_bad,)).fetchone()[0] == "cargo_failed"

    # --- 3. Retry crash safety: failed -> pending committed BEFORE RPC; mid-RPC crash stays pending ---
    observed_status_during_rpc: list[str] = []
    rpc_calls = {"n": 0}
    db_crash = tmp_path / "retry_crash.db"

    def _fail_then_crash(*a, **k):
        rpc_calls["n"] += 1
        if rpc_calls["n"] == 1:
            return {"success": False, "error": "confirmed_reject_1"}
        with sqlite3.connect(db_crash) as conn:
            st = conn.execute("SELECT submission_status FROM epochs WHERE epoch = 1").fetchone()[0]
        observed_status_during_rpc.append(st)
        if rpc_calls["n"] == 2:
            # Confirmed non-submission on retry -> must transition back pending -> failed
            return {"success": False, "error": "confirmed_reject_2"}
        # Simulated crash/disconnect mid-RPC -> must stay pending and block subsequent retry!
        raise ConnectionError("ws_drop_mid_retry_rpc")

    c_crash = _make_live_chain(_fail_then_crash)
    v_cr = CycleTitheValidator(chain=c_crash, wallet=w_o, db_path=db_crash, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_cr.ref_wasm = dict(ref_wasm_map)
    v_cr.run_epoch(epoch=1, drand_beacon=fake_beacon, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd, dry_run=False)
    with sqlite3.connect(db_crash) as conn:
        assert conn.execute("SELECT submission_status FROM epochs WHERE epoch = 1").fetchone()[0] == "failed"

    # Retry #1: status MUST be `pending` during RPC, and return to `failed` on confirmed success=False
    v_cr.run_epoch(epoch=1, drand_beacon=fake_beacon, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd, dry_run=False)
    assert observed_status_during_rpc == ["pending"]
    with sqlite3.connect(db_crash) as conn:
        assert conn.execute("SELECT submission_status FROM epochs WHERE epoch = 1").fetchone()[0] == "failed"

    # Retry #2: mid-RPC crash MUST leave `pending` on disk and block any subsequent retry!
    with pytest.raises(ConnectionError, match="ws_drop_mid_retry_rpc"):
        v_cr.run_epoch(epoch=1, drand_beacon=fake_beacon, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd, dry_run=False)
    assert observed_status_during_rpc == ["pending", "pending"]
    with sqlite3.connect(db_crash) as conn:
        assert conn.execute("SELECT submission_status FROM epochs WHERE epoch = 1").fetchone()[0] == "pending"

    calls_before_blocked = rpc_calls["n"]
    with pytest.raises(RuntimeError, match="ambiguous_pending_submission_blocked"):
        v_cr.run_epoch(epoch=1, drand_beacon=fake_beacon, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd, dry_run=False)
    assert rpc_calls["n"] == calls_before_blocked

    # --- 4. Real wrapper exit-125 through `compile_kernel_to_wasm` + validator adjudication -> NO penalty! ---
    fake_bin = tmp_path / "fake_docker_bin"
    fake_bin.mkdir()
    fake_docker = fake_bin / "docker"
    fake_docker.write_text(
        f"#!{sys.executable}\nimport sys\nsys.stderr.write('docker: daemon not running\\n')\nsys.exit(125)\n",
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)
    monkeypatch.setenv("CYCLETITHE_BUILD_WRAPPER", f"{fake_docker} run --rm img")

    c_w125 = _make_live_chain(lambda *a, **k: {"success": True}, [cp_good])
    v_w125 = CycleTitheValidator(chain=c_w125, wallet=w_o, db_path=tmp_path / "wrapper125.db", cache_dir=tmp_path / "cold_w125", require_pinned_contracts=False)
    v_w125.ref_wasm = dict(ref_wasm_map)
    with pytest.raises(SandboxInfraError, match="worker_launch_failed:rc=125"):
        v_w125.run_epoch(epoch=1, drand_beacon=fake_beacon, reveals={ch_good: rv_good}, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd, dry_run=False)
    assert v_w125._max_sealed_epoch() == 0
    assert v_w125.hotkey_cooldowns["rle_delta_codec"] == {}
    monkeypatch.delenv("CYCLETITHE_BUILD_WRAPPER", raising=False)

    # --- 5. Live epoch continuity: nonempty ledger requires epoch == cur_max + 1; bootstrap allowed >= 1 ---
    # v_fo already has epoch=1 submitted; attempting epoch=3 (skipping epoch 2) MUST fail in both prepare & persist!
    with pytest.raises(ValueError, match="noncontiguous_live_epoch:3!=2"):
        v_fo.run_epoch(epoch=3, drand_beacon=fake_beacon, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd, dry_run=False)
    with pytest.raises(ValueError, match="noncontiguous_live_epoch:3!=2"):
        v_fo._persist_epoch_atomic(
            summary={"epoch": 3, "drand": {"round": exp_rnd, "signature": "aa"}, "audit_digest": "cc", "w_burn": 1.0, "evaluations": [], "weights": {"0": 1.0}, "u16_weights": {"uids": [0], "values": [65535]}},
            epoch_advances=[], hotkey_cooldowns={}, champion_wasm={}, champion_archive={}, paid_binaries={},
            terminal_seen={}, active_hotkeys={}, expected_parent_epoch=1,
        )
    # Empty live ledger rejects epoch < 1 but allows bootstrap at epoch >= 1 (e.g. epoch 5)
    c_boot = _make_live_chain(lambda *a, **k: {"success": True})
    v_boot = CycleTitheValidator(chain=c_boot, wallet=w_o, db_path=tmp_path / "boot.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_boot.ref_wasm = dict(ref_wasm_map)
    with pytest.raises(ValueError, match="invalid_bootstrap_epoch:0"):
        v_boot.run_epoch(epoch=0, drand_beacon=fake_beacon, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd, dry_run=False)
    boot_res = v_boot.run_epoch(epoch=5, drand_beacon=fake_beacon, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd, dry_run=False)
    assert boot_res["epoch"] == 5 and v_boot._max_sealed_epoch() == 5


def test_r11_durable_ready_staging_three_way_sdk_opaque_prep_and_killed_rustc(tmp_path: Path, monkeypatch) -> None:
    """Verify Round-11 P1 closures:
    1. Failed parent on peer 2 blocks successor preparation/staging with ZERO RPCs across BOTH clients;
       crash after durable `ready` staging restarts and finishes peer 2 with ZERO miner/chain reads.
    2. Ambiguous SDK response at the real `sub.execute_tool` boundary (`missing` / `None` `.success`)
       preserves `outcome='ambiguous'`, keeps SQLite `pending`, and blocks retry; confirmed `success=False`
       returns `pending -> failed`.
    3. Killed `rustc` child (`rc=101` + `could not compile` without structured Cargo JSON diagnostic)
       aborts validator adjudication as `SandboxInfraError` with zero seal and zero cooldown.
    4. Opaque validator-bound preparation token rejects offline/foreign validator commits, ignores
       caller mutations to the returned dict, and rejects cross-mode manifest replay.
    """
    import json
    import sqlite3
    import sys
    import types
    import pytest

    from cycletithe.sandbox import SandboxInfraError
    from cycletithe.scoring import make_commit_hash
    from cycletithe.subnet.protocol import CommitPayload, RevealPayload
    import cycletithe.subnet.validator as val_mod
    from scripts.run_live_testnet_round import execute_dual_validator_consensus_round

    cache_dir = Path(__file__).resolve().parent.parent / ".cache_wasm"
    w_o = type("_WO", (), {"hotkey": type("_H", (), {"ss58_address": "hk-r11-owner"})()})()
    w_v = type("_WV", (), {"hotkey": type("_H", (), {"ss58_address": "hk-r11-val1"})()})()

    c_seed = CycleTitheChainClient(network="test", netuid=673, offline=True)
    v_seed = CycleTitheValidator(chain=c_seed, db_path=tmp_path / "seed11.db", cache_dir=cache_dir)
    v_seed.startup_check()
    ref_wasm_map = dict(v_seed.ref_wasm)

    def _make_chain(submit_fn=None, commits_list=None, fake_sub=None):
        ch = CycleTitheChainClient(network="test", netuid=673, offline=False)
        ch.finalized_block = lambda: 150  # type: ignore[method-assign]
        ch.block_hash = lambda blk: "0x" + "cd" * 32  # type: ignore[method-assign]
        ch.block_timestamp_s = lambda blk: 1_765_000_000.0  # type: ignore[method-assign]
        ch.read_commitments = lambda hotkeys_to_uids=None, axon_endpoints=None, *, at_block=None: list(commits_list or [])  # type: ignore[method-assign]
        if submit_fn is not None:
            ch.submit_weights = submit_fn  # type: ignore[method-assign]
        if fake_sub is not None:
            ch._subtensor = fake_sub
        return ch

    exp_rnd1 = _make_chain().pin_drand_round_for_block(110)
    exp_rnd2 = _make_chain().pin_drand_round_for_block(130)
    b1 = {"round": exp_rnd1, "signature": "55" * 48, "randomness": "66" * 32, "bls_verified": True}
    b2 = {"round": exp_rnd2, "signature": "77" * 48, "randomness": "88" * 32, "bls_verified": True}
    monkeypatch.setattr(val_mod, "verify_drand_beacon", lambda b, **kw: dict(b))

    # --- 1a. Peer 1 parent is `submitted`, Peer 2 parent is `failed` (same digest) -> ZERO RPCs on Epoch 2! ---
    ep2_calls_o: list[Any] = []
    ep2_calls_v: list[Any] = []
    c_p1 = _make_chain(lambda *a, **k: (ep2_calls_o.append(a), {"outcome": "submitted", "success": True})[1])
    c_p2 = _make_chain(lambda *a, **k: (ep2_calls_v.append(a), {"outcome": "failed", "success": False, "error": "no_permit"})[1])
    db_p1 = tmp_path / "p1_ready.db"
    db_p2 = tmp_path / "p2_failed_parent.db"
    v_p1 = CycleTitheValidator(chain=c_p1, wallet=w_o, db_path=db_p1, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_p2 = CycleTitheValidator(chain=c_p2, wallet=w_v, db_path=db_p2, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_p1.ref_wasm = dict(ref_wasm_map)
    v_p2.ref_wasm = dict(ref_wasm_map)
    r1_o, r1_v = execute_dual_validator_consensus_round(
        v_p1, v_p2, epoch=1, commit_start_block=100, deadline_block=110, pinned_round=exp_rnd1,
        drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"},
    )
    assert r1_o["epoch_manifest_digest"] == r1_v["epoch_manifest_digest"]
    ep2_calls_o.clear()
    ep2_calls_v.clear()
    # Now attempt Epoch 2 while Peer 2's Epoch 1 is still `failed` -> MUST abort BEFORE EITHER broadcasts!
    with pytest.raises(RuntimeError, match="parent_epoch_not_submitted"):
        execute_dual_validator_consensus_round(
            v_p1, v_p2, epoch=2, commit_start_block=120, deadline_block=130, pinned_round=exp_rnd2,
            drand_beacon=b2, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"},
        )
    assert ep2_calls_o == [] and ep2_calls_v == []

    # --- 1b. Crash right after durable `ready` staging & owner broadcast -> restart finishes peer 2 with ZERO reads! ---
    db_r_o = tmp_path / "ready_crash_o.db"
    db_r_v = tmp_path / "ready_crash_v.db"
    v_ro = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_o, db_path=db_r_o, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_rv = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_v, db_path=db_r_v, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_ro.ref_wasm = dict(ref_wasm_map)
    v_rv.ref_wasm = dict(ref_wasm_map)
    # Stage BOTH as `ready` durably, broadcast ONLY owner, then simulate process crash BEFORE val1 attempts RPC!
    po = v_ro.prepare_epoch(epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd1)
    pv = v_rv.prepare_epoch(epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd1)
    v_ro.stage_prepared_epoch(po["prep_id"], expected_manifest_digest=po["epoch_manifest_digest"])
    v_rv.stage_prepared_epoch(pv["prep_id"], expected_manifest_digest=pv["epoch_manifest_digest"])
    with sqlite3.connect(db_r_v) as conn:
        assert conn.execute("SELECT submission_status FROM epochs WHERE epoch = 1").fetchone()[0] == "ready"
    v_ro.broadcast_staged_epoch(1, commit_start_block=100, commit_deadline_block=110, expected_manifest_digest=po["epoch_manifest_digest"], dry_run=False)

    # Restart BOTH validators from disk with chain reads forbidden: owner does 0 RPC, val1 completes from `ready` with 0 reads!
    restart_rpcs = {"owner": 0, "val1": 0}
    c_re_o = _make_chain(lambda *a, **k: (restart_rpcs.__setitem__("owner", restart_rpcs["owner"] + 1), {"outcome": "submitted", "success": True})[1])
    c_re_v = _make_chain(lambda *a, **k: (restart_rpcs.__setitem__("val1", restart_rpcs["val1"] + 1), {"outcome": "submitted", "success": True})[1])
    c_re_o.read_commitments = lambda hotkeys_to_uids=None, axon_endpoints=None, *, at_block=None: (_ for _ in ()).throw(AssertionError("must_not_read_commits_on_ready_restart"))  # type: ignore[method-assign]
    c_re_v.read_commitments = lambda hotkeys_to_uids=None, axon_endpoints=None, *, at_block=None: (_ for _ in ()).throw(AssertionError("must_not_read_commits_on_ready_restart"))  # type: ignore[method-assign]
    v_ro2 = CycleTitheValidator(chain=c_re_o, wallet=w_o, db_path=db_r_o, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_rv2 = CycleTitheValidator(chain=c_re_v, wallet=w_v, db_path=db_r_v, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_ro2.ref_wasm = dict(ref_wasm_map)
    v_rv2.ref_wasm = dict(ref_wasm_map)
    fin_o, fin_v = execute_dual_validator_consensus_round(
        v_ro2, v_rv2, epoch=1, commit_start_block=100, deadline_block=110, pinned_round=exp_rnd1,
        drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"},
    )
    assert fin_o["epoch_manifest_digest"] == fin_v["epoch_manifest_digest"] == po["epoch_manifest_digest"]
    assert restart_rpcs == {"owner": 0, "val1": 1}
    with sqlite3.connect(db_r_v) as conn:
        assert conn.execute("SELECT submission_status FROM epochs WHERE epoch = 1").fetchone()[0] == "submitted"

    # --- 2. Ambiguous SDK response at the REAL `sub.execute_tool` boundary -> stays `pending`, blocks retry! ---
    exec_calls = {"n": 0}
    sdk_responses = [
        types.SimpleNamespace(extrinsic_id=None, block_hash=None, data=None, error=None),  # missing .success -> ambiguous!
        types.SimpleNamespace(success=None, extrinsic_id=None, block_hash=None, data=None, error=None),  # None -> ambiguous!
        types.SimpleNamespace(success=False, extrinsic_id=None, block_hash=None, data=None, error="rate_limited"),  # confirmed fail!
    ]

    class _FakeSub:
        def execute_tool(self, tool_name, args, wallet=None, policy=None):
            idx = exec_calls["n"]
            exec_calls["n"] += 1
            return sdk_responses[idx]

    c_amb1 = _make_chain(fake_sub=_FakeSub())
    db_amb1 = tmp_path / "ambig_sdk_1.db"
    v_amb1 = CycleTitheValidator(chain=c_amb1, wallet=w_o, db_path=db_amb1, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_amb1.ref_wasm = dict(ref_wasm_map)
    with pytest.raises(RuntimeError, match="ambiguous_submit_weights_result"):
        v_amb1.run_epoch(epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd1, dry_run=False)
    with sqlite3.connect(db_amb1) as conn:
        assert conn.execute("SELECT submission_status FROM epochs WHERE epoch = 1").fetchone()[0] == "pending"
    # Subsequent retry MUST fail closed without invoking execute_tool a second time!
    assert exec_calls["n"] == 1
    with pytest.raises(RuntimeError, match="ambiguous_pending_submission_blocked"):
        v_amb1.run_epoch(epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd1, dry_run=False)
    assert exec_calls["n"] == 1

    # Second ambiguous case (`success=None`) -> also stays `pending`!
    db_amb2 = tmp_path / "ambig_sdk_2.db"
    v_amb2 = CycleTitheValidator(chain=c_amb1, wallet=w_o, db_path=db_amb2, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_amb2.ref_wasm = dict(ref_wasm_map)
    with pytest.raises(RuntimeError, match="ambiguous_submit_weights_result"):
        v_amb2.run_epoch(epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd1, dry_run=False)
    with sqlite3.connect(db_amb2) as conn:
        assert conn.execute("SELECT submission_status FROM epochs WHERE epoch = 1").fetchone()[0] == "pending"

    # Confirmed `success=False` -> transitions cleanly `pending -> failed`!
    db_conf_f = tmp_path / "conf_fail_sdk.db"
    v_cf = CycleTitheValidator(chain=c_amb1, wallet=w_o, db_path=db_conf_f, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_cf.ref_wasm = dict(ref_wasm_map)
    res_cf = v_cf.run_epoch(epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd1, dry_run=False)
    assert res_cf["submit_result"]["outcome"] == "failed" and res_cf["submit_result"]["success"] is False
    with sqlite3.connect(db_conf_f) as conn:
        assert conn.execute("SELECT submission_status FROM epochs WHERE epoch = 1").fetchone()[0] == "failed"

    # --- 3. Killed rustc child (`rc=101` + `could not compile`, no structured JSON) -> SandboxInfraError, NO penalty! ---
    good_kernel = (Path(__file__).resolve().parent.parent / "tasks" / "rle_delta_codec" / "src" / "kernel.rs").read_text(encoding="utf-8")
    ch_kill = make_commit_hash(good_kernel.encode("utf-8"), "hk-m1", b"sk11", netuid=673, task_id="rle_delta_codec", epoch=1)
    cp_kill = CommitPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch_kill, commit_block=105, epoch=1)
    rv_kill = RevealPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch_kill, salt="sk11", kernel_rs=good_kernel, commit_block=105, reveal_after_block=110)

    kill_bin = tmp_path / "fake_kill_bin"
    kill_bin.mkdir()
    kill_docker = kill_bin / "docker"
    kill_docker.write_text(
        f"#!{sys.executable}\nimport sys\n"
        "sys.stderr.write('error: could not compile `rle_delta_codec` (lib)\\nCaused by: rustc (signal: 9, SIGKILL: killed)\\n')\n"
        "sys.exit(101)\n",
        encoding="utf-8",
    )
    kill_docker.chmod(0o755)
    monkeypatch.setenv("CYCLETITHE_BUILD_WRAPPER", f"{kill_docker} run --rm img")
    v_kill = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}, [cp_kill]), wallet=w_o, db_path=tmp_path / "kill101.db", cache_dir=tmp_path / "cold_k101", require_pinned_contracts=False)
    v_kill.ref_wasm = dict(ref_wasm_map)
    with pytest.raises(SandboxInfraError, match="worker_runtime_failed:(?:ice_or_signal:)?rc=101"):
        v_kill.run_epoch(epoch=1, drand_beacon=b1, reveals={ch_kill: rv_kill}, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd1, dry_run=False)
    assert v_kill._max_sealed_epoch() == 0 and v_kill.hotkey_cooldowns["rle_delta_codec"] == {}
    monkeypatch.delenv("CYCLETITHE_BUILD_WRAPPER", raising=False)

    # --- 4. Opaque validator-bound preparation token rejects offline->live commit & ignores caller mutations ---
    v_off = CycleTitheValidator(chain=CycleTitheChainClient(network="test", netuid=673, offline=True), db_path=tmp_path / "off_prep.db", cache_dir=cache_dir)
    v_off.ref_wasm = dict(ref_wasm_map)
    off_handle = v_off.prepare_epoch(epoch=1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"})
    assert "work_history" not in off_handle and "work_hotkey_cd" not in off_handle

    v_live_tok = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_o, db_path=tmp_path / "live_tok.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_live_tok.ref_wasm = dict(ref_wasm_map)
    with pytest.raises(ValueError, match="unknown_or_foreign_preparation_id"):
        v_live_tok.commit_prepared_epoch(off_handle, dry_run=False)

    # Mutating caller's copy of a live handle MUST NOT alter persisted/broadcast consensus state!
    live_handle = v_live_tok.prepare_epoch(epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd1)
    true_digest = live_handle["epoch_manifest_digest"]
    live_handle["summary"]["weights"]["0"] = 0.0001
    live_handle["manifest_body"]["weights"]["0"] = 0.0001
    committed = v_live_tok.commit_prepared_epoch(live_handle, expected_manifest_digest=true_digest, dry_run=False)
    assert committed["weights"]["0"] == 1.0 and committed["epoch_manifest_digest"] == true_digest


def test_r12_paired_decision_compile_bomb_canary_seal_authority_and_future_windows(tmp_path: Path, monkeypatch) -> None:
    """Verify Round-12 P1 closures across BOTH Claude Fable 5.2 and GPT-6.2 Astra:
    1a. Interruption BETWEEN the two stage commits leaves NO joint decision record -> standalone
        retry of peer 1 fails closed (`paired_decision_missing`) with ZERO RPCs on BOTH clients.
    1b. Failed parent on peer 2 triggers ZERO chain RPCs of ANY kind on BOTH clients.
    2.  Real compile-time bomb (`#[allow(long_running_const_eval)] const _: u64 = ...`) cannot halt
        epoch settlement: canary reference compile succeeds -> K=2 strikes -> sealed as deterministic
        `compile_budget_exceeded` while unrelated honest commit advances cleanly!
    3.  Missing `execution_mode` in manifest fails closed; BOTH `u16_weights_json` and `weights_history`
        persist strictly from `manifest_body`; `_prepared_transitions` is retired on consumption and bounded.
    4.  Wire `u16` parity mismatch (`10922` vs SDK `10923` on `0.6, 0.1, 0.3`) aborts BEFORE marking
        `pending` and BEFORE calling `submit_weights`.
    5.  Scheduled live windows (`sync_scheduled_epoch.select_scheduled_window`) announce strictly future
        windows for fresh epochs and reserve historical windows strictly for recovery.
    """
    import json
    import sqlite3
    import pytest

    from cycletithe.sandbox import SandboxInfraError
    from cycletithe.scoring import make_commit_hash
    from cycletithe.subnet.protocol import CommitPayload, RevealPayload
    import cycletithe.subnet.validator as val_mod
    from cycletithe.subnet.validator import MAX_PREPARED_TRANSITIONS, _hash_manifest_body
    from scripts.run_live_testnet_round import execute_dual_validator_consensus_round
    from scripts.sync_scheduled_epoch import select_scheduled_window

    cache_dir = Path(__file__).resolve().parent.parent / ".cache_wasm"
    w_o = type("_WO", (), {"hotkey": type("_H", (), {"ss58_address": "hk-r12-owner"})()})()
    w_v = type("_WV", (), {"hotkey": type("_H", (), {"ss58_address": "hk-r12-val1"})()})()

    c_seed = CycleTitheChainClient(network="test", netuid=673, offline=True)
    v_seed = CycleTitheValidator(chain=c_seed, db_path=tmp_path / "seed12.db", cache_dir=cache_dir)
    v_seed.startup_check()
    ref_wasm_map = dict(v_seed.ref_wasm)

    def _make_counted_chain(submit_fn, commits_list=None):
        rpc_log: list[str] = []
        ch = CycleTitheChainClient(network="test", netuid=673, offline=False)
        ch.finalized_block = lambda: (rpc_log.append("finalized_block"), 150)[1]  # type: ignore[method-assign]
        ch.block_hash = lambda blk: (rpc_log.append("block_hash"), "0x" + "ef" * 32)[1]  # type: ignore[method-assign]
        ch.block_timestamp_s = lambda blk: (rpc_log.append("block_timestamp_s"), 1_765_000_000.0)[1]  # type: ignore[method-assign]
        ch.read_metagraph = lambda **kw: (rpc_log.append("read_metagraph"), {"registered_uids": [0, 1], "active_hotkeys": {0: "hk-0", 1: "hk-m1"}, "axon_endpoints": {}})[1]  # type: ignore[method-assign]
        ch.read_commitments = lambda hotkeys_to_uids=None, axon_endpoints=None, *, at_block=None: (rpc_log.append("read_commitments"), list(commits_list or []))[1]  # type: ignore[method-assign]
        ch.submit_weights = lambda *a, **k: (rpc_log.append("submit_weights"), submit_fn(*a, **k))[1]  # type: ignore[method-assign]
        return ch, rpc_log

    exp_rnd1 = CycleTitheChainClient(network="test", netuid=673, offline=True).pin_drand_round_for_block(110)
    b1 = {"round": exp_rnd1, "signature": "99" * 48, "randomness": "aa" * 32, "bls_verified": True}
    monkeypatch.setattr(val_mod, "verify_drand_beacon", lambda b, **kw: dict(b))
    # Ensure live pin_drand_round_for_block uses block_timestamp_s without needing real subtensor
    exp_rnd1 = _make_counted_chain(lambda *a, **k: {"outcome": "submitted", "success": True})[0].pin_drand_round_for_block(110)
    b1["round"] = exp_rnd1

    # --- 1a. Crash BETWEEN peer 1 stage commit and peer 2 stage commit -> standalone retry blocked! ---
    decision_file = tmp_path / "joint_decision_ep1.json"
    c_o, log_o = _make_counted_chain(lambda *a, **k: {"outcome": "submitted", "success": True})
    c_v, log_v = _make_counted_chain(lambda *a, **k: {"outcome": "submitted", "success": True})
    # Name DBs so owner sorts FIRST in canonical path order
    db_o = tmp_path / "a_owner.db"
    db_v = tmp_path / "b_val1.db"
    v_o = CycleTitheValidator(chain=c_o, wallet=w_o, db_path=db_o, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, paired_decision_path=decision_file)
    v_v = CycleTitheValidator(chain=c_v, wallet=w_v, db_path=db_v, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, paired_decision_path=decision_file)
    v_o.ref_wasm = dict(ref_wasm_map)
    v_v.ref_wasm = dict(ref_wasm_map)

    orig_stage_v = v_v.stage_prepared_epoch
    v_v.stage_prepared_epoch = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("crash_between_stage_commits"))  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="crash_between_stage_commits"):
        execute_dual_validator_consensus_round(
            v_o, v_v, epoch=1, commit_start_block=100, deadline_block=110, pinned_round=exp_rnd1,
            drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"},
            decision_path=decision_file,
        )
    # Peer 1 was staged `ready`, peer 2 was NOT staged, and NO joint decision file was written!
    with sqlite3.connect(db_o) as conn:
        assert conn.execute("SELECT submission_status FROM epochs WHERE epoch = 1").fetchone()[0] == "ready"
    assert v_v._max_sealed_epoch() == 0
    assert not decision_file.exists()
    assert "submit_weights" not in log_o and "submit_weights" not in log_v

    # Standalone retry on peer 1 MUST fail closed (`paired_decision_missing`) with ZERO RPCs!
    log_o.clear()
    log_v.clear()
    with pytest.raises(RuntimeError, match="paired_decision_missing"):
        v_o.broadcast_staged_epoch(1, commit_start_block=100, commit_deadline_block=110, dry_run=False)
    with pytest.raises(RuntimeError, match="paired_decision_missing"):
        v_o.run_epoch(epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd1, dry_run=False)
    assert log_o == [] and log_v == []

    # Now restore peer 2 staging -> coordinated recovery completes peer 2, writes joint decision, broadcasts BOTH!
    v_v.stage_prepared_epoch = orig_stage_v  # type: ignore[method-assign]
    ro, rv = execute_dual_validator_consensus_round(
        v_o, v_v, epoch=1, commit_start_block=100, deadline_block=110, pinned_round=exp_rnd1,
        drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"},
        decision_path=decision_file,
    )
    assert decision_file.exists()
    assert ro["epoch_manifest_digest"] == rv["epoch_manifest_digest"]
    # Preparation tokens MUST be retired immediately after completion!
    assert len(v_o._prepared_transitions) == 0 and len(v_v._prepared_transitions) == 0

    # --- 1b. Failed parent on peer 2 triggers ZERO chain RPCs of ANY kind on BOTH clients! ---
    with sqlite3.connect(db_v) as conn:
        conn.execute("UPDATE epochs SET submission_status = 'failed' WHERE epoch = 1")
    log_o.clear()
    log_v.clear()
    with pytest.raises(RuntimeError, match="parent_epoch_not_submitted"):
        execute_dual_validator_consensus_round(
            v_o, v_v, epoch=2, commit_start_block=120, deadline_block=130, pinned_round=exp_rnd1,
            drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"},
        )
    assert log_o == [] and log_v == []  # ZERO RPCs of ANY kind (not even finalized_block or read_commitments)!

    # --- 2. Compile-time bomb (`#[allow(long_running_const_eval)]`) + canary -> settles cleanly after K=2 strikes! ---
    bomb_src = (
        "#[allow(long_running_const_eval)]\n"
        "const _: u64 = { let mut i = 0u64; while i < u64::MAX { i += 1; } i };\n"
        "pub fn solve(_i: &[u8], _o: &mut Vec<u8>) {}\n"
    )
    honest_src = (Path(__file__).resolve().parent.parent / "tasks" / "rle_delta_codec" / "miners" / "honest_v1.rs").read_text(encoding="utf-8")
    ch_bomb = make_commit_hash(bomb_src.encode("utf-8"), "hk-bomb", b"sb12", netuid=673, task_id="rle_delta_codec", epoch=1)
    ch_hon = make_commit_hash(honest_src.encode("utf-8"), "hk-hon12", b"sh12", netuid=673, task_id="rle_delta_codec", epoch=1)
    cp_bomb = CommitPayload(hotkey="hk-bomb", uid=2, task_id="rle_delta_codec", commit_hash=ch_bomb, commit_block=104, epoch=1)
    cp_hon = CommitPayload(hotkey="hk-hon12", uid=1, task_id="rle_delta_codec", commit_hash=ch_hon, commit_block=105, epoch=1)
    rv_bomb = RevealPayload(hotkey="hk-bomb", uid=2, task_id="rle_delta_codec", commit_hash=ch_bomb, salt="sb12", kernel_rs=bomb_src, commit_block=104, reveal_after_block=110)
    rv_hon = RevealPayload(hotkey="hk-hon12", uid=1, task_id="rle_delta_codec", commit_hash=ch_hon, salt="sh12", kernel_rs=honest_src, commit_block=105, reveal_after_block=110)

    c_bomb, _ = _make_counted_chain(lambda *a, **k: {"outcome": "submitted", "success": True}, [cp_bomb, cp_hon])
    v_bomb = CycleTitheValidator(
        chain=c_bomb, wallet=w_o, db_path=tmp_path / "bomb_liveness.db", cache_dir=cache_dir,
        require_pinned_contracts=False, allow_host_compile=True,
        trusted_compile_hotkeys={"hk-bomb", "hk-hon12"}, compile_timeout_sec=2,
    )
    v_bomb.ref_wasm = dict(ref_wasm_map)
    # Strike 1 (explicit non-inline step check): canary builds reference cleanly -> raises SandboxInfraError retry (no seal yet, no cooldown yet)
    with pytest.raises(SandboxInfraError, match="candidate_compile_strike_1_retrying"):
        v_bomb.run_epoch(
            epoch=1, drand_beacon=b1, reveals={ch_bomb: rv_bomb, ch_hon: rv_hon},
            active_uids=[0, 1, 2], active_hotkeys={0: "hk-0", 1: "hk-hon12", 2: "hk-bomb"},
            commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd1,
            dry_run=False, retry_compile_strikes_inline=False,
        )
    assert v_bomb._max_sealed_epoch() == 0
    # Strike 2: bomb sealed deterministically as `compile_budget_exceeded`; honest UID 1 settles & advances!
    res_bomb = v_bomb.run_epoch(
        epoch=1, drand_beacon=b1, reveals={ch_bomb: rv_bomb, ch_hon: rv_hon},
        active_uids=[0, 1, 2], active_hotkeys={0: "hk-0", 1: "hk-hon12", 2: "hk-bomb"},
        commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd1, dry_run=False,
    )
    assert v_bomb._max_sealed_epoch() == 1
    assert any(row[0] == ch_bomb and row[3] == "compile_budget_exceeded" for row in res_bomb["manifest_body"]["terminal_seen"])
    assert len(res_bomb["advances"]) == 1 and res_bomb["advances"][0]["uid"] == 1
    assert float(res_bomb["weights"]["1"]) > 0.0 and float(res_bomb["weights"]["2"]) == 0.0

    # --- 3. Strict `execution_mode`, manifest-derived weight tables, and bounded `_prepared_transitions` ---
    db_mode = tmp_path / "strict_mode.db"
    db_mode.write_bytes(db_o.read_bytes())
    with sqlite3.connect(db_mode) as conn:
        rj_m = json.loads(conn.execute("SELECT receipt_json FROM epochs WHERE epoch = 1").fetchone()[0])
        rj_m["manifest_body"].pop("execution_mode", None)
        rj_m["epoch_manifest_digest"] = _hash_manifest_body(rj_m["manifest_body"])
        conn.execute("UPDATE epochs SET receipt_json = ?, submission_status = 'ready' WHERE epoch = 1", (json.dumps(rj_m),))
    v_mode = CycleTitheValidator(chain=c_o, wallet=w_o, db_path=db_mode, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_mode.ref_wasm = dict(ref_wasm_map)
    with pytest.raises(ValueError, match="sealed_manifest_missing_execution_mode"):
        v_mode.verify_sealed_epoch_integrity(1, commit_start_block=100, commit_deadline_block=110)

    # Bounded `_prepared_transitions`: 12 abandoned dry preparations keep cache strictly <= MAX_PREPARED_TRANSITIONS
    v_bnd = CycleTitheValidator(chain=c_o, wallet=w_o, db_path=tmp_path / "bounded_prep.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_bnd.ref_wasm = dict(ref_wasm_map)
    for _ in range(MAX_PREPARED_TRANSITIONS + 4):
        v_bnd.prepare_epoch(epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd1)
    assert len(v_bnd._prepared_transitions) == MAX_PREPARED_TRANSITIONS

    # Manifest-derived weight persistence: outer summary weights ignored in favor of manifest_body
    db_wsrc = tmp_path / "manifest_w_persist.db"
    v_wsrc = CycleTitheValidator(chain=c_o, wallet=w_o, db_path=db_wsrc, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    m_authentic = {"netuid": 673, "execution_mode": "live", "epoch": 1, "weights": {"0": 0.6, "1": 0.1, "3": 0.3}, "u16_weights": {"uids": [0, 1, 3], "values": [65535, 10923, 32768]}}
    v_wsrc._persist_epoch_atomic(
        summary={
            "epoch": 1, "drand": {"round": exp_rnd1, "signature": "aa"}, "audit_digest": "bb", "w_burn": 0.6,
            "evaluations": [], "manifest_body": m_authentic,
            "weights": {"0": 0.01, "1": 0.99},  # deliberately divergent outer summary
            "u16_weights": {"uids": [1], "values": [65535]},
        },
        epoch_advances=[], hotkey_cooldowns={}, champion_wasm={}, champion_archive={}, paid_binaries={},
        terminal_seen={}, active_hotkeys={}, expected_parent_epoch=0,
    )
    with sqlite3.connect(db_wsrc) as conn:
        assert json.loads(conn.execute("SELECT u16_weights_json FROM epochs WHERE epoch = 1").fetchone()[0]) == {"uids": [0, 1, 3], "values": [65535, 10923, 32768]}
        wh = dict(conn.execute("SELECT uid, weight FROM weights_history WHERE epoch = 1").fetchall())
        assert wh == {0: 0.6, 1: 0.1, 3: 0.3}

    # --- 4. Wire u16 parity mismatch (10922 vs 10923) aborts BEFORE writing `ready` AND BEFORE `pending`! ---
    db_par = tmp_path / "wire_parity_abort.db"
    c_par, log_par = _make_counted_chain(lambda *a, **k: {"outcome": "submitted", "success": True})
    v_par = CycleTitheValidator(chain=c_par, wallet=w_o, db_path=db_par, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_par.ref_wasm = dict(ref_wasm_map)
    bad_u16_body = {
        "netuid": 673, "execution_mode": "live", "open_external": False, "burn_uid": 0, "epoch": 1,
        "commit_start_block": 100, "deadline_block": 110, "drand_round": exp_rnd1, "drand_signature": "aa",
        "cost_matrix": {}, "advances": [],
        "weights": {"0": 0.6, "1": 0.1, "3": 0.3},
        "u16_weights": {"uids": [0, 1, 3], "values": [65535, 10922, 32768]},  # wrong decimal u16!
    }
    bad_dig = _hash_manifest_body(bad_u16_body)
    bad_summary = {
        "epoch": 1, "commit_start_block": 100, "deadline_block": 110, "epoch_manifest_digest": bad_dig,
        "manifest_body": bad_u16_body, "drand": {"round": exp_rnd1, "signature": "aa"}, "audit_digest": "bb",
        "w_burn": 0.6, "evaluations": [], "rejections": [], "cost_matrix": {}, "advances": [],
        "weights": bad_u16_body["weights"], "u16_weights": bad_u16_body["u16_weights"],
    }
    # First: _persist_epoch_atomic itself MUST reject bad u16 BEFORE writing `ready`!
    with pytest.raises(ValueError, match="wire_u16_parity_mismatch"):
        v_par._persist_epoch_atomic(
            summary=bad_summary,
            epoch_advances=[], hotkey_cooldowns={}, champion_wasm={}, champion_archive={}, paid_binaries={},
            terminal_seen={}, active_hotkeys={}, expected_parent_epoch=0, initial_status="ready",
        )
    assert v_par._max_sealed_epoch() == 0
    # Second: even if a malformed `ready` row already exists in SQLite, broadcast_staged_epoch aborts BEFORE `pending`!
    with sqlite3.connect(db_par) as conn:
        conn.execute(
            "INSERT INTO epochs (epoch, drand_round, drand_sig, audit_digest, w_burn, receipt_json, created_at, deadline_block, submission_status, submit_result_json, u16_weights_json) "
            "VALUES (1, ?, 'aa', 'bb', 0.6, ?, 0.0, 110, 'ready', '{}', '{}')",
            (exp_rnd1, json.dumps(bad_summary)),
        )
    with pytest.raises(ValueError, match="wire_u16_parity_mismatch"):
        v_par.broadcast_staged_epoch(1, commit_start_block=100, commit_deadline_block=110, expected_manifest_digest=bad_dig, dry_run=False)
    assert log_par == []
    with sqlite3.connect(db_par) as conn:
        assert conn.execute("SELECT submission_status FROM epochs WHERE epoch = 1").fetchone()[0] == "ready"

    # --- 5. Scheduled future window selection (`sync_scheduled_epoch.select_scheduled_window`) ---
    fw = select_scheduled_window(
        target_ep=5, is_recovery=False, sealed_window=None, persisted_window=None,
        finalized_block=8_639_000, current_block=8_639_005,
    )
    assert fw["commit_start_block"] > 8_639_005 and fw["commit_deadline_block"] >= fw["commit_start_block"] + 20
    rw = select_scheduled_window(
        target_ep=4, is_recovery=True, sealed_window=(8_638_755, 8_638_769), persisted_window=None,
        finalized_block=8_639_000, current_block=8_639_005,
    )
    assert rw["epoch"] == 4 and rw["commit_start_block"] == 8_638_755 and rw["commit_deadline_block"] == 8_638_769 and rw["recovery"] is True
    with pytest.raises(RuntimeError, match="recovery_window_unavailable_for_sealed_epoch"):
        select_scheduled_window(
            target_ep=4, is_recovery=True, sealed_window=None, persisted_window=None,
            finalized_block=8_639_000, current_block=8_639_005,
        )


def test_r13_durable_pairing_journal_recovery_readonly_dryrun_and_public_window(tmp_path: Path, monkeypatch) -> None:
    """Verify Round-13 closures:
    1. Durable SQLite `paired_roster_json` survives ordinary restart (`paired_decision_path=None`),
       AND pre-stage journal recovers peer 2 after crash between stage commits WITH a real improving
       commit whose reveal vanished (ZERO miner/chain reads on recovery).
    2. Top-level SQLite parent readiness check fails before creating any chain client.
    3. Read-only live `dry_run=True` / preview NEVER mutates `compile_strikes`; sealed epoch prunes
       `compile_strikes`; `compile_budget_exceeded` applies zero credit WITHOUT multi-epoch cooldown.
    4. All-zero live weight vector fails closed in `chain.submit_weights` (never coerced to UID 0);
       `_persist_epoch_atomic` rejects missing `manifest_body`.
    5. `select_scheduled_window` rejects expired persisted windows for fresh epochs, gates
       `open_external` strictly on isolated worker configuration, and `web/app.py` serves `GET /api/window`.
    """
    import json
    import sqlite3
    import pytest
    from fastapi.testclient import TestClient

    from cycletithe.sandbox import SandboxInfraError
    from cycletithe.scoring import make_commit_hash
    from cycletithe.subnet.protocol import CommitPayload, RevealPayload
    import cycletithe.subnet.validator as val_mod
    from scripts.run_live_testnet_round import _check_db_parent_ready_sqlite, execute_dual_validator_consensus_round
    from scripts.sync_scheduled_epoch import select_scheduled_window
    import web.app as web_app

    cache_dir = Path(__file__).resolve().parent.parent / ".cache_wasm"
    w_o = type("_WO", (), {"hotkey": type("_H", (), {"ss58_address": "hk-r13-owner"})()})()
    w_v = type("_WV", (), {"hotkey": type("_H", (), {"ss58_address": "hk-r13-val1"})()})()

    c_seed = CycleTitheChainClient(network="test", netuid=673, offline=True)
    v_seed = CycleTitheValidator(chain=c_seed, db_path=tmp_path / "seed13.db", cache_dir=cache_dir)
    v_seed.startup_check()
    ref_wasm_map = dict(v_seed.ref_wasm)

    def _make_chain(submit_fn, commits_list=None):
        ch = CycleTitheChainClient(network="test", netuid=673, offline=False)
        ch.finalized_block = lambda: 150  # type: ignore[method-assign]
        ch.block_hash = lambda blk: "0x" + "de" * 32  # type: ignore[method-assign]
        ch.block_timestamp_s = lambda blk: 1_765_000_000.0  # type: ignore[method-assign]
        ch.read_commitments = lambda hotkeys_to_uids=None, axon_endpoints=None, *, at_block=None: list(commits_list or [])  # type: ignore[method-assign]
        ch.read_metagraph = lambda at_block=None: {"registered_uids": [0, 1], "active_hotkeys": {0: "hk-0", 1: "hk-m1", **{c.uid: c.hotkey for c in (commits_list or [])}}, "axon_endpoints": {}}  # type: ignore[method-assign]
        ch.submit_weights = submit_fn  # type: ignore[method-assign]
        return ch

    exp_rnd = _make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}).pin_drand_round_for_block(110)
    b1 = {"round": exp_rnd, "signature": "ab" * 48, "randomness": "cd" * 32, "bls_verified": True}
    monkeypatch.setattr(val_mod, "verify_drand_beacon", lambda b, **kw: dict(b))

    # --- 1. Crash BETWEEN stage 1 & stage 2 WITH real improving commit whose reveal then VANISHES ---
    honest_src = (Path(__file__).resolve().parent.parent / "tasks" / "rle_delta_codec" / "miners" / "honest_v1.rs").read_text(encoding="utf-8")
    ch_h = make_commit_hash(honest_src.encode("utf-8"), "hk-m1", b"s13", netuid=673, task_id="rle_delta_codec", epoch=1)
    cp_h = CommitPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch_h, commit_block=105, epoch=1)
    rv_h = RevealPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch_h, salt="s13", kernel_rs=honest_src, commit_block=105, reveal_after_block=110)

    dec_path = tmp_path / "paired_decision_ep1.json"
    db_o = tmp_path / "a_r13_owner.db"
    db_v = tmp_path / "b_r13_val1.db"
    c_o = _make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}, [cp_h])
    c_v = _make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}, [cp_h])
    v_o = CycleTitheValidator(chain=c_o, wallet=w_o, db_path=db_o, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1"}, paired_decision_path=dec_path)
    v_v = CycleTitheValidator(chain=c_v, wallet=w_v, db_path=db_v, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1"}, paired_decision_path=dec_path)
    v_o.ref_wasm = dict(ref_wasm_map)
    v_v.ref_wasm = dict(ref_wasm_map)

    v_v.stage_prepared_epoch = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("interrupted_between_stages"))  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="interrupted_between_stages"):
        execute_dual_validator_consensus_round(
            v_o, v_v, epoch=1, commit_start_block=100, deadline_block=110, pinned_round=exp_rnd,
            drand_beacon=b1, reveals={ch_h: rv_h}, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"},
            decision_path=dec_path,
        )
    assert not dec_path.exists()
    assert (tmp_path / "paired_stage_journal_ep1.json").exists()

    # Restart BOTH validators cleanly WITHOUT passing paired_decision_path (ordinary CLI restart!)
    # AND forbid ALL chain commitment reads + omit reveals (simulating vanished miner reveal)!
    rpcs = {"o": 0, "v": 0}
    c_o2 = _make_chain(lambda *a, **k: (rpcs.__setitem__("o", rpcs["o"] + 1), {"outcome": "submitted", "success": True})[1])
    c_v2 = _make_chain(lambda *a, **k: (rpcs.__setitem__("v", rpcs["v"] + 1), {"outcome": "submitted", "success": True})[1])
    c_o2.read_commitments = lambda hotkeys_to_uids=None, axon_endpoints=None, *, at_block=None: (_ for _ in ()).throw(AssertionError("must_not_read_commits"))  # type: ignore[method-assign]
    c_v2.read_commitments = lambda hotkeys_to_uids=None, axon_endpoints=None, *, at_block=None: (_ for _ in ()).throw(AssertionError("must_not_read_commits"))  # type: ignore[method-assign]
    v_o2 = CycleTitheValidator(chain=c_o2, wallet=w_o, db_path=db_o, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_v2 = CycleTitheValidator(chain=c_v2, wallet=w_v, db_path=db_v, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_o2.ref_wasm = dict(ref_wasm_map)
    v_v2.ref_wasm = dict(ref_wasm_map)

    # Ordinary standalone restart MUST still enforce durable SQLite paired_roster_json!
    with pytest.raises(RuntimeError, match="paired_decision_missing"):
        v_o2.run_epoch(epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd, dry_run=False)
    assert rpcs == {"o": 0, "v": 0}

    # Coordinated recovery completes peer 2 from pre-stage journal (ZERO miner/commit reads!), broadcasts BOTH!
    ro, rv = execute_dual_validator_consensus_round(
        v_o2, v_v2, epoch=1, commit_start_block=100, deadline_block=110, pinned_round=exp_rnd,
        drand_beacon=b1, reveals={}, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"},
        decision_path=dec_path,
    )
    assert ro["epoch_manifest_digest"] == rv["epoch_manifest_digest"]
    assert len(ro["advances"]) == 1 and ro["advances"][0]["uid"] == 1
    assert float(ro["weights"]["1"]) > 0.0
    assert rpcs == {"o": 1, "v": 1}
    assert not (tmp_path / "paired_stage_journal_ep1.json").exists()

    # --- 2. Fast SQLite-only parent check `_check_db_parent_ready_sqlite` fails before any RPC ---
    with sqlite3.connect(db_v) as conn:
        conn.execute("UPDATE epochs SET submission_status = 'failed' WHERE epoch = 1")
    with pytest.raises(RuntimeError, match="parent_epoch_not_submitted"):
        _check_db_parent_ready_sqlite(db_v, 2)

    # --- 3. Read-only live `dry_run=True` NEVER mutates `compile_strikes`; sealed epoch prunes strikes ---
    bomb_src = (
        "#[allow(long_running_const_eval)]\n"
        "const _: u64 = { let mut i = 0u64; while i < u64::MAX { i += 1; } i };\n"
        "pub fn solve(_i: &[u8], _o: &mut Vec<u8>) {}\n"
    )
    ch_b = make_commit_hash(bomb_src.encode("utf-8"), "hk-b13", b"sb13", netuid=673, task_id="rle_delta_codec", epoch=1)
    cp_b = CommitPayload(hotkey="hk-b13", uid=2, task_id="rle_delta_codec", commit_hash=ch_b, commit_block=105, epoch=1)
    rv_b = RevealPayload(hotkey="hk-b13", uid=2, task_id="rle_delta_codec", commit_hash=ch_b, salt="sb13", kernel_rs=bomb_src, commit_block=105, reveal_after_block=110)

    db_ro_st = tmp_path / "ro_strikes.db"
    v_rost = CycleTitheValidator(
        chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}, [cp_b]),
        wallet=w_o, db_path=db_ro_st, cache_dir=cache_dir, require_pinned_contracts=False,
        allow_host_compile=True, trusted_compile_hotkeys={"hk-b13"}, compile_timeout_sec=2,
    )
    v_rost.ref_wasm = dict(ref_wasm_map)
    with pytest.raises(SandboxInfraError, match="cargo_timeout"):
        v_rost.run_epoch(epoch=1, drand_beacon=b1, reveals={ch_b: rv_b}, active_uids=[0, 2], active_hotkeys={0: "hk-0", 2: "hk-b13"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd, dry_run=True)
    with sqlite3.connect(db_ro_st) as conn:
        assert conn.execute("SELECT COUNT(*) FROM compile_strikes").fetchone()[0] == 0

    # Also verify live strikes clear when epoch seals AND compile_budget_exceeded applies NO multi-epoch cooldown
    with pytest.raises(SandboxInfraError, match="candidate_compile_strike_1_retrying"):
        v_rost.run_epoch(epoch=1, drand_beacon=b1, reveals={ch_b: rv_b}, active_uids=[0, 2], active_hotkeys={0: "hk-0", 2: "hk-b13"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd, dry_run=False, retry_compile_strikes_inline=False)
    v_rost.run_epoch(epoch=1, drand_beacon=b1, reveals={ch_b: rv_b}, active_uids=[0, 2], active_hotkeys={0: "hk-0", 2: "hk-b13"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd, dry_run=False)
    with sqlite3.connect(db_ro_st) as conn:
        assert conn.execute("SELECT COUNT(*) FROM compile_strikes").fetchone()[0] == 0
    assert v_rost.hotkey_cooldowns["rle_delta_codec"] == {}

    # --- 4. All-zero live weights fail closed in `chain.submit_weights` & missing manifest_body rejected ---
    c_zero = CycleTitheChainClient(network="test", netuid=673, offline=False)
    with pytest.raises(ValueError, match="empty_or_zero_weight_vector"):
        c_zero.submit_weights(w_o, [0, 1], [0.0, 0.0], dry_run=False)
    with pytest.raises(RuntimeError, match="persist_requires_verified_manifest_body"):
        v_rost._persist_epoch_atomic(
            summary={"epoch": 2, "drand": {"round": exp_rnd, "signature": "aa"}, "audit_digest": "bb", "w_burn": 1.0, "evaluations": [], "weights": {"0": 1.0}},
            epoch_advances=[], hotkey_cooldowns={}, champion_wasm={}, champion_archive={}, paid_binaries={},
            terminal_seen={}, active_hotkeys={}, expected_parent_epoch=1,
        )

    # --- 5. Expired persisted window rejected for fresh epochs + public `GET /api/window` route ---
    expired_persisted = {"epoch": 5, "commit_start_block": 8_638_000, "commit_deadline_block": 8_638_020}
    fresh_w = select_scheduled_window(
        target_ep=5, is_recovery=False, sealed_window=None, persisted_window=expired_persisted,
        finalized_block=8_639_000, current_block=8_639_005, isolated_worker_configured=False,
    )
    assert fresh_w["commit_start_block"] == 8_639_007 and fresh_w["commit_deadline_block"] == 8_639_027
    assert fresh_w["open_external"] is False and fresh_w["compilation_policy"] == "trusted_hotkeys_only_host_demo"

    open_w = select_scheduled_window(
        target_ep=5, is_recovery=False, sealed_window=None, persisted_window=None,
        finalized_block=8_639_000, current_block=8_639_005, isolated_worker_configured=True,
    )
    assert open_w["open_external"] is True and open_w["compilation_policy"] == "isolated_worker_open_external"

    # Write committed window to write-once SQLite `scheduled_windows.db` and verify `/api/window`
    from scripts.sync_scheduled_epoch import commit_or_load_scheduled_window

    win_db_r13 = tmp_path / "r13_scheduled_windows.db"
    commit_or_load_scheduled_window(
        win_db_r13,
        network="test",
        netuid=673,
        target_ep=5,
        is_recovery=False,
        sealed_window=None,
        journal_window=None,
        finalized_block=8_639_000,
        current_block=8_639_005,
        isolated_worker_configured=False,
    )
    monkeypatch.setattr(web_app, "SYNC_WINDOW_DB_PATH", win_db_r13)
    monkeypatch.setattr(web_app, "SYNC_WINDOW_NETWORK", "test")
    monkeypatch.setattr(web_app, "SYNC_WINDOW_NETUID", 673)
    tc = TestClient(web_app.app)
    resp = tc.get("/api/window")
    assert resp.status_code == 200
    wjson = resp.json()
    assert wjson["announced"] is True and wjson["epoch"] == 5 and wjson["commit_start_block"] == 8_639_007
    assert wjson["open_external"] is False and wjson["network"] == "test" and wjson["netuid"] == 673


def test_r14_both_peers_paired_policy_two_bombs_window_resume_and_strict_journal(tmp_path: Path, monkeypatch) -> None:
    """Verify Round-14 P0/P1 closures across BOTH Claude Fable 5.2 and GPT-6.2 Astra:
    1. After crash between stage commits, BOTH staged peer 1 AND unstaged peer 2 independently block
       unilateral standalone restart (`paired_decision_missing`, ZERO submissions from EITHER peer!),
       and corrupt paired policy metadata raises rather than silently returning None.
    2. TWO distinct compile-time bomb commits + ONE honest commit settle in ONE runner invocation
       (per-commit strike loop; both bombs sealed `compile_budget_exceeded`, honest advances).
    3. Validly published future window (and durable stage journal) are ALWAYS resumed after a pre-seal
       abort so public reveals are NEVER abandoned to a post-reveal copier in a fresh window.
    4. Tampered stage journal (champion blob, task set, or parent digest) fails closed immediately
       instead of silently falling back to miner reads.
    5. Exact millionth-unit integer simplex and strict integer (non-bool/non-float) wire validation.
    """
    import json
    import sqlite3
    import pytest

    from cycletithe.scoring import make_commit_hash, verify_u16_wire_parity
    from cycletithe.subnet.protocol import CommitPayload, RevealPayload
    import cycletithe.subnet.validator as val_mod
    from scripts.run_live_testnet_round import execute_dual_validator_consensus_round
    from scripts.sync_scheduled_epoch import select_scheduled_window

    cache_dir = Path(__file__).resolve().parent.parent / ".cache_wasm"
    w_o = type("_WO", (), {"hotkey": type("_H", (), {"ss58_address": "hk-r14-owner"})()})()
    w_v = type("_WV", (), {"hotkey": type("_H", (), {"ss58_address": "hk-r14-val1"})()})()

    c_seed = CycleTitheChainClient(network="test", netuid=673, offline=True)
    v_seed = CycleTitheValidator(chain=c_seed, db_path=tmp_path / "seed14.db", cache_dir=cache_dir)
    v_seed.startup_check()
    ref_wasm_map = dict(v_seed.ref_wasm)

    def _make_chain(submit_fn, commits_list=None):
        ch = CycleTitheChainClient(network="test", netuid=673, offline=False)
        ch.finalized_block = lambda: 150  # type: ignore[method-assign]
        ch.block_hash = lambda blk: "0x" + "12" * 32  # type: ignore[method-assign]
        ch.block_timestamp_s = lambda blk: 1_765_000_000.0  # type: ignore[method-assign]
        ch.read_commitments = lambda hotkeys_to_uids=None, axon_endpoints=None, *, at_block=None: list(commits_list or [])  # type: ignore[method-assign]
        ch.read_metagraph = lambda at_block=None: {"registered_uids": [0, 1, 2, 3], "active_hotkeys": {0: "hk-0", 1: "hk-m1", **{c.uid: c.hotkey for c in (commits_list or [])}}, "axon_endpoints": {}}  # type: ignore[method-assign]
        ch.submit_weights = submit_fn  # type: ignore[method-assign]
        return ch

    exp_rnd = _make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}).pin_drand_round_for_block(110)
    b1 = {"round": exp_rnd, "signature": "cc" * 48, "randomness": "dd" * 32, "bls_verified": True}
    monkeypatch.setattr(val_mod, "verify_drand_beacon", lambda b, **kw: dict(b))

    # --- 1. Unilateral broadcast blocked on BOTH staged peer 1 AND unstaged peer 2 after partial crash! ---
    honest_src = (Path(__file__).resolve().parent.parent / "tasks" / "rle_delta_codec" / "miners" / "honest_v1.rs").read_text(encoding="utf-8")
    ch_h = make_commit_hash(honest_src.encode("utf-8"), "hk-m1", b"s14", netuid=673, task_id="rle_delta_codec", epoch=1)
    cp_h = CommitPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch_h, commit_block=105, epoch=1)
    rv_h = RevealPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch_h, salt="s14", kernel_rs=honest_src, commit_block=105, reveal_after_block=110)

    dec_path = tmp_path / "paired_decision_ep1.json"
    journal_path = tmp_path / "paired_stage_journal_ep1.json"
    db_o = tmp_path / "a_r14_owner.db"
    db_v = tmp_path / "b_r14_val1.db"
    rpcs = {"o": 0, "v": 0}
    c_o = _make_chain(lambda *a, **k: (rpcs.__setitem__("o", rpcs["o"] + 1), {"outcome": "submitted", "success": True})[1], [cp_h])
    c_v = _make_chain(lambda *a, **k: (rpcs.__setitem__("v", rpcs["v"] + 1), {"outcome": "submitted", "success": True})[1], [cp_h])
    v_o = CycleTitheValidator(chain=c_o, wallet=w_o, db_path=db_o, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1"})
    v_v = CycleTitheValidator(chain=c_v, wallet=w_v, db_path=db_v, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1"})
    v_o.ref_wasm = dict(ref_wasm_map)
    v_v.ref_wasm = dict(ref_wasm_map)

    v_v.stage_prepared_epoch = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("crash_before_peer2_stage"))  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="crash_before_peer2_stage"):
        execute_dual_validator_consensus_round(
            v_o, v_v, epoch=1, commit_start_block=100, deadline_block=110, pinned_round=exp_rnd,
            drand_beacon=b1, reveals={ch_h: rv_h}, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"},
            decision_path=dec_path,
        )
    assert v_o._max_sealed_epoch() == 1 and v_v._max_sealed_epoch() == 0
    assert not dec_path.exists() and journal_path.exists()

    # Restart BOTH as ordinary standalone validators (`paired_decision_path=None`):
    # NEITHER staged peer 1 NOR unstaged peer 2 may unilaterally broadcast, AND unstaged peer 2
    # MUST NOT even seal a conflicting write-once `ready` row on standalone restart!
    v_o_alone = CycleTitheValidator(chain=c_o, wallet=w_o, db_path=db_o, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1"})
    v_v_alone = CycleTitheValidator(chain=c_v, wallet=w_v, db_path=db_v, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1"})
    v_o_alone.ref_wasm = dict(ref_wasm_map)
    v_v_alone.ref_wasm = dict(ref_wasm_map)
    with pytest.raises(RuntimeError, match="paired_decision_missing"):
        v_o_alone.run_epoch(epoch=1, drand_beacon=b1, reveals={ch_h: rv_h}, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd, dry_run=False)
    with pytest.raises(RuntimeError, match="paired_staging_requires_coordinated_round"):
        v_v_alone.run_epoch(epoch=1, drand_beacon=b1, reveals={ch_h: rv_h}, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd, dry_run=False)
    assert v_v_alone._max_sealed_epoch() == 0
    assert rpcs == {"o": 0, "v": 0}

    # --- 4. Tampered journal champion blob MUST raise fail-closed (NEVER silently fall back to miners!) ---
    orig_journal = journal_path.read_text(encoding="utf-8")
    tampered_j = json.loads(orig_journal)
    v_key = str(db_v.resolve())
    tampered_j["entries"][v_key]["champion_wasm_hex"]["rle_delta_codec"] = "00" * 16
    journal_path.write_text(json.dumps(tampered_j), encoding="utf-8")
    v_v_tam = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_v, db_path=tmp_path / "b_tamper_test.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_v_tam.ref_wasm = dict(ref_wasm_map)
    with pytest.raises(ValueError, match="journal_champion_hash_mismatch"):
        v_v_tam.import_journaled_preparation(
            tampered_j["entries"][v_key], epoch=1, commit_start_block=100, commit_deadline_block=110,
            expected_manifest_digest=tampered_j["epoch_manifest_digest"],
        )
    # Restore valid journal & verify corrupt paired policy raises instead of returning None
    journal_path.write_text(orig_journal, encoding="utf-8")
    db_corrupt = tmp_path / "corrupt_pol.db"
    db_corrupt.write_bytes(db_v.read_bytes())
    with sqlite3.connect(db_corrupt) as conn:
        conn.execute("UPDATE meta SET value = '{bad json' WHERE key = 'paired_policy_json'")
    v_corrupt = CycleTitheValidator(chain=c_v, wallet=w_v, db_path=db_corrupt, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    with pytest.raises(RuntimeError, match="corrupt_paired_policy_metadata"):
        v_corrupt._load_paired_roster(1)

    # --- 2. TWO compile-time bombs + ONE honest commit settle cleanly in ONE runner invocation! ---
    bomb_a = "#[allow(long_running_const_eval)]\nconst _: u64 = { let mut i = 0u64; while i < u64::MAX { i += 1; } i };\npub fn solve(_i: &[u8], _o: &mut Vec<u8>) {}\n"
    bomb_b = "#[allow(long_running_const_eval)]\nconst _: u64 = { let mut j = 1u64; while j < u64::MAX { j += 1; } j };\npub fn solve(_i: &[u8], _o: &mut Vec<u8>) {}\n"
    ch_ba = make_commit_hash(bomb_a.encode("utf-8"), "hk-ba", b"ba14", netuid=673, task_id="rle_delta_codec", epoch=1)
    ch_bb = make_commit_hash(bomb_b.encode("utf-8"), "hk-bb", b"bb14", netuid=673, task_id="rle_delta_codec", epoch=1)
    cp_ba = CommitPayload(hotkey="hk-ba", uid=2, task_id="rle_delta_codec", commit_hash=ch_ba, commit_block=103, epoch=1)
    cp_bb = CommitPayload(hotkey="hk-bb", uid=4, task_id="rle_delta_codec", commit_hash=ch_bb, commit_block=104, epoch=1)
    rv_ba = RevealPayload(hotkey="hk-ba", uid=2, task_id="rle_delta_codec", commit_hash=ch_ba, salt="ba14", kernel_rs=bomb_a, commit_block=103, reveal_after_block=110)
    rv_bb = RevealPayload(hotkey="hk-bb", uid=4, task_id="rle_delta_codec", commit_hash=ch_bb, salt="bb14", kernel_rs=bomb_b, commit_block=104, reveal_after_block=110)

    tb_dir = tmp_path / "twobomb"
    tb_dir.mkdir()
    c_2b_o = _make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}, [cp_ba, cp_bb, cp_h])
    c_2b_v = _make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}, [cp_ba, cp_bb, cp_h])
    v_2bo = CycleTitheValidator(chain=c_2b_o, wallet=w_o, db_path=tb_dir / "twobomb_o.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-ba", "hk-bb", "hk-m1"}, compile_timeout_sec=2)
    v_2bv = CycleTitheValidator(chain=c_2b_v, wallet=w_v, db_path=tb_dir / "twobomb_v.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-ba", "hk-bb", "hk-m1"}, compile_timeout_sec=2)
    v_2bo.ref_wasm = dict(ref_wasm_map)
    v_2bv.ref_wasm = dict(ref_wasm_map)
    r2o, r2v = execute_dual_validator_consensus_round(
        v_2bo, v_2bv, epoch=1, commit_start_block=100, deadline_block=110, pinned_round=exp_rnd,
        drand_beacon=b1, reveals={ch_ba: rv_ba, ch_bb: rv_bb, ch_h: rv_h},
        active_uids=[0, 1, 2, 4], active_hotkeys={0: "hk-0", 1: "hk-m1", 2: "hk-ba", 4: "hk-bb"},
        decision_path=tb_dir / "twobomb_dec.json",
    )
    assert r2o["epoch_manifest_digest"] == r2v["epoch_manifest_digest"]
    ts_map = {row[0]: row[3] for row in r2o["manifest_body"]["terminal_seen"]}
    assert ts_map[ch_ba] == "compile_budget_exceeded" and ts_map[ch_bb] == "compile_budget_exceeded"
    assert [r["reason"] for r in r2o["rejections"] if r["uid"] in (2, 4)] == ["compile_budget_exceeded"] * 2
    assert len(r2o["advances"]) == 1 and r2o["advances"][0]["uid"] == 1
    assert float(r2o["weights"]["1"]) > 0.0 and float(r2o["weights"]["2"]) == 0.0 and float(r2o["weights"]["4"]) == 0.0

    # --- 3. Legitimately published future window & durable journal MUST resume after pre-seal abort! ---
    published_win = {"epoch": 5, "announced_at_block": 8_638_900, "commit_start_block": 8_638_902, "commit_deadline_block": 8_638_922}
    with pytest.raises(RuntimeError, match="unverified_window_mirror"):
        select_scheduled_window(
            target_ep=5, is_recovery=False, sealed_window=None, persisted_window=published_win,
            finalized_block=8_639_000, current_block=8_639_005, isolated_worker_configured=True,
        )
    j_resumed = select_scheduled_window(
        target_ep=5, is_recovery=False, sealed_window=None, persisted_window=None,
        finalized_block=8_639_000, current_block=8_639_005, journal_window=(8_638_902, 8_638_922),
    )
    assert j_resumed["commit_start_block"] == 8_638_902 and j_resumed["recovery"] is True

    # --- 5. Exact millionth-unit integer simplex & strict integer wire checks (no bool/float coercion) ---
    with pytest.raises(ValueError, match="off_grid_simplex_weight"):
        verify_u16_wire_parity({0: 0.6000004, 1: 0.3999996}, [0, 1], require_sealed=False)
    with pytest.raises(ValueError, match="non_simplex_weight_vector"):
        verify_u16_wire_parity({0: 0.600000, 1: 0.399999}, [0, 1], require_sealed=False)
    with pytest.raises(ValueError, match="wire_u16_invalid_uid_entry"):
        verify_u16_wire_parity({0: 1.0}, [0], {"uids": [False], "values": [65535]}, require_sealed=True)
    with pytest.raises(ValueError, match="wire_u16_invalid_val_entry"):
        verify_u16_wire_parity({0: 1.0}, [0], {"uids": [0], "values": [65535.0]}, require_sealed=True)


def test_r15_scheduler_journal_writeonce_window_raw_types_and_status_fsm(tmp_path: Path, monkeypatch) -> None:
    """Verify Round-15 P0/P1 closures across BOTH Claude Fable 5.2 and GPT-6.2 Astra:
    1. Real runner-written stage journal (`deadline_block` key) parses cleanly through
       `sync_scheduled_epoch.load_stage_journal_window` + write-once SQLite `scheduled_windows`
       + `GET /api/window`, and corrupt legacy announcement fails closed.
    2. Corrupt persisted roster on already-staged peer 2 blocks BEFORE decision commit & BEFORE
       owner RPC (zero RPCs on both peers); empty/NULL `meta['paired_policy_json']` fails closed
       and is NOT silently overwritten.
    3. Typed `SandboxInfraError(canary_eligible=False, streams_complete=False)` (incomplete timeout
       stream) performs ZERO canary compiles and records ZERO rows in `compile_strikes`.
    4. Raw JSON weight keys & value types rejected BEFORE coercion (booleans, strings, '01');
       live `chain.submit_weights` rejects bool UIDs BEFORE `int()` coercion.
    5. Unknown/empty/NULL `submission_status` fails closed with ZERO RPCs; conditional SQL transition
       only permits `ready`/`failed` -> `pending` (`rowcount == 1`).
    6. Unconditional non-genesis `parent_manifest_digest` CAS; unhashed `evaluations` rows do NOT
       hydrate authoritative `seen_commit_epochs`.
    """
    import json
    import sqlite3
    import pytest
    from fastapi.testclient import TestClient

    from cycletithe.sandbox import SandboxInfraError
    from cycletithe.scoring import make_commit_hash, parse_and_verify_manifest_weights
    from cycletithe.subnet.protocol import CommitPayload, RevealPayload
    import cycletithe.subnet.validator as val_mod
    from scripts.run_live_testnet_round import execute_dual_validator_consensus_round
    from scripts.sync_scheduled_epoch import commit_or_load_scheduled_window, load_stage_journal_window
    import web.app as web_app

    cache_dir = Path(__file__).resolve().parent.parent / ".cache_wasm"
    w_o = type("_WO", (), {"hotkey": type("_H", (), {"ss58_address": "hk-r15-owner"})()})()
    w_v = type("_WV", (), {"hotkey": type("_H", (), {"ss58_address": "hk-r15-val1"})()})()

    c_seed = CycleTitheChainClient(network="test", netuid=673, offline=True)
    v_seed = CycleTitheValidator(chain=c_seed, db_path=tmp_path / "seed15.db", cache_dir=cache_dir)
    v_seed.startup_check()
    ref_wasm_map = dict(v_seed.ref_wasm)

    def _make_chain(submit_fn, commits_list=None):
        ch = CycleTitheChainClient(network="test", netuid=673, offline=False)
        ch.finalized_block = lambda: 150  # type: ignore[method-assign]
        ch.block_hash = lambda blk: "0x" + "56" * 32  # type: ignore[method-assign]
        ch.block_timestamp_s = lambda blk: 1_765_000_000.0  # type: ignore[method-assign]
        ch.read_commitments = lambda hotkeys_to_uids=None, axon_endpoints=None, *, at_block=None: list(commits_list or [])  # type: ignore[method-assign]
        ch.submit_weights = submit_fn  # type: ignore[method-assign]
        return ch

    exp_rnd = _make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}).pin_drand_round_for_block(110)
    b1 = {"round": exp_rnd, "signature": "ee" * 48, "randomness": "ff" * 32, "bls_verified": True}
    monkeypatch.setattr(val_mod, "verify_drand_beacon", lambda b, **kw: dict(b))

    # --- 1. Real runner-written journal parsed by scheduler + write-once SQLite `scheduled_windows` + `/api/window` ---
    j_dir = tmp_path / "j_flow"
    j_dir.mkdir()
    dec_j = j_dir / "paired_decision_ep1.json"
    j_file = j_dir / "paired_stage_journal_ep1.json"
    v_jo = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_o, db_path=j_dir / "a_o.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_jv = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_v, db_path=j_dir / "b_v.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_jo.ref_wasm = dict(ref_wasm_map)
    v_jv.ref_wasm = dict(ref_wasm_map)
    v_jv.stage_prepared_epoch = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("halt_after_journal"))  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="halt_after_journal"):
        execute_dual_validator_consensus_round(
            v_jo, v_jv, epoch=1, commit_start_block=100, deadline_block=110, pinned_round=exp_rnd,
            drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, decision_path=dec_j,
        )
    assert j_file.exists()
    # Scheduler MUST parse runner's real `"deadline_block"` key cleanly!
    parsed_jw = load_stage_journal_window(j_file, 1)
    assert parsed_jw == (100, 110)

    # Write-once SQLite `scheduled_windows` serializes publication and `/api/window` serves it directly
    win_db = j_dir / "scheduled_windows.db"
    w_first = commit_or_load_scheduled_window(
        win_db, network="test", netuid=673, target_ep=1, is_recovery=True,
        sealed_window=None, journal_window=parsed_jw, finalized_block=150, current_block=155,
        isolated_worker_configured=False,
    )
    w_second = commit_or_load_scheduled_window(
        win_db, network="test", netuid=673, target_ep=1, is_recovery=False,
        sealed_window=None, journal_window=None, finalized_block=999999, current_block=999999,
        isolated_worker_configured=True,
    )
    assert w_first["commit_start_block"] == w_second["commit_start_block"] == 100
    assert w_first["commit_deadline_block"] == w_second["commit_deadline_block"] == 110
    monkeypatch.setattr(web_app, "SYNC_WINDOW_DB_PATH", win_db)
    monkeypatch.setattr(web_app, "SYNC_WINDOW_PATH", j_dir / "absent_mirror.json")
    tc = TestClient(web_app.app)
    r_win = tc.get("/api/window")
    assert r_win.status_code == 200 and r_win.json()["commit_deadline_block"] == 110

    # Corrupt legacy window file MUST fail closed instead of silently picking a replacement window!
    corrupt_wfile = j_dir / "corrupt_sync_window.json"
    corrupt_wfile.write_text("{corrupt", encoding="utf-8")
    with pytest.raises(Exception):
        commit_or_load_scheduled_window(
            j_dir / "win_corrupt.db", network="test", netuid=673, target_ep=2, is_recovery=False,
            sealed_window=None, journal_window=None, finalized_block=200, current_block=205,
            isolated_worker_configured=False, legacy_window_file=corrupt_wfile,
        )

    # --- 2. Corrupt roster on already-staged peer 2 blocks BEFORE decision & BEFORE owner RPC! ---
    cr_dir = tmp_path / "corrupt_peer2"
    cr_dir.mkdir()
    cr_dec = cr_dir / "paired_decision_ep1.json"
    cr_rpcs = {"o": 0, "v": 0}
    c_cro = _make_chain(lambda *a, **k: (cr_rpcs.__setitem__("o", cr_rpcs["o"] + 1), {"outcome": "submitted", "success": True})[1])
    c_crv = _make_chain(lambda *a, **k: (cr_rpcs.__setitem__("v", cr_rpcs["v"] + 1), {"outcome": "submitted", "success": True})[1])
    v_cro = CycleTitheValidator(chain=c_cro, wallet=w_o, db_path=cr_dir / "a_o.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_crv = CycleTitheValidator(chain=c_crv, wallet=w_v, db_path=cr_dir / "b_v.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_cro.ref_wasm = dict(ref_wasm_map)
    v_crv.ref_wasm = dict(ref_wasm_map)
    # Stage BOTH cleanly under coordinated dual locks first, then corrupt ONLY peer 2's stored epoch roster
    from cycletithe.subnet.validator import bind_paired_validators, coordinated_paired_locks

    bind_paired_validators([v_cro, v_crv], cr_dir)
    po = v_cro.prepare_epoch(epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd)
    pv = v_crv.prepare_epoch(epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd)
    with coordinated_paired_locks([v_cro, v_crv]) as cr_grant:
        v_cro.stage_prepared_epoch(po["prep_id"], assume_locked=True, paired_peer_dbs=[cr_dir / "a_o.db", cr_dir / "b_v.db"], paired_decision_path=cr_dec, paired_lock_grant=cr_grant)
        v_crv.stage_prepared_epoch(pv["prep_id"], assume_locked=True, paired_peer_dbs=[cr_dir / "a_o.db", cr_dir / "b_v.db"], paired_decision_path=cr_dec, paired_lock_grant=cr_grant)
    with sqlite3.connect(cr_dir / "b_v.db") as conn:
        conn.execute("UPDATE epochs SET paired_roster_json = '{bad_roster' WHERE epoch = 1")
    with pytest.raises(RuntimeError, match="corrupt_paired_roster_metadata"):
        execute_dual_validator_consensus_round(
            v_cro, v_crv, epoch=1, commit_start_block=100, deadline_block=110, pinned_round=exp_rnd,
            drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, decision_path=cr_dec,
        )
    assert not cr_dec.exists() and cr_rpcs == {"o": 0, "v": 0}

    # Empty/NULL `meta['paired_policy_json']` row MUST raise (NOT treated as absent or overwritten!)
    db_emp = tmp_path / "empty_pol.db"
    db_emp_other = tmp_path / "empty_pol_other.db"
    v_emp = CycleTitheValidator(chain=c_cro, wallet=w_o, db_path=db_emp, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_emp_other = CycleTitheValidator(chain=c_crv, wallet=w_v, db_path=db_emp_other, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    with sqlite3.connect(db_emp) as conn:
        conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('paired_policy_json', '')")
    with pytest.raises(RuntimeError, match="corrupt_paired_policy_metadata"):
        v_emp._load_db_paired_policy()
    with pytest.raises(RuntimeError, match="corrupt_paired_policy_metadata"):
        bind_paired_validators([v_emp, v_emp_other], tmp_path)

    # --- 3. Incomplete timeout stream -> ZERO canary compiles and ZERO strike rows! ---
    hon_src = (Path(__file__).resolve().parent.parent / "tasks" / "rle_delta_codec" / "miners" / "honest_v1.rs").read_text(encoding="utf-8")
    ch_inc = make_commit_hash(hon_src.encode("utf-8"), "hk-m1", b"inc15", netuid=673, task_id="rle_delta_codec", epoch=1)
    cp_inc = CommitPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch_inc, commit_block=105, epoch=1)
    rv_inc = RevealPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch_inc, salt="inc15", kernel_rs=hon_src, commit_block=105, reveal_after_block=110)
    db_inc = tmp_path / "inc_stream.db"
    v_inc = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}, [cp_inc]), wallet=w_o, db_path=db_inc, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1"})
    v_inc.ref_wasm = dict(ref_wasm_map)
    compile_calls = {"n": 0}

    def _incomplete_timeout(*a, **kw):
        compile_calls["n"] += 1
        raise SandboxInfraError("cargo_timeout:incomplete_stream", canary_eligible=False, streams_complete=False)

    with monkeypatch.context() as mp:
        mp.setattr(val_mod, "compile_kernel_to_wasm", _incomplete_timeout)
        with pytest.raises(SandboxInfraError, match="incomplete_stream"):
            v_inc.run_epoch(epoch=1, drand_beacon=b1, reveals={ch_inc: rv_inc}, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd, dry_run=False)
    assert compile_calls["n"] == 1  # ZERO canary compile invoked!
    with sqlite3.connect(db_inc) as conn:
        assert conn.execute("SELECT COUNT(*) FROM compile_strikes").fetchone()[0] == 0

    # --- 4. Raw JSON weight type checks BEFORE coercion ---
    for bad_w in ({"0": True}, {"0": "1.0"}, {"01": 1.0}):
        with pytest.raises(ValueError):
            parse_and_verify_manifest_weights(bad_w, {"uids": [0], "values": [65535]}, require_sealed=True)
    with pytest.raises(ValueError, match="invalid_uid_value"):
        CycleTitheChainClient(network="test", netuid=673, offline=False).submit_weights(w_o, [True], [1.0], dry_run=False)

    # --- 5. Unknown / NULL / empty submission_status fails closed with ZERO RPCs ---
    db_fsm = tmp_path / "fsm_unknown.db"
    fsm_rpcs = {"n": 0}
    v_fsm = CycleTitheValidator(chain=_make_chain(lambda *a, **k: (fsm_rpcs.__setitem__("n", fsm_rpcs["n"] + 1), {"outcome": "submitted", "success": True})[1]), wallet=w_o, db_path=db_fsm, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_fsm.ref_wasm = dict(ref_wasm_map)
    p_fsm = v_fsm.prepare_epoch(epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd)
    v_fsm.stage_prepared_epoch(p_fsm["prep_id"])
    for bad_st in (None, "", "mystery_state"):
        with sqlite3.connect(db_fsm) as conn:
            conn.execute("UPDATE epochs SET submission_status = ? WHERE epoch = 1", (bad_st,))
        with pytest.raises(RuntimeError, match="unknown_submission_status"):
            v_fsm.broadcast_staged_epoch(1, commit_start_block=100, commit_deadline_block=110, dry_run=False)
    assert fsm_rpcs["n"] == 0

    # --- 6. Unconditional non-genesis parent_manifest_digest CAS & NO unhashed evaluations hydration ---
    # Seed a valid sealed Epoch 1 first (empty-tip residual rows are strictly rejected inside `_init_db()`),
    # then verify an unhashed `evaluations` row does NOT hydrate authoritative `seen_commit_epochs`.
    db_hy = tmp_path / "no_eval_hydrate.db"
    v_hy = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_o, db_path=db_hy, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_hy.ref_wasm = dict(ref_wasm_map)
    v_hy.run_epoch(epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd, dry_run=False)
    with sqlite3.connect(db_hy) as conn:
        conn.execute(
            "INSERT INTO evaluations (epoch, task_id, uid, hotkey, commit_hash, parity_ok, mean_log_gain, min_log_gain, accepted_gate, reject_reason, cand_costs_json, cand_fuel_sum, ref_fuel_sum, peak_pages) "
            "VALUES (1, 'rle_delta_codec', 1, 'hk-m1', 'ff' || '00', 1, 0.1, 0.1, 1, '', '[]', 1, 1, 1)"
        )
    v_hy2 = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_o, db_path=db_hy, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    assert "ff00" not in v_hy2.seen_commit_epochs

    # Non-genesis parent with empty epoch_manifest_digest MUST raise missing_parent_manifest_digest!
    db_mp = tmp_path / "missing_parent_dig.db"
    v_mp = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_o, db_path=db_mp, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    with sqlite3.connect(db_mp) as conn:
        conn.execute(
            "INSERT INTO epochs (epoch, drand_round, drand_sig, audit_digest, w_burn, receipt_json, created_at, deadline_block, submission_status, submit_result_json, u16_weights_json) "
            "VALUES (1, ?, 'aa', 'bb', 1.0, ?, 0.0, 110, 'submitted', '{}', '{}')",
            (exp_rnd, json.dumps({"epoch": 1, "epoch_manifest_digest": ""})),
        )
    with pytest.raises(RuntimeError, match="missing_parent_manifest_digest"):
        v_mp._persist_epoch_atomic(
            summary={
                "epoch": 2, "drand": {"round": exp_rnd, "signature": "aa"}, "audit_digest": "bb", "w_burn": 1.0,
                "evaluations": [], "manifest_body": {"epoch": 2, "parent_manifest_digest": "", "weights": {"0": 1.0}, "u16_weights": {"uids": [0], "values": [65535]}},
            },
            epoch_advances=[], hotkey_cooldowns={}, champion_wasm={}, champion_archive={}, paid_binaries={},
            terminal_seen={}, active_hotkeys={}, expected_parent_epoch=1,
        )


def test_r16_paired_eligibility_atomic_policy_hydration_window_and_miner_contract(tmp_path: Path, monkeypatch) -> None:
    """Verify Round-16 P0/P1 & Fable P2 closures:
    1. P0: Invalid live submission_status on peer 2 (`dry_run`, `mystery_state`, `""`, NULL) aborts
       BEFORE `write_paired_decision` with NO decision file and ZERO submissions on EITHER client;
       dead `_update_submission_status` deleted; zero `or "submitted"` coercion in validator & scheduler.
    2. P1: Atomic multi-DB `bind_paired_validators` rolls back BOTH DBs on peer conflict; single-lock
       paired staging (`stage_prepared_epoch` without active `coordinated_paired_locks`) rejected;
       broadcast `paired_decision_path` override mismatch rejected; `require_paired_policy=True` enforced.
    3. P1: Restart `_hydrate_from_db` detects tampered `advances`, `seen_commits`, and `paid_binaries`
       against verified `manifest_body` seals; `_persist_epoch_atomic` rejects missing/bool manifest `epoch`.
    4. P1: Scheduler rejects falsy `"deadline_block": 0`, malformed same-epoch legacy dicts, and
       conflicting recovery windows; `/api/window` filters by `(network, netuid)` and never serves
       uncommitted JSON mirrors; `miner.load_committed_epoch_window` binds to exact SQLite window.
    """
    import json
    import sqlite3
    from types import SimpleNamespace
    import pytest
    from fastapi.testclient import TestClient

    import cycletithe.subnet.validator as val_mod
    import web.app as web_app
    from cycletithe.scoring import make_commit_hash
    from cycletithe.subnet.chain import CycleTitheChainClient
    from cycletithe.subnet.miner import load_committed_epoch_window
    from cycletithe.subnet.protocol import CommitPayload, RevealPayload
    from cycletithe.subnet.validator import (
        CycleTitheValidator,
        bind_paired_validators,
        coordinated_paired_locks,
    )
    from scripts.run_live_testnet_round import execute_dual_validator_consensus_round
    from scripts.sync_scheduled_epoch import (
        _load_db_epochs,
        commit_or_load_scheduled_window,
        load_stage_journal_window,
        select_scheduled_window,
    )

    assert not hasattr(CycleTitheValidator, "_update_submission_status")

    cache_dir = Path(__file__).resolve().parent.parent / ".cache_wasm"
    w_o = SimpleNamespace(hotkey=SimpleNamespace(ss58_address="hk-r16-owner"))
    w_v = SimpleNamespace(hotkey=SimpleNamespace(ss58_address="hk-r16-val1"))
    v_ref = CycleTitheValidator(chain=CycleTitheChainClient(offline=True), db_path=tmp_path / "ref.db", cache_dir=cache_dir)
    v_ref.startup_check()
    ref_wasm_map = dict(v_ref.ref_wasm)

    def _make_chain(submit_fn, commits_list=None):
        ch = CycleTitheChainClient(network="test", netuid=673, offline=False)
        ch.current_block = lambda: 130  # type: ignore[method-assign]
        ch.finalized_block = lambda: 120  # type: ignore[method-assign]
        ch.block_hash = lambda blk: "16" * 32  # type: ignore[method-assign]
        ch.block_timestamp_s = lambda blk: 1_765_000_000.0  # type: ignore[method-assign]
        ch.read_commitments = lambda hotkeys_to_uids=None, axon_endpoints=None, *, at_block=None: list(commits_list or [])  # type: ignore[method-assign]
        ch.read_metagraph = lambda at_block=None: {"registered_uids": [0, 1, 2], "active_hotkeys": {0: "hk-0", 1: "hk-m1", **{c.uid: c.hotkey for c in (commits_list or [])}}, "axon_endpoints": {}}  # type: ignore[method-assign]
        ch.submit_weights = submit_fn  # type: ignore[method-assign]
        return ch

    exp_rnd = _make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}).pin_drand_round_for_block(110)
    b1 = {"round": exp_rnd, "signature": "16" * 48, "randomness": "26" * 32, "bls_verified": True}
    monkeypatch.setattr(val_mod, "verify_drand_beacon", lambda b, **kw: dict(b))

    # --- 1. P0: Invalid peer-2 status aborts BEFORE decision file AND with ZERO submissions on BOTH clients! ---
    for bad_peer2_status in ("dry_run", "mystery_state", "", None):
        p0_dir = tmp_path / f"p0_{bad_peer2_status!r}"
        p0_dir.mkdir()
        p0_dec = p0_dir / "paired_decision_ep1.json"
        rpcs = {"o": 0, "v": 0}
        c_o = _make_chain(lambda *a, **k: (rpcs.__setitem__("o", rpcs["o"] + 1), {"outcome": "submitted", "success": True})[1])
        c_v = _make_chain(lambda *a, **k: (rpcs.__setitem__("v", rpcs["v"] + 1), {"outcome": "submitted", "success": True})[1])
        v_o = CycleTitheValidator(chain=c_o, wallet=w_o, db_path=p0_dir / "a_o.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
        v_v = CycleTitheValidator(chain=c_v, wallet=w_v, db_path=p0_dir / "b_v.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
        v_o.ref_wasm = dict(ref_wasm_map)
        v_v.ref_wasm = dict(ref_wasm_map)
        bind_paired_validators([v_o, v_v], p0_dir)
        po = v_o.prepare_epoch(epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd)
        pv = v_v.prepare_epoch(epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd)
        with coordinated_paired_locks([v_o, v_v]) as grant:
            v_o.stage_prepared_epoch(po["prep_id"], assume_locked=True, paired_peer_dbs=[p0_dir / "a_o.db", p0_dir / "b_v.db"], paired_decision_path=p0_dec, paired_lock_grant=grant)
            v_v.stage_prepared_epoch(pv["prep_id"], assume_locked=True, paired_peer_dbs=[p0_dir / "a_o.db", p0_dir / "b_v.db"], paired_decision_path=p0_dec, paired_lock_grant=grant)
        with sqlite3.connect(p0_dir / "b_v.db") as conn:
            conn.execute("UPDATE epochs SET submission_status = ? WHERE epoch = 1", (bad_peer2_status,))
        with pytest.raises(RuntimeError, match="unknown_submission_status|invalid_paired_broadcast_status"):
            execute_dual_validator_consensus_round(
                v_o, v_v, epoch=1, commit_start_block=100, deadline_block=110, pinned_round=exp_rnd,
                drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, decision_path=p0_dec,
            )
        assert not p0_dec.exists() and rpcs == {"o": 0, "v": 0}
        if bad_peer2_status in ("", None, "mystery_state"):
            # Sealed run_epoch & scheduler _load_db_epochs MUST also reject invalid status (NO `or "submitted"`!)
            with pytest.raises(RuntimeError, match="unknown_submission_status"):
                v_v.run_epoch(epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd, dry_run=False)
            with pytest.raises(RuntimeError, match="unknown_submission_status"):
                _load_db_epochs(p0_dir / "b_v.db")

    # --- 2. P1: Atomic multi-DB bind rollback, coordinator-locked staging, decision-path override rejection ---
    pol_dir = tmp_path / "atomic_pol"
    pol_dir.mkdir()
    v_pa = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_o, db_path=pol_dir / "a.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, require_paired_policy=True)
    v_pb = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_v, db_path=pol_dir / "b.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, require_paired_policy=True)
    v_pa.ref_wasm = dict(ref_wasm_map)
    v_pb.ref_wasm = dict(ref_wasm_map)
    # Unbound live validator with require_paired_policy=True MUST refuse execution!
    with pytest.raises(RuntimeError, match="live_validator_requires_bound_paired_policy"):
        v_pa.prepare_epoch(epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd)
    # Corrupt peer B policy -> atomic bind MUST roll back peer A too (neither left partially bound)!
    with sqlite3.connect(pol_dir / "b.db") as conn:
        conn.execute("INSERT INTO meta (key, value) VALUES ('paired_policy_json', '{corrupt')")
    with pytest.raises(RuntimeError, match="corrupt_paired_policy_metadata"):
        bind_paired_validators([v_pa, v_pb], pol_dir)
    assert v_pa._load_db_paired_policy() is None
    # Clean peer B, bind atomically, then verify single-lock paired staging & expired lock grant are rejected!
    with sqlite3.connect(pol_dir / "b.db") as conn:
        conn.execute("DELETE FROM meta WHERE key = 'paired_policy_json'")
    bind_paired_validators([v_pa, v_pb], pol_dir)
    p_a = v_pa.prepare_epoch(epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd)
    with pytest.raises(RuntimeError, match="paired_staging_requires_coordinated_locks"):
        v_pa.stage_prepared_epoch(p_a["prep_id"], paired_peer_dbs=[pol_dir / "a.db", pol_dir / "b.db"], paired_decision_path=pol_dir / "paired_decision_ep1.json")
    with coordinated_paired_locks([v_pa, v_pb]) as expired_grant:
        pass
    assert expired_grant.active is False
    with pytest.raises(RuntimeError, match="paired_staging_requires_coordinated_locks"):
        v_pa.stage_prepared_epoch(p_a["prep_id"], assume_locked=True, paired_peer_dbs=[pol_dir / "a.db", pol_dir / "b.db"], paired_decision_path=pol_dir / "paired_decision_ep1.json", paired_lock_grant=expired_grant)
    # Stage legitimately with active grant, then reject broadcast decision-path override!
    with coordinated_paired_locks([v_pa, v_pb]) as active_grant:
        v_pa.stage_prepared_epoch(p_a["prep_id"], assume_locked=True, paired_peer_dbs=[pol_dir / "a.db", pol_dir / "b.db"], paired_decision_path=pol_dir / "paired_decision_ep1.json", paired_lock_grant=active_grant)
    with pytest.raises(ValueError, match="paired_decision_path_override_mismatch"):
        v_pa.broadcast_staged_epoch(1, commit_start_block=100, commit_deadline_block=110, dry_run=False, paired_decision_path=pol_dir / "forged_decision.json")

    # --- 3. P1: Hydration detects tampered `advances`, `seen_commits`, `paid_binaries` + persist requires manifest `epoch` ---
    hy_dir = tmp_path / "hydrate_verify"
    hy_dir.mkdir()
    hon_src = (Path(__file__).resolve().parent.parent / "tasks" / "rle_delta_codec" / "miners" / "honest_v1.rs").read_text(encoding="utf-8")
    ch_hy = make_commit_hash(hon_src.encode("utf-8"), "hk-m1", b"hy16", netuid=673, task_id="rle_delta_codec", epoch=1)
    cp_hy = CommitPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch_hy, commit_block=105, epoch=1)
    rv_hy = RevealPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch_hy, salt="hy16", kernel_rs=hon_src, commit_block=105, reveal_after_block=110)
    db_ok = hy_dir / "clean.db"
    v_ok = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}, [cp_hy]), wallet=w_o, db_path=db_ok, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1"})
    v_ok.ref_wasm = dict(ref_wasm_map)
    r_ok = v_ok.run_epoch(epoch=1, drand_beacon=b1, reveals={ch_hy: rv_hy}, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd, dry_run=False)
    assert len(r_ok["advances"]) == 1

    # Tamper `advances.delta` without touching `epochs` -> restart MUST fail closed!
    db_tadv = hy_dir / "tamper_adv.db"
    db_tadv.write_bytes(db_ok.read_bytes())
    with sqlite3.connect(db_tadv) as conn:
        conn.execute("UPDATE advances SET delta = delta + 5.0 WHERE epoch = 1")
    with pytest.raises(RuntimeError, match="hydrated_advances_seal_mismatch"):
        CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_o, db_path=db_tadv, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)

    # Delete `seen_commits` row without touching `epochs` -> restart MUST fail closed!
    db_tseen = hy_dir / "tamper_seen.db"
    db_tseen.write_bytes(db_ok.read_bytes())
    with sqlite3.connect(db_tseen) as conn:
        conn.execute("DELETE FROM seen_commits")
    with pytest.raises(RuntimeError, match="hydrated_seen_commits_seal_mismatch"):
        CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_o, db_path=db_tseen, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)

    # Clear `paid_binaries` without touching `epochs` -> live restart MUST fail closed!
    db_tpb = hy_dir / "tamper_pb.db"
    db_tpb.write_bytes(db_ok.read_bytes())
    with sqlite3.connect(db_tpb) as conn:
        conn.execute("DELETE FROM paid_binaries")
    with pytest.raises(RuntimeError, match="hydrated_paid_binaries_seal_mismatch"):
        CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_o, db_path=db_tpb, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)

    # `_persist_epoch_atomic` rejects manifest_body missing `"epoch"` or bool `"epoch"`!
    db_noep = hy_dir / "no_manifest_epoch.db"
    v_noep = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_o, db_path=db_noep, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    for bad_mb in (
        {"weights": {"0": 1.0}, "u16_weights": {"uids": [0], "values": [65535]}},
        {"epoch": True, "weights": {"0": 1.0}, "u16_weights": {"uids": [0], "values": [65535]}},
    ):
        with pytest.raises(RuntimeError, match="persist_requires_verified_manifest_body"):
            v_noep._persist_epoch_atomic(
                summary={"epoch": 1, "drand": {"round": exp_rnd, "signature": "aa"}, "audit_digest": "bb", "w_burn": 1.0, "evaluations": [], "manifest_body": bad_mb},
                epoch_advances=[], hotkey_cooldowns={}, champion_wasm={}, champion_archive={}, paid_binaries={},
                terminal_seen={}, active_hotkeys={}, expected_parent_epoch=0,
            )

    # --- 4. P1: Unified window contract across scheduler, `/api/window`, and miner CLI ---
    j_falsy = tmp_path / "falsy_deadline_journal.json"
    j_falsy.write_text(json.dumps({"epoch": 1, "commit_start_block": 100, "deadline_block": 0, "commit_deadline_block": 110}), encoding="utf-8")
    with pytest.raises(RuntimeError, match="corrupt_stage_journal_window"):
        load_stage_journal_window(j_falsy, 1)

    malformed_leg = tmp_path / "malformed_legacy.json"
    malformed_leg.write_text(json.dumps({"epoch": 2, "commit_start_block": "bad"}), encoding="utf-8")
    with pytest.raises(RuntimeError, match="corrupt_persisted_window"):
        commit_or_load_scheduled_window(
            tmp_path / "w_mal.db", network="test", netuid=673, target_ep=2, is_recovery=False,
            sealed_window=None, journal_window=None, finalized_block=200, current_block=205,
            isolated_worker_configured=False, legacy_window_file=malformed_leg,
        )

    with pytest.raises(RuntimeError, match="conflicting_window_records"):
        select_scheduled_window(
            target_ep=2, is_recovery=True, sealed_window=(100, 110), persisted_window=None,
            finalized_block=120, current_block=125, journal_window=(100, 120),
        )

    # `/api/window` filters strictly by `(network, netuid)` and NEVER serves uncommitted JSON mirrors
    wdb = tmp_path / "net_filter_windows.db"
    commit_or_load_scheduled_window(
        wdb, network="finney", netuid=673, target_ep=1, is_recovery=False,
        sealed_window=None, journal_window=None, finalized_block=500, current_block=505,
        isolated_worker_configured=False,
    )
    uncommitted_mirror = tmp_path / "uncommitted_sync_window.json"
    uncommitted_mirror.write_text(json.dumps({"epoch": 99, "commit_start_block": 900, "commit_deadline_block": 920}), encoding="utf-8")
    monkeypatch.setattr(web_app, "SYNC_WINDOW_DB_PATH", wdb)
    monkeypatch.setattr(web_app, "SYNC_WINDOW_PATH", uncommitted_mirror)
    monkeypatch.setattr(web_app, "SYNC_WINDOW_NETWORK", "test")
    monkeypatch.setattr(web_app, "SYNC_WINDOW_NETUID", 673)
    tc = TestClient(web_app.app)
    r_unann = tc.get("/api/window")
    assert r_unann.status_code == 200 and r_unann.json()["announced"] is False

    # Miner helper binds strictly to committed `(network, netuid, epoch, start, deadline)` record
    mw = load_committed_epoch_window(network="finney", netuid=673, epoch=1, window_db=wdb)
    assert mw["commit_start_block"] == 507 and mw["commit_deadline_block"] == 527
    with pytest.raises(RuntimeError, match="committed_window_not_found"):
        load_committed_epoch_window(network="test", netuid=673, epoch=1, window_db=wdb)


def test_r17_strict_flags_rollback_journal_legacy_cutoff_and_window_bounds(tmp_path: Path, monkeypatch) -> None:
    """Verify Round-17 P0/P1 & Fable P2 closures:
    1. P0: Strict `bool` flag typing on `commit_prepared_epoch` / `run_epoch` / `broadcast_staged_epoch`
       rejects falsy non-bool `persist=0`/`""` & `dry_run=0` with ZERO live RPCs; live non-persistent
       branch is strictly preview-only by construction.
    2. P1 + P2-e: Standalone `persist_paired_policy` deleted; `bind_paired_validators` enforces rollback
       journal mode (rejects WAL with zero writes to either DB) + `synchronous >= FULL`; fresh paired
       staging requires an already-bound policy (`paired_staging_requires_bound_policy`); paired runner
       binds atomically BEFORE `check_parent_ready` even with `require_paired_policy=True`.
    3. P1 + P2-a: Explicit `legacy_manifest_cutoff_epoch` checkpoint blocks stripping `manifest_body` on
       modern seals (`hydrated_missing_manifest_body`) and blocks parent digest strip on non-tip epochs
       (`hydrated_parent_chain_mismatch`); `seen_commits` verifies full 5-tuple `(commit_hash, epoch, task_id, hotkey, outcome)`.
    4. P1 + P2-c: Single committed-window resolver (`resolve_live_committed_window`, `commit_or_load_scheduled_window`)
       treats overrides strictly as equality assertions; `CycleTitheMiner.prepare_and_commit` enforces
       `[commit_start_block, commit_deadline_block]` BEFORE posting any commitment.
    """
    import json
    import sqlite3
    from types import SimpleNamespace
    import pytest

    import cycletithe.subnet.validator as val_mod
    from cycletithe.scoring import make_commit_hash
    from cycletithe.subnet.chain import CycleTitheChainClient
    from cycletithe.subnet.miner import CycleTitheMiner
    from cycletithe.subnet.protocol import CommitPayload, RevealPayload
    from cycletithe.subnet.validator import (
        CycleTitheValidator,
        bind_paired_validators,
        coordinated_paired_locks,
    )
    from cycletithe.subnet.window import commit_or_load_scheduled_window, resolve_live_committed_window
    from scripts.run_live_testnet_round import execute_dual_validator_consensus_round

    assert not hasattr(CycleTitheValidator, "persist_paired_policy")

    cache_dir = Path(__file__).resolve().parent.parent / ".cache_wasm"
    w_o = SimpleNamespace(hotkey=SimpleNamespace(ss58_address="hk-r17-owner"))
    w_v = SimpleNamespace(hotkey=SimpleNamespace(ss58_address="hk-r17-val1"))
    v_ref = CycleTitheValidator(chain=CycleTitheChainClient(offline=True), db_path=tmp_path / "ref.db", cache_dir=cache_dir)
    v_ref.startup_check()
    ref_wasm_map = dict(v_ref.ref_wasm)

    def _make_chain(submit_fn, commits_list=None, cur_blk: int = 130, fin_blk: int = 120):
        ch = CycleTitheChainClient(network="test", netuid=673, offline=False)
        ch.current_block = lambda: cur_blk  # type: ignore[method-assign]
        ch.finalized_block = lambda: fin_blk  # type: ignore[method-assign]
        ch.block_hash = lambda blk: "17" * 32  # type: ignore[method-assign]
        ch.block_timestamp_s = lambda blk: 1_765_000_000.0  # type: ignore[method-assign]
        ch.read_commitments = lambda hotkeys_to_uids=None, axon_endpoints=None, *, at_block=None: list(commits_list or [])  # type: ignore[method-assign]
        ch.read_metagraph = lambda at_block=None: {"registered_uids": [0, 1, 2], "active_hotkeys": {0: "hk-0", 1: "hk-m1", **{c.uid: c.hotkey for c in (commits_list or [])}}, "axon_endpoints": {}}  # type: ignore[method-assign]
        ch.submit_weights = submit_fn  # type: ignore[method-assign]
        return ch

    exp_rnd1 = _make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}).pin_drand_round_for_block(110)
    exp_rnd2 = _make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}).pin_drand_round_for_block(140)
    b1 = {"round": exp_rnd1, "signature": "17" * 48, "randomness": "27" * 32, "bls_verified": True}
    b2 = {"round": exp_rnd2, "signature": "37" * 48, "randomness": "47" * 32, "bls_verified": True}
    monkeypatch.setattr(val_mod, "verify_drand_beacon", lambda b, **kw: dict(b))

    # --- 1. P0: Falsy non-bool `persist=0`/`""` & `dry_run=0` rejected with ZERO live RPCs! ---
    p0_rpcs = {"n": 0}
    c_p0 = _make_chain(lambda *a, **k: (p0_rpcs.__setitem__("n", p0_rpcs["n"] + 1), {"outcome": "submitted", "success": True})[1])
    v_p0 = CycleTitheValidator(chain=c_p0, wallet=w_o, db_path=tmp_path / "p0_flags.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_p0.ref_wasm = dict(ref_wasm_map)
    prep_p0 = v_p0.prepare_epoch(epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd1)
    for bad_persist in (0, "", []):
        with pytest.raises(TypeError, match="invalid_boolean_flag:persist"):
            v_p0.commit_prepared_epoch(prep_p0["prep_id"], dry_run=False, persist=bad_persist)  # type: ignore[arg-type]
        with pytest.raises(TypeError, match="invalid_boolean_flag:persist"):
            v_p0.run_epoch(epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd1, dry_run=False, persist=bad_persist)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="invalid_boolean_flag:dry_run"):
        v_p0.commit_prepared_epoch(prep_p0["prep_id"], dry_run=0)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="live_broadcast_requires_persistence"):
        v_p0.commit_prepared_epoch(prep_p0["prep_id"], dry_run=False, persist=False)
    assert p0_rpcs["n"] == 0 and v_p0._max_sealed_epoch() == 0

    # --- 2. P1 + P2-e: WAL rejection, unbound paired staging rejection, and bind-before-check_parent_ready ---
    wal_dir = tmp_path / "wal_check"
    wal_dir.mkdir()
    v_wa = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_o, db_path=wal_dir / "a.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_wb = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_v, db_path=wal_dir / "b.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_wa.ref_wasm = dict(ref_wasm_map)
    v_wb.ref_wasm = dict(ref_wasm_map)
    # Fresh paired staging on an UNBOUND DB MUST fail even when holding coordinated_paired_locks!
    p_unb = v_wa.prepare_epoch(epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd1)
    with coordinated_paired_locks([v_wa, v_wb]) as unb_grant:
        with pytest.raises(RuntimeError, match="paired_staging_requires_bound_policy"):
            v_wa.stage_prepared_epoch(p_unb["prep_id"], assume_locked=True, paired_peer_dbs=[wal_dir / "a.db", wal_dir / "b.db"], paired_decision_path=wal_dir / "paired_decision_ep1.json", paired_lock_grant=unb_grant)
    # Put peer B into WAL mode -> bind_paired_validators MUST reject with ZERO writes to either DB!
    with sqlite3.connect(wal_dir / "b.db") as conn:
        conn.execute("PRAGMA journal_mode = WAL")
    with pytest.raises(RuntimeError, match="paired_bind_requires_rollback_journal_mode"):
        bind_paired_validators([v_wa, v_wb], wal_dir)
    assert v_wa._load_db_paired_policy() is None and v_wb._load_db_paired_policy() is None

    # Runner binds BEFORE check_parent_ready even when both peers have require_paired_policy=True!
    ord_dir = tmp_path / "bind_order"
    ord_dir.mkdir()
    v_oa = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_o, db_path=ord_dir / "a.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, require_paired_policy=True)
    v_ob = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_v, db_path=ord_dir / "b.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, require_paired_policy=True)
    v_oa.ref_wasm = dict(ref_wasm_map)
    v_ob.ref_wasm = dict(ref_wasm_map)
    ro, rv = execute_dual_validator_consensus_round(
        v_oa, v_ob, epoch=1, commit_start_block=100, deadline_block=110, pinned_round=exp_rnd1,
        drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, decision_path=ord_dir / "paired_decision_ep1.json",
    )
    assert ro["epoch_manifest_digest"] == rv["epoch_manifest_digest"]

    # --- 3. P1 + P2-a: Legacy cutoff blocks stripping modern manifest_body & full 5-tuple seen_commits check ---
    cut_dir = tmp_path / "cutoff_check"
    cut_dir.mkdir()
    hon_src = (Path(__file__).resolve().parent.parent / "tasks" / "rle_delta_codec" / "miners" / "honest_v1.rs").read_text(encoding="utf-8")
    ch1 = make_commit_hash(hon_src.encode("utf-8"), "hk-m1", b"r17a", netuid=673, task_id="rle_delta_codec", epoch=1)
    cp1 = CommitPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch1, commit_block=105, epoch=1)
    rv1 = RevealPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch1, salt="r17a", kernel_rs=hon_src, commit_block=105, reveal_after_block=110)
    db_2ep = cut_dir / "two_ep.db"
    v_2ep = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}, [cp1], cur_blk=160, fin_blk=150), wallet=w_o, db_path=db_2ep, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1"})
    v_2ep.ref_wasm = dict(ref_wasm_map)
    v_2ep.run_epoch(epoch=1, drand_beacon=b1, reveals={ch1: rv1}, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd1, dry_run=False)
    v_2ep.chain.read_commitments = lambda hotkeys_to_uids=None, axon_endpoints=None, *, at_block=None: []  # type: ignore[method-assign]
    v_2ep.run_epoch(epoch=2, drand_beacon=b2, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=120, commit_deadline_block=140, pinned_drand_round=exp_rnd2, dry_run=False)

    # 3a. Stripping `manifest_body` on a modern epoch (> legacy_manifest_cutoff_epoch=0) MUST fail closed!
    db_strip = cut_dir / "strip_modern.db"
    db_strip.write_bytes(db_2ep.read_bytes())
    with sqlite3.connect(db_strip) as conn:
        rj1 = json.loads(conn.execute("SELECT receipt_json FROM epochs WHERE epoch = 1").fetchone()[0])
        rj1.pop("manifest_body", None)
        conn.execute("UPDATE epochs SET receipt_json = ? WHERE epoch = 1", (json.dumps(rj1),))
    with pytest.raises(RuntimeError, match="hydrated_missing_manifest_body"):
        CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_o, db_path=db_strip, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)

    # 3b. Even if cutoff were elevated to 1, stripping epoch 1's digest breaks epoch 2's non-empty parent link!
    db_pstrip = cut_dir / "strip_parent_dig.db"
    db_pstrip.write_bytes(db_2ep.read_bytes())
    with sqlite3.connect(db_pstrip) as conn:
        rj1 = json.loads(conn.execute("SELECT receipt_json FROM epochs WHERE epoch = 1").fetchone()[0])
        rj1.pop("manifest_body", None)
        rj1["epoch_manifest_digest"] = ""
        conn.execute("UPDATE epochs SET receipt_json = ? WHERE epoch = 1", (json.dumps(rj1),))
        conn.execute("UPDATE meta SET value = '1' WHERE key = 'legacy_manifest_cutoff_epoch'")
    with pytest.raises(RuntimeError, match="hydrated_parent_chain_mismatch"):
        CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_o, db_path=db_pstrip, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)

    # 3c. Altering ONLY `seen_commits.outcome` (keeping commit_hash & epoch identical) MUST fail closed!
    db_seen_out = cut_dir / "tamper_seen_outcome.db"
    db_seen_out.write_bytes(db_2ep.read_bytes())
    with sqlite3.connect(db_seen_out) as conn:
        conn.execute("UPDATE seen_commits SET outcome = 'forged_outcome' WHERE commit_hash = ?", (ch1,))
    with pytest.raises(RuntimeError, match="hydrated_seen_commits_seal_mismatch"):
        CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_o, db_path=db_seen_out, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)

    # --- 4. P1 + P2-c: Single committed window resolver & pre-post `[start, deadline]` miner enforcement ---
    wdb17 = tmp_path / "r17_windows.db"
    w_com = commit_or_load_scheduled_window(
        wdb17, network="test", netuid=673, target_ep=1, is_recovery=False,
        sealed_window=None, journal_window=None, finalized_block=190, current_block=195,
        isolated_worker_configured=False, requested_window=(200, 220),
    )
    assert w_com["commit_start_block"] == 200 and w_com["commit_deadline_block"] == 220
    with pytest.raises(RuntimeError, match="scheduled_window_override_mismatch"):
        commit_or_load_scheduled_window(
            wdb17, network="test", netuid=673, target_ep=1, is_recovery=False,
            sealed_window=None, journal_window=None, finalized_block=190, current_block=195,
            isolated_worker_configured=False, requested_window=(200, 215),
        )
    # Miner override deadline differing from committed default DB MUST fail (never bypass DB!)
    with pytest.raises(ValueError, match="window_deadline_override_mismatch"):
        resolve_live_committed_window(
            network="test", netuid=673, epoch=1, default_window_db=wdb17, override_deadline_block=205,
        )
    # Missing committed window DB fails closed by default
    with pytest.raises(ValueError, match="live_participant_requires_committed_window"):
        resolve_live_committed_window(
            network="test", netuid=673, epoch=1, default_window_db=tmp_path / "absent.db",
        )
    # Miner `prepare_and_commit` rejects posting BEFORE window start AND AFTER window close with ZERO posts!
    post_calls = {"n": 0}
    c_early = _make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}, cur_blk=199, fin_blk=195)
    c_early.post_commitment = lambda *a, **k: (post_calls.__setitem__("n", post_calls["n"] + 1), {"success": True})[1]  # type: ignore[method-assign]
    m_early = CycleTitheMiner(uid=1, hotkey="hk-m1", chain=c_early, strategy="honest_v1", cache_dir=cache_dir, reveal_stage_dir=tmp_path / "r17_stage")
    with pytest.raises(ValueError, match="commit_window_not_open_yet"):
        m_early.prepare_and_commit("rle_delta_codec", epoch=1, reveal_after_block=220, commit_window=(200, 220))
    c_late = _make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}, cur_blk=221, fin_blk=219)
    c_late.post_commitment = lambda *a, **k: (post_calls.__setitem__("n", post_calls["n"] + 1), {"success": True})[1]  # type: ignore[method-assign]
    m_late = CycleTitheMiner(uid=1, hotkey="hk-m1", chain=c_late, strategy="honest_v1", cache_dir=cache_dir, reveal_stage_dir=tmp_path / "r17_stage")
    with pytest.raises(ValueError, match="commit_window_already_closed"):
        m_late.prepare_and_commit("rle_delta_codec", epoch=1, reveal_after_block=220, commit_window=(200, 220))
    assert post_calls["n"] == 0


def test_r18_checkpoint_noncircular_seen_runner_post_future_window_and_structural_error(tmp_path: Path, monkeypatch) -> None:
    """Verify Round-18 P1 & Fable P2 closures:
    1. Deleting `legacy_manifest_cutoff_epoch` fails closed (never inferred from absent bodies);
       deleting Epoch 1 from a 2-epoch DB fails closed on Epoch 2's non-genesis parent (`missing_prefix`).
    2. Non-circular `seen_commits` check: rewriting a modern epoch-2 row's `epoch` to legacy epoch `1`
       and mutating `outcome` STILL fails closed with `hydrated_seen_commits_seal_mismatch`.
    3. Live `prepare_and_commit` requires `commit_window`, rejects manual `commit_block`, and checks
       fresh chain height AFTER `select_kernel()` through the real runner helper (`post_runner_miner_commitment`):
       advancing head past deadline DURING `select_kernel()` aborts with ZERO posts.
    4. First window publication requires strictly future start (`first_window_publication_requires_future_start`),
       and `--window-url` rejects non-http(s) schemes (`invalid_window_url_scheme`).
    5. A span-backed candidate `compile_error!("aborting due to custom check")` classifies structurally as
       candidate `cargo_failed` while an unrelated valid miner submission in the same epoch settles cleanly.
    """
    import json
    import sqlite3
    from types import SimpleNamespace
    import pytest

    import cycletithe.subnet.validator as val_mod
    from cycletithe.scoring import make_commit_hash
    from cycletithe.subnet.chain import CycleTitheChainClient
    from cycletithe.subnet.miner import CycleTitheMiner
    from cycletithe.subnet.protocol import CommitPayload, RevealPayload
    from cycletithe.subnet.validator import CycleTitheValidator
    from cycletithe.subnet.window import commit_or_load_scheduled_window, load_committed_epoch_window
    from scripts.run_live_testnet_round import post_runner_miner_commitment

    cache_dir = Path(__file__).resolve().parent.parent / ".cache_wasm"
    w_o = SimpleNamespace(hotkey=SimpleNamespace(ss58_address="hk-r18-owner"))
    v_ref = CycleTitheValidator(chain=CycleTitheChainClient(offline=True), db_path=tmp_path / "ref.db", cache_dir=cache_dir)
    v_ref.startup_check()
    ref_wasm_map = dict(v_ref.ref_wasm)

    def _make_chain(submit_fn, commits_list=None, cur_blk: int = 160, fin_blk: int = 150):
        ch = CycleTitheChainClient(network="test", netuid=673, offline=False)
        ch.current_block = lambda: cur_blk  # type: ignore[method-assign]
        ch.finalized_block = lambda: fin_blk  # type: ignore[method-assign]
        ch.block_hash = lambda blk: "18" * 32  # type: ignore[method-assign]
        ch.block_timestamp_s = lambda blk: 1_765_000_000.0  # type: ignore[method-assign]
        ch.read_commitments = lambda hotkeys_to_uids=None, axon_endpoints=None, *, at_block=None: list(commits_list or [])  # type: ignore[method-assign]
        ch.read_metagraph = lambda at_block=None: {"registered_uids": [0, 1, 2, 3], "active_hotkeys": {0: "hk-0", 1: "hk-m1", **{c.uid: c.hotkey for c in (commits_list or [])}}, "axon_endpoints": {}}  # type: ignore[method-assign]
        ch.submit_weights = submit_fn  # type: ignore[method-assign]
        return ch

    exp_rnd1 = _make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}).pin_drand_round_for_block(110)
    exp_rnd2 = _make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}).pin_drand_round_for_block(140)
    b1 = {"round": exp_rnd1, "signature": "18" * 48, "randomness": "28" * 32, "bls_verified": True}
    b2 = {"round": exp_rnd2, "signature": "38" * 48, "randomness": "48" * 32, "bls_verified": True}
    monkeypatch.setattr(val_mod, "verify_drand_beacon", lambda b, **kw: dict(b))

    # Build a clean 2-epoch live DB where epoch 2 seals a real commit into `seen_commits`
    hon_src = (Path(__file__).resolve().parent.parent / "tasks" / "rle_delta_codec" / "miners" / "honest_v1.rs").read_text(encoding="utf-8")
    ch2 = make_commit_hash(hon_src.encode("utf-8"), "hk-m1", b"r18ep2", netuid=673, task_id="rle_delta_codec", epoch=2)
    cp2 = CommitPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch2, commit_block=130, epoch=2)
    rv2 = RevealPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch2, salt="r18ep2", kernel_rs=hon_src, commit_block=130, reveal_after_block=140)
    db_base = tmp_path / "r18_base.db"
    v_base = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_o, db_path=db_base, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1"})
    v_base.ref_wasm = dict(ref_wasm_map)
    v_base.run_epoch(epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd1, dry_run=False)
    v_base.chain.read_commitments = lambda hotkeys_to_uids=None, axon_endpoints=None, *, at_block=None: [cp2]  # type: ignore[method-assign]
    v_base.run_epoch(epoch=2, drand_beacon=b2, reveals={ch2: rv2}, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=120, commit_deadline_block=140, pinned_drand_round=exp_rnd2, dry_run=False)

    # --- 1a. Deleting `legacy_manifest_cutoff_epoch` MUST fail closed (never re-inferred from absent bodies!) ---
    db_nocut = tmp_path / "no_cutoff.db"
    db_nocut.write_bytes(db_base.read_bytes())
    with sqlite3.connect(db_nocut) as conn:
        conn.execute("DELETE FROM meta WHERE key = 'legacy_manifest_cutoff_epoch'")
        # Even if attacker strips epoch 1's manifest_body AND sets schema_version='2', automatic inference is GONE!
        rj1 = json.loads(conn.execute("SELECT receipt_json FROM epochs WHERE epoch = 1").fetchone()[0])
        rj1.pop("manifest_body", None)
        conn.execute("UPDATE epochs SET receipt_json = ? WHERE epoch = 1", (json.dumps(rj1),))
        conn.execute("UPDATE meta SET value = '2' WHERE key = 'schema_version'")
    with pytest.raises(RuntimeError, match="hydrated_missing_legacy_cutoff_checkpoint"):
        CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_o, db_path=db_nocut, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)

    # --- 1b. Deleting Epoch 1 prefix leaves Epoch 2 with non-genesis parent -> MUST fail closed (`missing_prefix`)! ---
    db_nopfx = tmp_path / "missing_prefix.db"
    db_nopfx.write_bytes(db_base.read_bytes())
    with sqlite3.connect(db_nopfx) as conn:
        conn.execute("DELETE FROM epochs WHERE epoch = 1")
    with pytest.raises(RuntimeError, match="hydrated_parent_chain_mismatch.*missing_prefix"):
        CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_o, db_path=db_nopfx, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)

    # --- 2. Non-circular `seen_commits`: rewriting modern epoch-2 hash to claim legacy epoch 1 fails closed! ---
    db_circ = tmp_path / "circular_seen.db"
    db_circ.write_bytes(db_base.read_bytes())
    with sqlite3.connect(db_circ) as conn:
        # Make epoch 1 a genuine legacy-format receipt (no manifest_body, outer digest preserved) so cutoff=1 is valid
        rj1_leg = json.loads(conn.execute("SELECT receipt_json FROM epochs WHERE epoch = 1").fetchone()[0])
        rj1_leg.pop("manifest_body", None)
        conn.execute("UPDATE epochs SET receipt_json = ? WHERE epoch = 1", (json.dumps(rj1_leg),))
        conn.execute("UPDATE meta SET value = '1' WHERE key = 'legacy_manifest_cutoff_epoch'")
        conn.execute("UPDATE seen_commits SET epoch = 1, outcome = 'tampered' WHERE commit_hash = ?", (ch2,))
    with pytest.raises(RuntimeError, match="hydrated_seen_commits_seal_mismatch"):
        CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_o, db_path=db_circ, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)

    # --- 3. Live miner mandatory window + no manual block + head advances DURING `select_kernel()` via runner helper ---
    head_state = {"cur": 210, "fin": 205, "posts": 0}
    c_dyn = CycleTitheChainClient(network="test", netuid=673, offline=False)
    c_dyn.current_block = lambda: head_state["cur"]  # type: ignore[method-assign]
    c_dyn.finalized_block = lambda: head_state["fin"]  # type: ignore[method-assign]
    c_dyn.post_commitment = lambda *a, **k: (head_state.__setitem__("posts", head_state["posts"] + 1), {"success": True})[1]  # type: ignore[method-assign]
    m_dyn = CycleTitheMiner(uid=1, hotkey="hk-m1", chain=c_dyn, strategy="honest_v1", cache_dir=cache_dir, reveal_stage_dir=tmp_path / "r18_stage")
    with pytest.raises(ValueError, match="live_commit_requires_commit_window"):
        m_dyn.prepare_and_commit("rle_delta_codec", epoch=1, reveal_after_block=220)
    with pytest.raises(ValueError, match="live_commit_disallows_manual_commit_block"):
        m_dyn.prepare_and_commit("rle_delta_codec", epoch=1, commit_block=210, reveal_after_block=220, commit_window=(200, 220))
    orig_select = m_dyn.select_kernel

    def _slow_select(tid: str, copied_kernel=None) -> bytes:
        res_k = orig_select(tid, copied_kernel=copied_kernel)
        head_state["cur"] = 221  # Head advances past deadline DURING kernel selection!
        head_state["fin"] = 219
        return res_k

    m_dyn.select_kernel = _slow_select  # type: ignore[method-assign]
    with pytest.raises(ValueError, match="commit_window_already_closed"):
        post_runner_miner_commitment(
            m_dyn, task_id="rle_delta_codec", epoch=1, wallet=w_o, commit_start_block=200, deadline_block=220,
        )
    assert head_state["posts"] == 0

    # --- 4. First window publication requires future start + `--window-url` rejects non-http(s) ---
    with pytest.raises(ValueError, match="first_window_publication_requires_future_start"):
        commit_or_load_scheduled_window(
            tmp_path / "past_first.db", network="test", netuid=673, target_ep=1, is_recovery=False,
            sealed_window=None, journal_window=None, finalized_block=190, current_block=195,
            isolated_worker_configured=False, requested_window=(180, 190),
        )
    with pytest.raises(ValueError, match="invalid_window_url_scheme"):
        load_committed_epoch_window(network="test", netuid=673, epoch=1, window_url="file:///etc/passwd")

    # --- 5. Span-backed error containing `"aborting due to"` AND Cargo-swallowed `"aborting due to..."` prefix
    #        BOTH settle cleanly while an unrelated valid miner earns positive weight (ZERO epoch stall)! ---
    bad_mid_src = 'pub fn solve(_i: &[u8], _o: &mut Vec<u8>) { compile_error!("prefix aborting due to custom check"); }\n'
    bad_swallow_src = 'pub fn solve(_i: &[u8], _o: &mut Vec<u8>) { compile_error!("aborting due to custom check"); }\n'
    ch_mid = make_commit_hash(bad_mid_src.encode("utf-8"), "hk-bad1", b"ab18a", netuid=673, task_id="rle_delta_codec", epoch=1)
    ch_sw = make_commit_hash(bad_swallow_src.encode("utf-8"), "hk-bad2", b"ab18b", netuid=673, task_id="rle_delta_codec", epoch=1)
    ch_ok = make_commit_hash(hon_src.encode("utf-8"), "hk-good", b"ok18", netuid=673, task_id="rle_delta_codec", epoch=1)
    cp_mid = CommitPayload(hotkey="hk-bad1", uid=2, task_id="rle_delta_codec", commit_hash=ch_mid, commit_block=104, epoch=1)
    cp_sw = CommitPayload(hotkey="hk-bad2", uid=3, task_id="rle_delta_codec", commit_hash=ch_sw, commit_block=104, epoch=1)
    cp_ok = CommitPayload(hotkey="hk-good", uid=1, task_id="rle_delta_codec", commit_hash=ch_ok, commit_block=105, epoch=1)
    rv_mid = RevealPayload(hotkey="hk-bad1", uid=2, task_id="rle_delta_codec", commit_hash=ch_mid, salt="ab18a", kernel_rs=bad_mid_src, commit_block=104, reveal_after_block=110)
    rv_sw = RevealPayload(hotkey="hk-bad2", uid=3, task_id="rle_delta_codec", commit_hash=ch_sw, salt="ab18b", kernel_rs=bad_swallow_src, commit_block=104, reveal_after_block=110)
    rv_ok = RevealPayload(hotkey="hk-good", uid=1, task_id="rle_delta_codec", commit_hash=ch_ok, salt="ok18", kernel_rs=hon_src, commit_block=105, reveal_after_block=110)
    v_str = CycleTitheValidator(
        chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}, [cp_mid, cp_sw, cp_ok]),
        wallet=w_o, db_path=tmp_path / "struct_err.db", cache_dir=cache_dir,
        require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-bad1", "hk-bad2", "hk-good"},
    )
    v_str.ref_wasm = dict(ref_wasm_map)
    prep_str = v_str.prepare_epoch(
        epoch=1, drand_beacon=b1, reveals={ch_mid: rv_mid, ch_sw: rv_sw, ch_ok: rv_ok},
        active_uids=[0, 1, 2, 3], active_hotkeys={0: "hk-0", 1: "hk-good", 2: "hk-bad1", 3: "hk-bad2"},
        commit_start_block=100, commit_deadline_block=110, pinned_drand_round=exp_rnd1,
        allow_strike_mutations=True, retry_compile_strikes_inline=True,
    )
    r_str = v_str.commit_prepared_epoch(prep_str["prep_id"], dry_run=False)
    assert len(r_str["advances"]) == 1 and r_str["advances"][0]["uid"] == 1
    assert float(r_str["weights"]["1"]) > 0.0 and float(r_str["weights"]["2"]) == 0.0 and float(r_str["weights"]["3"]) == 0.0
    ts_str = {row[0]: row[3] for row in r_str["manifest_body"]["terminal_seen"]}
    assert ts_str[ch_mid] == "cargo_failed"
    assert ts_str[ch_sw] == "compile_budget_exceeded"
    assert ts_str[ch_ok] == "advanced"
    assert v_str.hotkey_cooldowns["rle_delta_codec"].get("hk-bad1") == 3


def test_r19_empty_tip_raw_types_preinsert_window_partial_commit_and_paired_reveal_cache(tmp_path: Path, monkeypatch) -> None:
    """Verify Round-19 P1 & Fable P1/P2 closures:
    1. Unconditional orphan/residual state rejection at empty tip, raw SQLite type & nonempty key checks,
       manifest `terminal_seen` duplicate-key rejection, and `legacy_migration_cutoff` bounded by sealed tip.
    2. Common pre-INSERT future-start check (`>= head + FUTURE_WINDOW_LEAD_BLOCKS`) covering BOTH
       `requested_window` AND scheduler (`requested_window=None`); unexpired deadline without announcement rejected.
    3. Live posts rejected at `cur_blk == deadline`; `run_runner_miner_commit_loop` durably stages reveals
       before posting, stops posting on mid-loop window closure WITHOUT aborting, and settles commits 1..k cleanly.
    4. Asymmetric HTTP reveal timeout across paired validators recovers the hash-authenticated preimage
       via shared content-addressed cache so BOTH peers independently verify/meter and converge identically.
    """
    import json
    import sqlite3
    from types import SimpleNamespace
    import pytest

    import cycletithe.subnet.validator as val_mod
    from cycletithe.scoring import make_commit_hash
    from cycletithe.subnet.chain import CycleTitheChainClient
    from cycletithe.subnet.miner import CycleTitheMiner
    from cycletithe.subnet.protocol import CommitPayload, RevealPayload
    from cycletithe.subnet.validator import CycleTitheValidator
    from cycletithe.subnet.window import commit_or_load_scheduled_window
    from scripts.run_live_testnet_round import (
        execute_dual_validator_consensus_round,
        run_runner_miner_commit_loop,
    )

    cache_dir = Path(__file__).resolve().parent.parent / ".cache_wasm"
    w_o = SimpleNamespace(hotkey=SimpleNamespace(ss58_address="hk-r19-owner"))
    w_v = SimpleNamespace(hotkey=SimpleNamespace(ss58_address="hk-r19-val1"))
    v_ref = CycleTitheValidator(chain=CycleTitheChainClient(offline=True), db_path=tmp_path / "ref.db", cache_dir=cache_dir)
    v_ref.startup_check()
    ref_wasm_map = dict(v_ref.ref_wasm)

    def _make_chain(submit_fn, commits_list=None, cur_blk: int = 230, fin_blk: int = 225):
        ch = CycleTitheChainClient(network="test", netuid=673, offline=False)
        ch.current_block = lambda: cur_blk  # type: ignore[method-assign]
        ch.finalized_block = lambda: fin_blk  # type: ignore[method-assign]
        ch.block_hash = lambda blk: "19" * 32  # type: ignore[method-assign]
        ch.block_timestamp_s = lambda blk: 1_765_000_000.0  # type: ignore[method-assign]
        ch.read_commitments = lambda hotkeys_to_uids=None, axon_endpoints=None, *, at_block=None: list(commits_list or [])  # type: ignore[method-assign]
        ch.read_metagraph = lambda at_block=None: {"registered_uids": [0, 1, 2], "active_hotkeys": {0: "hk-0", 1: "hk-m1", **{c.uid: c.hotkey for c in (commits_list or [])}}, "axon_endpoints": {}}  # type: ignore[method-assign]
        ch.submit_weights = submit_fn  # type: ignore[method-assign]
        return ch

    exp_rnd = _make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}).pin_drand_round_for_block(220)
    b1 = {"round": exp_rnd, "signature": "19" * 48, "randomness": "29" * 32, "bls_verified": True}
    monkeypatch.setattr(val_mod, "verify_drand_beacon", lambda b, **kw: dict(b))

    # --- 1. Unconditional orphan/empty-tip rejection, raw SQLite types, duplicate manifest keys, bounded cutoff ---
    db_e1 = tmp_path / "empty_orphan_adv.db"
    v_e1 = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_o, db_path=db_e1, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    with sqlite3.connect(db_e1) as conn:
        conn.execute(
            "INSERT INTO advances (epoch, task_id, uid, hotkey, commit_block, artifact_hash, delta, commit_hash, prev_frontier, new_frontier, bounty_weight) "
            "VALUES (1, 'rle_delta_codec', 1, 'hk-m1', 100, 'aa', 0.5, 'cc', 0.0, 0.5, 0.15)"
        )
    with pytest.raises(RuntimeError, match="hydrated_orphan_advance_row"):
        CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_o, db_path=db_e1, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)

    db_e2 = tmp_path / "empty_residual_pb.db"
    CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_o, db_path=db_e2, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    with sqlite3.connect(db_e2) as conn:
        conn.execute("INSERT INTO paid_binaries (task_id, wasm_sha256, first_epoch) VALUES ('rle_delta_codec', 'deadbeef', 1)")
    with pytest.raises(RuntimeError, match="hydrated_residual_state_at_empty_tip"):
        CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_o, db_path=db_e2, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)

    # SQLite REAL epoch & empty key in `seen_commits` rejected!
    db_rt = tmp_path / "real_epoch_seen.db"
    v_rt = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_o, db_path=db_rt, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_rt.ref_wasm = dict(ref_wasm_map)
    v_rt.run_epoch(epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=200, commit_deadline_block=220, pinned_drand_round=exp_rnd, dry_run=False)
    with sqlite3.connect(db_rt) as conn:
        conn.execute("INSERT INTO seen_commits (commit_hash, epoch, task_id, hotkey, outcome) VALUES ('real_ep', 1.5, 'rle_delta_codec', 'hk-m1', 'ok')")
    with pytest.raises(RuntimeError, match="hydrated_invalid_seen_commit_epoch_type"):
        CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_o, db_path=db_rt, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)

    with pytest.raises(ValueError, match="duplicate_manifest_terminal_seen_key"):
        v_e1._derive_consensus_state_from_manifest(
            {
                "advances": [],
                "hotkey_cooldowns": {},
                "paid_binaries": {},
                "terminal_seen": [["dup", "rle_delta_codec", "hk-1", "a"], ["dup", "rle_delta_codec", "hk-1", "b"]],
            }
        )

    # Explicit legacy_migration_cutoff exceeding tip rejected!
    db_cut = tmp_path / "cutoff_exceeds.db"
    v_cut = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_o, db_path=db_cut, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_cut.ref_wasm = dict(ref_wasm_map)
    v_cut.run_epoch(epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=200, commit_deadline_block=220, pinned_drand_round=exp_rnd, dry_run=False)
    with sqlite3.connect(db_cut) as conn:
        conn.execute("DELETE FROM meta WHERE key = 'legacy_manifest_cutoff_epoch'")
        conn.execute("UPDATE meta SET value = '2' WHERE key = 'schema_version'")
    with pytest.raises(ValueError, match="legacy_migration_cutoff_exceeds_tip"):
        CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_o, db_path=db_cut, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, legacy_migration_cutoff=5)

    # --- 2. Common pre-INSERT future-start check (`>= head + 2`) on BOTH scheduler & requested_window ---
    unann_leg = tmp_path / "unannounced_open.json"
    unann_leg.write_text(json.dumps({"epoch": 5, "commit_start_block": 195, "commit_deadline_block": 215}), encoding="utf-8")
    w_sched = commit_or_load_scheduled_window(
        tmp_path / "sched_lead.db", network="test", netuid=673, target_ep=5, is_recovery=False,
        sealed_window=None, journal_window=None, finalized_block=190, current_block=195,
        isolated_worker_configured=False, legacy_window_file=unann_leg,
    )
    assert w_sched["commit_start_block"] == 197  # Rejected unannounced `195`, minted `head + 2`!
    with pytest.raises(ValueError, match="first_window_publication_requires_future_start"):
        commit_or_load_scheduled_window(
            tmp_path / "lead1_fail.db", network="test", netuid=673, target_ep=5, is_recovery=False,
            sealed_window=None, journal_window=None, finalized_block=190, current_block=195,
            isolated_worker_configured=False, requested_window=(196, 215),
        )

    # --- 3. Reject `cur_blk == deadline`; mid-loop window closure stages earlier reveal & settles cleanly! ---
    part_dir = tmp_path / "partial_commit"
    part_dir.mkdir()
    stage_dir = part_dir / "staged_reveals"
    p_state = {"cur": 218, "fin": 214, "posted_commits": []}
    c_part = CycleTitheChainClient(network="test", netuid=673, offline=False)
    c_part.current_block = lambda: p_state["cur"]  # type: ignore[method-assign]
    c_part.finalized_block = lambda: p_state["fin"]  # type: ignore[method-assign]

    def _post_and_advance(wallet, commit, reveal_round=None):
        p_state["posted_commits"].append(commit)
        p_state["cur"] = 220  # Hits exact deadline_block after commit 1 -> commit 2 MUST stop cleanly!
        return {"success": True}

    c_part.post_commitment = _post_and_advance  # type: ignore[method-assign]
    m_part = CycleTitheMiner(uid=1, hotkey="hk-m1", chain=c_part, strategy="honest_v1", cache_dir=cache_dir, reveal_stage_dir=stage_dir)
    posted, closed_early = run_runner_miner_commit_loop(
        [("miner1", m_part, w_o, "honest_v1", 8091)],
        task_ids=["rle_delta_codec", "int8_quant_dot", "json_ndjson_scan"],
        epoch=1,
        commit_start_block=200,
        deadline_block=220,
        reveal_stage_dir=stage_dir,
    )
    assert closed_early is True and len(posted) == 1 and len(p_state["posted_commits"]) == 1
    c_first = p_state["posted_commits"][0]
    assert (stage_dir / f"{c_first.commit_hash}.json").exists()
    assert c_first.commit_hash in m_part.reveal_store

    # Dual validators settle the earlier valid commit cleanly even though the commit loop stopped early!
    v_po = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}, [c_first]), wallet=w_o, db_path=part_dir / "a_o.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1"})
    v_pv = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}, [c_first]), wallet=w_v, db_path=part_dir / "b_v.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1"})
    v_po.ref_wasm = dict(ref_wasm_map)
    v_pv.ref_wasm = dict(ref_wasm_map)
    r_po, r_pv = execute_dual_validator_consensus_round(
        v_po, v_pv, epoch=1, commit_start_block=200, deadline_block=220, pinned_round=exp_rnd,
        drand_beacon=b1, reveals=dict(m_part.reveal_store),
        active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, decision_path=part_dir / "dec.json",
    )
    assert r_po["epoch_manifest_digest"] == r_pv["epoch_manifest_digest"]
    assert len(r_po["advances"]) == 1 and float(r_po["weights"]["1"]) > 0.0

    # --- 4. Paired reveal availability: Peer 1 HTTP timeout recovered via Peer 2's hash-verified preimage! ---
    asym_dir = tmp_path / "asym_reveal"
    asym_dir.mkdir()
    hon_src = (Path(__file__).resolve().parent.parent / "tasks" / "rle_delta_codec" / "miners" / "honest_v1.rs").read_text(encoding="utf-8")
    ch_as = make_commit_hash(hon_src.encode("utf-8"), "hk-m1", b"as19", netuid=673, task_id="rle_delta_codec", epoch=1)
    cp_as = CommitPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch_as, commit_block=210, epoch=1)
    rv_as = RevealPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch_as, salt="as19", kernel_rs=hon_src, commit_block=210, reveal_after_block=220)
    v_ao = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}, [cp_as]), wallet=w_o, db_path=asym_dir / "a_o.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1"})
    v_av = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}, [cp_as]), wallet=w_v, db_path=asym_dir / "b_v.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1"})
    v_ao.ref_wasm = dict(ref_wasm_map)
    v_av.ref_wasm = dict(ref_wasm_map)
    # Peer 1 times out over HTTP; Peer 2 succeeds -> Peer 1 recovers hash-verified bytes and BOTH converge!
    v_ao._fetch_reveal_http_status = lambda *a, **k: (None, "timeout")  # type: ignore[method-assign]
    v_av._fetch_reveal_http_status = lambda *a, **k: (rv_as, "ok")  # type: ignore[method-assign]
    r_ao, r_av = execute_dual_validator_consensus_round(
        v_ao, v_av, epoch=1, commit_start_block=200, deadline_block=220, pinned_round=exp_rnd,
        drand_beacon=b1, reveals=None, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"},
        decision_path=asym_dir / "dec.json",
    )
    assert r_ao["epoch_manifest_digest"] == r_av["epoch_manifest_digest"]
    assert len(r_ao["advances"]) == 1 and float(r_ao["weights"]["1"]) > 0.0
    assert v_ao.hotkey_cooldowns["rle_delta_codec"] == {} and v_av.hotkey_cooldowns["rle_delta_codec"] == {}


def test_r20_startup_cutoff_miner_restart_frozen_reveals_and_runner_recovery(tmp_path: Path, monkeypatch) -> None:
    """Verify Round-20 P1 closures:
    1. Startup validates stored `legacy_manifest_cutoff_epoch` against retained tip & modern receipts,
       rejects fractional SQLite `advances.commit_block`, and rejects falsy non-list `terminal_seen`.
    2. Miner crash recovery: mandatory pre-post staging + post-fsync height recheck; after an included
       post and process restart, BOTH restarted `CycleTitheMiner` AND `serve_live_miners.load_miner_reveal_stores`
       return HTTP 425 through deadline_block, then HTTP 200 after finalization, without reposting.
    3. Separated paired reveal collection: freezes verified union + common unavailable outcome BEFORE scoring;
       both validators score ONCE with ZERO HTTP reads during `prepare_epoch` and converge cleanly.
    4. Direct-runner `reconcile_runner_window_evidence` recovers surviving stage journal / sealed DB window
       BEFORE window publication or miner posts and rejects conflicting requested bounds.
    """
    import json
    import sqlite3
    from types import SimpleNamespace
    import pytest
    from fastapi.testclient import TestClient

    import cycletithe.subnet.miner as miner_mod
    import cycletithe.subnet.validator as val_mod
    from cycletithe.scoring import make_commit_hash
    from cycletithe.subnet.chain import CycleTitheChainClient
    from cycletithe.subnet.miner import CycleTitheMiner
    from cycletithe.subnet.protocol import CommitPayload, RevealPayload, create_miner_http_app
    from cycletithe.subnet.validator import CycleTitheValidator
    from cycletithe.subnet.window import commit_or_load_scheduled_window
    from scripts.run_live_testnet_round import (
        execute_dual_validator_consensus_round,
        reconcile_runner_window_evidence,
    )
    from scripts.serve_live_miners import load_miner_reveal_stores

    cache_dir = Path(__file__).resolve().parent.parent / ".cache_wasm"
    w_o = SimpleNamespace(hotkey=SimpleNamespace(ss58_address="hk-r20-owner"))
    w_v = SimpleNamespace(hotkey=SimpleNamespace(ss58_address="hk-r20-val1"))
    v_ref = CycleTitheValidator(chain=CycleTitheChainClient(offline=True), db_path=tmp_path / "ref.db", cache_dir=cache_dir)
    v_ref.startup_check()
    ref_wasm_map = dict(v_ref.ref_wasm)

    def _make_chain(submit_fn, commits_list=None, cur_blk: int = 230, fin_blk: int = 225):
        ch = CycleTitheChainClient(network="test", netuid=673, offline=False)
        ch.current_block = lambda: cur_blk  # type: ignore[method-assign]
        ch.finalized_block = lambda: fin_blk  # type: ignore[method-assign]
        ch.block_hash = lambda blk: "20" * 32  # type: ignore[method-assign]
        ch.block_timestamp_s = lambda blk: 1_765_000_000.0  # type: ignore[method-assign]
        ch.read_commitments = lambda hotkeys_to_uids=None, axon_endpoints=None, *, at_block=None: list(commits_list or [])  # type: ignore[method-assign]
        ch.read_metagraph = lambda at_block=None: {"registered_uids": [0, 1, 2], "active_hotkeys": {0: "hk-0", 1: "hk-m1", **{c.uid: c.hotkey for c in (commits_list or [])}}, "axon_endpoints": {}}  # type: ignore[method-assign]
        ch.submit_weights = submit_fn  # type: ignore[method-assign]
        return ch

    exp_rnd = _make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}).pin_drand_round_for_block(220)
    b1 = {"round": exp_rnd, "signature": "20" * 48, "randomness": "30" * 32, "bls_verified": True}
    monkeypatch.setattr(val_mod, "verify_drand_beacon", lambda b, **kw: dict(b))

    # --- 1. Startup cutoff validation, fractional commit_block & falsy non-list manifest fields ---
    hon_rle = (Path(__file__).resolve().parent.parent / "tasks" / "rle_delta_codec" / "miners" / "honest_v1.rs").read_text(encoding="utf-8")
    ch_a = make_commit_hash(hon_rle.encode("utf-8"), "hk-m1", b"r20a", netuid=673, task_id="rle_delta_codec", epoch=1)
    cp_a = CommitPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch_a, commit_block=210, epoch=1)
    rv_a = RevealPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch_a, salt="r20a", kernel_rs=hon_rle, commit_block=210, reveal_after_block=220)
    db_s1 = tmp_path / "s1.db"
    v_s1 = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}, [cp_a]), wallet=w_o, db_path=db_s1, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1"})
    v_s1.ref_wasm = dict(ref_wasm_map)
    v_s1.run_epoch(epoch=1, drand_beacon=b1, reveals={ch_a: rv_a}, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=200, commit_deadline_block=220, pinned_drand_round=exp_rnd, dry_run=False)

    # Stored cutoff > tip fails closed on startup!
    db_c1 = tmp_path / "cutoff_hi.db"
    db_c1.write_bytes(db_s1.read_bytes())
    with sqlite3.connect(db_c1) as conn:
        conn.execute("UPDATE meta SET value = '9' WHERE key = 'legacy_manifest_cutoff_epoch'")
    with pytest.raises(RuntimeError, match="hydrated_corrupt_legacy_cutoff_exceeds_tip"):
        CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_o, db_path=db_c1, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)

    # Stored cutoff covering an existing modern `manifest_body` epoch fails closed on startup!
    db_c2 = tmp_path / "cutoff_mod.db"
    db_c2.write_bytes(db_s1.read_bytes())
    with sqlite3.connect(db_c2) as conn:
        conn.execute("UPDATE meta SET value = '1' WHERE key = 'legacy_manifest_cutoff_epoch'")
    with pytest.raises(RuntimeError, match="hydrated_legacy_cutoff_covers_modern_epoch"):
        CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_o, db_path=db_c2, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)

    # Fractional `advances.commit_block` fails closed on startup!
    db_cb = tmp_path / "frac_blk.db"
    db_cb.write_bytes(db_s1.read_bytes())
    with sqlite3.connect(db_cb) as conn:
        conn.execute("UPDATE advances SET commit_block = 210.5 WHERE epoch = 1")
    with pytest.raises(RuntimeError, match="hydrated_invalid_advance_commit_block_type"):
        CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}), wallet=w_o, db_path=db_cb, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)

    # Falsy non-list `terminal_seen` rejected!
    for bad_ts in ("", 0, {}, None):
        with pytest.raises(ValueError, match="invalid_manifest_terminal_seen"):
            v_s1._derive_consensus_state_from_manifest(
                {"advances": [], "hotkey_cooldowns": {}, "paid_binaries": {}, "terminal_seen": bad_ts}
            )

    # --- 2. Miner crash recovery (425 through deadline -> 200 after) & post-fsync height recheck ---
    m_state_dir = tmp_path / "miner_restart_state"
    m_stage_dir = m_state_dir / "staged_reveals_ep1"
    clk = {"cur": 215, "fin": 212, "posts": 0}
    c_mr = CycleTitheChainClient(network="test", netuid=673, offline=False)
    c_mr.current_block = lambda: clk["cur"]  # type: ignore[method-assign]
    c_mr.finalized_block = lambda: clk["fin"]  # type: ignore[method-assign]
    c_mr.post_commitment = lambda *a, **k: (clk.__setitem__("posts", clk["posts"] + 1), {"success": True})[1]  # type: ignore[method-assign]
    m_orig = CycleTitheMiner(uid=1, hotkey="hk-m1", chain=c_mr, strategy="honest_v1", cache_dir=cache_dir, reveal_stage_dir=m_stage_dir)
    cm_inc, rv_inc = m_orig.prepare_and_commit("rle_delta_codec", epoch=1, reveal_after_block=220, commit_window=(200, 220))
    assert clk["posts"] == 1
    # Simulate process crash/restart: discard `m_orig` completely and reload via `serve_live_miners.load_miner_reveal_stores`!
    del m_orig
    reloaded_all = load_miner_reveal_stores(m_state_dir / "absent_live_reveals.json", state_dir=m_state_dir)
    assert cm_inc.commit_hash in reloaded_all
    restarted_app = create_miner_http_app(
        reveal_store={k: v for k, v in reloaded_all.items() if v.get("hotkey") == "hk-m1"},
        hotkey="hk-m1",
        role="miner:honest_v1",
        get_current_block=lambda: clk["fin"],
        require_phase_gate=True,
    )
    tc_m = TestClient(restarted_app)
    clk["fin"] = 220  # At deadline -> MUST return HTTP 425!
    assert tc_m.get(f"/reveal/{cm_inc.commit_hash}").status_code == 425
    clk["fin"] = 221  # Past deadline -> MUST return HTTP 200 with exact preimage, NO reposting!
    resp_ok = tc_m.get(f"/reveal/{cm_inc.commit_hash}")
    assert resp_ok.status_code == 200 and resp_ok.json()["salt"] == rv_inc.salt
    assert clk["posts"] == 1

    # Head advances AFTER staging fsync, immediately before post -> MUST abort with ZERO posts!
    clk2 = {"cur": 215, "fin": 212, "posts": 0}
    c_fs = CycleTitheChainClient(network="test", netuid=673, offline=False)
    c_fs.current_block = lambda: clk2["cur"]  # type: ignore[method-assign]
    c_fs.finalized_block = lambda: clk2["fin"]  # type: ignore[method-assign]
    c_fs.post_commitment = lambda *a, **k: (clk2.__setitem__("posts", clk2["posts"] + 1), {"success": True})[1]  # type: ignore[method-assign]
    orig_awj = miner_mod._atomic_write_json

    def _fsync_and_advance(p, rec):
        orig_awj(p, rec)
        clk2["cur"] = 220  # Window closes right AFTER staging fsync!

    m_fs = CycleTitheMiner(uid=1, hotkey="hk-m1", chain=c_fs, strategy="honest_v1", cache_dir=cache_dir, reveal_stage_dir=tmp_path / "fs_stage")
    with monkeypatch.context() as mp:
        mp.setattr(miner_mod, "_atomic_write_json", _fsync_and_advance)
        with pytest.raises(ValueError, match="commit_window_already_closed"):
            m_fs.prepare_and_commit("rle_delta_codec", epoch=1, reveal_after_block=220, commit_window=(200, 220))
    assert clk2["posts"] == 0 and list((tmp_path / "fs_stage").glob("*.json")) == []

    # --- 3. Separated reveal collection: frozen union + ZERO HTTP reads during scoring + single prepare per peer ---
    sep_dir = tmp_path / "sep_reveal"
    sep_dir.mkdir()
    hon_int8 = (Path(__file__).resolve().parent.parent / "tasks" / "int8_quant_dot" / "miners" / "honest_v1.rs").read_text(encoding="utf-8")
    ch1 = make_commit_hash(hon_rle.encode("utf-8"), "hk-m1", b"sep1", netuid=673, task_id="rle_delta_codec", epoch=1)
    ch2 = make_commit_hash(hon_int8.encode("utf-8"), "hk-m2", b"sep2", netuid=673, task_id="int8_quant_dot", epoch=1)
    ch3 = make_commit_hash(hon_rle.encode("utf-8"), "hk-m3", b"sep3", netuid=673, task_id="rle_delta_codec", epoch=1)
    cp1 = CommitPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch1, commit_block=208, epoch=1)
    cp2 = CommitPayload(hotkey="hk-m2", uid=2, task_id="int8_quant_dot", commit_hash=ch2, commit_block=209, epoch=1)
    cp3 = CommitPayload(hotkey="hk-m3", uid=3, task_id="rle_delta_codec", commit_hash=ch3, commit_block=210, epoch=1)
    rv1 = RevealPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch1, salt="sep1", kernel_rs=hon_rle, commit_block=208, reveal_after_block=220)
    rv2 = RevealPayload(hotkey="hk-m2", uid=2, task_id="int8_quant_dot", commit_hash=ch2, salt="sep2", kernel_rs=hon_int8, commit_block=209, reveal_after_block=220)
    rv3 = RevealPayload(hotkey="hk-m3", uid=3, task_id="rle_delta_codec", commit_hash=ch3, salt="sep3", kernel_rs=hon_rle, commit_block=210, reveal_after_block=220)

    v_so = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}, [cp1, cp2, cp3]), wallet=w_o, db_path=sep_dir / "a_o.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1", "hk-m2", "hk-m3"})
    v_sv = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}, [cp1, cp2, cp3]), wallet=w_v, db_path=sep_dir / "b_v.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1", "hk-m2", "hk-m3"})
    v_so.ref_wasm = dict(ref_wasm_map)
    v_sv.ref_wasm = dict(ref_wasm_map)

    in_scoring = {"flag": False, "http_in_scoring": 0, "prep_o": 0, "prep_v": 0}
    orig_po = v_so.prepare_epoch
    orig_pv = v_sv.prepare_epoch

    def _wrap_po(*a, **k):
        in_scoring["prep_o"] += 1
        in_scoring["flag"] = True
        try:
            return orig_po(*a, **k)
        finally:
            in_scoring["flag"] = False

    def _wrap_pv(*a, **k):
        in_scoring["prep_v"] += 1
        in_scoring["flag"] = True
        try:
            return orig_pv(*a, **k)
        finally:
            in_scoring["flag"] = False

    v_so.prepare_epoch = _wrap_po  # type: ignore[method-assign]
    v_sv.prepare_epoch = _wrap_pv  # type: ignore[method-assign]

    def _fetch_o(c, **k):
        if in_scoring["flag"]:
            in_scoring["http_in_scoring"] += 1
            return rv3, "ok"  # Would diverge if scoring ever performed HTTP!
        if c.commit_hash == ch2:
            return rv2, "ok"
        return None, "timeout"

    def _fetch_v(c, **k):
        if in_scoring["flag"]:
            in_scoring["http_in_scoring"] += 1
        if c.commit_hash == ch1:
            return rv1, "ok"
        return None, "timeout"

    v_so._fetch_reveal_http_status = _fetch_o  # type: ignore[method-assign]
    v_sv._fetch_reveal_http_status = _fetch_v  # type: ignore[method-assign]
    r_so, r_sv = execute_dual_validator_consensus_round(
        v_so, v_sv, epoch=1, commit_start_block=200, deadline_block=220, pinned_round=exp_rnd,
        drand_beacon=b1, reveals=None, active_uids=[0, 1, 2, 3],
        active_hotkeys={0: "hk-0", 1: "hk-m1", 2: "hk-m2", 3: "hk-m3"},
        decision_path=sep_dir / "dec.json",
    )
    assert in_scoring["http_in_scoring"] == 0 and in_scoring["prep_o"] == 1 and in_scoring["prep_v"] == 1
    assert r_so["epoch_manifest_digest"] == r_sv["epoch_manifest_digest"]
    assert len(r_so["advances"]) == 2
    assert float(r_so["weights"]["1"]) > 0.0 and float(r_so["weights"]["2"]) > 0.0 and float(r_so["weights"]["3"]) == 0.0

    # --- 4. Direct-runner window recovery reconciles REAL `export_prepared_journal_entry` BEFORE publication ---
    rec_dir = tmp_path / "runner_rec"
    rec_dir.mkdir()
    v_ro_j = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}, []), wallet=w_o, db_path=rec_dir / "val_owner_live.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_rv_j = CycleTitheValidator(chain=_make_chain(lambda *a, **k: {"outcome": "submitted", "success": True}, []), wallet=w_v, db_path=rec_dir / "val_val1_live.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_ro_j.ref_wasm = dict(ref_wasm_map)
    v_rv_j.ref_wasm = dict(ref_wasm_map)
    p_ro_j = v_ro_j.prepare_epoch(epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=200, commit_deadline_block=220, pinned_drand_round=exp_rnd)
    p_rv_j = v_rv_j.prepare_epoch(epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=200, commit_deadline_block=220, pinned_drand_round=exp_rnd)
    j_ent_o = v_ro_j.export_prepared_journal_entry(p_ro_j["prep_id"])
    j_ent_v = v_rv_j.export_prepared_journal_entry(p_rv_j["prep_id"])
    val_mod.record_paired_stage_attestations(
        [v_ro_j, v_rv_j],
        epoch=1, commit_start_block=200, deadline_block=220,
        epoch_manifest_digest=p_ro_j["epoch_manifest_digest"],
        open_external=bool(p_ro_j["manifest_body"]["open_external"]),
        burn_uid=int(p_ro_j["manifest_body"]["burn_uid"]),
    )
    (rec_dir / "paired_stage_journal_ep1.json").write_text(
        json.dumps(
            {
                "epoch": 1,
                "commit_start_block": 200,
                "deadline_block": 220,
                "epoch_manifest_digest": p_ro_j["epoch_manifest_digest"],
                "entries": {
                    str((rec_dir / "val_owner_live.db").resolve()): j_ent_o,
                    str((rec_dir / "val_val1_live.db").resolve()): j_ent_v,
                },
            }
        ),
        encoding="utf-8",
    )
    is_rec, s_win, j_win = reconcile_runner_window_evidence(rec_dir, 1)
    assert is_rec is True and s_win is None and j_win == (200, 220)
    # Prove the EXACT journal entry accepted by publication is genuinely importable by `import_journaled_preparation()`!
    imported_j = v_rv_j.import_journaled_preparation(
        j_ent_v, epoch=1, commit_start_block=200, commit_deadline_block=220, expected_manifest_digest=p_ro_j["epoch_manifest_digest"]
    )
    assert imported_j["epoch_manifest_digest"] == p_ro_j["epoch_manifest_digest"]
    with pytest.raises(RuntimeError, match="conflicting_window_records"):
        commit_or_load_scheduled_window(
            rec_dir / "scheduled_windows.db", network="test", netuid=673, target_ep=1,
            is_recovery=is_rec, sealed_window=s_win, journal_window=j_win,
            finalized_block=500, current_block=505, isolated_worker_configured=False,
            requested_window=(200, 230),
        )
    w_rec = commit_or_load_scheduled_window(
        rec_dir / "scheduled_windows.db", network="test", netuid=673, target_ep=1,
        is_recovery=is_rec, sealed_window=s_win, journal_window=j_win,
        finalized_block=500, current_block=505, isolated_worker_configured=False,
    )
    assert (w_rec["commit_start_block"], w_rec["commit_deadline_block"]) == (200, 220)


def test_r21_real_read_commitments_frozen_snapshot_single_write_ledger_and_manifest_recovery(
    tmp_path: Path, monkeypatch
) -> None:
    """Verify Round-21 P0 + P1 + P2 closures:
    1. P0: `collect_verified_reveals()` and `execute_dual_validator_consensus_round(..., reveals=None)`
       work end-to-end against the REAL unpatched `CycleTitheChainClient.read_commitments` (stubbing
       only `chain._sub()` transport) and filter `c.epoch == epoch` BEFORE slot deduplication.
    2. P1: Partial caller-supplied `reveals` freezes BOTH scorers (`forbid_http=True`), and scoring
       under `forbid_http_reveal_fetch=True` strictly ignores mutable `preimage_cache_dir` on disk.
    3. P1: Miner `prepare_and_commit` performs exactly ONE disk write BEFORE height check (ZERO write
       after height check), preserves pre-existing same-hash stage on aborted retry, and
       `load_miner_reveal_stores` survives corrupt/truncated `live_reveals.json` + dynamically serves
       newly staged reveals via `fallback_lookup`.
    4. P1: Raw SQLite validation rejects empty advance hotkey, fractional `hotkey_cooldowns`,
       explicit JSON `null` collections / missing keys in `_derive_consensus_state_from_manifest`,
       and `_init_db()` NEVER backfills NULL `bounty_weight` on modern epochs.
    5. P1: `reconcile_runner_window_evidence` verifies surviving modern seals against `manifest_body`,
       requires outer bounds to agree, and aborts fail-closed on corrupt/unusable surviving seals.
    6. P2: `_line_is_rustc_exit_1` matches arbitrarily long `>8 KiB` `rustc` lines cleanly while still
       rejecting `>8 KiB` `rustc-wrapper` lines.
    """
    import json
    import sqlite3
    from types import SimpleNamespace
    import pytest
    from fastapi.testclient import TestClient

    import cycletithe.subnet.miner as miner_mod
    import cycletithe.subnet.validator as val_mod
    from cycletithe.sandbox import _line_is_rustc_exit_1
    from cycletithe.scoring import make_commit_hash
    from cycletithe.subnet.chain import TASK_CHANNELS, CycleTitheChainClient
    from cycletithe.subnet.miner import CycleTitheMiner, load_staged_reveal_by_hash
    from cycletithe.subnet.protocol import CommitPayload, RevealPayload, create_miner_http_app
    from cycletithe.subnet.validator import CycleTitheValidator
    from scripts.run_live_testnet_round import (
        execute_dual_validator_consensus_round,
        reconcile_runner_window_evidence,
    )
    from scripts.serve_live_miners import load_miner_reveal_stores

    cache_dir = Path(__file__).resolve().parent.parent / ".cache_wasm"
    w_o = SimpleNamespace(hotkey=SimpleNamespace(ss58_address="hk-r21-owner"))
    w_v = SimpleNamespace(hotkey=SimpleNamespace(ss58_address="hk-r21-val1"))
    v_ref = CycleTitheValidator(chain=CycleTitheChainClient(offline=True), db_path=tmp_path / "ref.db", cache_dir=cache_dir)
    v_ref.startup_check()
    ref_wasm_map = dict(v_ref.ref_wasm)

    hon_rle = (Path(__file__).resolve().parent.parent / "tasks" / "rle_delta_codec" / "miners" / "honest_v1.rs").read_text(encoding="utf-8")
    hon_int8 = (Path(__file__).resolve().parent.parent / "tasks" / "int8_quant_dot" / "miners" / "honest_v1.rs").read_text(encoding="utf-8")
    ch_ep1 = make_commit_hash(hon_rle.encode("utf-8"), "hk-m1", b"r21a", netuid=673, task_id="rle_delta_codec", epoch=1)
    ch_old = make_commit_hash(hon_int8.encode("utf-8"), "hk-m2", b"r21old", netuid=673, task_id="int8_quant_dot", epoch=99)
    rv_ep1 = RevealPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch_ep1, salt="r21a", kernel_rs=hon_rle, commit_block=210, reveal_after_block=220)

    # --- 1. P0: REAL unpatched CycleTitheChainClient.read_commitments (only _sub() stubbed!) ---
    rle_ch = TASK_CHANNELS["rle_delta_codec"]
    int8_ch = TASK_CHANNELS["int8_quant_dot"]
    at_blocks_seen: list[int] = []

    class _FakeSubReader:
        def __init__(self, blk: int) -> None:
            self.blk = blk

        def read(self, kind: str, *, netuid: int, mechid: int, channel: int, hotkey_ss58: str):
            assert kind == "channel_commitment" and netuid == 673 and mechid == 0
            if hotkey_ss58 == "hk-m1" and channel == rle_ch:
                return {"block": 210, "data": f"ct1|{rle_ch}|1|{ch_ep1}"}
            if hotkey_ss58 == "hk-m2" and channel == int8_ch:
                # Wrong-epoch commitment on chain MUST be filtered BEFORE slot deduplication!
                return {"block": 205, "data": f"ct1|{int8_ch}|99|{ch_old}"}
            return None

    class _FakeSub:
        def at(self, blk: int) -> _FakeSubReader:
            at_blocks_seen.append(int(blk))
            return _FakeSubReader(int(blk))

    def _make_real_read_chain(submit_fn):
        ch = CycleTitheChainClient(network="test", netuid=673, offline=False)
        ch._sub = lambda: _FakeSub()  # type: ignore[method-assign]
        ch.current_block = lambda: 230  # type: ignore[method-assign]
        ch.finalized_block = lambda: 225  # type: ignore[method-assign]
        ch.block_hash = lambda blk: "21" * 32  # type: ignore[method-assign]
        ch.block_timestamp_s = lambda blk: 1_765_000_000.0  # type: ignore[method-assign]
        ch.read_metagraph = lambda at_block=None: {"registered_uids": [0, 1, 2], "active_hotkeys": {0: "hk-0", 1: "hk-m1", 2: "hk-m2"}, "axon_endpoints": {}}  # type: ignore[method-assign]
        ch.submit_weights = submit_fn  # type: ignore[method-assign]
        # Notice: `ch.read_commitments` is the REAL unpatched production method!
        return ch

    exp_rnd = _make_real_read_chain(lambda *a, **k: {"outcome": "submitted", "success": True}).pin_drand_round_for_block(220)
    b1 = {"round": exp_rnd, "signature": "21" * 48, "randomness": "31" * 32, "bls_verified": True}
    monkeypatch.setattr(val_mod, "verify_drand_beacon", lambda b, **kw: dict(b))

    p0_dir = tmp_path / "p0_real_read"
    p0_dir.mkdir()
    v_ro = CycleTitheValidator(
        chain=_make_real_read_chain(lambda *a, **k: {"outcome": "submitted", "success": True}),
        wallet=w_o, db_path=p0_dir / "a_o.db", cache_dir=cache_dir,
        require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1", "hk-m2"},
    )
    v_rv = CycleTitheValidator(
        chain=_make_real_read_chain(lambda *a, **k: {"outcome": "submitted", "success": True}),
        wallet=w_v, db_path=p0_dir / "b_v.db", cache_dir=cache_dir,
        require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1", "hk-m2"},
    )
    v_ro.ref_wasm = dict(ref_wasm_map)
    v_rv.ref_wasm = dict(ref_wasm_map)
    v_ro._fetch_reveal_http_status = lambda c, **k: (rv_ep1, "ok") if c.commit_hash == ch_ep1 else (None, "missing")  # type: ignore[method-assign]
    v_rv._fetch_reveal_http_status = lambda c, **k: (None, "timeout")  # type: ignore[method-assign]
    r_ro, r_rv = execute_dual_validator_consensus_round(
        v_ro, v_rv, epoch=1, commit_start_block=200, deadline_block=220, pinned_round=exp_rnd,
        drand_beacon=b1, reveals=None, active_uids=[0, 1, 2],
        active_hotkeys={0: "hk-0", 1: "hk-m1", 2: "hk-m2"},
        decision_path=p0_dir / "dec.json",
    )
    assert r_ro["epoch_manifest_digest"] == r_rv["epoch_manifest_digest"]
    assert len(r_ro["advances"]) == 1 and r_ro["advances"][0]["uid"] == 1
    assert all(b == 220 for b in at_blocks_seen) and len(at_blocks_seen) >= 4
    # Wrong-epoch commit `ch_old` MUST NOT appear in terminal_seen or cooldowns!
    assert ch_old not in v_ro.seen_commit_hashes and v_ro.hotkey_cooldowns["int8_quant_dot"] == {}

    # --- 2. P1: Partial caller `reveals` freezes BOTH scorers AND ignores mutable disk cache ---
    part_dir = tmp_path / "p1_partial_frozen"
    part_dir.mkdir()
    ch_m2 = make_commit_hash(hon_int8.encode("utf-8"), "hk-m2", b"r21m2", netuid=673, task_id="int8_quant_dot", epoch=1)
    rv_m2 = RevealPayload(hotkey="hk-m2", uid=2, task_id="int8_quant_dot", commit_hash=ch_m2, salt="r21m2", kernel_rs=hon_int8, commit_block=211, reveal_after_block=220)
    cp_1 = CommitPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch_ep1, commit_block=210, epoch=1)
    cp_2 = CommitPayload(hotkey="hk-m2", uid=2, task_id="int8_quant_dot", commit_hash=ch_m2, commit_block=211, epoch=1)

    def _make_strict_chain(commits_list):
        ch = CycleTitheChainClient(network="test", netuid=673, offline=False)
        ch.current_block = lambda: 230  # type: ignore[method-assign]
        ch.finalized_block = lambda: 225  # type: ignore[method-assign]
        ch.block_hash = lambda blk: "21" * 32  # type: ignore[method-assign]
        ch.block_timestamp_s = lambda blk: 1_765_000_000.0  # type: ignore[method-assign]
        ch.read_commitments = lambda hotkeys_to_uids=None, axon_endpoints=None, *, at_block=None: list(commits_list)  # type: ignore[method-assign]
        ch.read_metagraph = lambda at_block=None: {"registered_uids": [0, 1, 2], "active_hotkeys": {0: "hk-0", 1: "hk-m1", 2: "hk-m2"}, "axon_endpoints": {}}  # type: ignore[method-assign]
        ch.submit_weights = lambda *a, **k: {"outcome": "submitted", "success": True}  # type: ignore[method-assign]
        return ch

    v_po = CycleTitheValidator(chain=_make_strict_chain([cp_1, cp_2]), wallet=w_o, db_path=part_dir / "a_o.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1", "hk-m2"})
    v_pv = CycleTitheValidator(chain=_make_strict_chain([cp_1, cp_2]), wallet=w_v, db_path=part_dir / "b_v.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1", "hk-m2"})
    v_po.ref_wasm = dict(ref_wasm_map)
    v_pv.ref_wasm = dict(ref_wasm_map)
    # Pre-seed mutable disk cache dir with `ch_m2` AND return `rv_m2` from HTTP on peer 2 only:
    # BOTH MUST be ignored because caller supplied partial `reveals={ch_ep1: rv_ep1}` -> frozen snapshot!
    mut_cache = part_dir / "paired_reveal_cache_ep1"
    mut_cache.mkdir()
    (mut_cache / f"{ch_m2}.json").write_text(json.dumps(rv_m2.model_dump()), encoding="utf-8")
    http_calls = {"n": 0}
    v_po._fetch_reveal_http_status = lambda *a, **k: (http_calls.__setitem__("n", http_calls["n"] + 1), (None, "timeout"))[1]  # type: ignore[method-assign]
    v_pv._fetch_reveal_http_status = lambda *a, **k: (http_calls.__setitem__("n", http_calls["n"] + 1), (rv_m2, "ok"))[1]  # type: ignore[method-assign]
    r_po, r_pv = execute_dual_validator_consensus_round(
        v_po, v_pv, epoch=1, commit_start_block=200, deadline_block=220, pinned_round=exp_rnd,
        drand_beacon=b1, reveals={ch_ep1: rv_ep1}, active_uids=[0, 1, 2],
        active_hotkeys={0: "hk-0", 1: "hk-m1", 2: "hk-m2"}, decision_path=part_dir / "dec.json",
    )
    assert http_calls["n"] == 0
    assert r_po["epoch_manifest_digest"] == r_pv["epoch_manifest_digest"]
    assert len(r_po["advances"]) == 1 and r_po["advances"][0]["uid"] == 1
    assert any(r["hotkey"] == "hk-m2" and r["reason"] == "missing_reveal" for r in r_po["rejections"])
    # Also verify direct `prepare_epoch(..., forbid_http_reveal_fetch=True, preimage_cache_dir=mut_cache)` ignores disk cache!
    v_dc = CycleTitheValidator(chain=_make_strict_chain([cp_2]), wallet=w_o, db_path=part_dir / "dc.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m2"})
    v_dc.ref_wasm = dict(ref_wasm_map)
    prep_dc = v_dc.prepare_epoch(
        epoch=1, drand_beacon=b1, reveals={}, active_uids=[0, 2], active_hotkeys={0: "hk-0", 2: "hk-m2"},
        commit_start_block=200, commit_deadline_block=220, pinned_drand_round=exp_rnd,
        preimage_cache_dir=mut_cache, forbid_http_reveal_fetch=True,
    )
    assert any(r["hotkey"] == "hk-m2" and r["reason"] == "missing_reveal" for r in prep_dc["summary"]["rejections"])

    # --- 3. P1: Single-write miner durability, preserve pre-existing stage on aborted retry, corrupt live_reveals.json ---
    m_dir = tmp_path / "miner_single_write"
    st_dir = m_dir / "staged_reveals_ep1"
    m_clk = {"cur": 215, "fin": 212, "writes": 0, "writes_after_height": 0, "checked_height": False}
    c_sw = CycleTitheChainClient(network="test", netuid=673, offline=False)

    def _cur_blk():
        m_clk["checked_height"] = True
        return m_clk["cur"]

    c_sw.current_block = _cur_blk  # type: ignore[method-assign]
    c_sw.finalized_block = lambda: m_clk["fin"]  # type: ignore[method-assign]
    c_sw.post_commitment = lambda *a, **k: {"success": True}  # type: ignore[method-assign]
    orig_awj = miner_mod._atomic_write_json

    def _count_awj(p, rec):
        m_clk["writes"] += 1
        if m_clk["checked_height"]:
            m_clk["writes_after_height"] += 1
        orig_awj(p, rec)

    m_sw = CycleTitheMiner(uid=1, hotkey="hk-m1", chain=c_sw, strategy="honest_v1", cache_dir=cache_dir, reveal_stage_dir=st_dir)
    with monkeypatch.context() as mp:
        mp.setattr(miner_mod, "_atomic_write_json", _count_awj)
        cm_sw, rv_sw = m_sw.prepare_and_commit("rle_delta_codec", epoch=1, salt="fixedsalt21", reveal_after_block=220, commit_window=(200, 220))
    assert m_clk["writes"] == 1 and m_clk["writes_after_height"] == 0
    stage_file = st_dir / f"{cm_sw.commit_hash}.json"
    assert stage_file.exists()

    # Aborted retry with SAME salt after window closes MUST preserve the pre-existing stage file!
    m_clk["cur"] = 220
    with pytest.raises(ValueError, match="commit_window_already_closed"):
        m_sw.prepare_and_commit("rle_delta_codec", epoch=1, salt="fixedsalt21", reveal_after_block=220, commit_window=(200, 220))
    assert stage_file.exists()

    # Corrupt/truncated `live_reveals.json` MUST NOT abort `load_miner_reveal_stores`; staged reveals still load!
    corrupt_arch = m_dir / "live_reveals.json"
    corrupt_arch.write_text('{"truncated": ', encoding="utf-8")
    loaded = load_miner_reveal_stores(corrupt_arch, state_dir=m_dir)
    assert cm_sw.commit_hash in loaded
    # Dynamic `fallback_lookup` serves reveals staged AFTER app startup without restart (still HTTP 425 gated)!
    dyn_app = create_miner_http_app(
        reveal_store={}, hotkey="hk-m1", role="miner:honest_v1",
        get_current_block=lambda: m_clk["fin"], require_phase_gate=True,
        fallback_lookup=lambda norm: load_staged_reveal_by_hash(st_dir, norm, hotkey="hk-m1"),
    )
    tc_dyn = TestClient(dyn_app)
    m_clk["fin"] = 220
    assert tc_dyn.get(f"/reveal/{cm_sw.commit_hash}").status_code == 425
    m_clk["fin"] = 221
    assert tc_dyn.get(f"/reveal/{cm_sw.commit_hash}").status_code == 200

    # --- 4. P1: Raw SQLite validation, JSON null manifest rejection, scoped legacy bounty_weight repair ---
    base_db = p0_dir / "a_o.db"
    # Empty advance hotkey rejected!
    db_ehk = tmp_path / "empty_adv_hk.db"
    db_ehk.write_bytes(base_db.read_bytes())
    with sqlite3.connect(db_ehk) as conn:
        conn.execute("UPDATE advances SET hotkey = '' WHERE epoch = 1")
    with pytest.raises(RuntimeError, match="hydrated_invalid_advance_row_keys"):
        CycleTitheValidator(chain=_make_strict_chain([]), wallet=w_o, db_path=db_ehk, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)

    # Fractional `hotkey_cooldowns.blocked_through_epoch` rejected BEFORE int truncation!
    db_fhcd = tmp_path / "frac_hcd.db"
    db_fhcd.write_bytes(base_db.read_bytes())
    with sqlite3.connect(db_fhcd) as conn:
        conn.execute("INSERT INTO hotkey_cooldowns (task_id, hotkey, blocked_through_epoch) VALUES ('rle_delta_codec', 'hk-m1', 5.5)")
    with pytest.raises(RuntimeError, match="hydrated_invalid_hotkey_cooldown_row"):
        CycleTitheValidator(chain=_make_strict_chain([]), wallet=w_o, db_path=db_fhcd, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)

    # `_init_db()` MUST NOT silently backfill NULL `bounty_weight` on modern epochs!
    db_nbw = tmp_path / "modern_null_bw.db"
    db_nbw.write_bytes(base_db.read_bytes())
    with sqlite3.connect(db_nbw) as conn:
        conn.execute("UPDATE advances SET bounty_weight = NULL WHERE epoch = 1")
    with pytest.raises(RuntimeError, match="hydrated_missing_modern_advance_bounty_weight"):
        CycleTitheValidator(chain=_make_strict_chain([]), wallet=w_o, db_path=db_nbw, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)

    # Explicit JSON `null` collections & missing keys in `_derive_consensus_state_from_manifest` rejected!
    for bad_key in ("advances", "hotkey_cooldowns", "paid_binaries", "terminal_seen"):
        m_null = {"advances": [], "hotkey_cooldowns": {}, "paid_binaries": {}, "terminal_seen": []}
        m_null[bad_key] = None
        with pytest.raises(ValueError, match=f"invalid_manifest_{bad_key}"):
            v_ro._derive_consensus_state_from_manifest(m_null)
        m_miss = {k: v for k, v in m_null.items() if k != bad_key}
        with pytest.raises(ValueError, match=f"missing_manifest_{bad_key}"):
            v_ro._derive_consensus_state_from_manifest(m_miss)

    # --- 5. P1: `reconcile_runner_window_evidence` verifies manifest & aborts on corrupt/tampered seals ---
    rec_good = tmp_path / "rec_good"
    rec_good.mkdir()
    (rec_good / "val_owner_live.db").write_bytes(base_db.read_bytes())
    assert reconcile_runner_window_evidence(rec_good, 1) == (True, (200, 220), None)

    # Tampered outer `deadline_block` disagreeing with verified `manifest_body` MUST abort!
    rec_tamper = tmp_path / "rec_tamper"
    rec_tamper.mkdir()
    tamper_db = rec_tamper / "val_owner_live.db"
    tamper_db.write_bytes(base_db.read_bytes())
    with sqlite3.connect(tamper_db) as conn:
        rj = json.loads(conn.execute("SELECT receipt_json FROM epochs WHERE epoch = 1").fetchone()[0])
        rj["deadline_block"] = 999
        conn.execute("UPDATE epochs SET receipt_json = ? WHERE epoch = 1", (json.dumps(rj),))
    with pytest.raises(RuntimeError, match="surviving_seal_outer_window_mismatch"):
        reconcile_runner_window_evidence(rec_tamper, 1)

    # Corrupt/unusable surviving seal receipt MUST abort rather than publishing a replacement window!
    rec_bad = tmp_path / "rec_bad"
    rec_bad.mkdir()
    bad_db = rec_bad / "val_owner_live.db"
    bad_db.write_bytes(base_db.read_bytes())
    with sqlite3.connect(bad_db) as conn:
        conn.execute("UPDATE epochs SET receipt_json = '{bad_json' WHERE epoch = 1")
    with pytest.raises(RuntimeError, match="corrupt_surviving_seal_receipt"):
        reconcile_runner_window_evidence(rec_bad, 1)

    # --- 6. P2: Long `>8 KiB` rustc command line still matches while `rustc-wrapper` is still rejected ---
    long_flags = b" --cfg " + b"x" * 9000
    long_rustc = b"  process didn't exit successfully: `/usr/bin/rustc" + long_flags + b"` (exit status: 1)"
    assert _line_is_rustc_exit_1(long_rustc) is True
    long_wrap = b"  process didn't exit successfully: `/usr/bin/rustc-wrapper /usr/bin/rustc" + long_flags + b"` (exit status: 1)"
    assert _line_is_rustc_exit_1(long_wrap) is False


def test_r22_deep_freeze_cache_verify_concurrent_stage_atomic_cutoff_journal_and_streaming_rustc(
    tmp_path: Path, monkeypatch
) -> None:
    """Verify Round-22 P1 + P2 closures:
    1. Reveal integrity: deep-copied frozen reveal values resist caller/inter-peer mutation; a
       parseable-but-hash-invalid disk cache file does NOT suppress HTTP in `collect_verified_reveals`
       or non-frozen `prepare_epoch`.
    2. Stage ownership & priority: overlapping concurrent same-hash `prepare_and_commit` calls
       serialize through post & cleanup so an aborted retry NEVER unlinks a posted stage (verified
       after restart with HTTP 425 -> 200); validated staged reveals strictly override conflicting
       parseable records in `live_reveals.json`.
    3. Award-time pricing & atomic cutoff: invalid stored cutoff rolls back the single `_init_db`
       transaction with ZERO mutation to modern NULL `bounty_weight` rows; modern advances require
       finite positive non-null `bounty_weight`.
    4. Write-once window publication: manifest-less DB without explicit legacy `meta` fails closed,
       corrupt `epochs` schema missing `receipt_json` fails closed, present-but-NULL modern SQL
       `deadline_block` fails closed, and stage journals with empty `entries: {}` or mismatched peer
       manifest bounds fail closed BEFORE `scheduled_windows` insertion.
    5. Streaming `_RustcExit1LineMatcher`: matches a line whose closing backtick lands inside 8 KiB
       while `(exit status: 1)` straddles the 8192-byte boundary (streamed in 4096-byte and 1-byte
       chunks), while rejecting `rustc-wrapper` and `(exit status: 101)` + spoofed trailer.
    """
    import json
    import sqlite3
    import threading
    from types import SimpleNamespace
    import pytest
    from fastapi.testclient import TestClient

    import cycletithe.subnet.validator as val_mod
    from cycletithe.sandbox import _RustcExit1LineMatcher
    from cycletithe.scoring import make_commit_hash
    from cycletithe.subnet.chain import CycleTitheChainClient
    from cycletithe.subnet.miner import CycleTitheMiner
    from cycletithe.subnet.protocol import CommitPayload, RevealPayload, create_miner_http_app
    from cycletithe.subnet.validator import CycleTitheValidator, verify_stage_journal_window
    from scripts.run_live_testnet_round import (
        execute_dual_validator_consensus_round,
        reconcile_runner_window_evidence,
    )
    from scripts.serve_live_miners import load_miner_reveal_stores
    from scripts.sync_scheduled_epoch import _load_db_epochs

    cache_dir = Path(__file__).resolve().parent.parent / ".cache_wasm"
    w_o = SimpleNamespace(hotkey=SimpleNamespace(ss58_address="hk-r22-owner"))
    w_v = SimpleNamespace(hotkey=SimpleNamespace(ss58_address="hk-r22-val1"))
    v_ref = CycleTitheValidator(chain=CycleTitheChainClient(offline=True), db_path=tmp_path / "ref.db", cache_dir=cache_dir)
    v_ref.startup_check()
    ref_wasm_map = dict(v_ref.ref_wasm)

    hon_rle = (Path(__file__).resolve().parent.parent / "tasks" / "rle_delta_codec" / "miners" / "honest_v1.rs").read_text(encoding="utf-8")
    ch1 = make_commit_hash(hon_rle.encode("utf-8"), "hk-m1", b"r22s1", netuid=673, task_id="rle_delta_codec", epoch=1)
    cp1 = CommitPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch1, commit_block=210, epoch=1)
    rv1 = RevealPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch1, salt="r22s1", kernel_rs=hon_rle, commit_block=210, reveal_after_block=220)

    def _make_chain(commits_list):
        ch = CycleTitheChainClient(network="test", netuid=673, offline=False)
        ch.current_block = lambda: 255  # type: ignore[method-assign]
        ch.finalized_block = lambda: 250  # type: ignore[method-assign]
        ch.block_hash = lambda blk: "22" * 32  # type: ignore[method-assign]
        ch.block_timestamp_s = lambda blk: 1_765_000_000.0  # type: ignore[method-assign]
        ch.read_commitments = lambda hotkeys_to_uids=None, axon_endpoints=None, *, at_block=None: list(commits_list)  # type: ignore[method-assign]
        ch.read_metagraph = lambda at_block=None: {"registered_uids": [0, 1, 2], "active_hotkeys": {0: "hk-0", 1: "hk-m1", **{c.uid: c.hotkey for c in (commits_list or [])}}, "axon_endpoints": {}}  # type: ignore[method-assign]
        ch.submit_weights = lambda *a, **k: {"outcome": "submitted", "success": True}  # type: ignore[method-assign]
        return ch

    exp_rnd = _make_chain([]).pin_drand_round_for_block(220)
    b1 = {"round": exp_rnd, "signature": "22" * 48, "randomness": "32" * 32, "bls_verified": True}
    monkeypatch.setattr(val_mod, "verify_drand_beacon", lambda b, **kw: dict(b))

    # --- 1a. Deep-copied frozen RevealPayload resists caller mutation between peer 1 & peer 2 ---
    mut_dir = tmp_path / "deep_freeze"
    mut_dir.mkdir()
    v_mo = CycleTitheValidator(chain=_make_chain([cp1]), wallet=w_o, db_path=mut_dir / "a_o.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1"})
    v_mv = CycleTitheValidator(chain=_make_chain([cp1]), wallet=w_v, db_path=mut_dir / "b_v.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1"})
    v_mo.ref_wasm = dict(ref_wasm_map)
    v_mv.ref_wasm = dict(ref_wasm_map)
    caller_rv = rv1.model_copy(deep=True)
    orig_mo_prep = v_mo.prepare_epoch

    def _prep_then_mutate(*a, **k):
        res = orig_mo_prep(*a, **k)
        # Mutate the caller-owned RevealPayload IN PLACE between peer 1 and peer 2!
        caller_rv.salt = "tampered_after_peer1"
        caller_rv.kernel_rs = "broken"
        return res

    v_mo.prepare_epoch = _prep_then_mutate  # type: ignore[method-assign]
    r_mo, r_mv = execute_dual_validator_consensus_round(
        v_mo, v_mv, epoch=1, commit_start_block=200, deadline_block=220, pinned_round=exp_rnd,
        drand_beacon=b1, reveals={ch1: caller_rv}, active_uids=[0, 1],
        active_hotkeys={0: "hk-0", 1: "hk-m1"}, decision_path=mut_dir / "dec.json",
    )
    assert r_mo["epoch_manifest_digest"] == r_mv["epoch_manifest_digest"]
    assert len(r_mo["advances"]) == 1 and r_mo["advances"][0]["uid"] == 1

    # --- 1b. Parseable-but-hash-invalid disk cache file does NOT suppress HTTP in collect_verified_reveals ---
    bad_cache = tmp_path / "bad_preimage_cache"
    bad_cache.mkdir()
    poisoned_rv = rv1.model_copy(deep=True)
    poisoned_rv.salt = "wrong_salt_poison"
    (bad_cache / f"{ch1}.json").write_text(json.dumps(poisoned_rv.model_dump()), encoding="utf-8")
    v_pc = CycleTitheValidator(chain=_make_chain([cp1]), wallet=w_o, db_path=tmp_path / "pc.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1"})
    http_hits = {"n": 0}
    v_pc._fetch_reveal_http_status = lambda c, **k: (http_hits.__setitem__("n", http_hits["n"] + 1), (rv1, "ok"))[1]  # type: ignore[method-assign]
    got = v_pc.collect_verified_reveals(
        epoch=1, commit_start_block=200, commit_deadline_block=220,
        active_hotkeys={0: "hk-0", 1: "hk-m1"}, preimage_cache_dir=bad_cache,
    )
    assert http_hits["n"] == 1 and ch1 in got and got[ch1].salt == "r22s1"
    # Poisoned cache file was overwritten with the authentic verified reveal!
    assert json.loads((bad_cache / f"{ch1}.json").read_text(encoding="utf-8"))["salt"] == "r22s1"

    # --- 2. Overlapping concurrent same-hash retries + validated stage overrides bad archive ---
    ov_dir = tmp_path / "overlap_stage"
    ov_stage = ov_dir / "staged_reveals_ep1"
    entered_post = threading.Event()
    release_post = threading.Event()
    ov_clk = {"cur": 215, "fin": 212, "posts": 0}
    c_ov = CycleTitheChainClient(network="test", netuid=673, offline=False)
    c_ov.current_block = lambda: ov_clk["cur"]  # type: ignore[method-assign]
    c_ov.finalized_block = lambda: ov_clk["fin"]  # type: ignore[method-assign]

    def _slow_post(*a, **k):
        entered_post.set()
        release_post.wait(timeout=5.0)
        ov_clk["posts"] += 1
        ov_clk["cur"] = 220  # Window closes right as Thread 1 finishes posting!
        return {"success": True}

    c_ov.post_commitment = _slow_post  # type: ignore[method-assign]
    m1 = CycleTitheMiner(uid=1, hotkey="hk-m1", chain=c_ov, strategy="honest_v1", cache_dir=cache_dir, reveal_stage_dir=ov_stage)
    m2 = CycleTitheMiner(uid=1, hotkey="hk-m1", chain=c_ov, strategy="honest_v1", cache_dir=cache_dir, reveal_stage_dir=ov_stage)
    res_t1: dict[str, object] = {}
    res_t2: dict[str, object] = {}

    def _run_t1():
        res_t1["ok"] = m1.prepare_and_commit("rle_delta_codec", epoch=1, salt="ovsalt22", reveal_after_block=220, commit_window=(200, 220))

    def _run_t2():
        try:
            m2.prepare_and_commit("rle_delta_codec", epoch=1, salt="ovsalt22", reveal_after_block=220, commit_window=(200, 220))
        except Exception as exc:
            res_t2["err"] = exc

    t1 = threading.Thread(target=_run_t1)
    t1.start()
    assert entered_post.wait(timeout=5.0)
    t2 = threading.Thread(target=_run_t2)
    t2.start()
    # Give Thread 2 time to queue on the per-hash lock while Thread 1 is mid-post!
    release_post.wait(timeout=0.05)
    release_post.set()
    t1.join(timeout=5.0)
    t2.join(timeout=5.0)
    assert "ok" in res_t1 and isinstance(res_t2.get("err"), ValueError)
    assert "commit_window_already_closed" in str(res_t2["err"])
    cm_ov, rv_ov = res_t1["ok"]  # type: ignore[misc]
    assert (ov_stage / f"{cm_ov.commit_hash}.json").exists()

    # Conflicting parseable record in `live_reveals.json` MUST be overridden by intact validated stage!
    bad_arch = ov_dir / "live_reveals.json"
    bad_rec = rv_ov.model_dump()
    bad_rec["salt"] = "corrupt_archive_salt"
    bad_rec["reveal_after_block"] = 999999
    bad_arch.write_text(json.dumps({cm_ov.commit_hash: bad_rec}), encoding="utf-8")
    del m1, m2
    reloaded = load_miner_reveal_stores(bad_arch, state_dir=ov_dir)
    assert reloaded[cm_ov.commit_hash]["salt"] == "ovsalt22"
    assert reloaded[cm_ov.commit_hash]["reveal_after_block"] == 220
    tc_ov = TestClient(
        create_miner_http_app(
            reveal_store={k: v for k, v in reloaded.items() if v.get("hotkey") == "hk-m1"},
            hotkey="hk-m1", role="miner:honest_v1",
            get_current_block=lambda: ov_clk["fin"], require_phase_gate=True,
        )
    )
    ov_clk["fin"] = 220
    assert tc_ov.get(f"/reveal/{cm_ov.commit_hash}").status_code == 425
    ov_clk["fin"] = 221
    r200 = tc_ov.get(f"/reveal/{cm_ov.commit_hash}")
    assert r200.status_code == 200 and r200.json()["salt"] == "ovsalt22"

    # --- 3. Atomic cutoff+backfill rollback & mandatory non-null positive `bounty_weight` on modern advances ---
    base_db = mut_dir / "a_o.db"
    db_atom = tmp_path / "atomic_cutoff.db"
    db_atom.write_bytes(base_db.read_bytes())
    with sqlite3.connect(db_atom) as conn:
        conn.execute("UPDATE meta SET value = '9' WHERE key = 'legacy_manifest_cutoff_epoch'")
        conn.execute("UPDATE advances SET bounty_weight = NULL WHERE epoch = 1")
    with pytest.raises(RuntimeError, match="hydrated_corrupt_legacy_cutoff_exceeds_tip"):
        CycleTitheValidator(chain=_make_chain([]), wallet=w_o, db_path=db_atom, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    # Verify ZERO disk mutation: modern advance `bounty_weight` remained NULL because `_init_db` rolled back!
    with sqlite3.connect(db_atom) as conn:
        bw_after = conn.execute("SELECT bounty_weight FROM advances WHERE epoch = 1").fetchone()[0]
    assert bw_after is None

    # Modern advance missing or NULL or zero `bounty_weight` rejected by `_derive_consensus_state_from_manifest`!
    base_adv = {
        "epoch": 1, "task_id": "rle_delta_codec", "uid": 1, "hotkey": "hk-m1",
        "commit_block": 210, "commit_hash": ch1, "artifact_hash": "aa" * 32,
        "prev_frontier": 0.0, "new_frontier": 0.5, "delta": 0.5, "bounty_weight": 0.15,
    }
    for bad_bw in (None, 0.0, -0.1, "0.15"):
        bad_a = dict(base_adv, bounty_weight=bad_bw)
        with pytest.raises(ValueError, match="invalid_manifest_advance_fields"):
            v_mo._derive_consensus_state_from_manifest(
                {"advances": [bad_a], "hotkey_cooldowns": {}, "paid_binaries": {}, "terminal_seen": []}
            )
    miss_a = {k: v for k, v in base_adv.items() if k != "bounty_weight"}
    with pytest.raises(ValueError, match="invalid_manifest_advance_fields"):
        v_mo._derive_consensus_state_from_manifest(
            {"advances": [miss_a], "hotkey_cooldowns": {}, "paid_binaries": {}, "terminal_seen": []}
        )

    # --- 4. Write-once window publication: explicit legacy meta, NULL modern SQL deadline, verified journal ---
    db_nometa = tmp_path / "nometa_legacy.db"
    with sqlite3.connect(db_nometa) as conn:
        conn.execute("CREATE TABLE epochs (epoch INTEGER PRIMARY KEY, submission_status TEXT, receipt_json TEXT)")
        conn.execute("INSERT INTO epochs VALUES (4, 'failed', ?)", (json.dumps({"commit_start_block": 100, "deadline_block": 110}),))
    with pytest.raises(RuntimeError, match="corrupt_surviving_modern_seal_missing_manifest"):
        _load_db_epochs(db_nometa)

    db_norj = tmp_path / "no_receipt_col.db"
    with sqlite3.connect(db_norj) as conn:
        conn.execute("CREATE TABLE epochs (epoch INTEGER PRIMARY KEY, submission_status TEXT)")
        conn.execute("INSERT INTO epochs VALUES (1, 'ready')")
    with pytest.raises(RuntimeError, match="corrupt_epochs_schema_missing_receipt_json"):
        _load_db_epochs(db_norj)

    # Present-but-NULL modern SQL `deadline_block` MUST fail closed in BOTH runner & sync!
    null_dl_dir = tmp_path / "null_dl_dir"
    null_dl_dir.mkdir()
    null_dl_db = null_dl_dir / "val_owner_live.db"
    null_dl_db.write_bytes(base_db.read_bytes())
    with sqlite3.connect(null_dl_db) as conn:
        conn.execute("UPDATE epochs SET deadline_block = NULL WHERE epoch = 1")
    with pytest.raises(RuntimeError, match="surviving_seal_sql_deadline_mismatch"):
        reconcile_runner_window_evidence(null_dl_dir, 1)
    with pytest.raises(RuntimeError, match="surviving_seal_sql_deadline_mismatch"):
        _load_db_epochs(null_dl_db)

    # Stage journal with empty `entries: {}` OR mismatched peer manifest bounds MUST fail closed!
    j_empty = tmp_path / "paired_stage_journal_ep1.json"
    j_empty.write_text(
        json.dumps({"epoch": 1, "commit_start_block": 100, "deadline_block": 110, "epoch_manifest_digest": "aa" * 32, "entries": {}}),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="corrupt_stage_journal_entries"):
        verify_stage_journal_window(j_empty, 1)

    mb_bad = {"netuid": 673, "execution_mode": "live", "epoch": 1, "commit_start_block": 100, "deadline_block": 120, "weights": {"0": 1.0}}
    dig_bad = val_mod._hash_manifest_body(mb_bad)
    ent_bad = {
        "mode": "fresh", "epoch": 1, "commit_start_block": 100, "commit_deadline_block": 110,
        "epoch_manifest_digest": dig_bad, "manifest_body": mb_bad,
        "summary": {"epoch": 1, "commit_start_block": 100, "deadline_block": 110, "drand": {"round": 1, "signature": "00"}, "audit_digest": "a", "w_burn": 1.0, "evaluations": [], "epoch_manifest_digest": dig_bad, "manifest_body": mb_bad},
    }
    j_badwin = tmp_path / "paired_stage_journal_badwin_ep1.json"
    j_badwin.write_text(
        json.dumps({"epoch": 1, "commit_start_block": 100, "deadline_block": 110, "epoch_manifest_digest": dig_bad, "entries": {"a": ent_bad, "b": ent_bad}}),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="journal_manifest_window_mismatch"):
        verify_stage_journal_window(j_badwin, 1)

    # --- 5. Streaming `_RustcExit1LineMatcher` across the exact 8192-byte boundary ---
    prefix = b"  process didn't exit successfully: `/usr/bin/rustc --cfg "
    pad_len = 8188 - len(prefix)
    boundary_line = prefix + (b"x" * pad_len) + b"` (exit status: 1)"
    assert boundary_line[8188:8189] == b"`" and len(boundary_line) > 8192
    for chunk_sz in (4096, 8192, 1):
        m = _RustcExit1LineMatcher()
        for off in range(0, len(boundary_line), chunk_sz):
            m.feed(boundary_line[off : off + chunk_sz])
        assert m.finish() is True

    spoof_line = b"  process didn't exit successfully: `/usr/bin/rustc` (exit status: 101) " + (b"z" * 9000) + b"` (exit status: 1)"
    ms = _RustcExit1LineMatcher()
    for off in range(0, len(spoof_line), 4096):
        ms.feed(spoof_line[off : off + 4096])
    assert ms.finish() is False

    wrap_boundary = b"  process didn't exit successfully: `/usr/bin/rustc-wrapper /usr/bin/rustc " + (b"x" * 8120) + b"` (exit status: 1)"
    mw = _RustcExit1LineMatcher()
    for off in range(0, len(wrap_boundary), 4096):
        mw.feed(wrap_boundary[off : off + 4096])
    assert mw.finish() is False


def test_r23_nonfrozen_cache_repair_stage_conflict_atomic_ddl_roster_journal_and_unified_window(
    tmp_path: Path, monkeypatch
) -> None:
    """Verify Round-23 P1 + P2 closures:
    1. Non-frozen `prepare_epoch()` atomically replaces a poisoned disk cache entry when authentic
       bytes are fetched over HTTP, so a subsequent retry succeeds from disk even when HTTP is down.
    2. Stage ownership: conflicting `reveal_after_block` raises `stage_file_metadata_conflict`
       WITHOUT altering or deleting the existing stage file; repairing a corrupt pre-existing file
       never grants abort-unlink ownership; `load_staged_reveals` binds filename stem to `commit_hash`;
       empty stage-dir discovery results respect TTL caching.
    3. True single `BEGIN IMMEDIATE` migration in `_init_db()`: a failed migration on an older schema
       (missing `bounty_weight` column + unreadable covered receipt) rolls back BOTH DDL schema
       changes (`ALTER TABLE`, `schema_version`) AND row data unchanged on disk!
    4. `reconcile_runner_window_evidence()` rejects journals with wrong peer roster (`a.db`/`b.db`),
       wrong netuid/mode, missing `summary`/artifacts for unsealed peers, OR DB cutoff > tip BEFORE
       `scheduled_windows` publication.
    5. Unified `publish_or_load_live_epoch_window()` enforces identical bounds across direct runner
       and scheduled sync when `scheduled_windows.db` is absent but `sync_window.json` is intact.
    """
    import hashlib
    import json
    import sqlite3
    from types import SimpleNamespace
    import pytest

    import cycletithe.subnet.validator as val_mod
    from cycletithe.scoring import make_commit_hash
    from cycletithe.subnet.chain import CycleTitheChainClient
    from cycletithe.subnet.miner import CycleTitheMiner, load_staged_reveals
    from cycletithe.subnet.protocol import CommitPayload, RevealPayload
    from cycletithe.subnet.validator import CycleTitheValidator
    from cycletithe.subnet.window import publish_or_load_live_epoch_window
    from scripts.run_live_testnet_round import reconcile_runner_window_evidence
    from scripts.serve_live_miners import _make_cached_stage_dir_provider

    cache_dir = Path(__file__).resolve().parent.parent / ".cache_wasm"
    w_o = SimpleNamespace(hotkey=SimpleNamespace(ss58_address="hk-r23-owner"))
    v_ref = CycleTitheValidator(chain=CycleTitheChainClient(offline=True), db_path=tmp_path / "ref.db", cache_dir=cache_dir)
    v_ref.startup_check()
    ref_wasm_map = dict(v_ref.ref_wasm)

    hon_rle = (Path(__file__).resolve().parent.parent / "tasks" / "rle_delta_codec" / "miners" / "honest_v1.rs").read_text(encoding="utf-8")
    ch1 = make_commit_hash(hon_rle.encode("utf-8"), "hk-m1", b"r23s1", netuid=673, task_id="rle_delta_codec", epoch=1)
    cp1 = CommitPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch1, commit_block=210, epoch=1)
    rv1 = RevealPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch1, salt="r23s1", kernel_rs=hon_rle, commit_block=210, reveal_after_block=220)

    def _make_chain(commits_list):
        ch = CycleTitheChainClient(network="test", netuid=673, offline=False)
        ch.current_block = lambda: 255  # type: ignore[method-assign]
        ch.finalized_block = lambda: 250  # type: ignore[method-assign]
        ch.block_hash = lambda blk: "23" * 32  # type: ignore[method-assign]
        ch.block_timestamp_s = lambda blk: 1_765_000_000.0  # type: ignore[method-assign]
        ch.read_commitments = lambda hotkeys_to_uids=None, axon_endpoints=None, *, at_block=None: list(commits_list)  # type: ignore[method-assign]
        ch.submit_weights = lambda *a, **k: {"outcome": "submitted", "success": True}  # type: ignore[method-assign]
        return ch

    exp_rnd = _make_chain([]).pin_drand_round_for_block(220)
    b1 = {"round": exp_rnd, "signature": "23" * 48, "randomness": "33" * 32, "bls_verified": True}
    monkeypatch.setattr(val_mod, "verify_drand_beacon", lambda b, **kw: dict(b))

    # --- 1. Non-frozen `prepare_epoch()` repairs poisoned disk cache; 2nd call succeeds with HTTP offline! ---
    nf_cache = tmp_path / "nf_cache"
    nf_cache.mkdir()
    poison_rv = rv1.model_copy(deep=True)
    poison_rv.salt = "bad_disk_salt"
    (nf_cache / f"{ch1}.json").write_text(json.dumps(poison_rv.model_dump()), encoding="utf-8")
    v_nf = CycleTitheValidator(
        chain=_make_chain([cp1]), wallet=w_o, db_path=tmp_path / "nf.db", cache_dir=cache_dir,
        require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1"},
    )
    v_nf.ref_wasm = dict(ref_wasm_map)
    http_state = {"online": True, "calls": 0}
    v_nf._fetch_reveal_http_status = (
        lambda c, **k: (http_state.__setitem__("calls", http_state["calls"] + 1), (rv1, "ok") if http_state["online"] else (None, "timeout"))[1]
    )  # type: ignore[method-assign]
    p1 = v_nf.prepare_epoch(
        epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"},
        commit_start_block=200, commit_deadline_block=220, pinned_drand_round=exp_rnd,
        preimage_cache_dir=nf_cache, forbid_http_reveal_fetch=False,
    )
    assert http_state["calls"] == 1 and len(p1["summary"]["advances"]) == 1
    assert json.loads((nf_cache / f"{ch1}.json").read_text(encoding="utf-8"))["salt"] == "r23s1"
    # Second call with HTTP completely offline MUST succeed from repaired disk cache with 0 HTTP calls!
    http_state["online"] = False
    p2 = v_nf.prepare_epoch(
        epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"},
        commit_start_block=200, commit_deadline_block=220, pinned_drand_round=exp_rnd,
        preimage_cache_dir=nf_cache, forbid_http_reveal_fetch=False,
    )
    assert http_state["calls"] == 1 and p2["epoch_manifest_digest"] == p1["epoch_manifest_digest"]
    assert len(p2["summary"]["advances"]) == 1

    # --- 2. Stage metadata conflict preserves existing file; repaired pre-existing file never unlinked ---
    st_dir = tmp_path / "stage_own"
    clk = {"cur": 215, "fin": 212}
    c_m = CycleTitheChainClient(network="test", netuid=673, offline=False)
    c_m.current_block = lambda: clk["cur"]  # type: ignore[method-assign]
    c_m.finalized_block = lambda: clk["fin"]  # type: ignore[method-assign]
    c_m.post_commitment = lambda *a, **k: {"success": True}  # type: ignore[method-assign]
    miner = CycleTitheMiner(uid=1, hotkey="hk-m1", chain=c_m, strategy="honest_v1", cache_dir=cache_dir, reveal_stage_dir=st_dir)
    cm_s, rv_s = miner.prepare_and_commit("rle_delta_codec", epoch=1, salt="r23own", reveal_after_block=220, commit_window=(200, 220))
    st_file = st_dir / f"{cm_s.commit_hash}.json"
    orig_bytes = st_file.read_bytes()
    # Conflicting `reveal_after_block=230` (same ct2 hash!) MUST raise without altering or deleting stage file!
    with pytest.raises(ValueError, match="stage_file_metadata_conflict"):
        miner.prepare_and_commit("rle_delta_codec", epoch=1, salt="r23own", reveal_after_block=230, commit_window=(200, 230))
    assert st_file.exists() and st_file.read_bytes() == orig_bytes

    # Corrupt pre-existing stage file repaired when window is closed MUST NOT be unlinked!
    st_file.write_text("{corrupt_stage", encoding="utf-8")
    clk["cur"] = 220
    with pytest.raises(ValueError, match="commit_window_already_closed"):
        miner.prepare_and_commit("rle_delta_codec", epoch=1, salt="r23own", reveal_after_block=220, commit_window=(200, 220))
    assert st_file.exists() and json.loads(st_file.read_text(encoding="utf-8"))["salt"] == "r23own"

    # Filename-stem mismatch is ignored by `load_staged_reveals`, while matching stem loads cleanly
    (st_dir / ("f" * 64 + ".json")).write_text(st_file.read_text(encoding="utf-8"), encoding="utf-8")
    loaded_st = load_staged_reveals(st_dir, hotkey="hk-m1")
    assert set(loaded_st.keys()) == {cm_s.commit_hash}

    # Empty stage-dir discovery result respects TTL cache (no repeated scandir on empty state dir!)
    empty_sdir = tmp_path / "empty_sdir"
    empty_sdir.mkdir()
    discover_calls = {"n": 0}
    import scripts.serve_live_miners as slm_mod
    orig_disc = slm_mod._discover_stage_dirs
    with monkeypatch.context() as mp:
        mp.setattr(slm_mod, "_discover_stage_dirs", lambda **kw: (discover_calls.__setitem__("n", discover_calls["n"] + 1), orig_disc(**kw))[1])
        prov = _make_cached_stage_dir_provider(empty_sdir, ttl_s=60.0)
        assert prov() == [] and prov() == [] and discover_calls["n"] == 1

    # --- 3. Failed migration rolls back BOTH DDL schema changes AND row mutations unchanged! ---
    mig_db = tmp_path / "legacy_v2_corrupt.db"
    with sqlite3.connect(mig_db) as conn:
        conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)")
        for k, v in (
            ("network", "test"),
            ("netuid", "673"),
            ("execution_mode", "live"),
            ("validator_hotkey", "hk-r23-owner"),
            ("schema_version", "2"),
        ):
            conn.execute("INSERT INTO meta VALUES (?, ?)", (k, v))
        conn.execute("CREATE TABLE epochs (epoch INTEGER PRIMARY KEY, receipt_json TEXT)")
        conn.execute("INSERT INTO epochs VALUES (1, '{unreadable_legacy_json')")
        conn.execute("CREATE TABLE advances (id INTEGER PRIMARY KEY AUTOINCREMENT, epoch INTEGER, task_id TEXT, uid INTEGER, hotkey TEXT, delta REAL, commit_hash TEXT, prev_frontier REAL, new_frontier REAL)")
        conn.execute("INSERT INTO advances (epoch, task_id, uid, hotkey, delta, commit_hash, prev_frontier, new_frontier) VALUES (1, 'rle_delta_codec', 1, 'hk-m1', 0.5, 'cc', 0.0, 0.5)")
    with pytest.raises(RuntimeError, match="hydrated_corrupt_covered_receipt"):
        CycleTitheValidator(
            chain=_make_chain([]), wallet=w_o, db_path=mig_db, cache_dir=cache_dir,
            require_pinned_contracts=False, allow_host_compile=True, legacy_migration_cutoff=1,
        )
    # Verify ZERO mutation on disk: `bounty_weight` column was NOT added, `schema_version` stayed '2', no cutoff inserted!
    with sqlite3.connect(mig_db) as conn:
        adv_cols_after = {r[1] for r in conn.execute("PRAGMA table_info(advances)")}
        meta_after = dict(conn.execute("SELECT key, value FROM meta").fetchall())
    assert "bounty_weight" not in adv_cols_after
    assert meta_after.get("schema_version") == "2" and "legacy_manifest_cutoff_epoch" not in meta_after

    # --- 4. Journal roster / netuid / usable-summary & seal cutoff-vs-tip enforced BEFORE publication ---
    j_dir = tmp_path / "j_strict"
    j_dir.mkdir()
    d_wb = b"\x00asm\x01\x00\x00\x00"
    d_sha = hashlib.sha256(d_wb).hexdigest()
    good_mb = {
        "netuid": 673, "execution_mode": "live", "epoch": 1,
        "commit_start_block": 100, "deadline_block": 110, "weights": {"0": 1.0},
        "champion_hashes": {"rle_delta_codec": d_sha}, "archive_hashes": {"rle_delta_codec": []},
    }
    good_dig = val_mod._hash_manifest_body(good_mb)
    good_ent = {
        "mode": "fresh", "epoch": 1, "commit_start_block": 100, "commit_deadline_block": 110,
        "epoch_manifest_digest": good_dig, "manifest_body": good_mb,
        "summary": {"epoch_manifest_digest": good_dig, "manifest_body": good_mb},
        "champion_wasm_hex": {"rle_delta_codec": d_wb.hex()}, "champion_archive_hex": {"rle_delta_codec": []},
    }
    # 4a. Wrong peer paths (`a.db`/`b.db`) rejected!
    (j_dir / "paired_stage_journal_ep1.json").write_text(
        json.dumps({"epoch": 1, "commit_start_block": 100, "deadline_block": 110, "epoch_manifest_digest": good_dig, "entries": {str(j_dir / "a.db"): good_ent, str(j_dir / "b.db"): good_ent}}),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="stage_journal_roster_mismatch"):
        reconcile_runner_window_evidence(j_dir, 1)

    # 4b. Right peer paths but missing `summary` on unsealed peer rejected!
    no_sum_ent = {k: v for k, v in good_ent.items() if k != "summary"}
    (j_dir / "paired_stage_journal_ep1.json").write_text(
        json.dumps({"epoch": 1, "commit_start_block": 100, "deadline_block": 110, "epoch_manifest_digest": good_dig, "entries": {str((j_dir / "val_owner_live.db").resolve()): no_sum_ent, str((j_dir / "val_val1_live.db").resolve()): no_sum_ent}}),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="journal_missing_summary"):
        reconcile_runner_window_evidence(j_dir, 1)

    # 4c. Wrong `netuid` inside manifest_body rejected!
    bad_net_mb = dict(good_mb, netuid=999)
    bad_net_dig = val_mod._hash_manifest_body(bad_net_mb)
    bad_net_ent = dict(good_ent, epoch_manifest_digest=bad_net_dig, manifest_body=bad_net_mb, summary={"epoch": 1, "commit_start_block": 100, "deadline_block": 110, "drand": {"round": 1, "signature": "00"}, "audit_digest": "a", "w_burn": 1.0, "evaluations": [], "epoch_manifest_digest": bad_net_dig, "manifest_body": bad_net_mb})
    (j_dir / "paired_stage_journal_ep1.json").write_text(
        json.dumps({"epoch": 1, "commit_start_block": 100, "deadline_block": 110, "epoch_manifest_digest": bad_net_dig, "entries": {str((j_dir / "val_owner_live.db").resolve()): bad_net_ent, str((j_dir / "val_val1_live.db").resolve()): bad_net_ent}}),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="journal_manifest_netuid_mismatch"):
        reconcile_runner_window_evidence(j_dir, 1)

    # 4d. Seal DB with cutoff > tip rejected BEFORE window publication!
    bad_cut_dir = tmp_path / "bad_cut_rec"
    bad_cut_dir.mkdir()
    with sqlite3.connect(bad_cut_dir / "val_owner_live.db") as conn:
        conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)")
        for k, v in (("network", "test"), ("netuid", "673"), ("execution_mode", "live"), ("validator_hotkey", "hk-r23-owner"), ("legacy_manifest_cutoff_epoch", "9")):
            conn.execute("INSERT INTO meta VALUES (?, ?)", (k, v))
        conn.execute("CREATE TABLE epochs (epoch INTEGER PRIMARY KEY, receipt_json TEXT)")
        conn.execute("INSERT INTO epochs VALUES (1, '{}')")
    with pytest.raises(RuntimeError, match="hydrated_corrupt_legacy_cutoff_exceeds_tip"):
        reconcile_runner_window_evidence(bad_cut_dir, 2)

    # --- 5. Unified `publish_or_load_live_epoch_window` adopts intact `sync_window.json` identically! ---
    uni_dir = tmp_path / "unified_pub"
    uni_dir.mkdir()
    (uni_dir / "sync_window.json").write_text(
        json.dumps({"network": "test", "netuid": 673, "epoch": 5, "commit_start_block": 500, "commit_deadline_block": 520, "announced_at_block": 495}),
        encoding="utf-8",
    )
    # Conflicting direct-runner requested window MUST fail closed!
    with pytest.raises(RuntimeError, match="conflicting_window_records"):
        publish_or_load_live_epoch_window(
            uni_dir, network="test", netuid=673, target_ep=5, is_recovery=False,
            sealed_window=None, journal_window=None, finalized_block=505, current_block=510,
            isolated_worker_configured=False, requested_window=(512, 532),
        )
    # An unsigned file is insufficient. A trusted seal authorizes recovery, then SQLite is primary.
    with pytest.raises(RuntimeError, match="unverified_window_mirror"):
        publish_or_load_live_epoch_window(
            uni_dir, network="test", netuid=673, target_ep=5, is_recovery=False,
            sealed_window=None, journal_window=None, finalized_block=505, current_block=510,
            isolated_worker_configured=False,
        )
    w_direct = publish_or_load_live_epoch_window(
        uni_dir, network="test", netuid=673, target_ep=5, is_recovery=True,
        sealed_window=(500, 520), journal_window=None, finalized_block=505, current_block=510,
        isolated_worker_configured=False, requested_window=None,
    )
    w_sync = publish_or_load_live_epoch_window(
        uni_dir, network="test", netuid=673, target_ep=5, is_recovery=False,
        sealed_window=None, journal_window=None, finalized_block=505, current_block=510,
        isolated_worker_configured=False,
    )
    assert (w_direct["commit_start_block"], w_direct["commit_deadline_block"]) == (500, 520)
    assert (w_sync["commit_start_block"], w_sync["commit_deadline_block"]) == (500, 520)


def test_r24_stage_io_error_atomic_missing_cutoff_non_dict_manifest_seal_digest_and_monotonic_mirror(
    tmp_path: Path, monkeypatch
) -> None:
    """Verify Round-24 final 5 Astra P1 closures:
    1. Stage read `OSError` propagates WITHOUT overwriting or deleting the existing stage file.
    2. Populated DB missing `legacy_manifest_cutoff_epoch` (and no migration arg) AND covered
       receipt with present non-dict `manifest_body` BOTH roll back inside `_init_db()`'s single
       `BEGIN IMMEDIATE` transaction leaving schema (`bounty_weight`, `schema_version`) unchanged!
    3. Publication rejects an unimportable journal (1-task or missing `parent_epoch`/outer `summary["epoch"]`),
       using the exact shared `validate_journal_entry_recoverable()` validator.
    4. Seal reconciliation requires populated peer identity, expected validator hotkey, modern
       manifest `netuid`/`execution_mode`, cross-peer digest agreement, AND seal-vs-journal digest
       agreement BEFORE `scheduled_windows` publication.
    5. Monotonic mirror & immutable per-epoch mirrors: retrying epoch *e* after epoch *e+1* is
       published NEVER regresses `sync_window.json` AND preserves both `sync_window_ep<e>.json`
       and `sync_window_ep<e+1>.json`.
    """
    import json
    import sqlite3
    from types import SimpleNamespace
    import pytest

    import cycletithe.subnet.validator as val_mod
    from cycletithe.subnet.chain import CycleTitheChainClient
    from cycletithe.subnet.miner import CycleTitheMiner
    from cycletithe.subnet.validator import CycleTitheValidator
    from cycletithe.subnet.window import publish_or_load_live_epoch_window
    from scripts.run_live_testnet_round import reconcile_runner_window_evidence

    cache_dir = Path(__file__).resolve().parent.parent / ".cache_wasm"
    w_o = SimpleNamespace(hotkey=SimpleNamespace(ss58_address="hk-r24-owner"))
    w_v = SimpleNamespace(hotkey=SimpleNamespace(ss58_address="hk-r24-val1"))
    v_ref = CycleTitheValidator(chain=CycleTitheChainClient(offline=True), db_path=tmp_path / "ref.db", cache_dir=cache_dir)
    v_ref.startup_check()
    ref_wasm_map = dict(v_ref.ref_wasm)

    def _make_chain():
        ch = CycleTitheChainClient(network="test", netuid=673, offline=False)
        ch.current_block = lambda: 230  # type: ignore[method-assign]
        ch.finalized_block = lambda: 225  # type: ignore[method-assign]
        ch.block_hash = lambda blk: "24" * 32  # type: ignore[method-assign]
        ch.block_timestamp_s = lambda blk: 1_765_000_000.0  # type: ignore[method-assign]
        ch.read_commitments = lambda hotkeys_to_uids=None, axon_endpoints=None, *, at_block=None: []  # type: ignore[method-assign]
        ch.submit_weights = lambda *a, **k: {"outcome": "submitted", "success": True}  # type: ignore[method-assign]
        return ch

    exp_rnd = _make_chain().pin_drand_round_for_block(220)
    b1 = {"round": exp_rnd, "signature": "24" * 48, "randomness": "34" * 32, "bls_verified": True}
    monkeypatch.setattr(val_mod, "verify_drand_beacon", lambda b, **kw: dict(b))

    # --- 1. Stage read `OSError` propagates WITHOUT overwriting or deleting existing valid stage ---
    st_dir = tmp_path / "stage_io"
    c_m = _make_chain()
    c_m.current_block = lambda: 215  # type: ignore[method-assign]
    c_m.finalized_block = lambda: 212  # type: ignore[method-assign]
    c_m.post_commitment = lambda *a, **k: {"success": True}  # type: ignore[method-assign]
    miner = CycleTitheMiner(uid=1, hotkey="hk-m1", chain=c_m, strategy="honest_v1", cache_dir=cache_dir, reveal_stage_dir=st_dir)
    cm_ok, _ = miner.prepare_and_commit("rle_delta_codec", epoch=1, salt="io24", reveal_after_block=220, commit_window=(200, 220))
    st_file = st_dir / f"{cm_ok.commit_hash}.json"
    orig_bytes = st_file.read_bytes()
    orig_read_bytes = Path.read_bytes

    def _fail_io_on_stage(self_p: Path):
        if self_p == st_file:
            raise OSError("simulated_eio_read_failure")
        return orig_read_bytes(self_p)

    with monkeypatch.context() as mp:
        mp.setattr(Path, "read_bytes", _fail_io_on_stage)
        with pytest.raises(OSError, match="simulated_eio_read_failure"):
            miner.prepare_and_commit("rle_delta_codec", epoch=1, salt="io24", reveal_after_block=230, commit_window=(200, 230))
    assert st_file.exists() and st_file.read_bytes() == orig_bytes

    # --- 2a. Populated v2 DB missing cutoff (no migration arg) rolls back DDL cleanly inside `_init_db` ---
    db_nocut = tmp_path / "v2_missing_cutoff.db"
    with sqlite3.connect(db_nocut) as conn:
        conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)")
        for k, v in (("network", "test"), ("netuid", "673"), ("execution_mode", "live"), ("validator_hotkey", "hk-r24-owner"), ("schema_version", "2")):
            conn.execute("INSERT INTO meta VALUES (?, ?)", (k, v))
        conn.execute("CREATE TABLE epochs (epoch INTEGER PRIMARY KEY, receipt_json TEXT)")
        conn.execute("INSERT INTO epochs VALUES (1, '{}')")
        conn.execute("CREATE TABLE advances (id INTEGER PRIMARY KEY AUTOINCREMENT, epoch INTEGER, task_id TEXT, uid INTEGER, hotkey TEXT, delta REAL, commit_hash TEXT, prev_frontier REAL, new_frontier REAL)")
    with pytest.raises(RuntimeError, match="hydrated_missing_legacy_cutoff_checkpoint"):
        CycleTitheValidator(chain=_make_chain(), wallet=w_o, db_path=db_nocut, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    with sqlite3.connect(db_nocut) as conn:
        assert "bounty_weight" not in {r[1] for r in conn.execute("PRAGMA table_info(advances)")}
        assert dict(conn.execute("SELECT key, value FROM meta").fetchall()).get("schema_version") == "2"

    # --- 2b. Covered receipt with present non-dict `manifest_body: null` rolls back inside `_init_db` ---
    db_ndmb = tmp_path / "v2_nondict_mb.db"
    with sqlite3.connect(db_ndmb) as conn:
        conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)")
        for k, v in (("network", "test"), ("netuid", "673"), ("execution_mode", "live"), ("validator_hotkey", "hk-r24-owner"), ("schema_version", "2")):
            conn.execute("INSERT INTO meta VALUES (?, ?)", (k, v))
        conn.execute("CREATE TABLE epochs (epoch INTEGER PRIMARY KEY, receipt_json TEXT)")
        conn.execute("INSERT INTO epochs VALUES (1, ?)", (json.dumps({"manifest_body": None}),))
        conn.execute("CREATE TABLE advances (id INTEGER PRIMARY KEY AUTOINCREMENT, epoch INTEGER, task_id TEXT, uid INTEGER, hotkey TEXT, delta REAL, commit_hash TEXT, prev_frontier REAL, new_frontier REAL)")
    with pytest.raises(ValueError, match="legacy_migration_cutoff_covers_modern_epoch"):
        CycleTitheValidator(chain=_make_chain(), wallet=w_o, db_path=db_ndmb, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, legacy_migration_cutoff=1)
    with sqlite3.connect(db_ndmb) as conn:
        assert "bounty_weight" not in {r[1] for r in conn.execute("PRAGMA table_info(advances)")}
        assert dict(conn.execute("SELECT key, value FROM meta").fetchall()).get("schema_version") == "2"

    # --- 3 & 4. Seal identity/hotkey/cross-peer digest AND seal-vs-journal digest agreement ---
    s_dir = tmp_path / "seal_bind"
    s_dir.mkdir()
    v1 = CycleTitheValidator(chain=_make_chain(), wallet=w_o, db_path=s_dir / "val_owner_live.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v2 = CycleTitheValidator(chain=_make_chain(), wallet=w_v, db_path=s_dir / "val_val1_live.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v1.ref_wasm = dict(ref_wasm_map)
    v2.ref_wasm = dict(ref_wasm_map)
    v1.run_epoch(epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=200, commit_deadline_block=220, pinned_drand_round=exp_rnd, dry_run=False)
    v2.run_epoch(epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=200, commit_deadline_block=220, pinned_drand_round=exp_rnd, dry_run=False)

    # Matching expected hotkeys succeed cleanly
    assert reconcile_runner_window_evidence(
        s_dir, 1, expected_hotkeys={"val_owner_live.db": "hk-r24-owner", "val_val1_live.db": "hk-r24-val1"}
    ) == (True, (200, 220), None)
    # Wrong expected validator hotkey MUST fail closed!
    with pytest.raises(RuntimeError, match="db_hotkey_mismatch"):
        reconcile_runner_window_evidence(
            s_dir, 1, expected_hotkeys={"val_owner_live.db": "hk-wrong", "val_val1_live.db": "hk-r24-val1"}
        )

    # Disagreement between peer 1 & peer 2 modern digests (same window bounds!) MUST fail closed!
    b_alt = {"round": exp_rnd, "signature": "99" * 48, "randomness": "88" * 32, "bls_verified": True}
    d_dis = tmp_path / "seal_disagree"
    d_dis.mkdir()
    (d_dis / "val_owner_live.db").write_bytes((s_dir / "val_owner_live.db").read_bytes())
    v_alt = CycleTitheValidator(chain=_make_chain(), wallet=w_v, db_path=d_dis / "val_val1_live.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_alt.ref_wasm = dict(ref_wasm_map)
    v_alt.run_epoch(epoch=1, drand_beacon=b_alt, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=200, commit_deadline_block=220, pinned_drand_round=exp_rnd, dry_run=False)
    with pytest.raises(RuntimeError, match="dual_validator_manifest_disagreement"):
        reconcile_runner_window_evidence(d_dis, 1)

    # Surviving modern seal digest vs conflicting stage journal digest MUST fail closed!
    d_sj = tmp_path / "seal_vs_journal"
    d_sj.mkdir()
    (d_sj / "val_owner_live.db").write_bytes((s_dir / "val_owner_live.db").read_bytes())
    v_j_only = CycleTitheValidator(chain=_make_chain(), wallet=w_v, db_path=d_sj / "val_val1_live.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_j_only.ref_wasm = dict(ref_wasm_map)
    p_alt = v_j_only.prepare_epoch(epoch=1, drand_beacon=b_alt, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=200, commit_deadline_block=220, pinned_drand_round=exp_rnd)
    ent_alt = v_j_only.export_prepared_journal_entry(p_alt["prep_id"])
    (d_sj / "paired_stage_journal_ep1.json").write_text(
        json.dumps({
            "epoch": 1, "commit_start_block": 200, "deadline_block": 220,
            "epoch_manifest_digest": p_alt["epoch_manifest_digest"],
            "entries": {str((d_sj / "val_owner_live.db").resolve()): ent_alt, str((d_sj / "val_val1_live.db").resolve()): ent_alt},
        }),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="conflicting_seal_and_journal_digest"):
        reconcile_runner_window_evidence(d_sj, 1)

    # --- 5. Monotonic mirror & immutable per-epoch mirrors: retrying ep 5 after ep 6 NEVER regresses sync_window.json! ---
    m_dir = tmp_path / "mono_mirror"
    m_dir.mkdir()
    w5 = publish_or_load_live_epoch_window(
        m_dir, network="test", netuid=673, target_ep=5, is_recovery=False,
        sealed_window=None, journal_window=None, finalized_block=500, current_block=502,
        isolated_worker_configured=False,
    )
    w6 = publish_or_load_live_epoch_window(
        m_dir, network="test", netuid=673, target_ep=6, is_recovery=False,
        sealed_window=None, journal_window=None, finalized_block=600, current_block=602,
        isolated_worker_configured=False,
    )
    assert w5["epoch"] == 5 and w6["epoch"] == 6
    assert (m_dir / "sync_window_test_n673_ep5.json").exists() and (m_dir / "sync_window_test_n673_ep6.json").exists()
    assert json.loads((m_dir / "sync_window.json").read_text(encoding="utf-8"))["epoch"] == 6
    # Retry/load older epoch 5 AFTER epoch 6 was published -> MUST NOT regress `sync_window.json`!
    w5_again = publish_or_load_live_epoch_window(
        m_dir, network="test", netuid=673, target_ep=5, is_recovery=True,
        sealed_window=(w5["commit_start_block"], w5["commit_deadline_block"]), journal_window=None,
        finalized_block=650, current_block=652, isolated_worker_configured=False,
    )
    assert w5_again["commit_start_block"] == w5["commit_start_block"]
    assert json.loads((m_dir / "sync_window.json").read_text(encoding="utf-8"))["epoch"] == 6
    assert json.loads((m_dir / "sync_window_test_n673_ep5.json").read_text(encoding="utf-8"))["epoch"] == 5
    assert json.loads((m_dir / "sync_window_test_n673_ep6.json").read_text(encoding="utf-8"))["epoch"] == 6


def test_r25_journal_eval_rows_absent_parent_distinct_hotkeys_mirror_io_and_open_external_policy(
    tmp_path: Path, monkeypatch
) -> None:
    """Verify Round-25 final 5 Astra P1 closures:
    1. Journal acceptance guarantees settlement: evaluation row missing `uid` is rejected BEFORE
       publication and import; `commit_deadline_block`-only journal header is rejected consistently
       by shared `parse_stage_journal_header()`; positive regression imports, STAGES, and REHYDRATES
       a NONEMPTY real `export_prepared_journal_entry()` with a real miner advance & evaluation row!
    2. Absent peer DB records explicit genesis parent `(0, "")` so a non-genesis journal cannot
       authorize publication; populated DB lacking `legacy_manifest_cutoff_epoch` fails BEFORE
       publication identically to `_init_db()`.
    3. Distinct configured validator hotkeys are enforced BEFORE DB inspection/publication in BOTH
       runner and scheduled sync, AND inside live `bind_paired_validators()`.
    4. Latest-pointer read `OSError` propagates fail-closed (never converted to epoch 0 to permit
       regression), and cross-subnet `(network, netuid)` mirrors cannot overwrite one another.
    5. Committed `open_external=True` window pauses settlement (`committed_open_external_window_requires_isolated_worker`)
       when `CYCLETITHE_BUILD_WRAPPER` disappears rather than downgrading to host-demo allowlist.
    """
    import json
    import sqlite3
    from types import SimpleNamespace
    import pytest

    import cycletithe.subnet.validator as val_mod
    from cycletithe.scoring import make_commit_hash
    from cycletithe.subnet.chain import CycleTitheChainClient
    from cycletithe.subnet.protocol import CommitPayload, RevealPayload
    from cycletithe.subnet.validator import (
        CycleTitheValidator,
        bind_paired_validators,
        coordinated_paired_locks,
        verify_stage_journal_window,
    )
    from cycletithe.subnet.window import publish_or_load_live_epoch_window
    from scripts.run_live_testnet_round import (
        reconcile_runner_window_evidence,
        resolve_runner_host_compile_policy,
    )
    from scripts.sync_scheduled_epoch import _reconcile_target_epoch

    cache_dir = Path(__file__).resolve().parent.parent / ".cache_wasm"
    w_o = SimpleNamespace(hotkey=SimpleNamespace(ss58_address="hk-r25-owner"))
    w_v = SimpleNamespace(hotkey=SimpleNamespace(ss58_address="hk-r25-val1"))
    v_ref = CycleTitheValidator(chain=CycleTitheChainClient(offline=True), db_path=tmp_path / "ref.db", cache_dir=cache_dir)
    v_ref.startup_check()
    ref_wasm_map = dict(v_ref.ref_wasm)

    hon_rle = (Path(__file__).resolve().parent.parent / "tasks" / "rle_delta_codec" / "miners" / "honest_v1.rs").read_text(encoding="utf-8")
    ch1 = make_commit_hash(hon_rle.encode("utf-8"), "hk-m1", b"r25s1", netuid=673, task_id="rle_delta_codec", epoch=1)
    cp1 = CommitPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch1, commit_block=210, epoch=1)
    rv1 = RevealPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch1, salt="r25s1", kernel_rs=hon_rle, commit_block=210, reveal_after_block=220)

    def _make_chain(commits_list):
        ch = CycleTitheChainClient(network="test", netuid=673, offline=False)
        ch.current_block = lambda: 255  # type: ignore[method-assign]
        ch.finalized_block = lambda: 250  # type: ignore[method-assign]
        ch.block_hash = lambda blk: "25" * 32  # type: ignore[method-assign]
        ch.block_timestamp_s = lambda blk: 1_765_000_000.0  # type: ignore[method-assign]
        ch.read_commitments = lambda hotkeys_to_uids=None, axon_endpoints=None, *, at_block=None: list(commits_list)  # type: ignore[method-assign]
        ch.submit_weights = lambda *a, **k: {"outcome": "submitted", "success": True}  # type: ignore[method-assign]
        return ch

    exp_rnd = _make_chain([]).pin_drand_round_for_block(220)
    b1 = {"round": exp_rnd, "signature": "25" * 48, "randomness": "35" * 32, "bls_verified": True}
    monkeypatch.setattr(val_mod, "verify_drand_beacon", lambda b, **kw: dict(b))

    # --- 1. Nonempty real journal: reject bad eval row & alias header; stage & rehydrate full imported journal! ---
    j_dir = tmp_path / "nonempty_journal"
    j_dir.mkdir()
    vo_db = j_dir / "val_owner_live.db"
    vv_db = j_dir / "val_val1_live.db"
    vo = CycleTitheValidator(chain=_make_chain([cp1]), wallet=w_o, db_path=vo_db, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1"})
    vv = CycleTitheValidator(chain=_make_chain([cp1]), wallet=w_v, db_path=vv_db, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1"})
    vo.ref_wasm = dict(ref_wasm_map)
    vv.ref_wasm = dict(ref_wasm_map)
    bind_paired_validators([vo, vv], j_dir)
    po = vo.prepare_epoch(epoch=1, drand_beacon=b1, reveals={ch1: rv1}, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=200, commit_deadline_block=220, pinned_drand_round=exp_rnd)
    pv = vv.prepare_epoch(epoch=1, drand_beacon=b1, reveals={ch1: rv1}, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=200, commit_deadline_block=220, pinned_drand_round=exp_rnd)
    ent_o = vo.export_prepared_journal_entry(po["prep_id"])
    ent_v = vv.export_prepared_journal_entry(pv["prep_id"])
    assert len(ent_o["summary"]["evaluations"]) == 1 and len(ent_o["summary"]["advances"]) == 1

    # 1a. Evaluation row missing `uid` (manifest digest unchanged!) MUST fail BEFORE publication!
    bad_eval_ent = json.loads(json.dumps(ent_o))
    bad_eval_ent["summary"]["evaluations"][0].pop("uid")
    j_file = j_dir / "paired_stage_journal_ep1.json"
    j_file.write_text(
        json.dumps({"epoch": 1, "commit_start_block": 200, "deadline_block": 220, "epoch_manifest_digest": po["epoch_manifest_digest"], "entries": {str(vo_db.resolve()): bad_eval_ent, str(vv_db.resolve()): ent_v}}),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="invalid_evaluation_row_missing_keys"):
        reconcile_runner_window_evidence(j_dir, 1, expected_hotkeys={"val_owner_live.db": "hk-r25-owner", "val_val1_live.db": "hk-r25-val1"})

    # 1b. `commit_deadline_block`-only header MUST fail consistently in `verify_stage_journal_window`!
    j_file.write_text(
        json.dumps({"epoch": 1, "commit_start_block": 200, "commit_deadline_block": 220, "epoch_manifest_digest": po["epoch_manifest_digest"], "entries": {str(vo_db.resolve()): ent_o, str(vv_db.resolve()): ent_v}}),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="missing_deadline"):
        verify_stage_journal_window(j_file, 1)

    # 1c. Authentic nonempty journal (backed by SQLite stage attestations) passes reconcile, IMPORTS, STAGES, and REHYDRATES cleanly!
    val_mod.record_paired_stage_attestations(
        [vo, vv],
        epoch=1, commit_start_block=200, deadline_block=220,
        epoch_manifest_digest=po["epoch_manifest_digest"],
        open_external=bool(po["manifest_body"]["open_external"]),
        burn_uid=int(po["manifest_body"]["burn_uid"]),
    )
    j_file.write_text(
        json.dumps({"epoch": 1, "commit_start_block": 200, "deadline_block": 220, "epoch_manifest_digest": po["epoch_manifest_digest"], "entries": {str(vo_db.resolve()): ent_o, str(vv_db.resolve()): ent_v}}),
        encoding="utf-8",
    )
    assert reconcile_runner_window_evidence(
        j_dir, 1, expected_hotkeys={"val_owner_live.db": "hk-r25-owner", "val_val1_live.db": "hk-r25-val1"}
    ) == (True, None, (200, 220))
    # Fresh restarted peer instances import from journal, stage atomically, and rehydrate from SQLite!
    vo2 = CycleTitheValidator(chain=_make_chain([]), wallet=w_o, db_path=vo_db, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    vv2 = CycleTitheValidator(chain=_make_chain([]), wallet=w_v, db_path=vv_db, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    vo2.ref_wasm = dict(ref_wasm_map)
    vv2.ref_wasm = dict(ref_wasm_map)
    imp_o = vo2.import_journaled_preparation(ent_o, epoch=1, commit_start_block=200, commit_deadline_block=220, expected_manifest_digest=po["epoch_manifest_digest"])
    imp_v = vv2.import_journaled_preparation(ent_v, epoch=1, commit_start_block=200, commit_deadline_block=220, expected_manifest_digest=po["epoch_manifest_digest"])
    with coordinated_paired_locks([vo2, vv2]) as grant:
        vo2.stage_prepared_epoch(imp_o["prep_id"], expected_manifest_digest=po["epoch_manifest_digest"], assume_locked=True, paired_peer_dbs=[vo_db, vv_db], paired_decision_path=j_dir / "dec.json", paired_lock_grant=grant)
        vv2.stage_prepared_epoch(imp_v["prep_id"], expected_manifest_digest=po["epoch_manifest_digest"], assume_locked=True, paired_peer_dbs=[vo_db, vv_db], paired_decision_path=j_dir / "dec.json", paired_lock_grant=grant)
    # Rehydrate brand-new validator instance from staged DB and verify advance + evaluation persisted!
    vo_re = CycleTitheValidator(chain=_make_chain([]), wallet=w_o, db_path=vo_db, cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    assert vo_re._hydrated_parent_epoch == 1 and vo_re._hydrated_parent_manifest_digest == po["epoch_manifest_digest"]
    assert len(vo_re.history_advances) == 1 and vo_re.history_advances[0].uid == 1
    with sqlite3.connect(vo_db) as conn:
        assert conn.execute("SELECT COUNT(*) FROM evaluations WHERE epoch = 1 AND uid = 1").fetchone()[0] == 1

    # --- 2. Absent DB enforces genesis parent `(0, "")`; populated DB missing cutoff rejected BEFORE publication ---
    # Generate a real epoch-2 journal (`parent_epoch == 1`), then place it in a directory with NO DBs (absent -> `(0, "")`)!
    ep2_src = tmp_path / "ep2_src"
    ep2_src.mkdir()
    v_ep2 = CycleTitheValidator(chain=_make_chain([]), wallet=w_o, db_path=ep2_src / "o.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    v_ep2.ref_wasm = dict(ref_wasm_map)
    v_ep2.run_epoch(epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=200, commit_deadline_block=220, pinned_drand_round=exp_rnd, dry_run=False)
    p_ep2 = v_ep2.prepare_epoch(epoch=2, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, commit_start_block=230, commit_deadline_block=240, pinned_drand_round=exp_rnd)
    ent_ep2 = v_ep2.export_prepared_journal_entry(p_ep2["prep_id"])
    abs_dir = tmp_path / "absent_dbs_ep2"
    abs_dir.mkdir()
    (abs_dir / "paired_stage_journal_ep2.json").write_text(
        json.dumps({"epoch": 2, "commit_start_block": 230, "deadline_block": 240, "epoch_manifest_digest": p_ep2["epoch_manifest_digest"], "entries": {str((abs_dir / "val_owner_live.db").resolve()): ent_ep2, str((abs_dir / "val_val1_live.db").resolve()): ent_ep2}}),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="journal_parent_mismatch"):
        reconcile_runner_window_evidence(abs_dir, 2)

    # Populated DB missing `legacy_manifest_cutoff_epoch` MUST fail BEFORE publication!
    nocut_dir = tmp_path / "nocut_pub"
    nocut_dir.mkdir()
    nc_db = nocut_dir / "val_owner_live.db"
    nc_db.write_bytes(vo_db.read_bytes())
    with sqlite3.connect(nc_db) as conn:
        conn.execute("DELETE FROM meta WHERE key = 'legacy_manifest_cutoff_epoch'")
    with pytest.raises(RuntimeError, match="hydrated_missing_legacy_cutoff_checkpoint"):
        reconcile_runner_window_evidence(nocut_dir, 2)

    # --- 3. Equal configured validator hotkeys rejected in runner, sync, AND live `bind_paired_validators()` ---
    dup_dir = tmp_path / "dup_hk"
    dup_dir.mkdir()
    with pytest.raises(RuntimeError, match="dual_validator_duplicate_hotkey"):
        reconcile_runner_window_evidence(dup_dir, 1, expected_hotkeys={"val_owner_live.db": "hk-same", "val_val1_live.db": "hk-same"})
    with pytest.raises(RuntimeError, match="dual_validator_duplicate_hotkey"):
        _reconcile_target_epoch(dup_dir / "a.db", dup_dir / "b.db", expected_owner_hotkey="hk-same", expected_val1_hotkey="hk-same")
    va_dup = CycleTitheValidator(chain=_make_chain([]), wallet=w_o, db_path=dup_dir / "a.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    vb_dup = CycleTitheValidator(chain=_make_chain([]), wallet=w_o, db_path=dup_dir / "b.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
    with pytest.raises(ValueError, match="paired_validators_require_distinct_hotkeys"):
        bind_paired_validators([va_dup, vb_dup], dup_dir)

    # --- 4. Latest-pointer read `OSError` propagates fail-closed & cross-subnet mirror identity rejected ---
    mir_dir = tmp_path / "mir_err"
    mir_dir.mkdir()
    w6_m = publish_or_load_live_epoch_window(
        mir_dir, network="test", netuid=673, target_ep=6, is_recovery=False,
        sealed_window=None, journal_window=None, finalized_block=600, current_block=602,
        isolated_worker_configured=False,
    )
    lat_path = mir_dir / "sync_window.json"
    orig_read_text = Path.read_text

    def _fail_lat_read(self_p: Path, *a, **k):
        if self_p == lat_path:
            raise OSError("simulated_mirror_eio")
        return orig_read_text(self_p, *a, **k)

    with monkeypatch.context() as mp:
        mp.setattr(Path, "read_text", _fail_lat_read)
        with pytest.raises(OSError, match="simulated_mirror_eio"):
            publish_or_load_live_epoch_window(
                mir_dir, network="test", netuid=673, target_ep=5, is_recovery=True,
                sealed_window=(500, 520), journal_window=None, finalized_block=650, current_block=652,
                isolated_worker_configured=False,
            )
    assert json.loads(lat_path.read_text(encoding="utf-8"))["epoch"] == w6_m["epoch"] == 6
    # Different netuid writing to same state dir MUST fail closed on `sync_window.json` identity mismatch!
    with pytest.raises(RuntimeError, match="window_mirror_identity_mismatch"):
        publish_or_load_live_epoch_window(
            mir_dir, network="test", netuid=999, target_ep=1, is_recovery=False,
            sealed_window=None, journal_window=None, finalized_block=700, current_block=702,
            isolated_worker_configured=False,
        )

    # --- 5. Open-external committed window pauses settlement if isolated worker disappears! ---
    pol_dir = tmp_path / "open_ext_pol"
    pol_dir.mkdir()
    w_open = publish_or_load_live_epoch_window(
        pol_dir, network="test", netuid=673, target_ep=5, is_recovery=False,
        sealed_window=None, journal_window=None, finalized_block=500, current_block=502,
        isolated_worker_configured=True,
    )
    assert w_open["open_external"] is True
    assert resolve_runner_host_compile_policy(w_open, build_wrapper="/usr/local/bin/worker-wrap") is False
    with pytest.raises(RuntimeError, match="committed_open_external_window_requires_isolated_worker"):
        resolve_runner_host_compile_policy(w_open, build_wrapper="")
    w_demo = publish_or_load_live_epoch_window(
        tmp_path / "demo_pol", network="test", netuid=673, target_ep=5, is_recovery=False,
        sealed_window=None, journal_window=None, finalized_block=500, current_block=502,
        isolated_worker_configured=False,
    )
    assert w_demo["open_external"] is False
    assert resolve_runner_host_compile_policy(w_demo, build_wrapper="") is True


def test_r26_partial_stage_recovery_int64_residual_empty_tip_single_read_mirror_and_admission_policy(
    tmp_path: Path, monkeypatch
) -> None:
    """Verify Round-26 all 5 P1 closures (Fable 5.2 + Astra 6.2):
    1. Partial-stage crash recovery: Peer 1 staged in SQLite while Peer 2 unsealed and real
       `paired_stage_journal_ep1.json` holds `mode="fresh"` for BOTH peers -> BOTH
       `reconcile_runner_window_evidence()` AND `sync_scheduled_epoch` (`_reconcile_target_epoch`
       + `load_stage_journal_window`) succeed with `is_recovery=True`, reject tampered sealed
       digest/parent, and `execute_dual_validator_consensus_round()` resumes & broadcasts both
       peers with ZERO chain commitment reads!
    2. SQLite signed 64-bit integer overflow & range rejection in `_extract_persisted_evaluation_tuple()`,
       `_validate_manifest_consensus_collections()`, and pre-publication `verify_stage_journal_window()`.
    3. Residual populated state (`advances` row) with missing `epochs` table (and `legacy_cutoff > 0`
       with missing `epochs`) fails closed (`hydrated_residual_state_at_empty_tip` /
       `hydrated_corrupt_legacy_cutoff_exceeds_tip`) in BOTH runner and scheduled sync (NO false genesis!).
    4. Truly single-read mirror-only recovery (`Path.read_text` count == 1 per mirror file) preserving
       original `open_external=True` & `compilation_policy` even when `isolated_worker_configured=False`
       (both scheduler and `requested_window` paths); missing identity & corrupt different-epoch mirror
       bounds fail closed; `load_committed_epoch_window()` & `list_committed_epoch_windows()` return
       validated `open_external` & `compilation_policy`.
    5. Admission policy independent of compiler backend across ALL live entry points:
       - `open_external=False` with `CYCLETITHE_BUILD_WRAPPER` installed STILL skips untrusted hotkeys
         in `collect_verified_reveals()` (0 HTTP fetch) and rejects them in `prepare_epoch()` without
         compiling, while compiling trusted hotkeys via the wrapper!
       - `open_external=True` without `CYCLETITHE_BUILD_WRAPPER` (even with `allow_host_compile=True`
         and `trusted_compile_hotkeys` set) immediately pauses (`committed_open_external_window_requires_isolated_worker`)
         in `collect_verified_reveals()`, `prepare_epoch()`, and `run_epoch()`!
    """
    import json
    import sqlite3
    import stat
    from types import SimpleNamespace
    import pytest

    import cycletithe.subnet.validator as val_mod
    from cycletithe.scoring import make_commit_hash
    from cycletithe.subnet.chain import TASK_CHANNELS, CycleTitheChainClient
    from cycletithe.subnet.protocol import CommitPayload, RevealPayload
    from cycletithe.subnet.validator import (
        CycleTitheValidator,
        _extract_persisted_evaluation_tuple,
        _validate_manifest_consensus_collections,
        bind_paired_validators,
        verify_stage_journal_window,
    )
    from cycletithe.subnet.window import (
        list_committed_epoch_windows,
        load_committed_epoch_window,
        publish_or_load_live_epoch_window,
    )
    from scripts.run_live_testnet_round import (
        execute_dual_validator_consensus_round,
        reconcile_runner_window_evidence,
        resolve_runner_host_compile_policy,
    )
    from scripts.sync_scheduled_epoch import (
        _load_db_epochs,
        _reconcile_target_epoch,
        load_stage_journal_window,
    )

    cache_dir = Path(__file__).resolve().parent.parent / ".cache_wasm"
    w_o = SimpleNamespace(hotkey=SimpleNamespace(ss58_address="hk-r26-owner"))
    w_v = SimpleNamespace(hotkey=SimpleNamespace(ss58_address="hk-r26-val1"))
    v_ref = CycleTitheValidator(chain=CycleTitheChainClient(offline=True), db_path=tmp_path / "ref.db", cache_dir=cache_dir)
    v_ref.startup_check()
    ref_wasm_map = dict(v_ref.ref_wasm)

    hon_rle = (Path(__file__).resolve().parent.parent / "tasks" / "rle_delta_codec" / "miners" / "honest_v1.rs").read_text(encoding="utf-8")
    ch_trusted = make_commit_hash(hon_rle.encode("utf-8"), "hk-trusted", b"r26s1", netuid=673, task_id="rle_delta_codec", epoch=1)
    ch_stranger = make_commit_hash(hon_rle.encode("utf-8"), "hk-stranger", b"r26s2", netuid=673, task_id="rle_delta_codec", epoch=1)
    cp_trusted = CommitPayload(hotkey="hk-trusted", uid=1, task_id="rle_delta_codec", commit_hash=ch_trusted, commit_block=210, epoch=1)
    rv_trusted = RevealPayload(hotkey="hk-trusted", uid=1, task_id="rle_delta_codec", commit_hash=ch_trusted, salt="r26s1", kernel_rs=hon_rle, commit_block=210, reveal_after_block=220)
    rv_stranger = RevealPayload(hotkey="hk-stranger", uid=2, task_id="rle_delta_codec", commit_hash=ch_stranger, salt="r26s2", kernel_rs=hon_rle, commit_block=211, reveal_after_block=220)

    def _make_chain_with_sub(channel_rows: list[tuple[str, int, str, int]], read_counter: dict[str, int] | None = None):
        """Real unpatched `read_commitments()` backed only by `_sub()` stub."""
        class _FakeRec:
            def __init__(self, data: str, block: int) -> None:
                self.data = data
                self.block = block

        class _FakeSub:
            def read(self, kind: str, *, netuid: int, mechid: int, channel: int, hotkey_ss58: str, block: int | None = None):
                assert kind == "channel_commitment"
                if read_counter is not None:
                    read_counter["reads"] = read_counter.get("reads", 0) + 1
                    if read_counter.get("forbid"):
                        raise AssertionError("must_not_read_chain_during_partial_stage_recovery")
                for hk, ch_id, wire, blk in channel_rows:
                    if hk == hotkey_ss58 and ch_id == channel:
                        return _FakeRec(wire, blk)
                return None

            def at(self, block: int):
                return self

        ch = CycleTitheChainClient(network="test", netuid=673, offline=False)
        ch.current_block = lambda: 255  # type: ignore[method-assign]
        ch.finalized_block = lambda: 250  # type: ignore[method-assign]
        ch.block_hash = lambda blk: "26" * 32  # type: ignore[method-assign]
        ch.block_timestamp_s = lambda blk: 1_765_000_000.0  # type: ignore[method-assign]
        ch._sub = lambda: _FakeSub()  # type: ignore[method-assign]
        ch.read_metagraph = lambda at_block=None: {"registered_uids": [0, 1, 2], "active_hotkeys": {0: "hk-0", 1: "hk-trusted", 2: "hk-stranger"}, "axon_endpoints": {}}  # type: ignore[method-assign]
        ch.submit_weights = lambda *a, **k: {"outcome": "submitted", "success": True, "extrinsic_id": "260-0001"}  # type: ignore[method-assign]
        return ch

    rle_ch = TASK_CHANNELS["rle_delta_codec"]
    wire_trusted = f"ct1|{rle_ch}|1|{ch_trusted}"
    wire_stranger = f"ct1|{rle_ch}|1|{ch_stranger}"
    exp_rnd = _make_chain_with_sub([]).pin_drand_round_for_block(220)
    b1 = {"round": exp_rnd, "signature": "26" * 48, "randomness": "36" * 32, "bls_verified": True}
    monkeypatch.setattr(val_mod, "verify_drand_beacon", lambda b, **kw: dict(b))

    # --- 1. Partial-stage crash recovery (Peer 1 sealed, Peer 2 unsealed, BOTH journal entries "fresh") ---
    ps_dir = tmp_path / "partial_stage"
    ps_dir.mkdir()
    db_o = ps_dir / "val_owner_live.db"
    db_v = ps_dir / "val_val1_live.db"
    rc_o: dict[str, int] = {"reads": 0, "forbid": False}
    rc_v: dict[str, int] = {"reads": 0, "forbid": False}
    vo = CycleTitheValidator(
        chain=_make_chain_with_sub([("hk-trusted", rle_ch, wire_trusted, 210)], rc_o),
        wallet=w_o, db_path=db_o, cache_dir=cache_dir,
        require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-trusted"},
    )
    vv = CycleTitheValidator(
        chain=_make_chain_with_sub([("hk-trusted", rle_ch, wire_trusted, 210)], rc_v),
        wallet=w_v, db_path=db_v, cache_dir=cache_dir,
        require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-trusted"},
    )
    vo.ref_wasm = dict(ref_wasm_map)
    vv.ref_wasm = dict(ref_wasm_map)
    bind_paired_validators([vo, vv], ps_dir)

    # Crash before the first JSON write. Both durable copies must recover
    # without consulting any miner, even if a miner has disappeared.
    import scripts.run_live_testnet_round as runner
    with monkeypatch.context() as mp:
        def crash_before_mirror(*args, **kwargs):
            raise OSError("mirror_unavailable")
        mp.setattr(runner, "_atomic_write_json", crash_before_mirror)
        with pytest.raises(OSError, match="mirror_unavailable"):
            execute_dual_validator_consensus_round(
                vo, vv, epoch=1, commit_start_block=200, deadline_block=220,
                pinned_round=exp_rnd, drand_beacon=b1, reveals={ch_trusted: rv_trusted},
                active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-trusted"},
            )
    assert not (ps_dir / "paired_stage_journal_ep1.json").exists()
    assert reconcile_runner_window_evidence(
        ps_dir, 1, expected_network="test", expected_netuid=673,
        expected_hotkeys={"val_owner_live.db": "hk-r26-owner", "val_val1_live.db": "hk-r26-val1"},
    ) == (True, None, (200, 220))
    rc_o["forbid"] = rc_v["forbid"] = True

    # Canonical path order: val_owner_live.db stages BEFORE val_val1_live.db -> crash right on Peer 2 stage!
    orig_v_stage = vv.stage_prepared_epoch

    def _crash_on_peer2(*a, **k):
        raise RuntimeError("simulated_crash_between_peer1_and_peer2_stage")

    vv.stage_prepared_epoch = _crash_on_peer2  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="simulated_crash_between_peer1_and_peer2_stage"):
        execute_dual_validator_consensus_round(
            vo, vv, epoch=1, commit_start_block=200, deadline_block=220,
            pinned_round=exp_rnd, drand_beacon=b1, reveals={ch_trusted: rv_trusted},
            active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-trusted"},
        )
    # Confirm partial-stage state: Peer 1 sealed (`ready`), Peer 2 unsealed, journal holds BOTH `mode="fresh"`!
    assert vo._load_sealed_epoch(1) is not None and vv._load_sealed_epoch(1) is None
    j_path = ps_dir / "paired_stage_journal_ep1.json"
    assert j_path.exists()
    j_raw = json.loads(j_path.read_text(encoding="utf-8"))
    assert j_raw["entries"][str(db_o.resolve())]["mode"] == "fresh"
    assert j_raw["entries"][str(db_v.resolve())]["mode"] == "fresh"

    # A syntactically valid JSON decision after a partial stage grants no rights.
    forged = ps_dir / "paired_decision_ep1.json"
    forged.write_text(json.dumps({
        "epoch": 1, "commit_start_block": 200, "deadline_block": 220,
        "epoch_manifest_digest": j_raw["epoch_manifest_digest"],
        "peer_dbs": sorted([str(db_o.resolve()), str(db_v.resolve())]),
    }))
    with pytest.raises(RuntimeError, match="paired_decision_missing:trusted_record"):
        vo.broadcast_staged_epoch(1, commit_start_block=200, commit_deadline_block=220)
    assert vo._load_sealed_epoch(1)[1] == "ready"
    forged.unlink()
    for field, value in (("uid", 42), ("commit_hash", "0" * 64), ("cand_costs", [1]),
                         ("parity_ok", 0), ("cand_fuel_sum", 1), ("ref_fuel_sum", 1)):
        entry = json.loads(json.dumps(j_raw["entries"][str(db_v.resolve())]))
        entry["summary"]["evaluations"][0][field] = value
        with pytest.raises(ValueError, match="export_summary_(evaluation|receipt_fields)_mismatch"):
            vv.import_journaled_preparation(
                entry, epoch=1, commit_start_block=200, commit_deadline_block=220,
                expected_manifest_digest=j_raw["epoch_manifest_digest"],
            )

    # 1a. Runner preflight MUST succeed cleanly with `is_recovery=True` and `(200, 220)`!
    is_rec, s_win, j_win = reconcile_runner_window_evidence(
        ps_dir, 1, expected_network="test", expected_netuid=673,
        expected_hotkeys={"val_owner_live.db": "hk-r26-owner", "val_val1_live.db": "hk-r26-val1"},
    )
    assert is_rec is True and s_win == (200, 220) and j_win == (200, 220)

    # 1b. Scheduled sync preflight MUST ALSO succeed cleanly with `is_recovery=True` and `(200, 220)`!
    t_ep, sync_rec, sync_swin = _reconcile_target_epoch(
        db_o, db_v, expected_network="test", expected_netuid=673, expected_execution_mode="live",
        expected_owner_hotkey="hk-r26-owner", expected_val1_hotkey="hk-r26-val1", require_populated_identity=True,
    )
    assert (t_ep, sync_rec, sync_swin) == (1, True, (200, 220))
    o_eps_ps = _load_db_epochs(
        db_o, expected_network="test", expected_netuid=673, expected_execution_mode="live",
        expected_validator_hotkey="hk-r26-owner", require_populated_identity=True,
    )
    v_eps_ps = _load_db_epochs(
        db_v, expected_network="test", expected_netuid=673, expected_execution_mode="live",
        expected_validator_hotkey="hk-r26-val1", require_populated_identity=True,
    )
    sync_jwin = load_stage_journal_window(
        j_path, 1,
        expected_peer_dbs=[db_o, db_v], expected_netuid=673, expected_execution_mode="live",
        sealed_peer_dbs={str(db_o.resolve())},
        peer_parent_states={str(db_v.resolve()): (0, "")},
        sealed_peer_digests={str(db_o.resolve()): o_eps_ps[1]["epoch_manifest_digest"]},
        sealed_peer_parents={str(db_o.resolve()): (o_eps_ps[1]["parent_epoch"], o_eps_ps[1]["parent_manifest_digest"])},
        expected_manifest_digest=o_eps_ps[1]["epoch_manifest_digest"],
    )
    assert sync_jwin == (200, 220)

    # Tampered sealed peer digest/parent MUST STILL fail closed!
    with pytest.raises(RuntimeError, match="conflicting_seal_and_journal_digest"):
        load_stage_journal_window(
            j_path, 1,
            expected_peer_dbs=[db_o, db_v], expected_netuid=673, expected_execution_mode="live",
            sealed_peer_dbs={str(db_o.resolve())},
            peer_parent_states={str(db_v.resolve()): (0, "")},
            sealed_peer_digests={str(db_o.resolve()): "ff" * 32},
            sealed_peer_parents={str(db_o.resolve()): (0, "")},
        )
    with pytest.raises(RuntimeError, match="journal_parent_mismatch"):
        load_stage_journal_window(
            j_path, 1,
            expected_peer_dbs=[db_o, db_v], expected_netuid=673, expected_execution_mode="live",
            sealed_peer_dbs={str(db_o.resolve())},
            peer_parent_states={str(db_v.resolve()): (0, "")},
            sealed_peer_digests={str(db_o.resolve()): o_eps_ps[1]["epoch_manifest_digest"]},
            sealed_peer_parents={str(db_o.resolve()): (9, "aa" * 32)},
        )

    j_path.unlink()  # lost mirror after partial staging
    # 1c. Restore Peer 2 staging, FORBID all chain commitment reads, and resume cleanly!
    vv.stage_prepared_epoch = orig_v_stage  # type: ignore[method-assign]
    rc_o["forbid"] = True
    rc_v["forbid"] = True
    # Crash after the joint SQLite COMMIT but before the decision mirror.
    # Both records must agree. Retry must reuse them without a second vote.
    import sqlite3
    import cycletithe.subnet.validator as validator_module
    with monkeypatch.context() as mp:
        mp.setattr(validator_module, "_atomic_write_json", crash_before_mirror)
        with pytest.raises(OSError, match="mirror_unavailable"):
            execute_dual_validator_consensus_round(
                vo, vv, epoch=1, commit_start_block=200, deadline_block=220,
                pinned_round=exp_rnd, drand_beacon=b1,
                active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-trusted"},
            )
    assert not forged.exists()
    records = []
    for peer in (vo, vv):
        assert peer._load_sealed_epoch(1)[1] == "ready"
        with sqlite3.connect(peer.db_path) as conn:
            records.append(json.loads(conn.execute("SELECT payload FROM joint_decisions WHERE epoch=1").fetchone()[0]))
    assert records[0] == records[1]
    assert records[0]["epoch_manifest_digest"] == j_raw["epoch_manifest_digest"]
    res_o, res_v = execute_dual_validator_consensus_round(
        vo, vv, epoch=1, commit_start_block=200, deadline_block=220,
        pinned_round=exp_rnd, drand_beacon=b1,
        active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-trusted"},
    )
    assert res_o["submit_result"]["success"] is True and res_v["submit_result"]["success"] is True
    assert res_o["epoch_manifest_digest"] == res_v["epoch_manifest_digest"]
    assert json.loads(forged.read_text()) == records[0]
    assert not j_path.exists()

    # --- 2. SQLite signed 64-bit integer overflow & range rejection ---
    base_ev = dict(j_raw["entries"][str(db_o.resolve())]["summary"]["evaluations"][0])
    assert _extract_persisted_evaluation_tuple(base_ev, epoch=1)[0] == 1
    for bad_field, bad_val in (
        ("cand_fuel_sum", 1 << 63),
        ("ref_fuel_sum", 1 << 63),
        ("peak_pages", -1),
        ("uid", 70000),
        ("parity_ok", 2),
        ("cand_costs", [1 << 63]),
    ):
        bad_ev = dict(base_ev)
        bad_ev[bad_field] = bad_val
        with pytest.raises(ValueError, match="invalid_evaluation_row_field_types"):
            _extract_persisted_evaluation_tuple(bad_ev, epoch=1)
    # Overflow inside journal evaluation row rejected BEFORE publication!
    j_over = tmp_path / "j_overflow.json"
    j_over_data = json.loads(json.dumps(j_raw))
    j_over_data["entries"][str(db_v.resolve())]["summary"]["evaluations"][0]["cand_fuel_sum"] = 1 << 63
    j_over.write_text(json.dumps(j_over_data), encoding="utf-8")
    with pytest.raises(RuntimeError, match="invalid_evaluation_row_field_types"):
        verify_stage_journal_window(j_over, 1, expected_peer_dbs=[db_o, db_v], expected_netuid=673)
    # Overflow inside manifest advances & hotkey_cooldowns rejected!
    mb_over = json.loads(json.dumps(j_raw["entries"][str(db_o.resolve())]["manifest_body"]))
    mb_over["advances"][0]["commit_block"] = 1 << 63
    with pytest.raises(ValueError, match="invalid_manifest_advance_fields"):
        _validate_manifest_consensus_collections(mb_over)
    mb_cd_over = json.loads(json.dumps(j_raw["entries"][str(db_o.resolve())]["manifest_body"]))
    mb_cd_over["hotkey_cooldowns"] = {"rle_delta_codec": {"hk-bad": 1 << 63}}
    with pytest.raises(ValueError, match="invalid_manifest_hotkey_cooldown_value"):
        _validate_manifest_consensus_collections(mb_cd_over)

    # --- 3. Residual populated state with missing `epochs` table MUST fail closed (NO false genesis!) ---
    res_dir = tmp_path / "residual_no_epochs"
    res_dir.mkdir()
    res_db = res_dir / "val_owner_live.db"
    with sqlite3.connect(res_db) as conn:
        conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)")
        for k, v in (
            ("network", "test"), ("netuid", "673"), ("execution_mode", "live"),
            ("validator_hotkey", "hk-r26-owner"), ("legacy_manifest_cutoff_epoch", "0"),
        ):
            conn.execute("INSERT INTO meta VALUES (?, ?)", (k, v))
        conn.execute("CREATE TABLE advances (id INTEGER PRIMARY KEY, epoch INTEGER)")
        conn.execute("INSERT INTO advances VALUES (1, 1)")
    with pytest.raises(RuntimeError, match="hydrated_residual_state_at_empty_tip"):
        reconcile_runner_window_evidence(
            res_dir, 1, expected_network="test", expected_netuid=673,
            expected_hotkeys={"val_owner_live.db": "hk-r26-owner", "val_val1_live.db": "hk-r26-val1"},
        )
    with pytest.raises(RuntimeError, match="hydrated_residual_state_at_empty_tip"):
        _load_db_epochs(
            res_db, expected_network="test", expected_netuid=673, expected_execution_mode="live",
            expected_validator_hotkey="hk-r26-owner", require_populated_identity=True,
        )
    # Missing `epochs` table with `legacy_manifest_cutoff_epoch > 0` MUST ALSO fail closed!
    cut_db = tmp_path / "cutoff_no_epochs.db"
    with sqlite3.connect(cut_db) as conn:
        conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)")
        conn.execute("INSERT INTO meta VALUES ('legacy_manifest_cutoff_epoch', '2')")
    with pytest.raises(RuntimeError, match="hydrated_corrupt_legacy_cutoff_exceeds_tip"):
        _load_db_epochs(cut_db, expected_network="test", expected_netuid=673, expected_execution_mode="live")

    # --- 4. Single-read mirror recovery preserving `open_external=True` + strict mirror validation + policy return ---
    m_dir = tmp_path / "single_read_mirror"
    m_dir.mkdir()
    w_pub = publish_or_load_live_epoch_window(
        m_dir, network="test", netuid=673, target_ep=5, is_recovery=False,
        sealed_window=None, journal_window=None, finalized_block=500, current_block=502,
        isolated_worker_configured=True,
    )
    assert w_pub["open_external"] is True and w_pub["compilation_policy"] == "isolated_worker_open_external"
    # Verify `load_committed_epoch_window` & `list_committed_epoch_windows` BOTH return policy fields!
    wdb_m = m_dir / "scheduled_windows.db"
    loaded_w = load_committed_epoch_window(network="test", netuid=673, epoch=5, window_db=wdb_m)
    assert loaded_w["open_external"] is True and loaded_w["compilation_policy"] == "isolated_worker_open_external"
    listed_w = list_committed_epoch_windows(wdb_m, network="test", netuid=673, min_epoch=1)
    assert len(listed_w) == 1 and listed_w[0]["open_external"] is True
    assert listed_w[0]["compilation_policy"] == "isolated_worker_open_external"

    # Delete SQLite DB -> seal-backed recovery with `isolated_worker_configured=False` MUST read each mirror
    # AT MOST ONCE and PRESERVE original `open_external=True` & `compilation_policy`!
    wdb_m.unlink()
    ep_mir = m_dir / "sync_window_test_n673_ep5.json"
    lat_mir = m_dir / "sync_window.json"
    read_counts: dict[Path, int] = {}
    orig_read_text = Path.read_text

    def _counting_read_text(self_p: Path, *a, **k):
        if self_p in (ep_mir, lat_mir):
            read_counts[self_p] = read_counts.get(self_p, 0) + 1
        return orig_read_text(self_p, *a, **k)

    with monkeypatch.context() as mp:
        mp.setattr(Path, "read_text", _counting_read_text)
        w_rec = publish_or_load_live_epoch_window(
            m_dir, network="test", netuid=673, target_ep=5, is_recovery=True,
            sealed_window=(w_pub["commit_start_block"], w_pub["commit_deadline_block"]), recovered_open_external=True, journal_window=None, finalized_block=505, current_block=506,
            isolated_worker_configured=False,
        )
    assert read_counts.get(ep_mir) == 1 and read_counts.get(lat_mir) == 1
    assert w_rec["open_external"] is True and w_rec["compilation_policy"] == "isolated_worker_open_external"
    with pytest.raises(RuntimeError, match="committed_open_external_window_requires_isolated_worker"):
        resolve_runner_host_compile_policy(w_rec, build_wrapper="")

    # Also test `requested_window` path on seal-backed recovery preserves `open_external=True`!
    wdb_m.unlink()
    w_rec_req = publish_or_load_live_epoch_window(
        m_dir, network="test", netuid=673, target_ep=5, is_recovery=True,
        sealed_window=(w_pub["commit_start_block"], w_pub["commit_deadline_block"]), recovered_open_external=True, journal_window=None, finalized_block=505, current_block=506,
        isolated_worker_configured=False,
        requested_window=(w_pub["commit_start_block"], w_pub["commit_deadline_block"]),
    )
    assert w_rec_req["open_external"] is True and w_rec_req["compilation_policy"] == "isolated_worker_open_external"

    # Mirror missing explicit `network`/`netuid` MUST fail closed!
    no_id_dir = tmp_path / "mirror_no_id"
    no_id_dir.mkdir()
    (no_id_dir / "sync_window.json").write_text(
        json.dumps({"epoch": 4, "commit_start_block": 400, "commit_deadline_block": 420, "announced_at_block": 395}),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="window_mirror_identity_mismatch"):
        publish_or_load_live_epoch_window(
            no_id_dir, network="test", netuid=673, target_ep=5, is_recovery=False,
            sealed_window=None, journal_window=None, finalized_block=500, current_block=502,
            isolated_worker_configured=False,
        )
    # Different-epoch `sync_window.json` with corrupt bounds MUST fail closed!
    bad_other_dir = tmp_path / "mirror_bad_other_ep"
    bad_other_dir.mkdir()
    (bad_other_dir / "sync_window.json").write_text(
        json.dumps({"network": "test", "netuid": 673, "epoch": 4, "commit_start_block": 450, "commit_deadline_block": 420, "announced_at_block": 395}),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="corrupt_persisted_window"):
        publish_or_load_live_epoch_window(
            bad_other_dir, network="test", netuid=673, target_ep=5, is_recovery=False,
            sealed_window=None, journal_window=None, finalized_block=500, current_block=502,
            isolated_worker_configured=False,
        )

    # --- 5. Admission policy independent of compiler backend across ALL live entry points ---
    # 5a. `open_external=False` WITH `CYCLETITHE_BUILD_WRAPPER` set MUST STILL reject untrusted hotkeys
    #     BEFORE reveal fetch AND compilation, while compiling trusted hotkeys via the wrapper!
    wrap_log = tmp_path / "wrapper_calls.log"
    wrap_script = tmp_path / "fake_compile_wrapper.sh"
    wrap_script.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f"echo \"$1\" >> \"{wrap_log}\"\n"
        "exec cargo build --offline --release --target wasm32-wasip1\n",
        encoding="utf-8",
    )
    wrap_script.chmod(wrap_script.stat().st_mode | stat.S_IXUSR)

    with monkeypatch.context() as mp:
        mp.setenv("CYCLETITHE_BUILD_WRAPPER", str(wrap_script))
        ch_closed = _make_chain_with_sub(
            [("hk-trusted", rle_ch, wire_trusted, 210), ("hk-stranger", rle_ch, wire_stranger, 211)]
        )
        v_closed = CycleTitheValidator(
            chain=ch_closed, wallet=w_o, db_path=tmp_path / "closed_with_wrap.db",
            cache_dir=tmp_path / "cold_closed_cache",
            require_pinned_contracts=False, allow_host_compile=False,
            trusted_compile_hotkeys={"hk-trusted"}, open_external=False,
        )
        v_closed.ref_wasm = dict(ref_wasm_map)
        fetched_hotkeys: list[str] = []

        def _track_http_fetch(c: CommitPayload, axon_endpoints=None, open_external=False):
            fetched_hotkeys.append(c.hotkey)
            if c.hotkey == "hk-trusted":
                return rv_trusted, "ok"
            return rv_stranger, "ok"

        v_closed._fetch_reveal_http_status = _track_http_fetch  # type: ignore[method-assign]
        col_closed = v_closed.collect_verified_reveals(
            epoch=1, commit_start_block=200, commit_deadline_block=220,
            active_hotkeys={0: "hk-0", 1: "hk-trusted", 2: "hk-stranger"},
            open_external=False,
        )
        # Untrusted hotkey MUST NOT be fetched over HTTP even with wrapper installed!
        assert fetched_hotkeys == ["hk-trusted"]
        assert set(col_closed.keys()) == {ch_trusted}

        prep_closed = v_closed.prepare_epoch(
            epoch=1, drand_beacon=b1,
            reveals={ch_trusted: rv_trusted, ch_stranger: rv_stranger},
            active_uids=[0, 1, 2], active_hotkeys={0: "hk-0", 1: "hk-trusted", 2: "hk-stranger"},
            commit_start_block=200, commit_deadline_block=220, pinned_drand_round=exp_rnd,
            open_external=False,
        )
        assert any(
            r["hotkey"] == "hk-stranger" and r["reason"] == "untrusted_host_compile_hotkey"
            for r in prep_closed["summary"]["rejections"]
        )
        assert len(prep_closed["summary"]["advances"]) == 1
        assert prep_closed["summary"]["advances"][0]["hotkey"] == "hk-trusted"
        # Wrapper WAS used ONLY once (for trusted hotkey; NEVER for untrusted stranger)!
        assert wrap_log.exists() and len(wrap_log.read_text(encoding="utf-8").splitlines()) == 1

    # 5b. `open_external=True` WITHOUT `CYCLETITHE_BUILD_WRAPPER` (even with `allow_host_compile=True`
    #     as in standalone CLI/daemon) MUST immediately pause in ALL entry points!
    with monkeypatch.context() as mp:
        mp.delenv("CYCLETITHE_BUILD_WRAPPER", raising=False)
        v_open_no_wrap = CycleTitheValidator(
            chain=_make_chain_with_sub([("hk-trusted", rle_ch, wire_trusted, 210)]),
            wallet=w_o, db_path=tmp_path / "open_no_wrap.db", cache_dir=cache_dir,
            require_pinned_contracts=False, allow_host_compile=True,
            trusted_compile_hotkeys={"hk-trusted"},
        )
        v_open_no_wrap.ref_wasm = dict(ref_wasm_map)
        with pytest.raises(RuntimeError, match="committed_open_external_window_requires_isolated_worker"):
            v_open_no_wrap.collect_verified_reveals(
                epoch=1, commit_start_block=200, commit_deadline_block=220,
                active_hotkeys={0: "hk-0", 1: "hk-trusted"}, open_external=True,
            )
        with pytest.raises(RuntimeError, match="committed_open_external_window_requires_isolated_worker"):
            v_open_no_wrap.run_epoch(
                epoch=1, drand_beacon=b1, reveals={ch_trusted: rv_trusted},
                active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-trusted"},
                commit_start_block=200, commit_deadline_block=220, pinned_drand_round=exp_rnd,
                dry_run=False, open_external=True,
            )


def test_r27_mirror_policy_merge_open_window_all_paths_empty_tip_utf8_surrogate_and_strict_sealed_evidence(
    tmp_path: Path, monkeypatch
) -> None:
    """Verify Round-27 all 5 Astra P1 closures + canonical active_hotkeys UIDs:
    1. Same-epoch mirror recovery merges field-by-field: a policy-less per-epoch mirror NEVER
       discards an explicit `open_external=True` policy from `sync_window.json` after DB loss;
       conflicting policies or positive `announced_at_block` fail closed.
    2. `open_external=True` without `CYCLETITHE_BUILD_WRAPPER` pauses with ZERO submissions across
       ALL THREE execution paths: fresh, journal import, AND sealed (`ready`/`failed`) retry!
    3. Standalone `CycleTitheValidator` startup rejects orphan `evaluations` AND orphan
       `weights_history` rows at empty tip inside `_init_db()`'s single transaction.
    4. Lone UTF-16 surrogate (`\\ud800`) in SQLite `TEXT` fields (including unhashed
       `evaluations[].reject_reason`) fails shared preflight BEFORE write-once publication;
       non-canonical `active_hotkeys` keys (`"01"`, Unicode `"١"`, duplicate normalized UIDs) fail!
    5. Missing sealed-peer digest OR missing sealed-peer parent tuple fails closed unconditionally
       when validating a modern stage journal (no optional skip for legacy receipts).
    """
    import json
    import sqlite3
    import stat
    from types import SimpleNamespace
    import pytest

    import cycletithe.subnet.validator as val_mod
    from cycletithe.scoring import make_commit_hash
    from cycletithe.subnet.chain import TASK_CHANNELS, CycleTitheChainClient
    from cycletithe.subnet.protocol import RevealPayload
    from cycletithe.subnet.validator import (
        CycleTitheValidator,
        _extract_persisted_evaluation_tuple,
        _validate_manifest_consensus_collections,
        bind_paired_validators,
        validate_journal_entry_recoverable,
        verify_stage_journal_window,
    )
    from cycletithe.subnet.window import publish_or_load_live_epoch_window
    from scripts.run_live_testnet_round import execute_dual_validator_consensus_round

    cache_dir = Path(__file__).resolve().parent.parent / ".cache_wasm"
    w_o = SimpleNamespace(hotkey=SimpleNamespace(ss58_address="hk-r27-owner"))
    w_v = SimpleNamespace(hotkey=SimpleNamespace(ss58_address="hk-r27-val1"))
    v_ref = CycleTitheValidator(chain=CycleTitheChainClient(offline=True), db_path=tmp_path / "ref.db", cache_dir=cache_dir)
    v_ref.startup_check()
    ref_wasm_map = dict(v_ref.ref_wasm)

    hon_rle = (Path(__file__).resolve().parent.parent / "tasks" / "rle_delta_codec" / "miners" / "honest_v1.rs").read_text(encoding="utf-8")
    rle_ch = TASK_CHANNELS["rle_delta_codec"]
    ch_m1 = make_commit_hash(hon_rle.encode("utf-8"), "hk-m1", b"r27s1", netuid=673, task_id="rle_delta_codec", epoch=1)
    rv_m1 = RevealPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch_m1, salt="r27s1", kernel_rs=hon_rle, commit_block=210, reveal_after_block=220)
    wire_m1 = f"ct1|{rle_ch}|1|{ch_m1}"

    def _make_chain_sub(rows, submit_counter: dict[str, int]):
        class _FakeRec:
            def __init__(self, data: str, block: int) -> None:
                self.data = data
                self.block = block

        class _FakeSub:
            def read(self, kind: str, *, netuid: int, mechid: int, channel: int, hotkey_ss58: str, block: int | None = None):
                for hk, ch_id, wire, blk in rows:
                    if hk == hotkey_ss58 and ch_id == channel:
                        return _FakeRec(wire, blk)
                return None

            def at(self, block: int):
                return self

        def _sub_w(*a, **k):
            submit_counter["n"] += 1
            return {"outcome": "submitted", "success": True, "extrinsic_id": "270-0001"}

        ch = CycleTitheChainClient(network="test", netuid=673, offline=False)
        ch.current_block = lambda: 255  # type: ignore[method-assign]
        ch.finalized_block = lambda: 250  # type: ignore[method-assign]
        ch.block_hash = lambda blk: "27" * 32  # type: ignore[method-assign]
        ch.block_timestamp_s = lambda blk: 1_765_000_000.0  # type: ignore[method-assign]
        ch._sub = lambda: _FakeSub()  # type: ignore[method-assign]
        ch.submit_weights = _sub_w  # type: ignore[method-assign]
        return ch

    exp_rnd = _make_chain_sub([], {"n": 0}).pin_drand_round_for_block(220)
    b1 = {"round": exp_rnd, "signature": "27" * 48, "randomness": "37" * 32, "bls_verified": True}
    monkeypatch.setattr(val_mod, "verify_drand_beacon", lambda b, **kw: dict(b))

    # --- 1. Same-epoch mirror field-by-field merge preserves sole explicit policy after DB loss ---
    mg_dir = tmp_path / "mirror_merge"
    mg_dir.mkdir()
    (mg_dir / "sync_window_test_n673_ep5.json").write_text(
        json.dumps({"network": "test", "netuid": 673, "epoch": 5, "commit_start_block": 500, "commit_deadline_block": 520, "announced_at_block": 495}),
        encoding="utf-8",
    )
    (mg_dir / "sync_window.json").write_text(
        json.dumps({
            "network": "test", "netuid": 673, "epoch": 5, "commit_start_block": 500, "commit_deadline_block": 520,
            "announced_at_block": 495, "open_external": True, "compilation_policy": "isolated_worker_open_external",
        }),
        encoding="utf-8",
    )
    w_merged = publish_or_load_live_epoch_window(
        mg_dir, network="test", netuid=673, target_ep=5, is_recovery=True,
        sealed_window=(500, 520), recovered_open_external=True, journal_window=None, finalized_block=505, current_block=506,
        isolated_worker_configured=False,
    )
    assert w_merged["open_external"] is True
    assert w_merged["compilation_policy"] == "isolated_worker_open_external"
    # Conflicting positive `announced_at_block` across same-epoch mirrors MUST fail closed!
    bad_ann_dir = tmp_path / "mirror_bad_ann"
    bad_ann_dir.mkdir()
    (bad_ann_dir / "sync_window_test_n673_ep5.json").write_text(
        json.dumps({"network": "test", "netuid": 673, "epoch": 5, "commit_start_block": 500, "commit_deadline_block": 520, "announced_at_block": 495}),
        encoding="utf-8",
    )
    (bad_ann_dir / "sync_window.json").write_text(
        json.dumps({"network": "test", "netuid": 673, "epoch": 5, "commit_start_block": 500, "commit_deadline_block": 520, "announced_at_block": 496}),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="unverified_window_mirror"):
        publish_or_load_live_epoch_window(
            bad_ann_dir, network="test", netuid=673, target_ep=5, is_recovery=False,
            sealed_window=None, journal_window=None, finalized_block=505, current_block=506,
            isolated_worker_configured=False,
        )

    # --- 2. `open_external=True` without wrapper blocks fresh, journal, AND sealed paths with 0 submissions! ---
    wrap_sh = tmp_path / "wrap_r27.sh"
    wrap_sh.write_text("#!/usr/bin/env bash\nset -euo pipefail\nexec cargo build --offline --release --target wasm32-wasip1\n", encoding="utf-8")
    wrap_sh.chmod(wrap_sh.stat().st_mode | stat.S_IXUSR)

    p2_dir = tmp_path / "open_paths"
    p2_dir.mkdir()
    db_o = p2_dir / "val_owner_live.db"
    db_v = p2_dir / "val_val1_live.db"
    sub_cnt = {"n": 0}
    # Step 2a: With wrapper present, stage Peer 1 (`ready`) and leave real journal on disk (Peer 2 unsealed)
    with monkeypatch.context() as mp:
        mp.setenv("CYCLETITHE_BUILD_WRAPPER", str(wrap_sh))
        vo_w = CycleTitheValidator(
            chain=_make_chain_sub([("hk-m1", rle_ch, wire_m1, 210)], sub_cnt),
            wallet=w_o, db_path=db_o, cache_dir=cache_dir,
            require_pinned_contracts=False, allow_host_compile=True, open_external=True,
        )
        vv_w = CycleTitheValidator(
            chain=_make_chain_sub([("hk-m1", rle_ch, wire_m1, 210)], sub_cnt),
            wallet=w_v, db_path=db_v, cache_dir=cache_dir,
            require_pinned_contracts=False, allow_host_compile=True, open_external=True,
        )
        vo_w.ref_wasm = dict(ref_wasm_map)
        vv_w.ref_wasm = dict(ref_wasm_map)
        bind_paired_validators([vo_w, vv_w], p2_dir)
        vv_w.stage_prepared_epoch = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("stop_after_peer1_stage"))  # type: ignore[method-assign]
        with pytest.raises(RuntimeError, match="stop_after_peer1_stage"):
            execute_dual_validator_consensus_round(
                vo_w, vv_w, epoch=1, commit_start_block=200, deadline_block=220,
                pinned_round=exp_rnd, drand_beacon=b1, reveals={ch_m1: rv_m1},
                active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, open_external=True,
            )
    j_file = p2_dir / "paired_stage_journal_ep1.json"
    assert j_file.exists() and sub_cnt["n"] == 0
    j_raw = json.loads(j_file.read_text(encoding="utf-8"))

    # Step 2b: Wrapper disappears (`CYCLETITHE_BUILD_WRAPPER` unset) while `allow_host_compile=True` ->
    # ALL THREE paths (fresh, journal import, sealed retry/broadcast) MUST fail with ZERO submissions!
    with monkeypatch.context() as mp:
        mp.delenv("CYCLETITHE_BUILD_WRAPPER", raising=False)
        vo_nw = CycleTitheValidator(
            chain=_make_chain_sub([("hk-m1", rle_ch, wire_m1, 210)], sub_cnt),
            wallet=w_o, db_path=db_o, cache_dir=cache_dir,
            require_pinned_contracts=False, allow_host_compile=True, open_external=True,
        )
        vv_nw = CycleTitheValidator(
            chain=_make_chain_sub([("hk-m1", rle_ch, wire_m1, 210)], sub_cnt),
            wallet=w_v, db_path=db_v, cache_dir=cache_dir,
            require_pinned_contracts=False, allow_host_compile=True, open_external=True,
        )
        vo_nw.ref_wasm = dict(ref_wasm_map)
        vv_nw.ref_wasm = dict(ref_wasm_map)
        # Sealed path (`vo_nw` has epoch 1 `ready`!): `prepare_epoch`, `broadcast_staged_epoch`, `run_epoch` ALL block!
        with pytest.raises(RuntimeError, match="committed_open_external_window_requires_isolated_worker"):
            vo_nw.prepare_epoch(
                epoch=1, drand_beacon=b1, commit_start_block=200, commit_deadline_block=220,
                pinned_drand_round=exp_rnd, open_external=True,
            )
        with pytest.raises(RuntimeError, match="committed_open_external_window_requires_isolated_worker"):
            vo_nw.broadcast_staged_epoch(
                1, commit_start_block=200, commit_deadline_block=220, dry_run=False, open_external=True,
            )
        with pytest.raises(RuntimeError, match="committed_open_external_window_requires_isolated_worker"):
            vo_nw.run_epoch(
                epoch=1, drand_beacon=b1, commit_start_block=200, commit_deadline_block=220,
                pinned_drand_round=exp_rnd, dry_run=False, open_external=True,
            )
        # Journal import path (`vv_nw` unsealed!): MUST block!
        with pytest.raises(RuntimeError, match="committed_open_external_window_requires_isolated_worker"):
            vv_nw.import_journaled_preparation(
                j_raw["entries"][str(db_v.resolve())],
                epoch=1, commit_start_block=200, commit_deadline_block=220,
                expected_manifest_digest=j_raw["epoch_manifest_digest"], open_external=True,
            )
        # Fresh path (`vv_nw` unsealed!): MUST block!
        with pytest.raises(RuntimeError, match="committed_open_external_window_requires_isolated_worker"):
            vv_nw.prepare_epoch(
                epoch=1, drand_beacon=b1, reveals={ch_m1: rv_m1},
                active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"},
                commit_start_block=200, commit_deadline_block=220, pinned_drand_round=exp_rnd,
                open_external=True,
            )
        # Paired consensus round (sealed Peer 1 + journal Peer 2): MUST block with ZERO submissions!
        with pytest.raises(RuntimeError, match="committed_open_external_window_requires_isolated_worker"):
            execute_dual_validator_consensus_round(
                vo_nw, vv_nw, epoch=1, commit_start_block=200, deadline_block=220,
                pinned_round=exp_rnd, drand_beacon=b1,
                active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, open_external=True,
            )
    assert sub_cnt["n"] == 0

    # --- 3. Standalone startup rejects orphan `evaluations` AND `weights_history` at empty tip! ---
    for tbl_sql in (
        "INSERT INTO weights_history (epoch, uid, weight) VALUES (1, 0, 1.0)",
        "INSERT INTO evaluations (epoch, task_id, uid, hotkey, commit_hash, parity_ok, mean_log_gain, min_log_gain, accepted_gate, reject_reason, cand_costs_json, cand_fuel_sum, ref_fuel_sum, peak_pages) VALUES (1, 'rle_delta_codec', 1, 'hk-m1', 'aa', 1, 0.1, 0.1, 1, '', '[]', 1, 1, 1)",
    ):
        emp_db = tmp_path / f"empty_res_{abs(hash(tbl_sql))}.db"
        CycleTitheValidator(
            chain=_make_chain_sub([], {"n": 0}), wallet=w_o, db_path=emp_db, cache_dir=cache_dir,
            require_pinned_contracts=False, allow_host_compile=True,
        )
        with sqlite3.connect(emp_db) as conn:
            conn.execute(tbl_sql)
        with pytest.raises(RuntimeError, match="hydrated_residual_state_at_empty_tip"):
            CycleTitheValidator(
                chain=_make_chain_sub([], {"n": 0}), wallet=w_o, db_path=emp_db, cache_dir=cache_dir,
                require_pinned_contracts=False, allow_host_compile=True,
            )

    # --- 4. Lone UTF-16 surrogate in SQLite TEXT + non-canonical `active_hotkeys` UIDs rejected! ---
    base_ent = json.loads(json.dumps(j_raw["entries"][str(db_v.resolve())]))
    bad_sur_ev = dict(base_ent["summary"]["evaluations"][0])
    bad_sur_ev["reject_reason"] = "bad\ud800surrogate"
    with pytest.raises(ValueError, match="invalid_evaluation_row_field_types"):
        _extract_persisted_evaluation_tuple(bad_sur_ev, epoch=1)
    j_sur = tmp_path / "j_surrogate.json"
    j_sur_data = json.loads(json.dumps(j_raw))
    j_sur_data["entries"][str(db_v.resolve())]["summary"]["evaluations"][0]["reject_reason"] = "bad\ud800surrogate"
    j_sur.write_text(json.dumps(j_sur_data), encoding="utf-8")
    with pytest.raises(RuntimeError, match="invalid_evaluation_row_field_types"):
        verify_stage_journal_window(j_sur, 1, expected_peer_dbs=[db_o, db_v], expected_netuid=673)
    mb_sur = json.loads(json.dumps(base_ent["manifest_body"]))
    mb_sur["advances"][0]["artifact_hash"] = "bad\ud800art"
    with pytest.raises(ValueError, match="invalid_manifest_advance_fields"):
        _validate_manifest_consensus_collections(mb_sur)
    # Non-canonical `active_hotkeys` keys (`"01"`, Arabic-Indic `"١"`, duplicate `1` & `"1"`) rejected!
    for bad_ah, pat_err in (
        ({"01": "hk-m1"}, "journal_invalid_active_hotkey_uid"),
        ({"\u0661": "hk-m1"}, "journal_invalid_active_hotkey_uid"),
        ({1: "hk-a", "1": "hk-b"}, "journal_duplicate_active_hotkey_uid"),
        ({"1": "bad\ud800hk"}, "journal_invalid_active_hotkey"),
    ):
        ent_ah = json.loads(json.dumps(base_ent))
        ent_ah["active_hotkeys"] = bad_ah
        with pytest.raises(ValueError, match=pat_err):
            validate_journal_entry_recoverable(
                ent_ah, epoch=1, commit_start_block=200, commit_deadline_block=220,
                expected_manifest_digest=j_raw["epoch_manifest_digest"],
                expected_parent_epoch=0, expected_parent_manifest_digest="",
                expected_netuid=673, expected_execution_mode="live",
            )

    # --- 5. Missing sealed-peer digest OR parent tuple fails closed unconditionally! ---
    p1_key = str(db_o.resolve())
    p2_key = str(db_v.resolve())
    with pytest.raises(RuntimeError, match="stage_journal_missing_sealed_peer_digest"):
        verify_stage_journal_window(
            j_file, 1, expected_peer_dbs=[db_o, db_v], expected_netuid=673,
            sealed_peer_dbs={p1_key}, peer_parent_states={p2_key: (0, "")},
            sealed_peer_digests={}, sealed_peer_parents={p1_key: (0, "")},
        )
    with pytest.raises(RuntimeError, match="stage_journal_missing_sealed_peer_parent"):
        verify_stage_journal_window(
            j_file, 1, expected_peer_dbs=[db_o, db_v], expected_netuid=673,
            sealed_peer_dbs={p1_key}, peer_parent_states={p2_key: (0, "")},
            sealed_peer_digests={p1_key: j_raw["epoch_manifest_digest"]}, sealed_peer_parents={},
        )
    with pytest.raises(RuntimeError, match="stage_journal_missing_sealed_peer_digest"):
        verify_stage_journal_window(
            j_file, 1, expected_peer_dbs=[db_o, db_v], expected_netuid=673,
            sealed_peer_dbs={p1_key}, peer_parent_states={p2_key: (0, "")},
        )


def test_r28_consecutive_recovery_bound_policy_advance_epoch_export_summary_and_uid_ownership(
    tmp_path: Path, monkeypatch
) -> None:
    """Verify Round-28 all 5 Astra R27 P1 closures (+ Fable P2 #1):
    1. A surviving SQLite row preserves the original publication height. After DB loss
       both seal and journal recovery preserve verified policy but report unknown height
       even if both unsigned mirrors agree on a forged value.
    2. Admission policy (`open_external`) is cryptographically bound into `manifest_body` & journal:
       a restarted `broadcast_staged_epoch()` or `import_journaled_preparation()` with OMITTED
       `open_external=None` still enforces `manifest_body["open_external"] == True` (pausing with
       0 submissions without a wrapper); contradictory caller flags raise `manifest_open_external_mismatch`;
       older seals lacking `open_external` raise `legacy_seal_requires_explicit_window_policy` rather
       than inferring from local backend; `execute_dual_validator_consensus_round()` checks policy
       BEFORE writing `paired_policy_json` metadata!
    3. Self-consistent manifests with `advance.epoch != manifest.epoch` or expired
       `hotkey_cooldown <= manifest.epoch` fail closed BEFORE publication.
    4. Duplicated outer summary fields (`advances`, `weights`, `u16_weights`, `cost_matrix`) are
       rebuilt from verified `manifest_body` (rejecting contradictions), and missing/invalid export
       fields (`rejections`) fail BEFORE publication / paired decision.
    5. Delayed broadcast rechecks every positively rewarded non-burn `(uid, hotkey)` against the
       current finalized metagraph BEFORE entering `pending`: ownership drift transitions atomically
       to terminal `stale_uid_ownership` with ZERO `submit_weights` calls, stays idempotent on replay,
       and allows Epoch `e + 1` to advance cleanly with fresh hotkey->UID resolution!
    """
    import copy
    import json
    import sqlite3
    import stat
    from types import SimpleNamespace
    import pytest

    import cycletithe.subnet.validator as val_mod
    from cycletithe.scoring import make_commit_hash
    from cycletithe.subnet.chain import TASK_CHANNELS, CycleTitheChainClient
    from cycletithe.subnet.protocol import RevealPayload
    from cycletithe.subnet.validator import (
        CycleTitheValidator,
        _hash_manifest_body,
        _validate_manifest_consensus_collections,
        bind_paired_validators,
        validate_journal_entry_recoverable,
        verify_stage_journal_window,
    )
    from cycletithe.subnet.window import publish_or_load_live_epoch_window
    from scripts.run_live_testnet_round import execute_dual_validator_consensus_round

    cache_dir = Path(__file__).resolve().parent.parent / ".cache_wasm"
    w_o = SimpleNamespace(hotkey=SimpleNamespace(ss58_address="hk-r28-owner"))
    w_v = SimpleNamespace(hotkey=SimpleNamespace(ss58_address="hk-r28-val1"))
    v_ref = CycleTitheValidator(chain=CycleTitheChainClient(offline=True), db_path=tmp_path / "ref.db", cache_dir=cache_dir)
    v_ref.startup_check()
    ref_wasm_map = dict(v_ref.ref_wasm)

    hon_rle = (Path(__file__).resolve().parent.parent / "tasks" / "rle_delta_codec" / "miners" / "honest_v1.rs").read_text(encoding="utf-8")
    rle_ch = TASK_CHANNELS["rle_delta_codec"]
    ch_m1 = make_commit_hash(hon_rle.encode("utf-8"), "hk-m1", b"r28s1", netuid=673, task_id="rle_delta_codec", epoch=1)
    rv_m1 = RevealPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch_m1, salt="r28s1", kernel_rs=hon_rle, commit_block=210, reveal_after_block=220)
    wire_m1 = f"ct1|{rle_ch}|1|{ch_m1}"

    def _make_chain_r28(rows, submit_counter: dict[str, int], metagraph_ref: dict[str, dict[int, str]]):
        class _FakeRec:
            def __init__(self, data: str, block: int) -> None:
                self.data = data
                self.block = block

        class _FakeSub:
            def read(self, kind: str, *, netuid: int, mechid: int, channel: int, hotkey_ss58: str, block: int | None = None):
                for hk, ch_id, wire, blk in rows:
                    if hk == hotkey_ss58 and ch_id == channel:
                        return _FakeRec(wire, blk)
                return None

            def at(self, block: int):
                return self

        def _sub_w(*a, **k):
            submit_counter["n"] += 1
            return {"outcome": "submitted", "success": True, "extrinsic_id": "280-0001"}

        ch = CycleTitheChainClient(network="test", netuid=673, offline=False)
        ch.current_block = lambda: 255  # type: ignore[method-assign]
        ch.finalized_block = lambda: 250  # type: ignore[method-assign]
        ch.block_hash = lambda blk: "28" * 32  # type: ignore[method-assign]
        ch.block_timestamp_s = lambda blk: 1_765_000_000.0  # type: ignore[method-assign]
        ch._sub = lambda: _FakeSub()  # type: ignore[method-assign]
        ch.read_metagraph = lambda at_block=None: {  # type: ignore[method-assign]
            "registered_uids": sorted(metagraph_ref["hotkeys"].keys()),
            "active_hotkeys": dict(metagraph_ref["hotkeys"]),
            "axon_endpoints": {},
        }
        ch.submit_weights = _sub_w  # type: ignore[method-assign]
        return ch

    exp_rnd1 = _make_chain_r28([], {"n": 0}, {"hotkeys": {0: "hk-0"}}).pin_drand_round_for_block(220)
    exp_rnd2 = _make_chain_r28([], {"n": 0}, {"hotkeys": {0: "hk-0"}}).pin_drand_round_for_block(240)
    b1 = {"round": exp_rnd1, "signature": "28" * 48, "randomness": "38" * 32, "bls_verified": True}
    b2 = {"round": exp_rnd2, "signature": "48" * 48, "randomness": "58" * 32, "bls_verified": True}
    monkeypatch.setattr(val_mod, "verify_drand_beacon", lambda b, **kw: dict(b))

    # --- 1. Only a surviving schedule row authenticates the announcement height. ---
    c_dir = tmp_path / "consec_recovery"
    c_dir.mkdir()
    w0 = publish_or_load_live_epoch_window(
        c_dir, network="test", netuid=673, target_ep=5, is_recovery=False,
        sealed_window=None, journal_window=None, finalized_block=494, current_block=495,
        isolated_worker_configured=True,
    )
    assert w0["announced_at_block"] == 495 and w0["open_external"] is True
    st0, dl0 = int(w0["commit_start_block"]), int(w0["commit_deadline_block"])
    windows_db = c_dir / "scheduled_windows.db"

    mirrors = (c_dir / "sync_window.json", c_dir / "sync_window_test_n673_ep5.json")

    def forge_mirror_heights(paths=mirrors):
        for path in paths:
            mirror = json.loads(path.read_text())
            mirror["announced_at_block"] = 999
            path.write_text(json.dumps(mirror))

    def mirror_heights():
        return tuple(json.loads(path.read_text())["announced_at_block"] for path in mirrors)

    def sqlite_height():
        with sqlite3.connect(windows_db) as conn:
            return conn.execute(
                "SELECT announced_at_block FROM scheduled_windows WHERE epoch=5"
            ).fetchone()[0]

    def recover(direct, finalized_block, current_block):
        win = (st0, dl0)
        return publish_or_load_live_epoch_window(
            c_dir, network="test", netuid=673, target_ep=5, is_recovery=True,
            sealed_window=None if direct else win, journal_window=win if direct else None,
            requested_window=win if direct else None, finalized_block=finalized_block, current_block=current_block,
            isolated_worker_configured=False, recovered_open_external=True,
            require_explicit_recovery_policy=True,
        )

    # Repeat without touching anything, then simulate a write interrupted
    # between the two mirror repairs in either order.
    for altered in (mirrors, mirrors[:1], mirrors[1:]):
        forge_mirror_heights(altered)
        for _ in range(2):
            existing = recover(False, 545, 550)
            assert existing["announced_at_block"] == 495 and existing["open_external"] is True
            assert mirror_heights() == (495, 495) and sqlite_height() == 495

    for direct in (False, True):
        windows_db.unlink()
        forge_mirror_heights()
        recovered = recover(direct, 595, 600)
        assert recovered["announced_at_block"] == 0 and recovered["open_external"] is True
        assert recovered["recovery"] is True
        with sqlite3.connect(windows_db) as conn:
            assert conn.execute(
                "SELECT announced_at_block, recovery FROM scheduled_windows WHERE epoch=5"
            ).fetchone() == (0, 1)
        assert mirror_heights() == (0, 0) and sqlite_height() == 0
        # Reload again with SQLite intact: heights stay zero.
        reloaded = recover(direct, 595, 600)
        assert reloaded["announced_at_block"] == 0 and reloaded["open_external"] is True
        assert mirror_heights() == (0, 0) and sqlite_height() == 0
    # Seal-only recovery (no DB, no mirrors) across two consecutive loads keeps `announced_at_block == 0`!
    so_dir = tmp_path / "seal_only_consec"
    so_dir.mkdir()
    ws1 = publish_or_load_live_epoch_window(
        so_dir, network="test", netuid=673, target_ep=5, is_recovery=True,
        sealed_window=(500, 520), journal_window=None, finalized_block=545, current_block=550,
        isolated_worker_configured=False,
    )
    (so_dir / "scheduled_windows.db").unlink()
    ws2 = publish_or_load_live_epoch_window(
        so_dir, network="test", netuid=673, target_ep=5, is_recovery=True,
        sealed_window=(500, 520), journal_window=None, finalized_block=595, current_block=600,
        isolated_worker_configured=False,
    )
    assert ws1["announced_at_block"] == 0 and ws2["announced_at_block"] == 0

    # --- 2. Policy bound in manifest_body & journal; omitted flag still enforced on restarted broadcast! ---
    wrap_sh = tmp_path / "wrap_r28.sh"
    wrap_sh.write_text("#!/usr/bin/env bash\nset -euo pipefail\nexec cargo build --offline --release --target wasm32-wasip1\n", encoding="utf-8")
    wrap_sh.chmod(wrap_sh.stat().st_mode | stat.S_IXUSR)

    bp_dir = tmp_path / "bound_pol"
    bp_dir.mkdir()
    db_o = bp_dir / "val_owner_live.db"
    db_v = bp_dir / "val_val1_live.db"
    sub_cnt = {"n": 0}
    mg_live = {"hotkeys": {0: "hk-0", 1: "hk-m1"}}
    with monkeypatch.context() as mp:
        mp.setenv("CYCLETITHE_BUILD_WRAPPER", str(wrap_sh))
        vo_w = CycleTitheValidator(
            chain=_make_chain_r28([("hk-m1", rle_ch, wire_m1, 210)], sub_cnt, mg_live),
            wallet=w_o, db_path=db_o, cache_dir=cache_dir,
            require_pinned_contracts=False, allow_host_compile=True, open_external=True,
        )
        vv_w = CycleTitheValidator(
            chain=_make_chain_r28([("hk-m1", rle_ch, wire_m1, 210)], sub_cnt, mg_live),
            wallet=w_v, db_path=db_v, cache_dir=cache_dir,
            require_pinned_contracts=False, allow_host_compile=True, open_external=True,
        )
        vo_w.ref_wasm = dict(ref_wasm_map)
        vv_w.ref_wasm = dict(ref_wasm_map)
        bind_paired_validators([vo_w, vv_w], bp_dir)
        vv_w.stage_prepared_epoch = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("halt_after_peer1"))  # type: ignore[method-assign]
        with pytest.raises(RuntimeError, match="halt_after_peer1"):
            execute_dual_validator_consensus_round(
                vo_w, vv_w, epoch=1, commit_start_block=200, deadline_block=220,
                pinned_round=exp_rnd1, drand_beacon=b1, reveals={ch_m1: rv_m1},
                active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, open_external=True,
            )
    j_path = bp_dir / "paired_stage_journal_ep1.json"
    j_raw = json.loads(j_path.read_text(encoding="utf-8"))
    ent_v = j_raw["entries"][str(db_v.resolve())]
    assert ent_v["manifest_body"]["open_external"] is True
    assert ent_v["manifest_body"]["rewarded_uid_hotkeys"] == {"1": "hk-m1"}

    # Restart WITHOUT wrapper, WITH allow_host_compile=True, AND caller OMITS `open_external=None`!
    with monkeypatch.context() as mp:
        mp.delenv("CYCLETITHE_BUILD_WRAPPER", raising=False)
        vo_res = CycleTitheValidator(
            chain=_make_chain_r28([("hk-m1", rle_ch, wire_m1, 210)], sub_cnt, mg_live),
            wallet=w_o, db_path=db_o, cache_dir=cache_dir,
            require_pinned_contracts=False, allow_host_compile=True,
        )
        vv_res = CycleTitheValidator(
            chain=_make_chain_r28([("hk-m1", rle_ch, wire_m1, 210)], sub_cnt, mg_live),
            wallet=w_v, db_path=db_v, cache_dir=cache_dir,
            require_pinned_contracts=False, allow_host_compile=True,
        )
        vo_res.ref_wasm = dict(ref_wasm_map)
        vv_res.ref_wasm = dict(ref_wasm_map)
        # Omitted `open_external=None` STILL detects `manifest_body["open_external"] == True` and pauses!
        with pytest.raises(RuntimeError, match="committed_open_external_window_requires_isolated_worker"):
            vo_res.broadcast_staged_epoch(1, commit_start_block=200, commit_deadline_block=220, dry_run=False)
        with pytest.raises(RuntimeError, match="committed_open_external_window_requires_isolated_worker"):
            vv_res.import_journaled_preparation(
                ent_v, epoch=1, commit_start_block=200, commit_deadline_block=220,
                expected_manifest_digest=j_raw["epoch_manifest_digest"],
            )
        # Contradictory caller flag `open_external=False` raises `manifest_open_external_mismatch`!
        with pytest.raises(ValueError, match="manifest_open_external_mismatch"):
            vo_res.broadcast_staged_epoch(1, commit_start_block=200, commit_deadline_block=220, dry_run=False, open_external=False)
        # Status stays `ready`, 0 submissions!
        with sqlite3.connect(db_o) as conn:
            assert conn.execute("SELECT submission_status FROM epochs WHERE epoch = 1").fetchone()[0] == "ready"
        assert sub_cnt["n"] == 0

        # Fable P2 #1: fresh unbound pair with `open_external=True` and no wrapper leaves ZERO `paired_policy_json`!
        ub_dir = tmp_path / "unbound_no_meta"
        ub_dir.mkdir()
        vu1 = CycleTitheValidator(chain=_make_chain_r28([], sub_cnt, mg_live), wallet=w_o, db_path=ub_dir / "a.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
        vu2 = CycleTitheValidator(chain=_make_chain_r28([], sub_cnt, mg_live), wallet=w_v, db_path=ub_dir / "b.db", cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True)
        with pytest.raises(RuntimeError, match="committed_open_external_window_requires_isolated_worker"):
            execute_dual_validator_consensus_round(vu1, vu2, epoch=1, commit_start_block=200, deadline_block=220, open_external=True)
        assert vu1._load_db_paired_policy() is None and vu2._load_db_paired_policy() is None

    # Older seal lacking `open_external` in `manifest_body` MUST require explicit policy rather than inferring!
    old_db = tmp_path / "legacy_no_open_ext.db"
    v_old = CycleTitheValidator(
        chain=_make_chain_r28([], sub_cnt, mg_live), wallet=w_o, db_path=old_db, cache_dir=cache_dir,
        require_pinned_contracts=False, allow_host_compile=True,
    )
    v_old.ref_wasm = dict(ref_wasm_map)
    p_old = v_old.prepare_epoch(
        epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"},
        commit_start_block=200, commit_deadline_block=220, pinned_drand_round=exp_rnd1,
    )
    v_old.stage_prepared_epoch(p_old["prep_id"])
    with sqlite3.connect(old_db) as conn:
        rj_old = json.loads(conn.execute("SELECT receipt_json FROM epochs WHERE epoch = 1").fetchone()[0])
        rj_old["manifest_body"].pop("open_external")
        new_dig = _hash_manifest_body(rj_old["manifest_body"])
        rj_old["epoch_manifest_digest"] = new_dig
        conn.execute("UPDATE epochs SET receipt_json = ? WHERE epoch = 1", (json.dumps(rj_old),))
    with pytest.raises(RuntimeError, match="legacy_seal_requires_explicit_window_policy"):
        v_old.broadcast_staged_epoch(1, commit_start_block=200, commit_deadline_block=220, expected_manifest_digest=new_dig, dry_run=False)

    # --- 3. `advance.epoch != manifest.epoch` and expired `hotkey_cooldown <= manifest.epoch` rejected! ---
    mb_bad_ep = json.loads(json.dumps(ent_v["manifest_body"]))
    mb_bad_ep["advances"][0]["epoch"] = 99
    with pytest.raises(ValueError, match="manifest_advance_epoch_mismatch"):
        _validate_manifest_consensus_collections(mb_bad_ep)
    # Even with a rehashed self-consistent journal digest, `verify_stage_journal_window` rejects BEFORE publication!
    j_bad_adv = tmp_path / "j_bad_adv_ep.json"
    j_ba = json.loads(json.dumps(j_raw))
    re_dig_ba = _hash_manifest_body(mb_bad_ep)
    j_ba["epoch_manifest_digest"] = re_dig_ba
    for pk_i in j_ba["entries"]:
        j_ba["entries"][pk_i]["epoch_manifest_digest"] = re_dig_ba
        j_ba["entries"][pk_i]["manifest_body"] = copy.deepcopy(mb_bad_ep)
        j_ba["entries"][pk_i]["summary"]["epoch_manifest_digest"] = re_dig_ba
        j_ba["entries"][pk_i]["summary"]["manifest_body"] = copy.deepcopy(mb_bad_ep)
        j_ba["entries"][pk_i]["summary"]["advances"] = copy.deepcopy(mb_bad_ep["advances"])
    j_bad_adv.write_text(json.dumps(j_ba), encoding="utf-8")
    with pytest.raises(RuntimeError, match="manifest_advance_epoch_mismatch"):
        verify_stage_journal_window(j_bad_adv, 1, expected_peer_dbs=[db_o, db_v], expected_netuid=673)
    mb_exp_cd = json.loads(json.dumps(ent_v["manifest_body"]))
    mb_exp_cd["hotkey_cooldowns"] = {"rle_delta_codec": {"hk-m1": 1}}
    with pytest.raises(ValueError, match="manifest_hotkey_cooldown_expired"):
        _validate_manifest_consensus_collections(mb_exp_cd)

    # --- 4. Duplicated summary fields rebuilt from manifest; contradictions & missing rejections fail! ---
    ent_stripped = json.loads(json.dumps(ent_v))
    for k_dup in ("advances", "weights", "u16_weights", "cost_matrix"):
        ent_stripped["summary"].pop(k_dup, None)
    _, _, rebuilt_sum, _, _, _, _ = validate_journal_entry_recoverable(
        ent_stripped, epoch=1, commit_start_block=200, commit_deadline_block=220,
        expected_manifest_digest=j_raw["epoch_manifest_digest"],
        expected_parent_epoch=0, expected_parent_manifest_digest="",
        expected_netuid=673, expected_execution_mode="live",
    )
    assert rebuilt_sum["advances"] == ent_v["manifest_body"]["advances"]
    assert rebuilt_sum["weights"] == ent_v["manifest_body"]["weights"]
    assert rebuilt_sum["cost_matrix"] == ent_v["manifest_body"]["cost_matrix"]
    ent_contra = json.loads(json.dumps(ent_v))
    ent_contra["summary"]["advances"] = []
    with pytest.raises(ValueError, match="summary_manifest_advances_mismatch"):
        validate_journal_entry_recoverable(
            ent_contra, epoch=1, commit_start_block=200, commit_deadline_block=220,
            expected_manifest_digest=j_raw["epoch_manifest_digest"],
            expected_parent_epoch=0, expected_parent_manifest_digest="",
            expected_netuid=673, expected_execution_mode="live",
        )
    ent_norej = json.loads(json.dumps(ent_v))
    ent_norej["summary"].pop("rejections", None)
    with pytest.raises(ValueError, match="export_summary_invalid_rejections"):
        validate_journal_entry_recoverable(
            ent_norej, epoch=1, commit_start_block=200, commit_deadline_block=220,
            expected_manifest_digest=j_raw["epoch_manifest_digest"],
            expected_parent_epoch=0, expected_parent_manifest_digest="",
            expected_netuid=673, expected_execution_mode="live",
        )

    # --- 5. Delayed broadcast rechecks rewarded `(uid, hotkey)` ownership before `pending`! ---
    own_dir = tmp_path / "uid_drift"
    own_dir.mkdir()
    own_db = own_dir / "val_own.db"
    own_sub_cnt = {"n": 0}
    mg_drift = {"hotkeys": {0: "hk-0", 1: "hk-m1"}}
    v_own = CycleTitheValidator(
        chain=_make_chain_r28([("hk-m1", rle_ch, wire_m1, 210)], own_sub_cnt, mg_drift),
        wallet=w_o, db_path=own_db, cache_dir=cache_dir,
        require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1"},
        open_external=False,
    )
    v_own.ref_wasm = dict(ref_wasm_map)
    p_own = v_own.prepare_epoch(
        epoch=1, drand_beacon=b1, reveals={ch_m1: rv_m1},
        active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"},
        commit_start_block=200, commit_deadline_block=220, pinned_drand_round=exp_rnd1,
    )
    assert p_own["manifest_body"]["rewarded_uid_hotkeys"] == {"1": "hk-m1"}
    v_own.stage_prepared_epoch(p_own["prep_id"])

    # Simulate UID 1 reassigned to `hk-squatter` before delayed broadcast!
    mg_drift["hotkeys"] = {0: "hk-0", 1: "hk-squatter"}
    res_stale = v_own.broadcast_staged_epoch(
        1, commit_start_block=200, commit_deadline_block=220, dry_run=False
    )
    assert own_sub_cnt["n"] == 0  # ZERO stale submit_weights RPCs!
    assert res_stale["submit_result"]["outcome"] == "stale_uid_ownership"
    assert res_stale["submit_result"]["success"] is False
    assert res_stale["submit_result"]["drifted_uids"]["1"] == {
        "expected_hotkey": "hk-m1", "current_hotkey": "hk-squatter"
    }
    with sqlite3.connect(own_db) as conn:
        assert conn.execute("SELECT submission_status FROM epochs WHERE epoch = 1").fetchone()[0] == "stale_uid_ownership"
    # Replay is an idempotent terminal no-op (still 0 submissions!)
    res_stale_replay = v_own.broadcast_staged_epoch(
        1, commit_start_block=200, commit_deadline_block=220, dry_run=False
    )
    assert own_sub_cnt["n"] == 0 and res_stale_replay["submit_result"]["outcome"] == "stale_uid_ownership"
    # Epoch 2 can advance cleanly after `stale_uid_ownership`, NEVER paying `hk-squatter`!
    v_own.check_parent_ready(2)
    res_ep2 = v_own.run_epoch(
        epoch=2, drand_beacon=b2, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-squatter"},
        commit_start_block=221, commit_deadline_block=240, pinned_drand_round=exp_rnd2, dry_run=False,
    )
    assert res_ep2["submit_result"]["success"] is True and own_sub_cnt["n"] == 1
    assert float(res_ep2["weights"]["1"]) == 0.0 and float(res_ep2["weights"]["0"]) == 1.0


def test_r29_recovery_policy_contradictory_flags_sealed_eval_drand_task_set_burn_uid_and_loopback_ssrf(
    tmp_path: Path, monkeypatch
) -> None:
    """Verify Round-29 all 6 GPT-6.3 Astra P1 closures:
    1. Seal/journal recovery carries verified `open_external` policy even when SQLite AND BOTH
       mirrors disappear and wrapper is absent (never overwriting to `False`; rejects conflicts).
    2. Contradictory explicit caller vs validator `open_external` flags (and mismatched peer
       configs) fail BEFORE binding, collection, preparation, and staging (0 broadcasts, 0 metadata).
    3. Deleted outer `evaluations` or mismatched outer `drand` round/signature on a sealed receipt
       fail BEFORE paired decision and BEFORE `pending` / broadcast (0 submissions).
    4. Unknown task IDs in `hotkey_cooldowns` or `paid_binaries` (even with consistently rehashed
       manifest digest) fail closed BEFORE publication and staging.
    5. `burn_uid` is sealed into `manifest_body`: reopening a seal under a different `burn_uid`
       raises `manifest_burn_uid_mismatch` (cannot bypass ownership verification), and exact
       `rewarded_uid_hotkeys` coverage of every positively weighted non-reserve UID is enforced.
    6. Open-external mode disables broad `local_axon_host_map` loopback rewriting (preventing
       external miners from targeting localhost services); closed mode pins exact `(hotkey, IP, port)`.
    """
    import copy
    import json
    import sqlite3
    import stat
    from types import SimpleNamespace
    import pytest

    import cycletithe.subnet.validator as val_mod
    from cycletithe.scoring import make_commit_hash
    from cycletithe.subnet.chain import TASK_CHANNELS, CycleTitheChainClient
    from cycletithe.subnet.protocol import RevealPayload
    from cycletithe.subnet.validator import (
        CycleTitheValidator,
        _hash_manifest_body,
        bind_paired_validators,
        validate_journal_entry_recoverable,
        verify_stage_journal_evidence,
    )
    from cycletithe.subnet.window import publish_or_load_live_epoch_window
    from scripts.run_live_testnet_round import (
        execute_dual_validator_consensus_round,
        reconcile_runner_window_evidence_with_policy,
    )
    from scripts.sync_scheduled_epoch import _load_db_epochs

    cache_dir = Path(__file__).resolve().parent.parent / ".cache_wasm"
    w_o = SimpleNamespace(hotkey=SimpleNamespace(ss58_address="hk-r29-owner"))
    w_v = SimpleNamespace(hotkey=SimpleNamespace(ss58_address="hk-r29-val1"))
    v_ref = CycleTitheValidator(chain=CycleTitheChainClient(offline=True), db_path=tmp_path / "ref.db", cache_dir=cache_dir)
    v_ref.startup_check()
    ref_wasm_map = dict(v_ref.ref_wasm)

    hon_rle = (Path(__file__).resolve().parent.parent / "tasks" / "rle_delta_codec" / "miners" / "honest_v1.rs").read_text(encoding="utf-8")
    rle_ch = TASK_CHANNELS["rle_delta_codec"]
    ch_m1 = make_commit_hash(hon_rle.encode("utf-8"), "hk-m1", b"r29s1", netuid=673, task_id="rle_delta_codec", epoch=1)
    rv_m1 = RevealPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch_m1, salt="r29s1", kernel_rs=hon_rle, commit_block=210, reveal_after_block=220)
    wire_m1 = f"ct1|{rle_ch}|1|{ch_m1}"

    def _make_chain_r29(rows, sub_cnt: dict[str, int]):
        class _FakeRec:
            def __init__(self, data: str, block: int) -> None:
                self.data = data
                self.block = block

        class _FakeSub:
            def read(self, kind: str, *, netuid: int, mechid: int, channel: int, hotkey_ss58: str, block: int | None = None):
                for hk, ch_id, wire, blk in rows:
                    if hk == hotkey_ss58 and ch_id == channel:
                        return _FakeRec(wire, blk)
                return None

            def at(self, block: int):
                return self

        def _sub_w(*a, **k):
            sub_cnt["n"] += 1
            return {"outcome": "submitted", "success": True, "extrinsic_id": "290-0001"}

        ch = CycleTitheChainClient(network="test", netuid=673, offline=False)
        ch.current_block = lambda: 255  # type: ignore[method-assign]
        ch.finalized_block = lambda: 250  # type: ignore[method-assign]
        ch.block_hash = lambda blk: "29" * 32  # type: ignore[method-assign]
        ch.block_timestamp_s = lambda blk: 1_765_000_000.0  # type: ignore[method-assign]
        ch._sub = lambda: _FakeSub()  # type: ignore[method-assign]
        ch.read_metagraph = lambda at_block=None: {  # type: ignore[method-assign]
            "registered_uids": [0, 1],
            "active_hotkeys": {0: "hk-0", 1: "hk-m1"},
            "axon_endpoints": {},
        }
        ch.submit_weights = _sub_w  # type: ignore[method-assign]
        return ch

    exp_rnd = _make_chain_r29([], {"n": 0}).pin_drand_round_for_block(220)
    b1 = {"round": exp_rnd, "signature": "29" * 48, "randomness": "39" * 32, "bls_verified": True}
    monkeypatch.setattr(val_mod, "verify_drand_beacon", lambda b, **kw: dict(b))

    wrap_sh = tmp_path / "wrap_r29.sh"
    wrap_sh.write_text("#!/usr/bin/env bash\nset -euo pipefail\nexec cargo build --offline --release --target wasm32-wasip1\n", encoding="utf-8")
    wrap_sh.chmod(wrap_sh.stat().st_mode | stat.S_IXUSR)

    # --- 1. DB + BOTH mirrors deleted after staging open epoch -> recovery STILL publishes open_external=True! ---
    r_dir = tmp_path / "rec_pol"
    r_dir.mkdir()
    db_o = r_dir / "val_owner_live.db"
    db_v = r_dir / "val_val1_live.db"
    sub_cnt = {"n": 0}
    with monkeypatch.context() as mp:
        mp.setenv("CYCLETITHE_BUILD_WRAPPER", str(wrap_sh))
        vo = CycleTitheValidator(
            chain=_make_chain_r29([("hk-m1", rle_ch, wire_m1, 210)], sub_cnt),
            wallet=w_o, db_path=db_o, cache_dir=cache_dir,
            require_pinned_contracts=False, allow_host_compile=True, open_external=True,
        )
        vv = CycleTitheValidator(
            chain=_make_chain_r29([("hk-m1", rle_ch, wire_m1, 210)], sub_cnt),
            wallet=w_v, db_path=db_v, cache_dir=cache_dir,
            require_pinned_contracts=False, allow_host_compile=True, open_external=True,
        )
        vo.ref_wasm = dict(ref_wasm_map)
        vv.ref_wasm = dict(ref_wasm_map)
        bind_paired_validators([vo, vv], r_dir)
        vv.stage_prepared_epoch = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("halt_p2"))  # type: ignore[method-assign]
        with pytest.raises(RuntimeError, match="halt_p2"):
            execute_dual_validator_consensus_round(
                vo, vv, epoch=1, commit_start_block=200, deadline_block=220,
                pinned_round=exp_rnd, drand_beacon=b1, reveals={ch_m1: rv_m1},
                active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"}, open_external=True,
            )
    is_rec, s_win, j_win, rec_open = reconcile_runner_window_evidence_with_policy(
        r_dir, 1, expected_network="test", expected_netuid=673,
        expected_hotkeys={"val_owner_live.db": "hk-r29-owner", "val_val1_live.db": "hk-r29-val1"},
    )
    assert (is_rec, s_win, j_win, rec_open) == (True, (200, 220), (200, 220), True)
    o_eps = _load_db_epochs(
        db_o, expected_network="test", expected_netuid=673, expected_execution_mode="live",
        expected_validator_hotkey="hk-r29-owner", require_populated_identity=True,
    )
    assert o_eps[1]["open_external"] is True
    # DB and BOTH mirrors are absent, wrapper is absent (`isolated_worker_configured=False`),
    # yet recovered_open_external=True MUST publish `open_external=True`!
    w_pub = publish_or_load_live_epoch_window(
        r_dir, network="test", netuid=673, target_ep=1, is_recovery=True,
        sealed_window=s_win, journal_window=j_win, finalized_block=250, current_block=255,
        isolated_worker_configured=False, recovered_open_external=rec_open,
    )
    assert w_pub["open_external"] is True and w_pub["compilation_policy"] == "isolated_worker_open_external"
    # Conflicting existing DB policy vs recovered_open_external MUST fail closed!
    with pytest.raises(RuntimeError, match="scheduled_window_policy_mismatch_with_recovery"):
        publish_or_load_live_epoch_window(
            r_dir, network="test", netuid=673, target_ep=1, is_recovery=True,
            sealed_window=s_win, journal_window=j_win, finalized_block=250, current_block=255,
            isolated_worker_configured=False, recovered_open_external=False,
        )

    # --- 2. Contradictory caller vs validator `open_external` rejected BEFORE binding/collection/broadcast! ---
    cf_dir = tmp_path / "conflict_pol"
    cf_dir.mkdir()
    cf_sub = {"n": 0}
    with monkeypatch.context() as mp:
        mp.setenv("CYCLETITHE_BUILD_WRAPPER", str(wrap_sh))
        vc1 = CycleTitheValidator(
            chain=_make_chain_r29([], cf_sub), wallet=w_o, db_path=cf_dir / "a.db", cache_dir=cache_dir,
            require_pinned_contracts=False, allow_host_compile=True, open_external=True,
        )
        vc2 = CycleTitheValidator(
            chain=_make_chain_r29([], cf_sub), wallet=w_v, db_path=cf_dir / "b.db", cache_dir=cache_dir,
            require_pinned_contracts=False, allow_host_compile=True, open_external=False,
        )
        vc1.ref_wasm = dict(ref_wasm_map)
        vc2.ref_wasm = dict(ref_wasm_map)
        with pytest.raises(ValueError, match="admission_policy_conflict"):
            execute_dual_validator_consensus_round(
                vc1, vc2, epoch=1, commit_start_block=200, deadline_block=220,
                pinned_round=exp_rnd, drand_beacon=b1, open_external=True,
            )
        with pytest.raises(ValueError, match="paired_admission_policy_mismatch"):
            execute_dual_validator_consensus_round(
                vc1, vc2, epoch=1, commit_start_block=200, deadline_block=220,
                pinned_round=exp_rnd, drand_beacon=b1, open_external=None,
            )
        with pytest.raises(ValueError, match="admission_policy_conflict"):
            vc2.collect_verified_reveals(
                epoch=1, commit_start_block=200, commit_deadline_block=220,
                active_hotkeys={0: "hk-0"}, open_external=True,
            )
        with pytest.raises(ValueError, match="admission_policy_conflict"):
            vc2.prepare_epoch(
                epoch=1, drand_beacon=b1, commit_start_block=200, commit_deadline_block=220,
                pinned_drand_round=exp_rnd, open_external=True,
            )
        assert vc1._load_db_paired_policy() is None and vc2._load_db_paired_policy() is None
        assert cf_sub["n"] == 0

    # --- 3. Deleted outer `evaluations` OR mismatched outer `drand` fails BEFORE decision/broadcast! ---
    ev_db = tmp_path / "sealed_export.db"
    ev_sub = {"n": 0}
    v_ev = CycleTitheValidator(
        chain=_make_chain_r29([("hk-m1", rle_ch, wire_m1, 210)], ev_sub),
        wallet=w_o, db_path=ev_db, cache_dir=cache_dir,
        require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1"},
        open_external=False,
    )
    v_ev.ref_wasm = dict(ref_wasm_map)
    p_ev = v_ev.prepare_epoch(
        epoch=1, drand_beacon=b1, reveals={ch_m1: rv_m1},
        active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"},
        commit_start_block=200, commit_deadline_block=220, pinned_drand_round=exp_rnd,
    )
    v_ev.stage_prepared_epoch(p_ev["prep_id"])
    with sqlite3.connect(ev_db) as conn:
        orig_rj = conn.execute("SELECT receipt_json FROM epochs WHERE epoch = 1").fetchone()[0]
    # 3a. Strip outer `evaluations` (manifest digest unchanged!)
    rj_no_evals = json.loads(orig_rj)
    rj_no_evals.pop("evaluations")
    with sqlite3.connect(ev_db) as conn:
        conn.execute("UPDATE epochs SET receipt_json = ? WHERE epoch = 1", (json.dumps(rj_no_evals),))
    with pytest.raises(ValueError, match="export_summary_invalid_evaluations"):
        v_ev.prepare_epoch(epoch=1, drand_beacon=b1, commit_start_block=200, commit_deadline_block=220)
    with pytest.raises(ValueError, match="export_summary_invalid_evaluations"):
        v_ev.broadcast_staged_epoch(1, commit_start_block=200, commit_deadline_block=220, dry_run=False)
    # 3b. Mismatched outer `drand.round` & `drand.signature`
    rj_bad_dr = json.loads(orig_rj)
    rj_bad_dr["drand"]["round"] = exp_rnd + 1
    with sqlite3.connect(ev_db) as conn:
        conn.execute("UPDATE epochs SET receipt_json = ? WHERE epoch = 1", (json.dumps(rj_bad_dr),))
    with pytest.raises(ValueError, match="export_summary_drand_round_mismatch"):
        v_ev.broadcast_staged_epoch(1, commit_start_block=200, commit_deadline_block=220, dry_run=False)
    rj_bad_sig = json.loads(orig_rj)
    rj_bad_sig["drand"]["signature"] = "00" * 48
    with sqlite3.connect(ev_db) as conn:
        conn.execute("UPDATE epochs SET receipt_json = ? WHERE epoch = 1", (json.dumps(rj_bad_sig),))
    with pytest.raises(ValueError, match="export_summary_drand_signature_mismatch"):
        v_ev.broadcast_staged_epoch(1, commit_start_block=200, commit_deadline_block=220, dry_run=False)
    # Restore valid receipt for P1-5 check below
    with sqlite3.connect(ev_db) as conn:
        conn.execute("UPDATE epochs SET receipt_json = ? WHERE epoch = 1", (orig_rj,))
    assert ev_sub["n"] == 0

    # --- 4. Unknown task in `hotkey_cooldowns` / `paid_binaries` rejected BEFORE publication & staging! ---
    j_raw = json.loads((r_dir / "paired_stage_journal_ep1.json").read_text(encoding="utf-8"))
    ent_base = j_raw["entries"][str(db_v.resolve())]
    for field_bad, bad_val, err_pat in (
        ("hotkey_cooldowns", {"ghost_task": {"hk-m1": 5}}, "manifest_unknown_hotkey_cooldown_task"),
        ("paid_binaries", {"ghost_task": ["aa" * 32]}, "manifest_unknown_paid_binary_task"),
    ):
        j_unk = json.loads(json.dumps(j_raw))
        mb_u = copy.deepcopy(ent_base["manifest_body"])
        mb_u[field_bad] = {**mb_u[field_bad], **bad_val}
        new_d = _hash_manifest_body(mb_u)
        j_unk["epoch_manifest_digest"] = new_d
        for pk_i in j_unk["entries"]:
            j_unk["entries"][pk_i]["epoch_manifest_digest"] = new_d
            j_unk["entries"][pk_i]["manifest_body"] = copy.deepcopy(mb_u)
            j_unk["entries"][pk_i]["summary"]["epoch_manifest_digest"] = new_d
            j_unk["entries"][pk_i]["summary"]["manifest_body"] = copy.deepcopy(mb_u)
        jf_u = tmp_path / f"j_unk_{field_bad}.json"
        jf_u.write_text(json.dumps(j_unk), encoding="utf-8")
        with pytest.raises(RuntimeError, match=err_pat):
            verify_stage_journal_evidence(jf_u, 1, expected_peer_dbs=[db_o, db_v], expected_netuid=673)

    # --- 5. `burn_uid` sealed & enforced + exact `rewarded_uid_hotkeys` coverage enforced! ---
    # Reopen `ev_db` (sealed with burn_uid=0 and rewarded UID 1) using `burn_uid=1` -> MUST FAIL at startup!
    with pytest.raises(ValueError, match="manifest_burn_uid_mismatch"):
        CycleTitheValidator(
            chain=_make_chain_r29([], ev_sub), wallet=w_o, db_path=ev_db, cache_dir=cache_dir,
            burn_uid=1, require_pinned_contracts=False, allow_host_compile=True, open_external=False,
        )
    # Also verify runtime `burn_uid` mismatch fails in BOTH `prepare_epoch` AND `broadcast_staged_epoch`!
    v_ev.burn_uid = 1
    with pytest.raises(ValueError, match="manifest_burn_uid_mismatch"):
        v_ev.prepare_epoch(epoch=1, drand_beacon=b1, commit_start_block=200, commit_deadline_block=220)
    with pytest.raises(ValueError, match="manifest_burn_uid_mismatch"):
        v_ev.broadcast_staged_epoch(1, commit_start_block=200, commit_deadline_block=220, dry_run=False)
    v_ev.burn_uid = 0
    assert ev_sub["n"] == 0
    # Rehashed journal missing UID 1 from `rewarded_uid_hotkeys` MUST fail coverage check!
    ent_cov = json.loads(json.dumps(ent_base))
    ent_cov["manifest_body"]["rewarded_uid_hotkeys"] = {}
    cov_dig = _hash_manifest_body(ent_cov["manifest_body"])
    ent_cov["epoch_manifest_digest"] = cov_dig
    ent_cov["summary"]["epoch_manifest_digest"] = cov_dig
    ent_cov["summary"]["manifest_body"] = copy.deepcopy(ent_cov["manifest_body"])
    with pytest.raises(ValueError, match="manifest_rewarded_uid_hotkeys_coverage_mismatch"):
        validate_journal_entry_recoverable(
            ent_cov, epoch=1, commit_start_block=200, commit_deadline_block=220,
            expected_manifest_digest=cov_dig, expected_parent_epoch=0, expected_parent_manifest_digest="",
            expected_netuid=673, expected_execution_mode="live",
        )

    # --- 6. Open-external mode disables broad loopback rewriting; closed mode pins `(hotkey, IP, port)`! ---
    h64 = "a" * 64
    v_ssrf = CycleTitheValidator(
        chain=_make_chain_r29([], {"n": 0}), wallet=w_o, db_path=tmp_path / "ssrf_r29.db", cache_dir=cache_dir,
        local_axon_host_map={"94.237.97.125": "127.0.0.1"},
        local_axon_allowlist={("hk-demo", "94.237.97.125", 8091): "127.0.0.1"},
        require_pinned_contracts=False, allow_host_compile=True,
    )
    # External attacker advertising host IP on arbitrary port in open_external mode MUST be blocked!
    assert v_ssrf._resolve_reveal_url("http://94.237.97.125:9222", h64, hotkey="hk-attacker", open_external=True) is None
    assert v_ssrf._resolve_reveal_url("http://94.237.97.125:8091", h64, hotkey="hk-attacker", open_external=True) is None
    # Pinned exact `(hotkey, IP, port)` resolves to loopback; unpinned port for same hotkey blocked when no broad map!
    v_pinned = CycleTitheValidator(
        chain=_make_chain_r29([], {"n": 0}), wallet=w_o, db_path=tmp_path / "pinned_r29.db", cache_dir=cache_dir,
        local_axon_allowlist={("hk-demo", "94.237.97.125", 8091): "127.0.0.1"},
        require_pinned_contracts=False, allow_host_compile=True,
    )
    assert v_pinned._resolve_reveal_url("http://94.237.97.125:8091", h64, hotkey="hk-demo", open_external=False) == f"http://127.0.0.1:8091/reveal/{h64}"
    # Different port for same hotkey does NOT rewrite to 127.0.0.1
    url_other_port = v_pinned._resolve_reveal_url("http://94.237.97.125:9222", h64, hotkey="hk-demo", open_external=False)
    assert url_other_port is None or "127.0.0.1" not in url_other_port
    # Legitimate external public IP resolves cleanly in open_external mode!
    assert v_ssrf._resolve_reveal_url("http://1.1.1.1:8091", h64, hotkey="hk-ext", open_external=True) == f"http://1.1.1.1:8091/reveal/{h64}"


def test_r30_authenticated_journal_unified_recovery_commit_policy_ledger_monotonicity_macro_alias_and_linear_bombs(
    tmp_path: Path, monkeypatch
) -> None:
    """Verify Round-30 P0 + all 6 GPT-6.3 Astra P1 closures:
    0. P0: Unauthenticated journal-only recovery (forged mutable JSON with rehashed fabricated
       weights & matching digest, no SQLite `stage_attestations`) fails BEFORE window publication
       AND BEFORE `import_journaled_preparation()` with `stage_journal_unauthenticated_digest` and
       ZERO submissions; real Bittensor SR25519 hotkey signature verifies authentic journals and
       rejects tampered signatures (`stage_journal_invalid_signature`).
    1. P1-1: Unified modern-live recovery validation enforces explicit `drand_round`/`drand_signature`
       in `manifest_body`, evaluation-to-cost-matrix correspondence (rejecting empty `evaluations`
       against non-empty `cost_matrix`), seal-only consensus collection & `burn_uid` validation
       before publication, and `require_explicit_recovery_policy` (never reconstructing from worker).
    2. P1-2: Contradictory prepare (`open_external=True`) vs commit (`open_external=False`) policy
       with `self.open_external=None` fails BEFORE staging (0 durable wrong-policy seals written!).
    3. P1-3: Transactional replay-set disjointness (`persist_duplicate_terminal_seen`) & paid-set
       monotonicity (`persist_paid_binaries_regression`) enforced in `_persist_epoch_atomic` and
       `import_journaled_preparation`.
    4. P1-4: Structural ban rejects Rust macro-import aliases (`use core::include_bytes as ib;`,
       `use std::{env as e};`, `use ::core::prelude::v1::include_str as s;`, `use core::arch::asm as a;`),
       and builds reproduce bit-identical `.wasm` SHA-256 across distinct directories & env vars.
    5. P1-5: Open-external rejects `allow_private_axons=True` (`open_external_forbids_allow_private_axons`),
       unconditionally blocks private/loopback URLs even if `allow_private_axons=True`, while
       retaining narrowly pinned `(hotkey, IP, port)` demo routes.
    6. P1-6: Standalone persistent live `run_epoch()` enables linear inline compile-strike retries:
       4 timing-out compile bombs + 1 honest miner settle in ONE call with exactly `2 * 4 = 8`
       candidate bomb attempts (linear O(N), NOT quadratic 14!).
    """
    import copy
    import hashlib
    import json
    import sqlite3
    import stat
    from types import SimpleNamespace
    import pytest
    from bittensor.keyfiles import Keypair

    import cycletithe.subnet.validator as val_mod
    from cycletithe.sandbox import (
        SandboxInfraError,
        SandboxSecurityError,
        compile_kernel_to_wasm,
        validate_kernel_source,
    )
    from cycletithe.scoring import make_commit_hash
    from cycletithe.subnet.chain import TASK_CHANNELS, CycleTitheChainClient
    from cycletithe.subnet.protocol import CommitPayload, RevealPayload
    from cycletithe.subnet.validator import (
        CycleTitheValidator,
        _hash_manifest_body,
        bind_paired_validators,
        record_paired_stage_attestations,
        verify_stage_journal_evidence,
    )
    from cycletithe.subnet.window import publish_or_load_live_epoch_window
    from scripts.run_live_testnet_round import (
        execute_dual_validator_consensus_round,
        reconcile_runner_window_evidence_with_policy,
    )

    cache_dir = Path(__file__).resolve().parent.parent / ".cache_wasm"
    kp_o = Keypair.create_from_mnemonic(Keypair.generate_mnemonic())
    kp_v = Keypair.create_from_mnemonic(Keypair.generate_mnemonic())
    w_o = SimpleNamespace(hotkey=kp_o)
    w_v = SimpleNamespace(hotkey=kp_v)
    v_ref = CycleTitheValidator(chain=CycleTitheChainClient(offline=True), db_path=tmp_path / "ref.db", cache_dir=cache_dir)
    v_ref.startup_check()
    ref_wasm_map = dict(v_ref.ref_wasm)

    hon_rle = (Path(__file__).resolve().parent.parent / "tasks" / "rle_delta_codec" / "miners" / "honest_v1.rs").read_text(encoding="utf-8")
    rle_ch = TASK_CHANNELS["rle_delta_codec"]
    ch_m1 = make_commit_hash(hon_rle.encode("utf-8"), "hk-m1", b"r30s1", netuid=673, task_id="rle_delta_codec", epoch=1)
    rv_m1 = RevealPayload(hotkey="hk-m1", uid=1, task_id="rle_delta_codec", commit_hash=ch_m1, salt="r30s1", kernel_rs=hon_rle, commit_block=210, reveal_after_block=220)
    wire_m1 = f"ct1|{rle_ch}|1|{ch_m1}"

    def _make_chain_r30(rows, sub_cnt: dict[str, int], extra_hotkeys: dict[int, str] | None = None):
        class _FakeRec:
            def __init__(self, data: str, block: int) -> None:
                self.data = data
                self.block = block

        class _FakeSub:
            def read(self, kind: str, *, netuid: int, mechid: int, channel: int, hotkey_ss58: str, block: int | None = None):
                for hk, ch_id, wire, blk in rows:
                    if hk == hotkey_ss58 and ch_id == channel:
                        return _FakeRec(wire, blk)
                return None

            def at(self, block: int):
                return self

        def _sub_w(*a, **k):
            sub_cnt["n"] += 1
            return {"outcome": "submitted", "success": True, "extrinsic_id": "300-0001"}

        hk_map = {0: "hk-0", 1: "hk-m1", **(extra_hotkeys or {})}
        ch = CycleTitheChainClient(network="test", netuid=673, offline=False)
        ch.current_block = lambda: 255  # type: ignore[method-assign]
        ch.finalized_block = lambda: 250  # type: ignore[method-assign]
        ch.block_hash = lambda blk: "30" * 32  # type: ignore[method-assign]
        ch.block_timestamp_s = lambda blk: 1_765_000_000.0  # type: ignore[method-assign]
        ch._sub = lambda: _FakeSub()  # type: ignore[method-assign]
        ch.read_metagraph = lambda at_block=None: {  # type: ignore[method-assign]
            "registered_uids": sorted(hk_map.keys()),
            "active_hotkeys": dict(hk_map),
            "axon_endpoints": {},
        }
        ch.submit_weights = _sub_w  # type: ignore[method-assign]
        return ch

    exp_rnd1 = _make_chain_r30([], {"n": 0}).pin_drand_round_for_block(220)
    exp_rnd2 = _make_chain_r30([], {"n": 0}).pin_drand_round_for_block(240)
    b1 = {"round": exp_rnd1, "signature": "30" * 48, "randomness": "40" * 32, "bls_verified": True}
    b2 = {"round": exp_rnd2, "signature": "50" * 48, "randomness": "60" * 32, "bls_verified": True}
    monkeypatch.setattr(val_mod, "verify_drand_beacon", lambda b, **kw: dict(b))

    # --- 0. P0: Forged unauthenticated journal rejected BEFORE publication & import + SR25519 signature check! ---
    f_dir = tmp_path / "forged_journal"
    f_dir.mkdir()
    db_fo = f_dir / "val_owner_live.db"
    db_fv = f_dir / "val_val1_live.db"
    sub_f = {"n": 0}
    vo_f = CycleTitheValidator(
        chain=_make_chain_r30([], sub_f), wallet=w_o, db_path=db_fo, cache_dir=cache_dir,
        require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1"}, open_external=False,
    )
    vv_f = CycleTitheValidator(
        chain=_make_chain_r30([], sub_f), wallet=w_v, db_path=db_fv, cache_dir=cache_dir,
        require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1"}, open_external=False,
    )
    vo_f.ref_wasm = dict(ref_wasm_map)
    vv_f.ref_wasm = dict(ref_wasm_map)
    bind_paired_validators([vo_f, vv_f], f_dir)
    po_legit = vo_f.prepare_epoch(
        epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"},
        commit_start_block=200, commit_deadline_block=220, pinned_drand_round=exp_rnd1,
    )
    pv_legit = vv_f.prepare_epoch(
        epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"},
        commit_start_block=200, commit_deadline_block=220, pinned_drand_round=exp_rnd1,
    )
    ent_fo = vo_f.export_prepared_journal_entry(po_legit["prep_id"])
    ent_fv = vv_f.export_prepared_journal_entry(pv_legit["prep_id"])
    assert isinstance(ent_fo.get("hotkey_signature"), str) and len(ent_fo["hotkey_signature"]) == 128

    # Forge valid simplex weights (`0.50` to UID 1 without advances!), rehash digest, drop onto disk WITHOUT SQLite attestation!
    for ent_i in (ent_fo, ent_fv):
        ent_i["manifest_body"]["weights"] = {"0": 0.5, "1": 0.5}
        ent_i["manifest_body"]["u16_weights"] = {"uids": [0, 1], "values": [65535, 65535]}
        ent_i["manifest_body"]["rewarded_uid_hotkeys"] = {"1": "hk-m1"}
        ent_i.pop("hotkey_signature", None)
    forged_dig = _hash_manifest_body(ent_fo["manifest_body"])
    for ent_i in (ent_fo, ent_fv):
        ent_i["epoch_manifest_digest"] = forged_dig
        ent_i["summary"]["epoch_manifest_digest"] = forged_dig
        ent_i["summary"]["manifest_body"] = copy.deepcopy(ent_i["manifest_body"])
        ent_i["summary"]["weights"] = {"0": 0.5, "1": 0.5}
        ent_i["summary"]["u16_weights"] = {"uids": [0, 1], "values": [65535, 65535]}
    j_forged = f_dir / "paired_stage_journal_ep1.json"
    j_forged.write_text(
        json.dumps({
            "epoch": 1, "commit_start_block": 200, "deadline_block": 220, "epoch_manifest_digest": forged_dig,
            "entries": {str(db_fo.resolve()): ent_fo, str(db_fv.resolve()): ent_fv},
        }),
        encoding="utf-8",
    )
    # BOTH pre-publication reconciliation AND `import_journaled_preparation` AND paired consensus MUST REJECT!
    with pytest.raises(RuntimeError, match="stage_journal_unauthenticated_digest"):
        reconcile_runner_window_evidence_with_policy(
            f_dir, 1, expected_network="test", expected_netuid=673,
            expected_hotkeys={"val_owner_live.db": kp_o.ss58_address, "val_val1_live.db": kp_v.ss58_address},
        )
    with pytest.raises(RuntimeError, match="stage_journal_unauthenticated_digest"):
        vo_f.import_journaled_preparation(
            ent_fo, epoch=1, commit_start_block=200, commit_deadline_block=220, expected_manifest_digest=forged_dig
        )
    with pytest.raises(RuntimeError, match="stage_journal_unauthenticated_digest"):
        execute_dual_validator_consensus_round(
            vo_f, vv_f, epoch=1, commit_start_block=200, deadline_block=220,
            pinned_round=exp_rnd1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"},
            open_external=False,
        )
    assert sub_f["n"] == 0

    # Real SR25519 signature + SQLite attestation verifies cleanly, while tampered signature fails closed!
    ent_sig_o = vo_f.export_prepared_journal_entry(po_legit["prep_id"])
    ent_sig_v = vv_f.export_prepared_journal_entry(pv_legit["prep_id"])
    record_paired_stage_attestations(
        [vo_f, vv_f], epoch=1, commit_start_block=200, deadline_block=220,
        epoch_manifest_digest=po_legit["epoch_manifest_digest"], open_external=False, burn_uid=0,
    )
    # Legacy attestations may be the only surviving evidence of preparation.
    # Neither entry point may open a replacement window after loss of the journal.
    import bittensor as bt
    from scripts import sync_scheduled_epoch as scheduler

    j_forged.unlink()
    for db in (db_fo, db_fv):
        assert val_mod.load_db_stage_attestation(db, 1) is not None
        with sqlite3.connect(db) as conn:
            assert conn.execute("SELECT COUNT(*) FROM stage_payloads").fetchone() == (0,)
    assert not (f_dir / "scheduled_windows.db").exists()
    assert not list(f_dir.glob("sync_window*.json"))
    with pytest.raises(RuntimeError, match="missing_attested_stage_payload"):
        reconcile_runner_window_evidence_with_policy(
            f_dir, 1, expected_network="test", expected_netuid=673,
            expected_hotkeys={"val_owner_live.db": kp_o.ss58_address, "val_val1_live.db": kp_v.ss58_address},
        )
    with monkeypatch.context() as patch:
        patch.setattr(scheduler, "default_state_dir", lambda: f_dir)
        patch.setattr(bt, "Wallet", lambda name, **kw: {"cycletithe_owner": w_o, "cycletithe_val1": w_v}[name])
        patch.setattr(scheduler, "CycleTitheChainClient", lambda **kw: pytest.fail("unexpected chain access"))
        patch.setattr(scheduler, "publish_or_load_live_epoch_window", lambda *a, **kw: pytest.fail("unexpected publication"))
        with pytest.raises(RuntimeError, match="missing_attested_stage_payload"):
            scheduler.main()
    assert sub_f["n"] == 0
    assert not (f_dir / "scheduled_windows.db").exists()
    assert not list(f_dir.glob("sync_window*.json"))

    # A sealed peer no longer needs its preparation payload. A single
    # remaining unsealed attestation must still block publication.
    keys = {str(p.resolve()): val_mod.load_db_stage_attestation(p, 1) for p in (db_fo, db_fv)}
    options = dict(expected_peer_dbs=[db_fo, db_fv], peer_trusted_attestations=keys, require_trusted_attestation=True)
    with pytest.raises(RuntimeError, match="missing_attested_stage_payload"):
        verify_stage_journal_evidence(j_forged, 1, sealed_peer_dbs={str(db_fo.resolve())}, **options)
    assert verify_stage_journal_evidence(j_forged, 1, sealed_peer_dbs=set(keys), **options) is None

    j_forged.write_text(
        json.dumps({
            "epoch": 1, "commit_start_block": 200, "deadline_block": 220,
            "epoch_manifest_digest": po_legit["epoch_manifest_digest"],
            "entries": {str(db_fo.resolve()): ent_sig_o, str(db_fv.resolve()): ent_sig_v},
        }),
        encoding="utf-8",
    )
    assert reconcile_runner_window_evidence_with_policy(
        f_dir, 1, expected_network="test", expected_netuid=673,
        expected_hotkeys={"val_owner_live.db": kp_o.ss58_address, "val_val1_live.db": kp_v.ss58_address},
    ) == (True, None, (200, 220), False)
    # Tamper 1 byte of SR25519 signature -> rejected BEFORE publication AND BEFORE import!
    ent_bad_sig = copy.deepcopy(ent_sig_o)
    ent_bad_sig["hotkey_signature"] = ("00" if not ent_sig_o["hotkey_signature"].startswith("00") else "ff") + ent_sig_o["hotkey_signature"][2:]
    j_forged.write_text(
        json.dumps({
            "epoch": 1, "commit_start_block": 200, "deadline_block": 220,
            "epoch_manifest_digest": po_legit["epoch_manifest_digest"],
            "entries": {str(db_fo.resolve()): ent_bad_sig, str(db_fv.resolve()): ent_sig_v},
        }),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="stage_journal_invalid_signature"):
        reconcile_runner_window_evidence_with_policy(
            f_dir, 1, expected_network="test", expected_netuid=673,
            expected_hotkeys={"val_owner_live.db": kp_o.ss58_address, "val_val1_live.db": kp_v.ss58_address},
        )
    with pytest.raises(RuntimeError, match="stage_journal_invalid_signature"):
        vo_f.import_journaled_preparation(
            ent_bad_sig, epoch=1, commit_start_block=200, commit_deadline_block=220,
            expected_manifest_digest=po_legit["epoch_manifest_digest"],
        )
    # Stripping `hotkey_signature` from a signed wallet's journal entry MUST also fail closed (no downgrade)!
    ent_no_sig = copy.deepcopy(ent_sig_o)
    ent_no_sig.pop("hotkey_signature", None)
    j_forged.write_text(
        json.dumps({
            "epoch": 1, "commit_start_block": 200, "deadline_block": 220,
            "epoch_manifest_digest": po_legit["epoch_manifest_digest"],
            "entries": {str(db_fo.resolve()): ent_no_sig, str(db_fv.resolve()): ent_sig_v},
        }),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="stage_journal_missing_signature"):
        reconcile_runner_window_evidence_with_policy(
            f_dir, 1, expected_network="test", expected_netuid=673,
            expected_hotkeys={"val_owner_live.db": kp_o.ss58_address, "val_val1_live.db": kp_v.ss58_address},
        )
    with pytest.raises(RuntimeError, match="stage_journal_missing_signature"):
        vo_f.import_journaled_preparation(
            ent_no_sig, epoch=1, commit_start_block=200, commit_deadline_block=220,
            expected_manifest_digest=po_legit["epoch_manifest_digest"],
        )

    # --- 1. P1-1: Unified recovery validation (explicit Drand, eval-to-cost_matrix, seal-only tasks, explicit policy) ---
    u_dir = tmp_path / "unified_rec"
    u_dir.mkdir()
    u_db = u_dir / "val_owner_live.db"
    v_u = CycleTitheValidator(
        chain=_make_chain_r30([("hk-m1", rle_ch, wire_m1, 210)], {"n": 0}),
        wallet=w_o, db_path=u_db, cache_dir=cache_dir,
        require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1"}, open_external=False,
    )
    v_u.ref_wasm = dict(ref_wasm_map)
    p_u = v_u.prepare_epoch(
        epoch=1, drand_beacon=b1, reveals={ch_m1: rv_m1},
        active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"},
        commit_start_block=200, commit_deadline_block=220, pinned_drand_round=exp_rnd1,
    )
    v_u.stage_prepared_epoch(p_u["prep_id"])
    with sqlite3.connect(u_db) as conn:
        orig_u_rj = conn.execute("SELECT receipt_json FROM epochs WHERE epoch = 1").fetchone()[0]
    # 1a. Empty `evaluations: []` against nonempty `cost_matrix` rejected in seal-only recovery!
    rj_empty_ev = json.loads(orig_u_rj)
    rj_empty_ev["evaluations"] = []
    with sqlite3.connect(u_db) as conn:
        conn.execute("UPDATE epochs SET receipt_json = ? WHERE epoch = 1", (json.dumps(rj_empty_ev),))
    with pytest.raises(RuntimeError, match="export_summary_missing_evaluation_for_cost_matrix"):
        reconcile_runner_window_evidence_with_policy(
            u_dir, 1, expected_network="test", expected_netuid=673,
            expected_hotkeys={"val_owner_live.db": kp_o.ss58_address, "val_val1_live.db": kp_v.ss58_address},
        )
    # 1b. Stripped `drand_round` from manifest_body (rehashed!) rejected!
    rj_nodr = json.loads(orig_u_rj)
    rj_nodr["manifest_body"].pop("drand_round")
    rj_nodr["epoch_manifest_digest"] = _hash_manifest_body(rj_nodr["manifest_body"])
    with sqlite3.connect(u_db) as conn:
        conn.execute("UPDATE epochs SET receipt_json = ? WHERE epoch = 1", (json.dumps(rj_nodr),))
    with pytest.raises(RuntimeError, match="manifest_missing_drand_round"):
        reconcile_runner_window_evidence_with_policy(
            u_dir, 1, expected_network="test", expected_netuid=673,
            expected_hotkeys={"val_owner_live.db": kp_o.ss58_address, "val_val1_live.db": kp_v.ss58_address},
        )
    # 1c. Seal-only unknown task in `hotkey_cooldowns` (rehashed!) rejected BEFORE window publication!
    rj_unk_s = json.loads(orig_u_rj)
    rj_unk_s["manifest_body"]["hotkey_cooldowns"]["ghost_task"] = {"hk-m1": 5}
    rj_unk_s["epoch_manifest_digest"] = _hash_manifest_body(rj_unk_s["manifest_body"])
    with sqlite3.connect(u_db) as conn:
        conn.execute("UPDATE epochs SET receipt_json = ? WHERE epoch = 1", (json.dumps(rj_unk_s),))
    with pytest.raises(RuntimeError, match="manifest_unknown_hotkey_cooldown_task"):
        reconcile_runner_window_evidence_with_policy(
            u_dir, 1, expected_network="test", expected_netuid=673,
            expected_hotkeys={"val_owner_live.db": kp_o.ss58_address, "val_val1_live.db": kp_v.ss58_address},
        )
    # 1d. `require_explicit_recovery_policy=True` rejects recovery without explicit admission evidence!
    with pytest.raises(RuntimeError, match="recovery_missing_explicit_window_policy"):
        publish_or_load_live_epoch_window(
            tmp_path / "no_pol_rec", network="test", netuid=673, target_ep=1, is_recovery=True,
            sealed_window=(200, 220), journal_window=None, finalized_block=250, current_block=255,
            isolated_worker_configured=False, recovered_open_external=None,
            require_explicit_recovery_policy=True,
        )

    # --- 2. P1-2: Contradictory prepare (`True`) vs commit (`False`) fails BEFORE staging (0 seals written)! ---
    wrap_sh = tmp_path / "wrap_r30.sh"
    wrap_sh.write_text("#!/usr/bin/env bash\nset -euo pipefail\nexec cargo build --offline --release --target wasm32-wasip1\n", encoding="utf-8")
    wrap_sh.chmod(wrap_sh.stat().st_mode | stat.S_IXUSR)
    with monkeypatch.context() as mp:
        mp.setenv("CYCLETITHE_BUILD_WRAPPER", str(wrap_sh))
        v_pc = CycleTitheValidator(
            chain=_make_chain_r30([], {"n": 0}), wallet=w_o, db_path=tmp_path / "pc_mismatch.db",
            cache_dir=cache_dir, require_pinned_contracts=False, allow_host_compile=True, open_external=None,
        )
        v_pc.ref_wasm = dict(ref_wasm_map)
        p_open = v_pc.prepare_epoch(
            epoch=1, drand_beacon=b1, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"},
            commit_start_block=200, commit_deadline_block=220, pinned_drand_round=exp_rnd1, open_external=True,
        )
        with pytest.raises(ValueError, match="manifest_open_external_mismatch"):
            v_pc.commit_prepared_epoch(p_open["prep_id"], dry_run=False, open_external=False)
        assert v_pc._max_sealed_epoch() == 0  # ZERO durable wrong-policy seal written!

    # --- 3. P1-3: Transactional replay-set disjointness & paid-set monotonicity in `_persist_epoch_atomic`! ---
    mono_db = tmp_path / "mono_ledger.db"
    v_mono = CycleTitheValidator(
        chain=_make_chain_r30([("hk-m1", rle_ch, wire_m1, 210)], {"n": 0}),
        wallet=w_o, db_path=mono_db, cache_dir=cache_dir,
        require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys={"hk-m1"}, open_external=False,
    )
    v_mono.ref_wasm = dict(ref_wasm_map)
    r_ep1 = v_mono.run_epoch(
        epoch=1, drand_beacon=b1, reveals={ch_m1: rv_m1},
        active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"},
        commit_start_block=200, commit_deadline_block=220, pinned_drand_round=exp_rnd1, dry_run=False,
    )
    p_ep2 = v_mono.prepare_epoch(
        epoch=2, drand_beacon=b2, active_uids=[0, 1], active_hotkeys={0: "hk-0", 1: "hk-m1"},
        commit_start_block=221, commit_deadline_block=240, pinned_drand_round=exp_rnd2,
    )
    # 3a. Reintroducing historical `ch_m1` in `terminal_seen` MUST fail transactionally!
    with pytest.raises(RuntimeError, match="persist_duplicate_terminal_seen"):
        v_mono._persist_epoch_atomic(
            summary=p_ep2["summary"], epoch_advances=[], hotkey_cooldowns={},
            champion_wasm=dict(v_mono.champion_wasm), champion_archive=dict(v_mono.champion_archive),
            paid_binaries={tid: set(shas) for tid, shas in v_mono.paid_binaries.items()},
            terminal_seen={ch_m1: ("rle_delta_codec", "hk-m1", "forged_replay")},
            active_hotkeys={0: "hk-0", 1: "hk-m1"}, expected_parent_epoch=1,
        )
    assert v_mono._max_sealed_epoch() == 1
    # 3b. Dropping previously paid binary from `paid_binaries` MUST fail transactionally!
    with pytest.raises(RuntimeError, match="persist_paid_binaries_regression"):
        v_mono._persist_epoch_atomic(
            summary=p_ep2["summary"], epoch_advances=[], hotkey_cooldowns={},
            champion_wasm=dict(v_mono.champion_wasm), champion_archive=dict(v_mono.champion_archive),
            paid_binaries={tid: set() for tid in v_mono.tasks},
            terminal_seen={}, active_hotkeys={0: "hk-0", 1: "hk-m1"}, expected_parent_epoch=1,
        )
    assert v_mono._max_sealed_epoch() == 1

    # --- 4. P1-4: Structural ban on macro-import aliases + cross-environment reproducible WASM build! ---
    for bad_alias_src in (
        'use core::include_bytes as ib;\npub fn solve(_i: &[u8], o: &mut Vec<u8>) { o.extend_from_slice(ib!("/etc/hostname")); }\n',
        'use std::{env as e};\npub fn solve(_i: &[u8], _o: &mut Vec<u8>) { let _ = e!("HOME"); }\n',
        'use ::core::prelude::v1::include_str as s;\npub fn solve(_i: &[u8], _o: &mut Vec<u8>) { let _ = s!("Cargo.toml"); }\n',
        'use core::arch::asm as a;\npub fn solve(_i: &[u8], _o: &mut Vec<u8>) {}\n',
        'pub fn solve(_i: &[u8], _o: &mut Vec<u8>) { let _ = core::r#env!("HOME"); }\n',
        '#[core::prelude::v1::cfg_attr(all(), no_mangle)]\npub fn solve(_i: &[u8], _o: &mut Vec<u8>) {}\n',
    ):
        with pytest.raises(SandboxSecurityError):
            validate_kernel_source(bad_alias_src.encode("utf-8"))
    # Reproducibility across two distinct build directories AND distinct worker env vars!
    rle_dir = Path(__file__).resolve().parent.parent / "tasks" / "rle_delta_codec"
    env_a = tmp_path / "worker_env_a"
    env_b = tmp_path / "worker_env_b"
    env_a.mkdir()
    env_b.mkdir()
    with monkeypatch.context() as mp:
        mp.setenv("TMPDIR", str(env_a))
        mp.setenv("USER", "worker_alpha")
        wasm_a = compile_kernel_to_wasm(rle_dir, hon_rle.encode("utf-8"), cache_dir=env_a / "cache", allow_host_fallback=True)
    with monkeypatch.context() as mp:
        mp.setenv("TMPDIR", str(env_b))
        mp.setenv("USER", "worker_beta")
        wasm_b = compile_kernel_to_wasm(rle_dir, hon_rle.encode("utf-8"), cache_dir=env_b / "cache", allow_host_fallback=True)
    assert hashlib.sha256(wasm_a).hexdigest() == hashlib.sha256(wasm_b).hexdigest()

    # --- 5. P1-5: Open-external rejects `allow_private_axons=True` & retains narrowly pinned demo routes! ---
    h64 = "b" * 64
    with monkeypatch.context() as mp:
        mp.setenv("CYCLETITHE_BUILD_WRAPPER", str(wrap_sh))
        v_priv = CycleTitheValidator(
            chain=_make_chain_r30([], {"n": 0}), wallet=w_o, db_path=tmp_path / "priv_open.db",
            cache_dir=cache_dir, allow_private_axons=True,
            local_axon_allowlist={("hk-demo", "94.237.97.125", 8091): "127.0.0.1"},
            require_pinned_contracts=False, allow_host_compile=True, open_external=True,
        )
        with pytest.raises(ValueError, match="open_external_forbids_allow_private_axons"):
            v_priv._resolve_live_admission_policy(open_external=True)
        # Direct private/loopback URLs blocked in open_external mode EVEN with `allow_private_axons=True`!
        assert v_priv._resolve_reveal_url("http://127.0.0.1:9222", h64, hotkey="hk-attacker", open_external=True) is None
        assert v_priv._resolve_reveal_url("http://10.0.0.5:8091", h64, hotkey="hk-attacker", open_external=True) is None
        # Narrowly pinned demo route STILL works ONLY for exact `(hotkey, IP, port)`!
        assert v_priv._resolve_reveal_url("http://94.237.97.125:8091", h64, hotkey="hk-demo", open_external=True) == f"http://127.0.0.1:8091/reveal/{h64}"
        assert v_priv._resolve_reveal_url("http://94.237.97.125:9222", h64, hotkey="hk-demo", open_external=True) is None or "127.0.0.1" not in str(v_priv._resolve_reveal_url("http://94.237.97.125:9222", h64, hotkey="hk-demo", open_external=True))

    # --- 6. P1-6: Standalone persistent live `run_epoch()` recovers linearly (`2*N=8`, NOT 14) on 4 bombs! ---
    bomb_rows = []
    bomb_reveals = {ch_m1: rv_m1}
    extra_hks: dict[int, str] = {}
    trusted_lin = {"hk-m1"}
    for idx in range(4):
        hk_b = f"hk-linbomb-{idx}"
        uid_b = 10 + idx
        src_b = f"// linbomb {idx}\npub fn solve(_i: &[u8], _o: &mut Vec<u8>) {{}}\n"
        ch_b = make_commit_hash(src_b.encode("utf-8"), hk_b, f"lb{idx}".encode(), netuid=673, task_id="rle_delta_codec", epoch=1)
        bomb_rows.append((hk_b, rle_ch, f"ct1|{rle_ch}|1|{ch_b}", 205 + idx))
        bomb_reveals[ch_b] = RevealPayload(hotkey=hk_b, uid=uid_b, task_id="rle_delta_codec", commit_hash=ch_b, salt=f"lb{idx}", kernel_rs=src_b, commit_block=205 + idx, reveal_after_block=220)
        extra_hks[uid_b] = hk_b
        trusted_lin.add(hk_b)
    bomb_rows.append(("hk-m1", rle_ch, wire_m1, 210))
    lin_sub = {"n": 0}
    v_lin = CycleTitheValidator(
        chain=_make_chain_r30(bomb_rows, lin_sub, extra_hotkeys=extra_hks),
        wallet=w_o, db_path=tmp_path / "linear_bombs.db", cache_dir=cache_dir,
        require_pinned_contracts=False, allow_host_compile=True, trusted_compile_hotkeys=trusted_lin, open_external=False,
    )
    v_lin.ref_wasm = dict(ref_wasm_map)
    bomb_attempts = {"n": 0}
    orig_compile = val_mod.compile_kernel_to_wasm

    def _fast_bomb_compile(task_dir, kernel_bytes, **kw):
        if b"// linbomb" in kernel_bytes:
            bomb_attempts["n"] += 1
            raise SandboxInfraError("cargo_timeout:simulated_bomb", canary_eligible=True, streams_complete=True)
        if kernel_bytes == v_lin.tasks["rle_delta_codec"].reference_kernel_bytes():
            return ref_wasm_map["rle_delta_codec"]
        return orig_compile(task_dir, kernel_bytes, **kw)

    with monkeypatch.context() as mp:
        mp.setattr(val_mod, "compile_kernel_to_wasm", _fast_bomb_compile)
        res_lin = v_lin.run_epoch(
            epoch=1, drand_beacon=b1, reveals=bomb_reveals,
            active_uids=[0, 1, 10, 11, 12, 13], active_hotkeys={0: "hk-0", 1: "hk-m1", **extra_hks},
            commit_start_block=200, commit_deadline_block=220, pinned_drand_round=exp_rnd1, dry_run=False,
        )
    assert res_lin["submit_result"]["success"] is True and lin_sub["n"] == 1
    assert bomb_attempts["n"] == 8  # Linear 2*4=8 (NOT quadratic 4*5/2 + 4 = 14)!
    assert len(res_lin["advances"]) == 1 and res_lin["advances"][0]["uid"] == 1


def test_submitted_history_pair_read_only(tmp_path, monkeypatch):
    import hashlib
    import json
    import sqlite3

    import pytest
    from cycletithe.subnet.validator import _hash_manifest_body
    from scripts import sync_scheduled_epoch as sync

    body = {"epoch": 5, "commit_start_block": 100, "deadline_block": 110,
            "execution_mode": "live", "netuid": 673}

    def make_receipt(hotkey):
        return json.dumps({
            "manifest_body": body, "epoch_manifest_digest": _hash_manifest_body(body),
            "commit_start_block": 100, "deadline_block": 110,
            "validator_hotkey": hotkey, "submit_result": {"success": True},
        }, sort_keys=True)

    def make_db(name, hotkey, raw, status="submitted", deadline=110):
        path = tmp_path / name
        with sqlite3.connect(path) as conn:
            conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)")
            conn.execute("CREATE TABLE epochs (epoch INTEGER PRIMARY KEY, submission_status TEXT, "
                         "receipt_json TEXT, deadline_block INTEGER)")
            conn.executemany("INSERT INTO meta VALUES (?, ?)", [
                ("network", "test"), ("netuid", "673"), ("execution_mode", "live"),
                ("validator_hotkey", hotkey), ("legacy_manifest_cutoff_epoch", "0"),
            ])
            conn.execute("INSERT INTO epochs VALUES (5, ?, ?, ?)", (status, raw, deadline))
        return path

    raw_a, raw_b = make_receipt("owner"), make_receipt("peer")
    from cycletithe.subnet import history as history_mod
    monkeypatch.setattr(history_mod, "_SUBMITTED_V1_RECEIPT_HASHES",
                        frozenset(hashlib.sha256(r.encode()).hexdigest() for r in (raw_a, raw_b)))
    owner = make_db("val_owner_live.db", "owner", raw_a)
    peer = make_db("val_val1_live.db", "peer", raw_b)
    reconcile = sync._reconcile_target_epoch
    assert reconcile(owner, peer) == (6, False, None)
    for other in (owner, tmp_path / "missing.db"):
        with pytest.raises(RuntimeError, match="submitted_v1_history_peer_mismatch"):
            reconcile(owner, other)
    for other, error in (
        (make_db("changed.db", "peer", raw_b + " "), "corrupt_surviving_seal_manifest"),
        (make_db("wrong.db", "other", raw_b), "submitted_v1_history_identity_mismatch"),
        (make_db("deadline.db", "peer", raw_b, deadline=111), "surviving_seal_sql_deadline_mismatch"),
        (make_db("ready.db", "peer", raw_b, status="ready"), "corrupt_surviving_seal_manifest"),
    ):
        with pytest.raises(RuntimeError, match=error):
            reconcile(owner, other)

    from scripts import run_live_testnet_round as runner

    def preflight():
        return runner.reconcile_runner_window_evidence(
            tmp_path, 6, expected_network="test", expected_netuid=673,
            expected_hotkeys={"val_owner_live.db": "owner", "val_val1_live.db": "peer"},
        )

    def set_history(path, raw, status="submitted"):
        with sqlite3.connect(path) as conn:
            conn.execute("UPDATE epochs SET receipt_json=?, submission_status=? WHERE epoch=5", (raw, status))

    assert preflight() == (False, None, None)
    for path, raw in ((owner, raw_a), (peer, raw_b)):
        for changed, status in ((raw + " ", "submitted"), (raw, "ready")):
            set_history(path, changed, status)
            with pytest.raises(RuntimeError, match="corrupt_surviving_seal_manifest"):
                preflight()
            set_history(path, raw)
    set_history(owner, raw_a + " ")
    set_history(peer, raw_b + " ")
    with pytest.raises(RuntimeError, match="corrupt_surviving_seal_manifest"):
        preflight()
    set_history(owner, raw_a)
    set_history(peer, raw_b)
    assert preflight() == (False, None, None)


def test_paid_binary_guest_failure_revokes_credit_archived_and_evicted(tmp_path, monkeypatch):
    from cycletithe.scoring import derive_epoch_seed
    from cycletithe.subnet import validator as validator_module

    monkeypatch.setattr(validator_module, "MAX_CHAMPION_ARCHIVE_SIZE", 1)
    task = "rle_delta_codec"
    keys = {0: "burn", 1: "a", 2: "b", 3: "c"}

    def first_words(spec, epoch):
        sig = fetch_drand_beacon(offline=True, epoch_hint=epoch)["signature"]
        return [int.from_bytes(x[:8], "little") for x in spec.generate_inputs(derive_epoch_seed(sig, task), 12)]

    for mode in ("archived", "evicted", "cost_only"):
        chain = CycleTitheChainClient(network="test", netuid=1, offline=True)
        cache = tmp_path / f"cache_{mode}"
        config = dict(chain=chain, db_path=tmp_path / f"credits_{mode}.db", cache_dir=cache)
        validator = CycleTitheValidator(**config)
        spec = validator.tasks[task]
        marker = next(w for w in first_words(spec, 3) if w not in first_words(spec, 1) and w not in first_words(spec, 2))
        candidate = (spec.task_dir / "miners/honest_v1.rs").read_text().replace(
            "let mut pos = 8usize;", f"if cur as u64 == {marker}u64 {{ return; }} let mut pos = 8usize;"
        ).encode()

        if mode == "cost_only":
            candidate = (spec.task_dir / "miners/honest_v1.rs").read_bytes()

        miner1 = CycleTitheMiner(uid=1, hotkey=keys[1], chain=chain, strategy="copier", cache_dir=cache)
        commit1, reveal1 = miner1.prepare_and_commit(task, epoch=1, salt="s1", commit_block=100, copied_kernel=candidate)
        result1 = validator.run_epoch(
            epoch=1, drand_beacon=fetch_drand_beacon(offline=True, epoch_hint=1),
            active_uids=list(keys), active_hotkeys=keys, reveals={commit1.commit_hash: reveal1}, dry_run=True,
        )
        sha = result1["advances"][0]["wasm_sha256"]
        assert result1["weights"]["1"] > 0
        assert sha in validator.paid_binaries[task]

        if mode == "archived":
            miner2 = CycleTitheMiner(uid=3, hotkey=keys[3], chain=chain, strategy="copier", cache_dir=cache)
            commit2, reveal2 = miner2.prepare_and_commit(task, epoch=2, salt="s2", commit_block=200, copied_kernel=candidate)
        else:
            miner2 = CycleTitheMiner(uid=2, hotkey=keys[2], chain=chain, strategy="honest_v2", cache_dir=cache)
            commit2, reveal2 = miner2.prepare_and_commit(task, epoch=2, salt="s2", commit_block=200)
        if mode == "archived":
            import pytest
            from cycletithe.meter import GuestFailure, MeterInfraError

            original_evaluate = validator.meter.evaluate_candidate
            paid_wasm = dict(validator.champion_archive[task])[sha]
            calls = 0

            def conflicting_evaluate(*args, **kwargs):
                nonlocal calls
                outcome = original_evaluate(*args, **kwargs)
                if args[1] != paid_wasm:
                    return outcome
                calls += 1
                if calls == 2:
                    return (False,) + tuple(outcome[1:-1]) + (GuestFailure("parity_mismatch"),)
                return outcome

            with monkeypatch.context() as mp:
                mp.setattr(validator.meter, "evaluate_candidate", conflicting_evaluate)
                with pytest.raises(MeterInfraError, match="inconsistent_binary_recheck"):
                    validator.run_epoch(
                        epoch=2, drand_beacon=fetch_drand_beacon(offline=True, epoch_hint=2),
                        active_uids=list(keys), active_hotkeys=keys, reveals={commit2.commit_hash: reveal2}, dry_run=True,
                    )
            assert calls == 2
            assert validator._load_sealed_epoch(2) is None
            assert [a.wasm_sha256 for a in validator.history_advances] == [sha]
            assert sha in validator.paid_binaries[task]

        result2 = validator.run_epoch(
            epoch=2, drand_beacon=fetch_drand_beacon(offline=True, epoch_hint=2),
            active_uids=list(keys), active_hotkeys=keys, reveals={commit2.commit_hash: reveal2}, dry_run=True,
        )
        assert result2["weights"]["1"] > 0
        assert result2["manifest_body"]["revoked_wasm"] == []
        assert result2["weights"]["3"] == 0
        assert sha in validator.paid_binaries[task]
        if mode == "archived":
            assert result2["advances"] == []
            assert result2["rejections"][0]["reason"] == "previously_paid_binary"
            assert keys[3] not in result2["manifest_body"]["hotkey_cooldowns"][task]
        else:
            assert result2["weights"]["2"] > 0

        restarted = CycleTitheValidator(**config)
        assert sha in restarted.paid_binaries[task]
        assert (sha in dict(restarted.champion_archive[task])) == (mode == "archived")

        miner3 = CycleTitheMiner(uid=3, hotkey=keys[3], chain=chain, strategy="copier", cache_dir=cache)
        commit3, reveal3 = miner3.prepare_and_commit(task, epoch=3, salt="s3", commit_block=300, copied_kernel=candidate)
        result3 = restarted.run_epoch(
            epoch=3, drand_beacon=fetch_drand_beacon(offline=True, epoch_hint=3),
            active_uids=list(keys), active_hotkeys=keys, reveals={commit3.commit_hash: reveal3}, dry_run=True,
        )
        if mode == "cost_only":
            # Honest v1 still agrees with the reference, but regresses against v2.
            assert result3["evaluations"][0]["parity_ok"] == 1
            assert result3["rejections"][0]["reason"] == "champion_tail_regression"
            assert result3["manifest_body"]["revoked_wasm"] == []
            assert result3["weights"]["1"] > 0 and result3["weights"]["3"] == 0
            final = CycleTitheValidator(**config)
            assert final.hotkey_cooldowns[task][keys[3]] == 5
            assert any(a.wasm_sha256 == sha for a in final.history_advances)
            assert final._load_sealed_epoch(3)[0]["weights"] == result3["weights"]
            continue
        assert result3["weights"]["1"] == 0
        assert result3["weights"]["3"] == 0
        assert result3["advances"] == []
        assert result3["rejections"][0]["reason"] == "parity_mismatch"
        assert result3["manifest_body"]["revoked_wasm"] == [[task, sha]]
        assert result3["manifest_body"]["hotkey_cooldowns"][task][keys[3]] == 5
        assert sha in restarted.paid_binaries[task]

        final = CycleTitheValidator(**config)
        assert sha in final.paid_binaries[task]
        assert sha not in dict(final.champion_archive[task])
        assert all(a.wasm_sha256 != sha for a in final.history_advances)
        assert final.hotkey_cooldowns[task][keys[3]] == 5
        sealed = final._load_sealed_epoch(3)[0]
        assert sealed["manifest_body"]["revoked_wasm"] == [[task, sha]]
        assert sealed["weights"] == result3["weights"]


def test_revoked_champion_loses_credit_after_restart(tmp_path, monkeypatch):
    import hashlib
    import pytest
    from cycletithe.meter import MeterInfraError
    from cycletithe.scoring import derive_epoch_seed

    chain = CycleTitheChainClient(network="test", netuid=1, offline=True)
    task = "rle_delta_codec"
    cache = tmp_path / "cache"
    config = dict(chain=chain, db_path=tmp_path / "credits.db", cache_dir=cache)
    validator = CycleTitheValidator(**config)
    keys = {0: "burn", 1: "a", 2: "b"}
    spec = validator.tasks[task]
    # A concrete regression fixture: the compiled winner computes correctly
    # in the first batch but returns an empty output for one later input.
    def first_words(epoch):
        sig = fetch_drand_beacon(offline=True, epoch_hint=epoch)["signature"]
        return [int.from_bytes(x[:8], "little") for x in spec.generate_inputs(derive_epoch_seed(sig, task), 12)]
    marker = next(w for w in first_words(2) if w not in first_words(1))
    candidate = (spec.task_dir / "miners/honest_v1.rs").read_text().replace(
        "let mut pos = 8usize;", f"if cur as u64 == {marker}u64 {{ return; }} let mut pos = 8usize;"
    ).encode()
    for epoch in (1, 2):
        miner = CycleTitheMiner(uid=epoch, hotkey=keys[epoch], chain=chain,
                               strategy="copier" if epoch == 1 else "honest_v2", cache_dir=cache)
        commit, reveal = miner.prepare_and_commit(task, epoch=epoch, salt=f"s{epoch}", commit_block=epoch * 100,
                                                  copied_kernel=candidate if epoch == 1 else None)
        if epoch == 2:
            # Inject a host error on this champion only, after reference metering.
            # The message deliberately resembles a guest trap.
            real_load = validator.meter.load_and_validate
            real_instantiate = validator.meter.linker.instantiate
            failing = set()

            def remember_champion(wasm, *args, **kwargs):
                loaded = real_load(wasm, *args, **kwargs)
                if hashlib.sha256(wasm).hexdigest() == sha:
                    failing.add(id(loaded[0]))
                return loaded

            def host_error(store, mod):
                if id(mod) in failing:
                    raise RuntimeError("wasm_trap: memory or fuel unavailable on host")
                return real_instantiate(store, mod)

            with monkeypatch.context() as mp:
                mp.setattr(validator.meter, "load_and_validate", remember_champion)
                mp.setattr(validator.meter.linker, "instantiate", host_error)
                with pytest.raises(MeterInfraError, match="wasmtime_execution_failed"):
                    validator.run_epoch(
                        epoch=2, drand_beacon=fetch_drand_beacon(offline=True, epoch_hint=2),
                        active_uids=list(keys), active_hotkeys=keys, reveals={commit.commit_hash: reveal}, dry_run=True,
                    )
            assert validator._load_sealed_epoch(2) is None
            assert validator._load_sealed_epoch(1)[0]["weights"]["1"] > 0
            assert [a.wasm_sha256 for a in validator.history_advances] == [sha]
            assert CycleTitheValidator(**config).history_advances == validator.history_advances
        result = validator.run_epoch(
            epoch=epoch, drand_beacon=fetch_drand_beacon(offline=True, epoch_hint=epoch),
            active_uids=list(keys), active_hotkeys=keys, reveals={commit.commit_hash: reveal}, dry_run=True,
        )
        if epoch == 1:
            sha = result["advances"][0]["wasm_sha256"]
            assert result["weights"]["1"] > 0
    assert result["manifest_body"]["revoked_wasm"] == [[task, sha]]
    assert result["weights"]["1"] == 0 and result["weights"]["2"] > 0
    restarted = CycleTitheValidator(**config)
    assert sha in restarted.paid_binaries[task]
    assert [a.uid for a in restarted.history_advances] == [2]
    assert restarted.history_advances == validator.history_advances


def test_backdated_mirror_cannot_publish_even_with_recovery_flag(tmp_path):
    import json
    import pytest
    from cycletithe.subnet.window import publish_or_load_live_epoch_window

    (tmp_path / "sync_window.json").write_text(json.dumps({
        "network": "test", "netuid": 673, "epoch": 1, "announced_at_block": 90,
        "commit_start_block": 100, "commit_deadline_block": 110,
    }))
    for requested in (None, (100, 110)):
        for recovery in (False, True):
            with pytest.raises(RuntimeError, match="unverified_window_mirror"):
                publish_or_load_live_epoch_window(
                    tmp_path, network="test", netuid=673, target_ep=1, is_recovery=recovery,
                    sealed_window=None, journal_window=None, finalized_block=245, current_block=250,
                    isolated_worker_configured=True, requested_window=requested,
                )
    import sqlite3
    with sqlite3.connect(tmp_path / "scheduled_windows.db") as conn:
        assert conn.execute("SELECT count(*) FROM sqlite_master WHERE name='scheduled_windows'").fetchone() == (0,)

    import fcntl

    fresh = tmp_path / "fresh"
    fresh.mkdir()

    def _refresh():
        # Heights advanced by ten blocks while publication was waiting.
        # Check that the sample is taken only after both locks are held.
        with (fresh / "scheduled_windows.db.lock").open("a+") as probe:
            with pytest.raises(BlockingIOError):
                fcntl.flock(probe.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        conn2 = sqlite3.connect(fresh / "scheduled_windows.db", timeout=0)
        try:
            with pytest.raises(sqlite3.OperationalError, match="locked"):
                conn2.execute("BEGIN IMMEDIATE")
        finally:
            conn2.close()
        return (109, 110)

    with pytest.raises(ValueError, match="first_window_publication_requires_future_start"):
        publish_or_load_live_epoch_window(
            fresh, network="test", netuid=673, target_ep=1, is_recovery=False,
            sealed_window=None, journal_window=None, finalized_block=98, current_block=100,
            isolated_worker_configured=True, requested_window=(102, 122),
            refresh_heights=_refresh,
        )
    assert not (fresh / "sync_window.json").exists()
    assert not (fresh / "sync_window_test_n673_ep1.json").exists()

    published = publish_or_load_live_epoch_window(
        fresh, network="test", netuid=673, target_ep=1, is_recovery=False,
        sealed_window=None, journal_window=None, finalized_block=98, current_block=100,
        isolated_worker_configured=True, requested_window=None,
        refresh_heights=_refresh,
    )
    assert published["commit_start_block"] == 112
    assert published["announced_at_block"] == 110

    def _never():
        raise AssertionError("refresh_heights must not run")

    loaded = publish_or_load_live_epoch_window(
        fresh, network="test", netuid=673, target_ep=1, is_recovery=False,
        sealed_window=None, journal_window=None, finalized_block=98, current_block=100,
        isolated_worker_configured=True, requested_window=None,
        refresh_heights=_never,
    )
    assert loaded["commit_start_block"] == 112

    (fresh / "scheduled_windows.db").unlink()
    recovered = publish_or_load_live_epoch_window(
        fresh, network="test", netuid=673, target_ep=1, is_recovery=True,
        sealed_window=(112, published["commit_deadline_block"]), journal_window=None,
        finalized_block=200, current_block=202,
        isolated_worker_configured=True, requested_window=None,
        recovered_open_external=True,
        refresh_heights=_never,
    )
    assert recovered["commit_start_block"] == 112 and recovered["announced_at_block"] == 0


def test_legacy_unpaid_archive_recovers_without_invalid_revocation(tmp_path):
    import hashlib
    import sqlite3
    from cycletithe.sandbox import compile_kernel_to_wasm

    task = "rle_delta_codec"
    cache = tmp_path / "cache"
    chain = CycleTitheChainClient(network="test", netuid=673, offline=True)
    src, db = tmp_path / "schema.db", tmp_path / "legacy.db"
    base = CycleTitheValidator(chain=chain, db_path=src, cache_dir=cache)
    spec = base.tasks[task]
    wasm = compile_kernel_to_wasm(spec.task_dir, (spec.task_dir / "miners/adversary_wrong.rs").read_bytes(),
                                  cache_dir=cache, allow_host_fallback=True)
    sha = hashlib.sha256(wasm).hexdigest()
    # A copied database with the same schema, legacy receipts and no explicit paid row.
    with sqlite3.connect(src) as original, sqlite3.connect(db) as copy:
        original.backup(copy)
        copy.execute("UPDATE meta SET value='4' WHERE key='legacy_manifest_cutoff_epoch'")
        for epoch in range(1, 5):
            copy.execute("INSERT INTO epochs(epoch, receipt_json, submission_status) VALUES (?, '{}', 'submitted')", (epoch,))
        copy.execute("INSERT INTO champion_archive VALUES (?,?,?,?)", (task, sha, 4, wasm))
        assert not copy.execute("SELECT 1 FROM paid_binaries").fetchone()
    config = dict(chain=chain, db_path=db, cache_dir=cache)
    validator = CycleTitheValidator(**config)
    # Hydration normally promotes legacy archive hashes. Also cover an
    # explicitly uncredited archive before settlement.
    assert sha in validator.paid_binaries[task]
    validator.paid_binaries[task].remove(sha)
    result = validator.run_epoch(epoch=5, drand_beacon=fetch_drand_beacon(offline=True, epoch_hint=5),
                                 active_uids=[0], active_hotkeys={0: "burn"}, reveals={}, dry_run=True)
    assert result["manifest_body"]["revoked_wasm"] == []
    assert result["manifest_body"]["archive_hashes"][task] == []
    assert CycleTitheValidator(**config)._hydrated_parent_epoch == 5


def test_signed_failure_codes_from_real_wasm_and_scoring(tmp_path):
    import re
    from cycletithe.subnet.validator import _hash_manifest_body, _seal_receipt_fields

    task = "rle_delta_codec"
    chain = CycleTitheChainClient(network="test", netuid=673, offline=True)
    validator = CycleTitheValidator(chain=chain, db_path=tmp_path / "codes.db", cache_dir=tmp_path / "cache")
    keys = {0: "burn", 1: "first", 2: "duplicate", 3: "trap", 4: "absent"}
    reveals = {}
    for uid in (1, 2, 3, 4):
        miner = CycleTitheMiner(uid=uid, hotkey=keys[uid], chain=chain, strategy="copier", cache_dir=tmp_path / "cache")
        filename = "adversary_memory_bomb.rs" if uid == 3 else "honest_v1.rs"
        source = (validator.tasks[task].task_dir / "miners" / filename).read_bytes()
        c, r = miner.prepare_and_commit(task, epoch=1, salt=str(uid), commit_block=100 + uid, copied_kernel=source)
        if uid != 4:
            reveals[c.commit_hash] = r
    receipt = validator.run_epoch(epoch=1, drand_beacon=fetch_drand_beacon(offline=True, epoch_hint=1),
                                  active_uids=list(keys), active_hotkeys=keys, reveals=reveals, dry_run=True)
    fields = {k: receipt[k] for k in ("evaluations", "rejections", "w_burn")}
    codes = {r["uid"]: r["reason"] for r in fields["rejections"]}
    assert codes[2] == "below_frontier_or_tick" and codes[4] == "missing_reveal"
    assert codes[3] in {"wasm_trap", "memory_trap"}
    for row in fields["evaluations"]:
        assert row["reject_reason"] == codes.get(row["uid"], "")
    assert all(re.fullmatch("[a-z0-9_]+", code) for code in codes.values())
    assert _hash_manifest_body(fields) == receipt["manifest_body"]["receipt_fields_sha256"]
    for suffix in (": temporary directory A", ": other host B"):
        diagnostic = _seal_receipt_fields(
            [{"reject_reason": "wasm_trap" + suffix}],
            [{"reason": "cooldown_active"}, {"reason": "previously_paid_binary"},
             {"reason": "wasm_trap" + suffix}, {"reason": "tail_regression:-0.7"}], 1.0)
        assert diagnostic["evaluations"] == [{"reject_reason": "wasm_trap"}]
        assert [r["reason"] for r in diagnostic["rejections"]] == [
            "cooldown_active", "previously_paid_binary", "wasm_trap", "tail_regression"]


def test_guest_stack_limit_seals_on_both_peers_and_removes_later_failed_champion(tmp_path):
    from cycletithe.meter import GuestFailure
    from cycletithe.scoring import derive_epoch_seed

    task = "rle_delta_codec"
    chain = CycleTitheChainClient(network="test", netuid=673, offline=True)
    keys = {0: "burn", 1: "candidate", 2: "champion"}
    cfg = dict(chain=chain, cache_dir=tmp_path / "cache")
    peers = [CycleTitheValidator(**cfg, db_path=tmp_path / name) for name in ("a.db", "b.db")]
    spec = peers[0].tasks[task]
    beacons = [fetch_drand_beacon(offline=True, epoch_hint=e) for e in (1, 2)]
    batches = [spec.generate_inputs(derive_epoch_seed(b["signature"], task), 12) for b in beacons]
    heads = [{int.from_bytes(x[:8], "little") for x in batch} for batch in batches]
    marker = min(heads[1] - heads[0])
    # A finite non-tail-recursive calculation. The second version only runs
    # this calculation on a sample present in the second epoch.
    nested = """
#[inline(never)]
fn nested(n: u32) -> u32 {
    if n == 0 { return 1; }
    let prev = std::hint::black_box(nested(n - 1));
    (prev ^ n).rotate_left(1)
}
"""
    source = (spec.task_dir / "miners/honest_v1.rs").read_text()
    reveals = {}
    for uid, condition in ((1, "true"), (2, f"cur as u64 == {marker}u64")):
        kernel = nested + source.replace(
            "let mut pos = 8usize;",
            f"if {condition} {{ out.push(nested(65536) as u8); }} let mut pos = 8usize;",
        )
        miner = CycleTitheMiner(uid=uid, hotkey=keys[uid], chain=chain, strategy="copier", cache_dir=cfg["cache_dir"])
        commit, reveal = miner.prepare_and_commit(task, epoch=1, salt=str(uid), commit_block=100 + uid,
                                                  copied_kernel=kernel.encode())
        reveals[commit.commit_hash] = reveal

    def run(peer, epoch):
        return peer.run_epoch(epoch=epoch, drand_beacon=beacons[epoch-1], active_uids=list(keys),
                              active_hotkeys=keys, reveals=reveals if epoch == 1 else {}, dry_run=True)

    first = [run(peer, 1) for peer in peers]
    assert first[0]["epoch_manifest_digest"] == first[1]["epoch_manifest_digest"]
    for peer, receipt in zip(peers, first):
        assert peer._load_sealed_epoch(1) is not None
        assert {r["uid"]: r["reason"] for r in receipt["rejections"]} == {1: "wasm_stack_overflow"}
        assert peer.hotkey_cooldowns[task][keys[1]] == 3
        assert receipt["weights"]["2"] > 0
        sha = receipt["advances"][0]["wasm_sha256"]
        wasm = dict(peer.champion_archive[task])[sha]
        err = peer.meter.evaluate_candidate(peer.ref_wasm[task], wasm, batches[1], contract=spec.contract)[-1]
        assert isinstance(err, GuestFailure) and err == "wasm_stack_overflow"

    second = [run(peer, 2) for peer in peers]
    assert second[0]["epoch_manifest_digest"] == second[1]["epoch_manifest_digest"]
    for peer, receipt in zip(peers, second):
        assert receipt["weights"]["2"] == 0
        assert receipt["manifest_body"]["revoked_wasm"] == [[task, sha]]
        restarted = CycleTitheValidator(**cfg, db_path=peer.db_path)
        assert restarted._load_sealed_epoch(2)[0]["weights"] == receipt["weights"]
        assert restarted.history_advances == peer.history_advances == []
        assert sha not in dict(restarted.champion_archive[task])
        assert sha in restarted.paid_binaries[task]


def test_submitted_history_epoch6_pair_read_only(tmp_path, monkeypatch):
    import hashlib
    import json
    import sqlite3

    import pytest
    from cycletithe.subnet import history as history_mod
    from cycletithe.subnet.validator import _hash_manifest_body
    from scripts import run_live_testnet_round as runner
    from scripts import sync_scheduled_epoch as sync

    body5 = {"epoch": 5, "commit_start_block": 100, "deadline_block": 110, "execution_mode": "live", "netuid": 673}
    body6 = {"epoch": 6, "commit_start_block": 120, "deadline_block": 130, "execution_mode": "live", "netuid": 673}

    def make_rec(body, hotkey):
        return json.dumps({
            "manifest_body": body, "epoch_manifest_digest": _hash_manifest_body(body),
            "commit_start_block": body["commit_start_block"], "deadline_block": body["deadline_block"],
            "validator_hotkey": hotkey, "submit_result": {"success": True},
        }, sort_keys=True)

    r5_o, r5_v = make_rec(body5, "owner"), make_rec(body5, "peer")
    r6_o, r6_v = make_rec(body6, "owner"), make_rec(body6, "peer")
    monkeypatch.setattr(history_mod, "_SUBMITTED_V1_RECEIPT_HASHES", frozenset(hashlib.sha256(r.encode()).hexdigest() for r in (r5_o, r5_v)))
    monkeypatch.setattr(history_mod, "_SUBMITTED_V1_EPOCH6_RECEIPT_HASHES", frozenset(hashlib.sha256(r.encode()).hexdigest() for r in (r6_o, r6_v)))

    def make_db(name, hotkey, rows):
        p = tmp_path / name
        with sqlite3.connect(p) as conn:
            conn.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)")
            conn.execute("CREATE TABLE epochs (epoch INTEGER PRIMARY KEY, submission_status TEXT, receipt_json TEXT, deadline_block INTEGER)")
            conn.executemany("INSERT INTO meta VALUES (?, ?)", [
                ("network", "test"), ("netuid", "673"), ("execution_mode", "live"),
                ("validator_hotkey", hotkey), ("legacy_manifest_cutoff_epoch", "0"),
            ])
            conn.executemany("INSERT INTO epochs VALUES (?, ?, ?, ?)", rows)
        return p

    owner = make_db("val_owner_live.db", "owner", [(5, "submitted", r5_o, 110), (6, "submitted", r6_o, 130)])
    peer = make_db("val_val1_live.db", "peer", [(5, "submitted", r5_v, 110), (6, "submitted", r6_v, 130)])
    assert sync._reconcile_target_epoch(owner, peer) == (7, False, None)
    assert runner.reconcile_runner_window_evidence(
        tmp_path, 7, expected_network="test", expected_netuid=673,
        expected_hotkeys={"val_owner_live.db": "owner", "val_val1_live.db": "peer"},
    ) == (False, None, None)
    # Single-peer Epoch 6 pinned receipt without matching peer fails closed
    bad_peer = make_db("bad_peer.db", "peer", [(5, "submitted", r5_v, 110)])
    with pytest.raises(RuntimeError, match="submitted_v1_history_peer_mismatch"):
        sync._reconcile_target_epoch(owner, bad_peer)
    # Epoch 6 pinned history cannot be reopened as a runner recovery target or scheduler target
    with pytest.raises(RuntimeError, match="corrupt_surviving_seal_manifest"):
        runner.reconcile_runner_window_evidence(
            tmp_path, 6, expected_network="test", expected_netuid=673,
            expected_hotkeys={"val_owner_live.db": "owner", "val_val1_live.db": "peer"},
        )
    o_eps = sync._load_db_epochs(owner, expected_network="test", expected_netuid=673, expected_execution_mode="live", expected_validator_hotkey="owner", require_populated_identity=True)
    v_eps = sync._load_db_epochs(peer, expected_network="test", expected_netuid=673, expected_execution_mode="live", expected_validator_hotkey="peer", require_populated_identity=True)
    assert history_mod._verified_submitted_v1_epochs(o_eps, v_eps) == {5, 6}
    # When only Epoch 5 is pinned, target 6 is NOT matched as a read-only history target
    o5_only = {5: o_eps[5]}
    v5_only = {5: v_eps[5]}
    assert history_mod._verified_submitted_v1_epochs(o5_only, v5_only) == {5}
