import math

from cycletithe.scoring import (
    MinerEvalResult,
    compute_cost,
    compute_log_gain,
    derive_epoch_seed,
    make_commit_hash,
    score_epoch_deltas,
    simulate_sn83_naive_weights,
    update_ledger_and_weights,
    verify_commit_hash,
)


def _eval(uid: int, gain_ratio: float, block: int, artifact_hash: str = "art1", parity: bool = True) -> MinerEvalResult:
    ref_c = [1000, 2000, 3000, 4000]
    cand_c = [max(1, int(round(c / gain_ratio))) for c in ref_c]
    return MinerEvalResult(
        uid=uid,
        hotkey=f"hk_{uid}",
        task_id="int8_quant_dot",
        epoch=1,
        commit_block=block,
        commit_hash=f"ch_{uid}_{block:04d}",
        artifact_hash=artifact_hash,
        wasm_hash=f"wh_{artifact_hash}",
        parity_ok=parity,
        ref_costs=ref_c,
        cand_costs=cand_c,
        ref_fuels=ref_c,
        cand_fuels=cand_c,
    )


def test_score_epoch_deltas_rejection_codes_and_cooldowns() -> None:
    slow = _eval(1, 0.5, 10, artifact_hash="slow")
    champ = _eval(2, 2.0, 11, artifact_hash="champ")
    champ.champion_costs = [100, 200, 300, 400]
    dup = _eval(3, 4.0, 12, artifact_hash="dup")
    paid = {slow.wasm_hash, champ.wasm_hash, dup.wasm_hash}
    hotkey_cooldowns: dict[str, int] = {}
    frontier, advances, rejected, cd = score_epoch_deltas(
        1.0,
        [slow, champ, dup],
        epoch=1,
        task_id="int8_quant_dot",
        cooldown_epochs=2,
        hotkey_cooldowns=hotkey_cooldowns,
        paid_binaries=paid,
    )
    assert advances == []
    assert frontier == 1.0
    assert cd == {1: 2, 2: 2}
    assert hotkey_cooldowns == {"hk_1": 3, "hk_2": 3}
    reasons = {r["uid"]: r["reason"] for r in rejected}
    assert reasons[1].startswith("tail_regression")
    assert reasons[2].startswith("champion_tail_regression")
    assert reasons[3] == "previously_paid_binary"


def test_paid_binary_exclusion_after_intra_epoch_champion_gate() -> None:
    def _mk(uid: int, block: int, cand: list[int], artifact_hash: str) -> MinerEvalResult:
        return MinerEvalResult(
            uid=uid,
            hotkey=f"hk_{uid}",
            task_id="int8_quant_dot",
            epoch=1,
            commit_block=block,
            commit_hash=f"ch_{uid}_{block:04d}",
            artifact_hash=artifact_hash,
            wasm_hash=f"wh_{artifact_hash}",
            parity_ok=True,
            ref_costs=[100, 100],
            cand_costs=cand,
            ref_fuels=[100, 100],
            cand_fuels=cand,
            champion_costs=[80, 80],
        )

    def _run(paid: set[str]) -> tuple[float, list, list, dict, dict]:
        earlier = _mk(2, 20, [50, 50], "earlier")
        later = _mk(3, 30, [60, 30], "later")
        passing_paid = _mk(4, 40, [25, 25], "passing_paid")
        hotkey_cooldowns: dict[str, int] = {}
        frontier, advances, rejected, cd = score_epoch_deltas(
            math.log(100 / 80),
            [earlier, later, passing_paid],
            epoch=1,
            task_id="int8_quant_dot",
            cooldown_epochs=2,
            hotkey_cooldowns=hotkey_cooldowns,
            paid_binaries=paid,
        )
        return frontier, advances, rejected, cd, hotkey_cooldowns

    paid_without = {"wh_passing_paid"}
    paid_with = {"wh_passing_paid", "wh_later"}
    snapshot_without = set(paid_without)
    snapshot_with = set(paid_with)
    f_a, adv_a, rej_a, cd_a, hk_a = _run(paid_without)
    f_b, adv_b, rej_b, cd_b, hk_b = _run(paid_with)

    assert paid_without == snapshot_without
    assert paid_with == snapshot_with
    assert f_a == f_b
    assert cd_a == cd_b
    assert hk_a == hk_b
    assert [a.uid for a in adv_a] == [2]
    assert [a.uid for a in adv_b] == [2]
    reasons_a = {r["uid"]: r["reason"] for r in rej_a}
    reasons_b = {r["uid"]: r["reason"] for r in rej_b}
    assert reasons_a[3] == reasons_b[3]
    assert reasons_a[3].startswith("intra_epoch_champion_tail_regression")
    assert cd_a[3] == cd_b[3] == 2
    assert hk_a["hk_3"] == hk_b["hk_3"] == 3
    assert reasons_a[4] == reasons_b[4] == "previously_paid_binary"
    assert 4 not in cd_a and 4 not in cd_b
    assert "hk_4" not in hk_a and "hk_4" not in hk_b


def test_commitment_binding_and_seed() -> None:
    patch = b"pub fn solve() {}"
    salt = b"secret_salt"
    ch = make_commit_hash(patch, "5MinerA", salt)
    assert verify_commit_hash(ch, patch, "5MinerA", salt)
    assert not verify_commit_hash(ch, patch, "5MinerB", salt)
    assert not verify_commit_hash(ch, patch + b" ", "5MinerA", salt)

    s1 = derive_epoch_seed("deadbeef" * 8, "int8_quant_dot")
    s2 = derive_epoch_seed("deadbeef" * 8, "json_ndjson_scan")
    assert len(s1) == 32 and s1 != s2


def test_sybil_invariance_1_vs_50_uids() -> None:
    honest_only = [_eval(uid=1, gain_ratio=2.0, block=100, artifact_hash="h_best")]
    _, adv_1, _, _ = score_epoch_deltas(0.0, honest_only, epoch=1, task_id="int8_quant_dot")
    _, w_1, burn_1 = update_ledger_and_weights(
        adv_1, {"int8_quant_dot": 1.0}, active_uids=[0, 1], current_epoch=1, s_target=0.25
    )
    single_reward = 1.0 - w_1[0]

    sybil_coalition = [_eval(uid=1, gain_ratio=2.0, block=100, artifact_hash="h_best")]
    for i in range(2, 51):
        sybil_coalition.append(_eval(uid=i, gain_ratio=2.0, block=100 + i, artifact_hash=f"clone_{i}"))
    _, adv_50, rej_50, _ = score_epoch_deltas(0.0, sybil_coalition, epoch=1, task_id="int8_quant_dot")
    assert len(adv_50) == 1
    assert adv_50[0].uid == 1
    assert len(rej_50) == 49

    _, w_50, burn_50 = update_ledger_and_weights(
        adv_50, {"int8_quant_dot": 1.0}, active_uids=[0] + list(range(1, 51)), current_epoch=1, s_target=0.25
    )
    coalition_reward = sum(w_50[u] for u in range(1, 51))
    assert math.isclose(single_reward, coalition_reward, abs_tol=1e-12)
    assert math.isclose(burn_1, burn_50, abs_tol=1e-12)


def test_sybil_micro_splits_cannot_beat_single_submission() -> None:
    # Splitting an advance across multiple intermediate stepping stones yields identical delta sum
    split_evals = [
        _eval(uid=1, gain_ratio=1.20, block=10, artifact_hash="s1"),
        _eval(uid=2, gain_ratio=1.50, block=11, artifact_hash="s2"),
        _eval(uid=3, gain_ratio=2.00, block=12, artifact_hash="s3"),
    ]
    new_f_split, adv_split, _, _ = score_epoch_deltas(0.0, split_evals, epoch=1, task_id="int8_quant_dot")
    total_split_delta = sum(a.delta for a in adv_split)

    single_eval = [_eval(uid=1, gain_ratio=2.00, block=12, artifact_hash="s3")]
    new_f_single, adv_single, _, _ = score_epoch_deltas(0.0, single_eval, epoch=1, task_id="int8_quant_dot")
    total_single_delta = sum(a.delta for a in adv_single)

    assert math.isclose(new_f_split, new_f_single, rel_tol=1e-9, abs_tol=1e-9)
    assert math.isclose(total_split_delta, total_single_delta, rel_tol=1e-9, abs_tol=1e-9)


def test_tie_goes_to_earliest_commit_and_stagnation_burns() -> None:
    evals = [
        _eval(uid=2, gain_ratio=1.80, block=55, artifact_hash="copy"),
        _eval(uid=1, gain_ratio=1.80, block=42, artifact_hash="orig"),
    ]
    _, adv, _, _ = score_epoch_deltas(0.0, evals, epoch=1, task_id="int8_quant_dot")
    assert len(adv) == 1
    assert adv[0].uid == 1

    # No valid advances -> burn valve takes 100%
    _, w_empty, burn_empty = update_ledger_and_weights([], {"int8_quant_dot": 1.0}, [0, 1, 2], current_epoch=5)
    assert burn_empty == 1.0
    assert w_empty[0] == 1.0 and w_empty[1] == 0.0 and w_empty[2] == 0.0


def test_tail_regression_and_parity_fail_trigger_cooldown() -> None:
    bad_parity = _eval(uid=1, gain_ratio=3.0, block=10, parity=False)
    bad_tail = MinerEvalResult(
        uid=2,
        hotkey="hk_2",
        task_id="int8_quant_dot",
        epoch=1,
        commit_block=11,
        commit_hash="ch2",
        artifact_hash="ah2",
        wasm_hash="wh2",
        parity_ok=True,
        ref_costs=[1000, 1000],
        cand_costs=[200, 1500],  # -0.405 regression on input 2
        ref_fuels=[1000, 1000],
        cand_fuels=[200, 1500],
    )
    _, adv, rej, cds = score_epoch_deltas(0.0, [bad_parity, bad_tail], epoch=1, task_id="int8_quant_dot")
    assert adv == []
    assert len(rej) == 2
    assert cds[1] == 2 and cds[2] == 2


def test_sn83_counterfactual_contrast() -> None:
    # In SN83 naive scoring, 1 honest miner + 19 slightly tweaked Sybils -> Sybils steal majority of emissions
    evals = [_eval(uid=1, gain_ratio=2.0, block=10, artifact_hash="honest")]
    for u in range(2, 21):
        evals.append(_eval(uid=u, gain_ratio=1.99, block=20 + u, artifact_hash=f"tweak_{u}"))
    for e in evals:
        _, mg, _, _ = compute_log_gain(e.ref_costs, e.cand_costs)
        e.mean_log_gain = mg

    sn83_w = simulate_sn83_naive_weights(evals, active_uids=list(range(0, 21)), gamma=32)
    sybil_share_sn83 = sum(sn83_w[u] for u in range(2, 21))
    assert sybil_share_sn83 > 0.85

    _, adv, _, _ = score_epoch_deltas(0.0, evals, epoch=1, task_id="int8_quant_dot")
    _, ct_w, _ = update_ledger_and_weights(adv, {"int8_quant_dot": 1.0}, list(range(0, 21)), current_epoch=1, s_target=0.2)
    assert sum(ct_w[u] for u in range(2, 21)) == 0.0
    assert ct_w[1] > 0.99


def test_champion_tail_gate_rejects_regression_against_incumbent() -> None:
    # Beats naive ref on every sample (ref=1000 vs cand=300/600),
    # yet regresses heavily against the 5x champion (champ=200 vs cand=600 -> ln(200/600)=-1.098 < -0.02)
    cand = MinerEvalResult(
        uid=9,
        hotkey="hk_9",
        task_id="int8_quant_dot",
        epoch=2,
        commit_block=200,
        commit_hash="ch_champ_reg",
        artifact_hash="ah_champ_reg",
        wasm_hash="wh_champ_reg",
        parity_ok=True,
        ref_costs=[1000, 1000, 1000, 1000],
        cand_costs=[150, 150, 600, 600],
        ref_fuels=[1000, 1000, 1000, 1000],
        cand_fuels=[150, 150, 600, 600],
        champion_costs=[200, 200, 200, 200],
    )
    new_f, adv, rej, cds = score_epoch_deltas(1.6094, [cand], epoch=2, task_id="int8_quant_dot", delta_floor=0.02)
    assert adv == []
    assert len(rej) == 1
    assert rej[0]["reason"].startswith("champion_tail_regression")
    assert cds[9] == 2


def test_hotkey_bound_ledger_isolates_uid_reassignment() -> None:
    honest = [_eval(uid=1, gain_ratio=2.0, block=10)]
    _, adv, _, _ = score_epoch_deltas(0.0, honest, epoch=1, task_id="int8_quant_dot")

    # Later epoch: UID 1 was deregistered and taken by hk_attacker; hk_1 is gone
    _, w_reassigned, burn = update_ledger_and_weights(
        adv,
        {"int8_quant_dot": 1.0},
        active_uids=[0, 1, 2],
        current_epoch=2,
        s_target=0.5,
        active_hotkeys={1: "hk_attacker", 2: "hk_other"},
    )
    assert w_reassigned[1] == 0.0
    assert burn == 1.0


def test_canonicalize_kernel_preserves_string_literals_and_strips_nested_comments() -> None:
    from cycletithe.scoring import canonicalize_kernel

    src_a = b'pub fn f() -> &\'static str { /* outer /* nested */ comment */ let s = "http://keep/*this*/"; // line\n s }'
    src_b = b'pub fn f() -> &\'static str { let s = "http://keep/*this*/"; s }'
    src_c = b'pub fn f() -> &\'static str { let s = "http://different"; s }'
    assert canonicalize_kernel(src_a) == canonicalize_kernel(src_b)
    assert b"http://keep/*this*/" in canonicalize_kernel(src_a)
    assert canonicalize_kernel(src_a) != canonicalize_kernel(src_c)


def test_intra_epoch_champion_ratchet_blocks_tail_regression_against_earlier_advancer() -> None:
    # UID 1 advances first with uniform 4x speedup ([250, 250, 250, 250]).
    # UID 2 commits later with higher mean speedup ([50, 50, 50, 400]) beating ref on every sample
    # (1000->400 is +0.916), yet regresses heavily against UID 1 on sample 4 (250->400 is -0.470 < -0.02).
    first = MinerEvalResult(
        uid=1,
        hotkey="hk_1",
        task_id="int8_quant_dot",
        epoch=1,
        commit_block=100,
        commit_hash="ch_first",
        artifact_hash="ah_first",
        wasm_hash="wh_first",
        parity_ok=True,
        ref_costs=[1000, 1000, 1000, 1000],
        cand_costs=[250, 250, 250, 250],
        ref_fuels=[1000, 1000, 1000, 1000],
        cand_fuels=[250, 250, 250, 250],
    )
    second_reg = MinerEvalResult(
        uid=2,
        hotkey="hk_2",
        task_id="int8_quant_dot",
        epoch=1,
        commit_block=101,
        commit_hash="ch_second",
        artifact_hash="ah_second",
        wasm_hash="wh_second",
        parity_ok=True,
        ref_costs=[1000, 1000, 1000, 1000],
        cand_costs=[50, 50, 50, 400],
        ref_fuels=[1000, 1000, 1000, 1000],
        cand_fuels=[50, 50, 50, 400],
    )
    new_f, advs, rejs, cds = score_epoch_deltas(
        0.0, [first, second_reg], epoch=1, task_id="int8_quant_dot", delta_floor=0.02
    )
    assert len(advs) == 1 and advs[0].uid == 1
    assert any(r["uid"] == 2 and r["reason"].startswith("intra_epoch_champion_tail_regression") for r in rejs)
    assert cds[2] == 2
    assert math.isclose(new_f, math.log(4.0), rel_tol=1e-6)


def test_decimal_consensus_arithmetic_golden_vectors_and_order_invariance() -> None:
    """Pin exact 28-digit IEEE-754 decimal scoring & manifest-digest vectors under hostile ambient
    decimal contexts (prec=3 + Inexact/Rounded/InvalidOperation traps) AND verify binary64 wire
    parity against pinned bittensor.intents.weights.normalize on the 0.6/0.1/0.3 boundary.
    """
    import decimal
    import pytest
    from cycletithe.scoring import canonical_simplex_weights, encode_u16_weights, verify_u16_wire_parity
    from cycletithe.subnet.validator import _hash_manifest_body

    ref_costs = [100003, 200007, 300011, 400013, 500017, 600019, 700021, 800023, 900029, 1000033, 1100039, 1200041]
    cand_costs = [61231, 119873, 179123, 241007, 298765, 360111, 419999, 480001, 539887, 600123, 659987, 720013]

    # Run inside a deliberately hostile ambient decimal context (low precision + strict traps)
    with decimal.localcontext() as hostile:
        hostile.prec = 3
        hostile.traps[decimal.Inexact] = True
        hostile.traps[decimal.Rounded] = True
        hostile.traps[decimal.InvalidOperation] = True

        ok, mean_g, min_g, reason = compute_log_gain(ref_costs, cand_costs, delta_floor=0.02)
        assert ok is True and reason == "ok"
        assert mean_g == 0.50963091319
        assert min_g == 0.490546588318

        ev1 = MinerEvalResult(
            uid=1, hotkey="hk_1", task_id="int8_quant_dot", epoch=1, commit_block=100,
            commit_hash="a" * 64, artifact_hash="b" * 64, wasm_hash="c" * 64,
            parity_ok=True, ref_costs=ref_costs, cand_costs=cand_costs, ref_fuels=ref_costs, cand_fuels=cand_costs,
        )
        ev2 = MinerEvalResult(
            uid=3, hotkey="hk_3", task_id="int8_quant_dot", epoch=1, commit_block=101,
            commit_hash="d" * 64, artifact_hash="e" * 64, wasm_hash="f" * 64,
            parity_ok=True, ref_costs=ref_costs, cand_costs=[c // 2 for c in cand_costs],
            ref_fuels=ref_costs, cand_fuels=[c // 2 for c in cand_costs],
        )
        new_f, advs, rejs, _ = score_epoch_deltas(0.0, [ev1, ev2], epoch=1, task_id="int8_quant_dot", task_bounty_weight=0.25)
        assert rejs == [] and len(advs) == 2
        assert new_f == 1.202782378493
        assert advs[0].delta == 0.50963091319
        assert advs[1].delta == 0.693151465303

        # Exact decimal ledger accumulation MUST be bit-identical regardless of history_advances list order
        sc_fwd, w_fwd, burn_fwd = update_ledger_and_weights(
            advs, {"int8_quant_dot": 0.25}, active_uids=[0, 1, 3], current_epoch=3, decay=0.97, s_target=2.0
        )
        sc_rev, w_rev, burn_rev = update_ledger_and_weights(
            list(reversed(advs)), {"int8_quant_dot": 0.25}, active_uids=[0, 1, 3], current_epoch=3, decay=0.97, s_target=2.0
        )
        assert sc_fwd == sc_rev and w_fwd == w_rev and burn_fwd == burn_rev
        canon = canonical_simplex_weights(w_fwd, [0, 1, 3], scale=1_000_000)
        u16_uids, u16_vals = encode_u16_weights(canon, [0, 1, 3])
        assert canon == {0: 0.858538, 1: 0.059939, 3: 0.081523}
        assert u16_uids == [0, 1, 3] and u16_vals == [65535, 4575, 6223]

    # Exact boundary parity with bittensor.intents.weights.normalize on 0.6, 0.1, 0.3 (10923, NOT decimal 10922!)
    boundary_w = {0: 0.6, 1: 0.1, 3: 0.3}
    b_uids, b_vals = verify_u16_wire_parity(boundary_w, [0, 1, 3], require_sealed=False, require_sdk_check=True)
    assert (b_uids, b_vals) == ([0, 1, 3], [65535, 10923, 32768])
    with pytest.raises(ValueError, match="wire_u16_sealed_missing_or_empty"):
        verify_u16_wire_parity(boundary_w, [0, 1, 3], None, require_sealed=True, require_sdk_check=True)
    with pytest.raises(ValueError, match="empty_or_zero_weight_vector"):
        verify_u16_wire_parity({0: 0.0, 1: 0.0}, [0, 1], require_sealed=False, require_sdk_check=True)
    with pytest.raises(ValueError, match="wire_u16_parity_mismatch"):
        verify_u16_wire_parity(boundary_w, [0, 1, 3], {"uids": [0, 1, 3], "values": [65535, 10922, 32768]}, require_sdk_check=True)

    # Cross-runtime canonical manifest digest golden vector (identical across Python 3.11/3.12/3.13 & x86_64/arm64)
    body = {
        "netuid": 673, "execution_mode": "live", "epoch": 1, "parent_epoch": 0, "parent_manifest_digest": "",
        "advances": [{"epoch": a.epoch, "task_id": a.task_id, "uid": a.uid, "delta": a.delta, "prev_frontier": a.prev_frontier, "new_frontier": a.new_frontier, "bounty_weight": a.bounty_weight} for a in advs],
        "weights": {str(u): canon[u] for u in [0, 1, 3]},
        "u16_weights": {"uids": u16_uids, "values": u16_vals},
    }
    assert _hash_manifest_body(body) == "b29b7c4ec43b81db1ded6f7c74014091d0ac253335fd0b89faee1de6fe0da507"
