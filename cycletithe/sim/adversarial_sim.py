"""Deterministic 10-epoch adversarial simulation using real compiled WASM kernels."""

from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
from typing import Any

from cycletithe.meter import DeterministicWasmMeter
from cycletithe.sandbox import compile_kernel_to_wasm
from cycletithe.scoring import (
    FrontierAdvance,
    MinerEvalResult,
    compute_log_gain,
    compute_validator_digest,
    derive_epoch_seed,
    fingerprint_artifact,
    make_commit_hash,
    score_epoch_deltas,
    simulate_sn83_naive_weights,
    update_ledger_and_weights,
)
from cycletithe.tasks import TASKS_ROOT, load_tasks

ROOT = Path(__file__).resolve().parent.parent.parent
OUT_PATH = ROOT / "web" / "data" / "epoch_receipts.json"

MINER_ROLES = {
    0: "burn_uid_0",
    1: "honest_frontier_v1",
    2: "honest_frontier_v2",
    3: "post_reveal_copier",
    4: "public_seed_overfitter",
    5: "wrong_parity_cheater",
    6: "memory_bomb_attacker",
    **{u: f"sybil_clone_{u - 9:02d}" for u in range(10, 30)},
}


def _det_sig(epoch: int) -> str:
    h = hashlib.sha256(f"cycletithe-sim-drand-epoch-{epoch}".encode("utf-8")).hexdigest()
    return (h * 2)[:96]


def run_simulation(
    out_path: Path | None = OUT_PATH,
    cache_dir: Path | None = None,
    s_target: float = 2.0,
    decay: float = 0.97,
    tick_eps: float = 0.005,
    delta_floor: float = 0.02,
    cooldown_epochs: int = 2,
) -> dict[str, Any]:
    """Run deterministic 10-epoch WASM + scoring simulation and export receipts JSON."""
    tasks = load_tasks(TASKS_ROOT)
    meter = DeterministicWasmMeter()
    use_cache = cache_dir if cache_dir is not None else (ROOT / ".cache_wasm")

    compiled_refs: dict[str, bytes] = {}
    compiled_variants: dict[str, dict[str, bytes]] = {}
    raw_sources: dict[str, dict[str, bytes]] = {}
    wasm_hashes: dict[str, dict[str, str]] = {}
    artifact_hashes: dict[str, dict[str, str]] = {}

    for tid, tspec in tasks.items():
        ref_b = tspec.reference_kernel_bytes()
        compiled_refs[tid] = compile_kernel_to_wasm(tspec.task_dir, ref_b, cache_dir=use_cache)
        compiled_variants[tid] = {}
        raw_sources[tid] = {}
        wasm_hashes[tid] = {}
        artifact_hashes[tid] = {}
        for v in (
            "honest_v1",
            "honest_v2",
            "adversary_wrong",
            "adversary_overfit",
            "adversary_memory_bomb",
        ):
            kb = tspec.miner_kernel_bytes(v)
            raw_sources[tid][v] = kb
            cw = compile_kernel_to_wasm(tspec.task_dir, kb, cache_dir=use_cache)
            compiled_variants[tid][v] = cw
            wasm_hashes[tid][v] = hashlib.sha256(cw).hexdigest()
            artifact_hashes[tid][v] = fingerprint_artifact(kb)

    active_uids = sorted(MINER_ROLES.keys())
    sybil_and_copier_uids = {3, *range(10, 30)}
    task_weights = {tid: tspec.bounty_weight for tid, tspec in tasks.items()}

    prior_frontiers: dict[str, float] = {tid: 0.0 for tid in tasks}
    champion_wasm: dict[str, bytes] = dict(compiled_refs)
    eval_wasm_lookup: dict[tuple[str, int], bytes] = {}
    champ_cc_by_task: dict[str, list[int] | None] = {tid: None for tid in tasks}
    cooldowns: dict[str, dict[int, int]] = {tid: {} for tid in tasks}
    history_advances: list[FrontierAdvance] = []
    epoch_records: list[dict[str, Any]] = []

    epoch_wasm_cache: dict[tuple[int, str, str], tuple] = {}

    def make_eval(
        uid: int,
        task_id: str,
        variant: str,
        epoch: int,
        block: int,
        inputs: list[bytes],
        champion_costs: list[int] | None = None,
    ) -> MinerEvalResult:
        hotkey = f"sim-hk-{uid:02d}"
        salt = f"ep{epoch}-u{uid}".encode("utf-8")
        # Real comment-obfuscated source variants per Sybil clone (different raw SHA-256)
        raw_src = (
            raw_sources[task_id][variant] + f"\n// sybil_clone_variant_{uid}\n".encode("utf-8")
            if uid >= 10
            else raw_sources[task_id][variant]
        )
        chash = make_commit_hash(raw_src, hotkey, salt)
        # In the synthetic SN83 comparator, naive per-UID raw-source deduplication fails on
        # comment-obfuscated clones while CycleTithe still awards strictly 0.0 marginal delta.
        ahash = hashlib.blake2b(raw_src, digest_size=32).hexdigest() if uid >= 10 else artifact_hashes[task_id][variant]
        ckey = (epoch, task_id, variant)
        if ckey not in epoch_wasm_cache:
            epoch_wasm_cache[ckey] = meter.evaluate_candidate(
                compiled_refs[task_id],
                compiled_variants[task_id][variant],
                inputs,
                contract=tasks[task_id].contract,
            )
        ok, rc, cc, rf, cf, peak_p, grows, err = epoch_wasm_cache[ckey]
        mean_g = 0.0
        min_g = 0.0
        no_reg = False
        if ok and err is None:
            no_reg, mean_g, min_g, _ = compute_log_gain(rc, cc, delta_floor=delta_floor)
        return MinerEvalResult(
            uid=uid,
            hotkey=hotkey,
            task_id=task_id,
            epoch=epoch,
            commit_block=block,
            commit_hash=chash,
            artifact_hash=ahash,
            wasm_hash=wasm_hashes[task_id][variant],
            parity_ok=bool(ok and err is None),
            ref_costs=list(rc),
            cand_costs=list(cc),
            ref_fuels=list(rf),
            cand_fuels=list(cf),
            peak_pages=peak_p,
            grow_calls=grows,
            error=err,
            mean_log_gain=mean_g,
            min_log_gain=min_g,
            no_regression_ok=no_reg,
            champion_costs=champion_costs,
        )

    for epoch in range(1, 11):
        sig = _det_sig(epoch)
        evals_by_task: dict[str, list[MinerEvalResult]] = {tid: [] for tid in tasks}
        cost_matrix: dict[str, Any] = {}

        # Decrement active per-task cooldowns at epoch rollover
        for tid in tasks:
            cooldowns[tid] = {u: c - 1 for u, c in cooldowns[tid].items() if c > 1}

        for tid in sorted(tasks):
            seed = derive_epoch_seed(sig, tid)
            inputs = tasks[tid].generate_inputs(seed, 12)
            base_block = epoch * 100

            submissions: list[tuple[int, str, int]] = []
            if epoch == 1:
                submissions.append((1, "honest_v1", base_block + 1))
                submissions.append((3, "honest_v1", base_block + 5))
                submissions.append((5, "adversary_wrong", base_block + 2))
                submissions.append((6, "adversary_memory_bomb", base_block + 3))
                for su in range(10, 30):
                    submissions.append((su, "honest_v1", base_block + 10 + (su - 10)))
            elif epoch == 2:
                submissions.append((4, "adversary_overfit", base_block + 1))
                submissions.append((5, "adversary_wrong", base_block + 2))
                submissions.append((6, "adversary_memory_bomb", base_block + 3))
                submissions.append((3, "honest_v1", base_block + 4))
                for su in range(10, 30):
                    submissions.append((su, "honest_v1", base_block + 10 + (su - 10)))
            elif epoch == 3:
                submissions.append((2, "honest_v2", base_block + 1))
                submissions.append((3, "honest_v2", base_block + 4))
                submissions.append((4, "adversary_overfit", base_block + 2))
                for su in range(10, 30):
                    submissions.append((su, "honest_v2", base_block + 10 + (su - 10)))
            elif epoch == 4:
                submissions.append((3, "honest_v2", base_block + 2))
                submissions.append((4, "adversary_overfit", base_block + 3))
                submissions.append((5, "adversary_wrong", base_block + 4))
                for su in range(10, 30):
                    submissions.append((su, "honest_v2", base_block + 10 + (su - 10)))
            elif epoch == 5:
                submissions.append((3, "honest_v2", base_block + 2))
                submissions.append((6, "adversary_memory_bomb", base_block + 3))
                for su in range(10, 30):
                    submissions.append((su, "honest_v2", base_block + 10 + (su - 10)))
            else:
                # Epochs 6..10: stagnation (no new advance beats honest_v2)
                submissions.append((3, "honest_v2", base_block + 2))
                for su in range(10, 30):
                    submissions.append((su, "honest_v2", base_block + 10 + (su - 10)))

            task_costs_entry: dict[str, list[int]] = {}
            # Re-meter standing champion binary FIRST on this epoch's Drand inputs X_e
            if champion_wasm[tid] == compiled_refs[tid]:
                prior_frontiers[tid] = 0.0
                champ_cc_by_task[tid] = None
            else:
                ch_ok, ch_rc, ch_cc, _, _, _, _, ch_err = meter.evaluate_candidate(
                    compiled_refs[tid], champion_wasm[tid], inputs, contract=tasks[tid].contract
                )
                if ch_ok and ch_err is None:
                    _, ch_mg, _, _ = compute_log_gain(ch_rc, ch_cc, delta_floor=delta_floor)
                    prior_frontiers[tid] = ch_mg
                    champ_cc_by_task[tid] = list(ch_cc)
            for uid, variant, blk in submissions:
                ev = make_eval(uid, tid, variant, epoch, blk, inputs, champion_costs=champ_cc_by_task[tid])
                evals_by_task[tid].append(ev)
                eval_wasm_lookup[(tid, uid)] = compiled_variants[tid][variant]
                task_costs_entry[str(uid)] = list(ev.cand_costs)
            cost_matrix[tid] = task_costs_entry

        ep_advances: list[FrontierAdvance] = []
        ep_rejections: list[dict[str, Any]] = []
        for tid in sorted(tasks):
            new_f, advs, rej, updated_cd = score_epoch_deltas(
                prior_frontier=prior_frontiers[tid],
                evals=evals_by_task[tid],
                epoch=epoch,
                task_id=tid,
                tick_eps=tick_eps,
                delta_floor=delta_floor,
                cooldown_epochs=cooldown_epochs,
                cooldowns=cooldowns[tid],
            )
            prior_frontiers[tid] = new_f
            if advs:
                last_uid = advs[-1].uid
                champion_wasm[tid] = eval_wasm_lookup[(tid, last_uid)]
            cooldowns[tid] = updated_cd
            ep_advances.extend(advs)
            history_advances.extend(advs)
            ep_rejections.extend(rej)

        active_hk_map = {u: f'sim-hk-{u:02d}' for u in active_uids if u != 0}
        _, ct_weights, w_burn = update_ledger_and_weights(
            history_advances=history_advances,
            task_weights=task_weights,
            active_uids=active_uids,
            current_epoch=epoch,
            decay=decay,
            s_target=s_target,
            burn_uid=0,
            active_hotkeys=active_hk_map,
        )

        sn83_w = simulate_sn83_naive_weights(evals_by_task["int8_quant_dot"], active_uids, gamma=32)
        ct_sybil_share = sum(ct_weights[u] for u in sybil_and_copier_uids)
        sn83_sybil_share = sum(sn83_w[u] for u in sybil_and_copier_uids)
        audit_digest = compute_validator_digest("sim-validator-01", cost_matrix)

        epoch_records.append(
            {
                "epoch": epoch,
                "drand_sig_prefix": sig[:24],
                "audit_digest": audit_digest,
                "w_burn": round(w_burn, 6),
                "weights": {str(u): round(ct_weights[u], 6) for u in active_uids},
                "honest_total_weight": round(ct_weights[1] + ct_weights[2], 6),
                "cycletithe_sybil_and_copier_share": round(ct_sybil_share, 6),
                "sn83_sybil_and_copier_share": round(sn83_sybil_share, 6),
                "advances": [
                    {
                        "task_id": a.task_id,
                        "uid": a.uid,
                        "role": MINER_ROLES[a.uid],
                        "prev_frontier": round(a.prev_frontier, 5),
                        "new_frontier": round(a.new_frontier, 5),
                        "delta": round(a.delta, 6),
                        "mean_speedup": round(a.mean_speedup, 3),
                        "commit_hash": a.commit_hash[:16],
                    }
                    for a in ep_advances
                ],
                "rejection_counts": {
                    reason: sum(1 for r in ep_rejections if r["reason"].split(":")[0].split("(")[0] == reason)
                    for reason in sorted({r["reason"].split(":")[0].split("(")[0] for r in ep_rejections})
                },
            }
        )

    _, w100, burn100 = update_ledger_and_weights(
        history_advances=history_advances,
        task_weights=task_weights,
        active_uids=active_uids,
        current_epoch=100,
        decay=decay,
        s_target=s_target,
        burn_uid=0,
    )

    # Explicit Sybil first-mover split invariance check (1 UID with delta=0.60 vs 20 UIDs summing to 0.60)
    single_adv = [
        FrontierAdvance(
            epoch=1,
            task_id="int8_quant_dot",
            uid=1,
            hotkey="single",
            commit_block=100,
            commit_hash="a" * 64,
            artifact_hash="b" * 64,
            prev_frontier=0.0,
            new_frontier=0.60,
            delta=0.60,
            mean_log_gain=0.60,
            mean_speedup=math.exp(0.60),
        )
    ]
    split_advs = [
        FrontierAdvance(
            epoch=1,
            task_id="int8_quant_dot",
            uid=100 + i,
            hotkey=f"split-{i}",
            commit_block=100 + i,
            commit_hash=f"{i:064x}",
            artifact_hash=f"{i:064x}",
            prev_frontier=0.03 * i,
            new_frontier=0.03 * (i + 1),
            delta=0.03,
            mean_log_gain=0.03 * (i + 1),
            mean_speedup=math.exp(0.03 * (i + 1)),
        )
        for i in range(20)
    ]
    _, w_single, _ = update_ledger_and_weights(single_adv, task_weights, [0, 1], 1, decay=decay, s_target=s_target)
    _, w_split, _ = update_ledger_and_weights(
        split_advs, task_weights, [0, *range(100, 120)], 1, decay=decay, s_target=s_target
    )
    split_total = sum(w_split[100 + i] for i in range(20))

    payload = {
        "notice": "SIMULATION — NO CHAIN TRANSACTION",
        "params": {
            "s_target": s_target,
            "decay": decay,
            "tick_eps": tick_eps,
            "delta_floor": delta_floor,
            "cooldown_epochs": cooldown_epochs,
            "epochs": 10,
            "tasks": {tid: round(t.bounty_weight, 4) for tid, t in tasks.items()},
        },
        "invariants": {
            "sybil_clone_farm_max_weight": max(
                e["cycletithe_sybil_and_copier_share"] for e in epoch_records
            ),
            "sn83_sybil_capture_epoch1": epoch_records[0]["sn83_sybil_and_copier_share"],
            "sn83_sybil_capture_epoch3": epoch_records[2]["sn83_sybil_and_copier_share"],
            "sybil_first_mover_split_diff": round(abs(w_single[1] - split_total), 12),
            "stagnation_burn_monotonic_ep6_to_ep10": all(
                epoch_records[i]["w_burn"] > epoch_records[i - 1]["w_burn"] for i in range(5, 10)
            ),
            "epoch100_stagnation_burn": round(burn100, 6),
        },
        "epochs": epoch_records,
    }

    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    return payload


if __name__ == "__main__":
    res = run_simulation()
    print(json.dumps(res["invariants"], indent=2))
