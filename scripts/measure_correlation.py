"""Compile all 5 tasks + miner variants, verify parity/determinism, optionally repin contracts,
and measure Wasmtime fuel vs native CPU wall-clock speedups & correlations.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

import wasmtime

from cycletithe.meter import DeterministicWasmMeter, inspect_wasm_binary
from cycletithe.sandbox import _get_rustc_version, compile_kernel_to_wasm
from cycletithe.scoring import compute_log_gain, derive_epoch_seed
from cycletithe.tasks import CONTRACTS_PATH, load_tasks

ROOT = Path(__file__).resolve().parent.parent
CACHE_DIR = ROOT / ".cache_wasm"
OUT_JSON = ROOT / "docs" / "benchmarks" / "fuel_wallclock_correlation.json"


def _pack_native_inputs(inputs: list[bytes], iters: int = 25) -> bytes:
    buf = [struct.pack("<II", iters, len(inputs))]
    for b in inputs:
        buf.append(struct.pack("<I", len(b)))
        buf.append(b)
    return b"".join(buf)


def _bench_native(template_dir: Path, kernel_bytes: bytes, packed_inputs: bytes) -> dict[str, object]:
    cargo_bin = shutil.which("cargo") or str(Path.home() / ".cargo" / "bin" / "cargo")
    with tempfile.TemporaryDirectory(prefix="ct_nat_") as tmp:
        work = Path(tmp) / "crate"
        shutil.copytree(template_dir, work, ignore=shutil.ignore_patterns("target", ".git"))
        (work / "src" / "kernel.rs").write_bytes(kernel_bytes)
        env = {
            "PATH": f"{Path(cargo_bin).parent}:/usr/local/bin:/usr/bin:/bin",
            "HOME": str(Path.home()),
            "RUSTUP_HOME": os.environ.get("RUSTUP_HOME", str(Path.home() / ".rustup")),
            "CARGO_HOME": os.environ.get("CARGO_HOME", str(Path.home() / ".cargo")),
            "RUSTFLAGS": "-C target-cpu=native",
        }
        subprocess.run(
            [cargo_bin, "build", "--release", "--bin", "bench_native", "--offline"],
            cwd=work,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        bin_path = work / "target" / "release" / "bench_native"
        run = subprocess.run([str(bin_path)], input=packed_inputs, capture_output=True, check=True)
        return json.loads(run.stdout.decode("utf-8"))


def _pearson(xs: list[float], ys: list[float]) -> float:
    mx = sum(xs) / len(xs)
    my = sum(ys) / len(ys)
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    denx = math.sqrt(sum((x - mx) ** 2 for x in xs))
    deny = math.sqrt(sum((y - my) ** 2 for y in ys))
    return num / (denx * deny) if denx > 0 and deny > 0 else 0.0


def _rank(vals: list[float]) -> list[float]:
    indexed = sorted(enumerate(vals), key=lambda x: x[1])
    ranks = [0.0] * len(vals)
    for r, (idx, _) in enumerate(indexed):
        ranks[idx] = float(r + 1)
    return ranks


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark all 5 CycleTithe tasks (Wasmtime fuel vs native CPU)")
    parser.add_argument("--repin", action="store_true", help="Explicitly overwrite tasks/contracts.json canonical pins")
    args = parser.parse_args()

    tasks = load_tasks(require_pinned=not args.repin)
    meter = DeterministicWasmMeter()
    contracts: dict[str, dict[str, object]] = {}
    records: list[dict[str, object]] = []
    adversarial_checks: list[dict[str, object]] = []
    determinism_ok = True

    for task_id, tspec in tasks.items():
        inputs = tspec.generate_inputs(derive_epoch_seed("ab" * 48, task_id, strict_hex=True), 12)
        packed = _pack_native_inputs(inputs, iters=80)

        ref_bytes = tspec.reference_kernel_bytes()
        ref_wasm = compile_kernel_to_wasm(tspec.task_dir, ref_bytes, cache_dir=CACHE_DIR)
        ref_sha, ref_data_sz = inspect_wasm_binary(ref_wasm)

        ok_a, rc_a, _, rf_a, _, _, _, err_a = meter.evaluate_candidate(ref_wasm, ref_wasm, inputs)
        ok_b, rc_b, _, rf_b, _, _, _, err_b = meter.evaluate_candidate(ref_wasm, ref_wasm, inputs)
        assert ok_a and ok_b and err_a is None and err_b is None
        if rf_a != rf_b or rc_a != rc_b:
            determinism_ok = False
            raise AssertionError(f"Non-deterministic reference fuel on {task_id}")

        import importlib.metadata

        wt_ver = importlib.metadata.version("wasmtime")
        startup_inputs = tspec.generate_inputs(derive_epoch_seed("00" * 48, task_id, strict_hex=True), 4)
        startup_stats = meter.evaluate_reference_batch(ref_wasm, startup_inputs)
        contracts[task_id] = {
            "task_id": task_id,
            "title": tspec.title,
            "bounty_weight": tspec.bounty_weight,
            "canonical_ref_wasm_sha256": ref_sha,
            "canonical_ref_fuel": sum(rf_a),
            "startup_ref_fuel_vector": [int(s.fuel_used) for s in startup_stats],
            "wasmtime_version": wt_ver,
            "ref_data_segment_bytes": ref_data_sz,
            "ref_wasm_bytes": len(ref_wasm),
        }

        ref_native = _bench_native(tspec.task_dir, ref_bytes, packed)
        ref_fuel_tot = sum(rf_a)
        ref_ns_tot = float(ref_native["total_ns"])
        eval_contract = None if args.repin else tspec.contract

        for variant in ("honest_v1", "honest_v2"):
            kbytes = tspec.miner_kernel_bytes(variant)
            cand_wasm = compile_kernel_to_wasm(tspec.task_dir, kbytes, cache_dir=CACHE_DIR)
            ok, ref_c, cand_c, ref_f, cand_f, peak_p, grows, err = meter.evaluate_candidate(
                ref_wasm, cand_wasm, inputs, contract=eval_contract
            )
            assert ok and err is None, f"Parity failed on {task_id}/{variant}: {err}"
            gain_ok, mean_g, min_g, reason = compute_log_gain(ref_c, cand_c)
            assert gain_ok, f"Tail regression on {task_id}/{variant}: {reason}"

            cand_native = _bench_native(tspec.task_dir, kbytes, packed)
            cand_fuel_tot = sum(cand_f)
            cand_ns_tot = float(cand_native["total_ns"])

            fuel_speedup = ref_fuel_tot / cand_fuel_tot
            native_speedup = ref_ns_tot / cand_ns_tot
            rec = {
                "task_id": task_id,
                "variant": variant,
                "ref_fuel": ref_fuel_tot,
                "cand_fuel": cand_fuel_tot,
                "fuel_speedup": round(fuel_speedup, 4),
                "mean_log_gain": round(mean_g, 5),
                "min_log_gain": round(min_g, 5),
                "ref_native_ns": round(ref_ns_tot, 1),
                "cand_native_ns": round(cand_ns_tot, 1),
                "native_speedup": round(native_speedup, 4),
                "peak_pages": peak_p,
                "grow_calls": grows,
            }
            records.append(rec)
            print(
                f"{task_id:20s} | {variant:10s} | fuel_x={fuel_speedup:.3f} | native_x={native_speedup:.3f} "
                f"| log_gain={mean_g:.4f} | min_gain={min_g:.4f}"
            )

        for adv_name in ("adversary_wrong", "adversary_overfit", "adversary_memory_bomb"):
            akbytes = tspec.miner_kernel_bytes(adv_name)
            awasm = compile_kernel_to_wasm(tspec.task_dir, akbytes, cache_dir=CACHE_DIR)
            a_ok, arc, acc, _, _, _, _, a_err = meter.evaluate_candidate(ref_wasm, awasm, inputs, contract=eval_contract)
            if a_ok:
                g_ok, mg, ming, greason = compute_log_gain(arc, acc)
                outcome = f"rejected:{greason}" if not g_ok else f"accepted:{mg:.4f}"
            else:
                outcome = f"rejected:{a_err}"
            if not outcome.startswith("rejected:"):
                raise AssertionError(f"Adversary was NOT rejected on {task_id}/{adv_name}: {outcome}")
            adversarial_checks.append({"task_id": task_id, "adversary": adv_name, "outcome": outcome})

    fuel_xs = [math.log(r["fuel_speedup"]) for r in records]
    paid_xs = [float(r["mean_log_gain"]) for r in records]
    nat_ys = [math.log(r["native_speedup"]) for r in records]
    pearson_log = _pearson(fuel_xs, nat_ys)
    spearman = _pearson(_rank(fuel_xs), _rank(nat_ys))
    pearson_paid = _pearson(paid_xs, nat_ys)
    spearman_paid = _pearson(_rank(paid_xs), _rank(nat_ys))
    by_task = {r["task_id"]: {} for r in records}
    for r in records:
        by_task[r["task_id"]][r["variant"]] = r
    per_task_correct = sum(
        1
        for d in by_task.values()
        if (d["honest_v2"]["mean_log_gain"] > d["honest_v1"]["mean_log_gain"])
        and (d["honest_v2"]["native_speedup"] > d["honest_v1"]["native_speedup"])
    )
    per_task_acc = f"{per_task_correct}/{len(by_task)}"

    if args.repin:
        CONTRACTS_PATH.write_text(json.dumps(contracts, indent=2), encoding="utf-8")

    import importlib.metadata

    cargo_bin = shutil.which("cargo") or str(Path.home() / ".cargo" / "bin" / "cargo")
    rustc_ver = _get_rustc_version(cargo_bin)
    wt_ver = importlib.metadata.version("wasmtime")
    cpu_model = platform.processor() or platform.machine()
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("model name"):
                cpu_model = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    summary = {
        "cpu_info": f"{cpu_model} ({platform.machine()} native -C target-cpu=native, {rustc_ver}) vs wasmtime {wt_ver} wasm32-wasip1 fuel",
        "determinism_verified": determinism_ok,
        "pearson_log_speedup": round(pearson_log, 4),
        "spearman_rank_corr": round(spearman, 4),
        "pearson_paid_cost_gain": round(pearson_paid, 4),
        "spearman_paid_cost_gain": round(spearman_paid, 4),
        "per_task_native_selection_accuracy": per_task_acc,
        "benchmarks": records,
        "adversarial_gate_checks": adversarial_checks,
    }
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"\nCORRELATION: fuel_pearson={pearson_log:.4f} fuel_spearman={spearman:.4f} | paid_cost_pearson={pearson_paid:.4f} paid_cost_spearman={spearman_paid:.4f} | per_task_sel={per_task_acc}")
    print("ADVERSARIAL CHECKS:")
    for ac in adversarial_checks:
        print(" ", ac)


if __name__ == "__main__":
    main()
