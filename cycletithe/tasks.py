"""Task registry and input generator loader for CycleTithe WASM compute tasks."""

from __future__ import annotations

import importlib.util
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from cycletithe.scoring import TaskContract

TASKS_ROOT = Path(__file__).resolve().parent.parent / "tasks"
CONTRACTS_PATH = TASKS_ROOT / "contracts.json"

DEFAULT_TASK_META: dict[str, dict[str, object]] = {
    "int8_quant_dot": {
        "title": "INT8 Block-Quantized Inner Product + Q16 Rescale",
        "bounty_weight": 0.25,
        "fuel_cap": 100_000_000,
    },
    "int4_kv_cache_dequant": {
        "title": "LLM INT4 Grouped KV-Cache Dequant & Attention Dot",
        "bounty_weight": 0.25,
        "fuel_cap": 150_000_000,
    },
    "json_ndjson_scan": {
        "title": "Streaming NDJSON Metric Filter & Weighted Accumulator",
        "bounty_weight": 0.20,
        "fuel_cap": 100_000_000,
    },
    "merkle_blake3_batch": {
        "title": "Batched 256-bit ARX Merkle Inclusion Verifier",
        "bounty_weight": 0.15,
        "fuel_cap": 150_000_000,
    },
    "rle_delta_codec": {
        "title": "Columnar Varint-RLE Delta Decode & Hash Checksum",
        "bounty_weight": 0.15,
        "fuel_cap": 150_000_000,
    },
}


@dataclass(frozen=True)
class TaskSpec:
    task_id: str
    title: str
    task_dir: Path
    bounty_weight: float
    fuel_cap: int
    contract: TaskContract
    generate_inputs: Callable[[bytes, int], list[bytes]]

    def reference_kernel_bytes(self) -> bytes:
        return (self.task_dir / "src" / "kernel.rs").read_bytes()

    def miner_kernel_bytes(self, variant: str) -> bytes:
        return (self.task_dir / "miners" / f"{variant}.rs").read_bytes()


def _load_generator(gen_path: Path) -> Callable[[bytes, int], list[bytes]]:
    spec = importlib.util.spec_from_file_location(f"gen_{gen_path.parent.name}", gen_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot_load_generator:{gen_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.generate_inputs


def load_pinned_contracts() -> dict[str, dict[str, object]]:
    if CONTRACTS_PATH.exists():
        return json.loads(CONTRACTS_PATH.read_text(encoding="utf-8"))
    return {}


def load_tasks(tasks_root: Path = TASKS_ROOT, *, require_pinned: bool = False) -> dict[str, TaskSpec]:
    pinned = load_pinned_contracts()
    if require_pinned and not pinned:
        raise RuntimeError(f"missing_pinned_contracts:{CONTRACTS_PATH}")
    out: dict[str, TaskSpec] = {}
    for task_id, meta in DEFAULT_TASK_META.items():
        tdir = tasks_root / task_id
        if not tdir.is_dir():
            if require_pinned:
                raise RuntimeError(f"missing_task_directory:{tdir}")
            continue
        pin = pinned.get(task_id, {})
        ref_sha = str(pin.get("canonical_ref_wasm_sha256", "")).strip()
        if require_pinned and len(ref_sha) != 64:
            raise RuntimeError(f"missing_or_invalid_pinned_ref_hash:{task_id}")
        contract = TaskContract(
            task_id=task_id,
            title=str(meta["title"]),
            bounty_weight=float(meta["bounty_weight"]),
            canonical_ref_wasm_sha256=ref_sha,
            canonical_ref_fuel=int(pin.get("canonical_ref_fuel", 0)),
            fuel_cap=int(meta["fuel_cap"]),
        )
        out[task_id] = TaskSpec(
            task_id=task_id,
            title=str(meta["title"]),
            task_dir=tdir,
            bounty_weight=float(meta["bounty_weight"]),
            fuel_cap=int(meta["fuel_cap"]),
            contract=contract,
            generate_inputs=_load_generator(tdir / "generator.py"),
        )
    if require_pinned and len(out) != len(DEFAULT_TASK_META):
        raise RuntimeError(f"incomplete_task_registry:{len(out)}!={len(DEFAULT_TASK_META)}")
    return out
