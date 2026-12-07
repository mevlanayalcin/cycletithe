"""Shared CycleTithe incentive scoring, commitment, and weight-derivation logic.

Imported directly by the Bittensor validator, the adversarial simulator, and
the counterfactual web explorer so mechanism specification and execution stay
identical by construction.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class TaskContract:
    """Immutable specification pinned for a CycleTithe optimization task."""

    task_id: str
    title: str
    bounty_weight: float
    canonical_ref_wasm_sha256: str
    canonical_ref_fuel: int
    alpha_memory_page: int = 1024
    beta_memory_grow: int = 4096
    delta_floor: float = 0.02
    tick_eps: float = 0.005
    fuel_cap: int = 200_000_000
    max_memory_bytes: int = 16 * 1024 * 1024
    max_wasm_bytes: int = 262_144
    max_data_segment_bytes: int = 32_768
    max_patch_bytes: int = 32_768
    cooldown_epochs: int = 2


@dataclass(frozen=True)
class CommitRecord:
    """Miner on-chain commitment for one task in one epoch."""

    uid: int
    hotkey: str
    task_id: str
    epoch: int
    commit_hash: str
    commit_block: int


@dataclass
class MinerEvalResult:
    """Deterministic Wasmtime evaluation outcome for one miner on one task."""

    uid: int
    hotkey: str
    task_id: str
    epoch: int
    commit_block: int
    commit_hash: str
    artifact_hash: str
    wasm_hash: str
    parity_ok: bool
    ref_costs: list[int]
    cand_costs: list[int]
    ref_fuels: list[int]
    cand_fuels: list[int]
    peak_pages: int = 0
    grow_calls: int = 0
    error: str | None = None
    mean_log_gain: float = 0.0
    min_log_gain: float = 0.0
    no_regression_ok: bool = False
    champion_costs: list[int] | None = None


@dataclass(frozen=True)
class FrontierAdvance:
    """Recorded marginal frontier advance awarded to a miner."""

    epoch: int
    task_id: str
    uid: int
    hotkey: str
    commit_block: int
    commit_hash: str
    artifact_hash: str
    prev_frontier: float
    new_frontier: float
    delta: float
    mean_log_gain: float
    mean_speedup: float


@dataclass
class EpochReceipt:
    """Canonical verifiable receipt summarizing one completed epoch."""

    epoch: int
    network: str
    netuid: int | None
    drand_round: int
    drand_signature_hex: str
    task_seeds: dict[str, str]
    prior_frontiers: dict[str, float]
    post_frontiers: dict[str, float]
    advances: list[FrontierAdvance]
    rejected: list[dict[str, Any]]
    miner_scores: dict[int, float]
    target_weights: dict[int, float]
    burn_fraction: float
    validator_digest: str
    simulated: bool = False
    sn83_comparison: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def canonical_json(obj: Any) -> str:
    """Serialize any JSON-compatible object deterministically."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def make_commit_hash(patch_bytes: bytes, hotkey: str, salt: bytes) -> str:
    """Compute commit digest binding patch bytes, miner hotkey, and secret salt."""
    h = hashlib.blake2b(digest_size=32)
    h.update(patch_bytes)
    h.update(b"|")
    h.update(hotkey.encode("utf-8"))
    h.update(b"|")
    h.update(salt)
    return h.hexdigest()


def verify_commit_hash(commit_hash: str, patch_bytes: bytes, hotkey: str, salt: bytes) -> bool:
    """Constant-time verification of a revealed patch against its commitment."""
    expected = make_commit_hash(patch_bytes, hotkey, salt)
    return hmac.compare_digest(commit_hash.lower().strip(), expected)


def derive_epoch_seed(drand_sig_hex: str, task_id: str) -> bytes:
    """Derive 32-byte deterministic task input seed from a post-commit Drand signature."""
    cleaned = drand_sig_hex.removeprefix("0x").strip()
    try:
        sig_bytes = bytes.fromhex(cleaned)
    except ValueError:
        sig_bytes = drand_sig_hex.encode("utf-8")
    h = hashlib.blake2b(digest_size=32)
    h.update(sig_bytes)
    h.update(b"|")
    h.update(task_id.encode("utf-8"))
    return h.digest()


def compute_validator_digest(validator_hotkey: str, cost_matrix: dict[str, Any]) -> str:
    """Salted audit digest of a validator evaluation matrix before weight reveal."""
    h = hashlib.blake2b(digest_size=32)
    h.update(validator_hotkey.encode("utf-8"))
    h.update(b"|")
    h.update(canonical_json(cost_matrix).encode("utf-8"))
    return h.hexdigest()


def canonicalize_kernel(src_bytes: bytes) -> bytes:
    """Strip Rust comments outside string/char literals and normalize whitespace."""
    text = src_bytes.decode("utf-8", errors="replace")
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    in_char = False
    raw_hashes: int | None = None
    block_depth = 0
    in_line_comment = False

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
                out.append(" ")
            i += 1
            continue

        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                i += 2
                if block_depth == 0:
                    out.append(" ")
            else:
                i += 1
            continue

        if raw_hashes is not None:
            out.append(ch)
            if ch == '"':
                hashes = 0
                j = i + 1
                while j < n and text[j] == "#" and hashes < raw_hashes:
                    hashes += 1
                    j += 1
                if hashes == raw_hashes:
                    out.append("#" * raw_hashes)
                    i = j
                    raw_hashes = None
                    continue
            i += 1
            continue

        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue

        if in_char:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == "'":
                in_char = False
            i += 1
            continue

        # Raw string literal r"..." / r#"..."# / br#"..."#
        if ch in ("r", "b") and (ch == "r" or nxt == "r"):
            start = i
            j = i + (2 if ch == "b" else 1)
            hashes = 0
            while j < n and text[j] == "#":
                hashes += 1
                j += 1
            if j < n and text[j] == '"':
                out.append(text[start : j + 1])
                raw_hashes = hashes
                i = j + 1
                continue

        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue

        # Character literal ('a' or '\n') — avoid Rust lifetime annotations ('a)
        if ch == "'" and i + 2 < n:
            if nxt == "\\" and i + 3 < n:
                in_char = True
                out.append(ch)
                i += 1
                continue
            if text[i + 2] == "'" and nxt != "'":
                out.append(text[i : i + 3])
                i += 3
                continue

        if ch == "/" and nxt == "/":
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            block_depth = 1
            i += 2
            continue

        out.append(ch)
        i += 1

    collapsed = re.sub(r"\s+", " ", "".join(out)).strip()
    return collapsed.encode("utf-8")


def fingerprint_artifact(src_bytes: bytes) -> str:
    """Compute canonical blake2b digest of normalized kernel source."""
    return hashlib.blake2b(canonicalize_kernel(src_bytes), digest_size=32).hexdigest()


def compute_cost(
    fuel: int,
    peak_pages: int,
    grow_calls: int,
    alpha: int = 1024,
    beta: int = 4096,
) -> int:
    """Gas-style metered execution cost combining Wasmtime fuel and memory footprint."""
    if fuel < 0 or peak_pages < 0 or grow_calls < 0:
        raise ValueError("Meter metrics must be non-negative")
    return int(fuel) + int(alpha) * int(peak_pages) + int(beta) * int(grow_calls)


def compute_log_gain(
    ref_costs: list[int],
    cand_costs: list[int],
    delta_floor: float = 0.02,
) -> tuple[bool, float, float, str]:
    """Compute mean log speedup and enforce strict per-input no-regression gate."""
    if not ref_costs or len(ref_costs) != len(cand_costs):
        return False, 0.0, 0.0, "empty_or_mismatched_cost_vectors"
    gains: list[float] = []
    for r, c in zip(ref_costs, cand_costs):
        if r <= 0 or c <= 0:
            return False, 0.0, 0.0, "non_positive_cost"
        gains.append(math.log(r / c))
    mean_gain = sum(gains) / len(gains)
    min_gain = min(gains)
    if min_gain < -delta_floor:
        return False, mean_gain, min_gain, f"tail_regression:{min_gain:.4f}<-{delta_floor}"
    return True, mean_gain, min_gain, "ok"


def score_epoch_deltas(
    prior_frontier: float,
    evals: list[MinerEvalResult],
    epoch: int,
    task_id: str,
    tick_eps: float = 0.005,
    delta_floor: float = 0.02,
    cooldown_epochs: int = 2,
    cooldowns: dict[int, int] | None = None,
) -> tuple[float, list[FrontierAdvance], list[dict[str, Any]], dict[int, int]]:
    """Award telescoping marginal frontier deltas; clones and ties earn zero after first.

    Returns (new_frontier, advances, rejected_records, updated_cooldowns).
    """
    cd = dict(cooldowns or {})
    rejected: list[dict[str, Any]] = []
    eligible: list[MinerEvalResult] = []

    for ev in evals:
        if cd.get(ev.uid, 0) > 0:
            rejected.append({"uid": ev.uid, "hotkey": ev.hotkey, "task_id": task_id, "reason": "cooldown_active"})
            continue
        if ev.error is not None or not ev.parity_ok:
            cd[ev.uid] = cooldown_epochs
            rejected.append({
                "uid": ev.uid,
                "hotkey": ev.hotkey,
                "task_id": task_id,
                "reason": ev.error or "parity_failed",
            })
            continue
        ok, mean_g, min_g, reason = compute_log_gain(ev.ref_costs, ev.cand_costs, delta_floor=delta_floor)
        ev.mean_log_gain = mean_g
        ev.min_log_gain = min_g
        ev.no_regression_ok = ok
        if not ok:
            cd[ev.uid] = cooldown_epochs
            rejected.append({"uid": ev.uid, "hotkey": ev.hotkey, "task_id": task_id, "reason": reason})
            continue
        if ev.champion_costs:
            ch_ok, _, _, ch_reason = compute_log_gain(ev.champion_costs, ev.cand_costs, delta_floor=delta_floor)
            if not ch_ok:
                ev.no_regression_ok = False
                cd[ev.uid] = cooldown_epochs
                rejected.append({"uid": ev.uid, "hotkey": ev.hotkey, "task_id": task_id, "reason": f"champion_{ch_reason}"})
                continue
        eligible.append(ev)

    # Sort chronologically by commit_block (then highest gain, then commit_hash) so an
    # earlier commit cannot be undercut by a later slightly-inferior submission, while
    # sequential frontier advances telescope identically for 1 or N UIDs.
    eligible.sort(key=lambda e: (e.commit_block, -e.mean_log_gain, e.commit_hash))

    running_frontier = prior_frontier
    running_champion_costs: list[int] | None = None
    advances: list[FrontierAdvance] = []

    for ev in eligible:
        raw_delta = ev.mean_log_gain - running_frontier
        if raw_delta >= tick_eps:
            if running_champion_costs is not None:
                intra_ok, _, _, intra_reason = compute_log_gain(
                    running_champion_costs, ev.cand_costs, delta_floor=delta_floor
                )
                if not intra_ok:
                    ev.no_regression_ok = False
                    cd[ev.uid] = cooldown_epochs
                    rejected.append(
                        {
                            "uid": ev.uid,
                            "hotkey": ev.hotkey,
                            "task_id": task_id,
                            "reason": f"intra_epoch_champion_{intra_reason}",
                        }
                    )
                    continue
            adv = FrontierAdvance(
                epoch=epoch,
                task_id=task_id,
                uid=ev.uid,
                hotkey=ev.hotkey,
                commit_block=ev.commit_block,
                commit_hash=ev.commit_hash,
                artifact_hash=ev.artifact_hash,
                prev_frontier=running_frontier,
                new_frontier=ev.mean_log_gain,
                delta=raw_delta,
                mean_log_gain=ev.mean_log_gain,
                mean_speedup=math.exp(ev.mean_log_gain),
            )
            advances.append(adv)
            running_frontier = ev.mean_log_gain
            running_champion_costs = list(ev.cand_costs)
        else:
            rejected.append({
                "uid": ev.uid,
                "hotkey": ev.hotkey,
                "task_id": task_id,
                "reason": f"below_frontier_or_tick(gain={ev.mean_log_gain:.5f},frontier={running_frontier:.5f})",
            })

    return running_frontier, advances, rejected, cd


def update_ledger_and_weights(
    history_advances: list[FrontierAdvance],
    task_weights: dict[str, float],
    active_uids: list[int],
    current_epoch: int,
    decay: float = 0.97,
    s_target: float = 2.0,
    burn_uid: int = 0,
    active_hotkeys: dict[int, str] | None = None,
) -> tuple[dict[int, float], dict[int, float], float]:
    """Compute decayed miner scores S_m(e) and normalized validator target weights w_m.

    Credits are keyed to active_uids (and by hotkey when active_hotkeys is supplied so
    reassigned or deregistered UIDs never inherit prior owners' credit). Applies the
    burn valve: w_burn = 1 - min(1, sum_S / S_target) routed to burn_uid.
    """
    active_set = {uid for uid in active_uids if uid != burn_uid}
    scores: dict[int, float] = {uid: 0.0 for uid in active_set}
    hk_to_uid: dict[str, int] | None = None
    if active_hotkeys is not None:
        hk_to_uid = {hk: uid for uid, hk in active_hotkeys.items() if uid in active_set and hk}

    for adv in history_advances:
        if adv.epoch > current_epoch or adv.uid == burn_uid:
            continue
        if hk_to_uid is not None:
            target_uid = hk_to_uid.get(adv.hotkey)
            if target_uid is None:
                continue
        else:
            if adv.uid not in active_set:
                continue
            target_uid = adv.uid
        b_t = float(task_weights.get(adv.task_id, 1.0))
        age = current_epoch - adv.epoch
        contrib = b_t * adv.delta * (decay ** age)
        scores[target_uid] = scores.get(target_uid, 0.0) + contrib

    total_s = sum(scores.values())
    if total_s <= 0.0 or s_target <= 0.0:
        weights = {uid: 0.0 for uid in active_uids}
        weights[burn_uid] = 1.0
        return scores, weights, 1.0

    w_burn = 1.0 - min(1.0, total_s / s_target)
    miner_pool = 1.0 - w_burn
    weights = {uid: 0.0 for uid in active_uids}
    weights[burn_uid] = w_burn
    for uid, s_val in scores.items():
        if uid != burn_uid:
            weights[uid] = miner_pool * (s_val / total_s)

    return scores, weights, w_burn


def simulate_sn83_naive_weights(
    evals: list[MinerEvalResult],
    active_uids: list[int],
    gamma: int = 32,
) -> dict[int, float]:
    """Reference reproduction of SN83-style per-UID naive scoring (for counterfactual comparison).

    Demonstrates why paying per UID with 1/count diversity still rewards Sybil farms:
    unique tweaks or high gamma concentration let a multi-UID farm dominate emissions.
    """
    valid = [e for e in evals if e.parity_ok and e.error is None]
    if not valid:
        return {uid: 0.0 for uid in active_uids}
    counts: dict[str, int] = {}
    for e in valid:
        counts[e.artifact_hash] = counts.get(e.artifact_hash, 0) + 1
    best_gain = max(e.mean_log_gain for e in valid)
    raw: dict[int, float] = {uid: 0.0 for uid in active_uids}
    for e in valid:
        ratio = max(0.0, e.mean_log_gain / best_gain) if best_gain > 0 else 0.0
        raw[e.uid] = (ratio ** gamma) / max(1, counts[e.artifact_hash])
    tot = sum(raw.values())
    if tot <= 0:
        return {uid: 0.0 for uid in active_uids}
    return {uid: val / tot for uid, val in raw.items()}
