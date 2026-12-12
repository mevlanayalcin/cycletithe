"""Shared CycleTithe incentive scoring, commitment, and weight-derivation logic.

Imported directly by the Bittensor validator, the adversarial simulator, and
the counterfactual web explorer so mechanism specification and execution stay
identical by construction.
"""

from __future__ import annotations

import decimal
import hashlib
import hmac
import json
import math
import re
from dataclasses import asdict, dataclass, field
from typing import Any

# Pure IEEE 754-2008 28-digit software decimal context for cross-host consensus arithmetic.
# Eliminates C libm transcendental ULP drift (x86_64 vs aarch64/macOS) and Python 3.11 vs 3.12
# float `sum()` summation algorithm divergence so identical cost vectors always hash identically.
_CONSENSUS_DEC_CTX = decimal.Context(prec=28, rounding=decimal.ROUND_HALF_EVEN)
_QUANT_12 = decimal.Decimal("0.000000000001")


def _dec(val: int | float | str | decimal.Decimal) -> decimal.Decimal:
    if isinstance(val, decimal.Decimal):
        return val
    if isinstance(val, int):
        return decimal.Decimal(val)
    return decimal.Decimal(str(val))


def _quant12(d: decimal.Decimal) -> decimal.Decimal:
    return d.quantize(_QUANT_12, rounding=decimal.ROUND_HALF_EVEN, context=_CONSENSUS_DEC_CTX)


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
    bounty_weight: float | None = None
    wasm_sha256: str = ""  # Unavailable for legacy receipts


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


def make_commit_hash(
    patch_bytes: bytes,
    hotkey: str,
    salt: bytes,
    *,
    netuid: int | None = None,
    task_id: str | None = None,
    epoch: int | None = None,
) -> str:
    """Compute commit digest binding patch bytes, miner hotkey, salt, and optional domain fields."""
    h = hashlib.blake2b(digest_size=32)
    if netuid is not None or task_id is not None or epoch is not None:
        # Length-delimited domain-separated commitment v2
        hk_b = hotkey.encode("utf-8")
        tid_b = (task_id or "").encode("utf-8")
        dom = f"ct2|{int(netuid or 0)}|{int(epoch or 0)}|".encode("utf-8")
        h.update(dom)
        h.update(f"{len(tid_b)}:".encode("ascii"))
        h.update(tid_b)
        h.update(f"|{len(patch_bytes)}:".encode("ascii"))
        h.update(patch_bytes)
        h.update(f"|{len(hk_b)}:".encode("ascii"))
        h.update(hk_b)
        h.update(f"|{len(salt)}:".encode("ascii"))
        h.update(salt)
        return h.hexdigest()
    h.update(patch_bytes)
    h.update(b"|")
    h.update(hotkey.encode("utf-8"))
    h.update(b"|")
    h.update(salt)
    return h.hexdigest()


def verify_commit_hash(
    commit_hash: str,
    patch_bytes: bytes,
    hotkey: str,
    salt: bytes,
    *,
    netuid: int | None = None,
    task_id: str | None = None,
    epoch: int | None = None,
    allow_legacy: bool = True,
) -> bool:
    """Constant-time verification of a revealed patch against its commitment."""
    target = commit_hash.lower().strip()
    if netuid is not None or task_id is not None or epoch is not None:
        v2 = make_commit_hash(patch_bytes, hotkey, salt, netuid=netuid, task_id=task_id, epoch=epoch)
        if hmac.compare_digest(target, v2):
            return True
        if not allow_legacy:
            return False
    expected = make_commit_hash(patch_bytes, hotkey, salt)
    return hmac.compare_digest(target, expected)


def derive_epoch_seed(drand_sig_hex: str, task_id: str, *, strict_hex: bool = False) -> bytes:
    """Derive 32-byte deterministic task input seed from a post-commit Drand signature."""
    cleaned = drand_sig_hex.removeprefix("0x").strip()
    try:
        sig_bytes = bytes.fromhex(cleaned)
    except ValueError as exc:
        if strict_hex:
            raise ValueError("malformed_drand_signature_hex") from exc
        sig_bytes = drand_sig_hex.encode("utf-8")
    if strict_hex and len(sig_bytes) != 48:
        raise ValueError(f"invalid_quicknet_signature_length:{len(sig_bytes)}")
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


def _consume_rust_identifier(text: str, idx: int) -> int:
    """Consume an identifier when present, including Unicode continuation characters."""
    if idx >= len(text) or not text[idx].isidentifier():
        return idx
    j = idx + 1
    while j < len(text) and ("_" + text[j]).isidentifier():
        j += 1
    return j


def _consume_rust_raw_ident(text: str, idx: int) -> int | None:
    """Consume r#identifier as one token, distinct from a raw string opener."""
    if not text.startswith("r#", idx):
        return None
    end = _consume_rust_identifier(text, idx + 2)
    return end if end > idx + 2 else None


def strip_rust_comments(src_bytes: bytes, *, mask_literals: bool = False) -> str:
    """Strip Rust // and nested /* */ comments strictly outside string/raw-string/char literals.

    Preserves all string/char literal bytes verbatim (including internal whitespace).
    When mask_literals is True, literal contents are replaced with a single space
    (lifetimes are never masked).
    """
    text = src_bytes.decode("utf-8", errors="replace")
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    in_char = False
    raw_hashes: int | None = None
    literal_start = 0
    block_depth = 0
    in_line_comment = False

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
                out.append("\n")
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
                if ch == "\n":
                    out.append("\n")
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
                    if mask_literals:
                        out[literal_start:] = [" "]
                    else:
                        out.append("#" * raw_hashes)
                    end_j = _consume_rust_identifier(text, j)
                    if end_j > j:
                        out.append(text[j:end_j])
                    i = end_j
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
                if mask_literals:
                    out[literal_start:] = [" "]
                end_j = _consume_rust_identifier(text, i + 1)
                if end_j > i + 1:
                    out.append(text[i + 1 : end_j])
                i = end_j
                continue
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
                if mask_literals:
                    out[literal_start:] = [" "]
                end_j = _consume_rust_identifier(text, i + 1)
                if end_j > i + 1:
                    out.append(text[i + 1 : end_j])
                i = end_j
                continue
            i += 1
            continue

        prev_ch = text[i - 1] if i > 0 else ""
        is_prev_ident = bool(prev_ch) and (prev_ch == "'" or ("_" + prev_ch).isidentifier())

        if not is_prev_ident and ch == "r":
            raw_ident_end = _consume_rust_raw_ident(text, i)
            if raw_ident_end is not None:
                out.append(text[i:raw_ident_end])
                i = raw_ident_end
                continue

        # Raw / byte-raw / C-raw string literals: r"...", br#"..."#, cr#"..."#
        # Only valid when NOT immediately preceded by an identifier character or lifetime apostrophe.
        if not is_prev_ident and ch in ("r", "b", "c") and (ch == "r" or nxt == "r"):
            start = i
            j = i + (2 if ch in ("b", "c") else 1)
            hashes = 0
            while j < n and text[j] == "#":
                hashes += 1
                j += 1
            if j < n and text[j] == '"':
                literal_start = len(out)
                out.append(text[start : j + 1])
                raw_hashes = hashes
                i = j + 1
                continue

        if ch == '"':
            in_str = True
            literal_start = len(out)
            out.append(ch)
            i += 1
            continue

        if ch == "'":
            if nxt == "\\" and i + 2 < n:
                in_char = True
                literal_start = len(out)
                out.append(ch)
                i += 1
                continue
            if i + 2 < n and text[i + 2] == "'" and nxt != "'":
                end_j = _consume_rust_identifier(text, i + 3)
                out.append(" " + text[i + 3:end_j] if mask_literals else text[i:end_j])
                i = end_j
                continue
            # Lifetime token ('a, 'static, 'r, 'r#ident) — consume whole identifier so
            # `'r"\"/*"` is never misparsed as a raw string literal.
            if text[i + 1 : i + 3] == "r#" and i + 3 < n and (text[i + 3].isalpha() or text[i + 3] == "_"):
                j = i + 4
                while j < n and (text[j].isalnum() or text[j] == "_"):
                    j += 1
                out.append(text[i:j])
                i = j
                continue
            if nxt and (nxt.isalpha() or nxt == "_"):
                j = i + 2
                while j < n and (text[j].isalnum() or text[j] == "_"):
                    j += 1
                out.append(text[i:j])
                i = j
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

    return "".join(out)


def canonicalize_kernel(src_bytes: bytes) -> bytes:
    """Strip Rust comments and collapse whitespace strictly outside string/char literals."""
    stripped = strip_rust_comments(src_bytes)
    out: list[str] = []
    i = 0
    n = len(stripped)
    in_str = False
    in_char = False
    raw_hashes: int | None = None
    prev_space = True

    while i < n:
        ch = stripped[i]
        nxt = stripped[i + 1] if i + 1 < n else ""

        if raw_hashes is not None:
            out.append(ch)
            if ch == '"':
                hashes = 0
                j = i + 1
                while j < n and stripped[j] == "#" and hashes < raw_hashes:
                    hashes += 1
                    j += 1
                if hashes == raw_hashes:
                    out.append("#" * raw_hashes)
                    end_j = _consume_rust_identifier(stripped, j)
                    if end_j > j:
                        out.append(stripped[j:end_j])
                    i = end_j
                    raw_hashes = None
                    prev_space = False
                    continue
            i += 1
            continue

        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(stripped[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
                prev_space = False
                end_j = _consume_rust_identifier(stripped, i + 1)
                if end_j > i + 1:
                    out.append(stripped[i + 1 : end_j])
                i = end_j
                continue
            i += 1
            continue

        if in_char:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(stripped[i + 1])
                i += 2
                continue
            if ch == "'":
                in_char = False
                prev_space = False
                end_j = _consume_rust_identifier(stripped, i + 1)
                if end_j > i + 1:
                    out.append(stripped[i + 1 : end_j])
                i = end_j
                continue
            i += 1
            continue

        prev_ch = stripped[i - 1] if i > 0 else ""
        is_prev_ident = bool(prev_ch) and (prev_ch == "'" or ("_" + prev_ch).isidentifier())

        if not is_prev_ident and ch == "r":
            raw_ident_end = _consume_rust_raw_ident(stripped, i)
            if raw_ident_end is not None:
                out.append(stripped[i:raw_ident_end])
                prev_space = False
                i = raw_ident_end
                continue

        if not is_prev_ident and ch in ("r", "b", "c") and (ch == "r" or nxt == "r"):
            start = i
            j = i + (2 if ch in ("b", "c") else 1)
            hashes = 0
            while j < n and stripped[j] == "#":
                hashes += 1
                j += 1
            if j < n and stripped[j] == '"':
                out.append(stripped[start : j + 1])
                raw_hashes = hashes
                i = j + 1
                prev_space = False
                continue

        if ch == '"':
            in_str = True
            out.append(ch)
            prev_space = False
            i += 1
            continue

        if ch == "'":
            if nxt == "\\" and i + 2 < n:
                in_char = True
                out.append(ch)
                prev_space = False
                i += 1
                continue
            if i + 2 < n and stripped[i + 2] == "'" and nxt != "'":
                end_j = _consume_rust_identifier(stripped, i + 3)
                out.append(stripped[i:end_j])
                prev_space = False
                i = end_j
                continue
            if stripped[i + 1 : i + 3] == "r#" and i + 3 < n and (stripped[i + 3].isalpha() or stripped[i + 3] == "_"):
                j = i + 4
                while j < n and (stripped[j].isalnum() or stripped[j] == "_"):
                    j += 1
                out.append(stripped[i:j])
                prev_space = False
                i = j
                continue
            if nxt and (nxt.isalpha() or nxt == "_"):
                j = i + 2
                while j < n and (stripped[j].isalnum() or stripped[j] == "_"):
                    j += 1
                out.append(stripped[i:j])
                prev_space = False
                i = j
                continue

        if ch.isspace():
            if not prev_space:
                out.append(" ")
                prev_space = True
        else:
            out.append(ch)
            prev_space = False
        i += 1

    return "".join(out).strip().encode("utf-8")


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
    """Compute mean log speedup using exact 28-digit IEEE-754 decimal arithmetic and enforce tail gate."""
    if not ref_costs or len(ref_costs) != len(cand_costs):
        return False, 0.0, 0.0, "empty_or_mismatched_cost_vectors"
    ctx = _CONSENSUS_DEC_CTX
    with decimal.localcontext(ctx):
        total_dec = decimal.Decimal(0)
        min_dec: decimal.Decimal | None = None
        for r, c in zip(ref_costs, cand_costs):
            ri = int(r)
            ci = int(c)
            if ri <= 0 or ci <= 0:
                return False, 0.0, 0.0, "non_positive_cost"
            g_dec = ctx.ln(ctx.divide(decimal.Decimal(ri), decimal.Decimal(ci)))
            total_dec = ctx.add(total_dec, g_dec)
            if min_dec is None or g_dec < min_dec:
                min_dec = g_dec
        assert min_dec is not None
        mean_dec = _quant12(ctx.divide(total_dec, decimal.Decimal(len(ref_costs))))
        min_q = _quant12(min_dec)
        neg_floor_dec = ctx.minus(_dec(delta_floor))
        if min_q < neg_floor_dec:
            return False, float(mean_dec), float(min_q), f"tail_regression:{float(min_q):.4f}<-{delta_floor}"
        return True, float(mean_dec), float(min_q), "ok"


def score_epoch_deltas(
    prior_frontier: float,
    evals: list[MinerEvalResult],
    epoch: int,
    task_id: str,
    tick_eps: float = 0.005,
    delta_floor: float = 0.02,
    cooldown_epochs: int = 2,
    cooldowns: dict[int, int] | None = None,
    *,
    hotkey_cooldowns: dict[str, int] | None = None,
    task_bounty_weight: float | None = None,
    burn_uid: int | None = None,
    paid_binaries: set[str] | None = None,
) -> tuple[float, list[FrontierAdvance], list[dict[str, Any]], dict[int, int]]:
    """Award telescoping marginal frontier deltas; clones and ties earn zero after first.

    Supports both legacy UID-keyed `cooldowns` and hotkey-keyed `hotkey_cooldowns`
    (mapping `hotkey -> blocked_through_epoch`, mutated in-place if passed) so penalties
    last full `cooldown_epochs` subsequent epochs and never transfer across UID reassignment.

    When `paid_binaries` is provided, any eval whose `wasm_hash` is already in that
    set is rejected as `previously_paid_binary` *after* the deterministic validation
    gates (parity, tail regression, champion regression) so that a resubmitted paid
    binary that fails deterministically still triggers the same cooldown and signed
    reason as a fresh candidate. Passing duplicates are excluded without advancing.

    Returns (new_frontier, advances, rejected_records, updated_uid_cooldowns).
    """
    cd = dict(cooldowns or {})
    rejected: list[dict[str, Any]] = []
    eligible: list[MinerEvalResult] = []

    def _is_cooled(ev: MinerEvalResult) -> bool:
        if hotkey_cooldowns is not None and hotkey_cooldowns.get(ev.hotkey, 0) >= epoch:
            return True
        return cd.get(ev.uid, 0) > 0

    def _penalize(ev: MinerEvalResult) -> None:
        cd[ev.uid] = cooldown_epochs
        if hotkey_cooldowns is not None:
            hotkey_cooldowns[ev.hotkey] = max(
                hotkey_cooldowns.get(ev.hotkey, 0), int(epoch) + int(cooldown_epochs)
            )

    for ev in evals:
        if burn_uid is not None and ev.uid == burn_uid:
            rejected.append({"uid": ev.uid, "hotkey": ev.hotkey, "task_id": task_id, "reason": "reserved_burn_uid"})
            continue
        if _is_cooled(ev):
            rejected.append({"uid": ev.uid, "hotkey": ev.hotkey, "task_id": task_id, "reason": "cooldown_active"})
            continue
        if ev.error is not None or not ev.parity_ok:
            _penalize(ev)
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
            _penalize(ev)
            rejected.append({"uid": ev.uid, "hotkey": ev.hotkey, "task_id": task_id, "reason": reason})
            continue
        if ev.champion_costs:
            ch_ok, _, _, ch_reason = compute_log_gain(ev.champion_costs, ev.cand_costs, delta_floor=delta_floor)
            if not ch_ok:
                ev.no_regression_ok = False
                _penalize(ev)
                rejected.append({"uid": ev.uid, "hotkey": ev.hotkey, "task_id": task_id, "reason": f"champion_{ch_reason}"})
                continue
        eligible.append(ev)

    # Sort chronologically by commit_block (then highest gain, then commit_hash) so an
    # earlier commit cannot be undercut by a later slightly-inferior submission, while
    # sequential frontier advances telescope identically for 1 or N UIDs.
    eligible.sort(key=lambda e: (e.commit_block, -e.mean_log_gain, e.commit_hash))

    with decimal.localcontext(_CONSENSUS_DEC_CTX):
        running_frontier_dec = _quant12(_dec(prior_frontier))
        running_frontier = float(running_frontier_dec)
        tick_dec = _dec(tick_eps)
        running_champion_costs: list[int] | None = None
        advances: list[FrontierAdvance] = []

        for ev in eligible:
            ev_gain_dec = _quant12(_dec(ev.mean_log_gain))
            raw_delta_dec = _quant12(_CONSENSUS_DEC_CTX.subtract(ev_gain_dec, running_frontier_dec))
            clears_tick = raw_delta_dec >= tick_dec
            if clears_tick and running_champion_costs is not None:
                intra_ok, _, _, intra_reason = compute_log_gain(
                    running_champion_costs, ev.cand_costs, delta_floor=delta_floor
                )
                if not intra_ok:
                    ev.no_regression_ok = False
                    _penalize(ev)
                    rejected.append(
                        {
                            "uid": ev.uid,
                            "hotkey": ev.hotkey,
                            "task_id": task_id,
                            "reason": f"intra_epoch_champion_{intra_reason}",
                        }
                    )
                    continue
            # A paid resubmission faces the same chronological comparisons,
            # but it can never earn another advance or move the frontier.
            if paid_binaries is not None and ev.wasm_hash in paid_binaries:
                rejected.append({"uid": ev.uid, "hotkey": ev.hotkey, "task_id": task_id, "reason": "previously_paid_binary"})
                continue
            if clears_tick:
                speedup_dec = _quant12(_CONSENSUS_DEC_CTX.exp(ev_gain_dec))
                adv = FrontierAdvance(
                    epoch=epoch,
                    task_id=task_id,
                    uid=ev.uid,
                    hotkey=ev.hotkey,
                    commit_block=ev.commit_block,
                    commit_hash=ev.commit_hash,
                    artifact_hash=ev.artifact_hash,
                    wasm_sha256=ev.wasm_hash,
                    prev_frontier=float(running_frontier_dec),
                    new_frontier=float(ev_gain_dec),
                    delta=float(raw_delta_dec),
                    mean_log_gain=float(ev_gain_dec),
                    mean_speedup=float(speedup_dec),
                    bounty_weight=task_bounty_weight,
                )
                advances.append(adv)
                running_frontier_dec = ev_gain_dec
                running_frontier = float(running_frontier_dec)
                running_champion_costs = list(ev.cand_costs)
            else:
                rejected.append({
                    "uid": ev.uid,
                    "hotkey": ev.hotkey,
                    "task_id": task_id,
                    "reason": f"below_frontier_or_tick(gain={ev.mean_log_gain:.5f},frontier={running_frontier:.5f})",
                })

    return running_frontier, advances, rejected, cd


def canonical_simplex_weights(
    weights: dict[int, float],
    sorted_uids: list[int],
    scale: int = 1_000_000,
) -> dict[int, float]:
    """Deterministic decimal largest-remainder rounding isolated from ambient decimal context."""
    ctx = _CONSENSUS_DEC_CTX
    with decimal.localcontext(ctx):
        zero = decimal.Decimal(0)
        raw_d: dict[int, decimal.Decimal] = {}
        tot_d = zero
        for u in sorted_uids:
            v = _dec(weights.get(u, 0.0))
            if v < zero:
                v = zero
            raw_d[u] = v
            tot_d = ctx.add(tot_d, v)
        if tot_d <= zero:
            return {u: (1.0 if u == sorted_uids[0] else 0.0) for u in sorted_uids} if sorted_uids else {}
        scale_d = decimal.Decimal(int(scale))
        scaled_d = {u: ctx.multiply(ctx.divide(raw_d[u], tot_d), scale_d) for u in sorted_uids}
        floors = {
            u: int(scaled_d[u].to_integral_value(rounding=decimal.ROUND_FLOOR, context=ctx))
            for u in sorted_uids
        }
        rem = int(scale) - sum(floors.values())
        if rem > 0:
            for u in sorted(
                sorted_uids,
                key=lambda k: (ctx.minus(ctx.subtract(scaled_d[k], decimal.Decimal(floors[k]))), k),
            )[:rem]:
                floors[u] += 1
        decimals = max(0, int(round(math.log10(scale))))
        q = ctx.power(decimal.Decimal(10), decimal.Decimal(-decimals))
        return {
            u: float(
                ctx.divide(decimal.Decimal(floors[u]), scale_d).quantize(
                    q, rounding=decimal.ROUND_HALF_EVEN, context=ctx
                )
            )
            for u in sorted_uids
        }


def encode_u16_weights(
    weights: dict[int, float],
    sorted_uids: list[int],
) -> tuple[list[int], list[int]]:
    """Bit-exact Subtensor u16 weight encoding matching bittensor==11.3.8 `intents.weights.normalize`.

    Uses exact IEEE-754 binary64 `(w / max_w) * 65535.0` half-even rounding so sealed u16
    vectors match `bittensor.intents.weights.normalize` bit-for-bit on every float boundary
    (e.g. `0.6, 0.1, 0.3 -> [65535, 10923, 32768]`).
    """
    raw = {u: max(0.0, float(weights.get(u, 0.0))) for u in sorted_uids}
    top = max(raw.values()) if raw else 0.0
    if top <= 0.0 or not sorted_uids:
        return [], []
    uids_out: list[int] = []
    vals_out: list[int] = []
    for u in sorted_uids:
        val = int(round((raw[u] / top) * 65535.0))
        if val != 0:
            uids_out.append(int(u))
            vals_out.append(val)
    return uids_out, vals_out


def verify_u16_wire_parity(
    weights: dict[int, float],
    sorted_uids: list[int],
    sealed_u16: dict[str, Any] | None = None,
    *,
    require_sealed: bool = True,
    require_sdk_check: bool = False,
) -> tuple[list[int], list[int]]:
    """Verify unique in-range integer UIDs, exact 1_000_000-unit canonical simplex weights,
    strict integer sealed u16 entries (no coercion), and bit-exact parity with both
    `encode_u16_weights` and pinned `bittensor.intents.weights.normalize`.
    """
    if not sorted_uids:
        raise ValueError("empty_or_zero_weight_vector:no_uids")
    seen_uids: set[int] = set()
    raw_vals: list[float] = []
    total_units = 0
    ctx = _CONSENSUS_DEC_CTX
    with decimal.localcontext(ctx):
        scale_d = decimal.Decimal(1_000_000)
        for u in sorted_uids:
            if isinstance(u, bool) or not isinstance(u, int) or not (0 <= u <= 65535):
                raise ValueError(f"invalid_uid_value:{u!r}")
            if u in seen_uids:
                raise ValueError(f"duplicate_uid_value:{u}")
            seen_uids.add(u)
            raw_v = weights.get(u, 0.0)
            if isinstance(raw_v, bool) or not isinstance(raw_v, (int, float)):
                raise ValueError(f"invalid_weight_type:uid={u}:val={raw_v!r}")
            v = float(raw_v)
            if not math.isfinite(v) or v < 0.0:
                raise ValueError(f"invalid_weight_value:uid={u}:val={v}")
            scaled_d = ctx.multiply(_dec(v), scale_d)
            units_int = int(scaled_d.to_integral_value(rounding=decimal.ROUND_HALF_EVEN, context=ctx))
            if scaled_d != decimal.Decimal(units_int) or units_int < 0 or units_int > 1_000_000:
                raise ValueError(f"off_grid_simplex_weight:uid={u}:val={v}")
            total_units += units_int
            raw_vals.append(v)
    if total_units == 0:
        raise ValueError("empty_or_zero_weight_vector:all_zero")
    if total_units != 1_000_000:
        raise ValueError(f"non_simplex_weight_vector:units={total_units}!=1000000")

    enc_uids, enc_vals = encode_u16_weights(weights, sorted_uids)
    if not enc_uids or len(enc_uids) != len(enc_vals):
        raise ValueError("empty_or_zero_weight_vector:empty_u16")

    if require_sealed:
        if not isinstance(sealed_u16, dict) or not sealed_u16.get("uids") or not sealed_u16.get("values"):
            raise ValueError("wire_u16_sealed_missing_or_empty")
    if sealed_u16 is not None:
        raw_s_uids = sealed_u16.get("uids")
        raw_s_vals = sealed_u16.get("values")
        if not isinstance(raw_s_uids, list) or not isinstance(raw_s_vals, list):
            raise ValueError("wire_u16_sealed_invalid_type")
        s_uids: list[int] = []
        s_vals: list[int] = []
        for x in raw_s_uids:
            if isinstance(x, bool) or not isinstance(x, int) or not (0 <= x <= 65535):
                raise ValueError(f"wire_u16_invalid_uid_entry:{x!r}")
            s_uids.append(x)
        for x in raw_s_vals:
            if isinstance(x, bool) or not isinstance(x, int) or not (0 <= x <= 65535):
                raise ValueError(f"wire_u16_invalid_val_entry:{x!r}")
            s_vals.append(x)
        if s_uids != enc_uids or s_vals != enc_vals:
            raise ValueError(
                f"wire_u16_parity_mismatch:sealed=({s_uids},{s_vals})!=encoded=({enc_uids},{enc_vals})"
            )

    try:
        from bittensor.intents.weights import normalize as bt_normalize
    except Exception:
        if require_sdk_check:
            raise RuntimeError("bittensor_normalizer_unavailable_for_live_parity_check")
        return enc_uids, enc_vals

    sdk_uids, sdk_vals = bt_normalize(sorted_uids, raw_vals)
    if [int(x) for x in sdk_uids] != enc_uids or [int(x) for x in sdk_vals] != enc_vals:
        raise ValueError(
            f"wire_u16_sdk_parity_mismatch:sdk=({list(sdk_uids)},{list(sdk_vals)})!=encoded=({enc_uids},{enc_vals})"
        )
    return enc_uids, enc_vals


def parse_and_verify_manifest_weights(
    raw_weights: Any,
    sealed_u16: dict[str, Any] | None = None,
    *,
    require_sealed: bool = True,
    require_sdk_check: bool = False,
) -> tuple[list[int], list[float], list[int], list[int]]:
    """Validate canonical JSON UID keys and raw numeric weight values BEFORE any float/int coercion.

    Rejects booleans, numeric strings, non-canonical UID keys (e.g. '01', ' 1', '-1'), duplicate UIDs,
    off-grid simplex weights, and wire u16 mismatches; converts to SDK binary64 ONLY after validation.
    """
    if not isinstance(raw_weights, dict) or not raw_weights:
        raise ValueError("empty_or_zero_weight_vector:missing_weights_dict")
    validated_map: dict[int, float] = {}
    for raw_k, raw_v in raw_weights.items():
        if isinstance(raw_k, str):
            if not raw_k.isascii() or not raw_k.isdigit() or (len(raw_k) > 1 and raw_k.startswith("0")):
                raise ValueError(f"invalid_uid_key:{raw_k!r}")
            uid = int(raw_k)
        elif not isinstance(raw_k, bool) and isinstance(raw_k, int):
            uid = raw_k
        else:
            raise ValueError(f"invalid_uid_key:{raw_k!r}")
        if not (0 <= uid <= 65535):
            raise ValueError(f"invalid_uid_value:{uid!r}")
        if uid in validated_map:
            raise ValueError(f"duplicate_uid_value:{uid}")
        if isinstance(raw_v, bool) or not isinstance(raw_v, (int, float)):
            raise ValueError(f"invalid_weight_type:uid={uid}:val={raw_v!r}")
        validated_map[uid] = float(raw_v)
    sorted_uids = sorted(validated_map.keys())
    u16_uids, u16_vals = verify_u16_wire_parity(
        validated_map,
        sorted_uids,
        sealed_u16,
        require_sealed=require_sealed,
        require_sdk_check=require_sdk_check,
    )
    ordered_floats = [validated_map[u] for u in sorted_uids]
    return sorted_uids, ordered_floats, u16_uids, u16_vals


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

    Uses exact 28-digit IEEE-754 decimal arithmetic under an isolated local context so identical
    histories produce bit-identical scores and weights regardless of ambient caller context,
    Python version, or CPU architecture.
    """
    ctx = _CONSENSUS_DEC_CTX
    with decimal.localcontext(ctx):
        zero = decimal.Decimal(0)
        one = decimal.Decimal(1)
        active_sorted = sorted(uid for uid in set(active_uids) if uid != burn_uid)
        active_set = set(active_sorted)
        scores_d: dict[int, decimal.Decimal] = {uid: zero for uid in active_sorted}
        hk_to_uid: dict[str, int] | None = None
        if active_hotkeys is not None:
            hk_to_uid = {hk: uid for uid, hk in active_hotkeys.items() if uid in active_set and hk}

        decay_d = _dec(decay)
        ordered_advs = sorted(
            history_advances,
            key=lambda a: (int(a.epoch), str(a.task_id), int(a.commit_block), str(a.commit_hash), str(a.hotkey)),
        )
        for adv in ordered_advs:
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
            b_t = _dec(adv.bounty_weight) if adv.bounty_weight is not None else _dec(task_weights.get(adv.task_id, 0.0))
            if b_t <= zero:
                continue
            age = int(current_epoch) - int(adv.epoch)
            decay_factor = ctx.power(decay_d, decimal.Decimal(age))
            contrib = ctx.multiply(ctx.multiply(b_t, _dec(adv.delta)), decay_factor)
            scores_d[target_uid] = ctx.add(scores_d.get(target_uid, zero), contrib)

        total_s_d = zero
        for uid in active_sorted:
            total_s_d = ctx.add(total_s_d, scores_d[uid])
        s_target_d = _dec(s_target)
        scores = {uid: float(_quant12(scores_d[uid])) for uid in active_sorted}
        if total_s_d <= zero or s_target_d <= zero:
            weights = {uid: 0.0 for uid in active_uids}
            weights[burn_uid] = 1.0
            return scores, weights, 1.0

        ratio_d = ctx.divide(total_s_d, s_target_d)
        capped_d = one if ratio_d >= one else ratio_d
        w_burn_d = _quant12(ctx.subtract(one, capped_d))
        miner_pool_d = ctx.subtract(one, w_burn_d)
        weights = {uid: 0.0 for uid in active_uids}
        weights[burn_uid] = float(w_burn_d)
        for uid in active_sorted:
            w_uid = _quant12(ctx.multiply(miner_pool_d, ctx.divide(scores_d[uid], total_s_d)))
            weights[uid] = float(w_uid)

        return scores, weights, float(w_burn_d)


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
