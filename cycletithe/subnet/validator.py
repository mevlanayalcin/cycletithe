"""CycleTithe Validator: Drand-seeded WASM evaluation, SQLite audit log, and weights."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sqlite3
import time
from pathlib import Path
from typing import Any, Callable

import httpx

from cycletithe.meter import DeterministicWasmMeter, verify_reference_startup
from cycletithe.sandbox import SandboxBuildError, SandboxSecurityError, compile_kernel_to_wasm
from cycletithe.scoring import (
    FrontierAdvance,
    MinerEvalResult,
    compute_log_gain,
    compute_validator_digest,
    derive_epoch_seed,
    fingerprint_artifact,
    score_epoch_deltas,
    update_ledger_and_weights,
    verify_commit_hash,
)
from cycletithe.subnet.chain import CycleTitheChainClient, fetch_drand_beacon
from cycletithe.subnet.protocol import CommitPayload, RevealPayload
from cycletithe.tasks import CONTRACTS_PATH, TaskSpec, load_tasks


class CycleTitheValidator:
    """Bittensor validator enforcing verifiable WASM frontier improvements."""

    def __init__(
        self,
        chain: CycleTitheChainClient,
        wallet: Any = None,
        db_path: Path | str = "/tmp/cycletithe_validator.db",
        s_target: float = 2.0,
        decay: float = 0.97,
        tick_eps: float = 0.005,
        delta_floor: float = 0.02,
        cooldown_epochs: int = 2,
        burn_uid: int = 0,
        tasks_root: Path | None = None,
        cache_dir: Path | str | None = None,
        local_axon_host_map: dict[str, str] | None = None,
    ) -> None:
        self.chain = chain
        self.wallet = wallet
        self.validator_hotkey = (
            wallet.hotkey.ss58_address if wallet is not None else "validator-offline"
        )
        self.db_path = Path(db_path)
        self.s_target = float(s_target)
        self.decay = float(decay)
        self.tick_eps = float(tick_eps)
        self.delta_floor = float(delta_floor)
        self.cooldown_epochs = int(cooldown_epochs)
        self.burn_uid = int(burn_uid)
        self.local_axon_host_map = dict(local_axon_host_map or {})
        self.cache_dir = (
            Path(cache_dir)
            if cache_dir is not None
            else (Path(__file__).resolve().parent.parent.parent / ".cache_wasm")
        )

        self.tasks: dict[str, TaskSpec] = (
            load_tasks(tasks_root) if tasks_root is not None else load_tasks()
        )
        self.meter = DeterministicWasmMeter()
        self.ref_wasm: dict[str, bytes] = {}
        self.champion_wasm: dict[str, bytes] = {}
        self.prior_frontiers: dict[str, float] = {tid: 0.0 for tid in self.tasks}
        self.cooldowns: dict[str, dict[int, int]] = {tid: {} for tid in self.tasks}
        self.history_advances: list[FrontierAdvance] = []
        self.seen_commit_hashes: set[str] = set()

        self._init_db()
        self._hydrate_from_db()

    def _init_db(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.db_path) as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS epochs (
                    epoch INTEGER PRIMARY KEY,
                    drand_round INTEGER,
                    drand_sig TEXT,
                    audit_digest TEXT,
                    w_burn REAL,
                    receipt_json TEXT,
                    created_at REAL
                );
                CREATE TABLE IF NOT EXISTS evaluations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    epoch INTEGER,
                    task_id TEXT,
                    uid INTEGER,
                    hotkey TEXT,
                    commit_hash TEXT,
                    parity_ok INTEGER,
                    mean_log_gain REAL,
                    min_log_gain REAL,
                    accepted_gate INTEGER,
                    reject_reason TEXT,
                    cand_costs_json TEXT,
                    cand_fuel_sum INTEGER,
                    ref_fuel_sum INTEGER,
                    peak_pages INTEGER
                );
                CREATE TABLE IF NOT EXISTS advances (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    epoch INTEGER,
                    task_id TEXT,
                    uid INTEGER,
                    hotkey TEXT,
                    commit_block INTEGER DEFAULT 0,
                    artifact_hash TEXT DEFAULT '',
                    delta REAL,
                    commit_hash TEXT,
                    prev_frontier REAL,
                    new_frontier REAL
                );
                CREATE TABLE IF NOT EXISTS cooldowns (
                    task_id TEXT,
                    uid INTEGER,
                    remaining INTEGER,
                    PRIMARY KEY (task_id, uid)
                );
                CREATE TABLE IF NOT EXISTS champions (
                    task_id TEXT PRIMARY KEY,
                    wasm_bytes BLOB
                );
                CREATE TABLE IF NOT EXISTS weights_history (
                    epoch INTEGER,
                    uid INTEGER,
                    weight REAL,
                    PRIMARY KEY (epoch, uid)
                );
                """
            )

    def _hydrate_from_db(self) -> None:
        """Recover ledger history, frontiers, cooldowns, champions, and seen commits after restart."""
        with sqlite3.connect(self.db_path) as conn:
            for row in conn.execute(
                """
                SELECT epoch, task_id, uid, hotkey, commit_block, artifact_hash,
                       delta, commit_hash, prev_frontier, new_frontier
                FROM advances ORDER BY id ASC
                """
            ):
                ep, tid, uid, hk, blk, art, delta, chash, prev_f, new_f = row
                self.history_advances.append(
                    FrontierAdvance(
                        epoch=int(ep),
                        task_id=str(tid),
                        uid=int(uid),
                        hotkey=str(hk),
                        commit_block=int(blk or 0),
                        commit_hash=str(chash),
                        artifact_hash=str(art or ""),
                        prev_frontier=float(prev_f),
                        new_frontier=float(new_f),
                        delta=float(delta),
                        mean_log_gain=float(new_f),
                        mean_speedup=math.exp(float(new_f)),
                    )
                )
                if tid in self.prior_frontiers:
                    self.prior_frontiers[tid] = max(self.prior_frontiers[tid], float(new_f))

            for (chash,) in conn.execute("SELECT DISTINCT commit_hash FROM evaluations"):
                if chash:
                    self.seen_commit_hashes.add(str(chash))

            for tid, uid, rem in conn.execute("SELECT task_id, uid, remaining FROM cooldowns"):
                if tid in self.cooldowns and int(rem) > 0:
                    self.cooldowns[tid][int(uid)] = int(rem)

            for tid, blob in conn.execute("SELECT task_id, wasm_bytes FROM champions"):
                if tid in self.tasks and blob:
                    self.champion_wasm[str(tid)] = bytes(blob)

    def startup_check(self) -> dict[str, str]:
        """Compile reference kernels and verify pinned contract hashes and determinism."""
        contracts: dict[str, Any] = {}
        if CONTRACTS_PATH.exists():
            contracts = json.loads(CONTRACTS_PATH.read_text(encoding="utf-8"))
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        hashes: dict[str, str] = {}
        for tid, tspec in self.tasks.items():
            ref_bytes = tspec.reference_kernel_bytes()
            wasm = compile_kernel_to_wasm(tspec.task_dir, ref_bytes, cache_dir=self.cache_dir)
            ref_file = self.cache_dir / f"{tid}_canonical_ref.wasm"
            ref_file.write_bytes(wasm)
            actual_sha = hashlib.sha256(wasm).hexdigest()
            expected_sha = contracts.get(tid, {}).get("canonical_ref_wasm_sha256")
            if expected_sha:
                actual_sha = verify_reference_startup(ref_file, expected_sha)
            sample_inputs = tspec.generate_inputs(derive_epoch_seed("00" * 32, tid), 4)
            ok, _, _, _, _, _, _, err = self.meter.evaluate_candidate(
                wasm, wasm, sample_inputs, contract=tspec.contract
            )
            if not ok or err is not None:
                raise RuntimeError(f"Reference self-check failed on {tid}: {err}")
            self.ref_wasm[tid] = wasm
            self.champion_wasm.setdefault(tid, wasm)
            hashes[tid] = actual_sha
        return hashes

    def _resolve_reveal_url(self, endpoint_url: str, commit_hash: str) -> str:
        base = endpoint_url.rstrip("/")
        for pub_host, local_host in self.local_axon_host_map.items():
            if f"://{pub_host}:" in base or base.endswith(f"://{pub_host}"):
                base = base.replace(f"://{pub_host}", f"://{local_host}", 1)
                break
        return f"{base}/reveal/{commit_hash}"

    def _fetch_reveal_http(
        self,
        commit: CommitPayload,
        axon_endpoints: dict[str, str] | None = None,
    ) -> RevealPayload | None:
        endpoint = commit.endpoint_url or (axon_endpoints or {}).get(commit.hotkey, "")
        if not endpoint:
            return None
        url = self._resolve_reveal_url(endpoint, commit.commit_hash)
        try:
            resp = httpx.get(url, timeout=5.0)
            if resp.status_code != 200:
                return None
            return RevealPayload(**resp.json())
        except Exception:
            return None

    def run_epoch(
        self,
        epoch: int,
        drand_beacon: dict[str, Any] | None = None,
        reveals: dict[str, RevealPayload] | None = None,
        reveal_fetcher: Callable[[CommitPayload], RevealPayload | None] | None = None,
        active_uids: list[int] | None = None,
        active_hotkeys: dict[int, str] | None = None,
        axon_endpoints: dict[str, str] | None = None,
        commit_deadline_block: int | None = None,
        pinned_drand_round: int | None = None,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Execute 6-phase deterministic CycleTithe epoch and persist SQLite records."""
        if not self.ref_wasm:
            self.startup_check()

        if (active_uids is None or active_hotkeys is None) and not self.chain.offline:
            meta = self.chain.read_metagraph()
            if active_uids is None:
                active_uids = meta["active_uids"]
            if active_hotkeys is None:
                active_hotkeys = meta["active_hotkeys"]
            if axon_endpoints is None:
                axon_endpoints = meta["axon_endpoints"]

        hk_to_uid = {hk: u for u, hk in (active_hotkeys or {}).items()}
        all_commits = self.chain.read_commitments(
            hotkeys_to_uids=hk_to_uid or None,
            axon_endpoints=axon_endpoints,
        )
        commits = [c for c in all_commits if c.epoch == epoch]
        target_round = pinned_drand_round
        if drand_beacon is None and target_round is None and commit_deadline_block is not None and not self.chain.offline:
            target_round = self.chain.pin_drand_round_for_block(commit_deadline_block)
        beacon = drand_beacon or fetch_drand_beacon(
            offline=self.chain.offline,
            epoch_hint=epoch,
            target_round=target_round,
        )
        sig_hex = str(beacon["signature"])

        uid_set = set(active_uids or [])
        uid_set.add(self.burn_uid)
        for c in commits:
            uid_set.add(c.uid)
        sorted_uids = sorted(uid_set)

        evals_by_task: dict[str, list[MinerEvalResult]] = {tid: [] for tid in self.tasks}
        eval_wasm_map: dict[tuple[str, str], bytes] = {}
        inputs_by_task: dict[str, list[bytes]] = {}
        ref_stats_by_task: dict[str, list[Any]] = {}
        champ_costs_by_task: dict[str, list[int] | None] = {tid: None for tid in self.tasks}
        cost_matrix: dict[str, Any] = {tid: {} for tid in self.tasks}
        eval_rows: list[dict[str, Any]] = []
        pre_rejections: list[dict[str, Any]] = []

        for tid, tspec in self.tasks.items():
            self.cooldowns[tid] = {u: c - 1 for u, c in self.cooldowns[tid].items() if c > 1}
            seed = derive_epoch_seed(sig_hex, tid)
            inputs_by_task[tid] = tspec.generate_inputs(seed, 12)
            ref_stats_by_task[tid] = self.meter.evaluate_reference_batch(
                self.ref_wasm[tid], inputs_by_task[tid], contract=tspec.contract
            )
            champ = self.champion_wasm.get(tid, self.ref_wasm[tid])
            if champ != self.ref_wasm[tid]:
                ch_ok, ch_rc, ch_cc, _, _, _, _, ch_err = self.meter.evaluate_candidate(
                    self.ref_wasm[tid],
                    champ,
                    inputs_by_task[tid],
                    contract=tspec.contract,
                    ref_stats=ref_stats_by_task[tid],
                )
                if ch_ok and ch_err is None:
                    # Always preserve champion costs for the dual tail gate whenever parity passes,
                    # and floor effective frontier at 0.0 so no miner farms negative-baseline deltas.
                    champ_costs_by_task[tid] = list(ch_cc)
                    _, ch_mg, _, _ = compute_log_gain(ch_rc, ch_cc, delta_floor=self.delta_floor)
                    self.prior_frontiers[tid] = max(0.0, ch_mg)

        for c in commits:
            if c.task_id not in self.tasks:
                continue
            if c.commit_hash in self.seen_commit_hashes:
                pre_rejections.append(
                    {"uid": c.uid, "hotkey": c.hotkey, "task_id": c.task_id, "reason": "duplicate_commit_hash"}
                )
                continue
            if commit_deadline_block is not None and c.commit_block > commit_deadline_block:
                self.cooldowns[c.task_id][c.uid] = self.cooldown_epochs
                pre_rejections.append(
                    {"uid": c.uid, "hotkey": c.hotkey, "task_id": c.task_id, "reason": "late_commit_after_deadline"}
                )
                continue

            tspec = self.tasks[c.task_id]
            inputs = inputs_by_task[c.task_id]

            rev: RevealPayload | None = None
            if reveals is not None and c.commit_hash in reveals:
                rev = reveals[c.commit_hash]
            elif reveal_fetcher is not None:
                rev = reveal_fetcher(c)
            else:
                rev = self._fetch_reveal_http(c, axon_endpoints=axon_endpoints)

            if rev is None:
                self.cooldowns[c.task_id][c.uid] = self.cooldown_epochs
                pre_rejections.append({"uid": c.uid, "hotkey": c.hotkey, "task_id": c.task_id, "reason": "missing_reveal"})
                continue

            patch_bytes = rev.kernel_rs.encode("utf-8")
            salt_bytes = rev.salt.encode("utf-8")
            if not verify_commit_hash(c.commit_hash, patch_bytes, c.hotkey, salt_bytes):
                self.cooldowns[c.task_id][c.uid] = self.cooldown_epochs
                pre_rejections.append({"uid": c.uid, "hotkey": c.hotkey, "task_id": c.task_id, "reason": "commit_mismatch"})
                continue

            self.seen_commit_hashes.add(c.commit_hash)
            try:
                cand_wasm = compile_kernel_to_wasm(tspec.task_dir, patch_bytes, cache_dir=self.cache_dir)
            except (SandboxSecurityError, SandboxBuildError) as exc:
                self.cooldowns[c.task_id][c.uid] = self.cooldown_epochs
                pre_rejections.append({"uid": c.uid, "hotkey": c.hotkey, "task_id": c.task_id, "reason": f"sandbox:{exc}"})
                continue

            wasm_sha = hashlib.sha256(cand_wasm).hexdigest()
            art_sha = fingerprint_artifact(patch_bytes)
            ok, ref_c, cand_c, ref_f, cand_f, peak_p, grows, err = self.meter.evaluate_candidate(
                self.ref_wasm[c.task_id],
                cand_wasm,
                inputs,
                contract=tspec.contract,
                ref_stats=ref_stats_by_task[c.task_id],
            )
            no_reg = False
            mean_g = 0.0
            min_g = 0.0
            reject_reason = err
            if ok and err is None:
                no_reg, mean_g, min_g, g_reason = compute_log_gain(ref_c, cand_c, delta_floor=self.delta_floor)
                if not no_reg:
                    reject_reason = g_reason
                elif champ_costs_by_task[c.task_id]:
                    ch_ok, _, _, ch_reason = compute_log_gain(
                        champ_costs_by_task[c.task_id], cand_c, delta_floor=self.delta_floor
                    )
                    if not ch_ok:
                        no_reg = False
                        reject_reason = f"champion_{ch_reason}"

            cost_matrix[c.task_id][str(c.uid)] = list(cand_c)
            res = MinerEvalResult(
                uid=c.uid,
                hotkey=c.hotkey,
                task_id=c.task_id,
                epoch=epoch,
                commit_block=c.commit_block,
                commit_hash=c.commit_hash,
                artifact_hash=art_sha,
                wasm_hash=wasm_sha,
                parity_ok=bool(ok and err is None),
                ref_costs=list(ref_c),
                cand_costs=list(cand_c),
                ref_fuels=list(ref_f),
                cand_fuels=list(cand_f),
                peak_pages=peak_p,
                grow_calls=grows,
                error=err,
                mean_log_gain=mean_g,
                min_log_gain=min_g,
                no_regression_ok=no_reg,
                champion_costs=champ_costs_by_task[c.task_id],
            )
            eval_wasm_map[(c.task_id, c.commit_hash)] = cand_wasm
            evals_by_task[c.task_id].append(res)
            eval_rows.append(
                {
                    "task_id": c.task_id,
                    "uid": c.uid,
                    "hotkey": c.hotkey,
                    "commit_hash": c.commit_hash,
                    "parity_ok": int(res.parity_ok),
                    "mean_log_gain": round(res.mean_log_gain, 6),
                    "min_log_gain": round(res.min_log_gain, 6),
                    "accepted_gate": int(reject_reason is None),
                    "reject_reason": reject_reason,
                    "cand_costs": list(cand_c),
                    "cand_fuel_sum": sum(cand_f),
                    "ref_fuel_sum": sum(ref_f),
                    "peak_pages": peak_p,
                }
            )

        epoch_advances: list[FrontierAdvance] = []
        epoch_rejections = list(pre_rejections)
        for tid in sorted(self.tasks):
            new_f, advs, rej, updated_cd = score_epoch_deltas(
                prior_frontier=self.prior_frontiers[tid],
                evals=evals_by_task[tid],
                epoch=epoch,
                task_id=tid,
                tick_eps=self.tick_eps,
                delta_floor=self.delta_floor,
                cooldown_epochs=self.cooldown_epochs,
                cooldowns=self.cooldowns[tid],
            )
            self.prior_frontiers[tid] = new_f
            self.cooldowns[tid] = updated_cd
            if advs:
                self.champion_wasm[tid] = eval_wasm_map[(tid, advs[-1].commit_hash)]
            epoch_advances.extend(advs)
            epoch_rejections.extend(rej)

        # Keep history_advances strictly idempotent per epoch (no double-credit on re-run)
        self.history_advances = [a for a in self.history_advances if a.epoch != epoch]
        self.history_advances.extend(epoch_advances)

        task_weights = {tid: t.bounty_weight for tid, t in self.tasks.items()}
        _, weights, w_burn = update_ledger_and_weights(
            history_advances=self.history_advances,
            task_weights=task_weights,
            active_uids=sorted_uids,
            current_epoch=epoch,
            decay=self.decay,
            s_target=self.s_target,
            burn_uid=self.burn_uid,
            active_hotkeys=active_hotkeys,
        )

        audit_digest = compute_validator_digest(self.validator_hotkey, cost_matrix)
        ordered_weights = [weights.get(u, 0.0) for u in sorted_uids]
        submit_res = self.chain.submit_weights(self.wallet, sorted_uids, ordered_weights, dry_run=dry_run)

        adv_dicts = [
            {
                "epoch": a.epoch,
                "task_id": a.task_id,
                "uid": a.uid,
                "hotkey": a.hotkey,
                "commit_block": a.commit_block,
                "artifact_hash": a.artifact_hash,
                "delta": round(a.delta, 6),
                "commit_hash": a.commit_hash,
                "prev_frontier": round(a.prev_frontier, 5),
                "new_frontier": round(a.new_frontier, 5),
            }
            for a in epoch_advances
        ]
        # Deterministic largest-remainder rounding to 6 decimals so exported simplex sums to 1.000000
        scaled_w = {u: max(0.0, float(weights[u])) * 1_000_000.0 for u in sorted_uids}
        floor_w = {u: int(scaled_w[u]) for u in sorted_uids}
        rem_units = 1_000_000 - sum(floor_w.values())
        if rem_units > 0:
            for u in sorted(sorted_uids, key=lambda k: (-(scaled_w[k] - floor_w[k]), k))[:rem_units]:
                floor_w[u] += 1
        rounded_weights = {str(u): round(floor_w[u] / 1_000_000.0, 6) for u in sorted_uids}

        summary = {
            "epoch": epoch,
            "validator_hotkey": self.validator_hotkey,
            "drand": beacon,
            "audit_digest": audit_digest,
            "cost_matrix": cost_matrix,
            "w_burn": round(w_burn, 6),
            "weights": rounded_weights,
            "advances": adv_dicts,
            "rejections": epoch_rejections,
            "evaluations": eval_rows,
            "submit_result": submit_res,
        }

        self._persist_epoch(summary)
        return summary

    def _persist_epoch(self, summary: dict[str, Any]) -> None:
        epoch = int(summary["epoch"])
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("DELETE FROM evaluations WHERE epoch = ?", (epoch,))
            conn.execute("DELETE FROM advances WHERE epoch = ?", (epoch,))
            conn.execute("DELETE FROM weights_history WHERE epoch = ?", (epoch,))
            conn.execute(
                """
                INSERT OR REPLACE INTO epochs (epoch, drand_round, drand_sig, audit_digest, w_burn, receipt_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    epoch,
                    int(summary["drand"]["round"]),
                    str(summary["drand"]["signature"]),
                    str(summary["audit_digest"]),
                    float(summary["w_burn"]),
                    json.dumps(summary, sort_keys=True),
                    time.time(),
                ),
            )
            for ev in summary["evaluations"]:
                conn.execute(
                    """
                    INSERT INTO evaluations (
                        epoch, task_id, uid, hotkey, commit_hash, parity_ok,
                        mean_log_gain, min_log_gain, accepted_gate, reject_reason,
                        cand_costs_json, cand_fuel_sum, ref_fuel_sum, peak_pages
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        epoch,
                        ev["task_id"],
                        ev["uid"],
                        ev["hotkey"],
                        ev["commit_hash"],
                        ev["parity_ok"],
                        ev["mean_log_gain"],
                        ev["min_log_gain"],
                        ev["accepted_gate"],
                        ev["reject_reason"],
                        json.dumps(ev["cand_costs"]),
                        ev["cand_fuel_sum"],
                        ev["ref_fuel_sum"],
                        ev["peak_pages"],
                    ),
                )
            for adv in summary["advances"]:
                conn.execute(
                    """
                    INSERT INTO advances (
                        epoch, task_id, uid, hotkey, commit_block, artifact_hash,
                        delta, commit_hash, prev_frontier, new_frontier
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        epoch,
                        adv["task_id"],
                        adv["uid"],
                        adv["hotkey"],
                        adv["commit_block"],
                        adv["artifact_hash"],
                        adv["delta"],
                        adv["commit_hash"],
                        adv["prev_frontier"],
                        adv["new_frontier"],
                    ),
                )
            conn.execute("DELETE FROM cooldowns")
            for tid, cd_map in self.cooldowns.items():
                for uid, rem in cd_map.items():
                    if rem > 0:
                        conn.execute(
                            "INSERT OR REPLACE INTO cooldowns (task_id, uid, remaining) VALUES (?, ?, ?)",
                            (tid, int(uid), int(rem)),
                        )
            for tid, wbytes in self.champion_wasm.items():
                conn.execute(
                    "INSERT OR REPLACE INTO champions (task_id, wasm_bytes) VALUES (?, ?)",
                    (tid, wbytes),
                )
            for uid_str, w in summary["weights"].items():
                conn.execute(
                    "INSERT OR REPLACE INTO weights_history (epoch, uid, weight) VALUES (?, ?, ?)",
                    (epoch, int(uid_str), float(w)),
                )


def main() -> None:
    parser = argparse.ArgumentParser(description="CycleTithe Validator Runner")
    parser.add_argument("--network", default="test")
    parser.add_argument("--netuid", type=int, default=673)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--epochs", type=int, default=1)
    parser.add_argument("--start-epoch", type=int, default=1)
    parser.add_argument("--drand-round", type=int, default=None)
    parser.add_argument("--commit-deadline-block", type=int, default=None)
    parser.add_argument("--wallet-name", default=None)
    parser.add_argument("--wallet-hotkey", default="default")
    parser.add_argument("--wallet-path", default="/home/dell/.bittensor/wallets")
    parser.add_argument("--local-axon-ip", default=None, help="Public IP to rewrite to 127.0.0.1 for local hairpin")
    parser.add_argument("--db-path", default="/tmp/cycletithe_validator.db")
    parser.add_argument("--export-live-json", default=None)
    parser.add_argument("--daemon", action="store_true")
    parser.add_argument("--interval-sec", type=int, default=1300)
    args = parser.parse_args()

    wallet = None
    if args.wallet_name and not args.offline:
        import bittensor as bt

        wallet = bt.Wallet(name=args.wallet_name, hotkey=args.wallet_hotkey, path=args.wallet_path)

    host_map = {args.local_axon_ip: "127.0.0.1"} if args.local_axon_ip else None
    chain = CycleTitheChainClient(network=args.network, netuid=args.netuid, offline=args.offline)
    val = CycleTitheValidator(chain=chain, wallet=wallet, db_path=args.db_path, local_axon_host_map=host_map)
    hashes = val.startup_check()
    print(f"Reference self-check passed ({len(hashes)} tasks): {hashes}", flush=True)

    if args.daemon:
        ep = int(args.start_epoch)
        while True:
            try:
                cur_blk = chain.current_block()
                res = val.run_epoch(
                    epoch=ep,
                    commit_deadline_block=cur_blk,
                    dry_run=args.dry_run or args.offline,
                )
                print(
                    json.dumps(
                        {
                            "epoch": ep,
                            "block": cur_blk,
                            "w_burn": res["w_burn"],
                            "advances": len(res["advances"]),
                            "weights": res["weights"],
                            "submit": res["submit_result"].get("extrinsic_id"),
                            "audit_digest": res["audit_digest"],
                        }
                    ),
                    flush=True,
                )
                if args.export_live_json:
                    Path(args.export_live_json).write_text(json.dumps(res, indent=2), encoding="utf-8")
                ep += 1
            except Exception as exc:
                print(f"[daemon-error] epoch={ep} {exc!r}", flush=True)
            time.sleep(max(30, int(args.interval_sec)))
    else:
        last_res: dict[str, Any] = {}
        for i in range(args.epochs):
            ep = args.start_epoch + i
            res = val.run_epoch(
                epoch=ep,
                commit_deadline_block=args.commit_deadline_block,
                pinned_drand_round=args.drand_round,
                dry_run=args.dry_run or args.offline,
            )
            last_res = res
            print(
                json.dumps(
                    {
                        "epoch": ep,
                        "w_burn": res["w_burn"],
                        "advances": len(res["advances"]),
                        "weights": res["weights"],
                        "submit": res["submit_result"].get("extrinsic_id"),
                        "audit_digest": res["audit_digest"],
                    }
                ),
                flush=True,
            )
        if args.export_live_json and last_res:
            Path(args.export_live_json).write_text(json.dumps(last_res, indent=2), encoding="utf-8")
    chain.close()


if __name__ == "__main__":
    main()
