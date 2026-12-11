"""CycleTithe Miner: optimization search, commitment posting, and HTTP reveal server."""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import json
import os
import threading
from pathlib import Path
from typing import Any

from cycletithe.meter import DeterministicWasmMeter
from cycletithe.sandbox import compile_kernel_to_wasm
from cycletithe.scoring import compute_log_gain, derive_epoch_seed, make_commit_hash
from cycletithe.subnet.chain import CycleTitheChainClient, epoch_schedule_window
from cycletithe.subnet.protocol import CommitPayload, RevealPayload, _HEX64_RE, create_miner_http_app
from cycletithe.subnet.validator import _atomic_write_json, default_state_dir
from cycletithe.subnet.window import load_committed_epoch_window, resolve_live_committed_window
from cycletithe.tasks import load_tasks


_STAGE_THREAD_LOCKS_GUARD = threading.Lock()
_STAGE_THREAD_LOCKS: dict[str, threading.Lock] = {}


@contextlib.contextmanager
def _per_hash_stage_lock(stage_dir: Path, commit_hash: str):
    """Serialize overlapping same-hash commit attempts across BOTH threads and processes
    through staging -> fresh height check -> on-chain post -> pre-post cleanup!
    """
    stage_dir.mkdir(parents=True, exist_ok=True)
    lock_path = (stage_dir / f".{commit_hash}.lock").resolve()
    key = str(lock_path)
    with _STAGE_THREAD_LOCKS_GUARD:
        tlock = _STAGE_THREAD_LOCKS.setdefault(key, threading.Lock())
    with tlock:
        with open(lock_path, "a+", encoding="utf-8") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)


def load_staged_reveal_by_hash(
    stage_dirs: Path | str | list[Path | str],
    commit_hash: str,
    *,
    hotkey: str | None = None,
) -> RevealPayload | None:
    """Look up a single durably staged phase-gated preimage by strictly-hex64 `commit_hash`."""
    norm = commit_hash.strip().lower()
    if not _HEX64_RE.match(norm):
        return None
    dirs = [Path(stage_dirs)] if isinstance(stage_dirs, (str, Path)) else [Path(d) for d in stage_dirs]
    for d in dirs:
        p = d / f"{norm}.json"
        if not p.exists() or not p.is_file():
            continue
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                continue
            if hotkey is not None and data.get("hotkey") != hotkey:
                continue
            rev = RevealPayload(**data)
            if rev.commit_hash == norm:
                return rev
        except Exception:
            continue
    return None


def load_staged_reveals(
    stage_dirs: Path | str | list[Path | str],
    *,
    hotkey: str | None = None,
) -> dict[str, RevealPayload]:
    """Reload durably staged phase-gated preimages from disk into a reveal store on restart."""
    dirs = [Path(stage_dirs)] if isinstance(stage_dirs, (str, Path)) else [Path(d) for d in stage_dirs]
    loaded: dict[str, RevealPayload] = {}
    for d in dirs:
        if not d.exists() or not d.is_dir():
            continue
        for p in sorted(d.glob("*.json")):
            stem = p.stem.lower()
            if not _HEX64_RE.match(stem):
                continue
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                if not isinstance(data, dict):
                    continue
                if hotkey is not None and data.get("hotkey") != hotkey:
                    continue
                rev = RevealPayload(**data)
                if rev.commit_hash != stem:
                    continue
                loaded[rev.commit_hash] = rev
            except Exception:
                continue
    return loaded

STRATEGY_MAP = {
    "honest_v1": "honest_v1",
    "honest_v2": "honest_v2",
    "sybil": "honest_v1",
    "copier": "honest_v1",
    "overfitter": "adversary_overfit",
    "wrong": "adversary_wrong",
    "memory_bomb": "adversary_memory_bomb",
}


class CycleTitheMiner:
    """Miner managing kernel selection/search, commit-hash posting, and reveal serving."""

    def __init__(
        self,
        uid: int,
        hotkey: str,
        chain: CycleTitheChainClient,
        strategy: str = "honest_v2",
        endpoint_url: str = "http://127.0.0.1:8091",
        tasks_root: Path | None = None,
        cache_dir: Path | str | None = None,
        reveal_stage_dir: Path | str | None = None,
    ) -> None:
        self.uid = int(uid)
        self.hotkey = hotkey
        self.chain = chain
        self.strategy = strategy
        self.endpoint_url = endpoint_url
        self.cache_dir = (
            Path(cache_dir)
            if cache_dir is not None
            else (Path(__file__).resolve().parent.parent.parent / ".cache_wasm")
        )
        self.reveal_stage_dir: Path | None = (
            Path(reveal_stage_dir)
            if reveal_stage_dir is not None
            else ((default_state_dir() / "miner_staged_reveals") if not self.chain.offline else None)
        )
        self.tasks = load_tasks(tasks_root) if tasks_root is not None else load_tasks()
        self.meter = DeterministicWasmMeter()
        self.reveal_store: dict[str, RevealPayload] = (
            load_staged_reveals(self.reveal_stage_dir, hotkey=self.hotkey)
            if self.reveal_stage_dir is not None
            else {}
        )

    def select_kernel(
        self,
        task_id: str,
        copied_kernel: bytes | None = None,
    ) -> bytes:
        """Select or locally benchmark candidate kernels for task_id."""
        tspec = self.tasks[task_id]
        if self.strategy == "copier" and copied_kernel is not None:
            return copied_kernel
        if self.strategy == "local_search":
            ref_bytes = tspec.reference_kernel_bytes()
            ref_wasm = compile_kernel_to_wasm(tspec.task_dir, ref_bytes, cache_dir=self.cache_dir)
            probe_inputs = tspec.generate_inputs(derive_epoch_seed("11" * 32, task_id), 6)
            best_bytes = ref_bytes
            best_gain = 0.0
            for cand_name in ("honest_v1", "honest_v2"):
                kbytes = tspec.miner_kernel_bytes(cand_name)
                cand_wasm = compile_kernel_to_wasm(tspec.task_dir, kbytes, cache_dir=self.cache_dir)
                ok, rc, cc, _, _, _, _, err = self.meter.evaluate_candidate(ref_wasm, cand_wasm, probe_inputs, contract=tspec.contract)
                if ok and err is None:
                    g_ok, mean_g, _, _ = compute_log_gain(rc, cc, delta_floor=0.02)
                    if g_ok and mean_g > best_gain:
                        best_gain = mean_g
                        best_bytes = kbytes
            return best_bytes

        variant = STRATEGY_MAP.get(self.strategy)
        if variant is None:
            raise ValueError(f"Unknown miner strategy: {self.strategy}")
        return tspec.miner_kernel_bytes(variant)

    def prepare_and_commit(
        self,
        task_id: str,
        epoch: int,
        wallet: Any = None,
        salt: str | None = None,
        commit_block: int | None = None,
        reveal_round: int | None = None,
        copied_kernel: bytes | None = None,
        reveal_after_block: int | None = None,
        use_domain_hash: bool = True,
        commit_window: tuple[int, int] | None = None,
        reveal_stage_dir: Path | str | None = None,
    ) -> tuple[CommitPayload, RevealPayload]:
        """Hash kernel with hotkey+salt, durably stage phase-gated reveal, verify fresh chain heights
        strictly before post (`cur_blk < deadline_block` live so next-block inclusion stays in window),
        and post on-chain commitment.
        """
        eff_stage_dir: Path | None = (
            Path(reveal_stage_dir) if reveal_stage_dir is not None else self.reveal_stage_dir
        )
        if not self.chain.offline:
            if reveal_after_block is None:
                raise ValueError("live_commit_requires_reveal_after_block")
            if commit_window is None:
                raise ValueError("live_commit_requires_commit_window")
            if commit_block is not None:
                raise ValueError("live_commit_disallows_manual_commit_block")
            if eff_stage_dir is None:
                raise ValueError("live_commit_requires_reveal_stage_dir")
        if commit_window is not None:
            win_st, win_dl = int(commit_window[0]), int(commit_window[1])
            if win_st <= 0 or win_dl < win_st:
                raise ValueError(f"invalid_commit_window:{commit_window}")
            if reveal_after_block is not None and int(reveal_after_block) != win_dl:
                raise ValueError(
                    f"miner_reveal_deadline_mismatch_with_window:reveal_after={reveal_after_block}!=deadline={win_dl}"
                )
        # 1. Perform potentially lengthy kernel selection/local search BEFORE staging & height check.
        kernel_bytes = self.select_kernel(task_id, copied_kernel=copied_kernel)
        use_salt = salt or os.urandom(16).hex()
        chash = (
            make_commit_hash(
                kernel_bytes,
                self.hotkey,
                use_salt.encode("utf-8"),
                netuid=self.chain.netuid,
                task_id=task_id,
                epoch=epoch,
            )
            if use_domain_hash
            else make_commit_hash(kernel_bytes, self.hotkey, use_salt.encode("utf-8"))
        )

        # 2-4. Serialize same-hash attempts through staging -> fresh height check -> on-chain post ->
        # pre-post cleanup so overlapping retries NEVER unlink a stage file relied on by another post!
        pre_reveal = RevealPayload(
            hotkey=self.hotkey,
            uid=self.uid,
            task_id=task_id,
            commit_hash=chash,
            salt=use_salt,
            kernel_rs=kernel_bytes.decode("utf-8"),
            commit_block=int(commit_block) if commit_block is not None else 0,
            reveal_after_block=reveal_after_block,
        )
        lock_ctx = (
            _per_hash_stage_lock(eff_stage_dir, chash)
            if eff_stage_dir is not None
            else contextlib.nullcontext()
        )
        with lock_ctx:
            staged_file: Path | None = None
            created_stage_file = False
            if eff_stage_dir is not None:
                staged_file = eff_stage_dir / f"{chash}.json"
                existed_before_lock = staged_file.exists()
                if existed_before_lock:
                    # Propagate I/O errors (`OSError`) immediately without altering or replacing the stage file!
                    # Repair is ONLY permitted after a successful read proves the file contents are invalid.
                    raw_stage_bytes = staged_file.read_bytes()
                    existing_rev: RevealPayload | None = None
                    try:
                        existing_rev = RevealPayload(**json.loads(raw_stage_bytes.decode("utf-8")))
                    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError):
                        existing_rev = None
                    if existing_rev is not None:
                        if (
                            existing_rev.commit_hash != chash
                            or existing_rev.hotkey != self.hotkey
                            or existing_rev.task_id != task_id
                            or existing_rev.salt != use_salt
                            or existing_rev.kernel_rs != pre_reveal.kernel_rs
                            or existing_rev.reveal_after_block != reveal_after_block
                        ):
                            # Never overwrite or unlink an existing stage file on metadata conflict!
                            raise ValueError(
                                f"stage_file_metadata_conflict:{chash}:"
                                f"existing_reveal_after={existing_rev.reveal_after_block}!=req={reveal_after_block}"
                            )
                    else:
                        # Repair corrupt pre-existing file atomically, but NEVER grant abort-unlink ownership
                        # (`created_stage_file` stays False because the path already existed on lock acquisition!).
                        _atomic_write_json(staged_file, pre_reveal.model_dump())
                else:
                    _atomic_write_json(staged_file, pre_reveal.model_dump())
                    created_stage_file = True

            # Recheck FRESH best/finalized chain heights AFTER staging fsync, immediately BEFORE posting!
            if commit_window is not None:
                win_st, win_dl = int(commit_window[0]), int(commit_window[1])
                cur_blk = int(self.chain.current_block()) if not self.chain.offline else (
                    int(commit_block) if commit_block is not None else int(self.chain.current_block())
                )
                fin_blk = int(self.chain.finalized_block()) if not self.chain.offline else cur_blk
                if cur_blk < win_st:
                    if created_stage_file and staged_file is not None and staged_file.exists():
                        try:
                            staged_file.unlink()
                        except OSError:
                            pass
                    raise ValueError(f"commit_window_not_open_yet:current={cur_blk}<start={win_st}")
                # Live posts MUST be strictly before deadline_block (`cur_blk < win_dl`) because under
                # normal chain extension the earliest inclusion block is `cur_blk + 1`!
                if (not self.chain.offline and (cur_blk >= win_dl or fin_blk >= win_dl)) or (
                    self.chain.offline and cur_blk > win_dl
                ):
                    if created_stage_file and staged_file is not None and staged_file.exists():
                        try:
                            staged_file.unlink()
                        except OSError:
                            pass
                    raise ValueError(
                        f"commit_window_already_closed:current={cur_blk}:finalized={fin_blk}:deadline={win_dl}"
                    )
                blk = cur_blk
            else:
                blk = int(commit_block) if commit_block is not None else self.chain.current_block()

            commit = CommitPayload(
                hotkey=self.hotkey,
                uid=self.uid,
                task_id=task_id,
                commit_hash=chash,
                commit_block=blk,
                epoch=epoch,
                endpoint_url=self.endpoint_url,
            )
            reveal = RevealPayload(
                hotkey=self.hotkey,
                uid=self.uid,
                task_id=task_id,
                commit_hash=chash,
                salt=use_salt,
                kernel_rs=kernel_bytes.decode("utf-8"),
                commit_block=blk,
                reveal_after_block=reveal_after_block,
            )
            # ZERO second disk write after height check: staged file already holds verified preimage + reveal_after_block.
            post_res = self.chain.post_commitment(wallet, commit, reveal_round=reveal_round)
            if not post_res.get("success", False):
                raise RuntimeError(f"commitment_failed:{task_id}:{post_res.get('error')}")

            self.reveal_store[chash] = reveal
            return commit, reveal

    def build_http_app(self):
        stage_dir = self.reveal_stage_dir
        hk = self.hotkey
        fallback = (
            (lambda norm_hash: load_staged_reveal_by_hash(stage_dir, norm_hash, hotkey=hk))
            if stage_dir is not None
            else None
        )
        return create_miner_http_app(
            reveal_store=self.reveal_store,
            hotkey=self.hotkey,
            role=f"miner:{self.strategy}",
            get_current_block=self.chain.finalized_block,
            require_phase_gate=not self.chain.offline,
            fallback_lookup=fallback,
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="CycleTithe Miner Runner")
    parser.add_argument("--network", default="test")
    parser.add_argument("--netuid", type=int, default=673)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--uid", type=int, default=1)
    parser.add_argument("--hotkey", default="miner-offline-hk")
    parser.add_argument("--strategy", default="honest_v2")
    parser.add_argument("--task-id", default="int8_quant_dot")
    parser.add_argument("--tasks", default=None, help="'all' or comma-separated task IDs")
    parser.add_argument("--epoch", type=int, default=1)
    parser.add_argument("--genesis-block", type=int, default=8_596_581)
    parser.add_argument("--tempo", type=int, default=360)
    parser.add_argument("--reveal-after-block", type=int, default=None)
    parser.add_argument("--window-db", default=None, help="Path to write-once scheduled_windows.db")
    parser.add_argument("--window-url", default=None, help="Public GET /api/window URL for committed epoch deadline")
    parser.add_argument(
        "--allow-tempo-calendar",
        action="store_true",
        help="Explicitly allow genesis/tempo fallback when no committed scheduled window is provided",
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8091)
    parser.add_argument("--serve-axon-ip", default=None, help="Public IP to publish via serve_axon")
    parser.add_argument("--serve", action="store_true")
    parser.add_argument("--wallet-name", default=None)
    parser.add_argument("--wallet-hotkey", default="default")
    parser.add_argument("--wallet-path", default=str(Path.home() / ".bittensor" / "wallets"))
    args = parser.parse_args()

    wallet = None
    hotkey = args.hotkey
    if args.wallet_name and not args.offline:
        import bittensor as bt

        wallet = bt.Wallet(name=args.wallet_name, hotkey=args.wallet_hotkey, path=args.wallet_path)
        hotkey = wallet.hotkey.ss58_address

    chain = CycleTitheChainClient(network=args.network, netuid=args.netuid, offline=args.offline)
    pub_host = args.serve_axon_ip or args.host
    miner = CycleTitheMiner(
        uid=args.uid,
        hotkey=hotkey,
        chain=chain,
        strategy=args.strategy,
        endpoint_url=f"http://{pub_host}:{args.port}",
    )
    if args.serve_axon_ip and wallet is not None and not args.offline:
        ax_res = chain.serve_axon_endpoint(wallet, ip=args.serve_axon_ip, port=args.port)
        print(f"serve_axon: success={ax_res['success']} eid={ax_res.get('extrinsic_id')} err={ax_res.get('error')}", flush=True)

    task_ids = (
        sorted(miner.tasks.keys())
        if args.tasks == "all"
        else ([t.strip() for t in args.tasks.split(",") if t.strip()] if args.tasks else [args.task_id])
    )
    commit_window: tuple[int, int] | None = None
    reveal_after: int
    if not args.offline:
        default_win_db = default_state_dir() / "scheduled_windows.db"
        if args.window_db or args.window_url or default_win_db.exists():
            # Always consult committed window store FIRST; `--reveal-after-block` is strictly an equality check!
            committed_win = resolve_live_committed_window(
                network=args.network,
                netuid=args.netuid,
                epoch=args.epoch,
                default_window_db=default_win_db,
                window_db=args.window_db,
                window_url=args.window_url,
                override_deadline_block=args.reveal_after_block,
            )
            commit_window = (
                int(committed_win["commit_start_block"]),
                int(committed_win["commit_deadline_block"]),
            )
            reveal_after = int(committed_win["commit_deadline_block"])
        elif args.allow_tempo_calendar:
            st_blk, dl_blk = epoch_schedule_window(args.epoch, args.genesis_block, args.tempo)
            if args.reveal_after_block is not None and int(args.reveal_after_block) != dl_blk:
                raise ValueError(
                    f"window_deadline_override_mismatch:arg={args.reveal_after_block}!=tempo={dl_blk}"
                )
            commit_window = (st_blk, dl_blk)
            reveal_after = dl_blk
        else:
            raise ValueError(
                "live_miner_requires_committed_window:"
                "pass --window-db, --window-url, populate scheduled_windows.db, or pass --allow-tempo-calendar"
            )
    else:
        reveal_after = (
            int(args.reveal_after_block)
            if args.reveal_after_block is not None
            else epoch_schedule_window(args.epoch, args.genesis_block, args.tempo)[1]
        )
    stage_dir = (default_state_dir() / "miner_staged_reveals") if not args.offline else None
    for tid in task_ids:
        try:
            commit, _ = miner.prepare_and_commit(
                task_id=tid,
                epoch=args.epoch,
                wallet=wallet,
                reveal_after_block=reveal_after,
                use_domain_hash=True,
                commit_window=commit_window,
                reveal_stage_dir=stage_dir,
            )
            print(
                f"Committed {commit.task_id} hash={commit.commit_hash[:12]}... block={commit.commit_block} reveal_after={reveal_after}",
                flush=True,
            )
        except ValueError as exc:
            if str(exc).startswith("commit_window_already_closed"):
                print(f"[miner] stopping remaining posts on window close ({tid}): {exc}", flush=True)
                break
            raise
    if args.serve:
        import uvicorn

        uvicorn.run(miner.build_http_app(), host=args.host, port=args.port)
    chain.close()


if __name__ == "__main__":
    main()
