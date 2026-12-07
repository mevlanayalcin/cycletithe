"""CycleTithe Miner: optimization search, commitment posting, and HTTP reveal server."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
from typing import Any

from cycletithe.meter import DeterministicWasmMeter
from cycletithe.sandbox import compile_kernel_to_wasm
from cycletithe.scoring import compute_log_gain, derive_epoch_seed, make_commit_hash
from cycletithe.subnet.chain import CycleTitheChainClient
from cycletithe.subnet.protocol import CommitPayload, RevealPayload, create_miner_http_app
from cycletithe.tasks import load_tasks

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
        self.tasks = load_tasks(tasks_root) if tasks_root is not None else load_tasks()
        self.meter = DeterministicWasmMeter()
        self.reveal_store: dict[str, RevealPayload] = {}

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
    ) -> tuple[CommitPayload, RevealPayload]:
        """Hash kernel with hotkey+salt, store reveal payload, and post on-chain commitment."""
        kernel_bytes = self.select_kernel(task_id, copied_kernel=copied_kernel)
        use_salt = salt or os.urandom(16).hex()
        blk = int(commit_block) if commit_block is not None else self.chain.current_block()
        chash = make_commit_hash(kernel_bytes, self.hotkey, use_salt.encode("utf-8"))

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
        )
        self.reveal_store[chash] = reveal
        self.chain.post_commitment(wallet, commit, reveal_round=reveal_round)
        return commit, reveal

    def build_http_app(self):
        return create_miner_http_app(
            reveal_store=self.reveal_store,
            hotkey=self.hotkey,
            role=f"miner:{self.strategy}",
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
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8091)
    parser.add_argument("--serve-axon-ip", default=None, help="Public IP to publish via serve_axon")
    parser.add_argument("--serve", action="store_true")
    parser.add_argument("--wallet-name", default=None)
    parser.add_argument("--wallet-hotkey", default="default")
    parser.add_argument("--wallet-path", default="/home/dell/.bittensor/wallets")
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
    for tid in task_ids:
        commit, _ = miner.prepare_and_commit(task_id=tid, epoch=args.epoch, wallet=wallet)
        print(f"Committed {commit.task_id} hash={commit.commit_hash[:12]}... block={commit.commit_block}", flush=True)
    if args.serve:
        import uvicorn

        uvicorn.run(miner.build_http_app(), host=args.host, port=args.port)
    chain.close()


if __name__ == "__main__":
    main()
