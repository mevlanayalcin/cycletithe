#!/usr/bin/env python3
"""Run a live multi-miner + dual-validator CycleTithe epoch on Bittensor Finney Testnet.

Demonstrates the full production protocol on NetUID 673:
  1. Three live FastAPI HTTP reveal Axons (UID 1 honest_v1, UID 3 honest_v2, UID 4 adversary)
     register their endpoints via `serve_axon` and post compact (<80B) `ct1|...` channel
     commitments across all 4 Rust->WASM tasks via `CycleTitheChainClient`.
  2. Two independent validators (UID 0 owner and UID 2 val1) pull the same block-pinned live
     Drand Quicknet beacon, resolve Axons from the on-chain metagraph, fetch HTTP reveals,
     compile & meter WASM in Wasmtime, verify bit-exact cross-validator consensus, and submit
     live Drand-timelocked `set_weights` on Finney Testnet.
"""

from __future__ import annotations

import argparse
import json
import threading
import time
from pathlib import Path
from typing import Any

import bittensor as bt
import uvicorn

from cycletithe.subnet.chain import TASK_CHANNELS, CycleTitheChainClient
from cycletithe.subnet.miner import CycleTitheMiner
from cycletithe.subnet.validator import CycleTitheValidator

WALLET_PATH = "/home/dell/.bittensor/wallets"
PUBLIC_IP = "94.237.97.125"
STATE_DIR = Path("/home/dell/.local/share/cycletithe")


def _load_wallet(name: str, hotkey: str) -> bt.Wallet:
    w = bt.Wallet(name=name, hotkey=hotkey, path=WALLET_PATH)
    _ = w.coldkey
    _ = w.hotkey
    return w


def _start_uvicorn_thread(app: Any, host: str, port: int) -> uvicorn.Server:
    config = uvicorn.Config(app, host=host, port=port, log_level="warning")
    server = uvicorn.Server(config)
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(40):
        if server.started:
            break
        time.sleep(0.1)
    return server


def main() -> None:
    parser = argparse.ArgumentParser(description="Live NetUID 673 Multi-Miner + Dual-Validator Runner")
    parser.add_argument("--netuid", type=int, default=673)
    parser.add_argument("--epoch", type=int, default=1)
    parser.add_argument("--export-json", default="/home/dell/work/cycletithe/docs/testnet_live_epochs.json")
    parser.add_argument("--keep-serving", action="store_true")
    args = parser.parse_args()

    STATE_DIR.mkdir(parents=True, exist_ok=True)
    owner = _load_wallet("cycletithe_owner", "owner_hk")
    val1 = _load_wallet("cycletithe_val1", "val1_hk")
    miner1 = _load_wallet("cycletithe_miner1", "miner1_hk")
    miner2 = _load_wallet("cycletithe_miner2", "miner2_hk")
    adv = _load_wallet("cycletithe_adversary", "adv_hk")

    chain = CycleTitheChainClient(network="test", netuid=args.netuid, offline=False)
    meta_pre = chain.read_metagraph()
    hk_to_uid = {hk: u for u, hk in meta_pre["active_hotkeys"].items()}
    print("Pre-epoch live metagraph:", json.dumps(meta_pre["neurons"], indent=2), flush=True)

    miner_specs = [
        ("miner1", miner1, "honest_v1", 8091),
        ("miner2", miner2, "honest_v2", 8093),
        ("adversary", adv, "overfitter", 8094),
    ]

    miners: dict[str, CycleTitheMiner] = {}
    servers: list[uvicorn.Server] = []
    axon_receipts: dict[str, Any] = {}
    commit_receipts: list[dict[str, Any]] = []
    reveal_archive: dict[str, dict[str, Any]] = {}

    # 1. Start real FastAPI HTTP reveal servers and advertise via serve_axon
    for label, wallet, strategy, port in miner_specs:
        hk = wallet.hotkey.ss58_address
        uid = hk_to_uid[hk]
        miner = CycleTitheMiner(
            uid=uid,
            hotkey=hk,
            chain=chain,
            strategy=strategy,
            endpoint_url=f"http://{PUBLIC_IP}:{port}",
        )
        miners[label] = miner
        srv = _start_uvicorn_thread(miner.build_http_app(), "127.0.0.1", port)
        servers.append(srv)

        ax_res = chain.serve_axon_endpoint(wallet, ip=PUBLIC_IP, port=port)
        axon_receipts[label] = {
            "uid": uid,
            "hotkey": hk,
            "strategy": strategy,
            "endpoint": f"http://{PUBLIC_IP}:{port}",
            "success": ax_res["success"],
            "extrinsic_id": ax_res.get("extrinsic_id"),
            "block_hash": ax_res.get("block_hash"),
            "error": ax_res.get("error"),
        }
        print(f"[serve_axon] {label} UID={uid} port={port} ok={ax_res['success']} eid={ax_res.get('extrinsic_id')}", flush=True)

    # 2. Post compact (<80B) channel commitments chronologically: miner1 -> miner2 -> adversary
    #    so honest_v1 establishes Stage 1 and honest_v2 earns telescoping incremental delta,
    #    while adversary commits overfit kernels rejected by the dual tail regression gate.
    task_ids = sorted(miners["miner1"].tasks.keys())
    for label, wallet, strategy, port in miner_specs:
        miner = miners[label]
        for tid in task_ids:
            commit, reveal = miner.prepare_and_commit(
                task_id=tid,
                epoch=args.epoch,
                wallet=wallet,
            )
            reveal_archive[commit.commit_hash] = reveal.model_dump()
            # Retrieve last extrinsic status from chain readback
            readback = chain._sub().read(
                "channel_commitment",
                netuid=args.netuid,
                mechid=0,
                channel=TASK_CHANNELS[tid],
                hotkey_ss58=wallet.hotkey.ss58_address,
            )
            rb_data = getattr(readback, "data", None) if readback is not None else None
            rb_block = getattr(readback, "block", None) if readback is not None else None
            rec_item = {
                "miner": label,
                "uid": miner.uid,
                "hotkey": miner.hotkey,
                "strategy": strategy,
                "task_id": tid,
                "epoch": args.epoch,
                "commit_hash": commit.commit_hash,
                "wire_data": rb_data,
                "wire_bytes": len(rb_data.encode("utf-8")) if isinstance(rb_data, str) else 0,
                "onchain_block": rb_block,
            }
            commit_receipts.append(rec_item)
            print(
                f"[commit] {label} UID={miner.uid} task={tid} wire_bytes={rec_item['wire_bytes']} block={rb_block}",
                flush=True,
            )

    reveals_file = STATE_DIR / "live_reveals.json"
    if reveals_file.exists():
        try:
            existing_reveals = json.loads(reveals_file.read_text(encoding="utf-8"))
            if isinstance(existing_reveals, dict):
                reveal_archive = {**existing_reveals, **reveal_archive}
        except Exception:
            pass
    reveals_file.write_text(json.dumps(reveal_archive, indent=2), encoding="utf-8")

    # 3. Lock commit_deadline_block & deterministic block-pinned Drand Quicknet round
    deadline_block = chain.current_block()
    time.sleep(13.0)  # Wait 1 block so deadline_block is finalized & Drand round is published
    pinned_round = chain.pin_drand_round_for_block(deadline_block, safety_lag_rounds=2)
    print(f"[drand-pin] deadline_block={deadline_block} pinned_drand_round={pinned_round}", flush=True)

    # 4. Run BOTH independent validators (UID 0 owner & UID 2 val1) against live NetUID 673
    val_owner_db = STATE_DIR / "val_owner_live.db"
    val_val1_db = STATE_DIR / "val_val1_live.db"

    v_owner = CycleTitheValidator(
        chain=chain,
        wallet=owner,
        db_path=val_owner_db,
        local_axon_host_map={PUBLIC_IP: "127.0.0.1"},
    )
    v_val1 = CycleTitheValidator(
        chain=chain,
        wallet=val1,
        db_path=val_val1_db,
        local_axon_host_map={PUBLIC_IP: "127.0.0.1"},
    )

    print("[validator-owner] running live epoch...", flush=True)
    res_owner = v_owner.run_epoch(
        epoch=args.epoch,
        commit_deadline_block=deadline_block,
        pinned_drand_round=pinned_round,
        dry_run=False,
    )
    print(
        "[validator-owner] done:",
        json.dumps(
            {
                "drand_round": res_owner["drand"]["round"],
                "advances": len(res_owner["advances"]),
                "rejections": len(res_owner["rejections"]),
                "weights": res_owner["weights"],
                "w_burn": res_owner["w_burn"],
                "submit": {
                    k: res_owner["submit_result"].get(k)
                    for k in ("success", "mode", "extrinsic_id", "block_hash", "reveal_round", "error")
                },
            }
        ),
        flush=True,
    )

    print("[validator-val1] running independent live epoch verification...", flush=True)
    # Try live set_weights for val1 too; if rate-limited/no-permit yet, record exact chain response cleanly
    try:
        res_val1 = v_val1.run_epoch(
            epoch=args.epoch,
            commit_deadline_block=deadline_block,
            pinned_drand_round=pinned_round,
            dry_run=False,
        )
    except Exception as exc:
        print(f"[validator-val1] live submit precondition: {exc!r}; re-running consensus check dry_run=True", flush=True)
        res_val1 = v_val1.run_epoch(
            epoch=args.epoch,
            commit_deadline_block=deadline_block,
            pinned_drand_round=pinned_round,
            dry_run=True,
        )
        res_val1["live_submit_precondition"] = str(exc)

    consensus_match = {
        "cost_matrix_identical": res_owner["cost_matrix"] == res_val1["cost_matrix"],
        "weights_identical": res_owner["weights"] == res_val1["weights"],
        "advances_identical": res_owner["advances"] == res_val1["advances"],
        "w_burn_identical": res_owner["w_burn"] == res_val1["w_burn"],
        "adversary_uid4_zero_weight": float(res_owner["weights"].get("4", -1.0)) == 0.0,
        "honest_uid1_positive_weight": float(res_owner["weights"].get("1", 0.0)) > 0.0,
        "honest_uid3_positive_weight": float(res_owner["weights"].get("3", 0.0)) > 0.0,
    }
    print("[dual-validator-consensus]", json.dumps(consensus_match, indent=2), flush=True)

    meta_post = chain.read_metagraph()
    sub = chain._sub()
    subnet_info = sub.read("subnet", netuid=args.netuid)
    tl_commits = sub.read("timelocked_weight_commits", netuid=args.netuid)
    onchain_weights = sub.read("weights", netuid=args.netuid)

    export_payload = {
        "network": "finney_testnet",
        "endpoint": "wss://test.finney.opentensor.ai:443",
        "netuid": args.netuid,
        "generated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "block": int(sub.block),
        "subnet_info": repr(subnet_info),
        "metagraph": meta_post["neurons"],
        "onchain_weights_current": str(onchain_weights),
        "timelocked_weight_commits_count": sum(len(v) for v in tl_commits.values()) if isinstance(tl_commits, dict) else 0,
        "epoch": args.epoch,
        "commit_deadline_block": deadline_block,
        "drand_beacon": res_owner["drand"],
        "axon_registrations": axon_receipts,
        "channel_commitments": commit_receipts,
        "dual_validator_consensus": consensus_match,
        "validator_owner": {
            "uid": 0,
            "hotkey": owner.hotkey.ss58_address,
            "audit_digest": res_owner["audit_digest"],
            "w_burn": res_owner["w_burn"],
            "weights": res_owner["weights"],
            "advances": res_owner["advances"],
            "rejections": res_owner["rejections"],
            "submit_result": {
                k: res_owner["submit_result"].get(k)
                for k in ("success", "mode", "extrinsic_id", "block_hash", "reveal_round", "error")
            },
        },
        "validator_val1": {
            "uid": 2,
            "hotkey": val1.hotkey.ss58_address,
            "audit_digest": res_val1["audit_digest"],
            "w_burn": res_val1["w_burn"],
            "weights": res_val1["weights"],
            "advances": res_val1["advances"],
            "rejections": res_val1["rejections"],
            "submit_result": {
                k: res_val1["submit_result"].get(k)
                for k in ("success", "mode", "extrinsic_id", "block_hash", "reveal_round", "error", "dry_run")
            },
            "live_submit_precondition": res_val1.get("live_submit_precondition"),
        },
        "evaluations": res_owner["evaluations"],
    }

    export_path = Path(args.export_json)
    export_path.parent.mkdir(parents=True, exist_ok=True)
    # Preserve prior live epochs history when exporting Epoch > 1
    prior_history: list[dict[str, Any]] = []
    if export_path.exists():
        try:
            prev = json.loads(export_path.read_text(encoding="utf-8"))
            if isinstance(prev, dict):
                prior_history = list(prev.get("prior_epochs", []))
                if prev.get("epoch") and int(prev["epoch"]) < int(args.epoch):
                    prev_summary = {
                        "epoch": prev.get("epoch"),
                        "block": prev.get("block"),
                        "commit_deadline_block": prev.get("commit_deadline_block"),
                        "drand_beacon": prev.get("drand_beacon"),
                        "dual_validator_consensus": prev.get("dual_validator_consensus"),
                        "onchain_weights_converged": str(onchain_weights),
                        "owner_submit": prev.get("validator_owner", {}).get("submit_result"),
                        "val1_submit": prev.get("validator_val1", {}).get("submit_result"),
                        "weights": prev.get("validator_owner", {}).get("weights"),
                        "advances_count": len(prev.get("validator_owner", {}).get("advances", [])),
                        "rejections_count": len(prev.get("validator_owner", {}).get("rejections", [])),
                    }
                    prior_history.append(prev_summary)
        except Exception:
            pass
    if prior_history:
        export_payload["prior_epochs"] = prior_history
    export_path.write_text(json.dumps(export_payload, indent=2, default=str), encoding="utf-8")
    print(f"EXPORTED {export_path}", flush=True)

    chain.close()
    if args.keep_serving:
        while True:
            time.sleep(60)
    else:
        for srv in servers:
            srv.should_exit = True


if __name__ == "__main__":
    main()
