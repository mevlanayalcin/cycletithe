"""Recheck the archived Finney 673 Epoch 4 receipt without a wallet or chain RPC."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path

from cycletithe.scoring import parse_and_verify_manifest_weights
from cycletithe.subnet.chain import (
    QUICKNET_GENESIS_TS,
    QUICKNET_PERIOD_S,
    TASK_CHANNELS,
    drand_round_timestamp_s,
    verify_drand_beacon,
)

ARCHIVE = Path(__file__).resolve().parents[1] / "docs/evidence/finney_673_epoch4.json"
MANIFEST = "30ff51a4e43592ed854af8cb0c7575101c97970149d3f2723b8660f60c47f0ac"
EXPECTED_CANONICAL_SHA256 = "42faf0b2e3fa94f5ff77fcd5f635a832592ccad92e1d880e67dbae9d11dd6da0"


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def verify(record: dict) -> dict:
    """Verify the beacon cryptographically and cross-check the other archived fields."""
    require((record["network"], record["netuid"], record["epoch"]) == ("finney_testnet", 673, 4),
            "wrong archive")
    start, end = record["commit_start_block"], record["commit_deadline_block"]
    require((start, end) == (8638755, 8638769), "wrong commit window")
    deadline = record["commit_deadline_timestamp_s"]
    require(deadline == 1797008844, "wrong deadline timestamp")
    target = 1 + math.ceil((deadline + 30 - QUICKNET_GENESIS_TS) / QUICKNET_PERIOD_S)
    beacon = verify_drand_beacon(record["drand_beacon"], expected_round=target, verify_bls=True)
    publication = drand_round_timestamp_s(target)
    require(beacon["bls_verified"] and publication == record["drand_beacon"]["published_at_s"],
            "unverified beacon publication time")

    identities = {n["uid"]: n["hotkey"] for n in record["metagraph"]}
    require(len(set(identities.values())) == len(identities) == len(record["metagraph"]) == 5,
            "duplicate or missing identities")
    observed, eligible = {}, set()
    for c in record["channel_commitments"]:
        uid, digest = c["uid"], c["commit_hash"]
        require(uid not in observed and c["hotkey"] == identities[uid], "duplicate or wrong miner")
        require(c["epoch"] == 4 and c["task_id"] == "int4_kv_cache_dequant", "wrong task")
        require(len(digest) == 64 and len(bytes.fromhex(digest)) == 32, "invalid commitment hash")
        wire = f'ct1|{TASK_CHANNELS[c["task_id"]]}|4|{digest}'
        require(wire == c["wire_data"] and len(wire.encode()) == c["wire_bytes"] <= 128, "wire mismatch")
        observed[uid] = digest
        if start <= c["onchain_block"] <= end:
            eligible.add(uid)
        else:
            require(c["onchain_block"] > end, "unexpected early commitment")
            if uid == 4:
                require(c["onchain_block"] == end + 2, "late uid 4 block mismatch")
    require(set(observed) == {1, 3, 4} and eligible == {1, 3}, "window membership changed")
    probe = record["pre_deadline_425_probe"]
    require(probe["commit_hash"] == observed[1] and probe["status_code"] == 425
            and probe["deadline_block"] == end and start <= probe["observed_finalized_block"] < end,
            "inconsistent pre-deadline lock probe")
    evaluations = record["evaluations"]
    require(len({e["uid"] for e in evaluations}) == len(evaluations), "duplicate evaluation")
    require(len(evaluations) == len(eligible) and {e["uid"] for e in evaluations} == eligible,
            "missing or late evaluation")
    reasons = {}
    for row in evaluations:
        uid = row["uid"]
        require(row["hotkey"] == identities[uid] and row["commit_hash"] == observed[uid]
                and row["task_id"] == "int4_kv_cache_dequant" and row["accepted_gate"] == 0,
                "evaluation mismatch")
        require(row["parity_ok"] == 1, "parity failure")
        require(isinstance(row["reject_reason"], str) and row["reject_reason"], "missing reject reason")
        reasons[uid] = row["reject_reason"]
    require(reasons == {
        1: "champion_tail_regression:-0.1304<-0.02",
        3: "below_frontier_or_tick(gain=1.57210,frontier=1.57215)",
    }, "unexpected rejection reason")

    first, second = record["validator_owner"], record["validator_val1"]
    require(record["epoch_manifest_digest"] == MANIFEST, "wrong archived manifest digest")
    consensus = record["dual_validator_consensus"]
    require(set(consensus) == {
        "cost_matrix_identical", "weights_identical", "u16_weights_identical",
        "manifest_digest_identical", "advances_identical", "w_burn_identical",
        "adversary_uid4_zero_weight", "honest_uid1_positive_weight",
        "honest_uid3_positive_weight",
    }, "unexpected consensus keys")
    require(all(flag is True for flag in consensus.values()), "consensus flag not true")
    for key in ("epoch_manifest_digest", "weights", "u16_weights", "w_burn", "advances", "rejections"):
        require(first[key] == second[key], f"validator disagreement on {key}")
    for peer in (first, second):
        rows = peer["rejections"]
        require(len({r["uid"] for r in rows}) == len(rows), "duplicate rejection")
        require(len(rows) == len(eligible), "missing or extra rejection")
        require({r["uid"] for r in rows} == eligible, "rejection uid mismatch")
        for r in rows:
            uid = r["uid"]
            require(r["hotkey"] == identities[uid] and r["task_id"] == "int4_kv_cache_dequant",
                    "rejection identity mismatch")
            require(r["reason"] == reasons[uid], "rejection reason mismatch")
    require(first["epoch_manifest_digest"] == MANIFEST and not first["advances"], "unexpected rewards")
    require(first["weights"] == {"0": 0.386341, "1": 0.484149, "2": 0.0, "3": 0.12951, "4": 0.0},
            "wrong archived weights")
    require(first["weights"]["4"] == 0 and first["w_burn"] == first["weights"]["0"], "reserve mismatch")
    uids, _, _, values = parse_and_verify_manifest_weights(first["weights"], first["u16_weights"],
                                                          require_sdk_check=True)
    require(uids == sorted(identities) and values == [52296, 65535, 17531], "wrong wire weights")
    for uid, peer, tx in ((0, first, "8638774-0006"), (2, second, "8638777-0007")):
        require(peer["uid"] == uid and peer["hotkey"] == identities[uid], "validator identity mismatch")
        submitted = peer["submit_result"]
        require(submitted["success"] is True and submitted["extrinsic_id"] == tx, "submission mismatch")
    # Bind the entire local fixture. Chain inclusion and manifest reconstruction
    # are outside this check.
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False, allow_nan=False).encode("utf-8")
    require(hashlib.sha256(canonical).hexdigest() == EXPECTED_CANONICAL_SHA256,
            "archive content mismatch")
    return {"scope": "archived receipt, no chain RPC", "netuid": 673, "epoch": 4,
            "verified_quicknet_round": target, "lead_seconds": publication - deadline,
            "evaluated_uids": sorted(eligible), "late_uids": sorted(set(observed) - eligible),
            "validator_uids": [0, 2], "wire": first["u16_weights"]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", nargs="?", type=Path, default=ARCHIVE)
    args = parser.parse_args()
    try:
        print(json.dumps(verify(json.loads(args.receipt.read_text(encoding="utf-8"))), indent=2))
    except (ValueError, KeyError, TypeError, OSError, OverflowError) as exc:
        parser.error(f"invalid receipt: {exc}")
