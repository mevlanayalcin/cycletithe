"""Check the public demo offline, including edits to the pinned receipt."""
import json
import hashlib

import pytest

from scripts.verify_epoch4 import ARCHIVE, verify


def test_public_epoch4_evidence():
    receipt = json.loads(ARCHIVE.read_text())
    proof = verify(receipt)
    assert proof["verified_quicknet_round"] == 34735170
    assert proof["lead_seconds"] == 30
    assert proof["evaluated_uids"] == [1, 3]
    assert proof["late_uids"] == [4]


def test_archive_rejects_mutations():
    receipt = json.loads(ARCHIVE.read_text())
    receipt["validator_val1"]["weights"]["4"] = 0.01
    with pytest.raises(ValueError, match="validator disagreement"):
        verify(receipt)
    receipt = json.loads(ARCHIVE.read_text())
    receipt["evaluations"][1]["uid"] = 4
    with pytest.raises(ValueError, match="late evaluation"):
        verify(receipt)
    receipt = json.loads(ARCHIVE.read_text())
    receipt["dual_validator_consensus"]["weights_identical"] = False
    with pytest.raises(ValueError, match="consensus flag not true"):
        verify(receipt)
    receipt = json.loads(ARCHIVE.read_text())
    beacon = receipt["drand_beacon"]
    # Use a valid signature from another round, with the correct SHA-256 for that signature.
    beacon["signature"] = receipt["prior_epochs"][-1]["drand_beacon"]["signature"]
    beacon["randomness"] = hashlib.sha256(bytes.fromhex(beacon["signature"])).hexdigest()
    with pytest.raises(ValueError, match="drand_bls"):
        verify(receipt)


def test_rejects_uid4_evaluation():
    receipt = json.loads(ARCHIVE.read_text())
    late = dict(receipt["evaluations"][0])
    late.update(uid=4, hotkey=receipt["metagraph"][4]["hotkey"],
                commit_hash=receipt["channel_commitments"][2]["commit_hash"])
    receipt["evaluations"].append(late)
    with pytest.raises(ValueError, match="late evaluation"):
        verify(receipt)


def test_rejects_late_uid4_block_mismatch():
    receipt = json.loads(ARCHIVE.read_text())
    late = next(c for c in receipt["channel_commitments"] if c["uid"] == 4)
    late["onchain_block"] = receipt["commit_deadline_block"] + 1
    with pytest.raises(ValueError, match="late uid 4 block mismatch"):
        verify(receipt)


def test_rejects_duplicate_evaluation():
    receipt = json.loads(ARCHIVE.read_text())
    receipt["evaluations"].append(dict(receipt["evaluations"][0]))
    with pytest.raises(ValueError, match="duplicate evaluation"):
        verify(receipt)


def test_rejects_omitted_evaluation():
    receipt = json.loads(ARCHIVE.read_text())
    receipt["evaluations"].pop()
    with pytest.raises(ValueError, match="missing or late evaluation"):
        verify(receipt)


def test_rejects_parity_failure():
    receipt = json.loads(ARCHIVE.read_text())
    receipt["evaluations"][0]["parity_ok"] = 0
    with pytest.raises(ValueError, match="parity failure"):
        verify(receipt)


def test_rejects_accepted_gate():
    receipt = json.loads(ARCHIVE.read_text())
    receipt["evaluations"][0]["accepted_gate"] = 1
    with pytest.raises(ValueError, match="evaluation mismatch"):
        verify(receipt)


def test_rejects_swapped_reject_reason():
    receipt = json.loads(ARCHIVE.read_text())
    receipt["evaluations"][0]["reject_reason"] = receipt["evaluations"][1]["reject_reason"]
    with pytest.raises(ValueError, match="unexpected rejection reason"):
        verify(receipt)


def test_rejects_joint_reason_tampering():
    receipt = json.loads(ARCHIVE.read_text())
    bogus = "below_frontier_or_tick(gain=9.99999,frontier=9.99999)"
    receipt["evaluations"][0]["reject_reason"] = bogus
    for peer in ("validator_owner", "validator_val1"):
        receipt[peer]["rejections"][0]["reason"] = bogus
    with pytest.raises(ValueError, match="unexpected rejection reason"):
        verify(receipt)


def test_rejects_omitted_rejection():
    receipt = json.loads(ARCHIVE.read_text())
    receipt["validator_val1"]["rejections"].pop()
    with pytest.raises(ValueError, match="validator disagreement on rejections"):
        verify(receipt)


def test_rejects_duplicate_rejection():
    receipt = json.loads(ARCHIVE.read_text())
    receipt["validator_owner"]["rejections"].append(dict(receipt["validator_owner"]["rejections"][0]))
    receipt["validator_val1"]["rejections"].append(dict(receipt["validator_val1"]["rejections"][0]))
    with pytest.raises(ValueError, match="duplicate rejection"):
        verify(receipt)


def test_rejects_rejection_identity_mismatch():
    receipt = json.loads(ARCHIVE.read_text())
    receipt["validator_owner"]["rejections"][0]["hotkey"] = receipt["metagraph"][3]["hotkey"]
    receipt["validator_val1"]["rejections"][0]["hotkey"] = receipt["metagraph"][3]["hotkey"]
    with pytest.raises(ValueError, match="rejection identity mismatch"):
        verify(receipt)


def test_rejects_archive_content_mismatch():
    mutations = []
    receipt = json.loads(ARCHIVE.read_text())
    next(e for e in receipt["evaluations"] if e["uid"] == 3)["mean_log_gain"] = 9
    mutations.append(receipt)
    receipt = json.loads(ARCHIVE.read_text())
    del next(e for e in receipt["evaluations"] if e["uid"] == 3)["cand_costs"]
    mutations.append(receipt)
    receipt = json.loads(ARCHIVE.read_text())
    receipt["evaluations"][0]["cand_costs"][0] += 1
    mutations.append(receipt)
    receipt = json.loads(ARCHIVE.read_text())
    receipt["evaluations"][0]["min_log_gain"] = -0.02
    mutations.append(receipt)
    for receipt in mutations:
        with pytest.raises(ValueError, match="archive content mismatch"):
            verify(receipt)


def test_rejects_rejection_reason_mismatch():
    receipt = json.loads(ARCHIVE.read_text())
    receipt["validator_owner"]["rejections"][1]["reason"] = "champion_tail_regression:-0.1304<-0.02"
    receipt["validator_val1"]["rejections"][1]["reason"] = "champion_tail_regression:-0.1304<-0.02"
    with pytest.raises(ValueError, match="rejection reason mismatch"):
        verify(receipt)
