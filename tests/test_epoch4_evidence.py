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
    beacon = receipt["drand_beacon"]
    # Use a valid signature from another round, with the correct SHA-256 for that signature.
    beacon["signature"] = receipt["prior_epochs"][-1]["drand_beacon"]["signature"]
    beacon["randomness"] = hashlib.sha256(bytes.fromhex(beacon["signature"])).hexdigest()
    with pytest.raises(ValueError, match="drand_bls"):
        verify(receipt)
