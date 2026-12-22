"""Evidence profile members for evidence from data (bio profile, docs/bio-profile.md)."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

from gravit_verifier.kernel import EpistemicState, EvidenceRecord, VerificationRequest, VerifierKernel
from gravit_verifier.loader import load_bindings_from_dir
from gravit_verifier.registry import TrustRoot, VerifierRegistry

ROOT = Path(__file__).resolve().parent.parent
G = ROOT / "tests" / "golden"
VECTORS = json.loads((G / "bio_profile_vectors.json").read_text(encoding="utf-8"))["vectors"]


def kernel():
    k = VerifierKernel(VerifierRegistry.from_file(G / "registry_bio.json", TrustRoot.from_file(G / "trust_root.json")))
    for b in load_bindings_from_dir(ROOT / "bindings"):
        k.load_binding(b)
    return k


@pytest.mark.parametrize("v", VECTORS, ids=[v["id"] for v in VECTORS])
def test_bio_profile_vectors(v):
    claimed = EpistemicState(v["claimed_state"]) if v["claimed_state"] else None
    req = VerificationRequest(v["name"], claimed, [EvidenceRecord.from_json(e) for e in v["evidence"]], v["context"])
    assert kernel().verify(req).to_dict() == v["expected"]


def test_outcomes():
    by = {v["id"]: v["expected"] for v in VECTORS}
    for vid in ("BP-001", "BP-002", "BP-008", "BP-014"):
        assert by[vid]["status"] == "SUCCESS" and by[vid]["evidence_profile"]["met"], vid
    assert by["BP-003"]["evidence_profile"]["unmet"][0] == "no admissible artifact statement"
    assert by["BP-004"]["evidence_profile"]["unmet"] == ["artifact schema not accepted by profile"]
    assert by["BP-006"]["evidence_profile"]["unmet"] == ["fewer independent sources than profile"]
    assert by["BP-009"]["status"] == "REJECTED"


def test_vectors_are_reproducible():
    before = (G / "bio_profile_vectors.json").read_bytes()
    subprocess.run([sys.executable, str(ROOT / "tools" / "make_bio_profile_vectors.py")], check=True, capture_output=True)
    assert (G / "bio_profile_vectors.json").read_bytes() == before
