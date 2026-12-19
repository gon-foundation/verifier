"""Mandate vectors M-001 to M-017 (CANON-MND-013) and profile vectors P-001 to P-008."""

import json
from pathlib import Path

import pytest

from gravit_verifier.kernel import EpistemicState, EvidenceRecord, VerificationRequest, VerifierKernel
from gravit_verifier.loader import load_bindings_from_dir
from gravit_verifier.registry import TrustRoot, VerifierRegistry

ROOT = Path(__file__).resolve().parents[1]
G = ROOT / "tests" / "golden"
DOC = json.loads((G / "mandate_vectors.json").read_text())
EXISTING = json.loads((G / "vectors.json").read_text())


def kernel(which):
    reg = None
    if which != "none":
        reg = VerifierRegistry.from_bytes((G / "registry.json").read_bytes(), (G / "registry.json.sig").read_text(),
                                          TrustRoot.from_file(G / "trust_root.json"))
    k = VerifierKernel(reg)
    for b in load_bindings_from_dir(ROOT / "bindings"):
        k.load_binding(b)
    return k


@pytest.mark.parametrize("v", DOC["vectors"], ids=lambda v: v["id"])
def test_mandate_vector(v):
    recs = [EvidenceRecord(**e) for e in v["evidence"]]
    got = kernel(v["registry"]).verify(
        VerificationRequest(v["name"], EpistemicState(v["claimed_state"]), recs, v["context"])).to_dict()
    assert got == v["expected"]


def test_rejected_vectors_have_no_final_state():
    for v in DOC["vectors"]:
        e = v["expected"]
        assert (e["status"] == "REJECTED") == (e["final_epistemic_state"] is None), v["id"]


def test_without_mandate_or_profile_nothing_changes():
    """A context without `mandate` and `evidence_profile` gives the same record as before."""
    for v in DOC["vectors"][:3]:
        ctx = {k: x for k, x in v["context"].items() if k not in ("mandate", "mandate_events", "evidence_profile")}
        recs = [EvidenceRecord(**e) for e in v["evidence"]]
        got = kernel(v["registry"]).verify(VerificationRequest(v["name"], EpistemicState(v["claimed_state"]), recs, ctx))
        assert got.mandate is None and got.evidence_profile is None
        assert "mandate" not in got.to_dict() and "evidence_profile" not in got.to_dict()
