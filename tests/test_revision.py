"""Revision vectors R-001 to R-004 (GEVP-14 re-evaluation, `supersedes`)."""

import json
from pathlib import Path

import pytest

from gravit_verifier.kernel import (
    SUPERSEDES_IGNORED, EpistemicState, EvidenceRecord, VerificationRequest, VerifierKernel,
)
from gravit_verifier.loader import load_bindings_from_dir
from gravit_verifier.registry import TrustRoot, VerifierRegistry

ROOT = Path(__file__).resolve().parents[1]
G = ROOT / "tests" / "golden"
DOC = json.loads((G / "revision_vectors.json").read_text())


def kernel(which):
    reg = None
    if which != "none":
        reg = VerifierRegistry.from_bytes((G / f"{which}.json").read_bytes(),
                                          (G / f"{which}.json.sig").read_text(),
                                          TrustRoot.from_file(G / "trust_root.json"))
    k = VerifierKernel(reg)
    for b in load_bindings_from_dir(ROOT / "bindings"):
        k.load_binding(b)
    return k


@pytest.mark.parametrize("v", DOC["vectors"], ids=lambda v: v["id"])
def test_revision_vector(v):
    recs = [EvidenceRecord(**e) for e in v["evidence"]]
    for step in ("before", "after"):
        s = v[step]
        got = kernel(s["registry"]).verify(
            VerificationRequest(v["name"], EpistemicState(v["claimed_state"]), recs, s["context"])).to_dict()
        assert got == s["expected"], (v["id"], step)
    a, b = v["after"]["expected"], v["before"]["expected"]
    if v["id"] == "R-004":
        assert "supersedes" not in a and a["reason"].endswith(SUPERSEDES_IGNORED)
    else:
        assert a["supersedes"] == b["decision_id"]
    assert "supersedes" not in b


def test_no_supersedes_key_means_unchanged_record():
    v = DOC["vectors"][0]
    recs = [EvidenceRecord(**e) for e in v["evidence"]]
    d = kernel("registry").verify(VerificationRequest(v["name"], EpistemicState("Verified Fact"), recs, {})).to_dict()
    assert d == v["before"]["expected"]
