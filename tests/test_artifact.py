"""Artifact Statement and CANON-VAL-002 revision 2.0 (GEVP-21)."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

from gravit_verifier.kernel import EpistemicState, EvidenceRecord, VerificationRequest, evaluation_result
from gravit_verifier.loader import load_bindings_from_dir
from gravit_verifier.kernel import VerifierKernel
from gravit_verifier.registry import RegistryError, TrustRoot, VerifierRegistry

ROOT = Path(__file__).resolve().parent.parent
G = ROOT / "tests" / "golden"
VECTORS = json.loads((G / "artifact_vectors.json").read_text(encoding="utf-8"))["vectors"]


def kernel(which):
    k = VerifierKernel(VerifierRegistry.from_file(G / "registry_artifact.json", TrustRoot.from_file(G / "trust_root.json"))
                       if which != "none" else None)
    for b in load_bindings_from_dir(ROOT / "bindings"):
        k.load_binding(b)
    return k


@pytest.mark.parametrize("v", VECTORS, ids=[v["id"] for v in VECTORS])
def test_artifact_vectors(v):
    claimed = EpistemicState(v["claimed_state"]) if v["claimed_state"] else None
    req = VerificationRequest(v["name"], claimed, [EvidenceRecord.from_json(e) for e in v["evidence"]], v["context"])
    assert kernel(v["registry"]).verify(req).to_dict() == v["expected"]


def test_admissible_statement_alone_gives_speculative_claim():
    e = next(v for v in VECTORS if v["id"] == "AS-001")["expected"]
    assert (e["status"], e["final_epistemic_state"]) == ("SUCCESS", "Speculative Claim")
    assert e["artifact_admissibility"]["admissible"] and e["artifact_admissibility"]["origin"] == "op-origin"
    assert e["convergence_metrics"]["CANON-VAL-002"] == {"record_count": 0}


def test_every_reason_rejects_even_with_two_records():
    reasons = {v["expected"]["artifact_admissibility"]["reason"] for v in VECTORS
               if v["expected"].get("artifact_admissibility", {}).get("admissible") is False}
    assert reasons == {"malformed", "artifact_mismatch", "unknown_key", "revoked_key", "bad_signature",
                       "integrity", "stale", "schema_not_accepted", "no_registry"}
    for v in VECTORS:
        a = v["expected"].get("artifact_admissibility")
        if a and not a["admissible"]:
            assert v["expected"]["status"] == "REJECTED" and v["expected"]["final_epistemic_state"] is None


def test_without_statement_no_member():
    for v in VECTORS:
        if "artifact_statement" not in v["context"]:
            assert "artifact_admissibility" not in v["expected"]


def test_statement_without_registry_is_not_evaluable():
    r = evaluation_result(EpistemicState.SPECULATIVE_CLAIM, {"artifact_statement": {}}, False)
    assert r["result"] == "not_evaluable" and "CANON-VAL-002" in r["reasons"][0]
    assert evaluation_result(EpistemicState.SPECULATIVE_CLAIM, {"artifact_statement": {}}, True)["result"] == "evaluated"


def _load(signer, extra):
    data = json.dumps({"registry_version": 1, "verifiers": [], **extra}).encode()
    return VerifierRegistry.from_bytes(data, signer.sign_registry(data, signer.roots[:2]), signer.trust_root)


@pytest.mark.parametrize("bad", ["gravit-claim-v1", [""], ["a\nb"], [1], {"x": 1}])
def test_accepted_schemas_must_be_a_list_of_clean_strings(signer, bad):
    with pytest.raises(RegistryError, match="accepted_schemas"):
        _load(signer, {"accepted_schemas": bad})


def test_registry_without_accepted_schemas_accepts_none(signer):
    assert _load(signer, {}).accepted_schemas == frozenset()
    assert _load(signer, {"accepted_schemas": ["s1"]}).accepted_schemas == frozenset({"s1"})


def test_vectors_are_reproducible():
    before = (G / "artifact_vectors.json").read_bytes()
    subprocess.run([sys.executable, str(ROOT / "tools" / "make_artifact_vectors.py")], check=True, capture_output=True)
    assert (G / "artifact_vectors.json").read_bytes() == before
