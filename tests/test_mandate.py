"""Mandate vectors M-001 to M-017 (CANON-MND-013), profile vectors P-001 to P-008 and
resumption-after-compromise vectors C-001 to C-009."""

import json
from pathlib import Path

import pytest

from gravit_verifier.kernel import EpistemicState, EvidenceRecord, VerificationRequest, VerifierKernel
from gravit_verifier.loader import load_bindings_from_dir
from gravit_verifier.registry import RegistryError, TrustRoot, VerifierRegistry

ROOT = Path(__file__).resolve().parents[1]
G = ROOT / "tests" / "golden"
DOC = json.loads((G / "mandate_vectors.json").read_text())
EXISTING = json.loads((G / "vectors.json").read_text())


def kernel(which):
    reg = None
    if which != "none":
        name = {"registry": "registry.json", "valid_from": "registry_valid_from.json"}.get(which, which + ".json")
        reg = VerifierRegistry.from_bytes((G / name).read_bytes(), (G / (name + ".sig")).read_text(),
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


def test_valid_from_must_be_text():
    """valid_from is signed by the Trust Root; a non-string value rejects the registry."""
    import sys
    sys.path.insert(0, str(ROOT / "tools"))
    import make_golden as g
    doc = json.loads(g.registry_bytes())
    doc["verifiers"][0]["valid_from"] = 20260101
    data = (json.dumps(doc, indent=1, sort_keys=True) + "\n").encode()
    with pytest.raises(RegistryError, match="valid_from"):
        VerifierRegistry.from_bytes(data, g.registry_signatures(data), TrustRoot.from_file(G / "trust_root.json"))


def test_events_without_reason_keep_v1_message():
    from gravit_verifier.mandate import mandate_event_signing_message
    e = {"mandate_id": "m", "event_type": "mandate-suspended", "suspension_id": "s", "event_timestamp": "t",
         "issuer": "i", "set_sha256": "h"}
    assert mandate_event_signing_message(e).startswith(b"gravit-mandate-event-v1\n")
    assert mandate_event_signing_message(dict(e, reason="compromise")).startswith(b"gravit-mandate-event-v2\n")
    assert mandate_event_signing_message(dict(e, reason="compromise")).endswith(b"\ncompromise")


@pytest.mark.parametrize("bad", ["abc", ["ABC"], ["0" * 63], [123], {"x": 1}])
def test_withdrawn_mandate_events_must_be_digests(bad):
    """withdrawn_mandate_events is signed by the Trust Root; anything but a list of
    lowercase SHA3-256 hex digests rejects the registry (docs/compromise-edge-cases.md)."""
    import sys
    sys.path.insert(0, str(ROOT / "tools"))
    import make_golden as g
    doc = json.loads(g.registry_bytes())
    doc["withdrawn_mandate_events"] = bad
    data = (json.dumps(doc, indent=1, sort_keys=True) + "\n").encode()
    with pytest.raises(RegistryError, match="withdrawn_mandate_events"):
        VerifierRegistry.from_bytes(data, g.registry_signatures(data), TrustRoot.from_file(G / "trust_root.json"))
