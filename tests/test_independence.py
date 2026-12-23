"""The verifier identity is the Operator when a registry is in use (issue #36)."""
import json
import random
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import make_golden as g  # noqa: E402
from gravit_verifier.conformance import load_cases  # noqa: E402
from gravit_verifier.kernel import EpistemicState, EvidenceRecord, VerificationRequest  # noqa: E402
from gravit_verifier.registry import TrustRoot, VerifierRegistry  # noqa: E402

G = ROOT / "tests" / "golden"
TRUST_ROOT = TrustRoot.from_file(G / "trust_root.json")
VECTORS = json.loads((G / "independence_vectors.json").read_text(encoding="utf-8"))["vectors"]
_kernels = {}


def decide(stem, name, claimed, evidence, context):
    if stem not in _kernels:
        _kernels[stem] = g.build_kernel(
            VerifierRegistry.from_file(G / f"{stem}.json", TRUST_ROOT) if stem else None)
    return _kernels[stem].verify(VerificationRequest(
        name, EpistemicState(claimed) if claimed else None,
        [EvidenceRecord.from_json(e) for e in evidence], context)).to_dict()


@pytest.mark.parametrize("v", VECTORS, ids=[v["id"] for v in VECTORS])
def test_vector(v):
    stem = None if v["registry"] == "none" else v["registry"]
    assert decide(stem, v["name"], v["claimed_state"], v["evidence"], v["context"]) == v["expected"]


def test_relabelling_does_not_meet_the_profile():
    by_id = {v["id"]: v["expected"] for v in VECTORS}
    assert by_id["OP-005"]["evidence_profile"]["met"] is False
    # Same signed content, one unsigned member changed: the same decision.
    # (The two vectors have different artifact_ids, hence different decision_ids.)
    for k in ("final_epistemic_state", "status", "reason", "convergence_metrics", "evidence_profile"):
        assert by_id["OP-006"][k] == by_id["OP-005"][k]


def test_verifier_id_never_changes_a_decision_with_a_registry():
    """Over the whole conformance suite: changing or removing verifier_id, which
    is not signed, gives the same Decision Record, decision_id included."""
    rng = random.Random(36)
    checked = 0
    for c in load_cases(ROOT):
        v = c["vector"]
        if not v["use_registry"]:
            continue
        for _ in range(5):
            evidence = []
            for e in v["evidence"]:
                e = dict(e)
                value = rng.choice(["v1", "v2", "same", "", None, 7, ["x"], g.DELETE])
                if value is g.DELETE:
                    e.pop("verifier_id", None)
                else:
                    e["verifier_id"] = value
                evidence.append(e)
            assert decide(c["registry"], v["name"], v["claimed_state"], evidence, v["context"]) == c["expected"], c["id"]
            checked += 1
    assert checked > 500
