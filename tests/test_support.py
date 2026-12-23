"""The three rules of draft-gravit-gevp-23, on the vectors and on small exhaustive sets."""
import itertools
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import make_golden as g  # noqa: E402
from gravit_verifier.kernel import EpistemicState, EvidenceRecord, VerificationRequest  # noqa: E402
from gravit_verifier.registry import TrustRoot, VerifierRegistry  # noqa: E402

G = ROOT / "tests" / "golden"
VECTORS = json.loads((G / "support_vectors.json").read_text(encoding="utf-8"))["vectors"]
ROOT_KEYS = TrustRoot.from_file(G / "trust_root.json")
KERNELS = {s: g.build_kernel(VerifierRegistry.from_file(G / f"{s}.json", ROOT_KEYS))
           for s in ("registry", "registry_bio")}


def decide(stem, name, claimed, evidence, context):
    return KERNELS[stem].verify(VerificationRequest(
        name, EpistemicState(claimed) if claimed else None,
        [EvidenceRecord.from_json(e) for e in evidence], context)).to_dict()


@pytest.mark.parametrize("v", VECTORS, ids=[v["id"] for v in VECTORS])
def test_vector(v):
    assert decide(v["registry"], v["name"], v["claimed_state"], v["evidence"], v["context"]) == v["expected"]


@pytest.mark.parametrize("claimed", ["Verified Fact", "Probabilistic Assessment", "Speculative Claim", None])
def test_success_never_rests_on_false_records_alone(claimed):
    for n in (1, 2, 3):
        for thetas in itertools.product([.9, .3], repeat=n):
            for results in itertools.product([True, False, None], repeat=n):
                evidence = [g.finish_record("x", g.ev(i, thetas[i], f"v{i + 1}", "ABC"[i], result=results[i]))
                            for i in range(n)]
                d = decide("registry", "x", claimed, evidence, {})
                contradicted = False in results and True not in results
                assert ("the claim is contradicted" in d["reason"]) >= contradicted
                if claimed and contradicted:
                    assert d["status"] == "DEGRADED"
