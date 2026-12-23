"""The Decision Record lists every counted false and null Record (issue #33) and
states a missing registry, whatever state the gates reach."""
import itertools
import json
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
VECTORS = json.loads((G / "result_vectors.json").read_text(encoding="utf-8"))["vectors"]
KERNELS = {True: g.build_kernel(VerifierRegistry.from_file(G / "registry.json",
                                                           TrustRoot.from_file(G / "trust_root.json"))),
           False: g.build_kernel()}


def decide(name, claimed, evidence, use_registry):
    return KERNELS[use_registry].verify(VerificationRequest(
        name, EpistemicState(claimed) if claimed else None,
        [EvidenceRecord.from_json(e) for e in evidence], {})).to_dict()


@pytest.mark.parametrize("v", VECTORS, ids=[v["id"] for v in VECTORS])
def test_vector(v):
    assert decide(v["name"], v["claimed_state"], v["evidence"], v["registry"] != "none") == v["expected"]


def test_every_counted_false_and_null_record_is_listed_in_the_suite():
    for c in load_cases(ROOT):
        d = c["expected"]
        excluded = [x["record_id"] for x in d["excluded_evidence"]]
        counted = [e for e in c["vector"]["evidence"] if e.get("record_id") not in excluded]
        m = d["convergence_metrics"]["CANON-RES-012"]
        assert m.get("contradicting_records", []) == [e["record_id"] for e in counted if e["result"] is False], c["id"]
        assert m.get("no_verdict_records", []) == [e["record_id"] for e in counted if e["result"] is None], c["id"]


def test_a_missing_registry_is_stated_in_every_suite_case():
    for c in load_cases(ROOT):
        stated = c["expected"]["convergence_metrics"]["CANON-SIG-011"].get("registry")
        assert (stated is False) == (not c["vector"]["use_registry"]), c["id"]


@pytest.mark.parametrize("use_registry", [True, False])
@pytest.mark.parametrize("claimed", ["Verified Fact", "Probabilistic Assessment", None])
def test_requests_that_differ_only_in_result_get_different_decision_ids(use_registry, claimed):
    for thetas in itertools.product([.9, .6, .3], repeat=2):
        seen = {}
        for results in itertools.product([True, False, None], repeat=2):
            evidence = [g.finish_record("x", g.ev(i + 1, thetas[i], f"v{i + 1}", "AB"[i], result=results[i]))
                        for i in range(2)]
            did = decide("x", claimed, evidence, use_registry)["decision_id"]
            assert did not in seen, (thetas, results, seen[did])
            seen[did] = results
