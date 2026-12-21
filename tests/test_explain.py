"""Decision explanations: evaluated vs not evaluable, rule revisions, independence basis."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from gravit_verifier.registry import RegistryError, _independence_evidence

ROOT = Path(__file__).resolve().parent.parent
EX = ROOT / "examples" / "explained"


@pytest.fixture(scope="module")
def cases():
    subprocess.run([sys.executable, str(ROOT / "tools" / "make_explained_examples.py")], check=True, capture_output=True)
    return {p.stem: json.loads(p.read_text()) for p in EX.glob("case-*.json")}


def x(cases, name):
    return cases[name]["explanation"]


def test_evidenced_operators(cases):
    e = x(cases, "case-1-two-evidenced-operators")
    assert e["evaluation"]["result"] == "evaluated"
    assert {o["status"] for o in e["independence"]["operators"]} == {"evidenced"}
    assert e["independence"]["registry_digest"] and e["independence"]["limits"]


def test_assumed_operator_is_marked(cases):
    e = x(cases, "case-2-one-operator-assumed")
    assert e["outcome"]["status"] == "SUCCESS"  # the kernel's decision is unchanged ...
    statuses = {o["operator"]: o["status"] for o in e["independence"]["operators"]}
    assert statuses["Example Operator C GmbH"] == "assumed, not evidenced"  # ... but the assumption is explicit
    assert "assumed" in e["independence"]["conclusion"]


def test_one_operator_is_one_source(cases):
    e = x(cases, "case-3-two-keys-one-operator")
    assert len(e["independence"]["operators"]) == 1
    assert "one source" in e["independence"]["conclusion"]


def test_no_registry_is_not_an_evaluated_denial(cases):
    e = x(cases, "case-4-no-registry")
    assert e["evaluation"]["result"] == "not_evaluable"
    assert e["outcome"]["status"] != "SUCCESS"


def test_rule_revisions_are_reported(cases):
    rules = x(cases, "case-1-two-evidenced-operators")["rules_applied"]
    assert rules and all(r["revision"] for r in rules)


def test_explanation_does_not_change_golden_decisions():
    out = subprocess.run([sys.executable, str(ROOT / "tools" / "verify_golden.py")], capture_output=True, text=True)
    assert out.returncode == 0, out.stdout[-500:]


@pytest.mark.parametrize("bad", ["x", [{"type": "", "sha256": "0" * 64}], [{"type": "t", "sha256": "ABC"}],
                                 [{"type": "t", "sha256": "0" * 64, "ref": 3}]])
def test_malformed_independence_evidence_rejected(bad):
    with pytest.raises(RegistryError):
        _independence_evidence(bad, 0)


def _golden_explanation(name):
    """Explanation for one golden vector, with the golden registry when the vector uses it."""
    from gravit_verifier.kernel import EpistemicState, EvidenceRecord, VerificationRequest, VerifierKernel
    from gravit_verifier.explain import explain
    from gravit_verifier.loader import load_bindings_from_dir
    from gravit_verifier.registry import TrustRoot, VerifierRegistry
    g = ROOT / "tests" / "golden"
    v = next(v for v in json.loads((g / "vectors.json").read_text()) if v["name"] == name)
    reg = VerifierRegistry.from_file(g / "registry.json", TrustRoot.from_file(g / "trust_root.json")) if v["use_registry"] else None
    k = VerifierKernel(reg)
    for b in load_bindings_from_dir(ROOT / "bindings"):
        k.load_binding(b)
    req = VerificationRequest(v["name"], EpistemicState(v["claimed_state"]) if v["claimed_state"] else None,
                              [EvidenceRecord.from_json(e) for e in v["evidence"]], v["context"])
    return explain(req, k.verify(req), k)


def test_incomplete_freshness_policy_is_not_evaluable():  # issue #51, GEVP Sec 8.2
    e = _golden_explanation("freshness_policy_incomplete_demotes")
    assert e["evaluation"]["result"] == "not_evaluable"
    assert any("freshness policy" in r for r in e["evaluation"]["reasons"])


def test_complete_freshness_policy_stays_evaluated():
    for v in json.loads((ROOT / "tests" / "golden" / "vectors.json").read_text()):
        ctx = v["context"]
        if v["use_registry"] and "evaluation_time" in ctx and isinstance(ctx.get("freshness_max_age_seconds"), int):
            assert _golden_explanation(v["name"])["evaluation"]["result"] == "evaluated", v["name"]


def test_evaluation_result_follows_the_claimed_state():  # GEVP "Result Vocabulary", spec-coverage rows 14, 18, 19
    from gravit_verifier.kernel import EpistemicState, evaluation_result
    ok = {"evaluation_time": "2026-12-21T00:00:00Z", "freshness_max_age_seconds": 60}
    assert evaluation_result(EpistemicState.PROBABILISTIC_ASSESSMENT, ok, False)["result"] == "evaluated"
    assert evaluation_result(None, {}, False)["result"] == "evaluated"
    assert evaluation_result(EpistemicState.VERIFIED_FACT, ok, False)["result"] == "not_evaluable"
    assert evaluation_result(EpistemicState.VERIFIED_FACT, ok, True)["result"] == "evaluated"
    assert evaluation_result(None, {"mandate": {}}, False)["reasons"] == [
        "no verifier registry loaded: mandate events (CANON-MND-013) cannot be checked"]
    assert evaluation_result(None, {"evaluation_time": "x"}, True)["result"] == "not_evaluable"
    assert evaluation_result(None, [], True)["result"] == "evaluated"
