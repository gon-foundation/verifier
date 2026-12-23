"""Writes tests/golden/independence_vectors.json: vectors OP-001 to OP-013 for
the verifier identity in the independence check (GEVP Section "Independence
and Convergence", issue #36).

With a Verifier Registry the identity of a verifier is the Operator of the
signing key. verifier_id is not signed, so whoever relays a request can change
it; it must neither merge two Operators into one source nor split one Operator
into several. The latter let min_independent_operators be met with fewer
Operators than the profile asks. Without a registry verifier_id stays the
self-declared identity.

The file is separate from vectors.json, so that the base set of the published
differential runs (tools/difftest.py, tools/difftest_ext.py) does not change.

    python tools/make_independence_vectors.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import make_golden as g  # noqa: E402
from gravit_verifier.kernel import EpistemicState, EvidenceRecord, VerificationRequest  # noqa: E402
from gravit_verifier.registry import TrustRoot, VerifierRegistry  # noqa: E402

OUT = ROOT / "tests" / "golden"
FACT, PROB = "Verified Fact", "Probabilistic Assessment"
ev, DELETE = g.ev, g.DELETE


def vid(value):
    """verifier_id changed after signing; the signature stays valid."""
    return {"verifier_id": value}


def profile(n, state=FACT):
    return {"evidence_profile": {"profile_id": "gevp-profile/test-operators", "version": 1, "claimed_state": state,
                                 "registry_required": True, "min_independent_operators": n}}


# (id, name, description, claimed state, context, evidence, registry)
CASES = [
    ("OP-001", "operators_same_verifier_id", "two Operators, verifier_id made equal after signing: still two sources",
     FACT, {}, [ev(1, .9, "v1", "A"), ev(2, .9, "v2", "B", tamper=vid("v1"))], True),
    ("OP-002", "operators_verifier_id_removed", "two Operators, both verifier_id removed: still two sources",
     FACT, {}, [ev(1, .9, "v1", "A", tamper=vid(DELETE)), ev(2, .9, "v2", "B", tamper=vid(DELETE))], True),
    ("OP-003", "operators_verifier_id_not_string", "two Operators, verifier_id null and a number: still two sources",
     FACT, {}, [ev(1, .9, "v1", "A", tamper=vid(None)), ev(2, .9, "v2", "B", tamper=vid(5))], True),
    ("OP-004", "one_operator_relabelled", "one key, second verifier_id invented after signing: one source",
     FACT, {}, [ev(1, .9, "v1", "A"), ev(2, .9, "v1", "B", tamper=vid("zz"))], True),
    ("OP-005", "profile_three_two_operators", "profile asks three Operators, two given (control)",
     FACT, profile(3), [ev(1, .9, "v1", "A"), ev(2, .9, "v1", "C"), ev(3, .9, "v2", "B")], True),
    ("OP-006", "profile_three_two_operators_relabelled",
     "as OP-005, one verifier_id changed after signing: the profile must stay unmet",
     FACT, profile(3), [ev(1, .9, "v1", "A"), ev(2, .9, "v1", "C", tamper=vid("zz")), ev(3, .9, "v2", "B")], True),
    ("OP-007", "profile_three_two_keys_one_operator", "profile asks three Operators, three keys of two Operators",
     FACT, profile(3), [ev(1, .9, "v1", "A"), ev(2, .9, "v1b", "C"), ev(3, .9, "v2", "B")], True),
    ("OP-008", "profile_three_operators_same_verifier_id",
     "three Operators, one common verifier_id: the profile is met",
     FACT, profile(3), [ev(1, .9, "v1", "A"), ev(2, .9, "v2", "B", tamper=vid("v1")),
                        ev(3, .9, "v3", "C", tamper=vid("v1"))], True),
    ("OP-009", "profile_two_one_operator_probabilistic",
     "claim Probabilistic Assessment, profile asks two Operators, two keys of one Operator",
     PROB, profile(2, PROB), [ev(1, .6, "v1", "A"), ev(2, .6, "v1b", "C")], True),
    ("OP-010", "operator_represented_by_lowest_theta",
     "a relabelled weak Record still represents its Operator: h is 2/3, no convergence",
     FACT, {}, [ev(1, .9, "v1", "A"), ev(2, .4, "v1", "B", tamper=vid("zz")), ev(3, .9, "v2", "C"),
                ev(4, .9, "v3", "D")], True),
    ("OP-011", "operators_shared_provenance", "two Operators with one provenance stay one source",
     FACT, {}, [ev(1, .9, "v1", "A"), ev(2, .9, "v2", "A")], True),
    ("OP-012", "false_with_same_verifier_id_blocks",
     "a signed false Record is listed and blocks, also when its verifier_id was made equal",
     FACT, {}, [ev(1, .9, "v1", "A"), ev(2, .9, "v2", "B", result=False, tamper=vid("v1"))], True),
    ("OP-013", "no_registry_verifier_id_groups", "without a registry verifier_id is the identity (control)",
     PROB, {}, [ev(1, .9, "v1", "A"), ev(2, .9, "v1", "B")], False),
]


def main() -> None:
    root = TrustRoot.from_file(OUT / "trust_root.json")
    registry = VerifierRegistry.from_file(OUT / "registry.json", root)
    kernels = {True: g.build_kernel(registry), False: g.build_kernel()}
    vectors = []
    for oid, name, desc, claim, context, evidence, use_registry in CASES:
        evidence = [g.finish_record(name, dict(e)) for e in evidence]
        req = VerificationRequest(name, EpistemicState(claim), [EvidenceRecord.from_json(e) for e in evidence], context)
        expected = kernels[use_registry].verify(req).to_dict()
        assert expected == kernels[use_registry].verify(req).to_dict()
        vectors.append(dict(id=oid, name=name, description=desc, registry="registry" if use_registry else "none",
                            claimed_state=claim, evidence=evidence, context=context, expected=expected))
    doc = {"note": "TEST keys only. registry: tests/golden/registry.json; v1 and v1b are two keys of one Operator.",
           "vectors": vectors}
    (OUT / "independence_vectors.json").write_text(
        json.dumps(doc, indent=1, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    for v in vectors:
        e = v["expected"]
        n = e["convergence_metrics"]["CANON-NAL-001"]["independent_records"]
        print(f"{v['id']} {v['name']:42s} {str(e['final_epistemic_state']):26s} {e['status']:9s} sources={n}")


if __name__ == "__main__":
    main()
