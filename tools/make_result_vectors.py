"""Writes tests/golden/result_vectors.json: vectors RS-001 to RS-014 for what a
Decision Record states below a Verified Fact.

- RS-001 to RS-010 (GEVP Section "The Signed Result", issue #33): the record
  lists the record_id of every counted Record with result false or null, whatever
  state the gates reach. Without such a Record nothing is added.
- RS-011 to RS-014 (GEVP Section "Verifier Registry and Trust Root"): without a
  Verifier Registry the record states `registry: false` under CANON-SIG-011,
  whatever state the gates reach.

The file is separate from vectors.json, so that the base set of the published
differential runs (tools/difftest.py, tools/difftest_ext.py) does not change.

    python tools/make_result_vectors.py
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
ev = g.ev

# (id, name, description, claimed state, evidence, registry)
CASES = [
    ("RS-001", "one_false_probabilistic", "one signed false Record, claim Probabilistic Assessment: listed",
     PROB, [ev(1, .9, "v1", "A", result=False)], True),
    ("RS-002", "one_null_probabilistic", "one signed null Record, claim Probabilistic Assessment: listed",
     PROB, [ev(1, .9, "v1", "A", result=None)], True),
    ("RS-003", "one_true_probabilistic", "one signed true Record: no lists are added (control)",
     PROB, [ev(1, .9, "v1", "A")], True),
    ("RS-004", "false_without_convergence", "a false Record with low theta prevents convergence: still listed",
     FACT, [ev(1, .9, "v1", "A"), ev(2, .4, "v2", "B", result=False)], True),
    ("RS-005", "null_without_convergence", "a null Record with theta 0.5 prevents convergence: still listed",
     FACT, [ev(1, .9, "v1", "A"), ev(2, .5, "v2", "B", result=None)], True),
    ("RS-006", "false_and_null_without_convergence", "both lists, each in request order",
     FACT, [ev(1, .6, "v1", "A", result=None), ev(2, .6, "v2", "B", result=False), ev(3, .6, "v3", "C", result=None),
            ev(4, .6, "v4", "D", result=False), ev(5, .6, "v5", "E")], True),
    ("RS-007", "false_same_operator", "one Operator signs true and false: the false Record is listed",
     FACT, [ev(1, .9, "v1", "A"), ev(2, .9, "v1b", "B", result=False)], True),
    ("RS-008", "false_no_claim", "no claimed state: the false Record is listed",
     None, [ev(1, .9, "v1", "A", result=False)], True),
    ("RS-009", "false_excluded_not_listed", "an unsigned false Record is excluded and not listed as counted",
     PROB, [ev(1, .9, "v1", "A"), ev(2, .9, "v2", "B", key=None, result=False)], True),
    ("RS-010", "false_no_timestamp_speculative", "state lowered to Speculative Claim: the false Record is listed",
     PROB, [ev(1, .9, "v1", "A", ts="", result=False)], True),
    ("RS-011", "no_registry_probabilistic", "no registry, claim Probabilistic Assessment: registry false is stated",
     PROB, [ev(1, .9, "v1", "A")], False),
    ("RS-012", "no_registry_false", "no registry and a false Record: both are stated",
     PROB, [ev(1, .9, "v1", "A", result=False)], False),
    ("RS-013", "no_registry_no_claim", "no registry, no claimed state: registry false is stated",
     None, [ev(1, .9, "v1", "A")], False),
    ("RS-014", "no_registry_no_evidence", "no registry, no Record: REJECTED, registry false is stated",
     PROB, [], False),
]


def main() -> None:
    root = TrustRoot.from_file(OUT / "trust_root.json")
    registry = VerifierRegistry.from_file(OUT / "registry.json", root)
    kernels = {True: g.build_kernel(registry), False: g.build_kernel()}
    vectors = []
    for vid, name, desc, claim, evidence, use_registry in CASES:
        evidence = [g.finish_record(name, dict(e)) for e in evidence]
        req = VerificationRequest(name, EpistemicState(claim) if claim else None,
                                  [EvidenceRecord.from_json(e) for e in evidence], {})
        expected = kernels[use_registry].verify(req).to_dict()
        assert expected == kernels[use_registry].verify(req).to_dict()
        vectors.append(dict(id=vid, name=name, description=desc, registry="registry" if use_registry else "none",
                            claimed_state=claim, evidence=evidence, context={}, expected=expected))
    doc = {"note": "TEST keys only. registry: tests/golden/registry.json; v1 and v1b are two keys of one Operator.",
           "vectors": vectors}
    (OUT / "result_vectors.json").write_text(
        json.dumps(doc, indent=1, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    for v in vectors:
        e = v["expected"]
        m = e["convergence_metrics"]
        print(f"{v['id']} {v['name']:36s} {str(e['final_epistemic_state']):26s} {e['status']:9s} "
              f"RES={ {k: x for k, x in m['CANON-RES-012'].items() if k.endswith('records')} } "
              f"SIG.registry={m['CANON-SIG-011'].get('registry')}")


if __name__ == "__main__":
    main()
