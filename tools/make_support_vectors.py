"""Writes tests/golden/support_vectors.json: vectors SP-001 to SP-017 for the
three rules of draft-gravit-gevp-23.

- SP-001 to SP-007: if every verdict in the counted Records is false, a claimed
  state is never reported as SUCCESS (CANON-RES-012).
- SP-008 to SP-010: min_independent_operators counts only sources whose Records
  have result true.
- SP-011 to SP-017: the profile member records_cover_artifact asks that every
  counted Record covers the content of the Artifact Statement.

    python tools/make_support_vectors.py
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import make_bio_profile_vectors as bio  # noqa: E402  (test content and Artifact Statements)
import make_golden as g  # noqa: E402
from gravit_verifier.kernel import EpistemicState, EvidenceRecord, VerificationRequest  # noqa: E402
from gravit_verifier.registry import TrustRoot, VerifierRegistry  # noqa: E402

OUT = ROOT / "tests" / "golden"
FACT, PROB, SPEC = "Verified Fact", "Probabilistic Assessment", "Speculative Claim"
HASH = hashlib.sha3_256(bio.DATA).hexdigest()
ev = g.ev


def plain(_name):
    return {}


def operators(n, state):
    return lambda _name: {"evidence_profile": {"profile_id": "gevp-profile/test-support", "version": 1,
                                               "claimed_state": state, "registry_required": True,
                                               "min_independent_operators": n}}


def cover(value=True, state=FACT, statement=True, content=bio.DATA):
    prof = {"profile_id": "gevp-profile/test-cover", "version": 1, "claimed_state": state,
            "registry_required": True, "records_cover_artifact": value}
    return lambda name: bio.ctx(name, prof, statement=statement, content=content)


def two(h1=HASH, h2=HASH):
    return [ev(1, .9, "v1", "A", h=h1), ev(2, .9, "v2", "B", h=h2)]


# (id, name, description, claimed state, evidence, context, registry)
CASES = [
    ("SP-001", "true_and_false_probabilistic", "one Record true, one false, no convergence: SUCCESS as before (control)",
     PROB, [ev(1, .9, "v1", "A"), ev(2, .4, "v2", "B", result=False)], plain, "registry"),
    ("SP-002", "false_and_null_probabilistic", "one Record false, one null, none true: DEGRADED",
     PROB, [ev(1, .9, "v1", "A", result=False), ev(2, .5, "v2", "B", result=None)], plain, "registry"),
    ("SP-003", "two_false_converging_speculative", "two converging false Records, claim Speculative Claim: DEGRADED",
     SPEC, [ev(1, .9, "v1", "A", result=False), ev(2, .9, "v2", "B", result=False)], plain, "registry"),
    ("SP-004", "one_false_speculative", "one false Record, claim Speculative Claim: DEGRADED although the state is higher",
     SPEC, [ev(1, .9, "v1", "A", result=False)], plain, "registry"),
    ("SP-005", "one_null_speculative", "one null Record: no verdict is not a contradiction, SUCCESS (control)",
     SPEC, [ev(1, .9, "v1", "A", result=None)], plain, "registry"),
    ("SP-006", "true_excluded_false_counted", "the true Record is unsigned and does not count: DEGRADED",
     PROB, [ev(1, .9, "v1", "A", key=None), ev(2, .9, "v2", "B", result=False)], plain, "registry"),
    ("SP-007", "one_false_claims_fact", "one false Record, claim Verified Fact: the reason names the contradiction",
     FACT, [ev(1, .9, "v1", "A", result=False)], plain, "registry"),
    ("SP-008", "operators_null_not_counted", "profile asks three Operators, one of three gives no verdict: unmet",
     FACT, [ev(1, .9, "v1", "A"), ev(2, .9, "v2", "B"), ev(3, .9, "v3", "C", result=None)],
     operators(3, FACT), "registry"),
    ("SP-009", "operators_three_true", "profile asks three Operators, three Records true: met (control)",
     FACT, [ev(1, .9, "v1", "A"), ev(2, .9, "v2", "B"), ev(3, .9, "v3", "C")], operators(3, FACT), "registry"),
    ("SP-010", "operators_null_does_not_merge", "a null Record shares a key and a provenance with two true ones: "
     "two supporting sources, met", PROB,
     [ev(1, .9, "v1", "A"), ev(2, .9, "v2", "B"), ev(3, .9, "v1", "B", result=None)], operators(2, PROB), "registry"),
    ("SP-011", "cover_met", "both Records carry the hash of the Artifact Statement: met",
     FACT, two(), cover(), "registry_bio"),
    ("SP-012", "cover_other_content", "both Records agree with each other but cover other content: unmet",
     FACT, two("h", "h"), cover(), "registry_bio"),
    ("SP-013", "cover_no_statement", "no Artifact Statement: unmet",
     FACT, two(), cover(statement=False), "registry_bio"),
    ("SP-014", "cover_no_records", "admissible statement without any Record: unmet",
     SPEC, [], cover(state=SPEC), "registry_bio"),
    ("SP-015", "cover_not_boolean", "records_cover_artifact is a string: profile invalid",
     FACT, two(), cover("yes"), "registry_bio"),
    ("SP-016", "cover_false_asks_nothing", "records_cover_artifact false: other content is allowed (control)",
     FACT, two("h", "h"), cover(False), "registry_bio"),
    ("SP-017", "cover_statement_integrity", "content changed after signing: statement not admissible, unmet",
     FACT, two(), cover(content=bio.OTHER), "registry_bio"),
]


def main() -> None:
    root = TrustRoot.from_file(OUT / "trust_root.json")
    kernels = {s: g.build_kernel(VerifierRegistry.from_file(OUT / f"{s}.json", root))
               for s in ("registry", "registry_bio")}
    vectors = []
    for vid, name, desc, claim, evidence, make_ctx, registry in CASES:
        evidence = [g.finish_record(name, dict(e, _sign=dict(e["_sign"]))) for e in evidence]
        context = make_ctx(name)
        req = VerificationRequest(name, EpistemicState(claim), [EvidenceRecord.from_json(e) for e in evidence], context)
        expected = kernels[registry].verify(req).to_dict()
        assert expected == kernels[registry].verify(req).to_dict()
        vectors.append(dict(id=vid, name=name, description=desc, registry=registry, claimed_state=claim,
                            evidence=evidence, context=context, expected=expected))
    doc = {"note": "TEST keys and example schema names only. Registries: tests/golden/registry.json and "
                   "tests/golden/registry_bio.json.", "vectors": vectors}
    (OUT / "support_vectors.json").write_text(
        json.dumps(doc, indent=1, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    for v in vectors:
        e = v["expected"]
        pr = e.get("evidence_profile") or {}
        print(f"{v['id']} {v['name']:34s} {str(e['final_epistemic_state']):26s} {e['status']:9s} "
              f"{pr.get('unmet', '')} {e['reason'][:110]}")


if __name__ == "__main__":
    main()
