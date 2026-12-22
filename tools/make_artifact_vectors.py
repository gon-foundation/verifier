"""Writes tests/golden/artifact_vectors.json and the TEST registry
tests/golden/registry_artifact.json (+ .sig): vectors AS-001 to AS-020 for the
Artifact Statement and CANON-VAL-002 revision 2.0 (GEVP-21).

registry_artifact is tests/golden/registry.json plus two origin keys (o1, op
"op-origin"; oR, revoked) and accepted_schemas ["gravit-claim-v1"]. The other
vector files and registries are not touched.

What the vectors pin:
- an admissible statement without any Record gives Speculative Claim
  (the case where CANON-VAL-002 decides the outcome);
- each of the seven reasons, and "no_registry", gives REJECTED even with
  two strong Records;
- statement plus Records: the higher gate decides as before;
- artifact_content without a statement changes nothing.

    python tools/make_artifact_vectors.py
"""
from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import make_golden as g  # noqa: E402
from gravit_verifier.artifact import artifact_signing_message  # noqa: E402
from gravit_verifier.kernel import EpistemicState, EvidenceRecord, VerificationRequest  # noqa: E402
from gravit_verifier.registry import TrustRoot, VerifierRegistry, key_id_for  # noqa: E402

OUT = ROOT / "tests" / "golden"
SCHEMA = "gravit-claim-v1"
CONTENT = b'{"claim":"the shipment left Basel on 2026-09-06","unit":"container 7"}'
CREATED = "2026-09-06T11:30:00Z"
FRESH = {"evaluation_time": "2026-09-06T13:00:00Z", "freshness_max_age_seconds": 7200}
ORIGINS = {"o1": ("op-origin", False), "oR": ("op-origin-revoked", True)}
for _n in ORIGINS:
    g.KEYS[_n] = g.test_key(_n)


def registry_bytes() -> bytes:
    saved = dict(g.REGISTERED)
    g.REGISTERED.update(ORIGINS)
    try:
        doc = json.loads(g.registry_bytes())
    finally:
        g.REGISTERED.clear()
        g.REGISTERED.update(saved)
    doc["accepted_schemas"] = [SCHEMA]
    return (json.dumps(doc, indent=1, sort_keys=True) + "\n").encode("utf-8")


def statement(artifact_id, key="o1", content=CONTENT, created=CREATED, schema=SCHEMA, sign_for=None,
              tamper=None, drop=None):
    """A signed statement; `tamper` changes members after signing, `drop` removes one."""
    sk = g.KEYS[key]
    st = {"artifact_id": sign_for or artifact_id, "content_sha3_256": hashlib.sha3_256(content).hexdigest(),
          "created": created, "schema_id": schema, "key_id": key_id_for(g.raw_public(sk))}
    st["signature"] = base64.b64encode(sk.sign(artifact_signing_message(st))).decode()
    st.update(tamper or {})
    if drop:
        st.pop(drop)
    return st


def ctx(st, content=CONTENT, **extra):
    c = {"artifact_statement": st, "artifact_content": base64.b64encode(content).decode()}
    c.update(extra)
    return c


def two():
    return [g.ev(1, .9, "v1", "A"), g.ev(2, .9, "v2", "B")]


OTHER = b'{"claim":"the shipment left Basel on 2026-09-07","unit":"container 7"}'
# (id, name, description, registry, claim, evidence, context(name))
CASES = [
    ("AS-001", "artifact_admissible_no_records", "admissible statement, no Record: Speculative Claim",
     "registry_artifact", "Speculative Claim", [], lambda n: ctx(statement(n))),
    ("AS-002", "artifact_admissible_no_records_no_claim", "admissible statement, no Record, no claim",
     "registry_artifact", None, [], lambda n: ctx(statement(n))),
    ("AS-003", "artifact_admissible_no_records_claims_fact", "admissible statement alone does not reach Verified Fact",
     "registry_artifact", "Verified Fact", [], lambda n: ctx(statement(n))),
    ("AS-004", "artifact_admissible_with_fresh_policy", "admissible statement inside the freshness window",
     "registry_artifact", "Speculative Claim", [], lambda n: ctx(statement(n), **FRESH)),
    ("AS-005", "artifact_admissible_two_records", "statement plus two independent Records: Verified Fact",
     "registry_artifact", "Verified Fact", two(), lambda n: ctx(statement(n))),
    ("AS-006", "artifact_admissible_one_record", "statement plus one Record: Probabilistic Assessment",
     "registry_artifact", "Verified Fact", [g.ev(1, .9, "v1", "A")], lambda n: ctx(statement(n))),
    ("AS-007", "artifact_malformed_missing_member", "schema_id missing: malformed, REJECTED despite two Records",
     "registry_artifact", "Verified Fact", two(), lambda n: ctx(statement(n, drop="schema_id"))),
    ("AS-008", "artifact_malformed_content", "artifact_content is not Base64: malformed",
     "registry_artifact", "Verified Fact", two(),
     lambda n: dict(ctx(statement(n)), artifact_content="not base64!")),
    ("AS-009", "artifact_malformed_created", "created is not YYYY-MM-DDTHH:MM:SSZ: malformed",
     "registry_artifact", "Speculative Claim", [], lambda n: ctx(statement(n, created="2026-09-06 11:30"))),
    ("AS-010", "artifact_mismatch", "statement signed for another artifact: artifact_mismatch",
     "registry_artifact", "Verified Fact", two(), lambda n: ctx(statement(n, sign_for="another-artifact"))),
    ("AS-011", "artifact_unknown_key", "origin key not in the registry: unknown_key",
     "registry_artifact", "Verified Fact", two(), lambda n: ctx(statement(n, key="ghost"))),
    ("AS-012", "artifact_revoked_key", "origin key revoked: revoked_key",
     "registry_artifact", "Verified Fact", two(), lambda n: ctx(statement(n, key="oR"))),
    ("AS-013", "artifact_bad_signature", "schema_id changed after signing: bad_signature",
     "registry_artifact", "Verified Fact", two(),
     lambda n: ctx(statement(n, tamper={"schema_id": "gravit-claim-v2"}))),
    ("AS-014", "artifact_integrity", "content differs from the signed hash: integrity",
     "registry_artifact", "Verified Fact", two(), lambda n: ctx(statement(n), content=OTHER)),
    ("AS-015", "artifact_stale", "statement older than the freshness window, Records fresh: stale",
     "registry_artifact", "Verified Fact", two(),
     lambda n: ctx(statement(n, created="2026-09-06T10:59:59Z"), **FRESH)),
    ("AS-016", "artifact_created_in_future", "created after evaluation_time: stale",
     "registry_artifact", "Speculative Claim", [],
     lambda n: ctx(statement(n, created="2026-09-06T13:00:01Z"), **FRESH)),
    ("AS-017", "artifact_schema_not_accepted", "schema not listed by the Trust Root: schema_not_accepted",
     "registry_artifact", "Verified Fact", two(), lambda n: ctx(statement(n, schema="private-schema-9"))),
    ("AS-018", "artifact_no_registry", "statement without a registry: REJECTED, not_evaluable",
     "none", "Speculative Claim", two(), lambda n: ctx(statement(n))),
    ("AS-019", "artifact_content_without_statement", "artifact_content alone: no admissibility member, as before",
     "registry_artifact", "Verified Fact", two(),
     lambda n: {"artifact_content": base64.b64encode(CONTENT).decode()}),
    ("AS-020", "artifact_no_statement_no_records", "no statement, no Record: REJECTED as in revision 20",
     "registry_artifact", "Speculative Claim", [], lambda n: {}),
]


def main() -> None:
    root = TrustRoot.from_bytes(g.trust_root_bytes())
    reg = registry_bytes()
    sigs = g.registry_signatures(reg)
    (OUT / "registry_artifact.json").write_bytes(reg)
    (OUT / "registry_artifact.json.sig").write_text(sigs, encoding="utf-8")
    kernels = {"registry_artifact": g.build_kernel(VerifierRegistry.from_bytes(reg, sigs, root)),
               "none": g.build_kernel()}
    vectors = []
    for vid, name, desc, which, claim, evidence, make_ctx in CASES:
        evidence = [g.finish_record(name, dict(e)) for e in evidence]
        context = make_ctx(name)
        claimed = EpistemicState(claim) if claim else None
        req = lambda: VerificationRequest(name, claimed, [EvidenceRecord(**e) for e in evidence], context)  # noqa: E731
        expected = kernels[which].verify(req()).to_dict()
        assert expected == kernels[which].verify(req()).to_dict()
        vectors.append(dict(id=vid, name=name, description=desc, registry=which, claimed_state=claim,
                            evidence=evidence, context=context, expected=expected))
    doc = {"note": "TEST keys only. registry_artifact: tests/golden/registry_artifact.json (registry.json plus "
                   "origin keys o1 and oR, revoked, and accepted_schemas); none: no registry.",
           "vectors": vectors}
    (OUT / "artifact_vectors.json").write_text(json.dumps(doc, indent=1, ensure_ascii=False, sort_keys=True) + "\n",
                                               encoding="utf-8")
    for v in vectors:
        e = v["expected"]
        a = e.get("artifact_admissibility") or {}
        print(f"{v['id']} {v['name']:44s} {str(e['final_epistemic_state']):26s} {e['status']:9s} "
              f"{a.get('reason', '-') if a else '-'}")


if __name__ == "__main__":
    main()
