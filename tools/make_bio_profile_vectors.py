"""Writes tests/golden/bio_profile_vectors.json and the TEST registry
tests/golden/registry_bio.json (+ .sig): vectors BP-001 to BP-014 for the
evidence profile members that evidence from data needs
(docs/evidence-profiles.md, docs/bio-profile.md):

- artifact_statement_required: the data must come with an admissible
  Artifact Statement (GEVP-21), signed by its origin;
- accepted_artifact_schemas: the statement's schema must be one the profile
  names (a subset of the schemas the Trust Root accepts);
- min_independent_operators: at least N independent sources, as counted by
  convergence (CANON-NAL-001, after CANON-IND-004).

registry_bio is registry_artifact with three accepted schemas
(gravit-claim-v1, bio-fastq-v1, bio-mzml-v1). Schema names are examples for
tests, not a registry of real formats. Other vector files are not touched.

    python tools/make_bio_profile_vectors.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import make_artifact_vectors as av  # noqa: E402  (adds the origin keys o1, oR)
import make_golden as g  # noqa: E402
from gravit_verifier.kernel import EpistemicState, EvidenceRecord, VerificationRequest  # noqa: E402
from gravit_verifier.registry import TrustRoot, VerifierRegistry  # noqa: E402

OUT = ROOT / "tests" / "golden"
FASTQ, MZML = "bio-fastq-v1", "bio-mzml-v1"
DATA = b"@read1\nACGTACGTACGT\n+\nIIIIIIIIIIII\n"  # a tiny FASTQ record, test data only


def registry_bytes() -> bytes:
    doc = json.loads(av.registry_bytes())
    doc["accepted_schemas"] = [av.SCHEMA, FASTQ, MZML]
    return (json.dumps(doc, indent=1, sort_keys=True) + "\n").encode("utf-8")


def profile(**over):
    p = {"profile_id": "gevp-profile/bio-preclinical", "version": 1, "claimed_state": "Verified Fact",
         "registry_required": True, "artifact_statement_required": True,
         "accepted_artifact_schemas": [FASTQ, MZML], "min_independent_operators": 2}
    p.update(over)
    return {k: v for k, v in p.items() if v is not None}


def st(n, schema=FASTQ, **kw):
    return av.statement(n, content=DATA, schema=schema, **kw)


def ctx(n, prof, statement=True, schema=FASTQ, content=DATA, **extra):
    c = av.ctx(st(n, schema=schema), content=content) if statement else {}
    c.update(extra)
    c["evidence_profile"] = prof
    return c


def labs(*specs):
    """(record number, theta, verifier id, provenance): one Record per lab."""
    return [g.ev(i, t, v, p) for i, t, v, p in specs]


TWO = lambda: labs((1, .9, "v1", "lab-A-samples"), (2, .88, "v2", "lab-B-samples"))  # noqa: E731
THREE = lambda: labs((1, .9, "v1", "lab-A-samples"), (2, .88, "v2", "lab-B-samples"),  # noqa: E731
                     (3, .86, "v3", "lab-C-samples"))
OTHER = b"@read1\nACGTACGTACGA\n+\nIIIIIIIIIIII\n"

CASES = [
    ("BP-001", "bio_profile_met", "signed FASTQ data, two independent labs: profile met, Verified Fact",
     "Verified Fact", TWO, lambda n: ctx(n, profile())),
    ("BP-002", "bio_profile_mzml_met", "second listed schema (mzML) is accepted as well",
     "Verified Fact", TWO, lambda n: ctx(n, profile(), schema=MZML)),
    ("BP-003", "bio_no_statement", "two labs agree but the data carries no statement: profile not met",
     "Verified Fact", TWO, lambda n: ctx(n, profile(), statement=False)),
    ("BP-004", "bio_schema_not_in_profile", "schema accepted by the Trust Root but not named by the profile",
     "Verified Fact", TWO, lambda n: ctx(n, profile(), schema=av.SCHEMA)),
    ("BP-005", "bio_statement_integrity", "data changed after signing: statement not admissible, profile not met",
     "Verified Fact", TWO, lambda n: ctx(n, profile(), content=OTHER)),
    ("BP-006", "bio_same_samples", "two labs analysed the same samples (shared provenance): one source",
     "Verified Fact", lambda: labs((1, .9, "v1", "shared-samples"), (2, .88, "v2", "shared-samples")),
     lambda n: ctx(n, profile())),
    ("BP-007", "bio_one_lab_probabilistic", "one lab, claim Probabilistic Assessment, profile asks two sources",
     "Probabilistic Assessment", lambda: labs((1, .9, "v1", "lab-A-samples")),
     lambda n: ctx(n, profile(claimed_state="Probabilistic Assessment"))),
    ("BP-008", "bio_clinical_three_met", "clinical profile, three independent sources: met",
     "Verified Fact", THREE,
     lambda n: ctx(n, profile(profile_id="gevp-profile/bio-clinical", min_independent_operators=3,
                              high_impact=True), high_impact=True)),
    ("BP-009", "bio_clinical_two_of_three", "clinical profile asks three sources, two given",
     "Verified Fact", TWO,
     lambda n: ctx(n, profile(profile_id="gevp-profile/bio-clinical", min_independent_operators=3))),
    ("BP-010", "bio_schemas_empty", "accepted_artifact_schemas is empty: profile invalid",
     "Verified Fact", TWO, lambda n: ctx(n, profile(accepted_artifact_schemas=[]))),
    ("BP-011", "bio_schemas_duplicate", "accepted_artifact_schemas lists a schema twice: profile invalid",
     "Verified Fact", TWO, lambda n: ctx(n, profile(accepted_artifact_schemas=[FASTQ, FASTQ]))),
    ("BP-012", "bio_min_operators_zero", "min_independent_operators is 0: profile invalid",
     "Verified Fact", TWO, lambda n: ctx(n, profile(min_independent_operators=0))),
    ("BP-013", "bio_statement_required_not_bool", "artifact_statement_required is a string: profile invalid",
     "Verified Fact", TWO, lambda n: ctx(n, profile(artifact_statement_required="yes"))),
    ("BP-014", "bio_profile_without_data_members", "profile without the new members: as before (control)",
     "Verified Fact", TWO,
     lambda n: ctx(n, profile(artifact_statement_required=None, accepted_artifact_schemas=None,
                              min_independent_operators=None))),
]


def main() -> None:
    root = TrustRoot.from_bytes(g.trust_root_bytes())
    reg = registry_bytes()
    sigs = g.registry_signatures(reg)
    (OUT / "registry_bio.json").write_bytes(reg)
    (OUT / "registry_bio.json.sig").write_text(sigs, encoding="utf-8")
    kernel = g.build_kernel(VerifierRegistry.from_bytes(reg, sigs, root))
    vectors = []
    for vid, name, desc, claim, evidence, make_ctx in CASES:
        evidence = [g.finish_record(name, dict(e)) for e in evidence()]
        context = make_ctx(name)
        claimed = EpistemicState(claim) if claim else None
        req = lambda: VerificationRequest(name, claimed, [EvidenceRecord(**e) for e in evidence], context)  # noqa: E731
        expected = kernel.verify(req()).to_dict()
        assert expected == kernel.verify(req()).to_dict()
        vectors.append(dict(id=vid, name=name, description=desc, registry="registry_bio", claimed_state=claim,
                            evidence=evidence, context=context, expected=expected))
    doc = {"note": "TEST keys and example schema names only. registry_bio: tests/golden/registry_bio.json "
                   "(registry_artifact with accepted_schemas gravit-claim-v1, bio-fastq-v1, bio-mzml-v1).",
           "vectors": vectors}
    (OUT / "bio_profile_vectors.json").write_text(json.dumps(doc, indent=1, ensure_ascii=False, sort_keys=True) + "\n",
                                                  encoding="utf-8")
    for v in vectors:
        e = v["expected"]
        pr = e.get("evidence_profile") or {}
        print(f"{v['id']} {v['name']:34s} {str(e['final_epistemic_state']):26s} {e['status']:9s} "
              f"{'met' if pr.get('met') else ', '.join(pr.get('unmet', []))}")


if __name__ == "__main__":
    main()
