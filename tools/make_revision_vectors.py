"""Writes tests/golden/revision_vectors.json: vectors R-001 to R-004 for
re-evaluation over time (GEVP-14, CANON-NSD-007, field `supersedes`).

Each vector is a pair on the same artifact_id: a `before` decision and an
`after` decision whose context names the before decision_id in `supersedes`.
Something changed in between: a key was revoked (a second TEST registry,
tests/golden/registry_revised.json, with v2 revoked), the evidence aged past
its Freshness Bound, or a registry became available. R-004 shows that a
malformed `supersedes` is not recorded. tests/golden/vectors.json is not
touched; records without `supersedes` are unchanged.

    python tools/make_revision_vectors.py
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


def revised_registry_bytes() -> bytes:
    saved = dict(g.REGISTERED)
    g.REGISTERED["v2"] = ("op-v2", True)  # v2 revoked after the first decision
    try:
        return g.registry_bytes()
    finally:
        g.REGISTERED.clear()
        g.REGISTERED.update(saved)


def main() -> None:
    root_bytes = g.trust_root_bytes()
    root = TrustRoot.from_bytes(root_bytes)
    reg = g.registry_bytes()
    rev = revised_registry_bytes()
    rev_sigs = g.registry_signatures(rev)
    (OUT / "registry_revised.json").write_bytes(rev)
    (OUT / "registry_revised.json.sig").write_text(rev_sigs, encoding="utf-8")
    kernels = {
        "registry": g.build_kernel(VerifierRegistry.from_bytes(reg, g.registry_signatures(reg), root)),
        "registry_revised": g.build_kernel(VerifierRegistry.from_bytes(rev, rev_sigs, root)),
        "none": g.build_kernel(),
    }
    fresh = {"evaluation_time": "2026-09-06T13:00:00Z", "freshness_max_age_seconds": 3600}
    stale = {"evaluation_time": "2026-09-06T13:00:01Z", "freshness_max_age_seconds": 3600}
    two = lambda: [g.ev(1, .9, "v1", "A"), g.ev(2, .9, "v2", "B")]  # noqa: E731
    cases = [
        ("R-001", "revision_key_revoked", "key v2 revoked in a new registry: Verified Fact is withdrawn",
         ("registry", {}), ("registry_revised", {})),
        ("R-002", "revision_freshness_expired", "the same evidence one second past its Freshness Bound",
         ("registry", fresh), ("registry", stale)),
        ("R-003", "revision_registry_available", "a signed registry becomes available: the cap is lifted",
         ("none", {}), ("registry", {})),
        ("R-004", "revision_supersedes_malformed", "supersedes is not a decision_id: not recorded, reason says so",
         ("registry", {}), ("registry", {})),
    ]
    vectors = []
    for vid, name, desc, (k1, c1), (k2, c2) in cases:
        evidence = [g.finish_record(name, dict(e)) for e in two()]
        recs = [EvidenceRecord(**e) for e in evidence]
        claim = EpistemicState("Verified Fact")
        before = kernels[k1].verify(VerificationRequest(name, claim, recs, dict(c1))).to_dict()
        sup = "NOT-A-DECISION-ID" if vid == "R-004" else before["decision_id"]
        ctx2 = dict(c2, supersedes=sup)
        after = kernels[k2].verify(VerificationRequest(name, claim, recs, ctx2)).to_dict()
        assert after == kernels[k2].verify(VerificationRequest(name, claim, recs, ctx2)).to_dict()
        vectors.append(dict(id=vid, name=name, description=desc, claimed_state="Verified Fact", evidence=evidence,
                            before=dict(registry=k1, context=c1, expected=before),
                            after=dict(registry=k2, context=ctx2, expected=after)))
    doc = {"note": "TEST keys only. registry: tests/golden/registry.json; registry_revised: "
                   "tests/golden/registry_revised.json (v2 revoked); none: no registry.",
           "vectors": vectors}
    (OUT / "revision_vectors.json").write_text(json.dumps(doc, indent=1, ensure_ascii=False, sort_keys=True) + "\n",
                                               encoding="utf-8")
    for v in vectors:
        b, a = v["before"]["expected"], v["after"]["expected"]
        print(f"{v['id']} {v['name']:32s} {b['final_epistemic_state']} {b['status']} -> "
              f"{a['final_epistemic_state']} {a['status']} supersedes={a.get('supersedes')}")


if __name__ == "__main__":
    main()
