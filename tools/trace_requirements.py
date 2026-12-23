"""Requirement-to-vector traceability for gevp-conformance, by mutation.

For each requirement of draft-gravit-gevp-20, the rule is switched off in the
Python reference (in memory only), every case of the suite is decided again,
and a case is listed under the requirement if its outcome changes: status,
final epistemic state, mandate state or evidence-profile result. A case listed
there fails for an implementation that leaves the rule out, so the table says
which vectors actually test which rule, not which ones merely mention it.

    python tools/trace_requirements.py          # writes conformance/requirements.md and traceability.json
    python tools/trace_requirements.py --check  # exit 1 if the files are not current
"""
import json
import sys
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from gravit_verifier import kernel, mandate  # noqa: E402
from gravit_verifier.conformance import SUITE_NAME, SUITE_VERSION, load_cases  # noqa: E402
from gravit_verifier.kernel import EpistemicState, EvidenceRecord, VerificationRequest, VerifierKernel  # noqa: E402
from gravit_verifier.loader import load_bindings_from_dir  # noqa: E402
from gravit_verifier.registry import TrustRoot, VerifierRegistry  # noqa: E402

G = ROOT / "tests" / "golden"
ROOT_KEYS = TrustRoot.from_file(G / "trust_root.json")
BINDINGS = load_bindings_from_dir(ROOT / "bindings")
TITLES = {b["requirement_id"]: b["title"] for b in BINDINGS}
KINDS = {b["requirement_id"]: b["kind"] for b in BINDINGS}


def outcome(rec):
    m = rec.get("mandate") or {}
    p = rec.get("evidence_profile") or {}
    return (rec["status"], rec["final_epistemic_state"], m.get("mandate_state"), p.get("met"))


def decide_all(cases):
    regs, out = {}, {}
    for c in cases:
        v = c["vector"]
        if v["use_registry"]:
            if c["registry"] not in regs:
                regs[c["registry"]] = VerifierRegistry.from_file(G / f"{c['registry']}.json", ROOT_KEYS)
            k = VerifierKernel(regs[c["registry"]])
        else:
            k = VerifierKernel()
        for b in BINDINGS:
            k.load_binding(b)
        claimed = EpistemicState(v["claimed_state"]) if v["claimed_state"] is not None else None
        req = VerificationRequest(v["name"], claimed, [EvidenceRecord.from_json(e) for e in v["evidence"]], v["context"])
        out[c["id"]] = outcome(k.verify(req).to_dict())
    return out


@contextmanager
def patched(obj, name, value):
    old = obj.__dict__[name]  # raw attribute, so a staticmethod is restored as one
    setattr(obj, name, value)
    try:
        yield
    finally:
        setattr(obj, name, old)


def constraint_off(rid):
    orig = kernel.ConstraintEvaluator.evaluate

    def evaluate(self, binding, *a, **kw):
        if binding["requirement_id"] == rid:
            return {"ok": True, "reason": ""}
        return orig(self, binding, *a, **kw)
    return patched(kernel.ConstraintEvaluator, "evaluate", evaluate)


def gate_off(rid):
    orig = kernel.VEDSClassifier.classify

    def classify(self, binding, gevp_result):
        return None if binding["requirement_id"] == rid else orig(self, binding, gevp_result)
    return patched(kernel.VEDSClassifier, "classify", classify)


def mandate_off():
    orig = mandate.mandate_state

    def state(ctx, *a):
        m = orig(ctx, *a)
        m["mandate_state"] = "active"
        return m
    return patched(mandate, "mandate_state", state)


def liveness_off():
    orig = mandate.mandate_state

    def state(ctx, *a):
        return orig({k: v for k, v in ctx.items() if k != "mandate_liveness_max_age_seconds"}, *a)
    return patched(mandate, "mandate_state", state)


def contradiction_off():
    orig = kernel.ConstraintEvaluator.__dict__["_signed_result"].__func__

    def signed_result(state, *a):
        r = orig(state, *a)
        if r.get("contradicted"):
            r["contradicted"] = False
            r["ok"] = r["ok"] or state != EpistemicState.VERIFIED_FACT
        return r
    return patched(kernel.ConstraintEvaluator, "_signed_result", staticmethod(signed_result))


class _Everything:
    def __contains__(self, _):
        return True


def profile_off():
    orig = mandate.profile_check

    def check(*a):
        r = orig(*a)
        r["met"], r["unmet"] = True, []
        return r
    return patched(mandate, "profile_check", check)


# (id, title, how the rule is switched off)
RULES = [(rid, TITLES[rid], (gate_off if KINDS[rid] == "state_gate" else constraint_off)(rid))
         for rid in sorted(TITLES)]
def statement_checks_off():
    orig = kernel.artifact_admissibility

    def adm(*a):
        r = orig(*a)
        if r is not None:
            r["admissible"], r["reason"] = True, ""
        return r
    return patched(kernel, "artifact_admissibility", adm)


RULES += [
    ("CANON-VAL-002 (statement checks)", "An Artifact Statement is admissible only if every check passes; "
     "otherwise REJECTED (GEVP-21)", statement_checks_off()),
    ("CANON-IND-004 (in convergence)", "Records sharing a verifier or a provenance count as one source",
     patched(kernel.GEVPEvaluator, "independent_subset", staticmethod(lambda evidence, identities=None: list(evidence)))),
    ("CANON-IND-004 (Operator)", "With a registry the verifier identity is the Operator of the key, not verifier_id",
     patched(kernel, "counted_identities", lambda counted, screening: [
         e.verifier_id if isinstance(e.verifier_id, str) else "" for e in counted])),
    ("CANON-RES-012 (contradicted)", "If every verdict in the counted Records is false, a claimed state is never "
     "SUCCESS (GEVP-23)", contradiction_off()),
    ("CANON-MND-013", "A mandate that is not active refuses the action", mandate_off()),
    ("CANON-MND-013 (a)", "Mandate events count only with a valid signature of a key of the issuer",
     patched(mandate, "_verify", lambda *a: True)),
    ("CANON-MND-013 (b)", "Events of a revoked key are excluded",
     patched(mandate, "TIGHTENING", _Everything())),
    ("CANON-MND-013 (c)", "Suspensions and revocations of a revoked key keep counting",
     patched(mandate, "TIGHTENING", ())),
    ("CANON-MND-013 (d)", "An event withdrawn by the Trust Root is excluded",
     patched(mandate, "mandate_event_digest", lambda *a: "")),
    ("CANON-MND-013 (e)", "After a compromise suspension only a key registered later resumes",
     patched(mandate, "COMPROMISE", object())),
    ("CANON-MND-013 (f)", "Liveness bound: a stream verification within the bound is required",
     liveness_off()),
    ("Evidence profile", "The evidence profile named in the context must be met", profile_off()),
]


def build():
    cases = load_cases()
    base = decide_all(cases)
    expected = {c["id"]: outcome(c["expected"]) for c in cases}
    assert base == expected, "the reference does not reproduce the suite"
    rows = []
    for rid, title, ctx in RULES:
        with ctx:
            got = decide_all(cases)
        rows.append({"requirement": rid, "title": title,
                     "cases": [c["id"] for c in cases if got[c["id"]] != base[c["id"]]]})
    covered = {x for r in rows for x in r["cases"]}
    return cases, rows, [c["id"] for c in cases if c["id"] not in covered]


def render(cases, rows, uncovered):
    md = [f"# Requirements and vectors, {SUITE_NAME} {SUITE_VERSION}", "",
          "Generated by `tools/trace_requirements.py`; do not edit by hand.", "",
          "A case is listed under a requirement if switching that rule off in the Python reference changes",
          "the case's outcome (status, final epistemic state, mandate state or evidence-profile result).",
          "An implementation that leaves the rule out therefore fails at least the listed cases.",
          f"The suite has {len(cases)} cases (65 core, 46 mandate, 4 revision vectors with two decisions each, "
          "20 Artifact Statement vectors, 14 evidence profile vectors, 13 independence vectors, "
          "14 signed-result vectors, 17 support vectors).", "",
          "| Requirement | Rule | Cases that detect its absence |", "|---|---|---|"]
    for r in rows:
        n = len(r["cases"])
        shown = ", ".join(f"`{c}`" for c in r["cases"][:12]) + (f" and {n - 12} more" if n > 12 else "")
        md.append(f"| {r['requirement']} | {r['title']} | {n}{': ' + shown if n else ' (no vector tests this rule)'} |")
    md += ["", "## Gaps", ""]
    gaps = [r for r in rows if not r["cases"]]
    if gaps:
        md += [f"- {r['requirement']}: no vector detects its absence." for r in gaps]
    md += ["- CANON-IND-004 as a separate constraint never changes an outcome: the convergence check of the state gate "
           "already counts only independent sources (row \"CANON-IND-004 (in convergence)\"), so the constraint "
           "is redundant there, as `f < 0.3` is (CONFORMANCE.md, section 3)."]
    md += ["- CANON-VAL-002 decides an outcome since suite 0.3 (GEVP-21, revision 2.0): an admissible Artifact "
           "Statement without any Record gives Speculative Claim. Without a statement it holds as in revision 20 "
           "(one counted Record) and VER-003 ranks higher, so records without a statement are unchanged."]
    md += ["- CANON-RES-012 (lists): that counted false and null Records are listed below a Verified Fact, and that a "
           "missing registry is stated there, changes the Decision Record but no outcome, so this table cannot show "
           "it. RS-001 to RS-014 fail for an implementation that leaves either out, except the controls RS-003 and RS-009."]
    md += ["- CANON-NSD-007 is informative in a single stateless decision (CONFORMANCE.md, section 3); "
           "it cannot be tested by one vector.",
           "- Rules outside the decision kernel are tested in each implementation's own tests, not in this suite: "
           "acceptance of the Verifier Registry by Trust Root threshold signatures, canonical JSON "
           "(tests/golden/jcs_vectors.json) and the hybrid signature profile (tests/golden/hybrid_vectors.json, "
           "Python and Rust only)."]
    md += ["", f"{len(uncovered)} cases change under none of the switches above; they pin the exact Decision "
           "Record (reasons, traces, digests, decision_id) rather than one rule."]
    data = {"suite": SUITE_NAME, "version": SUITE_VERSION, "requirements": rows, "cases_without_rule": uncovered}
    return "\n".join(md) + "\n", json.dumps(data, indent=1) + "\n"


def main():
    md, js = render(*build())
    out_md, out_js = ROOT / "conformance" / "requirements.md", ROOT / "conformance" / "traceability.json"
    if "--check" in sys.argv:
        ok = out_md.read_text(encoding="utf-8") == md and out_js.read_text(encoding="utf-8") == js
        print("traceability current" if ok else "traceability out of date: run tools/trace_requirements.py")
        return 0 if ok else 1
    out_md.write_text(md, encoding="utf-8")
    out_js.write_text(js, encoding="utf-8")
    print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
