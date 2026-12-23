"""Pilot: the effects of the Reproducibility Project: Cancer Biology (RP:CB)
decided by the Gravit Verifier under a preclinical evidence profile.

Data: "RP_CB Final Analysis - Effect level data.csv", Center for Open Science,
OSF project e5nvr (https://osf.io/e5nvr/, file https://osf.io/download/39s7j/),
CC BY 4.0; papers: Errington et al., eLife 2021, doi:10.7554/eLife.67995 and
doi:10.7554/eLife.71601. A copy is in reports/bio-pilot-rpcb-2026-12-22/data/.

Mapping (fixed in this file before any Gravit outcome was computed; the column
values had been looked at):
- one claim per original effect with "Expected difference based on the
  original paper?" = Positive: "the original effect holds";
- one Record for the original study: result true if "Original p value" < 0.05,
  else no verdict; theta 0.9 with a result, 0.5 without;
- one Record per replication of the effect (internal replications included),
  from "Observed difference in replication?": Positive -> true, Negative ->
  false, Null, Null-positive, Null-negative -> no verdict; theta as above;
- the original study and the replication team are different operators with
  different provenance; internal replications of one effect share operator and
  provenance (same team), so they count as one source (CANON-IND-004);
- Records are signed with TEST keys that stand in for the two sides: v1 for the
  original lab, v2 for the replication lab. They are not signatures by these labs;
- the data are not signed by their origin, so the profile does not ask for an
  Artifact Statement. Profile: claimed_state Verified Fact, registry_required,
  min_independent_operators 2.

    python tools/bio_pilot_rpcb.py [csv] [out_dir]
"""
from __future__ import annotations

import collections
import csv
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import make_golden as g  # noqa: E402
from gravit_verifier.kernel import EpistemicState, EvidenceRecord, VerificationRequest  # noqa: E402
from gravit_verifier.registry import TrustRoot, VerifierRegistry  # noqa: E402

REPORT = ROOT / "reports" / "bio-pilot-rpcb-2026-12-22"  # first edition; holds the data
EDITION = ROOT / "reports" / "bio-pilot-rpcb-2026-12-23-ed3"  # current edition (GEVP-23)
CSV_SHA256 = "111a99b2fa5834161f48fc3038b96545dcc75dbdb8e5bff1736bd26bc40c9465"
PROFILE = {"profile_id": "gevp-profile/bio-preclinical-pilot", "version": 1, "claimed_state": "Verified Fact",
           "registry_required": True, "min_independent_operators": 2}
REPLICATION = {"Positive": True, "Negative": False, "Null": None, "Null-positive": None, "Null-negative": None}
TS = "2026-12-22T00:00:00Z"


def p_value(text: str):
    try:
        return float(text)
    except ValueError:
        return None


def records(effect_id, original, replications):
    p = p_value(original["Original p value"])
    orig_result = True if p is not None and p < 0.05 else None
    out = [dict(record_id=f"{effect_id}-original", theta=0.9 if orig_result is not None else 0.5,
                result=orig_result, verifier_id="v1", timestamp=TS,
                provenance=f"original-paper-{original['Paper #']}", integrity_hash=effect_id,
                _sign=dict(key="v1", sign_for=None, tamper={}, sig=None))]
    for row in replications:
        res = REPLICATION[row["Observed difference in replication?"]]
        out.append(dict(record_id=f"{effect_id}-replication-{row['Internal replication #']}",
                        theta=0.9 if res is not None else 0.5, result=res, verifier_id="v2", timestamp=TS,
                        provenance=f"replication-paper-{row['Paper #']}", integrity_hash=effect_id,
                        _sign=dict(key="v2", sign_for=None, tamper={}, sig=None)))
    return out


def main() -> int:
    src = Path(sys.argv[1]) if len(sys.argv) > 1 else REPORT / "data" / "effect-level.csv"
    out = Path(sys.argv[2]) if len(sys.argv) > 2 else EDITION
    data = src.read_bytes()
    if hashlib.sha256(data).hexdigest() != CSV_SHA256:
        print(f"{src}: sha256 differs from the published file; stop", file=sys.stderr)
        return 2
    rows = list(csv.DictReader(data.decode("utf-8-sig").splitlines()))
    effects = collections.OrderedDict()
    for r in rows:
        if r["Expected difference based on the original paper?"] != "Positive":
            continue
        effects.setdefault((r["Paper #"], r["Experiment #"], r["Effect #"]), []).append(r)

    root = TrustRoot.from_file(ROOT / "tests" / "golden" / "trust_root.json")
    kernel = g.build_kernel(VerifierRegistry.from_file(ROOT / "tests" / "golden" / "registry.json", root))
    lines, tally = [], collections.Counter()
    for (paper, exp, eff), reps in effects.items():
        effect_id = f"rpcb-p{paper}-e{exp}-f{eff}"
        evidence = [g.finish_record(effect_id, rec) for rec in records(effect_id, reps[0], reps)]
        req = VerificationRequest(effect_id, EpistemicState.VERIFIED_FACT, [EvidenceRecord(**e) for e in evidence],
                                  {"evidence_profile": PROFILE})
        d = kernel.verify(req).to_dict()
        pr = d.get("evidence_profile") or {}
        origin_sig = evidence[0]["result"] is True
        rep_results = [e["result"] for e in evidence[1:]]
        if d["final_epistemic_state"] == "Verified Fact":
            outcome = "Verified Fact"
        elif not origin_sig:
            outcome = "not Verified Fact: original not significant"
        elif False in rep_results:
            outcome = "not Verified Fact: a replication contradicts"
        else:
            outcome = "not Verified Fact: no significant replication"
        tally[outcome] += 1
        lines.append({"effect": effect_id, "replications": len(reps), "original_p": reps[0]["Original p value"],
                      "replication_results": rep_results, "status": d["status"],
                      "final_epistemic_state": d["final_epistemic_state"], "profile_met": pr.get("met"),
                      "profile_unmet": pr.get("unmet"), "outcome": outcome, "decision_id": d["decision_id"]})
    out.mkdir(parents=True, exist_ok=True)
    (out / "decisions.jsonl").write_text("".join(json.dumps(x, sort_keys=True) + "\n" for x in lines), encoding="utf-8")
    summary = {"input_sha256": CSV_SHA256, "effects": len(lines), "outcomes": dict(sorted(tally.items())),
               "profile": PROFILE,
               "decisions_sha256": hashlib.sha256((out / "decisions.jsonl").read_bytes()).hexdigest()}
    (out / "summary.json").write_text(json.dumps(summary, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
