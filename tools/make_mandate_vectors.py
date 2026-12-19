"""Writes tests/golden/mandate_vectors.json: vectors M-001 to M-017 for mandate
events (CANON-MND-013, docs/suspension-events.md), P-001 to P-008 for
evidence profiles (docs/evidence-profiles.md) and C-001 to C-009 for
resumption after a reported compromise (docs/compromise-resumption.md), which
also writes tests/golden/registry_valid_from.json with its signatures.

TEST keys only (tools/make_golden.py). The mandate issuer is the registry
Operator op-v5 (key v5), except where a vector says otherwise. Every vector
uses the same two signed Records from independent Operators, which alone
reach Verified Fact; any other outcome comes from the mandate or the profile.
tests/golden/vectors.json and revision_vectors.json are not touched.

    python tools/make_mandate_vectors.py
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
from gravit_verifier.kernel import EpistemicState, EvidenceRecord, VerificationRequest  # noqa: E402
from gravit_verifier.mandate import mandate_event_signing_message  # noqa: E402
from gravit_verifier.registry import TrustRoot, VerifierRegistry, key_id_for  # noqa: E402

OUT = ROOT / "tests" / "golden"
EVAL = "2026-09-06T13:00:00Z"
EV_TS = "2026-09-06T12:55:00Z"
MANDATE = {"mandate_id": "m-1", "issuer": "op-v5"}
BASE = {"evaluation_time": EVAL, "freshness_max_age_seconds": 3600}


# Keys of op-v5 that exist only in registry_valid_from.json (C vectors):
# v5n registered after the suspensions at 12:30, v5e exactly at 12:30,
# v5w without valid_from, v5b with an unparseable valid_from.
VF_KEYS = {"v5n": "2026-09-06T12:45:00Z", "v5e": "2026-09-06T12:30:00Z", "v5w": None, "v5b": "not-a-date"}
for _k in VF_KEYS:
    g.KEYS[_k] = g.test_key(_k)
VF_V5 = "2026-01-01T00:00:00Z"  # valid_from of the old key v5 in registry_valid_from.json


def evt(n, event_type, ts, sid=None, key="v5", issuer="op-v5", mandate="m-1", tamper=None, reason=None):
    e = {"mandate_id": mandate, "event_type": event_type, "event_timestamp": ts, "issuer": issuer,
         "set_sha256": hashlib.sha256(f"test-set-{n}".encode()).hexdigest()}
    if sid is not None:
        e["suspension_id"] = sid
    if reason is not None:
        e["reason"] = reason
    sk = g.KEYS[key]
    e["key_id"] = key_id_for(g.raw_public(sk))
    e["signature"] = base64.b64encode(sk.sign(mandate_event_signing_message(e))).decode()
    e.update(tamper or {})
    return e


S, R, X, V = "mandate-suspended", "mandate-resumed", "mandate-revoked", "stream-verification"

MANDATE_CASES = [
    ("M-001", "mandate_active_no_events", "mandate named, no events: active", "registry", {}, []),
    ("M-002", "mandate_suspended", "suspended before evaluation_time: REJECTED although the token is valid",
     "registry", {}, [evt(1, S, "2026-09-06T12:30:00Z", "s1")]),
    ("M-003", "mandate_suspended_after_evaluation", "suspension after evaluation_time is ignored: active",
     "registry", {}, [evt(1, S, "2026-09-06T13:00:01Z", "s1")]),
    ("M-004", "mandate_resumed_same_id", "suspension closed by a resumption with the same suspension_id: active",
     "registry", {}, [evt(1, S, "2026-09-06T12:30:00Z", "s1"), evt(2, R, "2026-09-06T12:40:00Z", "s1")]),
    ("M-005", "mandate_resumed_other_id", "a resumption with another suspension_id lifts nothing: suspended",
     "registry", {}, [evt(1, S, "2026-09-06T12:30:00Z", "s1"), evt(2, R, "2026-09-06T12:40:00Z", "s2")]),
    ("M-006", "mandate_resume_recorded_first", "a resumption recorded before its suspension still closes it: active",
     "registry", {}, [evt(2, R, "2026-09-06T12:20:00Z", "s1"), evt(1, S, "2026-09-06T12:30:00Z", "s1")]),
    ("M-007", "mandate_two_suspensions_one_resumed", "two open suspensions, one resumed: suspended",
     "registry", {}, [evt(1, S, "2026-09-06T12:30:00Z", "s1"), evt(2, S, "2026-09-06T12:31:00Z", "s2"),
                      evt(3, R, "2026-09-06T12:40:00Z", "s1")]),
    ("M-008", "mandate_revoked_then_resumed", "revocation is terminal; a later resumption does not restore it",
     "registry", {}, [evt(1, S, "2026-09-06T12:30:00Z", "s1"), evt(2, X, "2026-09-06T12:35:00Z"),
                      evt(3, R, "2026-09-06T12:40:00Z", "s1")]),
    ("M-009", "mandate_liveness_missing", "liveness bound set, no stream verification: unknown, REJECTED",
     "registry", {"mandate_liveness_max_age_seconds": 300}, []),
    ("M-010", "mandate_liveness_ok", "stream verification within the liveness bound: active",
     "registry", {"mandate_liveness_max_age_seconds": 300}, [evt(1, V, "2026-09-06T12:58:00Z")]),
    ("M-011", "mandate_event_unknown_key", "suspension signed by an unregistered key is excluded: active",
     "registry", {}, [evt(1, S, "2026-09-06T12:30:00Z", "s1", key="ghost")]),
    ("M-012", "mandate_event_revoked_key", "issuer op-revoked: its revoked key cannot suspend; active",
     "registry", {"mandate": {"mandate_id": "m-1", "issuer": "op-revoked"}},
     [evt(1, S, "2026-09-06T12:30:00Z", "s1", key="vR", issuer="op-revoked")]),
    ("M-013", "mandate_event_key_of_another_operator", "event naming op-v5 but signed by op-v1: excluded; active",
     "registry", {}, [evt(1, S, "2026-09-06T12:30:00Z", "s1", key="v1")]),
    ("M-014", "mandate_event_bad_signature", "suspension_id changed after signing: excluded; active",
     "registry", {}, [evt(1, S, "2026-09-06T12:30:00Z", "s1", tamper={"suspension_id": "s9"})]),
    ("M-015", "mandate_no_registry", "mandate named but no accepted registry: unknown, REJECTED",
     "none", {}, [evt(1, S, "2026-09-06T12:30:00Z", "s1")]),
    ("M-016", "mandate_reference_malformed", "mandate reference without issuer: unknown, REJECTED",
     "registry", {"mandate": {"mandate_id": "m-1"}}, []),
    ("M-017", "mandate_event_other_mandate", "suspension of another mandate is excluded: active",
     "registry", {}, [evt(1, S, "2026-09-06T12:30:00Z", "s1", mandate="m-2")]),
]

C_SUSP = lambda reason="compromise", **kw: evt(1, S, "2026-09-06T12:30:00Z", "s1", reason=reason, **kw)  # noqa: E731
C_RES = lambda key, ts="2026-09-06T12:50:00Z": evt(2, R, ts, "s1", key=key)  # noqa: E731

COMPROMISE_CASES = [
    ("C-001", "compromise_resumed_by_old_key", "suspension for compromise, resumed by the old key: suspended",
     "valid_from", {}, [C_SUSP(), C_RES("v5")]),
    ("C-002", "compromise_resumed_by_new_key", "resumed by a key registered after the suspension: active",
     "valid_from", {}, [C_SUSP(), C_RES("v5n")]),
    ("C-003", "compromise_resumed_key_without_valid_from", "resuming key has no valid_from: suspended",
     "valid_from", {}, [C_SUSP(), C_RES("v5w")]),
    ("C-004", "compromise_resumed_key_valid_from_equal", "valid_from equal to the suspension time: suspended",
     "valid_from", {}, [C_SUSP(), C_RES("v5e")]),
    ("C-005", "compromise_resumed_key_valid_from_unparseable", "unparseable valid_from counts as absent: suspended",
     "valid_from", {}, [C_SUSP(), C_RES("v5b")]),
    ("C-006", "other_reason_resumed_by_old_key", "reason other than compromise, old key resumes: active",
     "valid_from", {}, [C_SUSP("policy"), C_RES("v5")]),
    ("C-007", "compromise_reason_changed_after_signing", "reason changed after signing: suspension excluded; active",
     "valid_from", {}, [C_SUSP(tamper={"reason": "policy"}), C_RES("v5")]),
    ("C-008", "compromise_resume_recorded_first", "resumption by the new key recorded first still closes it: active",
     "valid_from", {}, [C_RES("v5n", "2026-09-06T12:20:00Z"), C_SUSP()]),
    ("C-009", "compromise_no_valid_from_registry", "registry without valid_from: no key can resume; suspended",
     "registry", {}, [C_SUSP(), C_RES("v5")]),
]

PAY = {"profile_id": "gevp-profile/payment", "version": 1, "claimed_state": "Verified Fact",
       "freshness_max_age_seconds": 3600, "registry_required": True, "mandate_required": True}
CONSENT = {"profile_id": "gevp-profile/health-consent", "version": 1, "claimed_state": "Verified Fact",
           "high_impact": True, "registry_required": True, "mandate_required": True,
           "mandate_liveness_max_age_seconds": 300}

PROFILE_CASES = [
    ("P-001", "profile_payment_met", "payment profile met", "Verified Fact",
     {"mandate": MANDATE, "evidence_profile": PAY}, []),
    ("P-002", "profile_freshness_weaker", "freshness policy 7200 s against profile 3600 s: REJECTED", "Verified Fact",
     {"mandate": MANDATE, "evidence_profile": PAY, "freshness_max_age_seconds": 7200}, []),
    ("P-003", "profile_mandate_missing", "profile requires a mandate, none named: REJECTED", "Verified Fact",
     {"evidence_profile": PAY}, []),
    ("P-004", "profile_unsupported_member", "member not checked by this implementation: REJECTED", "Verified Fact",
     {"mandate": MANDATE, "evidence_profile": dict(PAY, hybrid_required=True)}, []),
    ("P-005", "profile_stronger_values", "freshness 600 s, stronger than the profile: met", "Verified Fact",
     {"mandate": MANDATE, "evidence_profile": PAY, "freshness_max_age_seconds": 600}, []),
    ("P-006", "profile_claim_differs", "claim Probabilistic Assessment, profile requires Verified Fact: REJECTED",
     "Probabilistic Assessment", {"mandate": MANDATE, "evidence_profile": PAY}, []),
    ("P-007", "profile_health_consent_met", "consent profile with high impact and liveness: met", "Verified Fact",
     {"mandate": MANDATE, "evidence_profile": CONSENT, "high_impact": True, "mandate_liveness_max_age_seconds": 120},
     [evt(1, V, "2026-09-06T12:59:00Z")]),
    ("P-008", "profile_met_mandate_suspended", "profile met but consent withdrawn (suspended): REJECTED",
     "Verified Fact", {"mandate": MANDATE, "evidence_profile": CONSENT, "high_impact": True,
                       "mandate_liveness_max_age_seconds": 120},
     [evt(1, V, "2026-09-06T12:59:00Z"), evt(2, S, "2026-09-06T12:59:30Z", "consent-withdrawn")]),
]


def valid_from_registry_bytes() -> bytes:
    """tests/golden/registry.json plus valid_from on v5 and four more op-v5 keys."""
    doc = json.loads(g.registry_bytes())
    for entry in doc["verifiers"]:
        if entry["operator"] == "op-v5":
            entry["valid_from"] = VF_V5
    for name, vf in VF_KEYS.items():
        pk = g.raw_public(g.KEYS[name])
        entry = {"key_id": key_id_for(pk), "public_key": base64.b64encode(pk).decode(),
                 "operator": "op-v5", "revoked": False}
        if vf is not None:
            entry["valid_from"] = vf
        doc["verifiers"].append(entry)
    return (json.dumps(doc, indent=1, sort_keys=True) + "\n").encode("utf-8")


def main() -> None:
    root = TrustRoot.from_bytes(g.trust_root_bytes())
    reg = g.registry_bytes()
    vf_reg = valid_from_registry_bytes()
    vf_sigs = g.registry_signatures(vf_reg)
    (OUT / "registry_valid_from.json").write_bytes(vf_reg)
    (OUT / "registry_valid_from.json.sig").write_text(vf_sigs, encoding="utf-8")
    kernels = {"registry": g.build_kernel(VerifierRegistry.from_bytes(reg, g.registry_signatures(reg), root)),
               "valid_from": g.build_kernel(VerifierRegistry.from_bytes(vf_reg, vf_sigs, root)),
               "none": g.build_kernel()}
    vectors = []
    cases = [(vid, name, desc, "Verified Fact", kname, {**BASE, "mandate": MANDATE, **extra}, events)
             for vid, name, desc, kname, extra, events in MANDATE_CASES]
    cases += [(vid, name, desc, claim, "registry", dict(BASE, **extra), events)
              for vid, name, desc, claim, extra, events in PROFILE_CASES]
    cases += [(vid, name, desc, "Verified Fact", kname, {**BASE, "mandate": MANDATE, **extra}, events)
              for vid, name, desc, kname, extra, events in COMPROMISE_CASES]
    for vid, name, desc, claim, kname, ctx, events in cases:
        evidence = [g.finish_record(name, dict(e)) for e in
                    (g.ev(1, .9, "v1", "A", ts=EV_TS), g.ev(2, .9, "v2", "B", ts=EV_TS))]
        if events:
            ctx = dict(ctx, mandate_events=events)
        recs = [EvidenceRecord(**e) for e in evidence]
        req = lambda: VerificationRequest(name, EpistemicState(claim), recs, json.loads(json.dumps(ctx)))  # noqa: E731
        got = kernels[kname].verify(req()).to_dict()
        assert got == kernels[kname].verify(req()).to_dict()
        vectors.append(dict(id=vid, name=name, description=desc, claimed_state=claim, registry=kname,
                            evidence=evidence, context=ctx, expected=got))
    doc = {"note": "TEST keys only. registry: tests/golden/registry.json; valid_from: tests/golden/registry_valid_from.json; none: no registry. "
                   "Mandate issuer op-v5 (key v5) unless the context names another.",
           "vectors": vectors}
    (OUT / "mandate_vectors.json").write_text(json.dumps(doc, indent=1, ensure_ascii=False, sort_keys=True) + "\n",
                                              encoding="utf-8")
    for v in vectors:
        e = v["expected"]
        m = e.get("mandate", {})
        p = e.get("evidence_profile", {})
        print(f"{v['id']} {v['name']:40s} {e['final_epistemic_state']} {e['status']:9s} "
              f"mandate={m.get('mandate_state')} profile_met={p.get('met')} {e['reason'][:90]}")


if __name__ == "__main__":
    main()
