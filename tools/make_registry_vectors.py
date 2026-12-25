"""Writes tests/golden/registry_update_vectors.json (docs/registry-rollback.md):
RU-P: registry files with registry_serial and registry_expires, accepted or rejected;
RU-U: check_registry_update, whether an accepted registry may replace the last one;
RU-E: decisions with a registry that carries registry_expires.

TEST keys only (tools/make_golden.py). Registries are stored inline as text with
their root signatures. Expected values come from the Python reference; the ports
compare acceptance (not the error text) for RU-P and equality for RU-U and RU-E.

usage: python tools/make_registry_vectors.py"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import make_golden as g  # noqa: E402
import make_mandate_vectors as m  # noqa: E402
from gravit_verifier.kernel import (EpistemicState, EvidenceRecord, VerificationRequest,  # noqa: E402
                                    evaluation_result)
from gravit_verifier.registry import (RegistryError, TrustRoot, VerifierRegistry,  # noqa: E402
                                      check_registry_update, key_id_for, registry_in_force)

OUT = ROOT / "tests" / "golden" / "registry_update_vectors.json"
TRUST_ROOT = TrustRoot.from_bytes(g.trust_root_bytes())
D1, D2 = "11" * 32, "22" * 32
BASE = json.loads(m.valid_from_registry_bytes())
kid = lambda name: key_id_for(g.raw_public(g.KEYS[name]))  # noqa: E731


def registry_text(change=None, **members) -> str:
    """The registry of the C vectors with `members` added; `change` edits its key entries."""
    doc = json.loads(json.dumps(BASE))
    if change:
        doc["verifiers"] = change(doc["verifiers"])
    doc.update(members)
    return json.dumps(doc, sort_keys=True)


def edit(name, **members):
    """A change that sets members of one key entry; None removes the member."""
    def change(entries):
        for e in entries:
            if e["key_id"] == kid(name):
                for k, v in members.items():
                    e.pop(k, None)
                    if v is not None:
                        e[k] = v
        return entries
    return change


def drop(name):
    return lambda entries: [e for e in entries if e["key_id"] != kid(name)]


def signed(text: str) -> dict:
    return {"registry": text, "signatures": g.registry_signatures(text.encode("utf-8"))}


def load(r: dict) -> VerifierRegistry:
    return VerifierRegistry.from_bytes(r["registry"].encode("utf-8"), r["signatures"], TRUST_ROOT)


def raw(member: str, value: str) -> str:
    """A registry whose member is written exactly as `value` (for 1.0, 1e3 and the like)."""
    return registry_text(**{member: "@"}).replace('"@"', value)


PARSE = [(f"registry_serial {v}", raw("registry_serial", v)) for v in (
    "1", "9007199254740991", "0", "-1", "9007199254740992", "18446744073709551616", "1.0", "1e3", "true", "null", '"7"', "[7]")]
PARSE += [(f"registry_expires {v}", raw("registry_expires", v)) for v in (
    '"2026-09-06T13:00:00Z"', '"2028-02-29T00:00:00Z"', '"2026-02-29T00:00:00Z"', '"2026-09-06T13:00:00+00:00"',
    '"2026-09-06"', '""', "null", "1788699600", "false")]
PARSE += [("neither member", registry_text())]

REVOKED = edit("v5", revoked=True)
WD = "withdrawn_mandate_events"
R = {
    "none": registry_text(), "s6": registry_text(registry_serial=6), "s7": registry_text(registry_serial=7),
    "s7_other": registry_text(REVOKED, registry_serial=7), "s8": registry_text(REVOKED, registry_serial=8),
    "s9": registry_text(REVOKED, registry_serial=9), "s7_wd": registry_text(registry_serial=7, **{WD: [D1]}),
    "s8_wd2": registry_text(registry_serial=8, **{WD: [D2, D1]}), "s8_wd_lost": registry_text(registry_serial=8, **{WD: [D2]}),
    "s8_deleted": registry_text(drop("v5"), registry_serial=8), "s8_operator": registry_text(edit("v5", operator="op-x"), registry_serial=8),
    "s9_unrevoked": registry_text(registry_serial=9), "s8_vf_moved": registry_text(edit("v5", valid_from="2026-09-06T12:45:00Z"), registry_serial=8),
    "s8_vf_added": registry_text(edit("v5w", valid_from="2026-09-06T12:45:00Z"), registry_serial=8),
    "s8_vf_removed": registry_text(edit("v5n", valid_from=None), registry_serial=8),
    "s8_two_errors": registry_text(lambda e: edit("v5", operator="op-x")(drop("v5n")(e)), registry_serial=8),
    "none_deleted": registry_text(drop("v5")),
}
# (situation, offered, registry whose serial and digest are stored, configured minimum, previous registry)
UPDATES = [
    ("nothing stored, no serial", "none", None, None, None),
    ("nothing stored, a serial", "s7", None, None, None),
    ("serial stored, no serial offered", "none", "s7", None, None),
    ("rollback to a lower serial", "s6", "s7", None, None),
    ("the same registry again", "s7", "s7", None, None),
    ("same serial, other content", "s7_other", "s7", None, None),
    ("next serial", "s8", "s7", None, None),
    ("a serial is skipped", "s9", "s7", None, None),
    ("minimum configured, lower serial", "s6", None, 7, None),
    ("minimum configured, equal serial", "s7", None, 7, None),
    ("minimum configured, no serial", "none", None, 7, None),
    ("minimum above the stored serial", "s8", "s7", 9, None),
    ("next registry revokes a key", "s8", "s7", None, "s7"),
    ("next registry withdraws one more event", "s8_wd2", "s7_wd", None, "s7_wd"),
    ("a key is deleted", "s8_deleted", "s7", None, "s7"),
    ("the Operator of a key changes", "s8_operator", "s7", None, "s7"),
    ("a revoked key is listed as not revoked", "s9_unrevoked", "s8", None, "s8"),
    ("valid_from of a key is moved", "s8_vf_moved", "s7", None, "s7"),
    ("valid_from is added to a listed key", "s8_vf_added", "s7", None, "s7"),
    ("valid_from of a key is removed", "s8_vf_removed", "s7", None, "s7"),
    ("a withdrawn event is dropped", "s8_wd_lost", "s7_wd", None, "s7_wd"),
    ("two errors: the first in the fixed order is named", "s8_two_errors", "s7", None, "s7"),
    ("a key is deleted, neither registry has a serial", "none_deleted", None, None, "none"),
    ("first registry with a serial", "s7", None, None, "none"),
    ("no serial stored, but the previous registry has a higher one", "s6", None, None, "s7"),
    ("a deleted key is not noticed without the previous registry", "s8_deleted", "s7", None, None),
]

END = "2026-09-06T13:00:00Z"
SUSP = [m.evt(1, m.S, "2026-09-06T12:30:00Z", "s1", reason="compromise")]
M = {"mandate": m.MANDATE}
EXPIRY = [
    ("evaluation_time equal to registry_expires: in force", END, dict(m.BASE, **M), []),
    ("one second later: expired, mandate unknown", "2026-09-06T12:59:59Z", dict(m.BASE, **M), []),
    ("expired, suspension given: unknown, not suspended", "2026-09-06T12:59:59Z", dict(m.BASE, **M), SUSP),
    ("in force, suspension given: suspended", END, dict(m.BASE, **M), SUSP),
    ("no evaluation_time: counts as no registry", END, M, []),
    ("invalid evaluation_time: counts as no registry", END, dict(M, evaluation_time="2026-09-06"), []),
    ("expired, no mandate: at most Probabilistic Assessment", "2026-09-06T12:59:59Z", m.BASE, []),
    ("in force, no mandate: Verified Fact", END, m.BASE, []),
    ("no registry_expires, no evaluation_time: as before", None, M, []),
]


def main() -> None:
    parse = []
    for i, (what, text) in enumerate(PARSE, 1):
        r = signed(text)
        try:
            load(r)
            ok = True
        except RegistryError:
            ok = False
        parse.append(dict(id=f"RU-P{i:02d}", situation=what, accepted=ok, **r))

    regs = {k: signed(t) for k, t in R.items()}
    loaded = {k: load(r) for k, r in regs.items()}
    updates = []
    for i, (what, offered, stored, minimum, previous) in enumerate(UPDATES, 1):
        acc = {"serial": loaded[stored].serial, "digest": loaded[stored].digest} if stored else None
        why = check_registry_update(loaded[offered], acc and acc["serial"], acc and acc["digest"], minimum,
                                    loaded[previous] if previous else None)
        updates.append(dict(id=f"RU-U{i:02d}", situation=what, offered=offered, accepted=acc, minimum_serial=minimum,
                            previous=previous, expected=why))

    decisions = []
    for i, (what, end, ctx, events) in enumerate(EXPIRY, 1):
        r = signed(registry_text(registry_serial=7, **({"registry_expires": end} if end else {})))
        name, reg = f"registry_expiry_{i}", load(r)
        evidence = [g.finish_record(name, dict(e)) for e in
                    (g.ev(1, .9, "v1", "A", ts=m.EV_TS), g.ev(2, .9, "v2", "B", ts=m.EV_TS))]
        ctx = dict(ctx, mandate_events=events) if events else dict(ctx)
        got = g.build_kernel(reg).verify(VerificationRequest(
            name, EpistemicState.VERIFIED_FACT, [EvidenceRecord(**e) for e in evidence], ctx)).to_dict()
        ev = evaluation_result(EpistemicState.VERIFIED_FACT, ctx, registry_in_force(reg, ctx) is not None)
        decisions.append(dict(id=f"RU-E{i:02d}", situation=what, name=name, claimed_state="Verified Fact",
                              evidence=evidence, context=ctx, expected=got, evaluation=ev, **r))
    doc = {"note": "TEST keys only; trust root: tests/golden/trust_root.json. See docs/registry-rollback.md.",
           "parse": parse, "registries": regs, "updates": updates, "decisions": decisions}
    OUT.write_text(json.dumps(doc, indent=1, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
