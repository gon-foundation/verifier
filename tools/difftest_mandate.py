"""Differential test of mandate events (CANON-MND-013) and evidence profiles
across all four implementations: Python (reference), Rust, Go and TypeScript.

The 25 vectors of tests/golden/mandate_vectors.json are hand-written. This tool
draws random cases around them, so that the four implementations also meet
inputs nobody thought of. Each case starts from one of the 25 vectors and gets
1 to 4 of these mutations:

  events    a fresh list of 0 to 8 mandate events, freshly signed with TEST
            keys: suspended, resumed, revoked, stream-verification or an unknown
            type; timestamps before, at, just after or long after
            evaluation_time, or malformed; suspension_id s1..s3, empty or
            missing; issuer and mandate_id right or wrong; keys of the issuer,
            of another Operator, revoked or unregistered
  tamper    one field of one event changed after signing, a field removed, an
            unknown field added, or a field given another JSON type
  order     the event list shuffled, an event duplicated or dropped
  mandate   the mandate reference changed: other issuer, missing member, wrong
            type, not an object, or removed
  liveness  mandate_liveness_max_age_seconds absent, 0, small, large, negative,
            fractional, a string or a boolean
  profile   the evidence profile added, removed or changed: other values,
            other types, an unsupported member, another claimed_state
  context   evaluation_time, freshness_max_age_seconds or high_impact changed
  claim     another claimed_state, or none
  registry  the case runs without the registry

usage: python tools/difftest_mandate.py <repo> <n> <seed> <outdir> [compromise|edge|edge-revoked]

With the optional fifth argument "compromise" (docs/compromise-resumption.md)
all cases run with tests/golden/registry_valid_from.json, start from the 34
vectors M, P and C-001 to C-009, sign events also with the op-v5 keys of
that registry (registered after, at or before the suspension, without or
with an invalid valid_from) and give half of the events a reason (mostly
"compromise"). Without it the cases are exactly those of the first run
(reports/difftest-mandate-2026-12-19): the 25 vectors M and P, registry.json.

"edge" and "edge-revoked" (docs/compromise-edge-cases.md) work as
"compromise", start from all 46 vectors including D-001 to D-012, sign events
also with v5m and v5q, and run with tests/golden/registry_edge.json (keys
registered at 12:35 and 12:52, one withdrawn event) or
registry_edge_revoked.json (the old key v5 revoked).

Deterministic for a given seed. Writes cases.json, report.json and
mismatches.json to <outdir>. A case agrees when all four Decision Records are
equal as JSON values, or when all four reject the input (Python exception,
Rust or Go panic, TypeScript exception); the latter is counted apart as
"all_reject". The Rust and Go replay binaries must be built first (see
tools/difftest_mandate_runner.py, which builds them).
"""
import base64, copy, hashlib, json, random, subprocess, sys, time
from pathlib import Path

REPO, N, SEED, OUT = Path(sys.argv[1]).resolve(), int(sys.argv[2]), int(sys.argv[3]), Path(sys.argv[4])
MODE = sys.argv[5] if len(sys.argv) > 5 else ""
assert MODE in ("", "compromise", "edge", "edge-revoked"), "mode"
EDGE = MODE in ("edge", "edge-revoked")
REG_NAME = {"": "registry", "compromise": "registry_valid_from", "edge": "registry_edge",
            "edge-revoked": "registry_edge_revoked"}[MODE]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tools"))
import make_golden as g  # noqa: E402
import make_mandate_vectors as mv  # noqa: E402,F401  (adds the valid_from test keys to g.KEYS)
from gravit_verifier.kernel import EpistemicState, EvidenceRecord, VerificationRequest  # noqa: E402
from gravit_verifier.mandate import mandate_event_signing_message  # noqa: E402
from gravit_verifier.registry import TrustRoot, VerifierRegistry, key_id_for  # noqa: E402

G = REPO / "tests/golden"
root = TrustRoot.from_file(G / "trust_root.json")
reg = VerifierRegistry.from_file(G / f"{REG_NAME}.json", root)
kernels = {True: g.build_kernel(reg), False: g.build_kernel()}
# D-001 to D-012 (docs/compromise-edge-cases.md) need their own registries;
# they are left out so both modes keep the cases of their published runs.
BASES = [b for b in json.loads((G / "mandate_vectors.json").read_text(encoding="utf-8"))["vectors"]
         if EDGE or not b["id"].startswith("D-")]
if not MODE:
    BASES = [b for b in BASES if not b["id"].startswith("C-")]
PROFILES = [v["context"]["evidence_profile"] for v in BASES if "evidence_profile" in v["context"]]
GO_BIN = REPO / "go/.difftest-replay"
REPLAYS = {
    "rust": [str(REPO / "rust/target/release/examples/replay")],
    "go": [str(GO_BIN)],
    "ts": ["node", str(REPO / "ts/tools/replay.ts")],
}

S, R, X, V = "mandate-suspended", "mandate-resumed", "mandate-revoked", "stream-verification"
TYPES = [S, S, S, R, R, R, X, V, V, "mandate-paused", ""]
EVAL = "2026-09-06T13:00:00Z"
TIMES = ["2026-09-06T12:00:00Z", "2026-09-06T12:30:00Z", "2026-09-06T12:40:00Z", "2026-09-06T12:55:00Z",
         "2026-09-06T12:58:00Z", "2026-09-06T12:59:59Z", EVAL, "2026-09-06T13:00:01Z", "2026-09-07T13:00:00Z",
         "2026-09-06T12:30:00+00:00", "2026-09-06T14:30:00+01:30", "2026-09-06T12:30:00.5Z",
         "2026-02-30T12:00:00Z", "not-a-date", ""]
SIDS = ["s1", "s1", "s2", "s3", "", None]
ISSUERS = ["op-v5"] * 6 + ["op-v1", "op-revoked", "op-unknown", ""]
KEYNAMES = ["v5"] * 6 + ["v1", "vR", "ghost"]
if MODE:
    KEYNAMES = ["v5"] * 4 + ["v5n"] * 4 + ["v5e", "v5w", "v5b", "v1", "vR", "ghost"]
if EDGE:
    KEYNAMES = KEYNAMES + ["v5m"] * 3 + ["v5q"] * 3
REASONS = ["compromise"] * 6 + ["policy", "Compromise", "compromise ", "", 1, None]
MANDATES = ["m-1"] * 8 + ["m-2", ""]
STATES = ["Verified Fact", "Verified Fact", "Probabilistic Assessment", "Speculative Claim", "VALIDATED", "RAW", None]
BAD_STATES = ["Unverified Claim", "verified fact", ""]  # not a state name: all four must reject
EV_FIELDS = ["mandate_id", "event_type", "event_timestamp", "issuer", "set_sha256", "suspension_id", "key_id", "signature"]
if MODE:
    EV_FIELDS = EV_FIELDS + ["reason", "reason"]
ODD = [0, 1, -1, 1.5, None, True, False, [], {}, "", "x" * 300, "Zürich", "检查"]
rng = random.Random(SEED)


def event(n, mandate_id):
    e = {"mandate_id": mandate_id if rng.random() < 0.85 else rng.choice(MANDATES),
         "event_type": rng.choice(TYPES), "event_timestamp": rng.choice(TIMES),
         "issuer": rng.choice(ISSUERS),
         "set_sha256": hashlib.sha256(f"difftest-{SEED}-{n}".encode()).hexdigest()}
    sid = rng.choice(SIDS)
    if sid is not None:
        e["suspension_id"] = sid
    if MODE and rng.random() < 0.5:
        e["reason"] = rng.choice(REASONS)
    sk = g.KEYS[rng.choice(KEYNAMES)]
    e["key_id"] = key_id_for(g.raw_public(sk))
    r = rng.random()
    if r < 0.92:
        # A non-string reason makes the event malformed; sign over "" so that a signature exists.
        msg = mandate_event_signing_message({**e, "reason": ""} if not isinstance(e.get("reason", ""), str) else e)
        e["signature"] = base64.b64encode(sk.sign(msg)).decode()
    elif r < 0.96:
        e["signature"] = ""
    # else: unsigned
    return e


def m_events(v):
    ctx = v["context"]
    mid = ctx["mandate"].get("mandate_id", "m-1") if isinstance(ctx.get("mandate"), dict) else "m-1"
    mid = mid if isinstance(mid, str) else "m-1"
    ctx["mandate_events"] = [event(n, mid) for n in range(rng.randint(0, 8))]


def m_tamper(v):
    evs = v["context"].get("mandate_events")
    if not isinstance(evs, list) or not evs:
        return m_events(v)
    e = rng.choice(evs)
    if not isinstance(e, dict):
        return
    f, r = rng.choice(EV_FIELDS), rng.random()
    if r < 0.4:
        e[f] = rng.choice({"event_type": TYPES, "event_timestamp": TIMES, "issuer": ISSUERS,
                           "suspension_id": [s for s in SIDS if s is not None], "mandate_id": MANDATES,
                           "reason": ["compromise", "policy"]}.get(f, ["s9"]))
    elif r < 0.6:
        e.pop(f, None)
    elif r < 0.75:
        e[rng.choice(["reason", "extra", "Event_type", "event_type "])] = rng.choice(["compromise", 1, None])
    else:
        e[f] = rng.choice(ODD)


def m_order(v):
    evs = v["context"].get("mandate_events")
    if not isinstance(evs, list) or not evs:
        return m_events(v)
    k = rng.random()
    if k < 0.5: rng.shuffle(evs)
    elif k < 0.8: evs.insert(rng.randrange(len(evs) + 1), copy.deepcopy(rng.choice(evs)))
    else: evs.pop(rng.randrange(len(evs)))
    if rng.random() < 0.05:
        v["context"]["mandate_events"] = rng.choice([None, {}, "x", [1, "a", None]])


def m_mandate(v):
    ctx, r = v["context"], rng.random()
    if r < 0.3: ctx["mandate"] = {"mandate_id": rng.choice(MANDATES), "issuer": rng.choice(ISSUERS)}
    elif r < 0.45: ctx["mandate"] = {rng.choice(["mandate_id", "issuer"]): rng.choice(["m-1", "op-v5"])}
    elif r < 0.6: ctx["mandate"] = {"mandate_id": rng.choice(ODD), "issuer": rng.choice(["op-v5", *ODD])}
    elif r < 0.7: ctx["mandate"] = {"mandate_id": "m-1", "issuer": "op-v5", "extra": rng.choice([1, "x"])}
    elif r < 0.85: ctx["mandate"] = rng.choice(["m-1", 1, None, [], True])
    else: ctx.pop("mandate", None)


def m_liveness(v):
    ctx = v["context"]
    if rng.random() < 0.25: ctx.pop("mandate_liveness_max_age_seconds", None)
    else: ctx["mandate_liveness_max_age_seconds"] = rng.choice([0, 1, 60, 120, 300, 3600, 86400, -1, 0.5, 300.0, 1e308, "300", True, None])


def m_profile(v):
    ctx, r = v["context"], rng.random()
    if r < 0.15:
        ctx.pop("evidence_profile", None)
        return
    p = copy.deepcopy(rng.choice(PROFILES)) if r < 0.4 or not isinstance(ctx.get("evidence_profile"), dict) else ctx["evidence_profile"]
    for _ in range(rng.randint(1, 3)):
        k = rng.choice(["profile_id", "version", "claimed_state", "freshness_max_age_seconds", "high_impact",
                        "registry_required", "mandate_required", "mandate_liveness_max_age_seconds", "_drop", "_extra"])
        if k == "_drop" and p: p.pop(rng.choice(sorted(p)))
        elif k == "_extra": p[rng.choice(["min_independent_operators", "hybrid_required", "receipt_required", "note"])] = rng.choice([1, True, "x"])
        elif k == "version": p[k] = rng.choice([1, 2, 0, -1, 1.0, 1.5, 2**53, "1", None])
        elif k == "claimed_state": p[k] = rng.choice(STATES + BAD_STATES + [1])
        elif k in ("high_impact", "registry_required", "mandate_required"): p[k] = rng.choice([True, False, 1, 0, "true", None])
        elif k == "profile_id": p[k] = rng.choice(["gevp-profile/payment", "gevp-profile/x", "", 7, None])
        else: p[k] = rng.choice([0, 60, 300, 600, 3600, 7200, -5, 0.5, 3600.0, "3600", None, True])
    ctx["evidence_profile"] = p if rng.random() < 0.97 else rng.choice(["payment", 1, [], None])


def m_context(v):
    ctx, k = v["context"], rng.choice(["evaluation_time", "freshness_max_age_seconds", "high_impact"])
    if k == "evaluation_time":
        ctx[k] = rng.choice([EVAL, "2026-09-06T12:59:00Z", "2026-09-06T12:30:00Z", "2026-09-07T13:00:00Z", "bad", None])
    elif k == "freshness_max_age_seconds":
        ctx[k] = rng.choice([60, 600, 3600, 7200, 0, -1, 3600.0, "3600", None])
    else:
        ctx[k] = rng.choice([True, False, 1, None])


def m_claim(v):
    v["claimed_state"] = rng.choice(STATES) if rng.random() < 0.9 else rng.choice(BAD_STATES)


def m_registry(v):
    v["use_registry"] = False


MUTATIONS = [(m_events, 30), (m_tamper, 15), (m_order, 10), (m_mandate, 10), (m_liveness, 8),
             (m_profile, 15), (m_context, 6), (m_claim, 4), (m_registry, 2)]
NAMES = [f.__name__[2:] for f, _ in MUTATIONS]
WEIGHTS = [w for _, w in MUTATIONS]


def make_case():
    b = rng.choice(BASES)
    v = {"name": b["name"], "claimed_state": b["claimed_state"], "evidence": copy.deepcopy(b["evidence"]),
         "context": copy.deepcopy(b["context"]), "use_registry": b["registry"] != "none"}
    used = []
    for _ in range(rng.randint(1, 4)):
        i = rng.choices(range(len(MUTATIONS)), WEIGHTS)[0]
        MUTATIONS[i][0](v)
        used.append(NAMES[i])
    return b["id"], sorted(set(used)), v


def py_run(v):
    req = VerificationRequest(v["name"], EpistemicState(v["claimed_state"]) if v["claimed_state"] is not None else None,
                              [EvidenceRecord.from_json(e) for e in v["evidence"]], v["context"])
    return kernels[v["use_registry"]].verify(req).to_dict()


OUT.mkdir(parents=True, exist_ok=True)
t0 = time.time()
cases, meta, outs = [], [], {"python": []}
while len(cases) < N:
    base, used, v = make_case()
    try:
        json.dumps(v, allow_nan=False)
    except ValueError:
        continue
    try:
        d = {"got": py_run(v)}
    except Exception as e:  # noqa: BLE001
        d = {"panic": type(e).__name__ + ": " + str(e)[:200]}
    cases.append(v); meta.append((base, used)); outs["python"].append(d)
secs = {"python": round(time.time() - t0, 2)}
(OUT / "cases.json").write_text(json.dumps(cases, ensure_ascii=False, allow_nan=False), encoding="utf-8")
for lang, cmd in REPLAYS.items():
    t = time.time()
    p = subprocess.run(cmd + [str(OUT / "cases.json"), REG_NAME], capture_output=True, text=True, check=True, cwd=REPO)
    secs[lang] = round(time.time() - t, 2)
    lines = [json.loads(x) for x in p.stdout.splitlines()]
    assert len(lines) == N and all(x["i"] == i for i, x in enumerate(lines)), lang
    outs[lang] = lines

kinds, by_base, by_mut, mism, states = {}, {}, {}, [], {}
LANGS = ["python", "rust", "go", "ts"]
for i in range(N):
    res = [outs[l][i] for l in LANGS]
    if all("got" in r for r in res) and all(r["got"] == res[0]["got"] for r in res):
        k = "identical"
        m = res[0]["got"].get("mandate", {}).get("mandate_state", "no_mandate")
        p = res[0]["got"].get("evidence_profile", {}).get("met", "no_profile")
        key = f"{res[0]['got']['status']}|mandate={m}|profile_met={p}"
        states[key] = states.get(key, 0) + 1
        if any(x.get("reason", "").startswith("resumption after compromise")
               for x in res[0]["got"].get("mandate", {}).get("excluded_events", [])):
            states["compromise_rule_applied"] = states.get("compromise_rule_applied", 0) + 1
        if EDGE and any(x.get("reason", "") == "withdrawn by the Trust Root"
                        for x in res[0]["got"].get("mandate", {}).get("excluded_events", [])):
            states["withdrawal_applied"] = states.get("withdrawal_applied", 0) + 1
    elif all("panic" in r for r in res):
        k = "all_reject"
    else:
        k = "mismatch"
        mism.append({"i": i, "base": meta[i][0], "mutations": meta[i][1], "case": cases[i],
                     **{l: outs[l][i] for l in LANGS}})
    kinds[k] = kinds.get(k, 0) + 1
    by_base.setdefault(meta[i][0], {}).setdefault(k, 0)
    by_base[meta[i][0]][k] += 1
    for u in meta[i][1]:
        by_mut.setdefault(u, {}).setdefault(k, 0)
        by_mut[u][k] += 1

report = {"tool": "difftest_mandate", "mode": MODE or "base", "n": N, "seed": SEED, "kinds": kinds, "outcomes": states,
          "by_base": by_base, "by_mutation": by_mut, "seconds": secs,
          "cases_sha256": hashlib.sha256((OUT / "cases.json").read_bytes()).hexdigest()}
(OUT / "report.json").write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")
(OUT / "mismatches.json").write_text(json.dumps(mism, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
print(json.dumps({"seed": SEED, "kinds": kinds, "seconds": secs}))
