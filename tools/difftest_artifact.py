"""Differential test of the Artifact Statement (GEVP-21, CANON-VAL-002 revision
2.0) across all four implementations: Python (reference), Rust, Go and TypeScript.

Each case starts from one of the 20 vectors of tests/golden/artifact_vectors.json
and gets 1 to 4 of these mutations:

  statement  a fresh statement signed with a TEST key (origin o1, revoked oR,
             unregistered ghost, verifier v1): artifact_id right, wrong or with
             a line break; content hash of the content or of other bytes;
             created inside, at the edge of or outside the window, or
             malformed; schema accepted, other, empty, with a line break or
             non-ASCII; signed for another artifact
  tamper     one statement member changed after signing, removed, given
             another JSON type, or an unknown member added
  shape      the statement replaced by a non-object, or removed
  content    artifact_content changed: other bytes, empty, non-canonical
             Base64, another JSON type, or removed
  context    evaluation_time or freshness_max_age_seconds changed, added or
             removed (valid and invalid values)
  records    the Records replaced by 0, 1 or 2 strong Records
  claim      another claimed_state, or none
  registry   the case runs without the registry

usage: python tools/difftest_artifact.py <repo> <n> <seed> <outdir>

Deterministic for a given seed; registry tests/golden/registry_artifact.json.
Writes cases.json, report.json and mismatches.json to <outdir>. A case agrees
when all four Decision Records and all four evaluation results ("evaluated" or
"not_evaluable") are equal as JSON values, or when all four reject the input
("all_reject"). The Rust and Go replay binaries must be built first
(tools/difftest_artifact_runner.py builds them).
"""
import base64, copy, hashlib, json, random, subprocess, sys, time
from pathlib import Path

REPO, N, SEED, OUT = Path(sys.argv[1]).resolve(), int(sys.argv[2]), int(sys.argv[3]), Path(sys.argv[4])
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tools"))
import make_golden as g  # noqa: E402
import make_artifact_vectors as av  # noqa: E402  (adds the origin keys o1, oR to g.KEYS)
from gravit_verifier.kernel import (EpistemicState, EvidenceRecord, VerificationRequest,  # noqa: E402
                                    evaluation_result)
from gravit_verifier.registry import TrustRoot, VerifierRegistry  # noqa: E402

G = REPO / "tests/golden"
REG_NAME = "registry_artifact"
reg = VerifierRegistry.from_file(G / f"{REG_NAME}.json", TrustRoot.from_file(G / "trust_root.json"))
kernels = {True: g.build_kernel(reg), False: g.build_kernel()}
BASES = json.loads((G / "artifact_vectors.json").read_text(encoding="utf-8"))["vectors"]
REPLAYS = {
    "rust": [str(REPO / "rust/target/release/examples/replay")],
    "go": [str(REPO / "go/.difftest-replay")],
    "ts": ["node", str(REPO / "ts/tools/replay.ts")],
}

CONTENTS = [av.CONTENT] * 4 + [av.OTHER, b"", "Zürich 检查".encode(), bytes(range(256))]
KEYS = ["o1"] * 6 + ["oR", "ghost", "v1"]
CREATED = ["2026-09-06T11:30:00Z"] * 4 + ["2026-09-06T11:00:00Z", "2026-09-06T10:59:59Z", "2026-09-06T13:00:00Z",
           "2026-09-06T13:00:01Z", "2026-09-06T11:30:00+00:00", "2026-02-30T12:00:00Z", "not-a-date", ""]
SCHEMAS = ["gravit-claim-v1"] * 5 + ["gravit-claim-v2", "", "gravit-claim-v1\n", "Schéma-检查", "x" * 300]
MEMBERS = list(av.statement("x"))
ODD = [0, 1, -1, 1.5, None, True, False, [], {}, "", "x" * 300, "Zürich", "检查"]
EVAL = ["2026-09-06T13:00:00Z"] * 3 + ["2026-09-06T11:30:00Z", "2026-09-07T13:00:00Z", "2026-09-06 13:00:00", "", None, 5]
MAX_AGE = [7200] * 3 + [0, 60, 5400, 10**9, -1, 1.5, "7200", True, None]
STATES = ["Verified Fact", "Probabilistic Assessment", "Speculative Claim", "Speculative Claim", "VALIDATED", "RAW", None]
rng = random.Random(SEED)


def b64(b):
    return base64.b64encode(b).decode()


def m_statement(v):
    name = v["name"]
    content = rng.choice(CONTENTS)
    aid = rng.choice([name] * 6 + [name + "-other", name + "\n", ""])
    st = av.statement(name, key=rng.choice(KEYS), content=content, created=rng.choice(CREATED),
                      schema=rng.choice(SCHEMAS), sign_for=aid if aid != name else None)
    v["context"]["artifact_statement"] = st
    if rng.random() < .8:
        v["context"]["artifact_content"] = b64(rng.choice([content] * 4 + CONTENTS))


def m_tamper(v):
    st = v["context"].get("artifact_statement")
    if not isinstance(st, dict):
        return
    r = rng.random()
    m = rng.choice(MEMBERS)
    if r < .3:
        st.pop(m, None)
    elif r < .55:
        st[m] = rng.choice(ODD)
    elif r < .8:
        if isinstance(st.get(m), str) and st[m]:
            s = st[m]
            i = rng.randrange(len(s))
            st[m] = s[:i] + rng.choice("0af=\n ") + s[i + 1:]
    else:
        st[rng.choice(["note", "Artifact_id", "content"])] = rng.choice(ODD)


def m_shape(v):
    if rng.random() < .3:
        v["context"].pop("artifact_statement", None)
    else:
        v["context"]["artifact_statement"] = rng.choice([None, [], "statement", 1, True, {}])


def m_content(v):
    c = v["context"]
    r = rng.random()
    if r < .25:
        c["artifact_content"] = b64(rng.choice(CONTENTS))
    elif r < .45:
        s = b64(rng.choice(CONTENTS[:5]))
        c["artifact_content"] = rng.choice([s.rstrip("="), s + "\n", " " + s, s.replace("+", "-"), s + "=="])
    elif r < .7:
        c["artifact_content"] = rng.choice(ODD)
    else:
        c.pop("artifact_content", None)


def m_context(v):
    c = v["context"]
    for k, vals in (("evaluation_time", EVAL), ("freshness_max_age_seconds", MAX_AGE)):
        r = rng.random()
        if r < .4:
            c[k] = rng.choice(vals)
        elif r < .6:
            c.pop(k, None)


def m_records(v):
    n = rng.choice([0, 1, 2, 2])
    recs = [g.ev(1, .9, "v1", "A"), g.ev(2, .9, "v2", "B")][:n]
    v["evidence"] = [g.finish_record(v["name"], dict(e)) for e in recs]


def m_claim(v):
    v["claimed_state"] = rng.choice(STATES)


def m_registry(v):
    v["use_registry"] = False


MUTATIONS = {"statement": m_statement, "tamper": m_tamper, "shape": m_shape, "content": m_content,
             "context": m_context, "records": m_records, "claim": m_claim, "registry": m_registry}
WEIGHTS = {"statement": 5, "tamper": 4, "shape": 1, "content": 3, "context": 3, "records": 2, "claim": 2, "registry": 1}


def make_case():
    base = rng.choice(BASES)
    v = {"name": base["name"], "claimed_state": base["claimed_state"], "evidence": copy.deepcopy(base["evidence"]),
         "context": copy.deepcopy(base["context"]), "use_registry": base["registry"] != "none"}
    used = rng.choices(list(WEIGHTS), weights=list(WEIGHTS.values()), k=rng.randint(1, 4))
    for u in used:
        MUTATIONS[u](v)
    return base["id"], used, v


def py_run(v):
    claimed = EpistemicState(v["claimed_state"]) if v["claimed_state"] is not None else None
    req = VerificationRequest(v["name"], claimed, [EvidenceRecord.from_json(e) for e in v["evidence"]], v["context"])
    return {"got": kernels[v["use_registry"]].verify(req).to_dict(),
            "evaluation": evaluation_result(claimed, v["context"], v["use_registry"])}


OUT.mkdir(parents=True, exist_ok=True)
t0 = time.time()
cases, meta, outs = [], [], {"python": []}
while len(cases) < N:
    base, used, v = make_case()
    try:
        d = py_run(v)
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

LANGS = ["python", "rust", "go", "ts"]
kinds, by_mut, mism, outcomes = {}, {}, [], {}


def view(r):
    return (r.get("got"), r.get("evaluation"))


for i in range(N):
    res = [outs[l][i] for l in LANGS]
    if all("got" in r for r in res) and all(view(r) == view(res[0]) for r in res):
        k = "identical"
        a = res[0]["got"].get("artifact_admissibility")
        key = f"{res[0]['got']['status']}|{'no_statement' if a is None else (a['reason'] or 'admissible')}"
        outcomes[key] = outcomes.get(key, 0) + 1
    elif all("panic" in r for r in res):
        k = "all_reject"
    else:
        k = "mismatch"
        mism.append({"i": i, "base": meta[i][0], "mutations": meta[i][1], "case": cases[i],
                     **{l: outs[l][i] for l in LANGS}})
    kinds[k] = kinds.get(k, 0) + 1
    for u in set(meta[i][1]):
        by_mut.setdefault(u, {}).setdefault(k, 0)
        by_mut[u][k] += 1

report = {"tool": "difftest_artifact", "n": N, "seed": SEED, "kinds": kinds, "outcomes": outcomes,
          "by_mutation": by_mut, "seconds": secs,
          "cases_sha256": hashlib.sha256((OUT / "cases.json").read_bytes()).hexdigest()}
(OUT / "report.json").write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")
(OUT / "mismatches.json").write_text(json.dumps(mism, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
print(json.dumps({"seed": SEED, "kinds": kinds, "seconds": secs}))
