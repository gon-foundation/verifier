"""Compare your seed lines with the published ones of a differential run.

usage: python tools/difftest_compare.py <published seeds.jsonl.gz> <my-seeds.jsonl>
                                        [--seeds FIRST LAST | --planned FILE]

Ignores only timings (every member whose name ends in "seconds") and treats a
missing "mode" as "base", so that lines written before the mode member existed
compare equal. Prints RESULT: REPRODUCED, or NOT REPRODUCED with the reason:
differing (a seed that differs, is not published or has mismatches), repeated,
missing or unplanned seeds, or no seed compared.

With --seeds FIRST LAST (both included) or --planned FILE (one seed per line,
or JSON lines with a "seed" member), every planned seed must be in your file
exactly once and no other seed may be; missing and unplanned seeds are named.
Without them, completeness is not checked, and the result line says so:
RESULT: REPRODUCED (listed seeds only; completeness not checked).

Exit code: 0 reproduced, 1 not reproduced (or no seed compared), so that CI
fails when it should.
"""
import gzip
import json
import sys
from collections import Counter


def norm(r):
    d = {k: v for k, v in r.items() if not k.endswith("seconds")}
    d.setdefault("mode", "base")
    return d


def read_planned(path):
    seeds = []
    with open(path, encoding="utf-8") as f:
        for ln in filter(str.strip, f):
            ln = ln.strip()
            seeds.append(json.loads(ln)["seed"] if ln.startswith("{") else int(ln))
    return seeds


args = sys.argv[1:]
planned = None
if len(args) == 5 and args[2] == "--seeds":
    planned = list(range(int(args[3]), int(args[4]) + 1))
elif len(args) == 4 and args[2] == "--planned":
    planned = read_planned(args[3])
elif len(args) != 2:
    print(__doc__)
    sys.exit(2)

opener = gzip.open if args[0].endswith(".gz") else open
with opener(args[0], "rt", encoding="utf-8") as f:
    pub = {r["seed"]: r for r in map(json.loads, filter(str.strip, f))}

bad, seen = [], Counter()
with open(args[1], encoding="utf-8") as f:
    for mine in map(json.loads, filter(str.strip, f)):
        seen[mine["seed"]] += 1
        ref = pub.get(mine["seed"])
        if ref is None or norm(ref) != norm(mine) or mine.get("mismatches") != 0:
            bad.append(mine["seed"])

n = sum(seen.values())
repeated = sorted(s for s, c in seen.items() if c > 1)
missing = unplanned = []
if planned is not None:
    missing = sorted(set(planned) - set(seen))
    unplanned = sorted(set(seen) - set(planned))

print(f"{n} seeds compared, {n - len(bad)} equal to the published lines")
if planned is not None:
    print(f"{len(set(planned))} seeds planned, {len(missing)} missing, {len(unplanned)} not planned")
if repeated:
    print(f"repeated seeds: {repeated}")
if missing:
    print(f"missing seeds: {missing}")
if unplanned:
    print(f"seeds not planned: {unplanned}")
reasons = []
if n == 0:
    reasons.append("no seed compared")
if bad:
    reasons.append(f"differing {sorted(set(bad))}")
if repeated:
    reasons.append(f"repeated {repeated}")
if missing:
    reasons.append(f"missing {missing}")
if unplanned:
    reasons.append(f"unplanned {unplanned}")
if reasons:
    print("RESULT: NOT REPRODUCED (" + "; ".join(reasons) + ")")
    sys.exit(1)
if planned is None:
    print("RESULT: REPRODUCED (listed seeds only; completeness not checked)")
else:
    print("RESULT: REPRODUCED")
sys.exit(0)
