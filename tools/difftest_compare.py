"""Compare your seed lines with the published ones of a differential run.

usage: python tools/difftest_compare.py <published seeds.jsonl.gz> <my-seeds.jsonl>

Ignores only timings (every member whose name ends in "seconds") and treats a
missing "mode" as "base", so that lines written before the mode member existed
compare equal. Prints RESULT: REPRODUCED, or NOT REPRODUCED with every seed
that differs, is not published, or has mismatches. Exit code: 0 reproduced,
1 not reproduced (or no seed compared), so that CI fails when it should.
"""
import gzip
import json
import sys


def norm(r):
    d = {k: v for k, v in r.items() if not k.endswith("seconds")}
    d.setdefault("mode", "base")
    return d


opener = gzip.open if sys.argv[1].endswith(".gz") else open
with opener(sys.argv[1], "rt", encoding="utf-8") as f:
    pub = {r["seed"]: r for r in map(json.loads, filter(str.strip, f))}

bad, n = [], 0
with open(sys.argv[2], encoding="utf-8") as f:
    for mine in map(json.loads, filter(str.strip, f)):
        n += 1
        ref = pub.get(mine["seed"])
        if ref is None or norm(ref) != norm(mine) or mine.get("mismatches") != 0:
            bad.append(mine["seed"])

print(f"{n} seeds compared, {n - len(bad)} equal to the published lines")
ok = n > 0 and not bad
print("RESULT: REPRODUCED" if ok else f"RESULT: NOT REPRODUCED {sorted(bad)}")
sys.exit(0 if ok else 1)
