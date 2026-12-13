"""Compare my seed lines with the published ones, ignoring only the timings."""
import gzip, json, sys

IGNORE = {"python_seconds", "rust_seconds"}
pub = {}
with gzip.open(sys.argv[1], "rt", encoding="utf-8") as f:
    for line in f:
        if line.strip():
            r = json.loads(line)
            pub[r["seed"]] = r

bad, n = [], 0
for line in open(sys.argv[2], encoding="utf-8"):
    if not line.strip():
        continue
    mine = json.loads(line)
    n += 1
    ref = pub.get(mine["seed"])
    strip = lambda d: {k: v for k, v in d.items() if k not in IGNORE}
    if ref is None or strip(ref) != strip(mine) or mine.get("mismatches") != 0:
        bad.append(mine["seed"])

print(f"{n} seeds compared, {n - len(bad)} equal to the published lines")
print("RESULT: REPRODUCED" if n and not bad else f"RESULT: NOT REPRODUCED {sorted(bad)}")
