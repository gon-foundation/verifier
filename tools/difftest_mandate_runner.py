"""Run tools/difftest_mandate.py over a range of seeds, 10,000 cases each.

usage: python tools/difftest_mandate_runner.py <repo> <seed_from> <seed_to> <workers> <out.jsonl> [compromise|edge|edge-revoked]

Builds the Rust and Go replay binaries first. Appends one line per seed to
<out.jsonl> (report.json plus "mismatches"); keeps mismatches-<seed>.json next
to it when a seed has any. Seeds already in <out.jsonl> are skipped, so a
stopped run can resume. Temporary directories are deleted.
"""
import json, shutil, subprocess, sys, tempfile, threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(sys.argv[1]).resolve()
A, B, W = int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
OUT = Path(sys.argv[5]).resolve()
MODE = sys.argv[6:7]
N = 10000
lock = threading.Lock()
subprocess.run(["cargo", "build", "-q", "--release", "--example", "replay"], cwd=REPO / "rust", check=True)
subprocess.run(["go", "build", "-o", ".difftest-replay", "./cmd/replay"], cwd=REPO / "go", check=True)

done = set()
if OUT.exists():
    done = {json.loads(l)["seed"] for l in OUT.read_text(encoding="utf-8").splitlines() if l.strip()}


def run(seed):
    d = Path(tempfile.mkdtemp(prefix=f"dm{seed}-"))
    try:
        subprocess.run([sys.executable, str(REPO / "tools/difftest_mandate.py"), str(REPO), str(N), str(seed), str(d), *MODE],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        rep = json.loads((d / "report.json").read_text(encoding="utf-8"))
        mism = json.loads((d / "mismatches.json").read_text(encoding="utf-8"))
        rep["mismatches"] = len(mism)
        if mism:
            shutil.copy(d / "mismatches.json", OUT.parent / f"mismatches-{seed}.json")
        with lock, OUT.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rep, sort_keys=True) + "\n")
        return seed, len(mism)
    except subprocess.CalledProcessError as e:
        with lock, (OUT.parent / "failed.txt").open("a") as f:
            f.write(f"{seed}\t{e.stderr[-500:]!r}\n")
        return seed, -1
    finally:
        shutil.rmtree(d, ignore_errors=True)


todo = [s for s in range(A, B + 1) if s not in done]
print(f"{len(done)} seeds already done, {len(todo)} to run with {W} workers", flush=True)
with ThreadPoolExecutor(W) as ex:
    for k, (seed, m) in enumerate(ex.map(run, todo), 1):
        if m != 0 or k % 50 == 0:
            print(f"{k}/{len(todo)} seed {seed} mismatches {m}", flush=True)
print("finished", flush=True)
