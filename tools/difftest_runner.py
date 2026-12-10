"""Run tools/difftest_ext.py over a range of seeds and collect one line per seed.

usage: python tools/difftest_runner.py <repo> <seed_from> <seed_to> <workers> <out.jsonl> [weights]

Each seed runs in its own temporary directory with 10,000 cases; its
report.json is appended to <out.jsonl> as one line, together with "seed" and
"mismatches" (the number of entries in mismatches.json), the same format as
reports/difftest-ext-2026-11-10/seeds.jsonl.gz. The temporary directory is
deleted afterwards (cases.json alone is several hundred MB per seed). If a seed
has mismatches, its mismatches.json is kept next to <out.jsonl>.
Seeds already present in <out.jsonl> are skipped, so a stopped run can resume.
"""
import json, shutil, subprocess, sys, tempfile, threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(sys.argv[1]).resolve()
A, B, W = int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
OUT = Path(sys.argv[5]).resolve()
WEIGHTS = sys.argv[6] if len(sys.argv) > 6 else "types=30,shape=10,large=1,sig=25,base=25"
N = 10000
lock = threading.Lock()

done = set()
if OUT.exists():
    for line in OUT.read_text(encoding="utf-8").splitlines():
        if line.strip():
            done.add(json.loads(line)["seed"])


def run(seed):
    d = Path(tempfile.mkdtemp(prefix=f"dt{seed}-"))
    try:
        subprocess.run([sys.executable, str(REPO / "tools/difftest_ext.py"), str(REPO), str(N), str(seed), str(d), WEIGHTS],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        rep = json.loads((d / "report.json").read_text(encoding="utf-8"))
        mism = json.loads((d / "mismatches.json").read_text(encoding="utf-8"))
        rep["seed"], rep["mismatches"] = seed, len(mism)
        if mism:
            shutil.copy(d / "mismatches.json", OUT.parent / f"mismatches-{seed}.json")
        with lock:
            with OUT.open("a", encoding="utf-8") as f:
                f.write(json.dumps(rep, sort_keys=True) + "\n")
        return seed, len(mism)
    except subprocess.CalledProcessError as e:
        with lock:
            with (OUT.parent / "failed.txt").open("a") as f:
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
