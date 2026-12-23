"""gevp-conformance: run the shared decision vectors through one implementation.

    conformance-test --impl=python|rust|go|ts|all
    conformance-test --impl-cmd "<command>" --name "<label>"

An implementation is a program with the replay contract of tools/replay.py:
it takes a vectors file (format of tests/golden/vectors.json) and a registry
stem, and prints one line {"i": index, "got": DecisionRecord, "evaluation":
{"result", "reasons"}} or {"i": index, "panic": message} per vector. The registry stem names tests/golden/<stem>.json
and <stem>.json.sig, checked against tests/golden/trust_root.json; the
Bindings are tests/golden/bindings.json. A case passes only if the Decision
Record equals the expected one as a JSON value, decision_id included, and,
since suite 0.2, the evaluation result ("evaluated" or "not_evaluable", GEVP
Section "Result Vocabulary") equals the expected one in conformance/evaluation-<version>.json.
Suite 0.3 adds the Artifact Statement vectors (GEVP-21, CANON-VAL-002 revision 2.0).
Suite 0.5 adds the independence vectors (the identity is the Operator, issue #36).
Suite 0.6 adds the signed-result vectors (false and null Records are always listed, issue #33).
Suite 0.7 adds the support vectors (GEVP-23: contradicted claims, supporting Operators, records_cover_artifact).

The suite is fixed by conformance/suite-<version>.json: the vector files with
their sha256 and the list of case ids. If a vector file differs from the
manifest, the run stops: the result would not be a result for that version.

Exit code: 0 all cases pass, 1 at least one fails, 2 usage or setup error."""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import shlex
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SUITE_NAME = "gevp-conformance"
SUITE_VERSION = "0.7"
ROOT = Path(__file__).resolve().parent.parent
SOURCES = ("tests/golden/vectors.json", "tests/golden/mandate_vectors.json", "tests/golden/revision_vectors.json",
           "tests/golden/artifact_vectors.json", "tests/golden/bio_profile_vectors.json",
           "tests/golden/independence_vectors.json", "tests/golden/result_vectors.json",
           "tests/golden/support_vectors.json")
STEMS = {"none": None, "registry": "registry", "valid_from": "registry_valid_from"}
EVALUATIONS = "conformance/evaluation-0.7.json"  # expected Result Vocabulary per case (since 0.2)


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def load_cases(root: Path = ROOT) -> List[Dict[str, Any]]:
    """Every case: id, source, registry stem, the vector in replay format, expected record."""
    g = root / "tests" / "golden"
    cases: List[Dict[str, Any]] = []

    def add(cid: str, source: str, which: str, name: str, claimed: Any, evidence: Any, context: Any,
            expected: Any) -> None:
        stem = STEMS.get(which, which)
        cases.append({"id": cid, "source": source, "registry": stem or "registry",
                      "vector": {"name": name, "claimed_state": claimed, "evidence": evidence,
                                 "context": context, "use_registry": stem is not None},
                      "expected": expected})

    for v in json.loads((g / "vectors.json").read_text(encoding="utf-8")):
        add("core/" + v["name"], SOURCES[0], "registry" if v["use_registry"] else "none",
            v["name"], v["claimed_state"], v["evidence"], v["context"], v["expected"])
    for v in json.loads((g / "mandate_vectors.json").read_text(encoding="utf-8"))["vectors"]:
        add(v["id"], SOURCES[1], v["registry"], v["name"], v["claimed_state"], v["evidence"], v["context"],
            v["expected"])
    for v in json.loads((g / "revision_vectors.json").read_text(encoding="utf-8"))["vectors"]:
        for side in ("before", "after"):
            s = v[side]
            add(f"{v['id']}/{side}", SOURCES[2], s["registry"], v["name"], v["claimed_state"], v["evidence"],
                s["context"], s["expected"])
    for v in json.loads((g / "artifact_vectors.json").read_text(encoding="utf-8"))["vectors"]:
        add(v["id"], SOURCES[3], v["registry"], v["name"], v["claimed_state"], v["evidence"], v["context"],
            v["expected"])
    for v in json.loads((g / "bio_profile_vectors.json").read_text(encoding="utf-8"))["vectors"]:
        add(v["id"], SOURCES[4], v["registry"], v["name"], v["claimed_state"], v["evidence"], v["context"],
            v["expected"])
    for v in json.loads((g / "independence_vectors.json").read_text(encoding="utf-8"))["vectors"]:
        add(v["id"], SOURCES[5], v["registry"], v["name"], v["claimed_state"], v["evidence"], v["context"],
            v["expected"])
    for v in json.loads((g / "result_vectors.json").read_text(encoding="utf-8"))["vectors"]:
        add(v["id"], SOURCES[6], v["registry"], v["name"], v["claimed_state"], v["evidence"], v["context"],
            v["expected"])
    for v in json.loads((g / "support_vectors.json").read_text(encoding="utf-8"))["vectors"]:
        add(v["id"], SOURCES[7], v["registry"], v["name"], v["claimed_state"], v["evidence"], v["context"],
            v["expected"])
    return cases


def manifest(root: Path = ROOT) -> Dict[str, Any]:
    return {"suite": SUITE_NAME, "version": SUITE_VERSION,
            "contract": "replay <vectors.json> <registry stem>; one JSON line per vector, "
                        "{\"i\", \"got\", \"evaluation\"} or {\"i\", \"panic\"}; pass = Decision Record and "
                        "evaluation result equal as JSON values",
            "files": {s: _sha256(root / s) for s in SOURCES + (EVALUATIONS,)},
            "cases": [c["id"] for c in load_cases(root)]}


def reference_evaluations(root: Path = ROOT) -> Dict[str, Any]:
    """Expected Result Vocabulary of every case, from the Python reference (maintainers only)."""
    from .kernel import EpistemicState, evaluation_result
    out = {}
    for c in load_cases(root):
        v = c["vector"]
        claimed = EpistemicState(v["claimed_state"]) if v["claimed_state"] is not None else None
        out[c["id"]] = evaluation_result(claimed, v["context"], bool(v["use_registry"]))
    return out


def manifest_path(root: Path = ROOT) -> Path:
    return root / "conformance" / f"suite-{SUITE_VERSION}.json"


def builtin(name: str, root: Path = ROOT) -> List[str]:
    """Build (where needed) and return the replay command of a built-in implementation."""
    if name == "python":
        return [sys.executable, str(root / "tools" / "replay.py")]
    if name == "rust":
        subprocess.run(["cargo", "build", "--quiet", "--release", "--example", "replay"], cwd=root / "rust",
                       check=True)
        return [str(root / "rust" / "target" / "release" / "examples" / "replay")]
    if name == "go":
        out = root / "go" / ".conformance-replay"
        subprocess.run(["go", "build", "-o", str(out), "./cmd/replay"], cwd=root / "go", check=True)
        return [str(out)]
    if name == "ts":
        return ["node", str(root / "ts" / "tools" / "replay.ts")]
    raise ValueError(f"unknown implementation {name!r}; use python, rust, go, ts or --impl-cmd")


def _first_difference(a: Any, b: Any, path: str = "") -> str:
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a:
                return f"{path}/{k}: missing"
            if k not in b:
                return f"{path}/{k}: unexpected"
            if a[k] != b[k]:
                return _first_difference(a[k], b[k], f"{path}/{k}")
        return path or "/"
    if isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        for i, (x, y) in enumerate(zip(a, b)):
            if x != y:
                return _first_difference(x, y, f"{path}/{i}")
    return f"{path or '/'}: got {json.dumps(a)[:80]}, expected {json.dumps(b)[:80]}"


def run(cmd: List[str], root: Path = ROOT) -> Tuple[List[Dict[str, Any]], float]:
    cases = load_cases(root)
    evaluations = json.loads((root / EVALUATIONS).read_text(encoding="utf-8"))
    results: List[Optional[Dict[str, Any]]] = [None] * len(cases)
    groups: Dict[str, List[int]] = {}
    for i, c in enumerate(cases):
        groups.setdefault(c["registry"], []).append(i)
    t0 = time.time()
    with tempfile.TemporaryDirectory() as tmp:
        for stem, idx in sorted(groups.items()):
            f = Path(tmp) / f"{stem}.json"
            f.write_text(json.dumps([cases[i]["vector"] for i in idx], ensure_ascii=False), encoding="utf-8")
            p = subprocess.run(cmd + [str(f), stem], capture_output=True, text=True, cwd=root)
            lines = {}
            for line in p.stdout.splitlines():
                try:
                    d = json.loads(line)
                    lines[d["i"]] = d
                except (ValueError, KeyError, TypeError):
                    continue
            for j, i in enumerate(idx):
                c, d = cases[i], lines.get(j)
                r = {"id": c["id"], "registry": stem}
                if d is None:
                    r.update(result="FAIL", detail=f"no output line (exit {p.returncode}: {p.stderr.strip()[:160]})")
                elif "panic" in d:
                    r.update(result="FAIL", detail="rejected the input: " + str(d["panic"])[:160])
                elif d.get("got") != c["expected"]:
                    r.update(result="FAIL", detail=_first_difference(d.get("got"), c["expected"]))
                elif d.get("evaluation") != evaluations.get(c["id"]):
                    r.update(result="FAIL", detail="evaluation result" + (
                        ": missing (replay contract since 0.2)" if "evaluation" not in d
                        else _first_difference(d.get("evaluation"), evaluations.get(c["id"]))))
                else:
                    r.update(result="PASS")
                results[i] = r
    return [r for r in results if r is not None], round(time.time() - t0, 2)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog="conformance-test", description=__doc__.split("\n\n")[0])
    ap.add_argument("--impl", help="built-in implementation: python, rust, go, ts, or all four")
    ap.add_argument("--impl-cmd", help="command of your own implementation with the replay contract")
    ap.add_argument("--name", help="label of the implementation in the report (with --impl-cmd)")
    ap.add_argument("--out", help="write the full JSON report to this file")
    ap.add_argument("--write-manifest", action="store_true", help="(maintainers) write conformance/suite-<version>.json")
    a = ap.parse_args(argv)

    if a.write_manifest:
        manifest_path().parent.mkdir(exist_ok=True)
        (ROOT / EVALUATIONS).write_text(json.dumps(reference_evaluations(), indent=1, ensure_ascii=False) + "\n",
                                        encoding="utf-8")
        manifest_path().write_text(json.dumps(manifest(), indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"wrote {manifest_path().relative_to(ROOT)}")
        return 0
    if bool(a.impl) == bool(a.impl_cmd):
        ap.error("give exactly one of --impl or --impl-cmd")

    try:
        pinned = json.loads(manifest_path().read_text(encoding="utf-8"))
    except OSError:
        print(f"missing {manifest_path()}", file=sys.stderr)
        return 2
    now = manifest()
    if now["files"] != pinned["files"] or now["cases"] != pinned["cases"]:
        print(f"the vector files differ from {SUITE_NAME} {SUITE_VERSION} (conformance/suite-{SUITE_VERSION}.json);"
              " a result here would not be a result for that version", file=sys.stderr)
        return 2
    if a.impl == "all":
        codes = []
        for name in ("python", "rust", "go", "ts"):
            try:
                cmd = builtin(name)
            except (subprocess.CalledProcessError, FileNotFoundError) as e:
                print(f"{name}: setup failed: {e}", file=sys.stderr)
                codes.append(2)
                continue
            codes.append(_report(name, cmd, False, f"{a.out}.{name}.json" if a.out else None))
        return max(codes)
    try:
        cmd = builtin(a.impl) if a.impl else shlex.split(a.impl_cmd)
    except (ValueError, subprocess.CalledProcessError, FileNotFoundError) as e:
        print(f"setup failed: {e}", file=sys.stderr)
        return 2
    label = a.impl or a.name or a.impl_cmd
    return _report(label, cmd, bool(a.impl_cmd), a.out)


def _report(label: str, cmd: List[str], custom: bool, out: Optional[str]) -> int:
    results, secs = run(cmd)
    failed = [r for r in results if r["result"] != "PASS"]
    report = {"suite": SUITE_NAME, "version": SUITE_VERSION,
              "suite_sha256": _sha256(manifest_path()),
              "implementation": label, "command": cmd if custom else label,
              "environment": f"{platform.system()} {platform.release()} {platform.machine()}, Python {platform.python_version()}",
              "date": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "cases": len(results), "passed": len(results) - len(failed), "failed": len(failed),
              "seconds": secs, "results": results}
    if out:
        Path(out).write_text(json.dumps(report, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    for r in failed:
        print(f"FAIL {r['id']}: {r['detail']}")
    if failed:
        print(f"{label}: does not pass {SUITE_NAME} suite version {SUITE_VERSION}: "
              f"{len(failed)} of {len(results)} cases fail")
        return 1
    print(f"{label}: passes {SUITE_NAME} suite version {SUITE_VERSION} "
          f"({len(results)} of {len(results)} cases, suite sha256 {report['suite_sha256'][:16]})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
