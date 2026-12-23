"""The RP:CB pilot is reproducible, and its second edition (issue #33) differs
from the first only in decision_id."""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIRST = ROOT / "reports" / "bio-pilot-rpcb-2026-12-22"
CURRENT = ROOT / "reports" / "bio-pilot-rpcb-2026-12-23"


def lines(folder):
    return [json.loads(x) for x in (folder / "decisions.jsonl").read_text(encoding="utf-8").splitlines()]


def test_pilot_reproduces(tmp_path):
    subprocess.run([sys.executable, str(ROOT / "tools" / "bio_pilot_rpcb.py"),
                    str(FIRST / "data" / "effect-level.csv"), str(tmp_path)], check=True, capture_output=True)
    for name in ("decisions.jsonl", "summary.json"):
        assert (tmp_path / name).read_bytes() == (CURRENT / name).read_bytes()
    s = json.loads((tmp_path / "summary.json").read_text())
    assert s["effects"] == 136 and s["outcomes"]["Verified Fact"] == 36


def test_second_edition_changes_only_decision_ids():
    first, current = lines(FIRST), lines(CURRENT)
    assert len(first) == len(current) == 136
    changed = 0
    for a, b in zip(first, current):
        assert {k: v for k, v in a.items() if k != "decision_id"} == {k: v for k, v in b.items() if k != "decision_id"}
        changed += a["decision_id"] != b["decision_id"]
    assert changed == 93
