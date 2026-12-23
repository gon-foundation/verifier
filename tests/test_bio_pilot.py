"""The RP:CB pilot is reproducible; what differs between its editions is fixed here."""
import collections
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIRST = ROOT / "reports" / "bio-pilot-rpcb-2026-12-22"
SECOND = ROOT / "reports" / "bio-pilot-rpcb-2026-12-23"  # issue #33
CURRENT = ROOT / "reports" / "bio-pilot-rpcb-2026-12-23-ed3"  # GEVP-23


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
    first, second = lines(FIRST), lines(SECOND)
    assert len(first) == len(second) == 136
    changed = 0
    for a, b in zip(first, second):
        assert {k: v for k, v in a.items() if k != "decision_id"} == {k: v for k, v in b.items() if k != "decision_id"}
        changed += a["decision_id"] != b["decision_id"]
    assert changed == 93


def test_third_edition_rejects_what_two_sources_do_not_support():
    second, third = lines(SECOND), lines(CURRENT)
    assert len(third) == 136
    moves = collections.Counter()
    for a, b in zip(second, third):
        assert (a["effect"], a["outcome"]) == (b["effect"], b["outcome"])
        moves[(a["status"], b["status"])] += 1
        if a["status"] == b["status"]:
            assert a == b
        else:
            assert b["profile_unmet"] == ["fewer independent sources than profile"]
    assert moves == {("SUCCESS", "SUCCESS"): 36, ("DEGRADED", "REJECTED"): 96, ("DEGRADED", "DEGRADED"): 4}
