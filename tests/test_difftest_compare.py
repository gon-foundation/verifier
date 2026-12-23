"""tools/difftest_compare.py must fail (exit code 1) when a seed does not reproduce."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

TOOL = Path(__file__).resolve().parent.parent / "tools" / "difftest_compare.py"
LINE = {"seed": 1, "mismatches": 0, "outcomes": {"a": 2}, "seconds": 1.0}


@pytest.mark.parametrize("mine, code", [
    ([{**LINE, "seconds": 9.9}], 0),
    ([{**LINE, "outcomes": {"a": 3}}], 1),
    ([{**LINE, "seed": 2}], 1),
    ([{**LINE, "mismatches": 1}], 1),
    ([], 1),
], ids=["equal", "other_outcome", "unpublished_seed", "mismatch", "no_seed"])
def test_exit_code(tmp_path, mine, code):
    published, own = tmp_path / "published.jsonl", tmp_path / "own.jsonl"
    published.write_text(json.dumps(LINE) + "\n", encoding="utf-8")
    own.write_text("".join(json.dumps(m) + "\n" for m in mine), encoding="utf-8")
    p = subprocess.run([sys.executable, str(TOOL), str(published), str(own)], capture_output=True, text=True)
    assert p.returncode == code, p.stdout


LINE2 = {**LINE, "seed": 2}


@pytest.mark.parametrize("mine, extra, code", [
    ([LINE, LINE], [], 1),
    ([LINE, LINE2], ["--seeds", "1", "2"], 0),
    ([LINE], ["--seeds", "1", "2"], 1),
    ([LINE, LINE2], ["--seeds", "1", "1"], 1),
    ([LINE, LINE2], ["--planned", "PLAN"], 0),
    ([LINE], ["--planned", "PLAN"], 1),
], ids=["repeated", "range_complete", "range_missing", "range_unplanned", "file_complete", "file_missing"])
def test_planned_seeds(tmp_path, mine, extra, code):
    published, own, plan = tmp_path / "published.jsonl", tmp_path / "own.jsonl", tmp_path / "plan.txt"
    published.write_text(json.dumps(LINE) + "\n" + json.dumps(LINE2) + "\n", encoding="utf-8")
    own.write_text("".join(json.dumps(m) + "\n" for m in mine), encoding="utf-8")
    plan.write_text("1\n" + json.dumps({"seed": 2}) + "\n", encoding="utf-8")
    extra = [str(plan) if a == "PLAN" else a for a in extra]
    p = subprocess.run([sys.executable, str(TOOL), str(published), str(own), *extra], capture_output=True, text=True)
    assert p.returncode == code, p.stdout
