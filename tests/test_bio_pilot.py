"""The RP:CB pilot (reports/bio-pilot-rpcb-2026-12-22) is reproducible."""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
R = ROOT / "reports" / "bio-pilot-rpcb-2026-12-22"


def test_pilot_reproduces(tmp_path):
    subprocess.run([sys.executable, str(ROOT / "tools" / "bio_pilot_rpcb.py"), str(R / "data" / "effect-level.csv"),
                    str(tmp_path)], check=True, capture_output=True)
    assert (tmp_path / "decisions.jsonl").read_bytes() == (R / "decisions.jsonl").read_bytes()
    s = json.loads((tmp_path / "summary.json").read_text())
    assert s["effects"] == 136 and s["outcomes"]["Verified Fact"] == 36
