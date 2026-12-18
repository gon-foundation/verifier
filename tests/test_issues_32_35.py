"""Issues #32, #34, #35 (found by Silentpartnercoding, A-005): Python and Rust must agree."""

import json
from pathlib import Path

from gravit_verifier.kernel import SUPERSEDES_IGNORED, EpistemicState, EvidenceRecord, VerificationRequest, freshness_check
from gravit_verifier.registry import signing_message
from tests.test_revision import DOC, kernel


def test_supersedes_with_trailing_line_feed_is_ignored():  # issue #32
    v = DOC["vectors"][0]
    recs = [EvidenceRecord(**e) for e in v["evidence"]]
    d = kernel("registry").verify(VerificationRequest(
        v["name"], EpistemicState(v["claimed_state"]), recs, {"supersedes": "0123456789abcdef\n"})).to_dict()
    assert "supersedes" not in d and d["reason"].endswith(SUPERSEDES_IGNORED)


def test_freshness_bound_from_2_pow_63_is_accepted():  # issue #34
    e = EvidenceRecord(record_id="r1", theta=0.9, result=True, verifier_id="v1",
                       timestamp="2026-12-01T00:00:00Z", provenance="p", integrity_hash="h")
    for m in (2**63 - 1, 2**63, 2**64 - 1):
        ctx = {"evaluation_time": "2026-12-01T00:00:00Z", "freshness_max_age_seconds": m}
        assert freshness_check([e], ctx)["ok"], m


def test_negative_zero_theta_signs_as_zero():  # issue #35
    base = {"record_id": "r1", "timestamp": "2026-12-01T00:00:00Z", "provenance": "p",
            "integrity_hash": "h", "result": True, "verifier_id": "v1"}
    msgs = {signing_message("a", EvidenceRecord(theta=t, **base)) for t in (0, 0.0, -0.0)}
    assert len(msgs) == 1 and b"\n0.000000\n" in next(iter(msgs))
