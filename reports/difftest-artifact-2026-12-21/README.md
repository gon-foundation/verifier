# Differential run: Artifact Statement (GEVP-21), 21 December 2026

1,000,000 generated cases (seeds 1 to 100, 10,000 each) of `tools/difftest_artifact.py`, decided by
Python, Rust, Go and TypeScript at commit 1328730. **All 1,000,000 identical**: Decision Record,
decision_id included, and evaluation result. 0 mismatches, 0 cases rejected by all four.

Repeat one seed:

    python tools/difftest_artifact_runner.py . 7 7 1 /tmp/s.jsonl
    python tools/difftest_compare.py reports/difftest-artifact-2026-12-21/seeds.jsonl.gz /tmp/s.jsonl

Outcomes (status | artifact_admissibility reason):

| Outcome | Cases |
|---|---|
| SUCCESS, admissible statement | 46,736 |
| DEGRADED, admissible statement | 12,495 |
| REJECTED, malformed | 486,814 |
| REJECTED, no_registry | 147,850 |
| REJECTED, integrity | 63,190 |
| REJECTED, stale | 43,082 |
| REJECTED, artifact_mismatch | 33,867 |
| REJECTED, unknown_key | 29,573 |
| REJECTED, revoked_key | 23,519 |
| REJECTED, bad_signature | 19,947 |
| REJECTED, schema_not_accepted | 19,905 |
| no statement (SUCCESS / DEGRADED / REJECTED) | 31,440 / 12,487 / 29,095 |

All four implementations come from the same team: agreement shows that they behave alike, not
that the behaviour is what the draft intends. The vectors AS-001 to AS-020 state the intended
outcomes; external review is invited.
