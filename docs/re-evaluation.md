# Re-evaluation over time (`supersedes`)

A decision is true of its inputs at the time it was made. Inputs change: a
verifier key is revoked, evidence ages past its Freshness Bound, a new signed
registry is published. GEVP does not rewrite the earlier decision. A new
decision is made, and it names the one it replaces (GEVP-14, CANON-NSD-007).

## How

Put the earlier `decision_id` in the request context:

```json
{"context": {"supersedes": "56f21fb8b1561835"}}
```

The DecisionRecord then carries `"supersedes": "56f21fb8b1561835"`, and its own
`decision_id` covers that field. Rules:

- The value must be a `decision_id`: 16 lowercase hex characters. Anything else
  is not recorded; the reason ends with
  `supersedes ignored: not a decision_id (16 lowercase hex)`. The decision itself
  is unaffected.
- Without the key nothing changes: the record has no `supersedes` member and its
  `decision_id` is the same as before this feature. All 60 golden vectors are
  byte-identical.
- The kernel is stateless and cannot check that the earlier decision exists or
  concerns the same `artifact_id`. The caller MUST name only an earlier decision
  on the same artifact; anyone reading a chain checks this by looking up the
  earlier record.
- When to re-evaluate is the deployment's choice (a scheduler, a revocation
  notice, a new registry). This repository does not include one.

## Vectors

`tests/golden/revision_vectors.json`, written by
`python tools/make_revision_vectors.py`, replayed by `tests/test_revision.py` and
`rust/tests/revision.rs`. Each vector is a pair on one artifact: `before` and
`after`, the second naming the first.

| Id | What changed | Before | After |
|---|---|---|---|
| R-001 | key v2 revoked (`registry_revised.json`) | Verified Fact, SUCCESS | Probabilistic Assessment, DEGRADED |
| R-002 | evidence one second past its Freshness Bound | Verified Fact, SUCCESS | Probabilistic Assessment, DEGRADED |
| R-003 | a signed registry becomes available | Probabilistic Assessment, DEGRADED | Verified Fact, SUCCESS |
| R-004 | `supersedes` is malformed | Verified Fact, SUCCESS | Verified Fact, SUCCESS, not recorded, reason says so |

All keys are TEST keys.
