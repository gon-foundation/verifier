# Differential run over the compromise fields, 19 Dec 2026: 1,000,000 cases

Resumption after a reported compromise (docs/compromise-resumption.md, #71):
the new event field `reason` and the registry field `valid_from`, decided by
all four implementations, Python (reference), Rust, Go and TypeScript, with
`tools/difftest_mandate.py` in mode `compromise`. Cases start from all 34
mandate vectors, C-001 to C-009 included, use the test registry
`tests/golden/registry_valid_from.json`, sign events also with keys registered
after, at or before the suspension, without or with an invalid `valid_from`, and
give half of the events a `reason` (mostly "compromise", also other values,
near misses such as "Compromise" and "compromise ", empty, a number, null).

| | |
|---|---|
| Seeds | 200001 to 200100, 10,000 cases each, deterministic per seed |
| Code | kernels of `50948f7` (merge of #72, draft-gravit-gevp-18), identical to main after #74; generator and replays of this PR |
| Tools | `tools/difftest_mandate.py` sha256 `05957f37...6255`, `tools/difftest_mandate_runner.py` sha256 `3ba86246...7626` |
| Machine | Apple M1 laptop, 8 cores, six workers; macOS 27, Python 3.12.15, rustc 1.99.0, Go 1.27.4, Node 26.11.1 |
| Time | 2026-12-19T20:53Z to 2026-12-19T21:31Z; no failed seed |
| CPU time | Python 3,979 s, TypeScript 2,328 s, Go 1,675 s, Rust 994 s |

## Result

1,000,000 of 1,000,000 cases agree. In 990,419 cases the four Decision Records
are equal as JSON values, `decision_id` included. In 9,581 cases all four reject
the input; all of them carry a `claimed_state` that is not a state name
(`claim` mutation). No case where only some implementations rejected.

In 30,873 of the identical cases the compromise rule excluded a resumption
("resumption after compromise needs a key registered after the suspension"),
so the rule itself was exercised, not only the code around it. 264,914 cases
started from C-001 to C-009.

| Status | mandate_state | Cases |
|---|---|---|
| REJECTED | unknown | 340,526 |
| SUCCESS | active | 270,112 |
| REJECTED | active | 155,793 |
| REJECTED | suspended | 120,403 |
| REJECTED | no mandate | 34,560 |
| REJECTED | revoked | 33,635 |
| SUCCESS | no mandate | 18,962 |
| DEGRADED | active | 13,906 |
| DEGRADED | no mandate | 2,522 |

## What this PR changes

- `tools/difftest_mandate.py` and its runner: optional mode `compromise`. Without it the cases are exactly those of reports/difftest-mandate-2026-12-19.
- Rust, Go and TypeScript replays: optional second argument, the registry file stem (default `registry`).

## Check it yourself

`seeds.jsonl.gz` holds the `report.json` of every seed, sorted by seed
(sha256 of the uncompressed file `5effacf4...6b58`, of the gzip file `d97fad40...f7d2253f`).

```bash
python tools/difftest_mandate_runner.py . 200001 200010 2 /tmp/ten-seeds.jsonl compromise
python tools/difftest_compare.py reports/difftest-compromise-2026-12-19/seeds.jsonl.gz /tmp/ten-seeds.jsonl
```

Counts, `outcomes` and `cases_sha256` of any seed must equal its line in
`seeds.jsonl.gz`; the timings will differ.
