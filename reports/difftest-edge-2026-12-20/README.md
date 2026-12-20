# Differential run over the compromise edge cases, 20 Dec 2026: 2,000,000 cases

The fix of CANON-MND-013 for key revocation and the Trust Root withdrawal
(docs/compromise-edge-cases.md, #77; specified in draft-gravit-gevp-20, #78),
decided by all four implementations, Python (reference), Rust, Go and
TypeScript, with `tools/difftest_mandate.py` in two new modes:

- `edge`: cases start from all 46 mandate vectors, D-001 to D-012 included,
  with the test registry `tests/golden/registry_edge.json`, which lists one
  forged event in `withdrawn_mandate_events`;
- `edge-revoked`: the same, with `tests/golden/registry_edge_revoked.json`,
  in which the key v5 is revoked, so suspensions and revocations it signed must
  keep counting and its other events must be excluded.

Both modes also sign events with the keys v5m and v5q (registered at 12:35 and
12:52) and apply all mutations of the earlier runs.

| | |
|---|---|
| Seeds | `edge` 300001 to 300100, `edge-revoked` 300101 to 300200, 10,000 cases each, deterministic per seed |
| Code | kernels of `a2e3f0a` (merge of #78, draft-gravit-gevp-20); generator of this PR, commit `8482d45` |
| Tools | `tools/difftest_mandate.py` sha256 `01e79430...73b26e`, `tools/difftest_mandate_runner.py` sha256 `5d1e57c7...016269` |
| Machine | Apple M1 laptop, 8 cores, seven workers; macOS 27.0.1, Python 3.9.6, rustc 1.99.0, Go 1.27.4, Node 26.11.1 |
| Time | 2026-12-20, from about 18:10Z to 21:20Z; no failed seed (`run.log`) |
| CPU time | Python 15,104 s, TypeScript 3,690 s, Go 3,331 s, Rust 2,147 s |

## Result

2,000,000 of 2,000,000 cases agree. No case where only some implementations
rejected.

| Mode | Identical Decision Records | All four reject | Mismatches |
|---|---|---|---|
| `edge` | 990,229 | 9,771 | 0 |
| `edge-revoked` | 990,300 | 9,700 | 0 |

"Identical" means the four Decision Records are equal as JSON values,
`decision_id` included. Every case that all four reject carries a
`claimed_state` that is not a state name (`claim` mutation).

The new rules were exercised, not only the code around them:

| Mode | Cases from D-001 to D-012 | Withdrawal applied | Compromise rule applied |
|---|---|---|---|
| `edge` | 261,124 | 12,254 | 38,841 |
| `edge-revoked` | 261,432 | 0 (registry lists no withdrawal) | 39,998 |

| Status | mandate_state | `edge` | `edge-revoked` |
|---|---|---|---|
| REJECTED | unknown | 323,600 | 330,602 |
| SUCCESS | active | 280,877 | 260,350 |
| REJECTED | active | 145,825 | 131,194 |
| REJECTED | suspended | 136,250 | 165,827 |
| REJECTED | revoked | 38,815 | 38,395 |
| REJECTED | no mandate | 27,681 | 27,865 |
| SUCCESS | no mandate | 19,801 | 20,259 |
| DEGRADED | active | 14,661 | 13,245 |
| DEGRADED | no mandate | 2,719 | 2,563 |

With v5 revoked, more cases end suspended (165,827 against 136,250) and fewer
active: the revoked key's suspensions still count, while its resumptions do
not.

## What this PR changes

- `tools/difftest_mandate.py` and its runner: optional modes `edge` and
  `edge-revoked`. The modes "" and `compromise` exclude the D vectors, so their
  cases are exactly those of reports/difftest-mandate-2026-12-19 and
  reports/difftest-compromise-2026-12-19 (checked on their first seeds).
- This report.

## Check it yourself

`edge-seeds.jsonl.gz` and `edge-revoked-seeds.jsonl.gz` hold the `report.json`
of every seed, sorted by seed.

sha256 of the uncompressed files:

- `edge-seeds.jsonl`: `2857b3e23dba136b94eafbb69984867619a17225f0febe6c5fad4979086f4650`
- `edge-revoked-seeds.jsonl`: `dcf231ca96e255d5dbc057c26804b88c1b6edd0c84bf73b8106429ec8da50993`

sha256 of the gzip files:

- `edge-seeds.jsonl.gz`: `3818f90f43baab7357da431cbfa153233afa3c993d217cda7f39b7fb64ff64b2`
- `edge-revoked-seeds.jsonl.gz`: `7557d980d9ec9687d07a8ef4028e1861519765728cb6c562dd2af741d35febf7`

```bash
python tools/difftest_mandate_runner.py . 300001 300010 2 /tmp/edge-ten.jsonl edge
python tools/difftest_compare.py reports/difftest-edge-2026-12-20/edge-seeds.jsonl.gz /tmp/edge-ten.jsonl
python tools/difftest_mandate_runner.py . 300101 300110 2 /tmp/edge-revoked-ten.jsonl edge-revoked
python tools/difftest_compare.py reports/difftest-edge-2026-12-20/edge-revoked-seeds.jsonl.gz /tmp/edge-revoked-ten.jsonl
```

Counts, `outcomes` and `cases_sha256` of any seed must equal its line in the
seeds file; the timings will differ.

Full run, as on 20 December:

```bash
python3 tools/difftest_mandate_runner.py . 300001 300100 7 edge.jsonl edge
python3 tools/difftest_mandate_runner.py . 300101 300200 7 edge-revoked.jsonl edge-revoked
```
