# Differential run of mandate events, 19 Dec 2026: 10,000,000 cases

Mandate state (CANON-MND-013) and evidence profiles, decided by all four
implementations: Python (reference), Rust, Go and TypeScript, with
`tools/difftest_mandate.py`. Each case starts from one of the 25 hand-written
vectors M-001 to M-017 and P-001 to P-008 and gets 1 to 4 random mutations
(see the docstring of the tool).

| | |
|---|---|
| Seeds | 100001 to 101000, 10,000 cases each, deterministic per seed |
| Code | this repository at `cc5e496` (merge of #68, draft-gravit-gevp-17), with the replay fixes of this PR |
| Tools | `tools/difftest_mandate.py` sha256 `5e759c61...0f1a`, `tools/difftest_mandate_runner.py` sha256 `9737fde6...1b77` |
| Machine | Apple M1 laptop, 8 cores, six workers; macOS 27, Python 3.12.15, rustc 1.99.0, Go 1.27.4, Node 26.11.1 |
| Time | 2026-12-19T16:34Z to 2026-12-19T20:48Z; no failed seed |
| CPU time | Python 27,344 s, TypeScript 13,405 s, Go 10,696 s, Rust 7,164 s, process start per seed included |

## Result

10,000,000 of 10,000,000 cases agree. In 9,904,076 cases the four Decision
Records are equal as JSON values, `decision_id` included. In 95,924 cases all
four reject the input; all of them carry a `claimed_state` that is not a state
name (`claim` mutation). No case where only some implementations rejected.

| Mutation | Cases (a case can have several) |
|---|---|
| events | 5,564,828 |
| profile | 3,229,673 |
| tamper | 3,229,670 |
| mandate | 2,262,976 |
| order | 2,260,678 |
| liveness | 1,846,529 |
| context | 1,412,404 |
| claim | 960,802 |
| registry (no registry) | 489,285 |

| Status | mandate_state | Cases |
|---|---|---|
| REJECTED | unknown | 3,751,819 |
| SUCCESS | active | 2,464,900 |
| REJECTED | active | 1,683,052 |
| REJECTED | suspended | 873,077 |
| REJECTED | no mandate | 445,419 |
| REJECTED | revoked | 358,851 |
| SUCCESS | no mandate | 170,268 |
| DEGRADED | active | 129,545 |
| DEGRADED | no mandate | 27,145 |

The finer split by `profile_met` (true, false, no profile) gives 19 outcome
classes; the rarest has 76 cases. All are in `seeds.jsonl.gz`.

## Fixes found by the run (harness, not kernel)

Early trial seeds showed disagreements that came from the test harness, not
from the four kernels. They are fixed in this PR before the run:

- `go/cmd/replay/main.go`: an unknown `claimed_state` was silently accepted; it now panics like the other implementations reject.
- `ts/tools/replay.ts`: the same; it now throws.
- `tools/difftest_mandate.py`: the Python side treats `""` as a given (invalid) state, not as absent; the generator draws invalid state names only on purpose (`BAD_STATES`).

## Later code

The run is reproducible exactly on `cc5e496`. Since #71 (resumption after a
reported compromise) an unsigned `reason` that the `tamper` mutation adds is
bound into the signature, so about 0.1% of outcomes differ on later code by
design; the four implementations still agree there. A run over the new fields
(`reason`, `valid_from`) follows separately.

## Check it yourself

`seeds.jsonl.gz` holds the `report.json` of every seed, one line each, sorted by
seed (sha256 of the uncompressed file `7af967c2...00f9`, of the gzip file
`d99c3c10...1954`). Each line has `cases_sha256`, the hash of that seed's cases.

```bash
git checkout cc5e496
git checkout origin/main -- tools/difftest_mandate.py tools/difftest_mandate_runner.py tools/difftest_compare.py go/cmd/replay rust/examples/replay.rs ts/tools/replay.ts reports/difftest-mandate-2026-12-19
python tools/difftest_mandate_runner.py . 100001 100010 2 /tmp/ten-seeds.jsonl   # builds the replays, ten seeds
python tools/difftest_compare.py reports/difftest-mandate-2026-12-19/seeds.jsonl.gz /tmp/ten-seeds.jsonl
```

The second line takes the tools and this report from main, whose base mode
draws exactly the cases of this run (checked from a fresh clone on 20 Dec
2026, seeds 100501 to 100504); the kernels stay those of `cc5e496`.
`tools/difftest_compare.py` ignores timings and the later member `mode`.

Counts, `outcomes` and `cases_sha256` of any seed must equal its line in
`seeds.jsonl.gz`; the timings will differ.
