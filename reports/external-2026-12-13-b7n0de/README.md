# External reproduction, 13 December 2026: pilot and 1,980,000 cases (b7n0de)

The public pilot of 13 December 2026 and part of the extended differential run of
9 to 10 December 2026 (`reports/difftest-ext-2026-12-10`) were repeated outside the
Foundation by **Konrad Gruszka** (b7n0de, Essen, Germany), offline on his own
machine, with seeds he derived himself. He is not a member of the Foundation, its
Board or its partners. The run was not commissioned or paid by the Foundation.

Write-up and run data, published by him:
https://b7n0de.com/external-reproduction/gravit-verifier-2026-12-13/

The run data are not copied into this repository. They are identified here by hash.

| | |
|---|---|
| Archive | `gravit-verifier-reproduction-2026-12-13.tar.gz`, SHA-256 `e94da19bdfa281e16b6e3c7cbab272bf51cc736843b7e05d668f87ea7c46fc4b` |
| Code | eval pack `pilot-2026-12-13` (`1376073`); this repository at `01fa8c5` for the hybrid vectors and the differential test |
| Machine | AMD Ryzen 9 5900X, Ubuntu 22.04.5, Python 3.10.12, rustc 1.95.0; no network during the runs |
| Seeds | first eight bytes of SHA-256 of `b7n0de gravit 13.12.2026 #i`, i = 1 to 100 |

## Result, as published by him

- Pilot: `make eval` ends with `ALL REPRODUCED`; 60 of 60 golden vectors byte for byte, 36 of 36 unjustified claims refused; `git diff` of `results/` and `BENCHMARK.md` empty.
- Hybrid vectors H-001 to H-013: 13 of 13 in Python; the Rust test over all 13 passed.
- Part 1: his seeds mapped into 30001 to 40000 (98 distinct, two collisions): 980,000 cases, **98 of 98 seed reports identical to the published lines** except the two timings.
- Part 2: 100 seeds outside that range: 1,000,000 cases, `mismatches` 0 in every seed.

## What the Foundation checked on 14 December 2026

- The archive matches his `SHA256SUMS`; every file in it matches his `RUN_DATA_SHA256.txt`.
- `laufdaten/lauf/seeds_a.jsonl` against `reports/difftest-ext-2026-12-10/seeds.jsonl.gz` with the comparison script of `reports/external-2026-12-13`: 98 seeds compared, 98 equal, `RESULT: REPRODUCED`.
- `laufdaten/lauf/seeds_b.jsonl`: 100 lines, 1,000,000 cases, 0 mismatches.
- `make_eval.txt` ends with `ALL REPRODUCED`; `git_diff_nach_eval.txt` and `git_status_nach_eval.txt` are empty.

## Limits, in his words

- "External reproduction, not a security audit."
- "Their code on their vectors, not an independent implementation."
- The 1,980,000 cases are "not 1,980,000 independent confirmations": part 1 is agreement with our report, part 2 agreement between our two implementations.
