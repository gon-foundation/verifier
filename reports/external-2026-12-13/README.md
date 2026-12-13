# External reproduction, 13 December 2026: 1,000,000 cases

Part of the extended differential run of 9 to 10 December 2026
(`reports/difftest-ext-2026-12-10`) was repeated outside the Foundation by
**Vladislav Lenskii** (Yumi Finance), on his own machine, with seeds he chose
himself. He is not a member of the Foundation, its Board or its partners, and is
named here with his written consent.

| | |
|---|---|
| Seeds | 34532 to 34631 (start chosen at random by the participant): 100 seeds of 10,000 cases |
| Class weights | `types=30,shape=10,large=1,sig=25,base=25`, as in the original run |
| Code | this repository at `efec2e9`, unchanged |
| Machine | Apple M2 Pro, 10 cores, six workers; macOS 15.6, Python 3.13.5, rustc 1.89.0-nightly (original: Debian 12 server and Apple M1 laptop, Python 3.11.2 and 3.12.15, rustc 1.99) |
| CPU time | Python 1,162 s, Rust 489 s |

## Result

**100 of 100 seed reports are identical to the published lines** in every field
except the two timings (`python_seconds`, `rust_seconds`). 1,000,000 cases, all
decided identically by the Python reference and the Rust port; `mismatches` is 0
in every seed. The comparison script is the participant's own
(`compare_seeds.py`); the Foundation re-ran it on the file he sent and got the
same result.

## Files

- `my-seeds.jsonl`: the participant's 100 lines, as received
  (SHA-256 `a8971513639d621ad048cfb42e77939d230dc71f5c73fc41748d82b63d0d4eef`).
- `compare_seeds.py`: the participant's comparison script, as received.

## Check it yourself

```bash
python reports/external-2026-12-13/compare_seeds.py \
  reports/difftest-ext-2026-12-10/seeds.jsonl.gz reports/external-2026-12-13/my-seeds.jsonl
# 100 seeds compared, 100 equal to the published lines
# RESULT: REPRODUCED
```

## Limits

- One participant, one machine, 1 % of the seeds of the run of 9 to 10 December.
- It shows that these published results do not depend on our machines or
  toolchains. It is not a security audit.
