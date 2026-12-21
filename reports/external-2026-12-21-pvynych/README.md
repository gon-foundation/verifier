# Reproduction by a Foundation volunteer, 21 December 2026: 1,000,000 cases (pvynych)

Part of the extended differential run of 9 to 10 December 2026
(`reports/difftest-ext-2026-12-10`) was repeated by **Mr. Pavel** (GitHub
[pvynych](https://github.com/pvynych)), on his own machine, with seeds he chose
himself. He volunteers for the Foundation in AI management. He is not a member of
its Board, did not write the verifier code and was not paid for the run. He is
named here with his consent.

*Corrected on 22 December 2026:* the first version of this report said that he is
not a member of the Foundation and called the run an outside reproduction. He is a
volunteer of the Foundation; the result itself is unchanged.

| | |
|---|---|
| Seeds | 33872 to 33971: 100 seeds of 10,000 cases (no overlap with `reports/external-2026-12-13`, seeds 34532 to 34631) |
| Class weights | `types=30,shape=10,large=1,sig=25,base=25`, as in the original run |
| Code | this repository at `efec2e9`, unchanged |
| Machine | Intel Core i5-12600KF; Docker on Windows 11 (WSL2), Debian 12; Python 3.11.2, rustc 1.100.1 |
| CPU time | Python 3,827 s, Rust 1,123 s (sum over the 100 seeds) |

## Result

**100 of 100 seed reports are identical to the published lines** in every field
except the two timings (`python_seconds`, `rust_seconds`). 1,000,000 cases, all
decided identically by the Python reference and the Rust port; `mismatches` is 0
in every seed. He reported `RESULT: REPRODUCED`; the Foundation re-ran the
comparison script of `reports/external-2026-12-13` on the file he sent on
21 December 2026 and got the same result.

## Files

- `my-seeds.jsonl`: the participant's 100 lines, as received
  (SHA-256 `12d329e745e62bd55b253bf6261bade9e96fbf8dd71d6de8578705a2e309b072`).

## Check it yourself

```bash
python reports/external-2026-12-13/compare_seeds.py \
  reports/difftest-ext-2026-12-10/seeds.jsonl.gz reports/external-2026-12-21-pvynych/my-seeds.jsonl
# 100 seeds compared, 100 equal to the published lines
# RESULT: REPRODUCED
```

## Limits

- In his words (translated from Russian), this is "not a security audit, but simply a cross-check against your results".
- One participant, one machine, 1 % of the seeds of the run of 9 to 10 December.
- He volunteers for the Foundation, so this is not an independent check in the sense of Agora; it adds a platform (Windows 11 with WSL2), not independence.
- It shows that these published results do not depend on our machines, operating
  systems or toolchains; it is agreement between our two implementations on our
  vectors, not an independent implementation.
