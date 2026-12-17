# Differential run toward 10^9 cases, milestone of 17 Dec 2026: 500,000,000 cases in total

Python reference kernel against the Rust port, with `tools/difftest_ext.py`,
on release 0.9.1 (`21370f0`), the first run on code that includes the fix for
[GHSA-8m5r-qjj5-7697](https://github.com/gon-foundation/verifier/security/advisories/GHSA-8m5r-qjj5-7697).
Same method, class weights and case size as the run of 9 to 10 Dec 2026
(`reports/difftest-ext-2026-12-10`), on new seeds. This report covers the
seeds finished by 17 Dec 2026, 11:08 UTC: 208,820,000 cases. Together with the
300,000,000 cases of the runs of 6 to 7 Nov, 9 to 10 Nov and 9 to 10 Dec 2026,
508,820,000 generated cases have now been decided identically by the two kernels.
The run continues on seeds 40001 to 140000 (10^9 cases); a final report will follow.

| | |
|---|---|
| Seeds in this report | 40001 to 51162 and 62501 to 72220 (20,882 seeds), 10,000 cases each, deterministic per seed and weights |
| Class weights | `types=30,shape=10,large=1,sig=25,base=25` (written to every `report.json`) |
| Code | this repository at `21370f0` (release 0.9.1); `tools/difftest_ext.py` sha256 `b3a4166a...a6d6` (changed by the fix of GHSA-8m5r-qjj5-7697, commit `4b5a581`), `rust/examples/replay.rs` sha256 `ebab06e5...1a61` and `tools/difftest_runner.py` sha256 `3d36bb1b...c749`, both unchanged since the run of 10 Dec; the same files on both machines |
| Machine A | Debian 12 server, 2 vCPU, two workers; Python 3.11.2, rustc 1.99.1; seeds 40001 to 51162 (11,162 seeds) |
| Machine B | Apple M1 laptop, 8 cores, six workers; macOS 27, Python 3.12.15, rustc 1.99.0; seeds 62501 to 72220 (9,720 seeds) |
| Time | 2026-12-15T20:25Z to 2026-12-17T11:08Z; machine B paused twice while its battery charged; no failed seed |
| CPU time | Python 525,106 s (2.515 ms per case), Rust 278,153 s (1.332 ms per case), process start per seed included |

## Result

208,820,000 of 208,820,000 DecisionRecords identical, `decision_id` included.
No Python exception, no Rust panic, no case where only one side rejected the
input, and no case where both did.

| Class | What it changes | Cases |
|---|---|---|
| types | a field gets another JSON type or an extreme value | 68,851,346 |
| base | the mutations of `tools/difftest.py`, as a control | 57,375,576 |
| sig | adversarial Ed25519 signature encodings on an otherwise valid Record | 57,355,965 |
| shape | a Record loses a field or gains an unknown one | 22,941,794 |
| large | 50 to 400 Records per request | 2,295,319 |

| Final state | Status | Cases |
|---|---|---|
| Probabilistic Assessment | DEGRADED | 96,862,364 |
| (none) | REJECTED | 58,743,964 |
| Verified Fact | SUCCESS | 18,119,447 |
| Probabilistic Assessment | SUCCESS | 15,175,527 |
| Speculative Claim | DEGRADED | 13,285,589 |
| Speculative Claim | SUCCESS | 2,590,500 |
| VALIDATED | DEGRADED | 2,072,960 |
| VALIDATED | SUCCESS | 1,969,649 |

All 8 outcome classes occur; the rarest has 1,969,649 cases.

## Check it yourself

`seeds.jsonl.gz` holds the `report.json` of every seed, one line each, sorted by
seed, plus `mismatches`, the number of entries in that seed's `mismatches.json`
(sha256 of the uncompressed file `8dbb704a...3b2c`, of the gzip file `394a9d12...5b00`).

```bash
git checkout 21370f0
python tools/difftest_summary.py reports/difftest-1b-500m-2026-12-17/seeds.jsonl.gz   # totals above
(cd rust && cargo build --release --example replay)
python tools/difftest_ext.py . 10000 45555 /tmp/seed45555 types=30,shape=10,large=1,sig=25,base=25
python tools/difftest_runner.py . 70001 70010 2 /tmp/ten-seeds.jsonl              # ten seeds, same format
```

Any seed listed above works; its counts, `by_class` and `weights` must equal
its line in `seeds.jsonl.gz`; the timings will differ. The summary prints the
first and last seed only; the seeds between 51163 and 62500 are still running
and are not part of this report.

## What this shows and what it does not

With no difference in 2.088 × 10^8 cases, a difference rate above 1.5 × 10^-8
per case is excluded at 95 % (rule of three), for this class mix and this code.
Across all four runs (5.088 × 10^8 cases) the bound is 6 × 10^-9 for the classes
they share; the earlier runs were on code before the fix of GHSA-8m5r-qjj5-7697.

- Agreement shows that the two implementations behave alike, also on malformed
  and adversarial input. It does not show that the behaviour is what the drafts intend.
- More cases from the same generator add less than a new kind of case.
- Both implementations compared here come from the same team. An implementation
  written by another party would be a stronger test.
