# Extended differential run of 9 to 10 Dec 2026: 100,000,000 cases

Python reference kernel against the Rust port, with `tools/difftest_ext.py`,
on the code of release 0.9.0 and later (`f820543`). Same method, class weights
and case size as the run of 9 to 10 Nov 2026 (`reports/difftest-ext-2026-11-10`),
on new seeds. Together with the runs of 6 to 7 Nov and 9 to 10 Nov, 300,000,000
generated cases have now been decided identically by the two kernels.

| | |
|---|---|
| Seeds | 30001 to 40000, 10,000 cases each, deterministic per seed and weights |
| Class weights | `types=30,shape=10,large=1,sig=25,base=25` (written to every `report.json`) |
| Code | this repository at `f820543` (after v0.9.0); `tools/difftest_ext.py` sha256 `f22e7a29...55b6` and `rust/examples/replay.rs` sha256 `ebab06e5...1a61`, both unchanged since the run of 10 Nov; new `tools/difftest_runner.py` (runs the seeds in parallel, one line per seed) |
| Machine A | Debian 12 server, 2 vCPU, two workers; Python 3.11.2, rustc 1.99.1; seeds 30001 to 32500 and 38285 to 40000 (4,216 seeds) |
| Machine B | Apple M1 laptop, 8 cores, six workers; macOS 27, Python 3.12.15, rustc 1.99.0; seeds 32501 to 38284 (5,784 seeds) |
| Time | 2026-12-09T17:10Z to 2026-12-10T07:51Z; no failed seed |
| CPU time | Python 186,842 s (1.868 ms per case), Rust 84,697 s (0.847 ms per case), process start per seed included |

## Result

100,000,000 of 100,000,000 DecisionRecords identical, `decision_id` included.
No Python exception, no Rust panic, no case where only one side rejected the
input, and no case where both did.

| Class | What it changes | Cases |
|---|---|---|
| types | a field gets another JSON type or an extreme value | 32,962,367 |
| sig | adversarial Ed25519 signature encodings on an otherwise valid Record | 27,477,753 |
| base | the mutations of `tools/difftest.py`, as a control | 27,476,477 |
| shape | a Record loses a field or gains an unknown one | 10,982,223 |
| large | 50 to 400 Records per request | 1,101,180 |

| Final state | Status | Cases |
|---|---|---|
| Probabilistic Assessment | DEGRADED | 45,955,216 |
| (none) | REJECTED | 28,872,078 |
| Verified Fact | SUCCESS | 8,296,392 |
| Probabilistic Assessment | SUCCESS | 7,287,155 |
| Speculative Claim | DEGRADED | 6,413,701 |
| Speculative Claim | SUCCESS | 1,240,548 |
| VALIDATED | DEGRADED | 994,000 |
| VALIDATED | SUCCESS | 940,910 |

All 8 outcome classes occur; the rarest has 940,910 cases.

## Check it yourself

`seeds.jsonl.gz` holds the `report.json` of every seed, one line each, sorted by
seed, plus `mismatches`, the number of entries in that seed's `mismatches.json`
(sha256 of the uncompressed file `f9ae95fb...92b5`, of the gzip file `21126473...09bf`).

```bash
python tools/difftest_summary.py reports/difftest-ext-2026-12-10/seeds.jsonl.gz   # totals above
(cd rust && cargo build --release --example replay)
python tools/difftest_ext.py . 10000 35555 /tmp/seed35555 types=30,shape=10,large=1,sig=25,base=25
python tools/difftest_runner.py . 39001 39010 2 /tmp/ten-seeds.jsonl              # ten seeds, same format
```

Any seed from 30001 to 40000 works; its counts, `by_class` and `weights` must
equal its line in `seeds.jsonl.gz`; the timings will differ. Seeds run on
machine A and machine B are listed above; both give the same counts for the
same seed, as the re-run of 14 Nov 2026 (`reports/rerun-2026-11-14`) showed for
the earlier run.

**Reproduce against `f820543`** (or `97fedf4`): run `git checkout f820543` first.
Seeds generated on 0.9.1 or later differ in `identical_by_state_status` because
of [GHSA-8m5r-qjj5-7697](https://github.com/gon-foundation/verifier/security/advisories/GHSA-8m5r-qjj5-7697):
Python and Rust still agree there, but the fix changes some decisions, so no
seed equals its published line. Suggested by Lars Kroehl (MolTrust), who
found on 15 Dec 2026 that seeds 36391 to 36490 match on `f820543` (100 of 100)
and none do on main at `21370f0`.

## What this shows and what it does not

With no difference in 10^8 cases, a difference rate above 3 × 10^-8 per case is
excluded at 95 % (rule of three), for this class mix and this code. Across the
three runs (3 × 10^8 cases) the bound is 10^-8 for the classes they share.

- Agreement shows that the two implementations behave alike, also on malformed
  and adversarial input. It does not show that the behaviour is what the drafts intend.
- More cases from the same generator add less than a new kind of case. The next
  steps planned are a run that compares all four implementations (Python, Rust,
  Go, TypeScript) and a part of a run repeated by someone outside the team.
- Both implementations compared here come from the same team. An implementation
  written by another party would be a stronger test.

## External reproduction

On 13 December 2026, 100 of these seeds were reproduced outside the Foundation, with identical results: `reports/external-2026-12-13`.
On the same day, a second outside checker reproduced 98 further seeds of this range offline, with identical results, and ran 1,000,000 further cases with 0 mismatches: `reports/external-2026-12-13-b7n0de`.
On 21 December 2026, a volunteer of the Foundation reproduced 100 further seeds of this range (33872 to 33971) on Windows 11 with WSL2, with identical results: `reports/external-2026-12-21-pvynych`.
