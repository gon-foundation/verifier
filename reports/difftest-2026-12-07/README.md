# Differential test before release 0.9.0 (7 Dec 2026)

Python reference against the Rust port, on the code of the v0.9.0 release.

1. `python tools/difftest.py . 200000 20261207 <out>`: 200,000 mutated golden
   cases, **200,000 identical** DecisionRecords, `decision_id` included
   (`report.json`).
2. `supersedes` (new in 0.9.0): the first 50,000 of those cases, each with
   `context.supersedes` set to one of 15 values: a valid decision_id (fixed or
   random), and malformed ones (upper case, 15 or 17 characters, empty, null, a
   number, a boolean, a list, an object, full-width digits, a non-hex letter, a
   non-ASCII letter, a trailing newline). **50,000 identical**; 6,682 records
   carried `supersedes`, the rest stated in the reason that it was ignored.

Machine: Apple Silicon laptop, Python 3.12, Rust stable, release build.
