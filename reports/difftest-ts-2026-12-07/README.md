# TypeScript port against Rust (and so Python), 7 Dec 2026

The TypeScript port (`ts/`) and the Rust port read the same case files and their
DecisionRecords were compared in full, `decision_id` included.

1. The 200,000 mutated golden cases of `reports/difftest-2026-12-07/` (seed
   20261207): **200,000 identical**. Rust and Python were already identical on
   these cases, so TypeScript matches Python as well.
2. The 50,000 cases with 15 kinds of `context.supersedes` values: **50,000
   identical**.

No exceptions. Commands:

    node ts/tools/replay.ts <cases.json> > ts.jsonl     # one {"i", "got"} line per case
    rust/target/release/examples/replay <cases.json> > rust.jsonl

Machine: Apple Silicon laptop, Node.js 26.11.1, Rust stable (release build).
