# Go port against Rust (and so Python), 7 Dec 2026

The Go port (`go/`) and the Rust port read the same case files and their
DecisionRecords were compared in full, `decision_id` included.

1. The 200,000 mutated golden cases of `reports/difftest-2026-12-07/` (seed
   20261207): **200,000 identical**. On these cases Rust and Python were
   already identical, so Go matches Python as well.
2. The 50,000 cases with 15 kinds of `context.supersedes` values described
   there: **50,000 identical**; 6,682 records carry `supersedes`.

No panics. Commands:

    go build -o goreplay ./go/cmd/replay
    goreplay <cases.json> > go.jsonl     # one {"i", "got"} line per case
    rust/target/release/examples/replay <cases.json> > rust.jsonl

Machine: Apple Silicon laptop, Go 1.27.4, Rust stable (release build).
