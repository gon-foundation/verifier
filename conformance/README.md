# gevp-conformance

A test suite for implementations of the decision rules of
[draft-gravit-gevp-20](https://datatracker.ietf.org/doc/draft-gravit-gevp/20/).
Any implementation, in any language, can run it. The result is one line, for example:

```
my-verifier: passes gevp-conformance suite version 0.2 (119 of 119 cases, suite sha256 776b51525e8123ca)
```

## What the suite is

Version 0.2 has 119 cases:

- 65 core vectors (`tests/golden/vectors.json`);
- 46 mandate vectors (`tests/golden/mandate_vectors.json`, M-, P-, C- and D- vectors);
- 4 revision vectors with two decisions each (`tests/golden/revision_vectors.json`).

A case passes only if the Decision Record equals the expected record as a JSON value,
`decision_id` included, and the evaluation result equals the expected one
([`evaluation-0.2.json`](evaluation-0.2.json)): `evaluated` or `not_evaluable` with its reasons
(GEVP Section "Result Vocabulary"; `not_evaluable` when a rule needed for the claimed state could
not be checked).

Version 0.2 (21 Dec 2026) has the same 119 cases as 0.1 and adds the evaluation result. The
specification coverage audit ([`spec-coverage.md`](spec-coverage.md)) found that the draft requires
it (MUST) while only the Python reference had it; Rust, Go and TypeScript now have it too. Version
0.1 stays as it was ([`suite-0.1.json`](suite-0.1.json)); results stated for 0.1 remain results
for 0.1.

[`suite-0.2.json`](suite-0.2.json) fixes the suite: it holds the sha256 of each vector file and
the list of case ids. If a vector file differs from it, the run stops, because the result would
not be a result for version 0.2. A new set of vectors gets a new version number; a published
version does not change.

[`requirements.md`](requirements.md) lists, for each requirement of the draft, the cases that
detect its absence. To build the table, each rule is switched off in the Python reference and every
case is decided again; a case is listed if its outcome changes. The same file lists the gaps.

## Run it

```bash
git clone https://github.com/gon-foundation/verifier && cd verifier
python3 -m venv .venv && . .venv/bin/activate && pip install -e .
conformance-test --impl=python        # or rust, go, ts, all
```

`--impl=rust`, `go` and `ts` build and run the ports in this repository; they need Rust, Go 1.24 or
newer and Node 22.18 or newer. `--out report.json` writes every case with its result.

With Docker and nothing else installed:

```bash
docker build -f conformance/Dockerfile -t gevp-conformance .
docker run --rm gevp-conformance                 # all four implementations
```

The same image repeats the differential runs behind claims A-007 and A-008 on
[agoranet.work](https://agoranet.work/); the commands are at the top of the
[Dockerfile](Dockerfile).

## Your own implementation

Write a program with the replay contract of [`tools/replay.py`](../tools/replay.py):

```
<your program> <vectors.json> <registry stem>
```

- `vectors.json` is a list of requests in the format of `tests/golden/vectors.json`, without `expected`.
- The registry stem names `tests/golden/<stem>.json` and `<stem>.json.sig`. Check them against
  `tests/golden/trust_root.json` and use them when a request has `"use_registry": true`.
- The Bindings are in `tests/golden/bindings.json`.
- Print one JSON line per request, in order: `{"i": <index>, "got": <Decision Record>,
  "evaluation": {"result": "evaluated" | "not_evaluable", "reasons": [...]}}`, or
  `{"i": <index>, "panic": "<message>"}` if your implementation rejects the input.

Then run:

```bash
conformance-test --impl-cmd "<your program>" --name "<your label>" --out report.json
```

To state the result, use this wording: "passes gevp-conformance suite version 0.2, result
published at [link]", and link a public copy of `report.json`.

## What a pass does not show

A pass shows that the implementation gives the expected Decision Record on these 119 cases. It
does not show that it behaves correctly on other input; the differential runs in `reports/` cover
far more cases for the four implementations here. The expected records come from the Python
reference, so a pass means agreement with it. Where the reference departs from the draft, the
draft decides and the vector is a defect; please report it.
