# gevp-conformance

A test suite for implementations of the decision rules of
draft-gravit-gevp-23 ([`ietf/draft-gravit-gevp-23.xml`](../ietf/draft-gravit-gevp-23.xml)), which suite 0.7
follows; suites 0.1 and 0.2 follow [draft-gravit-gevp-20](https://datatracker.ietf.org/doc/draft-gravit-gevp/20/)).
Any implementation, in any language, can run it. The result is one line, for example:

```
my-verifier: passes gevp-conformance suite version 0.7 (197 of 197 cases, suite sha256 91730b16323dd6f2)
```

## What the suite is

Version 0.7 has 197 cases:

- 65 core vectors (`tests/golden/vectors.json`);
- 46 mandate vectors (`tests/golden/mandate_vectors.json`, M-, P-, C- and D- vectors);
- 4 revision vectors with two decisions each (`tests/golden/revision_vectors.json`);
- 20 Artifact Statement vectors (`tests/golden/artifact_vectors.json`, AS-001 to AS-020, GEVP-21);
- 14 evidence profile vectors for evidence from data (`tests/golden/bio_profile_vectors.json`, BP-001 to BP-014);
- 13 independence vectors (`tests/golden/independence_vectors.json`, OP-001 to OP-013);
- 14 signed-result vectors (`tests/golden/result_vectors.json`, RS-001 to RS-014);
- 17 support vectors (`tests/golden/support_vectors.json`, SP-001 to SP-017, draft-gravit-gevp-23).

A case passes only if the Decision Record equals the expected record as a JSON value,
`decision_id` included, and the evaluation result equals the expected one
([`evaluation-0.7.json`](evaluation-0.7.json)): `evaluated` or `not_evaluable` with its reasons
(GEVP Section "Result Vocabulary"; `not_evaluable` when a rule needed for the claimed state could
not be checked).

Version 0.7 (23 Dec 2026) adds 17 vectors for the three rules of draft-gravit-gevp-23: a claim
whose counted verdicts are all `false` is never SUCCESS; `min_independent_operators` counts only
sources with result `true`; the profile member `records_cover_artifact`. Four earlier cases change,
each with one counted Record that says `false`: `RS-001`, `RS-010` and `RS-012` in reason and
`decision_id`, the first and the last also from SUCCESS to DEGRADED, and `RS-008`, which claims no
state, in reason and `decision_id`. The other 176 cases are unchanged.

Version 0.6 (23 Dec 2026) adds 14 vectors for what a Decision Record states below a Verified Fact:
the counted `false` and `null` Records (GEVP Section "The Signed Result", issue #33) and, without a
registry, `registry: false` (row 9 of [`spec-coverage.md`](spec-coverage.md)). Eight earlier cases
without a registry change in that member and so in `decision_id`: `core/theta_string_malformed_no_registry`,
`core/theta_bool_malformed_no_registry`, `core/coverage_speculative_unclaimed_no_timestamp`,
`core/coverage_speculative_claimed_probabilistic`, `core/coverage_validated_two_demotions`,
`core/coverage_validated_unclaimed`, `core/verifier_id_removed_no_registry_malformed` and `OP-013`.
No state, status or reason changes; the other 158 cases are unchanged.

Version 0.5 (23 Dec 2026) adds 13 vectors for the verifier identity: with a registry it is the
Operator of the signing key, not the unsigned `verifier_id` (GEVP Section "Independence and
Convergence", issue #36). One earlier case changes: `core/two_keys_one_operator` keeps its state and
status, but convergence now counts one source, so its metrics, reason and `decision_id` differ. The
other 152 cases are unchanged.

Version 0.4 (22 Dec 2026) adds 14 vectors for three evidence profile members that evidence from
data needs: `artifact_statement_required`, `accepted_artifact_schemas` and
`min_independent_operators` (design note [`docs/bio-profile.md`](../docs/bio-profile.md)). They are an
experimental extension, not yet text of the draft. The 139 earlier cases are unchanged.

Version 0.3 (21 Dec 2026) adds 20 vectors for the Artifact Statement and CANON-VAL-002 revision 2.0
(draft-gravit-gevp-21): an admissible statement without any Record gives Speculative Claim, and a
statement that is given but not admissible gives REJECTED. The coverage audit had found that the
draft required this admissibility step while no implementation modelled it. The 119 earlier cases
are unchanged.

Version 0.2 (21 Dec 2026) has the same 119 cases as 0.1 and adds the evaluation result. The
specification coverage audit ([`spec-coverage.md`](spec-coverage.md)) found that the draft requires
it (MUST) while only the Python reference had it; Rust, Go and TypeScript now have it too. Version
0.1 stays as it was ([`suite-0.1.json`](suite-0.1.json)); results stated for 0.1 remain results
for 0.1, and likewise for 0.2 ([`suite-0.2.json`](suite-0.2.json)).

[`suite-0.7.json`](suite-0.7.json) fixes the suite: it holds the sha256 of each vector file and
the list of case ids. If a vector file differs from it, the run stops, because the result would
not be a result for version 0.7. Earlier versions stay as they were
([`suite-0.6.json`](suite-0.6.json) and before). A new set of vectors gets a new version number; a published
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
[Dockerfile](Dockerfile). For the mandate runs with profiles (A-008), build the image from commit
`f385c79`: the code since suite 0.4 supports more profile members and decides a few of those cases
differently.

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

To state the result, use this wording: "passes gevp-conformance suite version 0.7, result
published at [link]", and link a public copy of `report.json`.

## What a pass does not show

A pass shows that the implementation gives the expected Decision Record on these 197 cases. It
does not show that it behaves correctly on other input; the differential runs in `reports/` cover
far more cases for the four implementations here. The expected records come from the Python
reference, so a pass means agreement with it. Where the reference departs from the draft, the
draft decides and the vector is a defect; please report it.
