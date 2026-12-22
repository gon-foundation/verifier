# Gravit Verifier — Canonical Verification Binding + Verifier Kernel

Reference implementation of the executable layer discussed across the
Gravit Canon / VEDS / GEVP design conversation:

```
GRAVIT CANON (stable normative layer)
        │
   ┌────┴────┐
   │         │
  VEDS      GEVP
  WHAT      HOW
   │         │
   └────┬────┘
        │
CANONICAL VERIFICATION BINDING
        │
        ▼
   VERIFIER KERNEL
        │
        ▼
EXECUTION TRACE → EVIDENCE → DECISION RECORD → BACK TO CANON
```

Core invariant enforced end-to-end:

```
Aggregate(V1, ..., Vn)  ⇏  VerifiedFact
```

in the absence of independent verification evidence satisfying `COMMITTED`
convergence (`h > 0.7 ∧ f < 0.3`, ≥2 independently-produced Records).

## What it is for

An AI agent that is about to act (pay, delete data, change access) often relies on a claim:
"the invoice is genuine", "the user consented", "the data may be deleted". The verifier decides
how that claim may be called, from signed evidence Records of independent verifiers, and writes
a Decision Record that anyone can recompute byte for byte. Several agreeing votes are not enough
on their own: they count only if they come from independent operators and origins.
[Capability Gate](https://github.com/gon-foundation/capability-gate) then lets the agent act
only when the decision allows it, and fails closed otherwise.

The rules are an individual Internet-Draft at the IETF,
[draft-gravit-gevp](https://datatracker.ietf.org/doc/draft-gravit-gevp/) (not an IETF standard).
They are implemented four times, in Python (reference), Rust, Go and TypeScript, and the four
are tested against the same conformance suite and differential runs.

### Five minutes

```bash
git clone https://github.com/gon-foundation/verifier && cd verifier
python3 -m venv .venv && . .venv/bin/activate && pip install -e .
# two independent signed Records: Verified Fact
gravit-verify examples/artifact_signed.json --bindings-dir bindings \
    --registry tests/golden/registry.json --trust-root tests/golden/trust_root.json
# three agreeing votes, unsigned and below threshold: rejected, not averaged into a fact
gravit-verify examples/artifact_weak_aggregation.json --bindings-dir bindings \
    --registry tests/golden/registry.json --trust-root tests/golden/trust_root.json
```

The registry and trust root in `tests/golden/` hold test keys only. Current release, draft and
numbers: [STATUS.md](STATUS.md). Hosted API and sandbox: [gravitverifier.space](https://gravitverifier.space/).

## Check us independently

Every claim we make about this verifier is meant to be checked by people who do not depend on us.
Three ways, each welcome:

1. **Our scenario, our script.** Repeat a published run (for example the guides on
   [agoranet.work/check/](https://agoranet.work/)) and compare your results line by line.
2. **Our scenario, your own code.** Decide the published cases with an implementation or a
   comparison you wrote yourself.
3. **Your scenario, your tool.** Choose or generate the cases yourself, decide how results are
   compared, and fix your choices before you look at our numbers. This is the strongest check.

We publish every receipt with the checker's name and method, whether it confirms a claim or
contradicts it; findings go to the issues of this repository and are credited to their finder.
Details, ways to work together and the Foundation's planned recognition from 2027:
**[gravitopennetwork.org/check-us](https://gravitopennetwork.org/check-us/)**.

## Status

Release, number of test vectors, current draft, thresholds and key status:
**[STATUS.md](STATUS.md)** (generated, checked in CI). Version history: [CHANGELOG.md](CHANGELOG.md).

## What changed during finalization

The design conversation this repo consolidates had drifted into an
inconsistent state by the end: the reference kernel evaluated every Binding
and kept the *most conservative* epistemic state across all of them. That
silently capped even genuine `COMMITTED`-level convergence down to
`Speculative Claim`, and `status` was reported as `SUCCESS` whenever *any*
Binding passed — which meant blocked aggregation attempts still looked
successful. Both were fixed here (see `gravit_verifier/kernel.py` module
docstring for the full rationale):

- Bindings are now typed `state_gate` (one rung of `RAW < VALIDATED <
  VERIFIED < COMMITTED`) or `constraint` (can only demote, never grant).
- `DecisionRecord.status` is evaluated against the *claimed* epistemic
  state: `SUCCESS` if justified, `DEGRADED` if the evidence only supports
  something weaker (this is the actual, testable meaning of "no
  aggregation laundering"), `REJECTED` if nothing is justified at all.

## Layout

```
bindings/            8 normative Canonical Verification Binding records (YAML)
gravit_verifier/     Python package: loader, kernel, verifier registry + signatures, CLI
docs/                design documents (signed evidence, root key custody)
schemas/             JSON Schema for Binding records (draft 2020-12)
tests/               unit + full-cycle integration tests (pytest)
examples/            sample artifact.json inputs for the CLI
```

## Binding records

| ID              | Kind       | Licenses / constrains                                  |
|-----------------|------------|----------------------------------------------------------|
| CANON-NAL-001   | state_gate | `Verified Fact` via `COMMITTED` convergence only          |
| CANON-VAL-002   | state_gate | `Speculative Claim` at most, from `VALIDATED` admissibility |
| CANON-VER-003   | state_gate | `Probabilistic Assessment` at most, from a single Record  |
| CANON-IND-004   | constraint | Records must be independently produced                    |
| CANON-FRS-005   | constraint | Evidence must carry a Freshness Bound timestamp           |
| CANON-PRV-006   | constraint | High-impact decisions need strong provenance (context-scoped) |
| CANON-NSD-007   | constraint | No silent degradation (informative in this stateless kernel) |
| CANON-SIG-011   | constraint | `Verified Fact` needs signed Records from independent registry operators |

## Install & test

```bash
pip install -e .
pip install pytest jsonschema   # for the schema-validation test
pytest -v
```

### Go port

`go/` is a third implementation, in Go with the standard library only (Go 1.24 or later). It
reproduces the 60 golden vectors, the 4 re-evaluation vectors and the canonical-JSON vectors:

```bash
(cd go && go test ./...)
```

`go/cmd/replay` has the same contract as the Rust replay helper. On 7 Dec 2026 it gave the same
DecisionRecords as the Rust port (and therefore as Python) on 200,000 mutated cases and on 50,000
cases with `supersedes` values (`reports/difftest-go-2026-12-07/`). The experimental hybrid
signature module is not ported.

### TypeScript port

`ts/` is a fourth implementation in TypeScript for Node.js 22.18 or later, with no runtime
dependencies (`node:crypto`). Node runs the `.ts` files directly; `tsc` only checks types. It keeps
the source text of every JSON number, so an integer field written as `1.0` is refused as in Python
and Rust. It reproduces the same vectors:

```bash
(cd ts && npm ci && npm run typecheck && npm test)
```

`ts/tools/replay.ts` has the same contract as the Rust and Go replay helpers; on 7 Dec 2026 it gave
the same DecisionRecords on the same 200,000 + 50,000 cases (`reports/difftest-ts-2026-12-07/`).
The experimental hybrid signature module is not ported.

### Differential run: Python against Rust

`tools/difftest.py` takes the golden vectors, applies 1 to 4 random mutations to each case, runs every case through the Python kernel and the Rust port and compares the full DecisionRecords, `decision_id` included. Deterministic for a given seed.

```bash
(cd rust && cargo build --release --example replay)
python tools/difftest.py . 10000 1001 /tmp/difftest   # repo, cases, seed, output dir
```

On 5 Nov 2026, seeds 1001 to 1100 (1,000,000 cases) gave 1,000,000 identical records; details and limits in `CONFORMANCE.md`.
On 6 to 7 Nov 2026, seeds 2001 to 12000 (100,000,000 cases) gave 100,000,000 identical records; per-seed reports and how to check them in `reports/difftest-2026-11-07/`.

On 9 to 10 Nov 2026, an extended run with `tools/difftest_ext.py` (other JSON types and extreme values, missing or unknown fields, 50 to 400 Records, adversarial Ed25519 signatures; seeds 20001 to 30000, 100,000,000 cases) also gave 100,000,000 identical records; details in `reports/difftest-ext-2026-11-10/`.

## CLI

```bash
gravit-verify examples/artifact_signed.json --bindings-dir bindings \
    --registry tests/golden/registry.json --trust-root tests/golden/trust_root.json --pretty
gravit-verify examples/artifact_weak_aggregation.json --bindings-dir bindings --pretty
```

Without `--registry`, no artifact can reach `Verified Fact` (CANON-SIG-011);
the result is capped at `Probabilistic Assessment`. The registry is only
loaded if enough root keys from `--trust-root` signed it (`<registry>.sig`,
3 of 5 for the test files). `tests/golden/registry.json`, its `.sig` and
`tests/golden/trust_root.json` contain **test keys only** (derived from
public seeds in `tools/make_golden.py`) and must never be used outside tests.

Exit code: `0` = `SUCCESS`, `3` = `DEGRADED` (claim downgraded), `1` = `REJECTED`, `2` = usage or input error.

Freshness (CANON-FRS-005): put `"evaluation_time": "YYYY-MM-DDTHH:MM:SSZ"` and
`"freshness_max_age_seconds": N` in the artifact's `context` to require every
timestamp to be at most N seconds old at that time. Without them only a
non-empty timestamp is required.

## Library usage

```python
from gravit_verifier import VerifierKernel, VerificationRequest, EvidenceRecord, EpistemicState
from gravit_verifier.loader import load_bindings_from_dir

kernel = VerifierKernel()
for binding in load_bindings_from_dir("bindings"):
    kernel.load_binding(binding)

decision = kernel.verify(VerificationRequest(
    artifact_id="agent-knowledge-42",
    claimed_state=EpistemicState.VERIFIED_FACT,
    evidence=[
        EvidenceRecord("r1", 0.88, True, "v-01", "2026-09-06T12:00:00Z", "agent-A", "hash1"),
        EvidenceRecord("r2", 0.85, True, "v-02", "2026-09-06T12:00:45Z", "agent-B", "hash2"),
    ],
))

print(decision.final_epistemic_state, decision.status)
```

## Known open work (not finalized here)

- `CANON-NSD-007` is a re-verification-over-time invariant. The kernel is
  stateless per call; a deployment decides *when* to re-run `verify()` for an
  `artifact_id` (evidence expired, key revoked, new registry). Since GEVP-14 the
  new decision names the one it replaces: put the earlier `decision_id` in
  `context.supersedes` and the record carries `supersedes`
  ([docs/re-evaluation.md](docs/re-evaluation.md)). The scheduler itself is not
  part of this repository.
- `CANON-FRS-005` checks a real Freshness Bound only when the caller puts
  `evaluation_time` and `freshness_max_age_seconds` in the context; the
  right maximum age is domain-specific, so there is no built-in default.

## Decision explanations

`gravit-verify artifact.json … --explain` outputs the decision together with an explanation: whether
the claim was **evaluated** or **not evaluable** (e.g. no registry), the **revision** of every rule
applied, and what **independence** rests on — registry and trust-root digests, the grouping rule,
the operators involved and, for each, the evidence behind its registry entry or an explicit
"assumed, not evidenced". Two valid signatures are not proof of two independent organisations.
The kernel's decisions and golden vectors are unchanged. Details and a worked example:
[docs/decision-explanation.md](docs/decision-explanation.md), `examples/explained/`.

## Known limit: relayed provenance

Two golden vectors record a limit reported by James He on 30 Oct 2026. `provenance` is self-reported: an operator that relays another operator's evidence under its own provenance creates an apparent second root. Declared, the relay counts as one root (`relay_declared_one_root`); undeclared, it reaches *Verified Fact* (`relay_undeclared_known_limit`). The protocol cannot detect this; the kernel is unchanged and the vector keeps the limit visible. See the Security Considerations of the GEVP draft.
