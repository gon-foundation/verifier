# VEDS Conformance Statement

Gravit Verifier, version 0.9.1 and later, and its hosted deployment at
gravitverifier.space. Published by the Gravit Open Network Foundation on
22 December 2026, as required by VEDS
([draft-gravit-verifiable-epistemic-decision-00](https://datatracker.ietf.org/doc/draft-gravit-verifiable-epistemic-decision/)),
Section 5.2, and GEVP ([draft-gravit-gevp](https://datatracker.ietf.org/doc/draft-gravit-gevp/)),
Section "COMMITTED" of the VEDS Conformance Mapping.

The decision code (Python reference, Rust, Go, TypeScript) is a library: it
decides, it keeps nothing. Items (a) to (e) say what the code does and, where
VEDS leaves a parameter to the deployment, what the hosted deployment sets.
Every statement points to the code or the vectors that show it.

## (a) Fallback Mode

There is no Fallback Mode. No implementation and no deployment can relax an
admissibility rule or a verification step. A request that does not meet a rule
ends as REJECTED, DEGRADED or PENDING with the reason in the Decision Record
(`gravit_verifier/kernel.py`, `DecisionStatus`; vectors in
`tests/golden/vectors.json`). Because Fallback Mode cannot be entered, there is
no authorization procedure for it.

## (b) Decision-impact classes and evidence strength

| Class | How a request selects it | Evidence required |
|---|---|---|
| Ordinary | default | the gate of the claimed state: Speculative Claim, Probabilistic Assessment (one counted Record, CANON-VER-003), Verified Fact (two independent converging Records, CANON-IND-004, CANON-RES-012) |
| High impact | `context.high_impact = true` | as above, plus the provenance rule CANON-PRV-006 |
| Named profile | `context.evidence_profile` (GEVP Section "Evidence Profiles") | the profile's members: claimed state, freshness window, high impact, accepted registry, mandate and its liveness; weaker request values give REJECTED "profile not met" (`gravit_verifier/mandate.py`, vectors `tests/golden/mandate_vectors.json`) |

Minimum confidence for a Probabilistic Assessment: the code counts any Record
with a well formed theta and a result. The binding of CANON-VER-003 recommends
theta >= 0.73 for high impact decisions; the code does not enforce it, so a
deployment that relies on a Probabilistic Assessment for a high impact decision
sets it in its own evidence profile. Convergence for a Verified Fact: at least
70 % of the independent sources with theta >= 0.7 and fewer than 30 % with theta
< 0.5 (`GEVPEvaluator.convergence`). The hosted deployment applies no profile of
its own; it applies the profile a request names.

## (c) Decision Record retention

The hosted deployment keeps every Decision Record it issues, with its Decision
Receipt and its entry in the transparency log (gravitverifier.space/log), for at
least **12 years** from the date of the decision. Records are JSON, the format
of the vectors, so they can be checked again by any of the four implementations.
The library itself stores nothing; a deployment that runs it elsewhere sets its
own period.

## (d) Independence of sources

Two Records count as one source when they share the verifier identity or the
provenance root, directly or through a chain of other Records (connected
components, `GEVPEvaluator.independent_subset`, rule CANON-IND-004). With an
accepted Verifier Registry the identity is the registry Operator, not the
self-declared verifier_id (CANON-SIG-011), so one Operator with many keys is one
source. Each source is represented by its lowest theta Record, so a source cannot
outvote itself. The Operators of the registry are named in it and signed by the
Trust Root; a deployment that knows of a common controlling party or shared
infrastructure between two Operators lists them as one Operator in its registry.

## (e) Deviations from SHOULD and RECOMMENDED

| VEDS | Requirement | Status |
|---|---|---|
| 4.6.2 (3) | bind evidence to a nonce or a decision specific value | Records are bound to the artifact_id of the request and, with a policy, to a freshness window; there is no nonce. A Record can be reused for another decision on the same Artifact inside the window. Reason: Records are statements about an Artifact, not about one decision. Planned: an optional decision context value in the Record (GEVP-22) |
| 4.6.2 (4) | corroboration above an impact threshold | met: Verified Fact always needs two independent sources |
| 4.6.3 (5) | stronger checks for untrusted sources | met with a registry (signatures, revocation, Operator identity); without a registry, unsigned Records can reach at most the states their gates allow, and signed evidence rules report not_evaluable |
| 4.6.3 (6) | isolate untrusted evidence from privileged state | hosted deployment: each request is decided in a separate worker process. It holds no signing key (receipts are signed by the front end after the decision) and opens the service database only read only, to build log proofs |
| 4.5.3 (2) | machine readable Decision Records | met: JSON |
| CANON-VER-003 | theta >= 0.73 for high impact | not enforced by the code; set by the deployment's evidence profile, see (b) |

Resource bounding (VEDS 4.6.2 (5), a MUST): the hosted deployment rejects request
bodies above 1 MiB with HTTP 413 before any verification. The library has no
limit of its own; a deployment that runs it elsewhere sets one.

## Changes

- 22 December 2026: first version.
