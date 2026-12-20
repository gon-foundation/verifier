# Design note: suspension events for mandates (draft 0.1)

Status: design proposal, 19 December 2026 (revised the same day to use the Mandate Lifecycle Events vocabulary). Not part of GEVP yet. Target: a new section in draft-gravit-gevp-17 after review and test vectors.

## Problem

An agent acts in organisation B on a mandate issued in organisation A. Today B learns that the mandate ended only when its token expires. If A suspends the mandate earlier (compromise, policy change, the person withdraws consent), B keeps accepting actions until expiry. A decision made in that window looks valid, and afterwards nobody can show which mandate state B relied on.

Expiry of a token must not be the only way a mandate ends.

## What GEVP already has

- A Verifier Registry with revocation status of verifier keys, signed by a Trust Root threshold.
- A freshness policy: the caller supplies evaluation_time and a maximum age; the implementation never reads its own clock, so decisions stay reproducible.
- Re-evaluation over time: when an input changes, the old Decision Record is not changed; a new decision names the one it supersedes.

The proposal reuses these three mechanisms. It adds no network access and no clock to the verifier.

## Proposal

### 1. Mandate reference in the request

A request MAY name a mandate: mandate_id (a non-empty string) and mandate_issuer (an Operator listed in the Verifier Registry with the role mandate issuer). Without a mandate reference nothing changes; existing requests and their decision_id stay as they are.

### 2. Mandate events in the evaluation context

The caller MAY supply a list of mandate events. GEVP does not define its own event vocabulary: it uses the event types of Mandate Lifecycle Events (MLE, T. Sato, MyAuberge K.K., a proposed OpenID Shared Signals profile; https://github.com/soosproject/MLE), carried as Security Event Tokens (RFC 8417) over the OpenID Shared Signals Framework 1.0. The events that matter for this rule:

| MLE event type | effect |
|---|---|
| mandate-suspended | opens a suspension, identified by suspension_id |
| mandate-resumed | closes the suspension with the same suspension_id, and no other |
| mandate-revoked | ends the mandate for good (terminal) |

An adapter receives the SETs, checks their signatures against the Transmitter's keys, and passes the verified events to the verifier in a canonical form (mandate_id, event_type, suspension_id where present, event_timestamp, issuer, and the SHA3-256 of the SET as received). The verifier itself stays offline.

An event counts only if its issuer is accepted for the mandate (see open questions) and event_timestamp <= evaluation_time. Events after evaluation_time are ignored and listed as ignored.

### 3. Rule: mandate state

The mandate state at evaluation_time follows the ordering rules of MLE (section 5.8):

- any counted mandate-revoked: revoked, whatever arrives later;
- otherwise, any suspension_id with a counted mandate-suspended and no counted mandate-resumed for the same suspension_id: suspended. A mandate-resumed recorded before its suspension still closes it;
- otherwise: active.

New constraint CANON-MND-013, evaluated after all existing constraints: if the request names a mandate and its state is suspended or revoked, there is no final state and the status is REJECTED. The token's own expiry plays no part: a suspended mandate is not accepted even while its token is still valid.

Tightening and relaxing events are asymmetric (MLE section 5.9). A forged suspension can at worst cause a refusal; a forged resumption could let an unauthorised action pass. A deployment MAY therefore require, through the evidence profile, that a mandate-resumed after a reported compromise is accompanied by a confirmation of the mandate from its issuer. Decision (19 December 2026): after a suspension for compromise, only a key registered after the suspension can resume; see docs/compromise-resumption.md.

Alternative for review: cap at Speculative Claim instead of rejecting. The rejecting variant is proposed because verification must have an operational consequence: a suspended mandate must stop the action, settlement or transaction.

### 4. Liveness (optional, policy)

The context MAY set mandate_liveness_max_age_seconds. Then the caller must supply a signed proof that the event stream for the mandate was alive, for example an SSF stream verification event, with 0 <= evaluation_time - its timestamp <= that value; otherwise the mandate state is unknown and CANON-MND-013 fails as for suspended. This models a heartbeat: when signals stop arriving, the mandate is no longer trusted. Without this member there is no liveness requirement.

### 5. What the Decision Record shows

New members, covered by decision_id: mandate_id, mandate_state (active, suspended, revoked, unknown), and mandate_events_digest, the SHA3-256 of the canonical list of counted events. A reader can then check offline which mandate state the decision relied on. A later event leads to a new decision with supersedes; the earlier record is not rewritten.

## Relation to existing work

- OpenID Shared Signals Framework 1.0 and OpenID CAEP 1.0 (Final Specifications, OpenID Foundation, 2025) carry security events between domains as Security Event Tokens (RFC 8417).
- Mandate Lifecycle Events (MLE) defines the mandate events used here; the Cross-Domain Agent Suspension and Revocation Framework (T. Sato, pre-00, https://github.com/TomSatoGH/agent-suspension-framework) shows how SSF, WISE, MLE, CAEP and RISC combine to stop an agent across organisations. This note does not compete with either; it describes what a GEVP verifier does with their events.
- Complement: MLE section 5.10 and the framework's section 7.5 note that retained SETs and acknowledgements show that a stop was signalled and received, not that it was enforced. A GEVP Decision Record made by the relying party binds the events it took into account (mandate_events_digest) to the decision itself. It shows, checkable offline by a third party, that a given decision was made with the suspension known and that the decision was REJECTED. It still does not show that no other decision was made without it; that needs a log of decisions (see Limits).
- CAEP and WISE events about sessions and workloads remain inputs a deployment may map in addition; the mapping is part of the adapter profile, not of GEVP core.

## Limits

- The verifier proves which events it was given, not that no other event existed. Completeness needs a log of events (transparency log with receipts, as in the hybrid profile's Log Roots); this is listed as an open question.
- Delivery delay between A and B stays a deployment matter; the record makes the delay visible, it does not remove it.

## Work plan

1. Review of this note (issues in this repository).
2. JSON schema for events and the mandate reference.
3. Python reference implementation behind a feature flag, then Rust, Go, TypeScript.
4. Test vectors: active; suspended before evaluation; suspended after evaluation (ignored); resumed with the same suspension_id; resumed with another suspension_id (stays suspended); resume recorded before its suspension; two open suspensions, one resumed (stays suspended); revoke then resume (stays revoked); missing liveness; unknown issuer; revoked issuer key.
5. Differential test over the new inputs.
6. Section in draft-gravit-gevp-17, with its position in the order of constraints.

## Open questions

- Reject or cap (section 3).
- Should mandate issuers and SSF Transmitters sit in the same Verifier Registry or in a separate signed list.
- Whether GEVP should also react to mandate-rotated with change_class narrowed and to mandate-violation-detected.
- Completeness of the event set: required log, or policy only.

## Implementation status (experimental)

- `gravit_verifier/mandate.py`, called from the kernel after every other rule. A request whose context has no `mandate` gives the same Decision Record and decision_id as before.
- Decision (19 December 2026): a suspended, revoked or unknown mandate leads to REJECTED; there is no cap variant.
- Mandate issuers are Operators of the Verifier Registry; an event counts only if signed by a non-revoked key of that Operator. Without an accepted registry the mandate state is unknown.
- Signed message: the lines `gravit-mandate-event-v1`, mandate_id, event_type, suspension_id (empty if absent), event_timestamp, issuer, set_sha256.
- Schemas: `schemas/mandate-event-0.1.0.json`, `schemas/mandate-context-0.1.0.json`.
- Vectors M-001 to M-017 in `tests/golden/mandate_vectors.json` (generator `tools/make_mandate_vectors.py`, test `tests/test_mandate.py`). Rust: `rust/src/mandate.rs`, test `rust/tests/mandate.rs`, 25 of 25 vectors. Go: `go/mandate.go`, test `TestMandateVectors`, 25 of 25 vectors. TypeScript: `ts/src/verifier.ts`, test `ts/test/golden.test.ts`, 25 of 25 vectors. All four implementations give identical Decision Records on every vector. Since the resumption rule (docs/compromise-resumption.md) the file holds 34 vectors, C-001 to C-009 added; all four implementations reproduce all 34. Since docs/compromise-edge-cases.md it holds 46 (D-001 to D-012 added; M-012 now suspended).
