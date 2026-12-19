# Design note: suspension events for mandates (draft 0.1)

Status: design proposal, 19 December 2026. Not part of GEVP yet. Target: a new section in draft-gravit-gevp-17 after review and test vectors.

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

### 2. Suspension events in the evaluation context

The caller MAY supply a list of signed suspension events. Each event carries:

| member | meaning |
|---|---|
| mandate_id | the mandate concerned |
| event_type | suspend, resume or revoke (revoke is final) |
| event_time | timestamp in the Record format |
| issuer_key_id | key of the mandate issuer, from the Verifier Registry |
| signature | over the canonical event, as for Records |

An event counts only if its signature verifies against a non-revoked key of the named mandate issuer and event_time <= evaluation_time. Events after evaluation_time are ignored and listed as ignored.

### 3. Rule: mandate state

The mandate state at evaluation_time is derived from counted events in event_time order: revoke ends the mandate for good; the last of suspend or resume decides otherwise; with no counted event the mandate is active. Equal event_time: revoke before suspend before resume (the stricter event wins).

New constraint CANON-MND-013, evaluated after all existing constraints: if the request names a mandate and its state is suspended or revoked, there is no final state and the status is REJECTED. The token's own expiry plays no part: a suspended mandate is not accepted even while its token is still valid.

Alternative for review: cap at Speculative Claim instead of rejecting. The rejecting variant is proposed because verification must have an operational consequence: a suspended mandate must stop the action, settlement or transaction.

### 4. Liveness (optional, policy)

The context MAY set mandate_liveness_max_age_seconds. Then at least one counted resume or active event for the mandate must satisfy 0 <= evaluation_time - event_time <= that value; otherwise the mandate state is unknown and CANON-MND-013 fails as for suspended. This models a heartbeat: when signals stop arriving, the mandate is no longer trusted. Without this member there is no liveness requirement.

### 5. What the Decision Record shows

New members, covered by decision_id: mandate_id, mandate_state (active, suspended, revoked, unknown), and mandate_events_digest, the SHA3-256 of the canonical list of counted events. A reader can then check offline which mandate state the decision relied on. A later event leads to a new decision with supersedes; the earlier record is not rewritten.

## Relation to existing standards

- OpenID Shared Signals Framework 1.0 and OpenID CAEP 1.0 (Final Specifications, OpenID Foundation, 2025) carry security events between domains as Security Event Tokens (RFC 8417). CAEP events such as session-revoked and credential-change are natural sources of suspension events.
- GEVP does not define transport. An adapter receives SETs over SSF, checks them, and maps them to the event format above. The verifier itself stays offline.
- The mapping table (CAEP event type to suspend, resume or revoke) is part of the adapter profile, not of GEVP core.

## Limits

- The verifier proves which events it was given, not that no other event existed. Completeness needs a log of events (transparency log with receipts, as in the hybrid profile's Log Roots); this is listed as an open question.
- Delivery delay between A and B stays a deployment matter; the record makes the delay visible, it does not remove it.

## Work plan

1. Review of this note (issues in this repository).
2. JSON schema for events and the mandate reference.
3. Python reference implementation behind a feature flag, then Rust, Go, TypeScript.
4. Test vectors: active, suspended before evaluation, suspended after evaluation (ignored), resume, revoke then resume (stays revoked), equal timestamps, missing liveness, unknown issuer, revoked issuer key.
5. Differential test over the new inputs.
6. Section in draft-gravit-gevp-17, with its position in the order of constraints.

## Open questions

- Reject or cap (section 3).
- Should mandate issuers sit in the same Verifier Registry or in a separate signed list.
- Completeness of the event set: required log, or policy only.
