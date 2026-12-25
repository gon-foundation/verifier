# Design note: resumption after a reported compromise (draft 0.1)

Status: design proposal, 19 December 2026. Decision of the same day: variant (b), resumption only with a key registered after the suspension. Not part of GEVP yet. Target: a new subsection of "Mandate State" in draft-gravit-gevp-18, after code and test vectors in all four implementations. Builds on docs/suspension-events.md (CANON-MND-013).

## Problem

Under CANON-MND-013 a suspension is closed by one signed mandate-resumed event with the same suspension_id, from a key of the mandate issuer. If the mandate was suspended because a key of that issuer was compromised, whoever holds the compromised key can sign that resumption. The suspension then protects nothing: the attacker lifts it, and the relying party accepts actions again.

Tightening and relaxing events are asymmetric (MLE section 5.9). A forged suspension can at worst cause a refusal. A forged resumption lets an unauthorised action pass. This note closes the second case for suspensions that name a compromise.

## Variants considered

| variant | rule | assessment |
|---|---|---|
| (a) second signature | the resumption needs signatures of two different keys of the issuer | both keys usually sit in the same infrastructure of the same Operator; a real compromise often reaches both |
| **(b) new key only** | the resumption counts only if signed by a key that entered the Verifier Registry after the suspension | **chosen**: recovery rests on the Trust Root, which the attacker does not hold |
| (c) compromise is final | a suspension for compromise is never resumed; a new mandate is needed | strictest, but every incident costs a new mandate, which rewards not naming the compromise |

## Proposal (variant b)

### 1. Reason in the suspension event

A mandate-suspended event MAY carry reason. The value "compromise" marks a suspension because a key of the mandate issuer is suspected or known to be compromised. Other values, and absence, keep today's behaviour.

The reason is bound into the signature. Events with reason use a new first line of the signing message, gravit-mandate-event-v2, followed by the lines of v1 and then the reason. Events without reason keep gravit-mandate-event-v1, so every existing event, vector and decision_id stays valid.

### 2. Registration time of a key

A verifier entry in the Verifier Registry MAY carry valid_from, an RFC 3339 timestamp. It is covered by the Trust Root threshold signature like every other member, so an Operator cannot set it for its own keys. A registry without valid_from keeps its digest and its meaning.

### 3. Rule

A mandate-resumed event closes a suspension whose counted mandate-suspended carries reason "compromise" only if:

- it is signed by a key of the mandate issuer that is listed and not revoked, as for every counted event; and
- that key has valid_from, and valid_from is later than the event_timestamp of the suspension.

Otherwise the resumption is listed in excluded_events with the reason "resumption after compromise needs a key registered after the suspension", and the mandate stays suspended. This is fail-closed: a key without valid_from never lifts a compromise suspension.

Suspensions without reason "compromise" are resumed as today. Revocation stays terminal.

### 4. What the Operator does after a compromise

1. Sign mandate-suspended with reason "compromise" (with any key still under its control, or through the Trust Root holders if none is).
2. Generate a new key and have the Trust Root holders add it to the registry with valid_from after the suspension, and revoke the old key.
3. Sign mandate-resumed with the new key and the same suspension_id.
4. Do the same for every earlier suspension that the old key had lifted and that should stay lifted. Once the old key is revoked its resumptions no longer count, while the suspensions do (docs/compromise-edge-cases.md), so these suspensions are open again and the mandate stays suspended until a key that is still listed and not revoked resumes them. Only repeat resumptions the issuer knows to be genuine.

Step 2 is what the attacker cannot do: it needs the Trust Root threshold, not the Operator's key.

### 5. Decision Record

No new members. The rule shows in mandate_state, counted_events and excluded_events with the reason above; mandate_events_digest covers the reason through the canonical event. A reader can check offline that a compromise suspension was lifted by a key the Trust Root registered after it.

## Limits

- The rule trusts the registry's valid_from. A compromise of the Trust Root itself is outside this note; it is covered by the threshold and the ceremony procedures of the Trust Root.
- An attacker with the old key can still sign a suspension or a revocation. Both only cause refusals; a forged revocation is terminal and forces a new mandate. This is the accepted price of fail-closed behaviour.
- Until the old key is revoked in the registry, the attacker can still sign events that count, for example a new suspension. Step 2 revokes it.
- The verifier proves which events and which registry it was given, not that no other existed (see docs/suspension-events.md, Limits).

## Work plan

1. Review of this note.
2. Schemas: reason in mandate-event, valid_from in the registry entry.
3. Python reference, then Rust, Go, TypeScript.
4. Test vectors, at least: compromise suspension resumed by the old key (stays suspended); resumed by a key with valid_from after the suspension (active); key with valid_from before the suspension (stays suspended); key without valid_from (stays suspended); reason other than compromise, resumed by the old key (active, as today); reason changed after signing (excluded); events without reason give the same decision_id as before.
5. Differential test over the new inputs, as for CANON-MND-013.
6. Subsection in draft-gravit-gevp-18.

## Implementation status (experimental)

- Python reference: `gravit_verifier/mandate.py` (rule), `gravit_verifier/registry.py` (valid_from, a non-string value rejects the registry). Rust: `rust/src/mandate.rs`, `rust/src/lib.rs`. Go: `go/mandate.go`, `go/verifier.go`. TypeScript: `ts/src/verifier.ts`.
- Vectors C-001 to C-009 in `tests/golden/mandate_vectors.json`, with the test registry `tests/golden/registry_valid_from.json` (TEST keys, signed by the test Trust Root). All four implementations reproduced all 34 mandate vectors; M-001 to M-017 and P-001 to P-008 are unchanged byte for byte.
- With the rule disabled, five vectors differ in each of the four implementations, so the vectors test the rule.
- Schema: reason in `schemas/mandate-event-0.1.0.json`.
