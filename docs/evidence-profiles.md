# Design note: evidence profiles by class of action (draft 0.1)

Status: design proposal, 19 December 2026. Not part of GEVP yet. Target: a separate experimental Internet-Draft or an appendix to GEVP, after review and test vectors.

## Problem

GEVP says how evidence is checked. It does not say how much evidence is enough for a given action. A payment, a consent to treatment and an item of court evidence need different answers. Today every deployment sets its own context, so two parties cannot easily agree in advance on what the other side will accept.

## Related question

The SOOS project's discussion page (https://soosproject.ai, December 2026) asks the same question: which grade of evidence a receiver should require for a quote, a purchase order, a payment or a change to a plant's operation, and who sets those thresholds. This note is one answer to the first half; the open questions below concern the second.

## Idea

An evidence profile is a named, versioned and hashed set of requirements for one class of action. Both sides refer to the same profile; the Decision Record states which profile was applied and whether the request met it. A profile adds no new cryptography. It fixes values of inputs GEVP already has, plus the mandate inputs proposed in docs/suspension-events.md.

## Profile members

| member | meaning | existing GEVP basis |
|---|---|---|
| profile_id, version | name and version, e.g. gevp-profile/payment/1 | new |
| claimed_state | the state the action requires, e.g. Verified Fact | request |
| freshness_max_age_seconds | maximum age of counted Records | Freshness |
| min_independent_operators | independent sources whose Records must converge (implemented, suite 0.4: counted as `independent_records` of CANON-NAL-001; since suite 0.5 by Operator, never by the unsigned `verifier_id`; since suite 0.7 only sources whose Records have result `true`) | Independence and Convergence |
| high_impact | marks the decision as high impact (provenance rule CANON-PRV-006) | context |
| registry_required | an accepted Verifier Registry is mandatory | Verifier Registry |
| records_cover_artifact | every counted Record carries the content hash of the admissible Artifact Statement as its integrity_hash (implemented, suite 0.7) | Artifact Statement (GEVP-21) |
| hybrid_required | hybrid post-quantum signatures required | Hybrid Signature Profile |
| mandate_required, mandate_liveness_max_age_seconds | a mandate reference and its liveness | suspension events note |
| receipt_required | a Decision Receipt with log inclusion is required | Decision Receipts |
| artifact_statement_required, accepted_artifact_schemas | data must carry an admissible Artifact Statement in a schema the profile names (implemented, suite 0.4; [bio-profile.md](bio-profile.md)) | Artifact Statement (GEVP-21) |

A request that names a profile is checked against it before evaluation. If the context sets weaker values than the profile, the decision is REJECTED with the reason "profile not met"; stronger values are allowed. The Decision Record carries profile_id, version and profile_digest (SHA3-256 of the canonical profile), covered by decision_id.

## First profiles (values are proposals for discussion with domain partners)

### 1. Finance: payment or fee charged
Question answered: was the fee charged within what was published and shown?
- claimed_state: Verified Fact; min_independent_operators: 2 (payer side and provider side, or provider and auditor)
- freshness: the fee document version must be the one in force at transaction time
- mandate_required: yes (the agent's payment mandate); receipt_required: yes

### 2. Health: consent and its withdrawal
Question answered: was a valid consent in force when the data was used or the step taken?
- claimed_state: Verified Fact; high_impact: yes
- mandate_required: yes, with liveness, so that a withdrawal of consent stops use at once (suspension event)
- receipt_required: yes; Records carry no health data, only hashes (Privacy Considerations)

### 3. Justice: chain of evidence
Question answered: is this item unchanged since it was recorded, and who handled it?
- claimed_state: Verified Fact; min_independent_operators: 2
- hybrid_required: yes (long retention, post-quantum migration)
- freshness: not limited for archived items; re-evaluation over time with supersedes

### 4. Operations: change of a critical setting
Question answered: was the change made under a valid mandate and approved by an independent party?
- claimed_state: Verified Fact; min_independent_operators: 2
- mandate_required: yes, with short liveness (minutes)
- freshness_max_age_seconds: short (minutes)

## What profiles do not do

- They do not judge whether an action was wise or lawful; they state which evidence was present and checked.
- They do not prove intentions. They prove which signed evidence counted, which rules applied, and that the record was not changed afterwards.
- Values in a profile are a deployment agreement; the profile makes the agreement explicit and checkable.

## Work plan

1. Review of this note (issues in this repository).
2. JSON schema for profiles and a canonical encoding for profile_digest.
3. Reference check "request meets profile" in Python, then Rust, Go, TypeScript.
4. Test vectors per profile: met, weaker freshness, missing mandate, too few Operators, stronger values accepted, unknown profile version.
5. Publication of the four profiles as experimental, with an invitation to domain experts to correct the values.

## Open questions

- Who publishes and signs profiles: the Foundation, sector bodies, or each pair of parties.
- Registry of profile identifiers (IANA-style registry or a signed list in this repository).
- Whether a profile may lower the claimed state instead of rejecting.

## Implementation status (experimental)

- Decision (19 December 2026): evidence profiles go as an experimental appendix to draft-gravit-gevp-17.
- Supported members in this version: profile_id, version, claimed_state, freshness_max_age_seconds, high_impact, registry_required, mandate_required, mandate_liveness_max_age_seconds. Any other member (for example min_independent_operators, hybrid_required, receipt_required) makes the profile unmet, so a profile is never reported as met on a requirement nobody checked.
- A profile that is not met leads to REJECTED. The Decision Record carries evidence_profile with profile_id, version, profile_digest (SHA3-256 of the canonical profile), met and the list of unmet requirements.
- Vectors P-001 to P-008 in `tests/golden/mandate_vectors.json`. Python, Rust, Go and TypeScript pass all eight with identical Decision Records.
