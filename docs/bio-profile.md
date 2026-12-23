# Design note: evidence profiles for biological hypotheses (draft 0.1)

Status: design proposal with an experimental implementation, 22 December 2026. Its three profile members are in the experimental appendix "Evidence Profiles" from draft-gravit-gevp-22; the example profiles are not part of GEVP. Tested by conformance suite 0.4 (vectors BP-001 to BP-014) in Python, Rust, Go and TypeScript. Builds on [evidence-profiles.md](evidence-profiles.md) and the Artifact Statement of draft-gravit-gevp-21.

## Question

When may a claim about a biological hypothesis be called a fact? For example: "knocking out gene X lowers marker Y in model Z". GEVP does not decide whether the biology is right. It decides how the claim may be called, from signed evidence, and writes a record that anyone can recompute. For biology, three things must be fixed in advance: what counts as data, who counts as an independent source, and how many independent confirmations a class of claim needs.

## Mapping

| GEVP | Biology |
|---|---|
| Claim (artifact_id, claimed_state) | A hypothesis in testable form, with the state the use requires |
| Artifact + Artifact Statement (GEVP-21) | Raw data (sequencing reads, mass spectra, clinical tables). The origin, a lab, a core facility or an instrument operator with a registered key, signs the hash of the data, the time of creation and the schema. |
| accepted_schemas (Trust Root) | Recognised data formats and reporting standards |
| Evidence Records | Independent replications and reanalyses; theta is the strength of each result |
| CANON-IND-004 | Another lab and other samples: Records that share an operator or a provenance (sample source, cohort) count as one source |
| Verified Fact | At least the profile's number of independent, converging sources, each on admissible data |

## New profile members

All three are optional members of an evidence profile. A member the implementation does not know makes the profile unmet, so older implementations never report such a profile as met.

| member | rule | unmet message |
|---|---|---|
| artifact_statement_required (boolean) | when true, the request must carry an admissible Artifact Statement | `no admissible artifact statement` |
| accepted_artifact_schemas (non-empty list of distinct non-empty strings) | the statement must be admissible and its schema_id must be in the list; the list narrows the schemas the Trust Root accepts | `artifact schema not accepted by profile` |
| min_independent_operators (integer, at least 1) | the number of independent sources counted by convergence (CANON-NAL-001, `independent_records`; with a registry, by Operator) must be at least this value | `fewer independent sources than profile` |

A malformed value gives `<member> invalid in profile`. Messages appear in the order of the table, after the existing members. A profile that is not met gives REJECTED, as before.

## Example profiles (values are proposals for discussion with domain partners)

**gevp-profile/bio-preclinical/1**: claimed_state Verified Fact; registry_required; artifact_statement_required; accepted_artifact_schemas: the formats of the study; min_independent_operators 2 (the original lab and one independent replication on other samples).

**gevp-profile/bio-clinical/1**: as above with high_impact and min_independent_operators 3. Records carry no patient data, only hashes and results; access to the data stays with its owner (GEVP Privacy Considerations).

## What the vectors show

- BP-001, BP-002: signed data in a listed schema and two independent labs: profile met, Verified Fact.
- BP-003: two labs agree, but the data carries no statement: REJECTED. Agreement without admissible data is not enough.
- BP-004: a schema the Trust Root accepts but the profile does not name: REJECTED.
- BP-005: data changed after signing: the statement is not admissible, the profile is not met.
- BP-006: two labs analysed the same samples (shared provenance): one source, REJECTED.
- BP-007, BP-009: fewer independent sources than the profile asks.
- BP-008: clinical profile with three independent sources: met.
- BP-010 to BP-013: malformed profile values.
- BP-014: a profile without the new members behaves as before.

## Open questions

1. **Provenance of samples is self-reported** (the known limit in GEVP Security Considerations since draft -12). For biology, the provenance of a Record should be signed by whoever knows it: a biobank, a sequencing facility, a supplier of cell lines. Technically this is a further statement type next to the Artifact Statement.
2. **Independence by method.** Two analyses of the same raw data are one source today only if they declare the same provenance. Whether orthogonal methods on the same samples count as independent is a question for GEVP-22.
3. **Preregistration.** A profile could require that the hypothesis was recorded (hashed and timestamped) before the data was created. This needs a second statement and a time comparison; not implemented.

## Biosafety boundary

The verifier checks claims about existing data and writes records; it does not generate protocols, sequences or instructions. A registry under this profile must not accept claims or schemas whose purpose is to enhance the harmfulness or transmissibility of pathogens or toxins, and operators must refuse to act as verifiers for them. This rule belongs to the registry policy of the Trust Root and is stated here so that it is fixed before any registry for biology exists.
