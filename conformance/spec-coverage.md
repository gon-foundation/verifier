# Specification coverage: every requirement of draft-gravit-gevp-20

Audit of 21 December 2026; rows 14, 18 and 19 closed the same day (suite 0.2); rows 1 and 31 to 33 closed by draft-gravit-gevp-21 (suite 0.3). Each normative keyword (MUST, MUST NOT, SHALL, SHALL NOT, REQUIRED) in the body of
`ietf/draft-gravit-gevp-20.xml` is one row: 39 rows (the five keywords in "Conventions and Terminology" are not
requirements). For each row: where the four implementations (Python, Rust, Go, TypeScript) implement it and what
tests it. Line numbers refer to the XML source.

Why this audit: `tools/trace_requirements.py` showed that CANON-VAL-002 never decides an outcome
(CONFORMANCE.md, section 3, item 10). The four implementations agree with each other there, but not with the
text of the draft. Agreement between implementations is not conformance to the specification; this table
checks the specification itself, requirement by requirement.

## Status classes

| Class | Meaning | Rows |
|---|---|---|
| A | Implemented in all four, tested by gevp-conformance vectors | 24 |
| B | Implemented in all four, tested outside the suite (own tests, differential runs, code inspection) | 6 |
| C | Implemented only in part: not in every implementation, or not in every case the text names | 3 |
| D | Not implemented, or the text describes something the implementations do not model | 0 |
| E | Obligation of a deployment or operator, not of the decision code | 7 |
| F | Editorial: binds later revisions of the draft | 1 |

## Table

| # | Line | Requirement (short) | Class | Where / what tests it |
|---|---|---|---|---|
| 1 | 146 | Every state transition MUST be explicit and logged | A | Closed by GEVP-21: the text no longer asks for a transition log; the Decision Record shows which state conditions held (`artifact_admissibility`, counted Records, convergence). Was D: a stateless verifier keeps no log. |
| 2 | 209 | No Verified Fact unless two independent sources with counted true Records | A | CANON-NAL-001, convergence; core vectors |
| 3 | 213 | A counted false Record MUST prevent a Verified Fact | A | CANON-RES-012; `core/result_false_*` |
| 4 | 223 | Decision Record MUST list record_id of counted false and null Records | A | `contradicting_records`, `no_verdict_records` in all four. Correction, 23 Dec 2026: this row said A too early. Until suite 0.6 the lists were left out whenever the gates did not reach Verified Fact (issue #33), and no vector covered that; RS-001 to RS-010 do |
| 5 | 239 | Text fields MUST NOT contain line breaks | B | All four reject (`registry.py`, `lib.rs`, `verifier.go`, `verifier.ts`); no suite vector |
| 6 | 285 | Trust Root threshold MUST be more than half of the root keys | B | All four; own tests (outside the decision kernel) |
| 7 | 286 | Registry accepted only with threshold valid root signatures | B | All four; own tests |
| 8 | 324 | Without a registry, nothing above Probabilistic Assessment | A | CANON-SIG-011; `core/no_registry_*` (12 cases) |
| 9 | 326 | Without a registry, the Decision Record MUST state that signed evidence could not be evaluated | A | `registry: false` under CANON-SIG-011 in every decision without a registry, in all four, since suite 0.6; RS-011 to RS-014 (was C: stated only when the gates reached Verified Fact) |
| 10 | 339 | Excluded Records MUST be listed with their reason | A | `excluded_evidence`; screening vectors |
| 11 | 353 | A missing or invalid verifier_id MUST NOT make a signed Record inadmissible | A | GHSA-8m5r-qjj5-7697; 4 vectors |
| 12 | 368 | Freshness: both values MUST be valid if either is present | A | CANON-FRS-005; 56 cases with a freshness context |
| 13 | 369 | Every counted Record MUST satisfy the freshness window | A | as row 12 |
| 14 | 593 | An evaluated refusal and a claim that could not be evaluated MUST NOT be presented as the same | A | `evaluation_result` in all four; suite 0.2 compares it for all 119 cases (was C: Python only) |
| 15 | 607 | Decision Record computed from the inputs alone | B | Code inspection: no clock, randomness or network in any of the four; differential runs |
| 16 | 609 | No own clock, network, randomness or kept state | B | as row 15 |
| 17 | 614 | A third party MUST obtain the same Decision Record, decision_id included | A | Every suite case compares the whole record, decision_id included |
| 18 | 627 | Evaluation result "evaluated" or "not_evaluable" MUST be made available | A | as row 14 (was C) |
| 19 | 634 | Refusal and incomplete check MUST NOT share a value | A | as row 14 (was C) |
| 20 | 681 | supersedes MUST be the decision_id of an earlier record for the same artifact | E | Caller's obligation; a stateless verifier cannot check it |
| 21 | 683 | Only 16 lowercase hex characters accepted for supersedes | A | All four; 4 vectors |
| 22 | 734 | A later revision adding a rule MUST state its position in the order | F | Editorial |
| 23 | 911 | Hybrid Record admitted only if both signatures verify | C | Python and Rust; 13 hybrid vectors outside the suite; not in Go, TypeScript |
| 24 | 913 | Hybrid Record MUST NOT be admitted on Ed25519 alone | C | as row 23 |
| 25 | 1017 | A deployment tolerating more faults MUST state it in its policy | E | Deployment policy |
| 26 | 1116 | Keys MUST be revoked when compromise is suspected | E | Operator; `registry/POLICY.md` |
| 27 | 1131 | Deployments MUST NOT rely on C_manip > 2 C_val | E | Deployment |
| 28 | 1137 | COMMITTED as basis for a Verified Fact MUST use a registry | A | Also enforced in code: SIG-011 caps without a registry (row 8) |
| 29 | 1160 | A salt shared across Artifacts MUST NOT be used | E | Deployment; the verifier cannot see salts |
| 30 | 1170 | Checking a decision MUST NOT require contacting any party | B | Design; rows 15 to 17 |
| 31 | 1365 | A RAW Artifact MUST NOT be treated as admissible evidence | A | GEVP-21: a statement that is given but not admissible gives REJECTED whatever Records are given; `AS-007` to `AS-018` (was D) |
| 32 | 1370 | RAW to VALIDATED only after provenance, integrity (SHA3-256), freshness and interpretability are confirmed | A | GEVP-21 Artifact Statement: signature of a registered key, SHA3-256 computed over `artifact_content`, freshness window, `accepted_schemas`; one vector per failing check (was D) |
| 33 | 1386 | A VALIDATED Artifact MUST NOT be classified above Speculative Claim | A | CANON-VAL-002 revision 2.0: an admissible statement alone gives Speculative Claim, also when Verified Fact is claimed (`AS-001` to `AS-004`; switching the rule off changes these four) (was D) |
| 34 | 1404 | The theta threshold and its calibration MUST be documented | E | Deployment |
| 35 | 1411 | A single Record MUST NOT satisfy Verified Fact | A | CANON-VER-003, NAL-001 |
| 36 | 1433 | Independence criteria at least as strict as VEDS Section 4.6.2 | C | The grouping of the convergence section is implemented; no document compares it with VEDS 4.6.2 |
| 37 | 1436 | Criteria MUST be documented in a VEDS Conformance Statement | E | Published: `conformance/veds-conformance-statement.md`, items (a) to (e) of VEDS Section 5.2, with the 12 year retention of the hosted deployment |
| 38 | 1445 | RAW or VALIDATED Artifacts MUST NOT be treated as COMMITTED | A | CANON-NAL-001 |
| 39 | 1448 | Only Convergence over independent Records reaches COMMITTED | A | CANON-NAL-001, IND-004 |
| 40 | GEVP-22, "Independence and Convergence" | With a registry, no Verified Fact if counted Records carry different integrity_hash values | A | New in the text of draft-gravit-gevp-22, applied since v0.7.0 (issue #39); CANON-SIG-011, `core/integrity_hash_mismatch_caps` |
| 41 | GEVP-23, "The Signed Result" | A claimed state is not SUCCESS if counted Records say false and none says true | A | CANON-RES-012; SP-002 to SP-004, SP-006, RS-001, RS-012 |

## Further observations

- **The mandate section (CANON-MND-013) and the compromise rules contain no BCP 14 keyword.** They are
  written as a description of an algorithm ("an event is excluded if ..."). The implementations follow it and
  46 vectors test it, but the normative force of the text is weaker than that of the rest of the draft. The
  same holds for the rules of `draft-gravit-agent-key-compromise-00`.
- **Rows 1 and 31 to 33 formed one gap** and are closed by draft-gravit-gevp-21: the code follows the text
  (an Artifact Statement signed by the origin, CANON-VAL-002 revision 2.0), and the text of the state machine
  follows what a stateless verifier can show. Without a statement every Decision Record, decision_id included,
  is unchanged; 20 vectors (`tests/golden/artifact_vectors.json`) and a differential run cover the new input.
- **Rows 14, 18 and 19** were found in class C (the evaluation result existed only in the Python reference) and are closed
  in the same change: Rust, Go and TypeScript implement it, and suite 0.2 tests it. The Python definition was corrected to
  the text at the same time: without a registry, only a claim that needs the registry is "not_evaluable".
- **Rows 23 and 24:** the hybrid profile is optional in the draft, so its absence in Go and TypeScript is
  allowed. An implementation that claims the hybrid profile must implement both rows.

## What follows from this table

1. No D rows remain: rows 1 and 31 to 33 are closed by GEVP-21, row 37 by the VEDS Conformance Statement (class E).
2. The remaining C rows: row 36 needs a document; rows 23 and 24 concern the optional hybrid profile. Row 9 is
   closed by suite 0.6.
3. B rows that can be tested by input (row 5) get suite vectors in the next suite version.
4. The E rows go into a deployment checklist, so that operators see their obligations in one place.
