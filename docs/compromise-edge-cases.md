# Design note: edge cases of the compromise rule (draft 0.1)

Status: decided and implemented (experimental), 20 December 2026: option (c) below, in Python, Rust, Go and TypeScript, with vectors D-001 to D-012. Specified in draft-gravit-gevp-20 (Rule CANON-MND-013, Verifier Registry); a separate draft on key compromise recovery for agent mandates is planned. Extends docs/compromise-resumption.md (variant b).

## Rule before this note

For each suspension_id, let T(s) be the latest event_timestamp among the counted mandate-suspended events with that suspension_id and reason "compromise". A counted mandate-resumed with that suspension_id is excluded unless its key has valid_from later than T(s). An event signed by a key marked revoked in the registry is excluded ("revoked key").

## Cases

| case | situation | before this note | now (vector) |
|---|---|---|---|
| 1 | double compromise in sequence: K1 compromised, suspension S1; K2 registered after S1 resumes S1; K2 compromised, suspension S2 | S2 can be closed only by a key registered after S2; K2 cannot close it | unchanged (D-001, D-002) |
| 2 | double compromise overlapping: S1 and S2 both open; K2 (valid_from between S1 and S2) resumes both | S1 closed, S2 stays open: suspended | unchanged (D-003) |
| 3 | two compromise suspensions with the same suspension_id and different timestamps | T(s) is the later one | unchanged (D-004) |
| 4 | attacker holding K1 signs a compromise suspension with the same suspension_id and a far future timestamp | no key qualifies until that time: refusal (fail-closed) until K1 is revoked | refusal (D-005) until the Trust Root withdraws the forged event (D-006) |
| 5 | two resumptions of the same suspension_id by different qualifying keys | closed | unchanged (D-007) |
| 6 | **the suspension for compromise was signed by K1, and K1 is then revoked in the registry (step 2 of the procedure)** | the suspension is excluded as "revoked key"; the mandate returns to active **without any resumption** | the suspension keeps counting (D-008); a key registered after it resumes (D-009) |
| 7 | **a mandate-revoked signed by K1 before the compromise; K1 is later revoked in the registry** | the revocation is excluded; a revoked mandate returns to active, although MLE section 5.8 says revocation is terminal | the revocation keeps counting: revoked (D-010) |

Both reproduced on 20 December 2026 with the Python reference at 484dba6: the suspension of C-001 alone is suspended, and active once its key is marked revoked; vector M-008 is revoked, and active once the key that signed its mandate-revoked is marked revoked.

## Cases 6 and 7: decision

Key revocation in the registry is a boolean without time, so it removes every event the key ever signed, the legitimate ones included. For relaxing events (mandate-resumed) this is right. For tightening events (mandate-suspended, mandate-revoked) it relaxes the state, which contradicts the asymmetry of MLE section 5.9: a tightening event can at worst cause a refusal.

Options:

- (a) Tightening events signed by a revoked key keep counting; relaxing events signed by it do not. A forged tightening event (D-004) then stays and causes a refusal until a new mandate is issued. Fail-closed, consistent with section 5.9.
- (b) The registry carries revoked_from (RFC 3339, under the Trust Root signature, like valid_from). Events with event_timestamp before revoked_from keep counting. Weakness: event_timestamp is set by the signer, so a holder of the compromised key can backdate.
- (c) As (a), and a Trust Root signed statement may withdraw a named forged tightening event. Strongest, but adds a new event type.

Decision (20 December 2026): option (c), with the withdrawal carried by the registry rather than a new event type, so it rests on the Trust Root threshold signature that already covers valid_from.

Prior art to read and cite: KERI key event logs and witnessed receipts (ordering that does not rest on the signer's clock); TUF root rotation (thresholds, versioned chain).

## Rule now

1. An event signed by a key marked revoked is excluded ("revoked key") unless it is a mandate-suspended or a mandate-revoked. Those two can only cause a refusal (MLE section 5.9), so they keep counting; their signature and the key's operator are still checked.
2. A registry MAY carry withdrawn_mandate_events: a list of SHA3-256 hex digests (lowercase) of the canonical JSON of mandate events, as given to the verifier. It is covered by the Trust Root threshold signature. Any other value rejects the registry. A listed event is excluded with the reason "withdrawn by the Trust Root"; this check comes right after the malformed check. A registry without the member keeps its meaning.
3. The compromise rule of docs/compromise-resumption.md is unchanged.

Effect on earlier vectors: M-012 (a suspension signed by the revoked key of op-revoked) was active and is now suspended. All other M, P and C vectors are unchanged byte for byte. tools/difftest_mandate.py leaves the D vectors out, so both of its modes generate the cases of their published runs.

## Implementation status (experimental)

- Python reference: gravit_verifier/mandate.py (rule), gravit_verifier/registry.py (withdrawn_mandate_events). Rust: rust/src/mandate.rs, rust/src/lib.rs. Go: go/mandate.go, go/verifier.go. TypeScript: ts/src/verifier.ts.
- Vectors D-001 to D-012 in tests/golden/mandate_vectors.json, with the test registries tests/golden/registry_edge.json (adds keys registered at 12:35 and 12:52, withdraws the forged event of D-005 and D-006) and registry_edge_revoked.json (old key v5 revoked). All four implementations reproduce all 46 mandate vectors.
- With rule 1 disabled, M-012, D-008, D-009 and D-010 fail; with rule 2 disabled, D-006 fails. The vectors test both rules.
- Next: a differential run over the new inputs, as for CANON-MND-013.
