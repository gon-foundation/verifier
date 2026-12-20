# Design note: edge cases of the compromise rule (draft 0.1)

Status: design proposal, 20 December 2026. Not part of GEVP yet. Extends docs/compromise-resumption.md (variant b). No code change until the cases below are agreed; each case becomes a test vector in tests/golden/mandate_vectors.json and is run in all implementations.

## Rule as implemented today

For each suspension_id, let T(s) be the latest event_timestamp among the counted mandate-suspended events with that suspension_id and reason "compromise". A counted mandate-resumed with that suspension_id is excluded unless its key has valid_from later than T(s). An event signed by a key marked revoked in the registry is excluded ("revoked key").

## Cases

| id | case | behaviour today | proposed |
|---|---|---|---|
| D-001 | double compromise in sequence: K1 compromised, suspension S1; K2 registered after S1 resumes S1; K2 compromised, suspension S2 | S2 can be closed only by a key registered after S2; K2 cannot close it | unchanged; vector added |
| D-002 | double compromise overlapping: S1 and S2 both open; K2 (valid_from between S1 and S2) resumes both | S1 closed, S2 stays open: suspended | unchanged; vector added |
| D-003 | two compromise suspensions with the same suspension_id and different timestamps | T(s) is the later one | unchanged; vector added |
| D-004 | attacker holding K1 signs a compromise suspension with the same suspension_id and a far future timestamp | no key qualifies until that time: refusal (fail-closed) until K1 is revoked | see D-006 |
| D-005 | two resumptions of the same suspension_id by different qualifying keys | closed | unchanged; vector added |
| D-006 | **the suspension for compromise was signed by K1, and K1 is then revoked in the registry (step 2 of the procedure)** | the suspension is excluded as "revoked key"; the mandate returns to active **without any resumption** | open question, see below |
| D-007 | **a mandate-revoked signed by K1 before the compromise; K1 is later revoked in the registry** | the revocation is excluded; a revoked mandate returns to active, although MLE section 5.8 says revocation is terminal | open question, see below |

Both reproduced on 20 December 2026 with the Python reference at 484dba6: the suspension of C-001 alone is suspended, and active once its key is marked revoked; vector M-008 is revoked, and active once the key that signed its mandate-revoked is marked revoked.

## Open question for D-006 and D-007

Key revocation in the registry is a boolean without time, so it removes every event the key ever signed, the legitimate ones included. For relaxing events (mandate-resumed) this is right. For tightening events (mandate-suspended, mandate-revoked) it relaxes the state, which contradicts the asymmetry of MLE section 5.9: a tightening event can at worst cause a refusal.

Options:

- (a) Tightening events signed by a revoked key keep counting; relaxing events signed by it do not. A forged tightening event (D-004) then stays and causes a refusal until a new mandate is issued. Fail-closed, consistent with section 5.9.
- (b) The registry carries revoked_from (RFC 3339, under the Trust Root signature, like valid_from). Events with event_timestamp before revoked_from keep counting. Weakness: event_timestamp is set by the signer, so a holder of the compromised key can backdate.
- (c) As (a), and a Trust Root signed statement may withdraw a named forged tightening event. Strongest, but adds a new event type.

Prior art to read and cite before deciding: KERI key event logs and witnessed receipts (ordering that does not rest on the signer's clock); TUF root rotation (thresholds, versioned chain).

## Vectors to add (after decision)

D-001 to D-007, each with the expected mandate_state, counted_events and excluded_events, in Python first, then Rust, Go and TypeScript, then a differential run over the new inputs.
