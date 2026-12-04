# Threat model (for the external audit)

What the verifier must withstand, what it trusts, and what it does not claim.

## Assets

1. **Decisions**: a Decision Record must be the same for everyone who recomputes it.
2. **The trust root**: five root public keys, threshold 3, pinned in a release.
3. **The registry**: which verifier keys exist, their operators, revocation.

## Trusted

- The pinned trust root in the release the relying party runs.
- The holders' custody of their root keys (`docs/root-key-custody.md`).
- The cryptographic primitives (Ed25519, SHA-256, SHA3-256) and the `cryptography`
  and `ed25519-dalek` libraries.

## Adversaries and what they try

| Adversary | Attempt | Expected result |
|---|---|---|
| A single evidence producer | many Records under invented `verifier_id`s or provenance strings | counted as one source; no *Verified Fact* |
| A registered operator | two keys of its own | grouped by registry `operator`; one source |
| A forger | Record signed by an unregistered or revoked key | excluded with a reason |
| A tamperer | changes a Record after signing | signature fails; excluded |
| A malformed-input attacker | wrong JSON types, missing members, odd numbers, Unicode edge cases | excluded as `malformed` in both kernels; never counts; no divergence |
| A registry forger | registry with fewer than 3 valid root signatures | rejected |
| A stale replayer | old evidence | demoted by the freshness policy where it applies |
| A relaying operator | relays another operator's evidence as its own | **known limit**: undeclared relay can reach *Verified Fact* (documented, vector kept) |
| A device or tool error | non-plain Ed25519 signatures at the ceremony | rejected by `tools/ceremony.py verify` |

## Not claimed

- That evidence content is true.
- That two registered operators are independent organisations in reality.
- Protection if three root keys are compromised: that is the custody threshold.
