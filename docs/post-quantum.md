# Gravit Cryptographic Agility and Post-Quantum Trust Continuity

Version 0.1, 7 December 2026. Status: plan, not implemented.
Basis: verifier `main` (v0.8.0 code), draft-gravit-gevp-12.

## 1. Purpose

A result checked with Gravit today must still be checkable after large quantum computers
exist. This document lists where Gravit uses cryptography now, what a quantum computer
would break, and how each part moves to post-quantum signatures without breaking old
results.

## 2. Inventory today (verified in code)

| Object | Protection today | Where |
|---|---|---|
| Evidence Record | Ed25519 over an 8-line message, domain `gravit-evidence-v1` | `registry.py` `signing_message`; GEVP-12 §4.4 |
| Verifier Registry | detached Ed25519 signatures by root keys, threshold 3 of 5, domain `gravit-registry-v1` | `registry.py`; GEVP-12 §5 |
| key_id | first 16 hex of SHA-256 of the public key | `registry.py` |
| Decision Record | **not signed**; content address `decision_id` = first 16 hex of SHA3-256 over RFC 8785 canonical JSON of all other fields | `kernel.py` `content_id`; GEVP-12 §8 |
| Decision Receipt | Ed25519 over canonical JSON; SHA-256 chain per account | GEVP-12 §9 |
| Daily log roots | RFC 9162 Merkle trees; RFC 3161 timestamps from three authorities | gravitverifier.space #standards |
| Transport | TLS 1.3, classical key exchange only (X25519MLKEM768 not offered, checked with openssl on 6 Dec 2026) | server |

## 3. What a quantum computer would break

- **Ed25519 (all signatures above).** A forger could sign Evidence Records, a Verifier
  Registry or Receipts. This is the main risk.
- **SHA-256 and SHA3-256** stay sound: Grover's algorithm only halves the security level.
- **The Decision Record itself** needs no signature: anyone can recompute it from the
  same inputs. Its trust depends only on the signed inputs (records and registry).
- **Recorded traffic** ("store now, decrypt later") concerns confidentiality, not the
  integrity of results. It matters for private requests to the hosted API.

Observation, not quantum related: `decision_id` keeps 64 bits. It is an identifier;
Receipts bind the full SHA-256 of the exact result. Whether 64 bits suffice under an
adversary who searches for collisions is a question for the external audit (A2).

## 4. Principles

1. **Both signatures, always.** In hybrid mode a signature counts only if the Ed25519 and
   the ML-DSA signature are both valid over the same bytes. No fallback to one.
2. **Same bytes.** Both algorithms sign the identical message; it is built once.
3. **New domain, new version.** Hybrid messages use new domain strings
   (`gravit-evidence-v2`, `gravit-registry-v2`), so a v1 signature can never be presented
   as v2 or the reverse.
4. **The registry binds the keys.** Each verifier entry lists both public keys; the root
   signatures over the registry are the binding. No separate binding document is needed.
5. **Old results stay checkable.** v1 records remain valid as v1; they are never
   relabelled as post-quantum.
6. **Vetted code only.** Implementations from FIPS 204/205 libraries with public test
   vectors; Python and Rust must agree on every vector.

## 5. Proposed profile

| Object | Change |
|---|---|
| Evidence Record | adds `signature_mldsa` (ML-DSA-65, FIPS 204) next to `signature`; registry entry adds the ML-DSA public key; exclusion reasons add `bad_signature_mldsa`, `missing_signature_mldsa` |
| Verifier Registry | each root key becomes a pair (Ed25519 + ML-DSA); a root counts toward the threshold only if both its signatures hold |
| Decision Record | unchanged; records which profile admitted each piece of evidence |
| Decision Receipt | adds an ML-DSA signature from the service |
| Daily log roots | add an SLH-DSA signature (FIPS 205, hash-based, independent of lattice assumptions) |
| Transport | X25519MLKEM768 when the hosting's TLS stack supports it |

Parameter sets (sizes from FIPS 204/205):

| Set | Public key | Signature | Note |
|---|---|---|---|
| ML-DSA-44 | 1,312 B | 2,420 B | NIST category 2 |
| ML-DSA-65 | 1,952 B | 3,309 B | NIST category 3 |
| SLH-DSA-SHA2-128s | 32 B | 7,856 B | slow signing, once a day is enough |

## 6. Trust continuity for history

- Each day's log root gets the SLH-DSA signature and the three RFC 3161 timestamps.
- Before Ed25519 can be broken, all earlier daily roots are **re-sealed**: one new
  hybrid-signed record that lists every old root, timestamped again. Old evidence then
  stays provable by Merkle inclusion into a root that carries post-quantum protection.
- Key rotation goes through a new registry version signed by the roots; the old
  registry and its digest stay published.

## 7. Phases

| Phase | Content | Depends on |
|---|---|---|
| P0 | honest status on the website | done 7 Dec 2026 |
| P1 | code in Python and Rust, test keys, vectors H-001 to H-011 | done 7 Dec 2026; not used by the kernel yet |
| P2 | second root key ceremony with hybrid key pairs (D1) | P1 |
| P3 | hosted service: hybrid receipts, SLH-DSA log roots | P1 |
| P4 | TLS with ML-KEM | hosting provider |
| P5 | GEVP-13 section "Hybrid Signature Profile" | P1 |

## 8. Test vectors (P1, `tests/golden/hybrid_vectors.json`)

| ID | Case | Expected |
|---|---|---|
| H-001 | both signatures valid | admitted |
| H-002 | ML-DSA missing | excluded `missing_signature_mldsa` |
| H-003 | ML-DSA altered | excluded `bad_signature_mldsa` |
| H-004 | Ed25519 altered, ML-DSA valid | excluded `bad_signature` |
| H-005 | both valid but over different messages | excluded `bad_signature_mldsa` |
| H-006 | both signatures over the v1 message | excluded `bad_signature` |
| H-007 | registry: root with only one of its two signatures valid | root not counted; threshold not met |
| H-008 | registry: 2 hybrid roots valid, threshold 2 | accepted |
| H-009 | log root SLH-DSA valid | sealed |
| H-010 | log root SLH-DSA altered | `bad_signature_slhdsa` |
| H-011 | ML-DSA signed with a non-empty context string (`"gravit"`) | excluded `bad_signature_mldsa` |
| H-012 | registry entry lists both keys, signed by 2 roots; record checked with the ML-DSA key from that entry | accepted, record admitted |
| H-013 | as H-012, only the ML-DSA key replaced, signatures kept | registry refused |

Python (`tests/test_hybrid.py`) and Rust (`rust/tests/hybrid.rs`, `cargo test --features pq`)
replay the same file in CI. H-012 and H-013 (`tools/make_binding_vectors.py`) exercise the
key binding of GEVP Section 10.2; they were added on 9 Dec 2026 after an independent review by
Konrad Gruszka noted that the signed registry of H-007/H-008 lists only the Ed25519 key. The libraries were also checked against the official NIST
ACVP sigVer vectors (`tools/acvp_check.py`, report `reports/pq-p1-2026-12-07.md`).

## 9. Libraries (P1)

| Use | Python | Rust |
|---|---|---|
| ML-DSA-65 | `cryptography` >= 51 | RustCrypto `ml-dsa` 0.1.2 |
| SLH-DSA-SHA2-128s | `SLH-DSA` 0.2.5 (pure Python, LGPL-3.0, optional dependency) | RustCrypto `slh-dsa` 0.2.0 |

Both are optional: `pip install "gravit-verifier[pq]"`, `cargo test --features pq`.
No library listed here has had an independent audit for this use; that belongs to A2.

## 10. Not claimed

- No post-quantum protection is in use in Gravit today. The P1 code is tested but not
  wired into the kernel, the registry in use or the hosted service.
- Hybrid signatures protect who signed; they do not make evidence content true.

## 11. Decisions (7 December 2026)

- **D1.** The first root key ceremony uses Ed25519 only. Hybrid root keys (Ed25519 +
  ML-DSA) follow in a later ceremony, after P1.
- **D2.** ML-DSA-65 (NIST category 3).
- **D3.** This document is published in the verifier repository.
