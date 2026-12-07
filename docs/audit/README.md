# External audit package

For an independent security and correctness review of the Gravit Verifier.
Decision of the Foundation (4 Dec 2026): the audit takes place **after** the root key
ceremony, so it covers the real trust root and the real registry. This package is
prepared now so that the scope is fixed before any firm is asked.

## 1. Target

| Item | Value |
|---|---|
| Repository | https://github.com/gon-foundation/verifier |
| Frozen tag | `v0.9.0` (7 Dec 2026). Changes from `v0.8.0`: the optional `supersedes` field (re-evaluation, GEVP-14) and the experimental hybrid signature module `hybrid.py` / `hybrid.rs` (feature `pq`), which the kernel does not use. The 60 golden vectors are unchanged. |
| After the ceremony | a new tag that pins the five real root public keys and threshold 3; the audit runs on that tag, the diff to `v0.9.0` is limited to `registry/` |
| Size | Python kernel and registry ~1,300 lines (`gravit_verifier/`), Rust port ~880 lines (`rust/src/lib.rs`), ceremony tool ~260 lines (`tools/ceremony.py`), tests ~830 lines plus 60 golden vectors |

## 2. In scope

1. **Decision kernels**, Python reference (`gravit_verifier/kernel.py`) and Rust port
   (`rust/src/lib.rs`): the state machine, thresholds (θ ≥ 0.7, convergence),
   independence grouping (CANON-IND-004), freshness (CANON-FRS-005), high-impact
   provenance (CANON-PRV-006), signed result (CANON-RES-012).
2. **Canonical JSON** (RFC 8785) and content addressing of Decision Records
   (`decision_id`), identical bytes in both kernels.
3. **Signature verification**: Ed25519 on evidence Records (CANON-SIG-011), strict
   base64 and key-id handling, rejection of malformed Records (`registry.py`).
4. **Registry trust**: 3-of-5 root signatures over the verifier registry
   (`TrustRoot`, `verify_registry_signatures`), revocation, operator grouping.
5. **Ceremony tool** (`tools/ceremony.py`): challenge bytes, proof-of-possession
   check, plain-Ed25519 detection, the encrypted-key fallback (`keygen`, `sign`).
6. **Re-evaluation** (`apply_supersedes`, GEVP-14): only a 16-hex value is recorded; nothing else changes the record.
7. **Parity**: that Python and Rust cannot decide differently on any input.

## 3. Out of scope

- Hosted services (gravitverifier.space API, websites), partner PoCs, adapters.
- The experimental hybrid signature module (`hybrid.py`, `hybrid.rs`): not used for decisions.
- Who may be listed in the registry, and whether two operators are really different
  organisations: the registry is trusted input (`docs/sybil-design.md` §7).
- The truth of evidence content: a valid signature proves who produced a Record, not
  that its θ or result is correct.

## 4. Known limits (stated, not hidden)

- **Relayed provenance** (reported by James He, 30 Oct 2026): an operator that relays
  another operator's evidence under its own provenance creates an apparent second
  root. Declared, the relay merges into one root; undeclared, it reaches *Verified
  Fact*. Vectors `relay_declared_one_root` and `relay_undeclared_known_limit`.
- Independence fields are self-declared; Sybil resistance comes only from the signed
  registry (CONFORMANCE.md, item 1).
- Keys in `tests/golden/` are TEST keys derived from public seeds.

## 5. Evidence already available

| Evidence | Where |
|---|---|
| What is verified, pass by pass | `CONFORMANCE.md` |
| 60 golden vectors, reproduced by both kernels | `tests/golden/vectors.json`, `tools/verify_golden.py` |
| Differential run, 100,000,000 cases, 0 differences (v0.8.0) | `reports/difftest-2026-11-07/` |
| Differential run on v0.9.0: 200,000 cases plus 50,000 with `supersedes`, 0 differences | `reports/difftest-2026-12-07/` |
| Extended differential run on malformed and adversarial input, 100,000,000 cases, 0 differences | `reports/difftest-ext-2026-11-10/` |
| 10,000,000 cases re-run on a second machine, identical | `reports/rerun-2026-11-14/` |
| RFC 8785 member ordering vectors | `tests/golden/jcs_vectors.json` |
| Ceremony dry run, fallback path OK | `reports/ceremony-dry-run-2026-12-04.md` |
| CI on Python 3.10–3.12 and stable Rust | `.github/workflows/ci.yml` |

## 6. Questions for the auditor

1. Can any input make the two kernels produce different Decision Records?
2. Can a single operator reach *Verified Fact* without a second registered,
   non-revoked operator (other than through the documented relay limit)?
3. Can a registry be accepted with fewer than three valid root signatures, or with a
   signature from a key not in the trust root?
4. Is the canonical encoding unambiguous (numbers, Unicode, duplicate members)?
5. Does the ceremony tool ever accept a hash-then-sign or wrapped signature as plain
   Ed25519, or leak key material?

## 7. Deliverables expected

A written report with findings by severity, reproduction steps for each finding, and
a re-check of fixes. The report is published in `reports/` with the auditor's
permission.

See also `docs/audit/threat-model.md`.
