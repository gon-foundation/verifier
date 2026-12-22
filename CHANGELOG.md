# Changelog

The current numbers (release, vectors, draft, keys) are in [STATUS.md](STATUS.md).

## Unreleased

- **Evidence profile members for evidence from data (bio profile, experimental); gevp-conformance suite 0.4.** Three optional members of an evidence profile: `artifact_statement_required` (an admissible Artifact Statement must be given), `accepted_artifact_schemas` (its schema_id must be one the profile names) and `min_independent_operators` (at least N independent sources as counted by CANON-NAL-001). Unmet messages follow the existing ones in this order. Implemented in Python (`mandate.py`, `kernel.py`), Rust, Go and TypeScript; 14 vectors BP-001 to BP-014 (`tests/golden/bio_profile_vectors.json`, TEST registry `registry_bio.json` with example schema names); suite 0.4 has 153 cases and all four implementations pass it. The 139 earlier cases and all requests without these members are unchanged. Design note with mapping, open questions and the biosafety boundary: `docs/bio-profile.md`. Not draft text yet.
- **Artifact Statement and CANON-VAL-002 revision 2.0 (draft-gravit-gevp-21); gevp-conformance suite 0.3.** Closes rows 1 and 31 to 33 of `conformance/spec-coverage.md`: the draft required the RAW to VALIDATED transition to confirm provenance, integrity, freshness and interpretability of the Artifact, but no implementation had them as input, and CANON-VAL-002 decided no outcome. New optional context members `artifact_statement` (artifact_id, content_sha3_256, created, schema_id, key_id, signature over "gravit-artifact-v1" and four lines, signed by the origin with a registry key) and `artifact_content` (Base64); registries may carry `accepted_schemas`, signed by the Trust Root. Checks in order: no_registry, malformed, artifact_mismatch, unknown_key, revoked_key, bad_signature, integrity, stale, schema_not_accepted. An admissible statement grants Speculative Claim without any Record; one that is given but not admissible gives REJECTED whatever Records are given; the Decision Record then carries `artifact_admissibility`. Without a statement every Decision Record and decision_id is unchanged. Implemented in Python (`gravit_verifier/artifact.py`), Rust (`rust/src/artifact.rs`), Go (`go/artifact.go`) and TypeScript; 20 vectors AS-001 to AS-020 (`tests/golden/artifact_vectors.json`, TEST registry `registry_artifact.json`); suite 0.3 has 139 cases and all four implementations pass it. The requirement table now shows VAL-002 detected by 4 vectors and the statement checks by 12. Binding CANON-VAL-002 version 2.0 (its description, and so every reverse_trace, is unchanged). Differential run of 1,000,000 cases (`tools/difftest_artifact.py`, `reports/difftest-artifact-2026-12-21/`): all four identical. Text: `ietf/draft-gravit-gevp-21.xml`.
- **gevp-conformance suite 0.2: the evaluation result in all four implementations.** The specification coverage audit (`conformance/spec-coverage.md`: each of the 39 MUST and MUST NOT of draft-gravit-gevp-20 against the code of the four implementations) found that the Result Vocabulary ("evaluated" or "not_evaluable", with reasons) is a MUST of the draft but existed only in the Python reference (`explain.py`). New `evaluation_result` in Python (`kernel.py`), Rust, Go and TypeScript; the replay contract prints it as `evaluation`, and suite 0.2 compares it for every case (`conformance/evaluation-0.2.json`; 112 evaluated, 7 not_evaluable). The Python definition is corrected to the text: without a registry a claim is "not_evaluable" only when a rule needed for the claimed state requires the registry (a claimed Verified Fact, or a mandate named in the context), no longer for every claim. Decision Records and decision_ids are unchanged; suite 0.1 stays as published. An implementation that always reports "evaluated" fails 7 cases; one that reports "not_evaluable" for every request without a registry fails 6.
- **Specification coverage audit (`conformance/spec-coverage.md`).** 39 requirements: 14 implemented in all four and tested by suite vectors, 6 implemented and tested outside the suite, 7 in part, 5 not implemented, 6 obligations of deployments, 1 editorial. The open rows: the Artifact state machine and its admissibility step (RAW, VALIDATED, rows 1 and 31 to 33, which include CANON-VAL-002), the statement required without a registry (row 9), the VEDS Conformance Statement (rows 36 and 37), the hybrid profile outside Python and Rust (rows 23 and 24, optional profile).
- **Known property: CANON-VAL-002 never decides an outcome** (CONFORMANCE.md, section 3, item 10). Found by the requirement table of gevp-conformance 0.1: VAL-002 holds under the same condition as CANON-VER-003, which ranks higher. No code or vector change; a separate condition for VALIDATED is planned for a later draft revision.
- **gevp-conformance suite 0.1 (`conformance/`).** `conformance-test --impl=python|rust|go|ts|all`, or `--impl-cmd` for any implementation with the replay contract of the new `tools/replay.py`, runs 119 cases (65 core, 46 mandate, 4 revision vectors with two decisions each) and prints "passes gevp-conformance suite version 0.1" only if every Decision Record equals the expected one, `decision_id` included. `conformance/suite-0.1.json` pins the vector files by sha256. All four implementations pass. A broken implementation (SUCCESS reported as DEGRADED) fails 48 of the 119 cases.
- **Requirement-to-vector table (`conformance/requirements.md`, `tools/trace_requirements.py`)**, built by switching each rule off in the Python reference. It shows three gaps: no vector detects the absence of CANON-VAL-002; CANON-IND-004 as a separate constraint never changes an outcome, because convergence already counts only independent sources (switching independence off there is detected by 8 vectors); CANON-NSD-007 is informative.
- **Docker image (`conformance/Dockerfile`)** with all four implementations and their toolchains: the suite and the differential runs behind claims A-007 and A-008 repeat with Docker alone. CI job `conformance-docker` builds it and runs the suite and one A-008 seed in it.
- **Fix: key revocation no longer lifts a suspension or a mandate revocation (docs/compromise-edge-cases.md).** The registry marks a key revoked without a time, so every event the key had signed was excluded, the legitimate ones included. An operator that suspended a mandate for compromise with its old key and then had that key revoked, as the compromise procedure asks, made the mandate active again without any resumption; a mandate revoked with a key that was later revoked became active again, although revocation is terminal. Now mandate-suspended and mandate-revoked signed by a revoked key keep counting (they can only cause a refusal); every other event of a revoked key is excluded as before. Found while writing edge-case vectors for the compromise rule, 20 Dec 2026; reproduced with the Python reference at 484dba6. Experimental code, not in a release.
- **Withdrawal by the Trust Root.** A registry may list `withdrawn_mandate_events` (SHA3-256 digests of canonical events); a listed event is excluded as "withdrawn by the Trust Root". It removes a forged suspension that a holder of a compromised key signed.
- **Vectors D-001 to D-012** (double compromise, forged and withdrawn suspensions, events of revoked keys), registries `registry_edge.json` and `registry_edge_revoked.json`; 46 mandate vectors, reproduced by Python, Rust, Go and TypeScript. M-012 changes from active to suspended; all other earlier vectors are byte-identical.

## v0.9.1 (14 Dec 2026)

- **Security fix, GHSA-8m5r-qjj5-7697 (reported by James He, 14 Dec 2026).** With a registry, a signed Record was excluded as `malformed` when its `verifier_id` was missing or not a string, although `verifier_id` is not part of the signing message. Anyone relaying a request could remove it from a signed `result: false` Record and so lift its veto: two true Records plus that Record gave Verified Fact instead of Probabilistic Assessment. Now, with a registry, `malformed` means only that the signing message cannot be formed (GEVP Section 6); `verifier_id` is ignored for that check, and Records without a string `verifier_id` share the identity `""` for CANON-IND-004 in all four implementations. Without a registry nothing changes. 5 new golden vectors (`verifier_id_*`, 65 in total; the 60 earlier ones byte-identical); the code before the fix fails 4 of them in Python and Rust. `tools/difftest_ext.py` keeps the 60 vectors of v0.9.0 as its base set, so a seed generates the same cases as before; on seeds 30001 to 30012 Python and Rust remain identical, and the fix changes the decision in about 1 % of those mutated cases, all of them Records with a missing or non-string `verifier_id`.
- **Extended differential run of 9 to 10 Dec 2026** (`reports/difftest-ext-2026-12-10/`): 100,000,000 new cases (seeds 30001 to 40000), Python and Rust identical on all of them; 300,000,000 identical cases across the three runs. New `tools/difftest_runner.py` runs a seed range in parallel and writes one line per seed.
- **Hybrid key binding vectors H-012, H-013** (`tools/make_binding_vectors.py`): a registry entry with both the Ed25519 and the ML-DSA-65 key, signed by two roots, and the same registry with only the ML-DSA-65 key replaced (refused). Exercises GEVP Section 10.2. H-001 to H-011 are byte-identical. Prompted by an independent review by Konrad Gruszka.
- **TypeScript port** (`ts/`, Node.js 22.18+, no runtime dependencies): a fourth implementation. Same vectors as Go; identical to the Rust port on the same 200,000 + 50,000 cases (`reports/difftest-ts-2026-12-07/`). CI job `typescript` (tsc type check, node --test). The hybrid module is not ported.
- **Go port** (`go/`, standard library only): a third implementation. Reproduces the 60 golden vectors, R-001 to R-004 and the canonical-JSON vectors; identical to the Rust port on 200,000 mutated cases and 50,000 cases with `supersedes` (`reports/difftest-go-2026-12-07/`). CI job `go`. The hybrid module is not ported.

## v0.9.0 (7 Dec 2026)

Specified in draft-gravit-gevp-14. The 60 golden vectors and their `decision_id`s are unchanged from v0.8.0.

- **Re-evaluation over time (GEVP-14, CANON-NSD-007).** Optional `context.supersedes`: the `decision_id` of the earlier decision on the same artifact that this one replaces. The record then carries `supersedes`; a malformed value is not recorded and the reason says so. Without the key, records and their `decision_id`s are unchanged: all 60 golden vectors are byte-identical. 4 new vectors R-001 to R-004 (`tests/golden/revision_vectors.json`, second TEST registry `registry_revised.json` with v2 revoked), reproduced by Python and Rust. [docs/re-evaluation.md](docs/re-evaluation.md).
- **Hybrid signature profile, phase P1** (experimental, not used for decisions): `gravit_verifier/hybrid.py` and `rust/src/hybrid.rs` (feature `pq`), Ed25519 + ML-DSA-65 for Records and registry roots, SLH-DSA-SHA2-128s for daily log roots; 11 vectors H-001 to H-011. Plan: [docs/post-quantum.md](docs/post-quantum.md). Specified in draft-gravit-gevp-13, Section 10.
- **Parity before release:** 200,000 mutated cases and 50,000 cases with `supersedes` values, Python and Rust identical (`reports/difftest-2026-12-07/`).
- **STATUS.md**, generated by `tools/make_status.py` and checked in CI; version history moved here from the README.

## v0.8.0 (2 Dec 2026)

### Changed behaviour
- **Malformed Records are excluded, identically in Python and Rust.** A Record is well formed when every text member is a string, `theta` is a finite number (not a boolean) and `result` is `true`, `false` or `null`. Otherwise it is excluded with reason `malformed` before any other check and never counts. Unknown members are ignored; a non-string `record_id` is reported as `null`. Found by the extended differential test (1,089 of 5,000 cases disagreed before; 5,000 of 5,000 identical after).

### Added
- **Interop with verdict records** ([draft-wright-verdict-record-03](https://datatracker.ietf.org/doc/draft-wright-verdict-record/)): six check-run verdict records over published golden vectors. Reference checker: 3 released, 1 refused (result not reproduced), 2 refused by Section 2.1 (non-BMP member names). Finding: a rule over JSON must state how numbers are read.
- **Offline ceremony tools:** `tools/ceremony.py` (Ed25519 keygen with encrypted PKCS#8, sign) and `docs/holder-guide.md` for root key holders.
- **Test vectors:** canonical JSON with non-ASCII member names (RFC 8785, UTF-16 order), checked in Python and Rust; 4 coverage vectors for outcome classes no golden vector reached (60 in total, the 56 earlier ones unchanged); 2 vectors that keep the provenance relay limit visible (reported by James He).
- **Differential testing:** `tools/difftest.py`, `tools/difftest_ext.py`, `rust/examples/replay.rs`.

### Reports
- 100,000,000 of 100,000,000 DecisionRecords identical, Python vs Rust (`reports/difftest-2026-11-07/`).
- Extended run of 100,000,000 cases outside the golden-vector mutations.
- Re-run of 1,000 published seeds (10,000,000 cases) on a second machine: all identical.

### Organisation
The repository moved on 8 Nov 2026 from `gravit-open-network-foundation` to `gon-foundation`; old links redirect.

**Full changes:** https://github.com/gon-foundation/verifier/compare/v0.7.0...v0.8.0

## v0.7.0 (25 Oct 2026): changes from an external review

An external reviewer replayed v0.6.0 at commit 41a22510 in Python and Rust and reported four points; all four were confirmed and fixed.

- **One content per decision.** Records counted towards a *Verified Fact* must carry the same `integrity_hash`; otherwise `CANON-SIG-011` caps the state at *Probabilistic Assessment* and says why. Before, Records about different content could reach *Verified Fact* together (GEVP Safety Property 2 assumes one hash). `examples/artifact_signed.json` now uses one hash.
- **Excluded Records never count.** With a registry, every rule (state gates, independence, freshness, provenance, signed result) counts only the admissible Records, as GEVP Section 6 says. Before, the first convergence check still saw excluded Records, so one unsigned Record could block a *Verified Fact*.
- **`decision_id` uses RFC 8785 (JCS).** Keys sorted by UTF-16 code units, numbers formatted as ECMAScript does (`1` not `1.0`, `1e-7` not `1e-07`). An independent implementation can now reproduce every id with any JCS library. All ids change.
- **`theta` is never coerced.** A `theta` that is not a finite JSON number (for example the string `"0.85"` or `true`) makes the Record malformed: excluded with that reason, in Python and Rust alike, with or without a registry. The CLI no longer converts strings to numbers.
- 54 golden vectors (7 new). Outcomes of the 47 earlier vectors are unchanged except `not_high_impact_missing_hash_ok` (two different hashes, now *Probabilistic Assessment*); 6 signed-evidence vectors keep their outcome with a shorter reason, because the excluded Record no longer reaches the convergence check.

## v0.6.0 (13 Oct 2026)

- **Fix: the signed `result` is now applied** (`CANON-RES-012`). Up to v0.5.0 the kernel ignored it, so records signed with `result=false` or `null` counted towards a *Verified Fact*. Now `true` = supports, `false` = contradicts (blocks *Verified Fact*), `null` = no verdict (not support); the decision keeps the ids of contradicting and verdict-less records. Reported and reproduced by Iman Schrock (EMILIA Protocol). Details: [docs/signed-result.md](docs/signed-result.md).
- 47 golden vectors (7 new for the signed result). The outcomes and reasons of the 40 earlier vectors are unchanged; their `decision_id`s change because the decision now lists one more rule.

## v0.5.0

- The verifier registry must be signed by at least `threshold` root keys of a pinned trust root (`TrustRoot`, `--trust-root`); the trust root itself must require more than half of its keys. Procedure: `docs/root-key-custody.md`; holders: `registry/ROOT_KEYS.md`.
- DecisionRecord gains `trust_root_digest` and `artifact_id`; `decision_id` is now a content hash (same inputs → same id), not time-based.
- Freshness Bound policy for CANON-FRS-005 via `context.evaluation_time` + `context.freshness_max_age_seconds`.
- CLI exit code `3` for `DEGRADED` (was `0`).
- 40 golden vectors (7 new for freshness).

## v0.4.0

- `CANON-SIG-011` + `gravit_verifier/registry.py` — Records carry `key_id` and an Ed25519 `signature`; only Records signed by registered, non-revoked keys count toward `Verified Fact`, and keys of one operator count as one source. Design: `docs/sybil-design.md`; registry key custody: `docs/root-key-custody.md`.
- DecisionRecord gains `excluded_evidence` (record + reason) and `registry_digest`.
- 33 golden vectors (10 new for signed evidence), reproduced by Python and Rust.

## v0.3.0

- `tests/golden/` + `tools/` — language-neutral golden vectors generated from this Python kernel (`python tools/make_golden.py`, replay with `python tools/verify_golden.py`).
- `rust/` — Rust port; `cd rust && cargo test` reproduces all golden vectors. Python remains the reference; see `CONFORMANCE.md`.
- `CONFORMANCE.md` — what was and was not verified, plus observed weaknesses of the reference kernel.
