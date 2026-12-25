// TypeScript port of gravit_verifier/kernel.py and registry.py (Python is the
// reference; Rust and Go ports in ../rust and ../go).
//
// It conforms only while `npm test` reproduces every vector in ../tests/golden:
// vectors.json, revision_vectors.json and jcs_vectors.json. Node.js 22.18 or
// later; no runtime dependencies (node:crypto for Ed25519, SHA-256, SHA3-256).
// The experimental hybrid profile (hybrid.py) is not ported.

import { createHash, createPublicKey, verify as cryptoVerify } from "node:crypto";

/** A JSON number with the exact text it was written as (1 and 1.0 differ for integer fields). */
export class JNum {
  readonly value: number;
  readonly source: string;
  constructor(value: number, source: string) {
    this.value = value;
    this.source = source;
  }
}

export type Json = null | boolean | string | number | JNum | Json[] | { [k: string]: Json };
type Obj = { [k: string]: Json };

/** JSON.parse that keeps the source text of every number (needs Node 21+). */
export function parseJSON(text: string): Json {
  return JSON.parse(text, (_k, v, ctx?: { source?: string }) =>
    typeof v === "number" ? new JNum(v, ctx?.source ?? String(v)) : v);
}

const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v) && !(v instanceof JNum);
const strOr = (v: unknown): string => (typeof v === "string" ? v : "");
const U64_MAX = (1n << 64n) - 1n;

/** serde_json as_u64: an integer written without fraction or exponent. */
function exactUint(v: unknown): bigint | null {
  if (!(v instanceof JNum) || !/^(0|[1-9][0-9]*)$/.test(v.source)) return null;
  const n = BigInt(v.source);
  return n <= U64_MAX ? n : null;
}

export const STATES = ["RAW", "VALIDATED", "Speculative Claim", "Probabilistic Assessment", "Verified Fact"] as const;
/** Index into STATES: 0 RAW ... 4 Verified Fact. */
export type Epistemic = 0 | 1 | 2 | 3 | 4;
const FACT: Epistemic = 4;
const PROBABILISTIC: Epistemic = 3;

export function epistemicFromName(s: string): Epistemic | null {
  const i = (STATES as readonly string[]).indexOf(s);
  return i < 0 ? null : (i as Epistemic);
}

export interface Evidence {
  recordId: string; verifierId: string; timestamp: string; provenance: string;
  integrityHash: string; keyId: string; signature: string;
  theta: number; thetaIsNumber: boolean;
  result: Json | undefined;
  wellFormed: boolean;
  wellFormedSigned: boolean; // without verifier_id, which is not signed (GHSA-8m5r-qjj5-7697)
  reportedId: string | null;
}

/** Mirrors Evidence::from_value (Rust) and record_is_well_formed (Python). */
export function evidenceFromValue(v: Json): Evidence {
  const m = isObj(v) ? v : null;
  const get = (k: string): Json | undefined => (m ? m[k] : undefined);
  const textOK = (k: string, required: boolean): boolean => {
    if (!m) return false;
    if (!(k in m)) return !required;
    return typeof m[k] === "string";
  };
  const t = get("theta");
  const isNumber = t instanceof JNum;
  const theta = isNumber ? t.value : 0;
  const thetaOK = isNumber && Number.isFinite(theta);
  const r = get("result");
  const resultOK = r === undefined || r === null || typeof r === "boolean";
  let wfs = m !== null && thetaOK && resultOK;
  for (const k of ["record_id", "timestamp", "provenance", "integrity_hash"]) wfs = wfs && textOK(k, true);
  for (const k of ["key_id", "signature"]) wfs = wfs && textOK(k, false);
  const wf = wfs && textOK("verifier_id", true);
  const rid = get("record_id");
  return {
    recordId: strOr(rid), verifierId: strOr(get("verifier_id")), timestamp: strOr(get("timestamp")),
    provenance: strOr(get("provenance")), integrityHash: strOr(get("integrity_hash")), keyId: strOr(get("key_id")),
    signature: strOr(get("signature")), theta, thetaIsNumber: isNumber, result: r, wellFormed: wf, wellFormedSigned: wfs,
    reportedId: typeof rid === "string" ? rid : null,
  };
}

function tier(state: string): number {
  return ({ RAW: 0, VALIDATED: 1, VERIFIED: 2, COMMITTED: 3 } as Record<string, number>)[state] ?? -1;
}

function at(v: Json | undefined, ...keys: (string | number)[]): Json | undefined {
  for (const k of keys) {
    if (typeof k === "number") v = Array.isArray(v) ? v[k] : undefined;
    else v = isObj(v) ? v[k] : undefined;
  }
  return v;
}

const kindOf = (b: Json): string => (typeof at(b, "kind") === "string" ? (at(b, "kind") as string) : "state_gate");
const rid = (b: Json): string => strOr(at(b, "requirement_id"));

// ---------------------------------------------------------------------------
// Verifier registry and signed evidence (CANON-SIG-011); mirrors registry.py
// ---------------------------------------------------------------------------

/** validFrom: optional registry valid_from (docs/compromise-resumption.md), kept as text. */
interface RegisteredKey { publicKey: Buffer; operator: string; revoked: boolean; validFrom: string | null }

export interface Registry {
  keys: Map<string, RegisteredKey>;
  digest: string;
  trustRootDigest: string;
  signers: string[];
  /** SHA3-256 hex digests of mandate events the Trust Root withdrew (docs/compromise-edge-cases.md). */
  withdrawnMandateEvents?: Set<string>;
  /** GEVP-21: schema identifiers an Artifact Statement may name (CANON-VAL-002). */
  acceptedSchemas?: Set<string>;
  /** registry_serial (docs/registry-rollback.md); absent or null if the registry has none. */
  serial?: number | null;
  /** registry_expires in seconds since 1970; absent or null if the registry has none. */
  expires?: number | null;
}

export interface TrustRoot { keys: Map<string, Buffer>; threshold: number; digest: string }

const sha256Hex = (b: Uint8Array): string => createHash("sha256").update(b).digest("hex");

/** Canonical padded standard base64 only. */
function b64decodeStrict(s: string): Buffer | null {
  const raw = Buffer.from(s, "base64");
  return raw.toString("base64") === s ? raw : null;
}

function publicKeyEntries(entries: Json | undefined, what: string): { kid: string; pk: Buffer; v: Obj }[] {
  if (!Array.isArray(entries)) throw new Error(`'${what}' must be a list`);
  const out: { kid: string; pk: Buffer; v: Obj }[] = [];
  const seenIds = new Set<string>(), seenPk = new Set<string>();
  entries.forEach((v, i) => {
    if (!isObj(v)) throw new Error(`${what}[${i}] must be an object`);
    const pk = typeof v.public_key === "string" ? b64decodeStrict(v.public_key) : null;
    if (!pk || pk.length !== 32) throw new Error(`${what}[${i}].public_key must be base64 of 32 bytes`);
    const kid = sha256Hex(pk).slice(0, 16);
    if (v.key_id !== kid) throw new Error(`${what}[${i}].key_id does not match its public_key`);
    const hexPk = pk.toString("hex");
    if (seenIds.has(kid) || seenPk.has(hexPk)) throw new Error(`${what}[${i}] duplicates an earlier key`);
    seenIds.add(kid); seenPk.add(hexPk);
    out.push({ kid, pk, v });
  });
  return out;
}

const SPKI_ED25519 = Buffer.from("302a300506032b6570032100", "hex");

function verifyEd25519(pk: Buffer, sig: Buffer, msg: Uint8Array): boolean {
  try {
    const key = createPublicKey({ key: Buffer.concat([SPKI_ED25519, pk]), format: "der", type: "spki" });
    return cryptoVerify(null, msg, key, sig);
  } catch {
    return false;
  }
}

function parseDoc(data: Uint8Array, what: string): Json {
  try {
    return parseJSON(Buffer.from(data).toString("utf8"));
  } catch (e) {
    throw new Error(`${what} is not valid JSON: ${(e as Error).message}`);
  }
}

export function trustRootFromBytes(data: Uint8Array): TrustRoot {
  const doc = parseDoc(data, "trust root");
  if (!isObj(doc) || exactUint(doc.trust_root_version) !== 1n) throw new Error("trust_root_version must be 1");
  const entries = publicKeyEntries(doc.root_keys, "root_keys");
  const t = exactUint(doc.threshold);
  if (t === null || t < 1n) throw new Error("threshold must be a positive integer");
  if (t > BigInt(entries.length)) throw new Error("threshold is larger than the number of root keys");
  if (2n * t <= BigInt(entries.length)) throw new Error("threshold must be more than half of the root keys");
  return { keys: new Map(entries.map((e) => [e.kid, e.pk])), threshold: Number(t), digest: sha256Hex(data) };
}

export function registrySigningMessage(registry: Uint8Array): Buffer {
  return Buffer.concat([Buffer.from("gravit-registry-v1\n"), registry]);
}

export function verifyRegistrySignatures(data: Uint8Array, signatures: string, root: TrustRoot): string[] {
  const msg = registrySigningMessage(data);
  const signers = new Set<string>();
  signatures.split("\n").forEach((raw, n) => {
    const line = raw.replace(/^[ \t\r]+|[ \t\r]+$/g, "");
    if (line === "" || line.startsWith("#")) return;
    const parts = line.split(" ");
    if (parts.length !== 2 || !parts[0] || !parts[1]) throw new Error(`signature line ${n + 1} must be '<key_id> <signature>'`);
    const sig = b64decodeStrict(parts[1]);
    if (!sig || sig.length !== 64) throw new Error(`signature line ${n + 1} is not base64 of 64 bytes`);
    const pk = root.keys.get(parts[0]);
    if (pk && verifyEd25519(pk, sig, msg)) signers.add(parts[0]);
  });
  if (signers.size < root.threshold) {
    throw new Error(`registry has ${signers.size} valid root signature(s), ${root.threshold} required`);
  }
  return [...signers].sort();
}

export function registryFromBytes(data: Uint8Array, signatures: string, root: TrustRoot): Registry {
  const signers = verifyRegistrySignatures(data, signatures, root);
  const doc = parseDoc(data, "registry");
  if (!isObj(doc) || exactUint(doc.registry_version) !== 1n) throw new Error("registry_version must be 1");
  const keys = new Map<string, RegisteredKey>();
  publicKeyEntries(doc.verifiers, "verifiers").forEach((e, i) => {
    const op = e.v.operator;
    if (typeof op !== "string" || op === "") throw new Error(`verifiers[${i}].operator must be a non-empty string`);
    let revoked = false;
    if ("revoked" in e.v) {
      if (typeof e.v.revoked !== "boolean") throw new Error(`verifiers[${i}].revoked must be true or false`);
      revoked = e.v.revoked;
    }
    let validFrom: string | null = null;
    if ("valid_from" in e.v && e.v.valid_from !== null) {
      if (typeof e.v.valid_from !== "string") throw new Error(`verifiers[${i}].valid_from must be a string`);
      validFrom = e.v.valid_from;
    }
    keys.set(e.kid, { publicKey: e.pk, operator: op, revoked, validFrom });
  });
  const withdrawnMandateEvents = new Set<string>();
  if ("withdrawn_mandate_events" in doc) {
    const w = doc.withdrawn_mandate_events;
    if (!Array.isArray(w) || !w.every((x) => typeof x === "string" && /^[0-9a-f]{64}$/.test(x))) {
      throw new Error("withdrawn_mandate_events must be a list of SHA3-256 hex digests");
    }
    for (const x of w) withdrawnMandateEvents.add(x as string);
  }
  const acceptedSchemas = new Set<string>();
  if ("accepted_schemas" in doc) {
    const a = doc.accepted_schemas;
    if (!Array.isArray(a) || !a.every((x) => typeof x === "string" && x !== "" && !/[\n\r]/.test(x))) {
      throw new Error("accepted_schemas must be a list of non-empty strings without line breaks");
    }
    for (const x of a) acceptedSchemas.add(x as string);
  }
  let serial: number | null = null;
  if ("registry_serial" in doc) {
    const n = exactUint(doc.registry_serial);
    if (n === null || n < 1n || n > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("registry_serial must be an integer from 1 to 2^53-1");
    serial = Number(n);
  }
  let expires: number | null = null;
  if ("registry_expires" in doc) {
    expires = typeof doc.registry_expires === "string" ? parseUtcTimestamp(doc.registry_expires) : null;
    if (expires === null) throw new Error("registry_expires must be a timestamp YYYY-MM-DDTHH:MM:SSZ");
  }
  return { keys, digest: sha256Hex(data), trustRootDigest: root.digest, signers, withdrawnMandateEvents, acceptedSchemas, serial, expires };
}

/** Mirrors registry_in_force in registry.py: null if the registry has expired at the evaluation_time
 * of the context, or if that time is missing or invalid. */
export function registryInForce(reg: Registry | null, context: Json | null): Registry | null {
  const end = reg?.expires ?? null;
  if (reg === null || end === null) return reg;
  const t = isObj(context) ? context.evaluation_time : null;
  const now = typeof t === "string" ? parseUtcTimestamp(t) : null;
  return now !== null && now <= end ? reg : null;
}

/** Mirrors check_registry_update in registry.py: null if `offered` may be used for new decisions,
 * otherwise the reason. `accepted` is what the caller stored for the newest registry it accepted.
 * The caller stores the new serial durably, in one atomic step with this check, before the first
 * decision (docs/registry-rollback.md). */
export function checkRegistryUpdate(offered: Registry, accepted: { serial: number; digest: string } | null = null,
  minimumSerial: number | null = null, previous: Registry | null = null): string | null {
  const last = previous?.serial ?? null;
  // Without a stored serial, the serial of `previous` counts as the accepted one.
  if (accepted === null && last !== null) accepted = { serial: last, digest: previous!.digest };
  const n = offered.serial ?? null;
  if (n === null) {
    if (accepted !== null || minimumSerial !== null) return "registry has no serial";
  } else {
    if (minimumSerial !== null && n < minimumSerial) return "registry serial is lower than the configured minimum";
    if (accepted !== null) {
      if (n < accepted.serial) return "registry serial is lower than the accepted serial";
      if (n === accepted.serial && offered.digest !== accepted.digest) return "another registry has the accepted serial";
    }
  }
  return previous === null ? null : successorError(previous, offered);
}

/** What a later registry must keep; the checks run in this order over all keys. */
function successorError(previous: Registry, offered: Registry): string | null {
  const pairs = [...previous.keys].map(([kid, old]) => ({ old, now: offered.keys.get(kid) }));
  if (pairs.some((p) => p.now === undefined)) return "a key of the previous registry is missing";
  if (pairs.some((p) => p.now!.operator !== p.old.operator)) return "the operator of a key changed";
  if (pairs.some((p) => p.old.revoked && !p.now!.revoked)) return "a revoked key is no longer revoked";
  if (pairs.some((p) => p.now!.validFrom !== p.old.validFrom)) return "the valid_from of a key changed";
  const listed = offered.withdrawnMandateEvents ?? new Set<string>();
  if ([...(previous.withdrawnMandateEvents ?? [])].some((d) => !listed.has(d))) return "a withdrawn mandate event is no longer listed";
  return null;
}

/** Python's "%.6f" (and Rust's {:.6}) for a finite double, exact for large values too. */
function fixed6(x: number): string {
  if (Object.is(x, -0)) return "-0.000000"; // toFixed drops the sign of -0; Python and Rust keep it
  if (Math.abs(x) < 1e21) return x.toFixed(6);
  return BigInt(x).toString() + ".000000"; // |x| >= 1e21 is an integer
}

/** The exact bytes a verifier signs, or null if the Record is malformed. */
export function signingMessage(artifactId: string, e: Evidence): Buffer | null {
  for (const s of [artifactId, e.recordId, e.timestamp, e.provenance, e.integrityHash]) {
    if (s.includes("\n") || s.includes("\r")) return null;
  }
  if (!e.thetaIsNumber || !Number.isFinite(e.theta)) return null;
  const theta = fixed6(e.theta);
  if (Number(theta) !== e.theta) return null;
  let result: string;
  if (e.result === true) result = "true";
  else if (e.result === false) result = "false";
  else if (e.result === null || e.result === undefined) result = "null";
  else return null;
  return Buffer.from(["gravit-evidence-v1", artifactId, e.recordId, theta, result, e.timestamp, e.provenance, e.integrityHash].join("\n"), "utf8");
}

function exclusionReason(reg: Registry, artifactId: string, e: Evidence): string | null {
  if (e.keyId === "" || e.signature === "") return "unsigned";
  const key = reg.keys.get(e.keyId);
  if (!key) return "unknown_key";
  if (key.revoked) return "revoked_key";
  const msg = signingMessage(artifactId, e);
  if (!msg) return "malformed";
  const sig = b64decodeStrict(e.signature);
  if (!sig || sig.length !== 64) return "bad_signature";
  return verifyEd25519(key.publicKey, sig, msg) ? null : "bad_signature";
}

interface Admitted { e: Evidence; operator: string }
interface Screening { admissible: Admitted[]; excluded: Json[] }

function screen(reg: Registry, artifactId: string, evidence: Evidence[]): Screening {
  const s: Screening = { admissible: [], excluded: [] };
  for (const e of evidence) {
    const reason = e.wellFormedSigned ? exclusionReason(reg, artifactId, e) : "malformed";
    if (reason === null) s.admissible.push({ e, operator: reg.keys.get(e.keyId)!.operator });
    else s.excluded.push({ record_id: e.reportedId, reason });
  }
  return s;
}

function countedEvidence(evidence: Evidence[], s: Screening | null): [Evidence[], Json[]] {
  if (s) return [s.admissible.map((a) => a.e), s.excluded];
  return [evidence.filter((e) => e.wellFormed),
    evidence.filter((e) => !e.wellFormed).map((e) => ({ record_id: e.reportedId, reason: "malformed" }))];
}

/** GEVP Section 4.5 over source representatives. */
function convergence(reps: Evidence[]): [boolean, number, number] {
  const n = reps.length;
  const h = reps.filter((e) => e.theta >= 0.7).length / n;
  const f = reps.filter((e) => e.theta < 0.5).length / n;
  return [h > 0.7 && f < 0.3, h, f];
}

/** The verifier identity of each counted Record, in the order of countedEvidence: with a registry the
 * Operator of the signing key, never verifier_id, which is not signed; without one verifier_id (issue #36). */
const countedIdentities = (counted: Evidence[], s: Screening | null): string[] =>
  s ? s.admissible.map((a) => a.operator) : counted.map((e) => e.verifierId);

/** One representative per independent source (CANON-IND-004). */
function independentSubset(evidence: Evidence[], identities: string[]): Evidence[] {
  const parent = evidence.map((_, i) => i);
  const find = (i: number): number => {
    while (parent[i] !== i) { parent[i] = parent[parent[i]]; i = parent[i]; }
    return i;
  };
  const first = new Map<string, number>();
  evidence.forEach((e, i) => {
    for (const key of ["identity\u0000" + identities[i], "provenance\u0000" + e.provenance]) {
      if (!first.has(key)) first.set(key, i);
      const ri = find(i), rj = find(first.get(key)!);
      parent[ri] = rj;
    }
  });
  const rep = new Map<number, number>();
  evidence.forEach((e, i) => {
    const root = find(i);
    const r = rep.get(root);
    if (r !== undefined && evidence[r].theta <= e.theta) return;
    rep.set(root, i);
  });
  return [...rep.values()].sort((a, b) => a - b).map((i) => evidence[i]);
}

// ---------------------------------------------------------------------------
// Artifact Statement and CANON-VAL-002 revision 2.0 (GEVP-21); mirrors artifact.py
// ---------------------------------------------------------------------------

const STATEMENT_MEMBERS = ["artifact_id", "content_sha3_256", "created", "schema_id", "key_id", "signature"];
const noLineBreak = (x: string): boolean => !/[\n\r]/.test(x);

export function artifactSigningMessage(st: Obj): Buffer {
  return Buffer.from(["gravit-artifact-v1", st.artifact_id, st.content_sha3_256, st.created, st.schema_id].join("\n"), "utf8");
}

function statementWellFormed(st: Json | undefined): st is Obj {
  if (!isObj(st) || STATEMENT_MEMBERS.some((m) => typeof st[m] !== "string")) return false;
  const schema = st.schema_id as string;
  return noLineBreak(st.artifact_id as string) && /^[0-9a-f]{64}$/.test(st.content_sha3_256 as string) &&
    parseUtcTimestamp(st.created as string) !== null && schema !== "" && noLineBreak(schema);
}

function statementFresh(created: number, context: Obj): boolean {
  if (!("evaluation_time" in context) && !("freshness_max_age_seconds" in context)) return true;
  const t = context.evaluation_time;
  const now = typeof t === "string" ? parseUtcTimestamp(t) : null;
  const maxAge = exactUint(context.freshness_max_age_seconds);
  if (now === null || maxAge === null) return false;
  return now - created >= 0 && BigInt(now - created) <= maxAge;
}

/** The Decision Record member artifact_admissibility, or null without artifact_statement. */
export function artifactAdmissibility(context: Obj, artifactId: string, reg: Registry | null): Obj | null {
  if (!("artifact_statement" in context)) return null;
  const st = context.artifact_statement;
  const c = context.artifact_content;
  const content = typeof c === "string" ? b64decodeStrict(c) : null;
  const digest = content ? createHash("sha3-256").update(content).digest("hex") : null;
  let origin: string | null = null;
  const result = (reason: string): Obj => ({ admissible: reason === "", reason, origin, content_sha3_256: digest });
  if (!reg) return result("no_registry");
  if (!statementWellFormed(st) || content === null) return result("malformed");
  const key = reg.keys.get(st.key_id as string);
  if (key) origin = key.operator;
  if (st.artifact_id !== artifactId) return result("artifact_mismatch");
  if (!key) return result("unknown_key");
  if (key.revoked) return result("revoked_key");
  const sig = b64decodeStrict(st.signature as string);
  if (!sig || sig.length !== 64 || !verifyEd25519(key.publicKey, sig, artifactSigningMessage(st))) return result("bad_signature");
  if (digest !== st.content_sha3_256) return result("integrity");
  if (!statementFresh(parseUtcTimestamp(st.created as string) as number, context)) return result("stale");
  if (!(reg.acceptedSchemas ?? new Set<string>()).has(st.schema_id as string)) return result("schema_not_accepted");
  return result("");
}

// VALIDATED holds on an admissible Artifact Statement and needs no Record; without
// a statement (admissibility null) it is evaluated as in revision 20.
function gevpEvaluate(binding: Json, evidence: Evidence[], identities: string[], admissibility: Obj | null): [boolean, Obj] {
  const required = strOr(at(binding, "verification_condition", "required_verification_state"));
  if (required === "VALIDATED" && admissibility !== null) return [admissibility.admissible === true, { record_count: evidence.length }];
  switch (required) {
    case "COMMITTED": {
      const ind = independentSubset(evidence, identities);
      if (ind.length < 2) return [false, { independent_records: ind.length }];
      const [ok, h, f] = convergence(ind);
      return [ok, { h, f, independent_records: ind.length }];
    }
    case "VERIFIED":
    case "VALIDATED":
      return [evidence.length > 0, { record_count: evidence.length }];
    case "RAW":
      return [true, { record_count: evidence.length }];
  }
  return [false, {}];
}

function classify(binding: Json, ok: boolean): Epistemic | null {
  if (!ok) return null;
  const a = at(binding, "policy_obligation", "allowed_epistemic_states");
  const allowed = new Set(Array.isArray(a) ? a.filter((x) => typeof x === "string") : []);
  for (const s of [4, 3, 2, 1, 0] as Epistemic[]) if (allowed.has(STATES[s])) return s;
  return null;
}

/** contradicted: every verdict in the counted records is false (CANON-RES-012, GEVP-23). */
interface ConstraintResult { ok: boolean; reason: string; informative: boolean; cap: Epistemic | null; contradicted: boolean; metrics: Obj }

const check = (ok: boolean, reason: string): ConstraintResult =>
  ({ ok, reason: ok ? "" : reason, informative: false, cap: null, contradicted: false, metrics: {} });

function signedEvidence(tentative: Epistemic | null, s: Screening | null): ConstraintResult {
  // Without a registry the record states that signed evidence could not be evaluated, whatever state the gates reached.
  if (tentative !== FACT) return s ? check(true, "") : { ...check(true, ""), metrics: { registry: false } };
  if (!s) {
    return { ...check(false, "no verifier registry loaded; Verified Fact requires signed evidence"), cap: PROBABILISTIC, metrics: { registry: false } };
  }
  const records = s.admissible.map((a) => a.e);
  const sources = independentSubset(records, s.admissible.map((a) => a.operator));
  const hashes = new Set(records.map((e) => e.integrityHash));
  const metrics: Obj = { registry: true, admissible_records: records.length, independent_sources: sources.length, integrity_hashes: hashes.size };
  if (hashes.size > 1) {
    return { ...check(false, `counted records refer to different content (${hashes.size} distinct integrity_hash values)`), cap: PROBABILISTIC, metrics };
  }
  let ok = false;
  if (sources.length >= 2) {
    const [conv, h, f] = convergence(sources);
    ok = conv; metrics.h = h; metrics.f = f;
  }
  return { ...check(ok, "signed evidence from independent operators does not converge"), cap: PROBABILISTIC, metrics };
}

/** CANON-RES-012. Below a Verified Fact the rule changes nothing, but counted false and null records are
 * still listed (issue #33); without such a record the metrics are left out there. */
function signedResult(tentative: Epistemic | null, evidence: Evidence[], s: Screening | null): ConstraintResult {
  const counted: Admitted[] = s ? s.admissible : evidence.map((e) => ({ e, operator: e.verifierId }));
  const supporting = counted.filter((a) => a.e.result === true);
  const contradicting = counted.filter((a) => a.e.result === false).map((a) => a.e.recordId);
  const noVerdict = counted.filter((a) => typeof a.e.result !== "boolean").map((a) => a.e.recordId);
  const sources = independentSubset(supporting.map((a) => a.e), supporting.map((a) => a.operator)).length;
  const metrics: Obj = { supporting_sources: sources, contradicting_records: contradicting, no_verdict_records: noVerdict };
  const contradicted = contradicting.length > 0 && supporting.length === 0;
  if (tentative !== FACT) {
    return { ...check(!contradicted, `${contradicting.length} record(s) report result=false and none reports result=true: the claim is contradicted`),
      cap: PROBABILISTIC, contradicted, metrics: contradicting.length + noVerdict.length > 0 ? metrics : {} };
  }
  let reason = "";
  if (contradicting.length > 0) reason = `${contradicting.length} record(s) report result=false: the claim is contradicted`;
  else if (noVerdict.length > 0 && sources < 2) reason = `only ${sources} independent source(s) report result=true (${noVerdict.length} record(s) report no verdict)`;
  return { ...check(reason === "", reason), cap: PROBABILISTIC, contradicted, metrics };
}

/** Seconds since 1970 for exactly 'YYYY-MM-DDTHH:MM:SSZ', else null. */
export function parseUtcTimestamp(ts: string): number | null {
  if (ts.length !== 20 || ts[4] !== "-" || ts[7] !== "-" || ts[10] !== "T" || ts[13] !== ":" || ts[16] !== ":" || ts[19] !== "Z") return null;
  const num = (lo: number, hi: number): number | null => (/^[0-9]+$/.test(ts.slice(lo, hi)) ? Number(ts.slice(lo, hi)) : null);
  const [y, mo, d, h, mi, s] = [num(0, 4), num(5, 7), num(8, 10), num(11, 13), num(14, 16), num(17, 19)];
  if (y === null || mo === null || d === null || h === null || mi === null || s === null) return null;
  const leap = y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0);
  const md = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  if (mo < 1 || mo > 12 || d < 1 || d > md[mo - 1] || h > 23 || mi > 59 || s > 59) return null;
  const yy = mo <= 2 ? y - 1 : y;
  const era = Math.trunc((yy >= 0 ? yy : yy - 399) / 400);
  const yoe = yy - era * 400;
  const doy = Math.trunc((153 * (mo > 2 ? mo - 3 : mo + 9) + 2) / 5) + d - 1;
  const doe = yoe * 365 + Math.trunc(yoe / 4) - Math.trunc(yoe / 100) + doy;
  return (era * 146097 + doe - 719468) * 86400 + h * 3600 + mi * 60 + s;
}

// GEVP Section "Result Vocabulary"; mirrors evaluation_result in kernel.py:
// {"result": "evaluated" | "not_evaluable", "reasons": [...]}. Not part of the
// Decision Record, so decision_id is unchanged.
export function evaluationResult(claimed: Epistemic | null, context: Json | null, registryLoaded: boolean): Obj {
  const ctx: Obj = isObj(context) ? context : {};
  const reasons: string[] = [];
  if (!registryLoaded) {
    if (claimed === 4) reasons.push("no verifier registry loaded: independent signed evidence (CANON-SIG-011) cannot be evaluated");
    if ("mandate" in ctx) reasons.push("no verifier registry loaded: mandate events (CANON-MND-013) cannot be checked");
    if ("artifact_statement" in ctx) reasons.push("no verifier registry loaded: the artifact statement (CANON-VAL-002) cannot be checked");
  }
  if (!freshnessCheck([], ctx).ok) reasons.push("the freshness policy in the request is invalid or incomplete");
  return { result: reasons.length ? "not_evaluable" : "evaluated", reasons };
}

function freshnessCheck(evidence: Evidence[], context: Obj): ConstraintResult {
  if (!("evaluation_time" in context) && !("freshness_max_age_seconds" in context)) {
    return check(evidence.every((e) => e.timestamp !== ""), "evidence missing Freshness Bound timestamp");
  }
  const t = context.evaluation_time;
  const now = typeof t === "string" ? parseUtcTimestamp(t) : null;
  const maxAge = exactUint(context.freshness_max_age_seconds);
  if (now === null || maxAge === null) return check(false, "invalid Freshness Bound policy in context");
  for (const e of evidence) {
    const ts = parseUtcTimestamp(e.timestamp);
    if (ts === null) return check(false, "evidence timestamp missing or not YYYY-MM-DDTHH:MM:SSZ");
    if (ts > now) return check(false, "evidence timestamp after evaluation_time");
    if (BigInt(now - ts) > maxAge) return check(false, "evidence older than Freshness Bound");
  }
  return check(true, "");
}

function constraintEvaluate(id: string, evidence: Evidence[], identities: string[], context: Obj,
  tentative: Epistemic | null, s: Screening | null): ConstraintResult {
  switch (id) {
    case "CANON-IND-004":
      return check(tentative !== FACT || independentSubset(evidence, identities).length >= 2, "records not independently produced");
    case "CANON-FRS-005":
      return freshnessCheck(evidence, context);
    case "CANON-PRV-006":
      if (context.high_impact !== true) return check(true, "");
      return check(evidence.every((e) => e.integrityHash !== "" && e.provenance !== ""), "high-impact decision lacks strong provenance binding");
    case "CANON-SIG-011":
      return signedEvidence(tentative, s);
    case "CANON-RES-012":
      return signedResult(tentative, evidence, s);
    case "CANON-NSD-007":
      return { ...check(true, ""), informative: true };
  }
  return check(true, "");
}

/** Full verify pipeline; returns the DecisionRecord, decision_id included. */
export function verify(bindings: Json[], artifactId: string, claimed: Epistemic | null, evidence: Evidence[],
  context: Obj | null, reg: Registry | null): Obj {
  const ctx: Obj = context ?? {};
  reg = registryInForce(reg, ctx);
  const s = reg ? screen(reg, artifactId, evidence) : null;
  const [counted, excluded] = countedEvidence(evidence, s);
  const identities = countedIdentities(counted, s);
  const admissibility = artifactAdmissibility(ctx, artifactId, reg);
  const normative = bindings.filter((b) => at(b, "status") === "normative");
  const gates = normative.filter((b) => kindOf(b) === "state_gate");
  const constraints = normative.filter((b) => kindOf(b) === "constraint");

  const metrics: Obj = {};
  const classifications = new Map<string, Epistemic>();
  for (const b of gates) {
    const [ok, m] = gevpEvaluate(b, counted, identities, admissibility);
    metrics[rid(b)] = m;
    const st = classify(b, ok);
    if (st !== null) classifications.set(rid(b), st);
  }
  const req = (b: Json): number => tier(strOr(at(b, "verification_condition", "required_verification_state")));
  const ranked = [...gates].sort((a, b) => req(b) - req(a)); // Array.prototype.sort is stable
  let achieved: Epistemic | null = null;
  let winning: string | null = null;
  for (const b of ranked) {
    const st = classifications.get(rid(b));
    if (st !== undefined) { achieved = st; winning = rid(b); break; }
  }
  const tentative = achieved;

  const results: [string, ConstraintResult][] = [];
  for (const c of constraints) {
    const id = rid(c);
    const r = constraintEvaluate(id, counted, identities, ctx, tentative, s);
    metrics[id] = { ...r.metrics, constraint_ok: r.ok };
    results.push([id, r]);
  }

  const reasons: string[] = [];
  if (achieved === null) reasons.push("no state_gate Binding's verification condition was satisfied");
  let demoted = false;
  for (const [id, r] of results) {
    if (r.informative || r.ok || achieved === null) continue;
    if (r.cap !== null) {
      if (achieved > r.cap) { demoted = true; reasons.push(`${id}: ${r.reason}`); achieved = r.cap; }
      else if (r.contradicted) reasons.push(`${id}: ${r.reason}`);
      continue;
    }
    demoted = true;
    reasons.push(`${id}: ${r.reason}`);
    achieved = achieved === 0 ? null : ((achieved - 1) as Epistemic);
  }

  let status = "SUCCESS";
  if (achieved === null) status = "REJECTED";
  else if (claimed === null) status = "SUCCESS";
  else if (achieved === claimed) status = demoted ? "DEGRADED" : "SUCCESS";
  else if (achieved < claimed) {
    reasons.push(`claimed '${STATES[claimed]}' not justified by evidence; capped at '${STATES[achieved]}'`);
    status = "DEGRADED";
  }

  if (status === "SUCCESS" && claimed !== null && results.some(([, r]) => r.contradicted)) status = "DEGRADED";

  const all = [...gates, ...constraints];
  const reverse: Json[] = [];
  for (const b of all) {
    const id = rid(b);
    const st = classifications.get(id);
    const achievedName = st === undefined ? "None" : STATES[st];
    const desc = strOr(at(b, "policy_obligation", "description")).trim();
    const obligation = desc === "" ? "" : Array.from(desc).slice(0, 120).join("") + "...";
    const cref = typeof at(b, "canonical_reference", 0) === "string" ? (at(b, "canonical_reference", 0) as string) : "unknown";
    const isWin = winning === id ? "True" : "False";
    for (const ev of evidence) {
      reverse.push({ evidence_id: ev.reportedId, binding_id: id, canon_reference: cref, policy_obligation: obligation,
        achieved_state: achievedName, is_winning_gate: isWin });
    }
  }
  const canon = all.map((b) => at(b, "canonical_reference", 0)).filter((c): c is string => typeof c === "string");
  const record: Obj = {
    artifact_id: artifactId,
    requirement_ids: all.map(rid),
    final_epistemic_state: achieved === null ? null : STATES[achieved],
    status,
    evidence_ids: evidence.map((e) => e.reportedId),
    convergence_metrics: metrics,
    canon_trace: canon,
    reverse_trace: reverse,
    reason: reasons.length ? reasons.join("; ") : "All applicable Bindings satisfied",
    c_down: achieved !== null && status !== "REJECTED",
    c_up: winning !== null,
    excluded_evidence: excluded,
    registry_digest: reg ? reg.digest : null,
    trust_root_digest: reg ? reg.trustRootDigest : null,
  };
  if (admissibility !== null) {
    record.artifact_admissibility = admissibility;
    if (admissibility.admissible !== true) reject(record, `CANON-VAL-002: artifact statement not admissible (${admissibility.reason as string})`);
  }
  const supportIx = counted.map((_, i) => i).filter((i) => counted[i].result === true);
  const sources = independentSubset(supportIx.map((i) => counted[i]), supportIx.map((i) => identities[i])).length;
  applyMandateAndProfile(record, ctx, claimed, reg, sources, counted.map((e) => e.integrityHash));
  applySupersedes(record, ctx);
  record.decision_id = decisionId(record);
  return record;
}

export const SUPERSEDES_IGNORED = "supersedes ignored: not a decision_id (16 lowercase hex)";

function applySupersedes(record: Obj, context: Obj): void {
  if (!("supersedes" in context)) return;
  const v = context.supersedes;
  if (typeof v === "string" && /^[0-9a-f]{16}$/.test(v)) record.supersedes = v;
  else record.reason = `${record.reason as string}; ${SUPERSEDES_IGNORED}`;
}

function decisionId(record: Obj): string {
  return createHash("sha3-256").update(canonicalJSON(record), "utf8").digest("hex").slice(0, 16);
}

const I64_MIN = -(1n << 63n);

/** JSON Canonicalization Scheme, RFC 8785. Object keys sort by UTF-16 code units (JavaScript's own order). */
export function canonicalJSON(v: Json | undefined): string {
  if (v === null || v === undefined) return "null";
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "number") return jcsNumber(v);
  if (v instanceof JNum) {
    if (/^-?(0|[1-9][0-9]*)$/.test(v.source)) {
      const n = BigInt(v.source);
      if (n >= I64_MIN && n <= U64_MAX) return n.toString();
    }
    return jcsNumber(v.value);
  }
  if (typeof v === "string") return jsonString(v);
  if (Array.isArray(v)) return "[" + v.map(canonicalJSON).join(",") + "]";
  const keys = Object.keys(v).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return "{" + keys.map((k) => jsonString(k) + ":" + canonicalJSON(v[k])).join(",") + "}";
}

/** RFC 8785 string escaping; JSON.stringify already does exactly this. */
const jsonString = (s: string): string => JSON.stringify(s);

/** ECMAScript Number::toString (RFC 8785, Section 3.2.2.3). */
export function jcsNumber(x: number): string {
  if (!Number.isFinite(x)) throw new Error("non-finite number in canonical JSON");
  return x === 0 ? "0" : String(x);
}

// ---------------------------------------------------------------------------
// Mandate events (CANON-MND-013) and evidence profiles; mirrors
// gravit_verifier/mandate.py. Design notes: docs/suspension-events.md,
// docs/evidence-profiles.md.
// ---------------------------------------------------------------------------

export const MANDATE_RULE = "CANON-MND-013";
export const MANDATE_SIGNING_DOMAIN = "gravit-mandate-event-v1";
export const MANDATE_SIGNING_DOMAIN_V2 = "gravit-mandate-event-v2";
const COMPROMISE = "compromise";
const RESUME_NEEDS_NEW_KEY = "resumption after compromise needs a key registered after the suspension";
const WITHDRAWN = "withdrawn by the Trust Root";
/** Events that can only cause a refusal; they keep counting when their key is later revoked (docs/compromise-edge-cases.md). */
const TIGHTENING = new Set(["mandate-suspended", "mandate-revoked"]);
const EVENT_TYPES = new Set(["mandate-suspended", "mandate-resumed", "mandate-revoked", "stream-verification"]);
const EVENT_TEXT_FIELDS = ["mandate_id", "event_type", "suspension_id", "event_timestamp", "issuer", "set_sha256"];
const PROFILE_MEMBERS = new Set(["profile_id", "version", "claimed_state", "freshness_max_age_seconds", "high_impact",
  "registry_required", "mandate_required", "mandate_liveness_max_age_seconds",
  "artifact_statement_required", "accepted_artifact_schemas", "min_independent_operators",
  "records_cover_artifact"]);
const EPISTEMIC_VALUES = new Set(["Verified Fact", "Probabilistic Assessment", "Speculative Claim"]);
const I63 = 1n << 63n;

const sha3Hex = (s: string): string => createHash("sha3-256").update(s, "utf8").digest("hex");
/** Python orders str by code point; JavaScript's < compares UTF-16 units. */
const byCodePoint = (a: string, b: string): number => {
  const x = Array.from(a, (c) => c.codePointAt(0)!), y = Array.from(b, (c) => c.codePointAt(0)!);
  for (let i = 0; i < Math.min(x.length, y.length); i++) if (x[i] !== y[i]) return x[i] - y[i];
  return x.length - y.length;
};
/** _is_count: a non-negative JSON integer below 2^63. */
const count = (v: Json | undefined): number | null => {
  const n = exactUint(v);
  return n !== null && n < I63 ? Number(n) : null;
};
const text = (v: Json | undefined): string | null => (typeof v === "string" && !/[\r\n]/.test(v) ? v : null);
const nonemptyText = (v: Json | undefined): string | null => { const s = text(v); return s ? s : null; };

export function mandateEventSigningMessage(e: Obj): Buffer {
  if ("reason" in e) {
    return Buffer.from([MANDATE_SIGNING_DOMAIN_V2, ...EVENT_TEXT_FIELDS.map((f) => strOr(e[f])), strOr(e.reason)].join("\n"), "utf8");
  }
  return Buffer.from([MANDATE_SIGNING_DOMAIN, ...EVENT_TEXT_FIELDS.map((f) => strOr(e[f]))].join("\n"), "utf8");
}

function eventMalformed(e: Json): boolean {
  if (!isObj(e)) return true;
  for (const f of EVENT_TEXT_FIELDS) {
    if (f === "suspension_id" && !(f in e)) continue;
    if (text(e[f]) === null) return true;
  }
  const ty = strOr(e.event_type);
  if (!EVENT_TYPES.has(ty) || !strOr(e.mandate_id) || !strOr(e.issuer)) return true;
  if ((ty === "mandate-suspended" || ty === "mandate-resumed") && !strOr(e.suspension_id)) return true;
  if ("reason" in e && nonemptyText(e.reason) === null) return true;
  if (!/^[0-9a-f]{64}$/.test(strOr(e.set_sha256))) return true;
  if (parseUtcTimestamp(strOr(e.event_timestamp)) === null) return true;
  for (const f of ["key_id", "signature"]) if (f in e && text(e[f]) === null) return true;
  return false;
}

function eventExclusion(e: Json, mid: string, issuer: string, reg: Registry, evalTime: number | null): string | null {
  if (eventMalformed(e)) return "malformed";
  const o = e as Obj;
  const w = reg.withdrawnMandateEvents;
  if (w && w.size > 0 && w.has(sha3Hex(canonicalJSON(o)))) return WITHDRAWN;
  if (o.mandate_id !== mid) return "other mandate";
  if (o.issuer !== issuer) return "other issuer";
  const kid = strOr(o.key_id), sigText = strOr(o.signature);
  if (!kid || !sigText) return "unsigned";
  const key = reg.keys.get(kid);
  if (!key) return "unknown key";
  if (key.revoked && !TIGHTENING.has(strOr(o.event_type))) return "revoked key";
  if (key.operator !== issuer) return "key of another operator";
  const sig = b64decodeStrict(sigText);
  if (!sig || sig.length !== 64 || !verifyEd25519(key.publicKey, sig, mandateEventSigningMessage(o))) return "bad signature";
  if (evalTime !== null && parseUtcTimestamp(strOr(o.event_timestamp))! > evalTime) return "after evaluation_time";
  return null;
}

export function mandateState(context: Obj, reg: Registry | null): Obj {
  const out: Obj = { mandate_id: null, mandate_state: "unknown", mandate_events_digest: null,
    counted_events: 0, excluded_events: [], reason: "" };
  const ref = context.mandate;
  const mid = isObj(ref) ? nonemptyText(ref.mandate_id) : null;
  const issuer = isObj(ref) ? nonemptyText(ref.issuer) : null;
  if (mid === null || issuer === null) { out.reason = "mandate reference malformed"; return out; }
  out.mandate_id = mid;
  const events = "mandate_events" in context ? context.mandate_events : [];
  if (!Array.isArray(events)) { out.reason = "mandate_events is not a list"; return out; }
  if (!reg) { out.reason = "no accepted Verifier Registry to check mandate events"; return out; }
  let evalTime: number | null = null;
  if ("evaluation_time" in context) {
    evalTime = typeof context.evaluation_time === "string" ? parseUtcTimestamp(context.evaluation_time) : null;
    if (evalTime === null) { out.reason = "evaluation_time invalid"; return out; }
  }
  const countedIx: [number, Obj][] = [];
  const excl: [number, string][] = [];
  events.forEach((e, i) => {
    const why = eventExclusion(e, mid, issuer, reg, evalTime);
    if (why === null) countedIx.push([i, e as Obj]); else excl.push([i, why]);
  });
  // docs/compromise-resumption.md: a suspension with reason "compromise" is
  // closed only by a resumption signed with a key whose valid_from is later
  // than the suspension; none or unparseable never qualifies.
  const compromised = new Map<string, number>();
  for (const [, e] of countedIx) {
    if (e.event_type === "mandate-suspended" && e.reason === COMPROMISE) {
      const t = parseUtcTimestamp(strOr(e.event_timestamp))!, sid = strOr(e.suspension_id);
      const old = compromised.get(sid);
      compromised.set(sid, old === undefined || t > old ? t : old);
    }
  }
  const counted: Obj[] = [];
  for (const [i, e] of countedIx) {
    const tSusp = e.event_type === "mandate-resumed" ? compromised.get(strOr(e.suspension_id)) : undefined;
    if (tSusp !== undefined) {
      const vf = reg.keys.get(strOr(e.key_id))!.validFrom;
      const t = vf === null ? null : parseUtcTimestamp(vf);
      if (t === null || t <= tSusp) { excl.push([i, RESUME_NEEDS_NEW_KEY]); continue; }
    }
    counted.push(e);
  }
  excl.sort((a, b) => a[0] - b[0]);
  const excluded: Json[] = excl.map(([i, why]) => ({ index: i, reason: why }));
  const sorted = counted.map((e) => canonicalJSON(e)).sort(byCodePoint);
  out.counted_events = counted.length;
  out.excluded_events = excluded;
  out.mandate_events_digest = sha3Hex("[" + sorted.join(",") + "]");
  if (counted.some((e) => e.event_type === "mandate-revoked")) {
    out.mandate_state = "revoked"; out.reason = "mandate revoked"; return out;
  }
  const closed = new Set(counted.filter((e) => e.event_type === "mandate-resumed").map((e) => strOr(e.suspension_id)));
  if (counted.some((e) => e.event_type === "mandate-suspended" && !closed.has(strOr(e.suspension_id)))) {
    out.mandate_state = "suspended"; out.reason = "mandate suspended"; return out;
  }
  if ("mandate_liveness_max_age_seconds" in context) {
    const maxAge = count(context.mandate_liveness_max_age_seconds);
    if (maxAge === null || evalTime === null) { out.reason = "liveness policy incomplete or invalid"; return out; }
    const now = evalTime;
    const alive = counted.some((e) => {
      if (e.event_type !== "stream-verification") return false;
      const t = parseUtcTimestamp(strOr(e.event_timestamp));
      return t !== null && now - t >= 0 && now - t <= maxAge;
    });
    if (!alive) { out.reason = "no stream verification within the liveness bound"; return out; }
  }
  out.mandate_state = "active"; out.reason = "mandate active";
  return out;
}

export function profileCheck(context: Obj, claimed: Epistemic | null, reg: Registry | null,
  admissibility: Obj | null = null, supportingSources = 0, recordHashes: string[] = []): Obj {
  const out: Obj = { profile_id: null, version: null, profile_digest: null, met: false, unmet: [] };
  const p = context.evidence_profile;
  const pid = isObj(p) ? nonemptyText(p.profile_id) : null;
  const version = isObj(p) ? count(p.version) : null;
  if (!isObj(p) || pid === null || version === null || version < 1) { out.unmet = ["profile malformed"]; return out; }
  out.profile_id = pid; out.version = version;
  out.profile_digest = sha3Hex(canonicalJSON(p));
  const unmet: string[] = [];
  for (const k of Object.keys(p).sort(byCodePoint)) if (!PROFILE_MEMBERS.has(k)) unmet.push(`unsupported member ${k}`);
  if ("claimed_state" in p) {
    const s = p.claimed_state;
    if (typeof s !== "string" || !EPISTEMIC_VALUES.has(s)) unmet.push("claimed_state invalid in profile");
    else if (claimed === null || STATES[claimed] !== s) unmet.push("claimed_state differs from profile");
  }
  if ("freshness_max_age_seconds" in p) {
    const v = count(p.freshness_max_age_seconds);
    const c = "freshness_max_age_seconds" in context ? count(context.freshness_max_age_seconds) : null;
    if (v === null) unmet.push("freshness_max_age_seconds invalid in profile");
    else if (c === null || !("evaluation_time" in context) || c > v) unmet.push("freshness policy weaker than profile");
  }
  const flags: [string, boolean, string][] = [
    ["high_impact", context.high_impact === true, "high_impact not set"],
    ["registry_required", reg !== null, "no accepted Verifier Registry"],
    ["mandate_required", "mandate" in context, "no mandate named"],
  ];
  for (const [flag, ok, msg] of flags) {
    if (!(flag in p)) continue;
    if (typeof p[flag] !== "boolean") unmet.push(`${flag} invalid in profile`);
    else if (p[flag] && !ok) unmet.push(msg);
  }
  if ("mandate_liveness_max_age_seconds" in p) {
    const v = count(p.mandate_liveness_max_age_seconds);
    const c = "mandate_liveness_max_age_seconds" in context ? count(context.mandate_liveness_max_age_seconds) : null;
    if (v === null) unmet.push("mandate_liveness_max_age_seconds invalid in profile");
    else if (c === null || c > v) unmet.push("liveness bound weaker than profile");
  }
  const admissible = admissibility !== null && admissibility.admissible === true;
  if ("artifact_statement_required" in p) {
    if (typeof p.artifact_statement_required !== "boolean") unmet.push("artifact_statement_required invalid in profile");
    else if (p.artifact_statement_required && !admissible) unmet.push("no admissible artifact statement");
  }
  if ("accepted_artifact_schemas" in p) {
    const v = p.accepted_artifact_schemas;
    const list = Array.isArray(v) ? v.map((x) => nonemptyText(x)) : [];
    const valid = Array.isArray(v) && v.length > 0 && list.every((x) => x !== null) && new Set(list).size === list.length;
    if (!valid) unmet.push("accepted_artifact_schemas invalid in profile");
    else {
      const st = context.artifact_statement;
      const schema = isObj(st) && typeof st.schema_id === "string" ? st.schema_id : null;
      if (!admissible || schema === null || !list.includes(schema)) unmet.push("artifact schema not accepted by profile");
    }
  }
  if ("min_independent_operators" in p) {
    const v = count(p.min_independent_operators);
    if (v === null || v < 1) unmet.push("min_independent_operators invalid in profile");
    else if (supportingSources < v) unmet.push("fewer independent sources than profile");
  }
  if ("records_cover_artifact" in p) {
    const digest = admissible ? admissibility!.content_sha3_256 : null;
    if (typeof p.records_cover_artifact !== "boolean") unmet.push("records_cover_artifact invalid in profile");
    else if (p.records_cover_artifact && (typeof digest !== "string" || recordHashes.length === 0 || recordHashes.some((h) => h !== digest))) {
      unmet.push("records do not cover the artifact content");
    }
  }
  out.met = unmet.length === 0;
  out.unmet = unmet;
  return out;
}

function reject(record: Obj, reason: string): void {
  record.final_epistemic_state = null;
  record.status = "REJECTED";
  record.c_down = false;
  const old = record.reason as string;
  record.reason = old === "All applicable Bindings satisfied" ? reason : `${old}; ${reason}`;
}

/** Mirrors apply_mandate_and_profile in kernel.py. */
function applyMandateAndProfile(record: Obj, context: Obj, claimed: Epistemic | null, reg: Registry | null,
  supportingSources: number, recordHashes: string[]): void {
  if ("mandate" in context) {
    const m = mandateState(context, reg);
    record.requirement_ids = [...(record.requirement_ids as Json[]), MANDATE_RULE];
    record.mandate = m;
    if (m.mandate_state !== "active") reject(record, `${MANDATE_RULE}: mandate ${m.mandate_state as string} (${m.reason as string})`);
  }
  if ("evidence_profile" in context) {
    const adm = isObj(record.artifact_admissibility) ? record.artifact_admissibility : null;
    const pr = profileCheck(context, claimed, reg, adm, supportingSources, recordHashes);
    record.evidence_profile = pr;
    if (pr.met !== true) reject(record, "evidence profile not met: " + (pr.unmet as string[]).join(", "));
  }
}
