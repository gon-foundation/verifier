import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  canonicalJSON, epistemicFromName, evidenceFromValue, jcsNumber, parseJSON, registryFromBytes, trustRootFromBytes, verify,
} from "../src/verifier.ts";
import type { Json, Registry } from "../src/verifier.ts";

const golden = (name: string): Buffer => readFileSync(fileURLToPath(new URL(`../../tests/golden/${name}`, import.meta.url)));
const json = (name: string): any => parseJSON(golden(name).toString("utf8"));
const root = trustRootFromBytes(golden("trust_root.json"));
const registry = (name: string): Registry => registryFromBytes(golden(`${name}.json`), golden(`${name}.json.sig`).toString("utf8"), root);
const bindings = json("bindings.json") as Json[];
const claimed = (v: Json) => (typeof v === "string" ? epistemicFromName(v) : null);

test("65 golden vectors", () => {
  const reg = registry("registry");
  const vectors = json("vectors.json") as any[];
  assert.equal(vectors.length, 65);
  for (const v of vectors) {
    const got = verify(bindings, v.name, claimed(v.claimed_state), v.evidence.map(evidenceFromValue), v.context,
      v.use_registry ? reg : null);
    assert.equal(canonicalJSON(got), canonicalJSON(v.expected), v.name);
  }
});

test("revision vectors R-001 to R-004", () => {
  const regs: Record<string, Registry | null> = { registry: registry("registry"), registry_revised: registry("registry_revised"), none: null };
  const vectors = json("revision_vectors.json").vectors as any[];
  assert.equal(vectors.length, 4);
  for (const v of vectors) {
    for (const step of ["before", "after"]) {
      const s = v[step];
      const got = verify(bindings, v.name, claimed(v.claimed_state), v.evidence.map(evidenceFromValue), s.context, regs[s.registry]);
      assert.equal(canonicalJSON(got), canonicalJSON(s.expected), `${v.id} ${step}`);
    }
  }
});

test("mandate and profile vectors M-001 to M-017, P-001 to P-008", () => {
  const regs: Record<string, Registry | null> = { registry: registry("registry"), valid_from: registry("registry_valid_from"),
    registry_edge: registry("registry_edge"), registry_edge_revoked: registry("registry_edge_revoked"), none: null };
  const vectors = json("mandate_vectors.json").vectors as any[];
  assert.equal(vectors.length, 46);
  for (const v of vectors) {
    const got = verify(bindings, v.name, claimed(v.claimed_state), v.evidence.map(evidenceFromValue), v.context, regs[v.registry]);
    assert.equal(canonicalJSON(got), canonicalJSON(v.expected), v.id);
  }
});

test("canonical JSON vectors (RFC 8785)", () => {
  for (const v of json("jcs_vectors.json").vectors as any[]) {
    const got = canonicalJSON(parseJSON(v.input));
    assert.equal(got, v.expected, v.name);
    assert.equal(createHash("sha3-256").update(got, "utf8").digest("hex"), v.expected_sha3_256, v.name);
  }
});

test("ECMAScript number formatting", () => {
  for (const [x, s] of [[1, "1"], [0.5, "0.5"], [2 / 3, "0.6666666666666666"], [1e21, "1e+21"], [1e-7, "1e-7"], [-0, "0"]] as [number, string][]) {
    assert.equal(jcsNumber(x), s);
  }
});

test("a registry changed after signing is rejected", () => {
  const data = Buffer.concat([golden("registry.json"), Buffer.from(" ")]);
  assert.throws(() => registryFromBytes(data, golden("registry.json.sig").toString("utf8"), root));
});

test("an integer field written as 1.0 is not accepted (as in Python and Rust)", () => {
  const text = golden("trust_root.json").toString("utf8").replace('"threshold": 3', '"threshold": 3.0');
  assert.throws(() => trustRootFromBytes(Buffer.from(text)), /threshold/);
});
