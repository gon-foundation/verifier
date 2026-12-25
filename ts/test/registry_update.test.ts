// Replays tests/golden/registry_update_vectors.json (docs/registry-rollback.md).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  canonicalJSON, checkRegistryUpdate, epistemicFromName, evaluationResult, evidenceFromValue, parseJSON, registryFromBytes,
  registryInForce, trustRootFromBytes, verify,
} from "../src/verifier.ts";
import type { Json, Registry } from "../src/verifier.ts";

const golden = (name: string): Buffer => readFileSync(fileURLToPath(new URL(`../../tests/golden/${name}`, import.meta.url)));
const text = golden("registry_update_vectors.json").toString("utf8");
const doc = JSON.parse(text);
const root = trustRootFromBytes(golden("trust_root.json"));
const load = (v: any): Registry => registryFromBytes(Buffer.from(v.registry, "utf8"), v.signatures, root);

test("registry_serial and registry_expires: 22 registries accepted or rejected", () => {
  assert.equal(doc.parse.length, 22);
  for (const v of doc.parse) {
    if (v.accepted) load(v);
    else assert.throws(() => load(v), /registry_(serial|expires) must be/, v.id);
  }
});

test("26 registry update vectors", () => {
  assert.equal(doc.updates.length, 26);
  for (const v of doc.updates) {
    const previous = v.previous === null ? null : load(doc.registries[v.previous]);
    assert.equal(checkRegistryUpdate(load(doc.registries[v.offered]), v.accepted, v.minimum_serial, previous), v.expected, v.id);
  }
});

test("9 decisions with registry_expires", () => {
  const bindings = parseJSON(golden("bindings.json").toString("utf8")) as Json[];
  const decisions = (parseJSON(text) as any).decisions as any[];
  assert.equal(decisions.length, 9);
  for (const v of decisions) {
    const reg = load(v), claimed = epistemicFromName(v.claimed_state);
    const got = verify(bindings, v.name, claimed, v.evidence.map(evidenceFromValue), v.context, reg);
    assert.equal(canonicalJSON(got), canonicalJSON(v.expected), v.id);
    const ev = evaluationResult(claimed, v.context, registryInForce(reg, v.context) !== null);
    assert.equal(canonicalJSON(ev), canonicalJSON(v.evaluation), v.id);
  }
});
