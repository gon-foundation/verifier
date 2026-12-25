// Differential-testing helper with the same contract as rust/examples/replay.rs and
// go/cmd/replay: reads a vectors file and prints one {"i", "got"} or {"i", "panic"} line per case.
import { readFileSync, writeSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { canonicalJSON, epistemicFromName, evaluationResult, evidenceFromValue, parseJSON, registryFromBytes, registryInForce, trustRootFromBytes, verify } from "../src/verifier.ts";
import type { Json } from "../src/verifier.ts";

const golden = (name: string): Buffer => readFileSync(fileURLToPath(new URL(`../../tests/golden/${name}`, import.meta.url)));
const bindings = parseJSON(golden("bindings.json").toString("utf8")) as Json[];
const root = trustRootFromBytes(golden("trust_root.json"));
// Optional second argument: the registry file stem in tests/golden (default "registry").
const regName = process.argv[3] ?? "registry";
const reg = registryFromBytes(golden(`${regName}.json`), golden(`${regName}.json.sig`).toString("utf8"), root);
const vectors = parseJSON(readFileSync(process.argv[2], "utf8")) as any[];
let out = "";
vectors.forEach((v, i) => {
  try {
    const claimed = typeof v.claimed_state === "string" ? epistemicFromName(v.claimed_state) : null;
    if (typeof v.claimed_state === "string" && claimed === null) throw new Error("unknown claimed_state");
    const got = verify(bindings, v.name, claimed, v.evidence.map(evidenceFromValue), v.context, v.use_registry ? reg : null);
    const ev = evaluationResult(claimed, v.context, !!v.use_registry && registryInForce(reg, v.context) !== null);
    out += `{"i":${i},"got":${canonicalJSON(got)},"evaluation":${canonicalJSON(ev)}}\n`;
  } catch (e) {
    out += `{"i":${i},"panic":${JSON.stringify(String(e))}}\n`;
  }
  if (out.length > 1 << 20) { writeSync(1, out); out = ""; }
});
writeSync(1, out);
