"""Replay helper for the Python reference, with the same contract as
rust/examples/replay.rs, go/cmd/replay and ts/tools/replay.ts:

    python tools/replay.py <vectors.json> [registry name]

reads a vectors file (format of tests/golden/vectors.json, `expected`
optional) and prints one JSON line per vector, {"i": index, "got":
DecisionRecord, "evaluation": {"result", "reasons"}} or {"i": index, "panic": message}. The optional second
argument is the registry file stem in tests/golden (default "registry").
Used by gravit_verifier.conformance (conformance-test --impl=python)."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from gravit_verifier.kernel import (EpistemicState, EvidenceRecord, VerificationRequest,  # noqa: E402
                                    VerifierKernel, canonical_json, evaluation_result)
from gravit_verifier.loader import load_bindings_from_dir  # noqa: E402
from gravit_verifier.registry import TrustRoot, VerifierRegistry, registry_in_force  # noqa: E402


def main() -> int:
    if len(sys.argv) not in (2, 3):
        print("usage: replay.py <vectors.json> [registry name]", file=sys.stderr)
        return 2
    golden = ROOT / "tests" / "golden"
    stem = sys.argv[2] if len(sys.argv) == 3 else "registry"
    registry = VerifierRegistry.from_file(golden / f"{stem}.json", TrustRoot.from_file(golden / "trust_root.json"))
    kernels = {True: VerifierKernel(registry), False: VerifierKernel()}
    for k in kernels.values():
        for b in load_bindings_from_dir(ROOT / "bindings"):
            k.load_binding(b)
    vectors = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    out = sys.stdout
    for i, v in enumerate(vectors):
        try:
            claimed = EpistemicState(v["claimed_state"]) if v["claimed_state"] is not None else None
            req = VerificationRequest(v["name"], claimed, [EvidenceRecord.from_json(e) for e in v["evidence"]],
                                      v["context"])
            got = kernels[bool(v["use_registry"])].verify(req).to_dict()
            ev = evaluation_result(claimed, v["context"], bool(v["use_registry"])
                                   and registry_in_force(registry, v["context"]) is not None)
            out.write('{"i":%d,"got":%s,"evaluation":%s}\n' % (i, canonical_json(got), canonical_json(ev)))
        except Exception as e:  # noqa: BLE001  (a rejected input, as a panic in the other ports)
            out.write('{"i":%d,"panic":%s}\n' % (i, json.dumps(type(e).__name__ + ": " + str(e)[:200])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
