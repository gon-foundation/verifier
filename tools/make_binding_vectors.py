"""Adds vectors H-012 and H-013 to tests/golden/hybrid_vectors.json, without
touching H-001 to H-011 (their bytes stay as published at 7512277).

They exercise the key binding of the hybrid registry (GEVP Section 10.2,
docs/post-quantum.md): a registry entry lists both the Ed25519 and the
ML-DSA-65 key of a verifier, and the root signatures over the registry bind
the two keys.

  H-012  registry entry with both keys, signed by roots 1 and 3: threshold
         met; the record of H-001, checked with the ML-DSA-65 key taken from
         that signed entry, is accepted.
  H-013  the same registry with only the ML-DSA-65 key replaced, signatures
         of H-012 kept: no root signature is valid, the registry is refused.

Root and verifier keys come from the same public seeds as
tools/make_hybrid_vectors.py. ML-DSA signing is randomised, so running this
again gives other signature bytes with the same expected outcomes.

    pip install -e ".[pq]" && python tools/make_binding_vectors.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from make_hybrid_vectors import b64, pair  # noqa: E402

from gravit_verifier.hybrid import (  # noqa: E402
    HybridTrustRoot,
    hybrid_exclusion_reason,
    hybrid_registry_signing_message,
    verify_hybrid_registry_signatures,
)
from gravit_verifier.registry import RegistryError, b64decode_strict, key_id_for  # noqa: E402

OUT = ROOT / "tests" / "golden" / "hybrid_vectors.json"


def registry_bytes(kid: str, ed_pk: bytes, ml_pk: bytes) -> bytes:
    doc = {
        "registry_version": 1,
        "verifiers": [
            {"key_id": kid, "public_key": b64(ed_pk), "public_key_mldsa": b64(ml_pk), "operator": "operator-a", "revoked": False}
        ],
    }
    return (json.dumps(doc, indent=2) + "\n").encode()


def signers(reg: bytes, sigs: str, tr: HybridTrustRoot):
    try:
        return verify_hybrid_registry_signatures(reg, sigs, tr)
    except RegistryError:
        return None


def main() -> None:
    v = json.loads(OUT.read_text(encoding="utf-8"))
    v["binding_vectors"] = []
    tr = HybridTrustRoot.from_bytes(v["trust_root"].encode())

    _, _, ved_pk, vml_pk = pair("verifier")
    _, _, _, other_ml_pk = pair("binding-other")
    kid = key_id_for(ved_pk)
    assert b64(ved_pk) == v["verifier"]["public_key"] and b64(vml_pk) == v["verifier"]["public_key_mldsa"]

    roots = [pair(f"root-{i}") for i in (1, 2, 3)]
    reg = registry_bytes(kid, ved_pk, vml_pk)
    msg = hybrid_registry_signing_message(reg)
    sigs = "".join(f"{key_id_for(r[2])} {b64(r[0].sign(msg))} {b64(r[1].sign(msg))}\n" for r in (roots[0], roots[2]))
    swapped = registry_bytes(kid, ved_pk, other_ml_pk)

    h001 = next(t for t in v["record_vectors"] if t["id"] == "H-001")
    out = []
    for vid, desc, reg_b, want_signers, want_reason in [
        ("H-012", "registry entry lists both keys, roots 1 and 3 sign it; record of H-001 checked with the ML-DSA-65 key from that entry",
         reg, sorted([key_id_for(roots[0][2]), key_id_for(roots[2][2])]), None),
        ("H-013", "same registry with only the ML-DSA-65 key replaced, signatures of H-012 kept: registry refused",
         swapped, None, None),
    ]:
        got = signers(reg_b, sigs, tr)
        assert got == want_signers, (vid, got, want_signers)
        entry = json.loads(reg_b)["verifiers"][0]
        if got is not None:
            ml = b64decode_strict(entry["public_key_mldsa"])
            reason = hybrid_exclusion_reason(ved_pk, ml, v["artifact_id"], SimpleNamespace(**h001["record"]))
            assert reason == want_reason, (vid, reason)
        out.append({
            "id": vid,
            "description": desc,
            "registry": reg_b.decode(),
            "signatures": sigs,
            "expected_signers": want_signers,
            "record_vector": "H-001",
            "expected_reason": want_reason,
        })
    v["binding_vectors"] = out
    OUT.write_text(json.dumps(v, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}: binding vectors {', '.join(t['id'] for t in out)}")


if __name__ == "__main__":
    main()
