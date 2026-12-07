"""Writes tests/golden/hybrid_vectors.json: vectors H-001 to H-011 for the
hybrid signature profile (docs/post-quantum.md, gravit_verifier/hybrid.py).

TEST keys only, derived from public seeds (Ed25519, ML-DSA-65) or generated
once (SLH-DSA). ML-DSA signing is randomised, so running this again gives
other signature bytes with the same expected outcomes; CI therefore checks
the outcomes (tests/test_hybrid.py, rust/tests/hybrid.rs), not regeneration.

    pip install -e ".[pq]" && python tools/make_hybrid_vectors.py
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import slhdsa  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey  # noqa: E402

from gravit_verifier.hybrid import (  # noqa: E402
    hybrid_exclusion_reason,
    hybrid_registry_signing_message,
    hybrid_signing_message,
    log_root_message,
    log_root_rejection_reason,
    verify_hybrid_registry_signatures,
    HybridTrustRoot,
)
from gravit_verifier.registry import RegistryError, key_id_for, signing_message  # noqa: E402

OUT = ROOT / "tests" / "golden" / "hybrid_vectors.json"


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def seed(label: str) -> bytes:
    return hashlib.sha256(f"gravit-hybrid-test-{label}".encode()).digest()


def raw_pub(k) -> bytes:
    return k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def pair(label: str):
    ed = Ed25519PrivateKey.from_private_bytes(seed(f"{label}-ed25519"))
    ml = MLDSA65PrivateKey.from_seed_bytes(seed(f"{label}-mldsa65"))
    return ed, ml, raw_pub(ed), ml.public_key().public_bytes_raw()


def flip(sig_b64: str) -> str:
    raw = bytearray(base64.b64decode(sig_b64))
    raw[len(raw) // 2] ^= 0x01
    return b64(bytes(raw))


def main() -> None:
    ved, vml, ved_pk, vml_pk = pair("verifier")
    kid = key_id_for(ved_pk)
    artifact_id = "artifact-hybrid-0001"
    base = {
        "record_id": "rec-hybrid-0001",
        "verifier_id": "verifier-hybrid-a",
        "theta": 0.875,
        "result": True,
        "timestamp": "2026-12-07T12:00:00Z",
        "provenance": "hybrid-test",
        "integrity_hash": hashlib.sha256(b"hybrid test evidence").hexdigest(),
        "key_id": kid,
    }
    ns = SimpleNamespace(**base, signature="")
    msg2 = hybrid_signing_message(artifact_id, ns)
    good = dict(base, signature=b64(ved.sign(msg2)), signature_mldsa=b64(vml.sign(msg2)))

    other = SimpleNamespace(**dict(base, theta=0.5), signature="")
    msg_other = hybrid_signing_message(artifact_id, other)
    msg1 = signing_message(artifact_id, ns)

    records = [
        ("H-001", "Ed25519 and ML-DSA-65 both valid over the same v2 message", good, None),
        ("H-002", "ML-DSA-65 signature missing", {k: v for k, v in good.items() if k != "signature_mldsa"}, "missing_signature_mldsa"),
        ("H-003", "ML-DSA-65 signature altered (one bit)", dict(good, signature_mldsa=flip(good["signature_mldsa"])), "bad_signature_mldsa"),
        ("H-004", "Ed25519 signature altered (one bit), ML-DSA-65 valid", dict(good, signature=flip(good["signature"])), "bad_signature"),
        ("H-005", "both valid, but ML-DSA-65 signed a different message (theta 0.5)", dict(good, signature_mldsa=b64(vml.sign(msg_other))), "bad_signature_mldsa"),
        ("H-006", "both signatures made over the v1 message (domain gravit-evidence-v1)", dict(good, signature=b64(ved.sign(msg1)), signature_mldsa=b64(vml.sign(msg1))), "bad_signature"),
        ("H-011", "ML-DSA-65 signature made with a non-empty context string", dict(good, signature_mldsa=b64(vml.sign(msg2, b"gravit"))), "bad_signature_mldsa"),
    ]
    record_vectors = []
    for vid, desc, rec, expected in records:
        got = hybrid_exclusion_reason(ved_pk, vml_pk, artifact_id, SimpleNamespace(**rec))
        assert got == expected, (vid, got, expected)
        record_vectors.append({"id": vid, "description": desc, "record": rec, "expected_reason": expected})

    roots = [pair(f"root-{i}") for i in (1, 2, 3)]
    trust_root = {
        "trust_root_version": 2,
        "threshold": 2,
        "root_keys": [{"key_id": key_id_for(r[2]), "public_key": b64(r[2]), "public_key_mldsa": b64(r[3])} for r in roots],
    }
    trust_root_bytes = (json.dumps(trust_root, indent=2) + "\n").encode()
    tr = HybridTrustRoot.from_bytes(trust_root_bytes)
    registry_doc = {"registry_version": 1, "verifiers": [{"key_id": kid, "public_key": b64(ved_pk), "operator": "operator-a", "revoked": False}]}
    registry_bytes = (json.dumps(registry_doc, indent=2) + "\n").encode()
    rmsg = hybrid_registry_signing_message(registry_bytes)

    def line(r, ml_ok=True):
        ed, ml, pk, _ = r
        ml_sig = ml.sign(rmsg) if ml_ok else ml.sign(rmsg + b"x")
        return f"{key_id_for(pk)} {b64(ed.sign(rmsg))} {b64(ml_sig)}"

    registry_vectors = []
    for vid, desc, sigs, expected in [
        ("H-007", "root 1 both valid; root 2 Ed25519 valid but ML-DSA-65 over other bytes: 1 of 2 required", line(roots[0]) + "\n" + line(roots[1], ml_ok=False) + "\n", None),
        ("H-008", "roots 1 and 3 both valid: threshold 2 met", line(roots[0]) + "\n" + line(roots[2]) + "\n", sorted([key_id_for(roots[0][2]), key_id_for(roots[2][2])])),
    ]:
        try:
            got = verify_hybrid_registry_signatures(registry_bytes, sigs, tr)
        except RegistryError:
            got = None
        assert got == expected, (vid, got, expected)
        registry_vectors.append({"id": vid, "description": desc, "signatures": sigs, "expected_signers": expected})

    slh = slhdsa.KeyPair.gen(slhdsa.sha2_128s)
    slh_pk = slh.pub.digest()
    log_root = {"date": "2026-12-07", "tree_size": 1024, "root": hashlib.sha256(b"hybrid test log root").hexdigest()}
    slh_sig = b64(slh.sign_pure(log_root_message(log_root), False, b""))
    log_root_vectors = []
    for vid, desc, sig, expected in [
        ("H-009", "SLH-DSA-SHA2-128s signature over the daily log root valid", slh_sig, None),
        ("H-010", "SLH-DSA-SHA2-128s signature altered (one bit)", flip(slh_sig), "bad_signature_slhdsa"),
    ]:
        got = log_root_rejection_reason(slh_pk, log_root, sig)
        assert got == expected, (vid, got, expected)
        log_root_vectors.append({"id": vid, "description": desc, "log_root": log_root, "signature": sig, "expected_reason": expected})

    doc = {
        "profile": "gravit hybrid signature profile, phase P1 (docs/post-quantum.md)",
        "note": "TEST keys from public seeds; never use them for anything real.",
        "artifact_id": artifact_id,
        "verifier": {"key_id": kid, "public_key": b64(ved_pk), "public_key_mldsa": b64(vml_pk)},
        "record_vectors": record_vectors,
        "trust_root": trust_root_bytes.decode(),
        "registry": registry_bytes.decode(),
        "registry_vectors": registry_vectors,
        "log_root_public_key_slhdsa": b64(slh_pk),
        "log_root_vectors": log_root_vectors,
    }
    OUT.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}: {len(record_vectors) + len(registry_vectors) + len(log_root_vectors)} vectors")


if __name__ == "__main__":
    main()
