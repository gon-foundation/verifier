"""Hybrid signature profile, phase P1: replays tests/golden/hybrid_vectors.json
(H-001 to H-011). The Rust port replays the same file (rust/tests/hybrid.rs)."""
import base64
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("slhdsa")
pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")

from gravit_verifier.hybrid import (  # noqa: E402
    HybridTrustRoot,
    hybrid_exclusion_reason,
    log_root_rejection_reason,
    verify_hybrid_registry_signatures,
)
from gravit_verifier.registry import RegistryError  # noqa: E402

V = json.loads((Path(__file__).parent / "golden" / "hybrid_vectors.json").read_text(encoding="utf-8"))
ED = base64.b64decode(V["verifier"]["public_key"])
ML = base64.b64decode(V["verifier"]["public_key_mldsa"])


@pytest.mark.parametrize("t", V["record_vectors"], ids=lambda t: t["id"])
def test_record_vectors(t):
    got = hybrid_exclusion_reason(ED, ML, V["artifact_id"], SimpleNamespace(**t["record"]))
    assert got == t["expected_reason"]


@pytest.mark.parametrize("t", V["registry_vectors"], ids=lambda t: t["id"])
def test_registry_vectors(t):
    root = HybridTrustRoot.from_bytes(V["trust_root"].encode())
    try:
        got = verify_hybrid_registry_signatures(V["registry"].encode(), t["signatures"], root)
    except RegistryError:
        got = None
    assert got == t["expected_signers"]


@pytest.mark.parametrize("t", V["log_root_vectors"], ids=lambda t: t["id"])
def test_log_root_vectors(t):
    pk = base64.b64decode(V["log_root_public_key_slhdsa"])
    assert log_root_rejection_reason(pk, t["log_root"], t["signature"]) == t["expected_reason"]


def test_eleven_vectors():
    assert len(V["record_vectors"]) + len(V["registry_vectors"]) + len(V["log_root_vectors"]) == 11


def test_v1_registry_signature_file_is_not_hybrid():
    root = HybridTrustRoot.from_bytes(V["trust_root"].encode())
    line = V["registry_vectors"][1]["signatures"].split("\n")[0]
    kid, ed, _ = line.split(" ")
    with pytest.raises(RegistryError):
        verify_hybrid_registry_signatures(V["registry"].encode(), f"{kid} {ed}\n", root)


def test_trust_root_version_1_is_refused():
    doc = json.loads(V["trust_root"])
    doc["trust_root_version"] = 1
    with pytest.raises(RegistryError):
        HybridTrustRoot.from_bytes(json.dumps(doc).encode())
