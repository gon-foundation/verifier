"""
Hybrid signature profile, phase P1 (docs/post-quantum.md).

Experimental and not yet used by the kernel: the decisions of `kernel.py` and
the golden vectors in tests/golden/vectors.json do not depend on this module.

- Evidence Record: Ed25519 and ML-DSA-65 (FIPS 204) over the same message,
  first line "gravit-evidence-v2". Admitted only if both signatures hold.
- Verifier Registry: each root key is a pair (Ed25519, ML-DSA-65) and signs
  "gravit-registry-v2\\n" + the registry bytes; a root counts toward the
  threshold only if both of its signatures hold.
- Daily log root: SLH-DSA-SHA2-128s (FIPS 205).

ML-DSA and SLH-DSA are used in "pure" mode with an empty context string.
Needs the optional dependencies: pip install "gravit-verifier[pq]".
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .registry import (
    MISSING,
    MalformedRecord,
    RegistryError,
    _is_exact_int,
    _public_key_entries,
    _verify,
    b64decode_strict,
    record_is_well_formed,
    signing_message,
)

HYBRID_SIGNING_DOMAIN = "gravit-evidence-v2"
HYBRID_REGISTRY_DOMAIN = b"gravit-registry-v2\n"
LOG_ROOT_DOMAIN = "gravit-logroot-v1"

MLDSA65_PUBLIC_KEY_LEN = 1952
MLDSA65_SIGNATURE_LEN = 3309
SLHDSA_SHA2_128S_PUBLIC_KEY_LEN = 32
SLHDSA_SHA2_128S_SIGNATURE_LEN = 7856


def verify_mldsa65(public_key: bytes, signature: bytes, message: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

    if len(public_key) != MLDSA65_PUBLIC_KEY_LEN or len(signature) != MLDSA65_SIGNATURE_LEN:
        return False
    try:
        MLDSA65PublicKey.from_public_bytes(public_key).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def verify_slhdsa_sha2_128s(public_key: bytes, signature: bytes, message: bytes) -> bool:
    import slhdsa

    if len(public_key) != SLHDSA_SHA2_128S_PUBLIC_KEY_LEN or len(signature) != SLHDSA_SHA2_128S_SIGNATURE_LEN:
        return False
    try:
        return bool(slhdsa.PublicKey.from_digest(public_key, slhdsa.sha2_128s).verify_pure(message, signature, b""))
    except Exception:  # the library raises its own types on malformed input
        return False


# --- Evidence Records ---------------------------------------------------------

def hybrid_signing_message(artifact_id: str, record: Any) -> bytes:
    """The exact bytes both algorithms sign. Raises MalformedRecord."""
    return signing_message(artifact_id, record, HYBRID_SIGNING_DOMAIN)


def hybrid_exclusion_reason(
    ed25519_public_key: bytes, mldsa_public_key: bytes, artifact_id: str, record: Any
) -> Optional[str]:
    """None if the Record is admitted under the hybrid profile, otherwise the
    reason: malformed, unsigned, missing_signature_mldsa, bad_signature,
    bad_signature_mldsa. Checks run in this fixed order."""
    if not record_is_well_formed(record):
        return "malformed"
    sig_mldsa = getattr(record, "signature_mldsa", MISSING)
    if sig_mldsa is not MISSING and not isinstance(sig_mldsa, str):
        return "malformed"
    if not record.key_id or not record.signature:
        return "unsigned"
    if sig_mldsa is MISSING or not sig_mldsa:
        return "missing_signature_mldsa"
    try:
        message = hybrid_signing_message(artifact_id, record)
    except MalformedRecord:
        return "malformed"
    sig = b64decode_strict(record.signature)
    if sig is None or len(sig) != 64 or not _verify(ed25519_public_key, sig, message):
        return "bad_signature"
    sig2 = b64decode_strict(sig_mldsa)
    if sig2 is None or not verify_mldsa65(mldsa_public_key, sig2, message):
        return "bad_signature_mldsa"
    return None


# --- Verifier Registry --------------------------------------------------------

class HybridTrustRoot:
    """Root key pairs (Ed25519, ML-DSA-65) and the threshold.
    File format: {"trust_root_version": 2, "threshold": n,
    "root_keys": [{"key_id", "public_key", "public_key_mldsa"}]}.
    key_id is derived from the Ed25519 key, as in version 1."""

    def __init__(self, keys: Dict[str, Tuple[bytes, bytes]], threshold: int, digest: str) -> None:
        self.keys = keys
        self.threshold = threshold
        self.digest = digest

    @classmethod
    def from_bytes(cls, data: bytes) -> "HybridTrustRoot":
        try:
            doc = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as e:
            raise RegistryError(f"trust root is not valid JSON: {e}") from e
        if not isinstance(doc, dict) or not _is_exact_int(doc.get("trust_root_version"), 2):
            raise RegistryError("trust_root_version must be 2")
        keys: Dict[str, Tuple[bytes, bytes]] = {}
        seen_mldsa: set = set()
        for i, (kid, pk, v) in enumerate(_public_key_entries(doc.get("root_keys"), "root_keys")):
            mpk = b64decode_strict(v.get("public_key_mldsa"))
            if mpk is None or len(mpk) != MLDSA65_PUBLIC_KEY_LEN:
                raise RegistryError(f"root_keys[{i}].public_key_mldsa must be base64 of {MLDSA65_PUBLIC_KEY_LEN} bytes")
            if mpk in seen_mldsa:
                raise RegistryError(f"root_keys[{i}] duplicates an earlier ML-DSA key")
            seen_mldsa.add(mpk)
            keys[kid] = (pk, mpk)
        threshold = doc.get("threshold")
        if isinstance(threshold, bool) or not isinstance(threshold, int) or threshold < 1:
            raise RegistryError("threshold must be a positive integer")
        if threshold > len(keys):
            raise RegistryError("threshold is larger than the number of root keys")
        if 2 * threshold <= len(keys):
            raise RegistryError("threshold must be more than half of the root keys")
        return cls(keys, threshold, hashlib.sha256(data).hexdigest())

    @classmethod
    def from_file(cls, path: str | Path) -> "HybridTrustRoot":
        return cls.from_bytes(Path(path).read_bytes())


def hybrid_registry_signing_message(registry_bytes: bytes) -> bytes:
    return HYBRID_REGISTRY_DOMAIN + registry_bytes


def verify_hybrid_registry_signatures(data: bytes, signatures: str, root: HybridTrustRoot) -> List[str]:
    """Detached signature file, one `<root key_id> <base64 Ed25519> <base64 ML-DSA-65>`
    per line; blank lines and lines starting with '#' are ignored. Returns the
    sorted key_ids of roots whose two signatures both verify; raises
    RegistryError if they are fewer than root.threshold."""
    message = hybrid_registry_signing_message(data)
    signers: set = set()
    for n, raw in enumerate(signatures.split("\n"), 1):
        line = raw.strip(" \t\r")
        if not line or line.startswith("#"):
            continue
        parts = line.split(" ")
        if len(parts) != 3 or not all(parts):
            raise RegistryError(f"signature line {n} must be '<key_id> <ed25519> <ml-dsa-65>'")
        kid, ed_text, ml_text = parts
        ed = b64decode_strict(ed_text)
        ml = b64decode_strict(ml_text)
        if ed is None or len(ed) != 64:
            raise RegistryError(f"signature line {n}: Ed25519 signature is not base64 of 64 bytes")
        if ml is None or len(ml) != MLDSA65_SIGNATURE_LEN:
            raise RegistryError(f"signature line {n}: ML-DSA-65 signature is not base64 of {MLDSA65_SIGNATURE_LEN} bytes")
        if kid in root.keys:
            pk, mpk = root.keys[kid]
            if _verify(pk, ed, message) and verify_mldsa65(mpk, ml, message):
                signers.add(kid)
    if len(signers) < root.threshold:
        raise RegistryError(
            f"registry has {len(signers)} valid hybrid root signature(s), {root.threshold} required"
        )
    return sorted(signers)


# --- Daily log roots ----------------------------------------------------------

_DATE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def log_root_message(log_root: Dict[str, Any]) -> bytes:
    """Four lines: "gravit-logroot-v1", the date (YYYY-MM-DD), the tree size
    (decimal), the Merkle root (64 lowercase hex). Raises MalformedRecord."""
    date = log_root.get("date")
    size = log_root.get("tree_size")
    root = log_root.get("root")
    if not isinstance(date, str) or not _DATE.match(date):
        raise MalformedRecord("date must be YYYY-MM-DD")
    if isinstance(size, bool) or not isinstance(size, int) or size < 0:
        raise MalformedRecord("tree_size must be a non-negative integer")
    if not isinstance(root, str) or not _HEX64.match(root):
        raise MalformedRecord("root must be 64 lowercase hex characters")
    return "\n".join([LOG_ROOT_DOMAIN, date, str(size), root]).encode("utf-8")


def log_root_rejection_reason(slhdsa_public_key: bytes, log_root: Dict[str, Any], signature: Any) -> Optional[str]:
    """None if the SLH-DSA-SHA2-128s signature over the log root holds,
    otherwise "malformed" or "bad_signature_slhdsa"."""
    try:
        message = log_root_message(log_root)
    except MalformedRecord:
        return "malformed"
    sig = b64decode_strict(signature)
    if sig is None or not verify_slhdsa_sha2_128s(slhdsa_public_key, sig, message):
        return "bad_signature_slhdsa"
    return None
