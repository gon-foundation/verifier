"""
Verifier registry and signed evidence (CANON-SIG-011).

See docs/sybil-design.md. A Record counts toward Verified Fact only if it is
signed by a key listed in the registry, the key is not revoked, and the
signature verifies over the exact message produced by `signing_message()`.

Since v0.5.0 the registry itself is only accepted if at least `threshold`
root keys of a pinned TrustRoot have signed it (docs/root-key-custody.md).
"""

from __future__ import annotations

import base64
import hashlib
import re
import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .timestamps import parse_utc_timestamp

SIGNING_DOMAIN = "gravit-evidence-v1"
REGISTRY_SIGNING_DOMAIN = b"gravit-registry-v1\n"
MAX_REGISTRY_SERIAL = 2 ** 53 - 1  # the integers every JSON implementation reads exactly


class RegistryError(ValueError):
    """The registry file is invalid; the kernel must not use it."""


class MalformedRecord(ValueError):
    """The Record cannot be turned into a signing message."""


class _Missing:
    """Marks a required Record member that was absent in the input JSON."""

    def __repr__(self) -> str:
        return "MISSING"


MISSING = _Missing()
RECORD_TEXT_FIELDS = ("record_id", "verifier_id", "timestamp", "provenance", "integrity_hash", "key_id", "signature")
SIGNED_TEXT_FIELDS = tuple(f for f in RECORD_TEXT_FIELDS if f != "verifier_id")


def record_is_well_formed(record: Any, signed: bool = False) -> bool:
    """A Record is well formed when every text member is a string, theta is a
    finite JSON number (not a boolean) and result is true, false or null.
    A malformed Record is excluded with reason "malformed" before any other
    check; it never counts and never makes the request fail.

    With a registry (`signed`), verifier_id is not part of the signing
    message and the verifier identity is the Operator of the key (GEVP
    Section 4.5), so verifier_id is ignored: "malformed" means only that the
    signing message cannot be formed (Section 6). Otherwise removing the
    unsigned verifier_id from a signed false Record would exclude it and
    lift its veto (GHSA-8m5r-qjj5-7697)."""
    fields = SIGNED_TEXT_FIELDS if signed else RECORD_TEXT_FIELDS
    if any(not isinstance(getattr(record, f, MISSING), str) for f in fields):
        return False
    theta = getattr(record, "theta", MISSING)
    if isinstance(theta, bool) or not isinstance(theta, (int, float)) or not math.isfinite(theta):
        return False
    result = getattr(record, "result", MISSING)
    return result is True or result is False or result is None


def excluded_entry(record: Any, reason: str) -> Dict[str, Any]:
    rid = getattr(record, "record_id", MISSING)
    return {"record_id": rid if isinstance(rid, str) else None, "reason": reason}


@dataclass(frozen=True)
class RegisteredKey:
    key_id: str
    public_key: bytes
    operator: str
    revoked: bool
    # Optional references to the evidence behind this operator assignment (e.g. the signed
    # independence statement under registry/POLICY.md section 3). Informative only: the kernel's
    # decisions do not depend on it; gravit_verifier.explain reports it.
    independence_evidence: Tuple[Dict[str, str], ...] = ()
    # Optional RFC 3339 time from which the Trust Root lists this key
    # (docs/compromise-resumption.md). Kept as text; CANON-MND-013 parses it
    # and treats an unparseable value as absent.
    valid_from: Optional[str] = None


def key_id_for(public_key: bytes) -> str:
    """First 16 hex chars of SHA-256 over the raw 32-byte public key."""
    return hashlib.sha256(public_key).hexdigest()[:16]


def b64decode_strict(s: Any) -> Optional[bytes]:
    """Standard base64 with padding; None unless `s` is its canonical encoding."""
    if not isinstance(s, str):
        return None
    try:
        raw = base64.b64decode(s, validate=True)
    except ValueError:
        return None
    return raw if base64.b64encode(raw).decode("ascii") == s else None


def _is_exact_int(value: Any, expected: int) -> bool:
    """JSON integer equal to `expected`; rejects 1.0 and true (Python treats both as 1)."""
    return isinstance(value, int) and not isinstance(value, bool) and value == expected


def _public_key_entries(entries: Any, what: str) -> List[Tuple[str, bytes, Dict[str, Any]]]:
    """Validate a list of {key_id, public_key, ...}: canonical base64 of 32
    bytes, key_id derived from the key, no duplicates."""
    if not isinstance(entries, list):
        raise RegistryError(f"'{what}' must be a list")
    out: List[Tuple[str, bytes, Dict[str, Any]]] = []
    seen_ids: set = set()
    seen_public: set = set()
    for i, v in enumerate(entries):
        if not isinstance(v, dict):
            raise RegistryError(f"{what}[{i}] must be an object")
        pk = b64decode_strict(v.get("public_key"))
        if pk is None or len(pk) != 32:
            raise RegistryError(f"{what}[{i}].public_key must be base64 of 32 bytes")
        kid = v.get("key_id")
        if kid != key_id_for(pk):
            raise RegistryError(f"{what}[{i}].key_id does not match its public_key")
        if kid in seen_ids or pk in seen_public:
            raise RegistryError(f"{what}[{i}] duplicates an earlier key")
        seen_ids.add(kid)
        seen_public.add(pk)
        out.append((kid, pk, v))
    return out


def _independence_evidence(value: Any, i: int) -> Tuple[Dict[str, str], ...]:
    """Optional list of {"type", "sha256", "ref"?} entries; sha256 is the digest of the evidence document."""
    if value is None:
        return ()
    if not isinstance(value, list):
        raise RegistryError(f"verifiers[{i}].independence_evidence must be a list")
    out = []
    for j, e in enumerate(value):
        if not isinstance(e, dict) or not isinstance(e.get("type"), str) or not e["type"]:
            raise RegistryError(f"verifiers[{i}].independence_evidence[{j}] needs a non-empty 'type'")
        digest = e.get("sha256")
        if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise RegistryError(f"verifiers[{i}].independence_evidence[{j}].sha256 must be 64 lowercase hex characters")
        ref = e.get("ref", "")
        if not isinstance(ref, str):
            raise RegistryError(f"verifiers[{i}].independence_evidence[{j}].ref must be a string")
        out.append({"type": e["type"], "sha256": digest, "ref": ref})
    return tuple(out)


def _verify(public_key: bytes, signature: bytes, message: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


class TrustRoot:
    """Pinned root public keys and the number of them that must sign a
    registry. Comes from deployment configuration, never from the registry."""

    def __init__(self, keys: Dict[str, bytes], threshold: int, digest: str) -> None:
        self.keys = keys
        self.threshold = threshold
        self.digest = digest  # SHA-256 hex of the trust root file bytes

    @classmethod
    def from_bytes(cls, data: bytes) -> "TrustRoot":
        try:
            doc = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as e:
            raise RegistryError(f"trust root is not valid JSON: {e}") from e
        if not isinstance(doc, dict) or not _is_exact_int(doc.get("trust_root_version"), 1):
            raise RegistryError("trust_root_version must be 1")
        entries = _public_key_entries(doc.get("root_keys"), "root_keys")
        threshold = doc.get("threshold")
        if isinstance(threshold, bool) or not isinstance(threshold, int) or threshold < 1:
            raise RegistryError("threshold must be a positive integer")
        if threshold > len(entries):
            raise RegistryError("threshold is larger than the number of root keys")
        if 2 * threshold <= len(entries):
            raise RegistryError("threshold must be more than half of the root keys")
        return cls({kid: pk for kid, pk, _ in entries}, threshold, hashlib.sha256(data).hexdigest())

    @classmethod
    def from_file(cls, path: str | Path) -> "TrustRoot":
        return cls.from_bytes(Path(path).read_bytes())


def registry_signing_message(registry_bytes: bytes) -> bytes:
    """What a root key holder signs: a domain tag plus the exact file bytes."""
    return REGISTRY_SIGNING_DOMAIN + registry_bytes


def verify_registry_signatures(data: bytes, signatures: str, root: TrustRoot) -> List[str]:
    """Check the detached signature file (one `<root key_id> <base64 signature>`
    per line; blank lines and lines starting with '#' are ignored). Returns the
    sorted key_ids of distinct root keys with a valid signature; raises
    RegistryError if they are fewer than root.threshold. Lines from keys not
    in the trust root, or with a wrong signature, are not counted."""
    message = registry_signing_message(data)
    signers: set = set()
    for n, raw in enumerate(signatures.split("\n"), 1):
        line = raw.strip(" \t\r")
        if not line or line.startswith("#"):
            continue
        parts = line.split(" ")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise RegistryError(f"signature line {n} must be '<key_id> <signature>'")
        kid, sig_text = parts
        sig = b64decode_strict(sig_text)
        if sig is None or len(sig) != 64:
            raise RegistryError(f"signature line {n} is not base64 of 64 bytes")
        if kid in root.keys and _verify(root.keys[kid], sig, message):
            signers.add(kid)
    if len(signers) < root.threshold:
        raise RegistryError(
            f"registry has {len(signers)} valid root signature(s), {root.threshold} required"
        )
    return sorted(signers)


class VerifierRegistry:
    def __init__(
        self, keys: Dict[str, RegisteredKey], digest: str, trust_root_digest: str, signers: List[str],
        withdrawn_mandate_events: frozenset = frozenset(), accepted_schemas: frozenset = frozenset(),
        serial: Optional[int] = None, expires: Optional[int] = None,
    ) -> None:
        self.keys = keys
        # GEVP-21: schema identifiers an Artifact Statement may name (CANON-VAL-002).
        # Covered by the root signatures, so a requester cannot extend the list.
        self.accepted_schemas = accepted_schemas
        # docs/compromise-edge-cases.md: SHA3-256 hex digests of mandate events
        # the Trust Root withdrew; CANON-MND-013 excludes them.
        self.withdrawn_mandate_events = withdrawn_mandate_events
        self.digest = digest  # SHA-256 hex of the registry file bytes
        self.trust_root_digest = trust_root_digest
        self.signers = signers  # root key_ids whose signatures verified
        # docs/registry-rollback.md: registry_serial, and registry_expires in
        # seconds since 1970; None when the registry does not carry the member.
        self.serial = serial
        self.expires = expires

    @classmethod
    def from_bytes(cls, data: bytes, signatures: str, trust_root: TrustRoot) -> "VerifierRegistry":
        """Accept the registry only if enough root keys signed these exact bytes."""
        signers = verify_registry_signatures(data, signatures, trust_root)
        try:
            doc = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as e:
            raise RegistryError(f"registry is not valid JSON: {e}") from e
        if not isinstance(doc, dict) or not _is_exact_int(doc.get("registry_version"), 1):
            raise RegistryError("registry_version must be 1")

        keys: Dict[str, RegisteredKey] = {}
        for i, (kid, pk, v) in enumerate(_public_key_entries(doc.get("verifiers"), "verifiers")):
            operator = v.get("operator")
            if not isinstance(operator, str) or not operator:
                raise RegistryError(f"verifiers[{i}].operator must be a non-empty string")
            revoked = v.get("revoked", False)
            if not isinstance(revoked, bool):
                raise RegistryError(f"verifiers[{i}].revoked must be true or false")
            valid_from = v.get("valid_from")
            if valid_from is not None and not isinstance(valid_from, str):
                raise RegistryError(f"verifiers[{i}].valid_from must be a string")
            keys[kid] = RegisteredKey(kid, pk, operator, revoked,
                                      _independence_evidence(v.get("independence_evidence"), i), valid_from)
        withdrawn = doc.get("withdrawn_mandate_events", [])
        if not isinstance(withdrawn, list) or not all(
                isinstance(w, str) and re.fullmatch(r"[0-9a-f]{64}", w) for w in withdrawn):
            raise RegistryError("withdrawn_mandate_events must be a list of SHA3-256 hex digests")
        schemas = doc.get("accepted_schemas", [])
        if not isinstance(schemas, list) or not all(
                isinstance(x, str) and x and "\n" not in x and "\r" not in x for x in schemas):
            raise RegistryError("accepted_schemas must be a list of non-empty strings without line breaks")
        serial = doc.get("registry_serial")
        if "registry_serial" in doc and (isinstance(serial, bool) or not isinstance(serial, int)
                                         or not 1 <= serial <= MAX_REGISTRY_SERIAL):
            raise RegistryError("registry_serial must be an integer from 1 to 2^53-1")
        expires = parse_utc_timestamp(doc.get("registry_expires"))
        if "registry_expires" in doc and expires is None:
            raise RegistryError("registry_expires must be a timestamp YYYY-MM-DDTHH:MM:SSZ")
        return cls(keys, hashlib.sha256(data).hexdigest(), trust_root.digest, signers, frozenset(withdrawn),
                   frozenset(schemas), serial, expires)

    @classmethod
    def from_file(cls, path: str | Path, trust_root: TrustRoot) -> "VerifierRegistry":
        """Reads `path` and its detached signatures from `path` + '.sig'."""
        path = Path(path)
        sig_path = path.with_name(path.name + ".sig")
        return cls.from_bytes(path.read_bytes(), sig_path.read_text(encoding="utf-8"), trust_root)


def registry_in_force(registry: Optional[VerifierRegistry], context: Any) -> Optional[VerifierRegistry]:
    """The registry to decide with, or None if it has expired at the
    evaluation_time of the context, or if it carries registry_expires and the
    context has no valid evaluation_time. The caller must take evaluation_time
    from its own clock, not from the requester."""
    if registry is None or registry.expires is None:
        return registry
    now = parse_utc_timestamp(context.get("evaluation_time")) if isinstance(context, dict) else None
    return registry if now is not None and now <= registry.expires else None


def check_registry_update(
    offered: VerifierRegistry, accepted_serial: Optional[int] = None, accepted_digest: Optional[str] = None,
    minimum_serial: Optional[int] = None, previous: Optional[VerifierRegistry] = None,
) -> Optional[str]:
    """May `offered`, already verified by from_bytes, be used for new decisions?
    Returns None if so, otherwise the reason (docs/registry-rollback.md).

    accepted_serial and accepted_digest are what the caller stored for the
    newest registry it accepted; minimum_serial comes from its configuration;
    previous is the registry accepted last, if the caller still holds it; without
    an accepted_serial its serial counts as the accepted one. After
    None the caller stores offered.serial and offered.digest durably, in one
    atomic step with this check, before the first decision. Not for repeating
    an earlier decision: that uses the registry the decision names."""
    if accepted_serial is None and previous is not None:
        accepted_serial, accepted_digest = previous.serial, previous.digest
    if offered.serial is None:
        if accepted_serial is not None or minimum_serial is not None:
            return "registry has no serial"
    else:
        if minimum_serial is not None and offered.serial < minimum_serial:
            return "registry serial is lower than the configured minimum"
        if accepted_serial is not None:
            if offered.serial < accepted_serial:
                return "registry serial is lower than the accepted serial"
            if offered.serial == accepted_serial and offered.digest != accepted_digest:
                return "another registry has the accepted serial"
    return _successor_error(previous, offered) if previous is not None else None


def _successor_error(previous: VerifierRegistry, offered: VerifierRegistry) -> Optional[str]:
    """What a later registry must keep; the checks run in this order over all keys."""
    pairs = [(old, offered.keys.get(kid)) for kid, old in previous.keys.items()]
    if any(new is None for _, new in pairs):
        return "a key of the previous registry is missing"
    if any(new.operator != old.operator for old, new in pairs):
        return "the operator of a key changed"
    if any(old.revoked and not new.revoked for old, new in pairs):
        return "a revoked key is no longer revoked"
    if any(new.valid_from != old.valid_from for old, new in pairs):
        return "the valid_from of a key changed"
    if not previous.withdrawn_mandate_events <= offered.withdrawn_mandate_events:
        return "a withdrawn mandate event is no longer listed"
    return None


def signing_message(artifact_id: str, record: Any, domain: str = SIGNING_DOMAIN) -> bytes:
    """The exact bytes a verifier signs. Raises MalformedRecord.
    `domain` is the first line; the hybrid profile (hybrid.py) uses "gravit-evidence-v2"."""
    text_fields = [
        artifact_id,
        record.record_id,
        record.timestamp,
        record.provenance,
        record.integrity_hash,
    ]
    for value in text_fields:
        if not isinstance(value, str) or "\n" in value or "\r" in value:
            raise MalformedRecord("text fields must be strings without line breaks")

    theta = record.theta
    if isinstance(theta, bool) or not isinstance(theta, (int, float)) or not math.isfinite(theta):
        raise MalformedRecord("theta must be a finite number")
    if theta == 0:
        theta = 0.0  # issue #35: -0 and 0 sign over the same text, "0.000000"
    theta_text = f"{theta:.6f}"
    if float(theta_text) != float(theta):
        raise MalformedRecord("theta must have at most 6 decimals")

    if record.result is True:
        result = "true"
    elif record.result is False:
        result = "false"
    elif record.result is None:
        result = "null"
    else:
        raise MalformedRecord("result must be true, false or null")

    lines = [
        domain,
        artifact_id,
        record.record_id,
        theta_text,
        result,
        record.timestamp,
        record.provenance,
        record.integrity_hash,
    ]
    return "\n".join(lines).encode("utf-8")


def screen_evidence(
    registry: VerifierRegistry, artifact_id: str, evidence: List[Any]
) -> Tuple[List[Tuple[Any, str]], List[Dict[str, str]]]:
    """Split evidence into admissible (record, operator) pairs and excluded
    {record_id, reason} entries. Check order is fixed (see design §5)."""
    admissible: List[Tuple[Any, str]] = []
    excluded: List[Dict[str, str]] = []
    for e in evidence:
        reason = "malformed" if not record_is_well_formed(e, signed=True) else _exclusion_reason(registry, artifact_id, e)
        if reason is None:
            admissible.append((e, registry.keys[e.key_id].operator))
        else:
            excluded.append(excluded_entry(e, reason))
    return admissible, excluded


def _exclusion_reason(registry: VerifierRegistry, artifact_id: str, e: Any) -> Optional[str]:
    if not e.key_id or not e.signature:
        return "unsigned"
    key = registry.keys.get(e.key_id)
    if key is None:
        return "unknown_key"
    if key.revoked:
        return "revoked_key"
    try:
        message = signing_message(artifact_id, e)
    except MalformedRecord:
        return "malformed"
    signature = b64decode_strict(e.signature)
    if signature is None or len(signature) != 64:
        return "bad_signature"
    if not _verify(key.public_key, signature, message):
        return "bad_signature"
    return None
