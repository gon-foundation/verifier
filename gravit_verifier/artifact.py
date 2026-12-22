"""Artifact Statement and CANON-VAL-002 revision 2.0 (GEVP-21, Section "Artifact Statement").

The origin of an Artifact signs a statement with its key from the Verifier
Registry: artifact_id, the SHA3-256 hash of the content, the creation time and
the schema the claim follows. The content itself travels next to it in the
context (`artifact_content`, Base64), and the verifier computes the hash. A
statement is admissible only if all checks below pass, in this order; the
first that fails gives the reason. The Rust, Go and TypeScript ports implement
the same checks with the same reason strings.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any, Callable, Dict, Optional

from .registry import VerifierRegistry, _verify, b64decode_strict

ARTIFACT_RULE = "CANON-VAL-002"
ARTIFACT_DOMAIN = "gravit-artifact-v1"
STATEMENT_MEMBERS = ("artifact_id", "content_sha3_256", "created", "schema_id", "key_id", "signature")
_HEX64 = re.compile(r"[0-9a-f]{64}")


def artifact_signing_message(statement: Dict[str, str]) -> bytes:
    """The exact bytes the origin signs: five lines joined by a line feed, no trailing line feed."""
    lines = [ARTIFACT_DOMAIN, statement["artifact_id"], statement["content_sha3_256"], statement["created"],
             statement["schema_id"]]
    return "\n".join(lines).encode("utf-8")


def _no_line_break(s: str) -> bool:
    return "\n" not in s and "\r" not in s


def _well_formed(st: Any, parse_ts: Callable[[Any], Optional[int]]) -> bool:
    if not isinstance(st, dict) or any(not isinstance(st.get(m), str) for m in STATEMENT_MEMBERS):
        return False
    return (_no_line_break(st["artifact_id"]) and _HEX64.fullmatch(st["content_sha3_256"]) is not None
            and parse_ts(st["created"]) is not None and st["schema_id"] != "" and _no_line_break(st["schema_id"]))


def _fresh(created: int, context: Dict[str, Any], parse_ts: Callable[[Any], Optional[int]]) -> bool:
    """Without a freshness policy, freshness is not checked; with one, it must be valid
    and 0 <= evaluation_time - created <= freshness_max_age_seconds."""
    if "evaluation_time" not in context and "freshness_max_age_seconds" not in context:
        return True
    now = parse_ts(context.get("evaluation_time"))
    max_age = context.get("freshness_max_age_seconds")
    if now is None or isinstance(max_age, bool) or not isinstance(max_age, int) or max_age < 0:
        return False
    return 0 <= now - created <= max_age


def artifact_admissibility(context: Any, artifact_id: str, registry: Optional[VerifierRegistry],
                           parse_ts: Callable[[Any], Optional[int]]) -> Optional[Dict[str, Any]]:
    """The Decision Record member `artifact_admissibility`, or None when the
    context carries no `artifact_statement` (then nothing changes).

    origin: the Operator of key_id when the key is in the registry, else null.
    content_sha3_256: the hash the verifier computed over the decoded content,
    or null when `artifact_content` is not valid Base64."""
    if not isinstance(context, dict) or "artifact_statement" not in context:
        return None
    st = context["artifact_statement"]
    content = b64decode_strict(context.get("artifact_content"))
    digest = hashlib.sha3_256(content).hexdigest() if content is not None else None
    origin: Optional[str] = None

    def result(reason: str) -> Dict[str, Any]:
        return {"admissible": reason == "", "reason": reason, "origin": origin, "content_sha3_256": digest}

    if registry is None:
        return result("no_registry")
    if not _well_formed(st, parse_ts) or content is None:
        return result("malformed")
    key = registry.keys.get(st["key_id"])
    if key is not None:
        origin = key.operator
    if st["artifact_id"] != artifact_id:
        return result("artifact_mismatch")
    if key is None:
        return result("unknown_key")
    if key.revoked:
        return result("revoked_key")
    signature = b64decode_strict(st["signature"])
    if signature is None or len(signature) != 64 or not _verify(key.public_key, signature,
                                                                artifact_signing_message(st)):
        return result("bad_signature")
    if digest != st["content_sha3_256"]:
        return result("integrity")
    if not _fresh(parse_ts(st["created"]), context, parse_ts):
        return result("stale")
    if st["schema_id"] not in registry.accepted_schemas:
        return result("schema_not_accepted")
    return result("")
