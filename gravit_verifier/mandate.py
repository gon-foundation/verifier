"""Mandate events (CANON-MND-013) and evidence profiles.

Design notes: docs/suspension-events.md and docs/evidence-profiles.md.

Both checks run after the Decision Composer and only when the request context
asks for them (`mandate`, `evidence_profile`). Requests without these members
produce exactly the records, and decision_ids, they produced before.

Mandate events use the event types of Mandate Lifecycle Events (MLE, a proposed
OpenID Shared Signals profile). An adapter checks the Security Event Tokens as
received and hands the verifier one canonical event per SET, signed by a key of
the mandate issuer in the Verifier Registry. The kernel never reads a clock and
never fetches anything: the caller supplies evaluation_time and the events.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List, Optional, Tuple

from .registry import VerifierRegistry, _verify, b64decode_strict

MANDATE_RULE = "CANON-MND-013"
MANDATE_SIGNING_DOMAIN = "gravit-mandate-event-v1"
EVENT_TYPES = ("mandate-suspended", "mandate-resumed", "mandate-revoked", "stream-verification")
EVENT_TEXT_FIELDS = ("mandate_id", "event_type", "suspension_id", "event_timestamp", "issuer", "set_sha256")
_SHA256_HEX = re.compile(r"[0-9a-f]{64}")

PROFILE_MEMBERS = (
    "profile_id", "version", "claimed_state", "freshness_max_age_seconds", "high_impact",
    "registry_required", "mandate_required", "mandate_liveness_max_age_seconds",
)
EPISTEMIC_VALUES = ("Verified Fact", "Probabilistic Assessment", "Speculative Claim")


def _is_count(value: Any) -> bool:
    """A non-negative integer below 2^63 (JSON true/false are not integers)."""
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 2 ** 63


def _text_ok(value: Any) -> bool:
    return isinstance(value, str) and "\n" not in value and "\r" not in value


def mandate_event_signing_message(event: Dict[str, Any]) -> bytes:
    """The exact bytes the mandate issuer signs: the domain line, then the six
    text members in fixed order, joined by line feeds. suspension_id is the
    empty string for events that carry none."""
    lines = [MANDATE_SIGNING_DOMAIN] + [event.get(f, "") for f in EVENT_TEXT_FIELDS]
    return "\n".join(lines).encode("utf-8")


def _event_malformed(e: Any, parse_ts) -> bool:
    if not isinstance(e, dict):
        return True
    for f in EVENT_TEXT_FIELDS:
        if f == "suspension_id" and f not in e:
            continue
        if not _text_ok(e.get(f)):
            return True
    if e["event_type"] not in EVENT_TYPES or not e["mandate_id"] or not e["issuer"]:
        return True
    if e["event_type"] in ("mandate-suspended", "mandate-resumed") and not e.get("suspension_id"):
        return True
    if not _SHA256_HEX.fullmatch(e["set_sha256"]):
        return True
    if parse_ts(e["event_timestamp"]) is None:
        return True
    if not _text_ok(e.get("key_id", "")) or not _text_ok(e.get("signature", "")):
        return True
    return False


def _event_exclusion(e: Any, ref: Dict[str, str], registry: VerifierRegistry,
                     eval_time: Optional[int], parse_ts) -> Optional[str]:
    """Fixed check order; the first failing check names the reason."""
    if _event_malformed(e, parse_ts):
        return "malformed"
    if e["mandate_id"] != ref["mandate_id"]:
        return "other mandate"
    if e["issuer"] != ref["issuer"]:
        return "other issuer"
    if not e.get("key_id") or not e.get("signature"):
        return "unsigned"
    key = registry.keys.get(e["key_id"])
    if key is None:
        return "unknown key"
    if key.revoked:
        return "revoked key"
    if key.operator != ref["issuer"]:
        return "key of another operator"
    sig = b64decode_strict(e["signature"])
    if sig is None or len(sig) != 64 or not _verify(key.public_key, sig, mandate_event_signing_message(e)):
        return "bad signature"
    if eval_time is not None and parse_ts(e["event_timestamp"]) > eval_time:
        return "after evaluation_time"
    return None


def mandate_state(context: Dict[str, Any], registry: Optional[VerifierRegistry],
                  canonical_json, parse_ts) -> Dict[str, Any]:
    """Evaluate the mandate named in the context. Returns the member written to
    the Decision Record: mandate_id, mandate_state (active, suspended, revoked,
    unknown), mandate_events_digest, counted_events, excluded_events, reason."""
    ref = context.get("mandate")
    events = context.get("mandate_events", [])
    out: Dict[str, Any] = {"mandate_id": None, "mandate_state": "unknown", "mandate_events_digest": None,
                           "counted_events": 0, "excluded_events": [], "reason": ""}
    if (not isinstance(ref, dict) or not _text_ok(ref.get("mandate_id")) or not ref.get("mandate_id")
            or not _text_ok(ref.get("issuer")) or not ref.get("issuer")):
        out["reason"] = "mandate reference malformed"
        return out
    out["mandate_id"] = ref["mandate_id"]
    if not isinstance(events, list):
        out["reason"] = "mandate_events is not a list"
        return out
    if registry is None:
        out["reason"] = "no accepted Verifier Registry to check mandate events"
        return out

    eval_time: Optional[int] = None
    if "evaluation_time" in context:
        eval_time = parse_ts(context["evaluation_time"])
        if eval_time is None:
            out["reason"] = "evaluation_time invalid"
            return out

    counted: List[Dict[str, Any]] = []
    for i, e in enumerate(events):
        why = _event_exclusion(e, ref, registry, eval_time, parse_ts)
        if why is None:
            counted.append(e)
        else:
            out["excluded_events"].append({"index": i, "reason": why})
    counted_sorted = sorted(counted, key=canonical_json)
    out["counted_events"] = len(counted)
    out["mandate_events_digest"] = hashlib.sha3_256(canonical_json(counted_sorted).encode("utf-8")).hexdigest()

    # MLE section 5.8: revoked is terminal; a resumption closes only the
    # suspension with its own suspension_id, even if it was recorded first.
    if any(e["event_type"] == "mandate-revoked" for e in counted):
        out["mandate_state"], out["reason"] = "revoked", "mandate revoked"
        return out
    opened = {e["suspension_id"] for e in counted if e["event_type"] == "mandate-suspended"}
    closed = {e["suspension_id"] for e in counted if e["event_type"] == "mandate-resumed"}
    if opened - closed:
        out["mandate_state"], out["reason"] = "suspended", "mandate suspended"
        return out

    if "mandate_liveness_max_age_seconds" in context:
        max_age = context["mandate_liveness_max_age_seconds"]
        if not _is_count(max_age) or eval_time is None:
            out["reason"] = "liveness policy incomplete or invalid"
            return out
        alive = any(e["event_type"] == "stream-verification"
                    and 0 <= eval_time - parse_ts(e["event_timestamp"]) <= max_age for e in counted)
        if not alive:
            out["reason"] = "no stream verification within the liveness bound"
            return out

    out["mandate_state"], out["reason"] = "active", "mandate active"
    return out


def profile_check(context: Dict[str, Any], claimed_state: Optional[str],
                  registry: Optional[VerifierRegistry], canonical_json) -> Dict[str, Any]:
    """Check the request against the evidence profile in the context. Stronger
    values than the profile are allowed; weaker or missing ones are not. A
    member this implementation does not support makes the profile unmet, so a
    profile is never reported as met on requirements nobody checked."""
    p = context.get("evidence_profile")
    out: Dict[str, Any] = {"profile_id": None, "version": None, "profile_digest": None, "met": False, "unmet": []}
    if not isinstance(p, dict) or not _text_ok(p.get("profile_id")) or not p.get("profile_id") \
            or not _is_count(p.get("version")) or p.get("version") < 1:
        out["unmet"].append("profile malformed")
        return out
    out["profile_id"], out["version"] = p["profile_id"], p["version"]
    out["profile_digest"] = hashlib.sha3_256(canonical_json(p).encode("utf-8")).hexdigest()
    unmet: List[str] = out["unmet"]

    for k in sorted(p):
        if k not in PROFILE_MEMBERS:
            unmet.append(f"unsupported member {k}")

    if "claimed_state" in p:
        if p["claimed_state"] not in EPISTEMIC_VALUES:
            unmet.append("claimed_state invalid in profile")
        elif claimed_state != p["claimed_state"]:
            unmet.append("claimed_state differs from profile")
    if "freshness_max_age_seconds" in p:
        v = p["freshness_max_age_seconds"]
        c = context.get("freshness_max_age_seconds")
        if not _is_count(v):
            unmet.append("freshness_max_age_seconds invalid in profile")
        elif not _is_count(c) or "evaluation_time" not in context or c > v:
            unmet.append("freshness policy weaker than profile")
    for flag, test, msg in (
        ("high_impact", lambda: context.get("high_impact") is True, "high_impact not set"),
        ("registry_required", lambda: registry is not None, "no accepted Verifier Registry"),
        ("mandate_required", lambda: "mandate" in context, "no mandate named"),
    ):
        if flag in p:
            if not isinstance(p[flag], bool):
                unmet.append(f"{flag} invalid in profile")
            elif p[flag] and not test():
                unmet.append(msg)
    if "mandate_liveness_max_age_seconds" in p:
        v = p["mandate_liveness_max_age_seconds"]
        c = context.get("mandate_liveness_max_age_seconds")
        if not _is_count(v):
            unmet.append("mandate_liveness_max_age_seconds invalid in profile")
        elif not _is_count(c) or c > v:
            unmet.append("liveness bound weaker than profile")

    out["met"] = not unmet
    return out
