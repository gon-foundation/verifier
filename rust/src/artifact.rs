//! Artifact Statement and CANON-VAL-002 revision 2.0 (GEVP-21); mirrors gravit_verifier/artifact.py.

use crate::{b64decode_strict, parse_utc_timestamp, verify_ed25519, Registry};
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};

pub const ARTIFACT_DOMAIN: &str = "gravit-artifact-v1";
const MEMBERS: [&str; 6] = ["artifact_id", "content_sha3_256", "created", "schema_id", "key_id", "signature"];

fn s<'a>(st: &'a Value, k: &str) -> &'a str {
    st[k].as_str().unwrap_or("")
}

fn no_line_break(x: &str) -> bool {
    !x.contains('\n') && !x.contains('\r')
}

/// The exact bytes the origin signs.
pub fn artifact_signing_message(st: &Value) -> Vec<u8> {
    [ARTIFACT_DOMAIN, s(st, "artifact_id"), s(st, "content_sha3_256"), s(st, "created"), s(st, "schema_id")]
        .join("\n")
        .into_bytes()
}

fn well_formed(st: &Value) -> bool {
    if !st.is_object() || MEMBERS.iter().any(|m| !st[*m].is_string()) {
        return false;
    }
    let h = s(st, "content_sha3_256");
    no_line_break(s(st, "artifact_id"))
        && h.len() == 64
        && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && parse_utc_timestamp(s(st, "created")).is_some()
        && !s(st, "schema_id").is_empty()
        && no_line_break(s(st, "schema_id"))
}

fn fresh(created: i64, context: &Value) -> bool {
    if context.get("evaluation_time").is_none() && context.get("freshness_max_age_seconds").is_none() {
        return true;
    }
    let now = context["evaluation_time"].as_str().and_then(parse_utc_timestamp);
    let max_age = context["freshness_max_age_seconds"].as_u64();
    match (now, max_age) {
        (Some(n), Some(m)) => {
            let age = n - created;
            age >= 0 && age <= i64::try_from(m).unwrap_or(i64::MAX)
        }
        _ => false,
    }
}

/// The Decision Record member `artifact_admissibility`, or None without `artifact_statement`.
pub fn artifact_admissibility(context: &Value, artifact_id: &str, registry: Option<&Registry>) -> Option<Value> {
    let st = context.as_object()?.get("artifact_statement")?;
    let content = context["artifact_content"].as_str().and_then(b64decode_strict);
    let digest: Option<String> =
        content.as_ref().map(|c| Sha3_256::digest(c).iter().map(|b| format!("{:02x}", b)).collect());
    let mut origin: Option<String> = None;
    let result = |reason: &str, origin: &Option<String>| {
        Some(json!({"admissible": reason.is_empty(), "reason": reason, "origin": origin, "content_sha3_256": digest}))
    };
    let Some(registry) = registry else { return result("no_registry", &origin) };
    if !well_formed(st) || content.is_none() {
        return result("malformed", &origin);
    }
    let key = registry.keys.get(s(st, "key_id"));
    if let Some(k) = key {
        origin = Some(k.operator.clone());
    }
    if s(st, "artifact_id") != artifact_id {
        return result("artifact_mismatch", &origin);
    }
    let Some(key) = key else { return result("unknown_key", &origin) };
    if key.revoked {
        return result("revoked_key", &origin);
    }
    let sig_ok = match b64decode_strict(s(st, "signature")) {
        Some(sig) if sig.len() == 64 => {
            let sig: [u8; 64] = sig.try_into().unwrap();
            verify_ed25519(&key.public_key, &sig, &artifact_signing_message(st))
        }
        _ => false,
    };
    if !sig_ok {
        return result("bad_signature", &origin);
    }
    if digest.as_deref() != Some(s(st, "content_sha3_256")) {
        return result("integrity", &origin);
    }
    if !fresh(parse_utc_timestamp(s(st, "created")).unwrap(), context) {
        return result("stale", &origin);
    }
    if !registry.accepted_schemas.contains(s(st, "schema_id")) {
        return result("schema_not_accepted", &origin);
    }
    result("", &origin)
}
