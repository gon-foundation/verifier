//! Mandate events (CANON-MND-013) and evidence profiles; mirrors
//! `gravit_verifier/mandate.py` (Python is the reference). Design notes:
//! docs/suspension-events.md, docs/evidence-profiles.md.

use crate::{b64decode_strict, canonical_json, parse_utc_timestamp, verify_ed25519, Registry};
use serde_json::{json, Value};
use sha3::{Digest, Sha3_256};
use std::collections::{HashMap, HashSet};

pub const MANDATE_RULE: &str = "CANON-MND-013";
pub const MANDATE_SIGNING_DOMAIN: &str = "gravit-mandate-event-v1";
pub const MANDATE_SIGNING_DOMAIN_V2: &str = "gravit-mandate-event-v2";
const COMPROMISE: &str = "compromise";
const RESUME_NEEDS_NEW_KEY: &str = "resumption after compromise needs a key registered after the suspension";
const WITHDRAWN: &str = "withdrawn by the Trust Root";
/// Events that can only cause a refusal; they keep counting when their key is
/// later revoked (docs/compromise-edge-cases.md).
const TIGHTENING: [&str; 2] = ["mandate-suspended", "mandate-revoked"];
const EVENT_TYPES: [&str; 4] = ["mandate-suspended", "mandate-resumed", "mandate-revoked", "stream-verification"];
const EVENT_TEXT_FIELDS: [&str; 6] = ["mandate_id", "event_type", "suspension_id", "event_timestamp", "issuer", "set_sha256"];
const PROFILE_MEMBERS: [&str; 12] = [
    "profile_id", "version", "claimed_state", "freshness_max_age_seconds", "high_impact",
    "registry_required", "mandate_required", "mandate_liveness_max_age_seconds",
    "artifact_statement_required", "accepted_artifact_schemas", "min_independent_operators",
    "records_cover_artifact",
];
const EPISTEMIC_VALUES: [&str; 3] = ["Verified Fact", "Probabilistic Assessment", "Speculative Claim"];

fn sha3_hex(s: &str) -> String {
    Sha3_256::digest(s.as_bytes()).iter().map(|b| format!("{:02x}", b)).collect()
}

/// A non-negative JSON integer below 2^63 (mirrors `_is_count`).
fn count(v: Option<&Value>) -> Option<i64> {
    v.and_then(Value::as_u64).filter(|n| *n < (1u64 << 63)).map(|n| n as i64)
}

/// A string without line breaks (mirrors `_text_ok`).
fn text(v: Option<&Value>) -> Option<&str> {
    v.and_then(Value::as_str).filter(|s| !s.contains('\n') && !s.contains('\r'))
}

fn nonempty_text(v: Option<&Value>) -> Option<&str> {
    text(v).filter(|s| !s.is_empty())
}

/// The exact bytes the mandate issuer signs; mirrors `mandate_event_signing_message`.
pub fn mandate_event_signing_message(e: &Value) -> Vec<u8> {
    let reason = e.get("reason");
    let domain = if reason.is_some() { MANDATE_SIGNING_DOMAIN_V2 } else { MANDATE_SIGNING_DOMAIN };
    let mut lines = vec![domain.to_string()];
    for f in EVENT_TEXT_FIELDS {
        lines.push(e.get(f).and_then(Value::as_str).unwrap_or("").to_string());
    }
    if let Some(r) = reason {
        lines.push(r.as_str().unwrap_or("").to_string());
    }
    lines.join("\n").into_bytes()
}

fn event_malformed(e: &Value) -> bool {
    if !e.is_object() {
        return true;
    }
    for f in EVENT_TEXT_FIELDS {
        if f == "suspension_id" && e.get(f).is_none() {
            continue;
        }
        if text(e.get(f)).is_none() {
            return true;
        }
    }
    let s = |f: &str| e[f].as_str().unwrap_or("");
    if !EVENT_TYPES.contains(&s("event_type")) || s("mandate_id").is_empty() || s("issuer").is_empty() {
        return true;
    }
    if matches!(s("event_type"), "mandate-suspended" | "mandate-resumed")
        && e.get("suspension_id").and_then(Value::as_str).unwrap_or("").is_empty()
    {
        return true;
    }
    if e.get("reason").is_some() && nonempty_text(e.get("reason")).is_none() {
        return true;
    }
    let h = s("set_sha256");
    if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return true;
    }
    if parse_utc_timestamp(s("event_timestamp")).is_none() {
        return true;
    }
    for f in ["key_id", "signature"] {
        if let Some(v) = e.get(f) {
            if text(Some(v)).is_none() {
                return true;
            }
        }
    }
    false
}

fn event_exclusion(e: &Value, mandate_id: &str, issuer: &str, registry: &Registry, eval_time: Option<i64>) -> Option<&'static str> {
    if event_malformed(e) {
        return Some("malformed");
    }
    if !registry.withdrawn_mandate_events.is_empty() && registry.withdrawn_mandate_events.contains(&sha3_hex(&canonical_json(e))) {
        return Some(WITHDRAWN);
    }
    let s = |f: &str| e.get(f).and_then(Value::as_str).unwrap_or("");
    if s("mandate_id") != mandate_id {
        return Some("other mandate");
    }
    if s("issuer") != issuer {
        return Some("other issuer");
    }
    if s("key_id").is_empty() || s("signature").is_empty() {
        return Some("unsigned");
    }
    let Some(key) = registry.keys.get(s("key_id")) else { return Some("unknown key") };
    if key.revoked && !TIGHTENING.contains(&s("event_type")) {
        return Some("revoked key");
    }
    if key.operator != issuer {
        return Some("key of another operator");
    }
    let sig: Option<[u8; 64]> = b64decode_strict(s("signature")).and_then(|raw| raw.try_into().ok());
    match sig {
        Some(sig) if verify_ed25519(&key.public_key, &sig, &mandate_event_signing_message(e)) => {}
        _ => return Some("bad signature"),
    }
    if let Some(now) = eval_time {
        if parse_utc_timestamp(s("event_timestamp")).unwrap_or(i64::MIN) > now {
            return Some("after evaluation_time");
        }
    }
    None
}

/// Mirrors `mandate_state` in mandate.py.
pub fn mandate_state(context: &Value, registry: Option<&Registry>) -> Value {
    let mut out = json!({"mandate_id": null, "mandate_state": "unknown", "mandate_events_digest": null,
                         "counted_events": 0, "excluded_events": [], "reason": ""});
    let r = context.get("mandate");
    let (mid, issuer) = match r.filter(|v| v.is_object()).map(|v| (nonempty_text(v.get("mandate_id")), nonempty_text(v.get("issuer")))) {
        Some((Some(m), Some(i))) => (m, i),
        _ => {
            out["reason"] = json!("mandate reference malformed");
            return out;
        }
    };
    out["mandate_id"] = json!(mid);
    let empty = Value::Array(vec![]);
    let Some(events) = context.get("mandate_events").unwrap_or(&empty).as_array() else {
        out["reason"] = json!("mandate_events is not a list");
        return out;
    };
    let Some(registry) = registry else {
        out["reason"] = json!("no accepted Verifier Registry to check mandate events");
        return out;
    };
    let eval_time = match context.get("evaluation_time") {
        None => None,
        Some(v) => match v.as_str().and_then(parse_utc_timestamp) {
            Some(t) => Some(t),
            None => {
                out["reason"] = json!("evaluation_time invalid");
                return out;
            }
        },
    };

    let mut counted_ix: Vec<(usize, &Value)> = Vec::new();
    let mut excluded: Vec<(usize, &str)> = Vec::new();
    for (i, e) in events.iter().enumerate() {
        match event_exclusion(e, mid, issuer, registry, eval_time) {
            None => counted_ix.push((i, e)),
            Some(why) => excluded.push((i, why)),
        }
    }
    // docs/compromise-resumption.md: a suspension with reason "compromise" is
    // closed only by a resumption signed with a key whose valid_from is later
    // than the suspension; none or unparseable never qualifies.
    let mut compromised: HashMap<String, i64> = HashMap::new();
    for (_, e) in &counted_ix {
        if e["event_type"] == "mandate-suspended" && e.get("reason").and_then(Value::as_str) == Some(COMPROMISE) {
            let t = parse_utc_timestamp(e["event_timestamp"].as_str().unwrap_or("")).unwrap_or(i64::MIN);
            let sid = e["suspension_id"].as_str().unwrap_or("").to_string();
            let m = compromised.entry(sid).or_insert(t);
            *m = (*m).max(t);
        }
    }
    let mut counted: Vec<&Value> = Vec::new();
    for (i, e) in counted_ix {
        if e["event_type"] == "mandate-resumed" {
            if let Some(&t_susp) = compromised.get(e["suspension_id"].as_str().unwrap_or("")) {
                let vf = registry.keys.get(e["key_id"].as_str().unwrap_or("")).and_then(|k| k.valid_from.as_deref());
                let ok = vf.and_then(parse_utc_timestamp).map(|t| t > t_susp).unwrap_or(false);
                if !ok {
                    excluded.push((i, RESUME_NEEDS_NEW_KEY));
                    continue;
                }
            }
        }
        counted.push(e);
    }
    excluded.sort();
    let excluded: Vec<Value> = excluded.into_iter().map(|(i, why)| json!({"index": i, "reason": why})).collect();
    let mut sorted: Vec<String> = counted.iter().map(|e| canonical_json(e)).collect();
    sorted.sort();
    out["counted_events"] = json!(counted.len());
    out["excluded_events"] = Value::Array(excluded);
    out["mandate_events_digest"] = json!(sha3_hex(&format!("[{}]", sorted.join(","))));

    let ty = |e: &Value| e["event_type"].as_str().unwrap_or("").to_string();
    let sid = |e: &Value| e["suspension_id"].as_str().unwrap_or("").to_string();
    if counted.iter().any(|e| ty(e) == "mandate-revoked") {
        out["mandate_state"] = json!("revoked");
        out["reason"] = json!("mandate revoked");
        return out;
    }
    let opened: HashSet<String> = counted.iter().filter(|e| ty(e) == "mandate-suspended").map(|e| sid(e)).collect();
    let closed: HashSet<String> = counted.iter().filter(|e| ty(e) == "mandate-resumed").map(|e| sid(e)).collect();
    if opened.difference(&closed).next().is_some() {
        out["mandate_state"] = json!("suspended");
        out["reason"] = json!("mandate suspended");
        return out;
    }
    if context.get("mandate_liveness_max_age_seconds").is_some() {
        let (Some(max_age), Some(now)) = (count(context.get("mandate_liveness_max_age_seconds")), eval_time) else {
            out["reason"] = json!("liveness policy incomplete or invalid");
            return out;
        };
        let alive = counted.iter().any(|e| {
            ty(e) == "stream-verification"
                && parse_utc_timestamp(e["event_timestamp"].as_str().unwrap_or(""))
                    .map(|t| now - t >= 0 && now - t <= max_age)
                    .unwrap_or(false)
        });
        if !alive {
            out["reason"] = json!("no stream verification within the liveness bound");
            return out;
        }
    }
    out["mandate_state"] = json!("active");
    out["reason"] = json!("mandate active");
    out
}

/// Mirrors `profile_check` in mandate.py.
pub fn profile_check(context: &Value, claimed: Option<&str>, registry: Option<&Registry>,
                     admissibility: Option<&Value>, supporting_sources: usize, record_hashes: &[&str]) -> Value {
    let mut out = json!({"profile_id": null, "version": null, "profile_digest": null, "met": false, "unmet": []});
    let p = context.get("evidence_profile").filter(|v| v.is_object());
    let (p, pid, version) = match p.map(|p| (p, nonempty_text(p.get("profile_id")), count(p.get("version")))) {
        Some((p, Some(pid), Some(v))) if v >= 1 => (p, pid, v),
        _ => {
            out["unmet"] = json!(["profile malformed"]);
            return out;
        }
    };
    out["profile_id"] = json!(pid);
    out["version"] = json!(version);
    out["profile_digest"] = json!(sha3_hex(&canonical_json(p)));
    let mut unmet: Vec<String> = Vec::new();

    let mut keys: Vec<&String> = p.as_object().unwrap().keys().collect();
    keys.sort();
    for k in keys {
        if !PROFILE_MEMBERS.contains(&k.as_str()) {
            unmet.push(format!("unsupported member {}", k));
        }
    }
    if let Some(v) = p.get("claimed_state") {
        match v.as_str().filter(|s| EPISTEMIC_VALUES.contains(s)) {
            None => unmet.push("claimed_state invalid in profile".into()),
            Some(s) if claimed != Some(s) => unmet.push("claimed_state differs from profile".into()),
            Some(_) => {}
        }
    }
    if let Some(v) = p.get("freshness_max_age_seconds") {
        match count(Some(v)) {
            None => unmet.push("freshness_max_age_seconds invalid in profile".into()),
            Some(v) => {
                let c = count(context.get("freshness_max_age_seconds"));
                if c.is_none() || context.get("evaluation_time").is_none() || c.unwrap() > v {
                    unmet.push("freshness policy weaker than profile".into());
                }
            }
        }
    }
    let flags: [(&str, bool, &str); 3] = [
        ("high_impact", context.get("high_impact") == Some(&Value::Bool(true)), "high_impact not set"),
        ("registry_required", registry.is_some(), "no accepted Verifier Registry"),
        ("mandate_required", context.get("mandate").is_some(), "no mandate named"),
    ];
    for (flag, ok, msg) in flags {
        if let Some(v) = p.get(flag) {
            match v.as_bool() {
                None => unmet.push(format!("{} invalid in profile", flag)),
                Some(true) if !ok => unmet.push(msg.into()),
                Some(_) => {}
            }
        }
    }
    if let Some(v) = p.get("mandate_liveness_max_age_seconds") {
        match count(Some(v)) {
            None => unmet.push("mandate_liveness_max_age_seconds invalid in profile".into()),
            Some(v) => match count(context.get("mandate_liveness_max_age_seconds")) {
                Some(c) if c <= v => {}
                _ => unmet.push("liveness bound weaker than profile".into()),
            },
        }
    }
    let admissible = admissibility.and_then(|a| a.get("admissible")) == Some(&Value::Bool(true));
    if let Some(v) = p.get("artifact_statement_required") {
        match v.as_bool() {
            None => unmet.push("artifact_statement_required invalid in profile".into()),
            Some(true) if !admissible => unmet.push("no admissible artifact statement".into()),
            Some(_) => {}
        }
    }
    if let Some(v) = p.get("accepted_artifact_schemas") {
        let list: Option<Vec<&str>> = v.as_array().filter(|a| !a.is_empty())
            .and_then(|a| a.iter().map(|x| nonempty_text(Some(x))).collect());
        let distinct = list.as_ref().map(|l| {
            let mut s = l.clone();
            s.sort();
            s.dedup();
            s.len() == l.len()
        });
        match (list, distinct) {
            (Some(l), Some(true)) => {
                let schema = context.get("artifact_statement").and_then(|st| st.get("schema_id")).and_then(Value::as_str);
                if !admissible || !schema.map_or(false, |s| l.contains(&s)) {
                    unmet.push("artifact schema not accepted by profile".into());
                }
            }
            _ => unmet.push("accepted_artifact_schemas invalid in profile".into()),
        }
    }
    if let Some(v) = p.get("min_independent_operators") {
        match count(Some(v)).filter(|n| *n >= 1) {
            None => unmet.push("min_independent_operators invalid in profile".into()),
            Some(n) if (supporting_sources as u64) < n as u64 => unmet.push("fewer independent sources than profile".into()),
            Some(_) => {}
        }
    }
    if let Some(v) = p.get("records_cover_artifact") {
        match v.as_bool() {
            None => unmet.push("records_cover_artifact invalid in profile".into()),
            Some(false) => {}
            Some(true) => {
                let digest = admissibility.filter(|_| admissible).and_then(|a| a["content_sha3_256"].as_str());
                if digest.is_none() || record_hashes.is_empty() || record_hashes.iter().any(|h| Some(*h) != digest) {
                    unmet.push("records do not cover the artifact content".into());
                }
            }
        }
    }
    out["met"] = json!(unmet.is_empty());
    out["unmet"] = json!(unmet);
    out
}

pub(crate) fn reject(record: &mut Value, reason: &str) {
    record["final_epistemic_state"] = Value::Null;
    record["status"] = json!("REJECTED");
    record["c_down"] = json!(false);
    let old = record["reason"].as_str().unwrap_or("").to_string();
    record["reason"] = json!(if old == "All applicable Bindings satisfied" { reason.to_string() } else { format!("{}; {}", old, reason) });
}

/// Mirrors `apply_mandate_and_profile` in kernel.py: CANON-MND-013, then the
/// evidence profile; no change without `mandate` and `evidence_profile`.
pub(crate) fn apply_mandate_and_profile(record: &mut Value, context: &Value, claimed: Option<&str>, registry: Option<&Registry>,
                                         supporting_sources: usize, record_hashes: &[&str]) {
    if context.get("mandate").is_some() {
        let m = mandate_state(context, registry);
        if let Some(ids) = record["requirement_ids"].as_array_mut() {
            ids.push(json!(MANDATE_RULE));
        }
        let state = m["mandate_state"].as_str().unwrap_or("unknown").to_string();
        let why = m["reason"].as_str().unwrap_or("").to_string();
        record["mandate"] = m;
        if state != "active" {
            reject(record, &format!("{}: mandate {} ({})", MANDATE_RULE, state, why));
        }
    }
    if context.get("evidence_profile").is_some() {
        let adm = record.get("artifact_admissibility").cloned();
        let pr = profile_check(context, claimed, registry, adm.as_ref(), supporting_sources, record_hashes);
        let met = pr["met"].as_bool().unwrap_or(false);
        let unmet: Vec<String> = pr["unmet"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
        record["evidence_profile"] = pr;
        if !met {
            reject(record, &format!("evidence profile not met: {}", unmet.join(", ")));
        }
    }
}
