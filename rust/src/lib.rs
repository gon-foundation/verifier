//! Rust port of `gravit_verifier/kernel.py` (Python is the reference).
//!
//! STATUS: `cargo test` reproduces all vectors in
//! `../tests/golden/vectors.json` (40/40 checked 2026-10-06, rustc 1.99.0, v0.5.0); it
//! conforms only while that keeps passing. Known intentional divergence: an unknown
//! `required_verification_state` sorts last here (Python raises ValueError).

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use sha3::Sha3_256;
use std::collections::{HashMap, HashSet};

#[cfg(feature = "pq")]
pub mod hybrid;
pub mod mandate;
pub mod artifact;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Epistemic {
    Raw,
    Validated,
    Speculative,
    Probabilistic,
    Fact,
}

impl Epistemic {
    pub fn name(self) -> &'static str {
        match self {
            Epistemic::Raw => "RAW",
            Epistemic::Validated => "VALIDATED",
            Epistemic::Speculative => "Speculative Claim",
            Epistemic::Probabilistic => "Probabilistic Assessment",
            Epistemic::Fact => "Verified Fact",
        }
    }
    pub fn from_name(s: &str) -> Option<Epistemic> {
        [
            Epistemic::Raw,
            Epistemic::Validated,
            Epistemic::Speculative,
            Epistemic::Probabilistic,
            Epistemic::Fact,
        ]
        .into_iter()
        .find(|e| e.name() == s)
    }
    pub fn order(self) -> u8 {
        match self {
            Epistemic::Raw => 0,
            Epistemic::Validated => 1,
            Epistemic::Speculative => 2,
            Epistemic::Probabilistic => 3,
            Epistemic::Fact => 4,
        }
    }
    /// One step down the ladder; RAW demotes to nothing (mirrors Python).
    fn demoted(self) -> Option<Epistemic> {
        match self {
            Epistemic::Fact => Some(Epistemic::Probabilistic),
            Epistemic::Probabilistic => Some(Epistemic::Speculative),
            Epistemic::Speculative => Some(Epistemic::Validated),
            Epistemic::Validated => Some(Epistemic::Raw),
            Epistemic::Raw => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Evidence {
    pub record_id: String,
    pub theta: f64,
    /// false if `theta` was not a JSON number (Python: MalformedRecord).
    pub theta_is_number: bool,
    pub result: Value,
    pub verifier_id: String,
    pub timestamp: String,
    pub provenance: String,
    pub integrity_hash: String,
    pub key_id: String,
    pub signature: String,
    /// Every text member a string, theta a finite number, result true/false/null,
    /// no required member absent. Mirrors `record_is_well_formed` in registry.py.
    pub well_formed: bool,
    /// The same without verifier_id, which is not signed: with a registry the
    /// verifier identity is the key's Operator, so only the members of the
    /// signing message decide "malformed" (GEVP Section 6, GHSA-8m5r-qjj5-7697).
    pub well_formed_signed: bool,
    /// record_id as reported in a DecisionRecord: the string, or null.
    pub reported_id: Value,
}

impl Evidence {
    pub fn from_value(v: &Value) -> Evidence {
        let s = |k: &str| v[k].as_str().unwrap_or("").to_string();
        let text_ok = |k: &str, required: bool| match v.get(k) {
            Some(Value::String(_)) => true,
            None => !required,
            _ => false,
        };
        let theta_ok = v.get("theta").map_or(false, |t| t.is_number() && t.as_f64().map_or(false, |x| x.is_finite()));
        let result_ok = matches!(v.get("result"), None | Some(Value::Null) | Some(Value::Bool(_)));
        let well_formed_signed = v.is_object()
            && ["record_id", "timestamp", "provenance", "integrity_hash"].iter().all(|k| text_ok(k, true))
            && ["key_id", "signature"].iter().all(|k| text_ok(k, false))
            && theta_ok
            && result_ok;
        let well_formed = well_formed_signed && text_ok("verifier_id", true);
        let reported_id = match v.get("record_id") {
            Some(Value::String(x)) => Value::String(x.clone()),
            _ => Value::Null,
        };
        Evidence {
            record_id: s("record_id"),
            theta: v["theta"].as_f64().unwrap_or(0.0),
            theta_is_number: v["theta"].is_number(),
            result: v["result"].clone(),
            verifier_id: s("verifier_id"),
            timestamp: s("timestamp"),
            provenance: s("provenance"),
            integrity_hash: s("integrity_hash"),
            key_id: s("key_id"),
            signature: s("signature"),
            well_formed,
            well_formed_signed,
            reported_id,
        }
    }
}

fn tier(state: &str) -> i32 {
    match state {
        "RAW" => 0,
        "VALIDATED" => 1,
        "VERIFIED" => 2,
        "COMMITTED" => 3,
        _ => -1,
    }
}

fn kind_of(b: &Value) -> String {
    b["kind"].as_str().unwrap_or("state_gate").to_string()
}

fn rid(b: &Value) -> String {
    b["requirement_id"].as_str().unwrap_or("").to_string()
}

// ---------------------------------------------------------------------------
// Verifier registry and signed evidence (CANON-SIG-011); mirrors registry.py
// ---------------------------------------------------------------------------

pub(crate) struct RegisteredKey {
    pub(crate) public_key: [u8; 32],
    pub(crate) operator: String,
    pub(crate) revoked: bool,
    /// Optional registry valid_from (docs/compromise-resumption.md); kept as text.
    pub(crate) valid_from: Option<String>,
}

pub struct Registry {
    pub(crate) keys: HashMap<String, RegisteredKey>,
    /// SHA-256 hex of the registry file bytes.
    pub digest: String,
    /// SHA-256 hex of the trust root that accepted this registry.
    pub trust_root_digest: String,
    /// Root key_ids whose signatures verified, sorted.
    pub signers: Vec<String>,
    /// SHA3-256 hex digests of mandate events the Trust Root withdrew
    /// (docs/compromise-edge-cases.md).
    pub(crate) withdrawn_mandate_events: HashSet<String>,
    /// GEVP-21: schema identifiers an Artifact Statement may name (CANON-VAL-002).
    pub(crate) accepted_schemas: HashSet<String>,
    /// registry_serial (docs/registry-rollback.md); None if absent.
    pub serial: Option<u64>,
    /// registry_expires in seconds since 1970; None if absent.
    pub expires: Option<i64>,
}

/// The integers every JSON implementation reads exactly.
const MAX_REGISTRY_SERIAL: u64 = (1 << 53) - 1;

/// Pinned root public keys and how many must sign a registry; mirrors
/// `TrustRoot` in registry.py.
pub struct TrustRoot {
    keys: HashMap<String, [u8; 32]>,
    threshold: usize,
    pub digest: String,
}

/// Validated `[{key_id, public_key, ...}]`: canonical base64 of 32 bytes,
/// key_id derived from the key, no duplicates. Mirrors `_public_key_entries`.
pub(crate) fn public_key_entries<'a>(entries: &'a Value, what: &str) -> Result<Vec<(String, [u8; 32], &'a Value)>, String> {
    let list = entries.as_array().ok_or(format!("'{}' must be a list", what))?;
    let mut out = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut seen_public: HashSet<[u8; 32]> = HashSet::new();
    for (i, v) in list.iter().enumerate() {
        if !v.is_object() {
            return Err(format!("{}[{}] must be an object", what, i));
        }
        let pk: [u8; 32] = v["public_key"]
            .as_str()
            .and_then(b64decode_strict)
            .and_then(|raw| raw.try_into().ok())
            .ok_or(format!("{}[{}].public_key must be base64 of 32 bytes", what, i))?;
        let kid = sha256_hex(&pk)[..16].to_string();
        if v["key_id"].as_str() != Some(kid.as_str()) {
            return Err(format!("{}[{}].key_id does not match its public_key", what, i));
        }
        if !seen_ids.insert(kid.clone()) || !seen_public.insert(pk) {
            return Err(format!("{}[{}] duplicates an earlier key", what, i));
        }
        out.push((kid, pk, v));
    }
    Ok(out)
}

/// Like Python, a key that is not a valid curve point never verifies.
pub(crate) fn verify_ed25519(public_key: &[u8; 32], signature: &[u8; 64], message: &[u8]) -> bool {
    VerifyingKey::from_bytes(public_key)
        .map(|vk| vk.verify(message, &Signature::from_bytes(signature)).is_ok())
        .unwrap_or(false)
}

pub(crate) fn parse_json(data: &[u8], what: &str) -> Result<Value, String> {
    serde_json::from_slice(data).map_err(|e| format!("{} is not valid JSON: {}", what, e))
}

impl TrustRoot {
    pub fn from_bytes(data: &[u8]) -> Result<TrustRoot, String> {
        let doc = parse_json(data, "trust root")?;
        if !doc.is_object() || doc["trust_root_version"].as_u64() != Some(1) {
            return Err("trust_root_version must be 1".into());
        }
        let entries = public_key_entries(&doc["root_keys"], "root_keys")?;
        let threshold = doc["threshold"].as_u64().filter(|t| *t >= 1)
            .ok_or("threshold must be a positive integer")? as usize;
        if threshold > entries.len() {
            return Err("threshold is larger than the number of root keys".into());
        }
        if 2 * threshold <= entries.len() {
            return Err("threshold must be more than half of the root keys".into());
        }
        let keys = entries.into_iter().map(|(kid, pk, _)| (kid, pk)).collect();
        Ok(TrustRoot { keys, threshold, digest: sha256_hex(data) })
    }
}

/// What a root key holder signs: a domain tag plus the exact file bytes.
pub fn registry_signing_message(registry_bytes: &[u8]) -> Vec<u8> {
    let mut m = b"gravit-registry-v1\n".to_vec();
    m.extend_from_slice(registry_bytes);
    m
}

/// Mirrors `verify_registry_signatures` in registry.py.
pub fn verify_registry_signatures(data: &[u8], signatures: &str, root: &TrustRoot) -> Result<Vec<String>, String> {
    let message = registry_signing_message(data);
    let mut signers: HashSet<String> = HashSet::new();
    for (n, raw) in signatures.split('\n').enumerate() {
        let line = raw.trim_matches(|c| c == ' ' || c == '\t' || c == '\r');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split(' ').collect();
        if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() {
            return Err(format!("signature line {} must be '<key_id> <signature>'", n + 1));
        }
        let sig: [u8; 64] = b64decode_strict(parts[1])
            .and_then(|raw| raw.try_into().ok())
            .ok_or(format!("signature line {} is not base64 of 64 bytes", n + 1))?;
        if let Some(pk) = root.keys.get(parts[0]) {
            if verify_ed25519(pk, &sig, &message) {
                signers.insert(parts[0].to_string());
            }
        }
    }
    if signers.len() < root.threshold {
        return Err(format!(
            "registry has {} valid root signature(s), {} required",
            signers.len(),
            root.threshold
        ));
    }
    let mut out: Vec<String> = signers.into_iter().collect();
    out.sort();
    Ok(out)
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{:02x}", b)).collect()
}

/// Standard base64 with padding; None unless `s` is its canonical encoding.
pub(crate) fn b64decode_strict(s: &str) -> Option<Vec<u8>> {
    let raw = B64.decode(s).ok()?;
    if B64.encode(&raw) == s { Some(raw) } else { None }
}

impl Registry {
    /// Accept the registry only if enough root keys signed these exact bytes.
    pub fn from_bytes(data: &[u8], signatures: &str, root: &TrustRoot) -> Result<Registry, String> {
        let signers = verify_registry_signatures(data, signatures, root)?;
        let doc = parse_json(data, "registry")?;
        if !doc.is_object() || doc["registry_version"].as_u64() != Some(1) {
            return Err("registry_version must be 1".into());
        }
        let mut keys = HashMap::new();
        for (i, (kid, pk, v)) in public_key_entries(&doc["verifiers"], "verifiers")?.into_iter().enumerate() {
            let operator = v["operator"].as_str().filter(|s| !s.is_empty())
                .ok_or(format!("verifiers[{}].operator must be a non-empty string", i))?;
            let revoked = match v.get("revoked") {
                None => false,
                Some(Value::Bool(b)) => *b,
                Some(_) => return Err(format!("verifiers[{}].revoked must be true or false", i)),
            };
            let valid_from = match v.get("valid_from") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => Some(s.clone()),
                Some(_) => return Err(format!("verifiers[{}].valid_from must be a string", i)),
            };
            keys.insert(kid, RegisteredKey { public_key: pk, operator: operator.to_string(), revoked, valid_from });
        }
        let mut withdrawn_mandate_events = HashSet::new();
        match doc.get("withdrawn_mandate_events") {
            None => {}
            Some(Value::Array(a)) => {
                for w in a {
                    match w.as_str() {
                        Some(s) if s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) => {
                            withdrawn_mandate_events.insert(s.to_string());
                        }
                        _ => return Err("withdrawn_mandate_events must be a list of SHA3-256 hex digests".into()),
                    }
                }
            }
            Some(_) => return Err("withdrawn_mandate_events must be a list of SHA3-256 hex digests".into()),
        }
        let schemas_err = || "accepted_schemas must be a list of non-empty strings without line breaks".to_string();
        let mut accepted_schemas = HashSet::new();
        match doc.get("accepted_schemas") {
            None => {}
            Some(Value::Array(a)) => {
                for x in a {
                    match x.as_str() {
                        Some(t) if !t.is_empty() && !t.contains('\n') && !t.contains('\r') => {
                            accepted_schemas.insert(t.to_string());
                        }
                        _ => return Err(schemas_err()),
                    }
                }
            }
            Some(_) => return Err(schemas_err()),
        }
        let serial = match doc.get("registry_serial") {
            None => None,
            Some(v) => Some(v.as_u64().filter(|n| (1..=MAX_REGISTRY_SERIAL).contains(n))
                .ok_or("registry_serial must be an integer from 1 to 2^53-1")?),
        };
        let expires = match doc.get("registry_expires") {
            None => None,
            Some(v) => Some(v.as_str().and_then(parse_utc_timestamp)
                .ok_or("registry_expires must be a timestamp YYYY-MM-DDTHH:MM:SSZ")?),
        };
        Ok(Registry { keys, digest: sha256_hex(data), trust_root_digest: root.digest.clone(), signers, withdrawn_mandate_events, accepted_schemas, serial, expires })
    }
}

/// Mirrors `registry_in_force` in registry.py: None if the registry has expired
/// at the evaluation_time of the context, or if that time is missing or invalid.
pub fn registry_in_force<'a>(registry: Option<&'a Registry>, context: &Value) -> Option<&'a Registry> {
    registry.filter(|r| match r.expires {
        None => true,
        Some(end) => context["evaluation_time"].as_str().and_then(parse_utc_timestamp).is_some_and(|now| now <= end),
    })
}

/// Mirrors `check_registry_update` in registry.py: None if `offered` may be used
/// for new decisions, otherwise the reason. `accepted` is the stored serial and
/// digest. The caller stores the new serial durably, in one atomic step with this
/// check, before the first decision (docs/registry-rollback.md).
pub fn check_registry_update(offered: &Registry, accepted: Option<(u64, &str)>, minimum_serial: Option<u64>,
                             previous: Option<&Registry>) -> Option<&'static str> {
    // Without a stored serial, the serial of `previous` counts as the accepted one.
    let accepted = accepted.or_else(|| previous.and_then(|p| p.serial.map(|n| (n, p.digest.as_str()))));
    match offered.serial {
        None => {
            if accepted.is_some() || minimum_serial.is_some() {
                return Some("registry has no serial");
            }
        }
        Some(n) => {
            if minimum_serial.is_some_and(|m| n < m) {
                return Some("registry serial is lower than the configured minimum");
            }
            if let Some((serial, digest)) = accepted {
                if n < serial {
                    return Some("registry serial is lower than the accepted serial");
                }
                if n == serial && offered.digest != digest {
                    return Some("another registry has the accepted serial");
                }
            }
        }
    }
    previous.and_then(|p| successor_error(p, offered))
}

/// What a later registry must keep; the checks run in this order over all keys.
fn successor_error(previous: &Registry, offered: &Registry) -> Option<&'static str> {
    let mut pairs = Vec::new();
    for (kid, old) in &previous.keys {
        match offered.keys.get(kid) {
            None => return Some("a key of the previous registry is missing"),
            Some(new) => pairs.push((old, new)),
        }
    }
    if pairs.iter().any(|(old, new)| new.operator != old.operator) {
        return Some("the operator of a key changed");
    }
    if pairs.iter().any(|(old, new)| old.revoked && !new.revoked) {
        return Some("a revoked key is no longer revoked");
    }
    if pairs.iter().any(|(old, new)| new.valid_from != old.valid_from) {
        return Some("the valid_from of a key changed");
    }
    if !previous.withdrawn_mandate_events.is_subset(&offered.withdrawn_mandate_events) {
        return Some("a withdrawn mandate event is no longer listed");
    }
    None
}

/// The exact bytes a verifier signs; None if the Record is malformed.
pub fn signing_message(artifact_id: &str, e: &Evidence) -> Option<Vec<u8>> {
    signing_message_with_domain("gravit-evidence-v1", artifact_id, e)
}

/// `signing_message` with another first line; the hybrid profile uses "gravit-evidence-v2".
pub fn signing_message_with_domain(domain: &str, artifact_id: &str, e: &Evidence) -> Option<Vec<u8>> {
    let text = [artifact_id, &e.record_id, &e.timestamp, &e.provenance, &e.integrity_hash];
    if text.iter().any(|s| s.contains('\n') || s.contains('\r')) {
        return None;
    }
    if !e.theta_is_number || !e.theta.is_finite() {
        return None;
    }
    // Issue #35: -0 and 0 sign over the same text, "0.000000".
    let theta_val = if e.theta == 0.0 { 0.0 } else { e.theta };
    let theta = format!("{:.6}", theta_val);
    if theta.parse::<f64>().ok()? != theta_val {
        return None;
    }
    let result = match &e.result {
        Value::Bool(true) => "true",
        Value::Bool(false) => "false",
        Value::Null => "null",
        _ => return None,
    };
    let lines = [
        domain, artifact_id, &e.record_id, &theta, result,
        &e.timestamp, &e.provenance, &e.integrity_hash,
    ];
    Some(lines.join("\n").into_bytes())
}

fn exclusion_reason(registry: &Registry, artifact_id: &str, e: &Evidence) -> Option<&'static str> {
    if e.key_id.is_empty() || e.signature.is_empty() {
        return Some("unsigned");
    }
    let key = match registry.keys.get(&e.key_id) {
        None => return Some("unknown_key"),
        Some(k) => k,
    };
    if key.revoked {
        return Some("revoked_key");
    }
    let message = match signing_message(artifact_id, e) {
        None => return Some("malformed"),
        Some(m) => m,
    };
    let sig: [u8; 64] = match b64decode_strict(&e.signature).and_then(|raw| raw.try_into().ok()) {
        None => return Some("bad_signature"),
        Some(s) => s,
    };
    if verify_ed25519(&key.public_key, &sig, &message) { None } else { Some("bad_signature") }
}

struct Screening<'a> {
    admissible: Vec<(&'a Evidence, &'a str)>,
    excluded: Vec<Value>,
}

fn screen<'a>(registry: &'a Registry, artifact_id: &str, evidence: &'a [Evidence]) -> Screening<'a> {
    let mut s = Screening { admissible: Vec::new(), excluded: Vec::new() };
    for e in evidence {
        let reason = if e.well_formed_signed { exclusion_reason(registry, artifact_id, e) } else { Some("malformed") };
        match reason {
            None => s.admissible.push((e, registry.keys[&e.key_id].operator.as_str())),
            Some(reason) => s.excluded.push(json!({ "record_id": e.reported_id, "reason": reason })),
        }
    }
    s
}

/// The Records every rule counts, and the excluded ones with reasons.
/// With a registry, only admissible Records count (GEVP Section 6);
/// without one, every Record with a well-formed theta counts.
/// Mirrors `counted_evidence` in kernel.py.
fn counted_evidence(evidence: &[Evidence], screening: Option<&Screening>) -> (Vec<Evidence>, Vec<Value>) {
    match screening {
        Some(s) => (s.admissible.iter().map(|(e, _)| (*e).clone()).collect(), s.excluded.clone()),
        None => (
            evidence.iter().filter(|e| e.well_formed).cloned().collect(),
            evidence
                .iter()
                .filter(|e| !e.well_formed)
                .map(|e| json!({ "record_id": e.reported_id, "reason": "malformed" }))
                .collect(),
        ),
    }
}

/// GEVP Section 4.5 (draft -13) over source representatives: (h > 0.7 && f < 0.3, h, f).
fn convergence(reps: &[&Evidence]) -> (bool, f64, f64) {
    let n = reps.len() as f64;
    let h = reps.iter().filter(|e| e.theta >= 0.7).count() as f64 / n;
    let f = reps.iter().filter(|e| e.theta < 0.5).count() as f64 / n;
    (h > 0.7 && f < 0.3, h, f)
}

/// The verifier identity of each counted Record, in the order of
/// `counted_evidence`: with a registry the Operator of the signing key, never
/// verifier_id, which is not signed; without one verifier_id (issue #36).
/// Mirrors `counted_identities` in kernel.py.
fn counted_identities<'a>(counted: &'a [Evidence], screening: Option<&Screening<'a>>) -> Vec<&'a str> {
    match screening {
        Some(s) => s.admissible.iter().map(|(_, op)| *op).collect(),
        None => counted.iter().map(|e| e.verifier_id.as_str()).collect(),
    }
}

fn independent_records<'a>(evidence: &'a [Evidence], identities: &[&str]) -> Vec<&'a Evidence> {
    let refs: Vec<&Evidence> = evidence.iter().collect();
    independent_subset(&refs, identities)
}

/// One representative Record per independent source (CANON-IND-004).
/// Records sharing an identity (the Operator with a registry, otherwise
/// verifier_id) or a provenance, directly or through a chain, form one
/// source; each source is represented by its lowest-theta Record.
/// Mirrors `GEVPEvaluator.independent_subset` in kernel.py.
fn independent_subset<'a>(evidence: &[&'a Evidence], identities: &[&str]) -> Vec<&'a Evidence> {
    fn find(parent: &mut [usize], mut i: usize) -> usize {
        while parent[i] != i {
            parent[i] = parent[parent[i]];
            i = parent[i];
        }
        i
    }
    let mut parent: Vec<usize> = (0..evidence.len()).collect();
    let mut first_by_key: HashMap<(&str, &str), usize> = HashMap::new();
    for (i, e) in evidence.iter().enumerate() {
        for key in [("identity", identities[i]), ("provenance", e.provenance.as_str())] {
            let j = *first_by_key.entry(key).or_insert(i);
            let (ri, rj) = (find(&mut parent, i), find(&mut parent, j));
            parent[ri] = rj;
        }
    }
    let mut rep: HashMap<usize, usize> = HashMap::new();
    for (i, e) in evidence.iter().enumerate() {
        let root = find(&mut parent, i);
        match rep.get(&root) {
            Some(&r) if evidence[r].theta <= e.theta => {}
            _ => {
                rep.insert(root, i);
            }
        }
    }
    let mut idx: Vec<usize> = rep.into_values().collect();
    idx.sort_unstable();
    idx.into_iter().map(|i| evidence[i]).collect()
}

/// GEVP evaluator: returns (ok, metrics).
/// `admissibility`: the Artifact Statement result (GEVP-21). VALIDATED holds on an
/// admissible statement and needs no Record; without a statement it is evaluated as
/// in revision 20. Mirrors `GEVPEvaluator.evaluate` in kernel.py.
fn gevp_evaluate(binding: &Value, evidence: &[Evidence], identities: &[&str], admissibility: Option<&Value>) -> (bool, Value) {
    let required = binding["verification_condition"]["required_verification_state"]
        .as_str()
        .unwrap_or("");
    if let ("VALIDATED", Some(a)) = (required, admissibility) {
        return (a["admissible"].as_bool().unwrap_or(false), json!({ "record_count": evidence.len() }));
    }
    match required {
        "COMMITTED" => {
            let ind = independent_records(evidence, identities);
            if ind.len() < 2 {
                return (false, json!({ "independent_records": ind.len() }));
            }
            let (ok, h, f) = convergence(&ind);
            (ok, json!({ "h": h, "f": f, "independent_records": ind.len() }))
        }
        "VERIFIED" | "VALIDATED" => (
            !evidence.is_empty(),
            json!({ "record_count": evidence.len() }),
        ),
        "RAW" => (true, json!({ "record_count": evidence.len() })),
        _ => (false, json!({})),
    }
}

/// VEDS classifier: first state in priority order that the binding allows.
fn classify(binding: &Value, gevp_ok: bool) -> Option<Epistemic> {
    if !gevp_ok {
        return None;
    }
    let allowed: Vec<&str> = binding["policy_obligation"]["allowed_epistemic_states"]
        .as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
        .unwrap_or_default();
    [
        Epistemic::Fact,
        Epistemic::Probabilistic,
        Epistemic::Speculative,
        Epistemic::Validated,
        Epistemic::Raw,
    ]
    .into_iter()
    .find(|s| allowed.contains(&s.name()))
}

struct ConstraintResult {
    ok: bool,
    reason: String,
    informative: bool,
    /// Cap the state here instead of stepping one rung down (CANON-SIG-011).
    cap: Option<Epistemic>,
    /// Every verdict in the counted records is false (CANON-RES-012, GEVP-23).
    contradicted: bool,
    metrics: Map<String, Value>,
}

impl ConstraintResult {
    fn check(ok: bool, reason: &str) -> ConstraintResult {
        ConstraintResult {
            ok,
            reason: if ok { String::new() } else { reason.into() },
            informative: false,
            cap: None,
            contradicted: false,
            metrics: Map::new(),
        }
    }
}

/// CANON-SIG-011; mirrors ConstraintEvaluator._signed_evidence.
fn signed_evidence(tentative: Option<Epistemic>, screening: Option<&Screening>) -> ConstraintResult {
    let mut metrics = Map::new();
    if tentative != Some(Epistemic::Fact) {
        // Without a registry the record states that signed evidence could not be
        // evaluated, whatever state the gates reached.
        if screening.is_none() {
            metrics.insert("registry".into(), json!(false));
        }
        return ConstraintResult { metrics, ..ConstraintResult::check(true, "") };
    }
    let s = match screening {
        None => {
            metrics.insert("registry".into(), json!(false));
            return ConstraintResult {
                cap: Some(Epistemic::Probabilistic),
                metrics,
                ..ConstraintResult::check(false, "no verifier registry loaded; Verified Fact requires signed evidence")
            };
        }
        Some(s) => s,
    };
    let records: Vec<&Evidence> = s.admissible.iter().map(|(e, _)| *e).collect();
    let operators: Vec<&str> = s.admissible.iter().map(|(_, op)| *op).collect();
    let sources = independent_subset(&records, &operators);
    metrics.insert("registry".into(), json!(true));
    metrics.insert("admissible_records".into(), json!(records.len()));
    metrics.insert("independent_sources".into(), json!(sources.len()));
    let hashes: std::collections::BTreeSet<&str> = records.iter().map(|e| e.integrity_hash.as_str()).collect();
    metrics.insert("integrity_hashes".into(), json!(hashes.len()));
    if hashes.len() > 1 {
        let reason = format!("counted records refer to different content ({} distinct integrity_hash values)", hashes.len());
        return ConstraintResult {
            cap: Some(Epistemic::Probabilistic),
            metrics,
            ..ConstraintResult::check(false, &reason)
        };
    }
    let mut ok = false;
    if sources.len() >= 2 {
        let (conv, h, f) = convergence(&sources);
        ok = conv;
        metrics.insert("h".into(), json!(h));
        metrics.insert("f".into(), json!(f));
    }
    ConstraintResult {
        cap: Some(Epistemic::Probabilistic),
        metrics,
        ..ConstraintResult::check(ok, "signed evidence from independent operators does not converge")
    }
}

/// CANON-RES-012; mirrors ConstraintEvaluator._signed_result. Below a Verified
/// Fact the rule changes nothing, but counted false and null records are still
/// listed (issue #33); without such a record the metrics are left out there.
fn signed_result(tentative: Option<Epistemic>, evidence: &[Evidence], screening: Option<&Screening>) -> ConstraintResult {
    let counted: Vec<(&Evidence, &str)> = match screening {
        Some(s) => s.admissible.iter().map(|(e, op)| (*e, *op)).collect(),
        None => evidence.iter().map(|e| (e, e.verifier_id.as_str())).collect(),
    };
    let supporting: Vec<(&Evidence, &str)> = counted.iter().copied().filter(|(e, _)| e.result == Value::Bool(true)).collect();
    let contradicting: Vec<&str> = counted.iter().filter(|(e, _)| e.result == Value::Bool(false)).map(|(e, _)| e.record_id.as_str()).collect();
    let no_verdict: Vec<&str> = counted.iter().filter(|(e, _)| !e.result.is_boolean()).map(|(e, _)| e.record_id.as_str()).collect();
    let is_fact = tentative == Some(Epistemic::Fact);
    if !is_fact && contradicting.is_empty() && no_verdict.is_empty() {
        return ConstraintResult::check(true, "");
    }
    let records: Vec<&Evidence> = supporting.iter().map(|(e, _)| *e).collect();
    let operators: Vec<&str> = supporting.iter().map(|(_, op)| *op).collect();
    let sources = independent_subset(&records, &operators).len();
    let mut metrics = Map::new();
    metrics.insert("supporting_sources".into(), json!(sources));
    metrics.insert("contradicting_records".into(), json!(contradicting));
    metrics.insert("no_verdict_records".into(), json!(no_verdict));
    let contradicted = !contradicting.is_empty() && supporting.is_empty();
    if !is_fact {
        let reason = format!("{} record(s) report result=false and none reports result=true: the claim is contradicted", contradicting.len());
        return ConstraintResult {
            cap: Some(Epistemic::Probabilistic),
            contradicted,
            metrics,
            ..ConstraintResult::check(!contradicted, &reason)
        };
    }
    let reason = if !contradicting.is_empty() {
        format!("{} record(s) report result=false: the claim is contradicted", contradicting.len())
    } else if !no_verdict.is_empty() && sources < 2 {
        format!("only {} independent source(s) report result=true ({} record(s) report no verdict)", sources, no_verdict.len())
    } else {
        String::new()
    };
    ConstraintResult {
        cap: Some(Epistemic::Probabilistic),
        contradicted,
        metrics,
        ..ConstraintResult::check(reason.is_empty(), &reason)
    }
}

/// Seconds since 1970-01-01 for exactly 'YYYY-MM-DDTHH:MM:SSZ', else None.
/// Mirrors `parse_utc_timestamp` in kernel.py.
pub fn parse_utc_timestamp(ts: &str) -> Option<i64> {
    let b = ts.as_bytes();
    if b.len() != 20 || [b[4], b[7], b[10], b[13], b[16], b[19]] != *b"--T::Z" {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        b[r.clone()].iter().all(u8::is_ascii_digit).then(|| ts[r].parse().ok())?
    };
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, s) = (num(11..13)?, num(14..16)?, num(17..19)?);
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let month_days = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if !(1..=12).contains(&mo) || d < 1 || d > month_days[(mo - 1) as usize] || h > 23 || mi > 59 || s > 59 {
        return None;
    }
    // days_from_civil (H. Hinnant); y >= 0, so integer division matches Python's //.
    let yy = if mo <= 2 { y - 1 } else { y };
    let era = if yy >= 0 { yy } else { yy - 399 } / 400;
    let yoe = yy - era * 400;
    let doy = (153 * (if mo > 2 { mo - 3 } else { mo + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146097 + doe - 719468) * 86400 + h * 3600 + mi * 60 + s)
}

/// GEVP Section "Result Vocabulary"; mirrors `evaluation_result` in kernel.py:
/// {"result": "evaluated" | "not_evaluable", "reasons": [...]}. Not part of the
/// Decision Record, so decision_id is unchanged.
pub fn evaluation_result(claimed: Option<Epistemic>, context: &Value, registry_loaded: bool) -> Value {
    let empty = Value::Object(Default::default());
    let ctx = if context.is_object() { context } else { &empty };
    let mut reasons: Vec<&str> = Vec::new();
    if !registry_loaded {
        if claimed == Some(Epistemic::Fact) {
            reasons.push("no verifier registry loaded: independent signed evidence (CANON-SIG-011) cannot be evaluated");
        }
        if ctx.get("mandate").is_some() {
            reasons.push("no verifier registry loaded: mandate events (CANON-MND-013) cannot be checked");
        }
        if ctx.get("artifact_statement").is_some() {
            reasons.push("no verifier registry loaded: the artifact statement (CANON-VAL-002) cannot be checked");
        }
    }
    if !freshness_check(&[], ctx).ok {
        reasons.push("the freshness policy in the request is invalid or incomplete");
    }
    serde_json::json!({"result": if reasons.is_empty() { "evaluated" } else { "not_evaluable" }, "reasons": reasons})
}

/// CANON-FRS-005; mirrors `freshness_check` in kernel.py.
fn freshness_check(evidence: &[Evidence], context: &Value) -> ConstraintResult {
    let has = |k: &str| context.get(k).is_some();
    if !has("evaluation_time") && !has("freshness_max_age_seconds") {
        let ok = evidence.iter().all(|e| !e.timestamp.is_empty());
        return ConstraintResult::check(ok, "evidence missing Freshness Bound timestamp");
    }
    let now = context["evaluation_time"].as_str().and_then(parse_utc_timestamp);
    let max_age = context["freshness_max_age_seconds"].as_u64();
    let (now, max_age) = match (now, max_age) {
        // Issue #34: values from 2^63 no longer wrap to negative ages.
        (Some(n), Some(m)) => (n, i64::try_from(m).unwrap_or(i64::MAX)),
        _ => return ConstraintResult::check(false, "invalid Freshness Bound policy in context"),
    };
    for e in evidence {
        let reason = match parse_utc_timestamp(&e.timestamp) {
            None => "evidence timestamp missing or not YYYY-MM-DDTHH:MM:SSZ",
            Some(t) if t > now => "evidence timestamp after evaluation_time",
            Some(t) if now - t > max_age => "evidence older than Freshness Bound",
            Some(_) => continue,
        };
        return ConstraintResult::check(false, reason);
    }
    ConstraintResult::check(true, "")
}

fn constraint_evaluate(
    id: &str,
    evidence: &[Evidence],
    identities: &[&str],
    context: &Value,
    tentative: Option<Epistemic>,
    screening: Option<&Screening>,
) -> ConstraintResult {
    let pass = ConstraintResult::check(true, "");
    match id {
        "CANON-IND-004" => {
            let ok = tentative != Some(Epistemic::Fact) || independent_records(evidence, identities).len() >= 2;
            ConstraintResult::check(ok, "records not independently produced")
        }
        "CANON-FRS-005" => freshness_check(evidence, context),
        "CANON-PRV-006" => {
            if !context["high_impact"].as_bool().unwrap_or(false) {
                return pass;
            }
            let ok = evidence
                .iter()
                .all(|e| !e.integrity_hash.is_empty() && !e.provenance.is_empty());
            ConstraintResult::check(ok, "high-impact decision lacks strong provenance binding")
        }
        "CANON-SIG-011" => signed_evidence(tentative, screening),
        "CANON-RES-012" => signed_result(tentative, evidence, screening),
        "CANON-NSD-007" => ConstraintResult { informative: true, ..pass },
        _ => pass,
    }
}

/// Full verify pipeline. `bindings` is the array from tests/golden/bindings.json.
/// Returns the DecisionRecord as JSON, including the content-addressed `decision_id`.
pub fn verify(
    bindings: &[Value],
    artifact_id: &str,
    claimed: Option<Epistemic>,
    evidence: &[Evidence],
    context: &Value,
    registry: Option<&Registry>,
) -> Value {
    let registry = registry_in_force(registry, context);
    let screening = registry.map(|r| screen(r, artifact_id, evidence));
    let (counted, excluded) = counted_evidence(evidence, screening.as_ref());
    let identities = counted_identities(&counted, screening.as_ref());
    let admissibility = artifact::artifact_admissibility(context, artifact_id, registry);
    let normative: Vec<&Value> = bindings
        .iter()
        .filter(|b| b["status"].as_str() == Some("normative"))
        .collect();
    let gates: Vec<&Value> = normative.iter().copied().filter(|b| kind_of(b) == "state_gate").collect();
    let constraints: Vec<&Value> = normative.iter().copied().filter(|b| kind_of(b) == "constraint").collect();

    let mut gevp_metrics: Vec<(String, Value)> = Vec::new();
    let mut classifications: HashMap<String, Epistemic> = HashMap::new();
    for b in &gates {
        let (ok, metrics) = gevp_evaluate(b, &counted, &identities, admissibility.as_ref());
        gevp_metrics.push((rid(b), metrics));
        if let Some(s) = classify(b, ok) {
            classifications.insert(rid(b), s);
        }
    }

    // Highest tier first; sort_by is stable (matches Python's sorted(reverse=True)).
    let mut ranked = gates.clone();
    ranked.sort_by(|a, b| {
        let ta = tier(a["verification_condition"]["required_verification_state"].as_str().unwrap_or(""));
        let tb = tier(b["verification_condition"]["required_verification_state"].as_str().unwrap_or(""));
        tb.cmp(&ta)
    });
    let mut achieved: Option<Epistemic> = None;
    let mut winning: Option<String> = None;
    for b in &ranked {
        if let Some(s) = classifications.get(&rid(b)) {
            achieved = Some(*s);
            winning = Some(rid(b));
            break;
        }
    }
    let tentative = achieved;

    let mut constraint_results: Vec<(String, ConstraintResult)> = Vec::new();
    for c in &constraints {
        let id = rid(c);
        let r = constraint_evaluate(&id, &counted, &identities, context, tentative, screening.as_ref());
        let mut m = r.metrics.clone();
        m.insert("constraint_ok".into(), json!(r.ok));
        gevp_metrics.push((id.clone(), Value::Object(m)));
        constraint_results.push((id, r));
    }

    let mut reasons: Vec<String> = Vec::new();
    if achieved.is_none() {
        reasons.push("no state_gate Binding's verification condition was satisfied".to_string());
    }
    let mut demoted = false;
    for (id, r) in &constraint_results {
        if r.informative {
            continue;
        }
        if !r.ok && achieved.is_some() {
            if let Some(cap) = r.cap {
                if achieved.map_or(false, |a| a.order() > cap.order()) {
                    demoted = true;
                    reasons.push(format!("{}: {}", id, r.reason));
                    achieved = Some(cap);
                } else if r.contradicted {
                    reasons.push(format!("{}: {}", id, r.reason));
                }
                continue;
            }
            demoted = true;
            reasons.push(format!("{}: {}", id, r.reason));
            achieved = achieved.and_then(|s| s.demoted());
        }
    }

    let status = match (achieved, claimed) {
        (None, _) => "REJECTED",
        (Some(_), None) => "SUCCESS",
        (Some(a), Some(c)) if a == c => if demoted { "DEGRADED" } else { "SUCCESS" },
        (Some(a), Some(c)) if a.order() < c.order() => {
            reasons.push(format!(
                "claimed '{}' not justified by evidence; capped at '{}'",
                c.name(),
                a.name()
            ));
            "DEGRADED"
        }
        (Some(_), Some(_)) => "SUCCESS",
    };
    let contradicted = constraint_results.iter().any(|(_, r)| r.contradicted);
    let status = if status == "SUCCESS" && claimed.is_some() && contradicted { "DEGRADED" } else { status };

    let all: Vec<&Value> = gates.iter().chain(constraints.iter()).copied().collect();

    let mut reverse_trace: Vec<Value> = Vec::new();
    for b in &all {
        let id = rid(b);
        let achieved_name = classifications.get(&id).map(|s| s.name()).unwrap_or("None");
        let desc = b["policy_obligation"]["description"].as_str().unwrap_or("").trim().to_string();
        let obligation = if desc.is_empty() {
            String::new()
        } else {
            format!("{}...", desc.chars().take(120).collect::<String>())
        };
        let cref = b["canonical_reference"][0].as_str().unwrap_or("unknown").to_string();
        let is_win = if winning.as_deref() == Some(id.as_str()) { "True" } else { "False" };
        for ev in evidence {
            reverse_trace.push(json!({
                "evidence_id": ev.reported_id,
                "binding_id": id,
                "canon_reference": cref,
                "policy_obligation": obligation,
                "achieved_state": achieved_name,
                "is_winning_gate": is_win,
            }));
        }
    }

    let canon_trace: Vec<Value> = all
        .iter()
        .filter_map(|b| b["canonical_reference"][0].as_str().map(|s| json!(s)))
        .collect();

    let mut metrics = Map::new();
    for (k, v) in gevp_metrics {
        metrics.insert(k, v);
    }

    let reason = if reasons.is_empty() {
        "All applicable Bindings satisfied".to_string()
    } else {
        reasons.join("; ")
    };
    let requirement_ids: Vec<String> = all.iter().map(|b| rid(b)).collect();
    let evidence_ids: Vec<Value> = evidence.iter().map(|e| e.reported_id.clone()).collect();
    let final_state: Option<&str> = achieved.map(|s| s.name());

    let mut record = json!({
        "artifact_id": artifact_id,
        "requirement_ids": requirement_ids,
        "final_epistemic_state": final_state,
        "status": status,
        "evidence_ids": evidence_ids,
        "convergence_metrics": Value::Object(metrics),
        "canon_trace": canon_trace,
        "reverse_trace": reverse_trace,
        "reason": reason,
        "c_down": achieved.is_some() && status != "REJECTED",
        "c_up": winning.is_some(),
        "excluded_evidence": excluded,
        "registry_digest": registry.map(|r| r.digest.clone()),
        "trust_root_digest": registry.map(|r| r.trust_root_digest.clone()),
    });
    if let Some(a) = admissibility {
        let ok = a["admissible"].as_bool().unwrap_or(false);
        let why = a["reason"].as_str().unwrap_or("").to_string();
        record["artifact_admissibility"] = a;
        if !ok {
            mandate::reject(&mut record, &format!("CANON-VAL-002: artifact statement not admissible ({})", why));
        }
    }
    let (support, support_ids): (Vec<&Evidence>, Vec<&str>) =
        counted.iter().zip(identities.iter().copied()).filter(|(e, _)| e.result == Value::Bool(true)).unzip();
    let sources = independent_subset(&support, &support_ids).len();
    let hashes: Vec<&str> = counted.iter().map(|e| e.integrity_hash.as_str()).collect();
    mandate::apply_mandate_and_profile(&mut record, context, claimed.map(|c| c.name()), registry, sources, &hashes);
    apply_supersedes(&mut record, context);
    let id = decision_id(&record);
    record["decision_id"] = json!(id);
    record
}

pub const SUPERSEDES_IGNORED: &str = "supersedes ignored: not a decision_id (16 lowercase hex)";

/// GEVP-14 re-evaluation, mirrors `apply_supersedes` in kernel.py: a valid
/// `context.supersedes` (16 lowercase hex) is copied into the record; a
/// malformed one is not, and the reason says so. Absent: no change.
fn apply_supersedes(record: &mut Value, context: &Value) {
    let Some(v) = context.get("supersedes") else { return };
    match v.as_str() {
        Some(s) if s.len() == 16 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) => {
            record["supersedes"] = json!(s);
        }
        _ => {
            let reason = record["reason"].as_str().unwrap_or("").to_string();
            record["reason"] = json!(format!("{}; {}", reason, SUPERSEDES_IGNORED));
        }
    }
}

/// First 16 hex chars of SHA3-256 over the RFC 8785 canonical JSON of the
/// record. Mirrors `DecisionRecord.content_id`.
fn decision_id(record_without_id: &Value) -> String {
    let canonical = canonical_json(record_without_id);
    Sha3_256::digest(canonical.as_bytes()).iter().take(8).map(|b| format!("{:02x}", b)).collect()
}

/// JSON Canonicalization Scheme, RFC 8785. Mirrors `canonical_json` in kernel.py.
pub fn canonical_json(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => match (n.as_i64(), n.as_u64()) {
            (Some(i), _) => if i == 0 { "0".into() } else { i.to_string() },
            (_, Some(u)) => u.to_string(),
            _ => jcs_number(n.as_f64().expect("finite JSON number")),
        },
        Value::String(s) => serde_json::to_string(s).expect("string serializes"),
        Value::Array(a) => format!("[{}]", a.iter().map(canonical_json).collect::<Vec<_>>().join(",")),
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            let body: Vec<String> = keys
                .iter()
                .map(|k| format!("{}:{}", serde_json::to_string(k).expect("key serializes"), canonical_json(&m[*k])))
                .collect();
            format!("{{{}}}", body.join(","))
        }
    }
}

/// ECMAScript Number::toString (RFC 8785, Section 3.2.2.3).
pub fn jcs_number(x: f64) -> String {
    if x == 0.0 {
        return "0".into();
    }
    let sign = if x < 0.0 { "-" } else { "" };
    // `{:e}` gives the shortest round-trip digits, e.g. "6.666666666666666e-1".
    let sci = format!("{:e}", x.abs());
    let (mantissa, exp) = sci.split_once('e').expect("exponent form");
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let digits = digits.trim_end_matches('0');
    let digits = if digits.is_empty() { "0" } else { digits };
    let k = digits.len() as i32;
    let n = exp.parse::<i32>().expect("exponent") + 1; // value = 0.<digits> * 10^n
    if k <= n && n <= 21 {
        format!("{}{}{}", sign, digits, "0".repeat((n - k) as usize))
    } else if 0 < n && n <= 21 {
        format!("{}{}.{}", sign, &digits[..n as usize], &digits[n as usize..])
    } else if -6 < n && n <= 0 {
        format!("{}0.{}{}", sign, "0".repeat((-n) as usize), digits)
    } else {
        let e = n - 1;
        let m = if k == 1 { digits.to_string() } else { format!("{}.{}", &digits[..1], &digits[1..]) };
        format!("{}{}e{}{}", sign, m, if e > 0 { "+" } else { "-" }, e.abs())
    }
}
