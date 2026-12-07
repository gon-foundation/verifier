//! Hybrid signature profile, phase P1 (docs/post-quantum.md). Mirrors
//! gravit_verifier/hybrid.py; experimental, not used by `verify`.
use crate::{b64decode_strict, parse_json, sha256_hex, signing_message_with_domain, verify_ed25519, Evidence};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65};
use serde_json::Value;
use slh_dsa::Sha2_128s;
use std::collections::{BTreeSet, HashMap, HashSet};

pub const HYBRID_SIGNING_DOMAIN: &str = "gravit-evidence-v2";
pub const HYBRID_REGISTRY_DOMAIN: &[u8] = b"gravit-registry-v2\n";
pub const LOG_ROOT_DOMAIN: &str = "gravit-logroot-v1";
pub const MLDSA65_PUBLIC_KEY_LEN: usize = 1952;
pub const MLDSA65_SIGNATURE_LEN: usize = 3309;
pub const SLHDSA_SHA2_128S_PUBLIC_KEY_LEN: usize = 32;
pub const SLHDSA_SHA2_128S_SIGNATURE_LEN: usize = 7856;

/// ML-DSA-65, pure mode, empty context.
pub fn verify_mldsa65(public_key: &[u8], signature: &[u8], message: &[u8]) -> bool {
    if public_key.len() != MLDSA65_PUBLIC_KEY_LEN || signature.len() != MLDSA65_SIGNATURE_LEN {
        return false;
    }
    let (Ok(pk), Ok(sig)) = (
        EncodedVerifyingKey::<MlDsa65>::try_from(public_key),
        EncodedSignature::<MlDsa65>::try_from(signature),
    ) else {
        return false;
    };
    let Some(sig) = ml_dsa::Signature::<MlDsa65>::decode(&sig) else {
        return false;
    };
    ml_dsa::VerifyingKey::<MlDsa65>::decode(&pk).verify_with_context(message, &[], &sig)
}

/// SLH-DSA-SHA2-128s, pure mode, empty context.
pub fn verify_slhdsa_sha2_128s(public_key: &[u8], signature: &[u8], message: &[u8]) -> bool {
    if public_key.len() != SLHDSA_SHA2_128S_PUBLIC_KEY_LEN || signature.len() != SLHDSA_SHA2_128S_SIGNATURE_LEN {
        return false;
    }
    let (Ok(pk), Ok(sig)) = (
        slh_dsa::VerifyingKey::<Sha2_128s>::try_from(public_key),
        slh_dsa::Signature::<Sha2_128s>::try_from(signature),
    ) else {
        return false;
    };
    pk.try_verify_with_context(message, &[], &sig).is_ok()
}

/// Mirrors `hybrid_exclusion_reason`: None if admitted, otherwise the reason.
pub fn hybrid_exclusion_reason(
    ed25519_public_key: &[u8; 32],
    mldsa_public_key: &[u8],
    artifact_id: &str,
    record: &Value,
) -> Option<&'static str> {
    let e = Evidence::from_value(record);
    let sig_mldsa = record.get("signature_mldsa");
    let key_id_ok = matches!(record.get("key_id"), Some(Value::String(_)));
    let sig_ok = matches!(record.get("signature"), Some(Value::String(_)));
    if !e.well_formed || !key_id_ok || !sig_ok || matches!(sig_mldsa, Some(v) if !v.is_string()) {
        return Some("malformed");
    }
    if e.key_id.is_empty() || e.signature.is_empty() {
        return Some("unsigned");
    }
    let sig_mldsa = match sig_mldsa.and_then(Value::as_str) {
        Some(s) if !s.is_empty() => s,
        _ => return Some("missing_signature_mldsa"),
    };
    let Some(message) = signing_message_with_domain(HYBRID_SIGNING_DOMAIN, artifact_id, &e) else {
        return Some("malformed");
    };
    match b64decode_strict(&e.signature).and_then(|raw| <[u8; 64]>::try_from(raw).ok()) {
        Some(sig) if verify_ed25519(ed25519_public_key, &sig, &message) => {}
        _ => return Some("bad_signature"),
    }
    match b64decode_strict(sig_mldsa) {
        Some(sig) if verify_mldsa65(mldsa_public_key, &sig, &message) => None,
        _ => Some("bad_signature_mldsa"),
    }
}

/// Mirrors `HybridTrustRoot` (trust_root_version 2).
pub struct HybridTrustRoot {
    keys: HashMap<String, ([u8; 32], Vec<u8>)>,
    threshold: usize,
    pub digest: String,
}

impl HybridTrustRoot {
    pub fn from_bytes(data: &[u8]) -> Result<HybridTrustRoot, String> {
        let doc = parse_json(data, "trust root")?;
        if !doc.is_object() || !matches!(&doc["trust_root_version"], Value::Number(n) if n.as_u64() == Some(2)) {
            return Err("trust_root_version must be 2".into());
        }
        let mut keys = HashMap::new();
        let mut seen_mldsa: HashSet<Vec<u8>> = HashSet::new();
        for (i, (kid, pk, v)) in crate::public_key_entries(&doc["root_keys"], "root_keys")?.into_iter().enumerate() {
            let mpk = v["public_key_mldsa"]
                .as_str()
                .and_then(b64decode_strict)
                .filter(|raw| raw.len() == MLDSA65_PUBLIC_KEY_LEN)
                .ok_or(format!("root_keys[{}].public_key_mldsa must be base64 of {} bytes", i, MLDSA65_PUBLIC_KEY_LEN))?;
            if !seen_mldsa.insert(mpk.clone()) {
                return Err(format!("root_keys[{}] duplicates an earlier ML-DSA key", i));
            }
            keys.insert(kid, (pk, mpk));
        }
        let threshold = match &doc["threshold"] {
            Value::Number(n) => n.as_u64().filter(|t| *t >= 1).ok_or("threshold must be a positive integer")? as usize,
            _ => return Err("threshold must be a positive integer".into()),
        };
        if threshold > keys.len() {
            return Err("threshold is larger than the number of root keys".into());
        }
        if 2 * threshold <= keys.len() {
            return Err("threshold must be more than half of the root keys".into());
        }
        Ok(HybridTrustRoot { keys, threshold, digest: sha256_hex(data) })
    }
}

/// Mirrors `verify_hybrid_registry_signatures`.
pub fn verify_hybrid_registry_signatures(data: &[u8], signatures: &str, root: &HybridTrustRoot) -> Result<Vec<String>, String> {
    let mut message = HYBRID_REGISTRY_DOMAIN.to_vec();
    message.extend_from_slice(data);
    let mut signers: BTreeSet<String> = BTreeSet::new();
    for (n, raw) in signatures.split('\n').enumerate() {
        let n = n + 1;
        let line = raw.trim_matches(|c| c == ' ' || c == '\t' || c == '\r');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split(' ').collect();
        if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
            return Err(format!("signature line {} must be '<key_id> <ed25519> <ml-dsa-65>'", n));
        }
        let ed: [u8; 64] = b64decode_strict(parts[1])
            .and_then(|r| r.try_into().ok())
            .ok_or(format!("signature line {}: Ed25519 signature is not base64 of 64 bytes", n))?;
        let ml = b64decode_strict(parts[2])
            .filter(|r| r.len() == MLDSA65_SIGNATURE_LEN)
            .ok_or(format!("signature line {}: ML-DSA-65 signature is not base64 of {} bytes", n, MLDSA65_SIGNATURE_LEN))?;
        if let Some((pk, mpk)) = root.keys.get(parts[0]) {
            if verify_ed25519(pk, &ed, &message) && verify_mldsa65(mpk, &ml, &message) {
                signers.insert(parts[0].to_string());
            }
        }
    }
    if signers.len() < root.threshold {
        return Err(format!("registry has {} valid hybrid root signature(s), {} required", signers.len(), root.threshold));
    }
    Ok(signers.into_iter().collect())
}

/// Mirrors `log_root_message`; None if malformed.
pub fn log_root_message(log_root: &Value) -> Option<Vec<u8>> {
    let date = log_root["date"].as_str()?;
    let d = date.as_bytes();
    let date_ok = d.len() == 10
        && d.iter().enumerate().all(|(i, c)| if i == 4 || i == 7 { *c == b'-' } else { c.is_ascii_digit() });
    let size = match &log_root["tree_size"] {
        Value::Number(n) => n.as_u64()?,
        _ => return None,
    };
    let root = log_root["root"].as_str()?;
    let root_ok = root.len() == 64 && root.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
    if !date_ok || !root_ok {
        return None;
    }
    Some([LOG_ROOT_DOMAIN, date, &size.to_string(), root].join("\n").into_bytes())
}

/// Mirrors `log_root_rejection_reason`.
pub fn log_root_rejection_reason(slhdsa_public_key: &[u8], log_root: &Value, signature: &str) -> Option<&'static str> {
    let Some(message) = log_root_message(log_root) else {
        return Some("malformed");
    };
    match b64decode_strict(signature) {
        Some(sig) if verify_slhdsa_sha2_128s(slhdsa_public_key, &sig, &message) => None,
        _ => Some("bad_signature_slhdsa"),
    }
}
