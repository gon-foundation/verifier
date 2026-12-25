//! Replays tests/golden/registry_update_vectors.json (docs/registry-rollback.md).
use gravit_verifier_rs::{check_registry_update, evaluation_result, registry_in_force, verify, Epistemic, Evidence, Registry, TrustRoot};
use serde_json::Value;
use std::{fs, path::PathBuf};

fn golden(name: &str) -> String {
    let path: PathBuf = [env!("CARGO_MANIFEST_DIR"), "..", "tests", "golden", name].iter().collect();
    fs::read_to_string(path).unwrap()
}

fn vectors() -> Value {
    serde_json::from_str(&golden("registry_update_vectors.json")).unwrap()
}

fn load(v: &Value) -> Result<Registry, String> {
    let root = TrustRoot::from_bytes(golden("trust_root.json").as_bytes()).unwrap();
    Registry::from_bytes(v["registry"].as_str().unwrap().as_bytes(), v["signatures"].as_str().unwrap(), &root)
}

#[test]
fn members_accepted_or_registry_rejected() {
    let doc = vectors();
    let parse = doc["parse"].as_array().unwrap();
    assert_eq!(parse.len(), 22);
    for v in parse {
        assert_eq!(load(v).is_ok(), v["accepted"].as_bool().unwrap(), "{} {}", v["id"], v["situation"]);
    }
}

#[test]
fn reproduces_every_update_vector() {
    let doc = vectors();
    let updates = doc["updates"].as_array().unwrap();
    assert_eq!(updates.len(), 26);
    let named = |v: &Value| v.as_str().map(|n| load(&doc["registries"][n]).unwrap());
    for v in updates {
        let accepted = v["accepted"]["serial"].as_u64().map(|n| (n, v["accepted"]["digest"].as_str().unwrap()));
        let previous = named(&v["previous"]);
        let got = check_registry_update(&named(&v["offered"]).unwrap(), accepted, v["minimum_serial"].as_u64(), previous.as_ref());
        assert_eq!(got, v["expected"].as_str(), "{} {}", v["id"], v["situation"]);
    }
}

#[test]
fn reproduces_every_decision_with_expiry() {
    let bindings: Value = serde_json::from_str(&golden("bindings.json")).unwrap();
    let doc = vectors();
    let decisions = doc["decisions"].as_array().unwrap();
    assert_eq!(decisions.len(), 9);
    for v in decisions {
        let reg = load(v).unwrap();
        let claimed = Epistemic::from_name(v["claimed_state"].as_str().unwrap());
        let evidence: Vec<Evidence> = v["evidence"].as_array().unwrap().iter().map(Evidence::from_value).collect();
        let got = verify(bindings.as_array().unwrap(), v["name"].as_str().unwrap(), claimed, &evidence, &v["context"], Some(&reg));
        assert_eq!(got, v["expected"], "{} {}", v["id"], v["situation"]);
        let in_force = registry_in_force(Some(&reg), &v["context"]).is_some();
        assert_eq!(evaluation_result(claimed, &v["context"], in_force), v["evaluation"], "{}", v["id"]);
    }
}
