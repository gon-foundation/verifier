//! Replays tests/golden/mandate_vectors.json (CANON-MND-013 and evidence profiles).
use gravit_verifier_rs::{verify, Epistemic, Evidence, Registry, TrustRoot};
use serde_json::Value;
use std::{fs, path::PathBuf};

fn golden_path(name: &str) -> PathBuf {
    [env!("CARGO_MANIFEST_DIR"), "..", "tests", "golden", name].iter().collect()
}

fn registry(which: &str) -> Option<Registry> {
    if which == "none" {
        return None;
    }
    let root = TrustRoot::from_bytes(&fs::read(golden_path("trust_root.json")).unwrap()).unwrap();
    let file = if which == "valid_from" { "registry_valid_from" } else { which };
    let data = fs::read(golden_path(&format!("{}.json", file))).unwrap();
    let sigs = fs::read_to_string(golden_path(&format!("{}.json.sig", file))).unwrap();
    Some(Registry::from_bytes(&data, &sigs, &root).expect("valid test registry"))
}

#[test]
fn reproduces_every_mandate_vector() {
    let bindings: Value = serde_json::from_str(&fs::read_to_string(golden_path("bindings.json")).unwrap()).unwrap();
    let bindings = bindings.as_array().unwrap();
    let doc: Value = serde_json::from_str(&fs::read_to_string(golden_path("mandate_vectors.json")).unwrap()).unwrap();
    let vectors = doc["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), 46);
    let mut failures = Vec::new();
    for v in vectors {
        let name = v["name"].as_str().unwrap();
        let claimed = Some(Epistemic::from_name(v["claimed_state"].as_str().unwrap()).unwrap());
        let evidence: Vec<Evidence> = v["evidence"].as_array().unwrap().iter().map(Evidence::from_value).collect();
        let reg = registry(v["registry"].as_str().unwrap());
        let got = verify(bindings, name, claimed, &evidence, &v["context"], reg.as_ref());
        if got != v["expected"] {
            failures.push(format!("{}\n got: {}\n exp: {}", v["id"], got, v["expected"]));
        }
    }
    assert!(failures.is_empty(), "{} vector(s) differ:\n{}", failures.len(), failures.join("\n"));
}
