//! Replays tests/golden/revision_vectors.json (GEVP-14 re-evaluation, `supersedes`).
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
    let data = fs::read(golden_path(&format!("{}.json", which))).unwrap();
    let sigs = fs::read_to_string(golden_path(&format!("{}.json.sig", which))).unwrap();
    Some(Registry::from_bytes(&data, &sigs, &root).expect("valid test registry"))
}

#[test]
fn reproduces_every_revision_vector() {
    let bindings: Value = serde_json::from_str(&fs::read_to_string(golden_path("bindings.json")).unwrap()).unwrap();
    let bindings = bindings.as_array().unwrap();
    let doc: Value = serde_json::from_str(&fs::read_to_string(golden_path("revision_vectors.json")).unwrap()).unwrap();
    let vectors = doc["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), 4);
    for v in vectors {
        let name = v["name"].as_str().unwrap();
        let claimed = Some(Epistemic::from_name(v["claimed_state"].as_str().unwrap()).unwrap());
        let evidence: Vec<Evidence> = v["evidence"].as_array().unwrap().iter().map(Evidence::from_value).collect();
        for step in ["before", "after"] {
            let s = &v[step];
            let reg = registry(s["registry"].as_str().unwrap());
            let got = verify(bindings, name, claimed, &evidence, &s["context"], reg.as_ref());
            assert_eq!(got, s["expected"], "{} {}", v["id"], step);
        }
    }
}
