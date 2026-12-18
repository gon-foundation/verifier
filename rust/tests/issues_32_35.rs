//! Issues #34 and #35 (found by Silentpartnercoding, A-005): Rust must agree with Python.
use gravit_verifier_rs::{signing_message, verify, Evidence};
use serde_json::{json, Value};
use std::{fs, path::PathBuf};

fn bindings() -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../tests/golden/bindings.json");
    serde_json::from_slice(&fs::read(p).unwrap()).unwrap()
}

#[test]
fn freshness_bound_from_2_pow_63_does_not_wrap() {
    let b = bindings();
    let ev = vec![Evidence::from_value(&json!({"record_id": "r1", "theta": 0.9, "timestamp": "2026-12-01T00:00:00Z", "provenance": "p", "integrity_hash": "h", "verifier_id": "v1"}))];
    let run = |m: u64| {
        let ctx = json!({"evaluation_time": "2026-12-01T00:00:00Z", "freshness_max_age_seconds": m});
        verify(b.as_array().unwrap(), "a", None, &ev, &ctx, None)
    };
    let control = run(i64::MAX as u64);
    assert_eq!(run(1u64 << 63), control);
    assert_eq!(run(u64::MAX), control);
}

#[test]
fn negative_zero_theta_signs_as_zero() {
    let msg = |t: Value| {
        let e = Evidence::from_value(&json!({"record_id": "r1", "theta": t, "timestamp": "2026-12-01T00:00:00Z", "provenance": "p", "integrity_hash": "h", "result": true}));
        signing_message("a", &e).expect("well formed")
    };
    let zero = msg(json!(0));
    assert_eq!(msg(json!(-0.0)), zero);
    assert!(String::from_utf8(zero).unwrap().contains("\n0.000000\n"));
}
