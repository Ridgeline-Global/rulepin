//! Runs `spec/cases.json`. Anchor's tests run the same cases through the
//! reader rulepin replaced.

use rulepin::{Manifest, Platform, Snapshot, read};
use serde_json::Value;

#[test]
fn every_case_reads_as_expected() {
    let spec: Value = serde_json::from_str(include_str!("../../../spec/cases.json")).unwrap();
    let manifest = Manifest::from_json(&spec["manifest"].to_string()).unwrap();
    for case in spec["cases"].as_array().unwrap() {
        let snapshot: Snapshot = serde_json::from_value(case["snapshot"].clone()).unwrap();
        let platform = Platform::from_node(case["platform"].as_str().unwrap());
        let mut reading = serde_json::to_value(read(&manifest, platform, &snapshot)).unwrap();
        for source in reading["sources"].as_array_mut().unwrap() {
            // The system's own words are not part of the expectation.
            source.as_object_mut().unwrap().remove("detail");
        }
        // Compared as text, because the order of keys matters too.
        assert_eq!(
            reading.to_string(),
            case["expect"].to_string(),
            "{}",
            case["name"]
        );
    }
}
