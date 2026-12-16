//! Runs the language-neutral fixtures in `spec/v1/conformance` and checks
//! that the JSON Schemas agree with them.

use std::path::PathBuf;

use rulepin::{Input, Manifest, evaluate};
use serde_json::{Value, json};

fn spec(file: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../spec/v1")
        .join(file);
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap())
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

#[test]
fn policy_cases() {
    let fixtures = spec("conformance/policy-cases.json");
    let manifest = Manifest::from_json(&fixtures["manifest"].to_string()).unwrap();
    let cases = fixtures["cases"].as_array().unwrap();
    assert!(cases.len() > 80);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let input: Input = serde_json::from_value(case["input"].clone())
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        let actual = match evaluate(&manifest, &input) {
            Ok(policy) => {
                let policy = serde_json::to_value(&policy).unwrap();
                let any = !policy["policies"].as_object().unwrap().is_empty();
                assert_eq!(policy["managed"], json!(any), "{name}");
                assert_eq!(policy.get("origin").is_some(), any, "{name}");
                json!({ "policies": policy["policies"] })
            }
            Err(error) => {
                assert!(error.origin.is_some(), "{name}");
                json!({ "error": error.code.as_str() })
            }
        };
        assert_eq!(actual, case["expect"], "{name}");
    }
}

#[test]
fn manifest_cases_and_schema() {
    let schema = jsonschema::validator_for(&spec("manifest.schema.json")).unwrap();
    let fixtures = spec("conformance/manifest-cases.json");
    for case in fixtures["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let valid = case["valid"].as_bool().unwrap();
        let result = Manifest::from_json(&case["manifest"].to_string());
        assert_eq!(result.is_ok(), valid, "{name}: {result:?}");
        let schema_valid = case
            .get("schemaValid")
            .map_or(valid, |v| v.as_bool().unwrap());
        assert_eq!(
            schema.is_valid(&case["manifest"]),
            schema_valid,
            "{name}: schema"
        );
    }
    // The manifest the policy cases use is itself valid.
    assert!(schema.is_valid(&spec("conformance/policy-cases.json")["manifest"]));
}

#[test]
fn policy_schema_accepts_what_the_loader_accepts() {
    let schema = jsonschema::validator_for(&spec("policy.schema.json")).unwrap();
    let fixtures = spec("conformance/policy-cases.json");
    let mut checked = 0;
    for case in fixtures["cases"].as_array().unwrap() {
        if case["input"]["kind"] != "document" || case["expect"].get("error").is_some() {
            continue;
        }
        let text = case["input"]["text"]
            .as_str()
            .unwrap()
            .trim_start_matches('\u{feff}');
        let document: Value = serde_json::from_str(text).unwrap();
        assert!(schema.is_valid(&document), "{}", case["name"]);
        checked += 1;
    }
    assert!(checked >= 5);
    for rejected in [
        json!({}),
        json!({"rulepin": 2}),
        json!({"rulepin": 1, "locked": {"a": null}}),
    ] {
        assert!(!schema.is_valid(&rejected), "{rejected}");
    }
}

#[test]
fn derived_locations() {
    let manifest = Manifest::from_json(
        r#"{"rulepin":1,"application":{"id":"com.example.app","name":"App","vendor":"Example Corp"},
            "policies":{"telemetry":{"type":"boolean"}}}"#,
    )
    .unwrap();
    assert_eq!(manifest.macos_domain(), "com.example.app");
    assert_eq!(manifest.macos_file(), None);
    assert_eq!(
        manifest.windows_key(),
        r"SOFTWARE\Policies\Example Corp\App"
    );
    assert_eq!(manifest.linux_file(), "/etc/com.example.app/policy.json");
}

#[test]
fn errors_name_the_policy_and_the_place() {
    let fixtures = spec("conformance/policy-cases.json");
    let manifest = Manifest::from_json(&fixtures["manifest"].to_string()).unwrap();
    let error = evaluate(
        &manifest,
        &Input::Document {
            text: r#"{"rulepin":1,"locked":{"mode":"yolo"}}"#.into(),
        },
    )
    .unwrap_err();
    assert_eq!(
        error.to_string(),
        r#"file policy.json: policy "mode": "yolo" is not one of "open", "approval-required""#
    );
}
