use std::process::Command;

use serde_json::{Value, json};

#[test]
fn docs_are_written_and_then_checked() {
    let folder = tempfile::tempdir().unwrap();
    let spec: Value = serde_json::from_str(include_str!("../../../spec/cases.json")).unwrap();
    let mut manifest = spec["manifest"].clone();
    manifest["docs"] =
        json!({ "example": { "schemaVersion": 1, "organization": "Example" }, "groups": [] });
    let path = folder.path().join("rulepin.json");
    std::fs::write(&path, manifest.to_string()).unwrap();
    let out = folder.path().join("docs");
    let docs = |check: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rulepin"));
        command.arg("docs").arg(&path).arg("--out").arg(&out);
        if check {
            command.arg("--check");
        }
        command.output().unwrap().status.success()
    };
    assert!(!docs(true), "nothing is written yet");
    assert!(docs(false));
    assert!(docs(true));
    std::fs::write(out.join("old.md"), "").unwrap();
    assert!(!docs(true), "a page that is no longer generated");
    std::fs::remove_file(out.join("old.md")).unwrap();
    std::fs::write(out.join("macos.md"), "edited").unwrap();
    assert!(!docs(true), "an edited page");
}
