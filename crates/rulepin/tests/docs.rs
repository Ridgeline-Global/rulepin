//! The documentation's examples must say the same thing on every platform.

use rulepin::Manifest;
use rulepin::docs::generate;
use serde_json::{Value, json};

fn manifest() -> Manifest {
    let spec: Value = serde_json::from_str(include_str!("../../../spec/cases.json")).unwrap();
    let mut manifest = spec["manifest"].clone();
    manifest["docs"] = json!({
        "example": { "schemaVersion": 1, "organization": "Example Corp", "limits": { "telemetry": false } },
        "settingsNotes": ["A note."],
        "groups": [{
            "id": "limits", "title": "Limits", "description": "What it may do.",
            "entries": [
                { "scope": "document", "key": "supportUrl", "title": "Support", "description": "Help.", "type": "string", "example": "https://it.example.com/?a=1&b=<2>" },
                { "scope": "limit", "key": "telemetry", "title": "Usage data", "description": "Off | on.", "type": "true or false", "example": false, "groupPolicy": "Allow usage data" },
                { "scope": "limit", "key": "clients", "title": "Clients", "description": "Who connects.", "type": "list", "example": ["desktop", "remote"] },
                { "scope": "limit", "key": "providers.allowedDrivers", "title": "Providers", "description": "Which run.", "type": "list", "example": ["codex"] },
                { "scope": "limit", "key": "updates", "title": "Updates", "description": "How.", "type": "object", "example": { "mode": "off", "allowNightly": false } },
                { "scope": "setting", "key": "logs.afterDays", "title": "Logs", "description": "Kept.", "type": "number", "example": { "path": "C:\\logs \"x\"", "days": 1.5, "tags": [] } },
                { "scope": "setting", "key": "model", "title": "Model", "description": "Which.", "type": "model", "example": null }
            ]
        }]
    });
    Manifest::from_json(&manifest.to_string()).unwrap()
}

#[test]
fn an_example_group_policy_cannot_hold_is_refused() {
    assert!(generate(&manifest()).is_ok());
    let mut manifest = manifest();
    manifest.docs.as_mut().unwrap().groups[0].entries[2].example = json!(["not-a-client"]);
    let error = generate(&manifest).unwrap_err().to_string();
    assert!(error.contains("limits.clients"), "{error}");
}

#[cfg(target_os = "macos")]
#[test]
fn every_example_survives_a_profile() {
    use rulepin::docs::{example_document, profile_keys};
    use rulepin::{Machine, ThisMachine};
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("profile.plist");
    let manifest = manifest();
    for entry in &manifest.docs.as_ref().unwrap().groups[0].entries {
        let document = example_document(entry);
        let Some(keys) = profile_keys(&document) else {
            assert_eq!(entry.key, "model", "only null cannot be written");
            continue;
        };
        std::fs::write(
            &path,
            format!("<plist version=\"1.0\"><dict>{keys}</dict></plist>"),
        )
        .unwrap();
        let read = ThisMachine
            .read_property_list(path.to_str().unwrap())
            .unwrap();
        assert_eq!(read, document, "{}", entry.key);
    }
}

#[test]
fn links_between_pages_resolve() {
    let files = generate(&manifest()).unwrap();
    for name in [
        "index.md",
        "macos.md",
        "windows.md",
        "linux.md",
        "limits.md",
    ] {
        assert!(files.contains_key(name), "{name}");
    }
    let index = &files["index.md"];
    assert!(index.contains("[Usage data](./limits.md#usage-data)"));
    assert!(files["limits.md"].contains("## Usage data\n"));
    assert!(files["limits.md"].starts_with("---\ntitle: \"Limits\"\n"));
}

#[test]
fn a_page_with_two_equal_titles_is_refused() {
    let mut manifest = manifest();
    let entries = &mut manifest.docs.as_mut().unwrap().groups[0].entries;
    entries[1].title = entries[0].title.clone();
    assert!(generate(&manifest).is_err());
}
