//! Reads real files through the machine this runs on.

use rulepin::{Machine, ThisMachine};

#[test]
fn a_file_is_read_as_text_without_its_byte_order_mark() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("policy.json");
    let path = path.to_str().unwrap();
    assert_eq!(ThisMachine.exists(path), Ok(false));
    std::fs::write(path, b"\xef\xbb\xbf{}").unwrap();
    assert_eq!(ThisMachine.exists(path), Ok(true));
    assert_eq!(ThisMachine.read_text(path).unwrap(), "{}");
    assert!(
        ThisMachine
            .read_text(folder.path().to_str().unwrap())
            .is_err()
    );
}

#[cfg(windows)]
#[test]
fn registry_values_and_subkeys_are_listed() {
    use rulepin::RegistryValue;
    let key = |path: &str| ThisMachine.read_key(path).unwrap();
    let version = key("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion").unwrap();
    let find = |name: &str| version.values.iter().find(|value| value.name() == name);
    assert!(
        matches!(find("ProductName"), Some(RegistryValue::Sz { data, .. }) if data.contains("Windows"))
    );
    assert!(matches!(
        find("CurrentMajorVersionNumber"),
        Some(RegistryValue::Dword { .. })
    ));
    assert!(key("SOFTWARE\\RulepinNoSuchKey").is_none());
    // REG_EXPAND_SZ would fill in the reading user's variables.
    let windows = key("SOFTWARE\\Microsoft\\Windows\\CurrentVersion").unwrap();
    let expand = windows
        .values
        .iter()
        .find(|value| value.name() == "ProgramFilesPath");
    assert!(matches!(expand, Some(RegistryValue::Other { .. })));
    let parent = key("SOFTWARE\\Microsoft\\Windows NT").unwrap();
    assert!(parent.subkeys.iter().any(|name| name == "CurrentVersion"));
}

/// `plutil` is what Anchor read profiles with before rulepin.
#[cfg(target_os = "macos")]
#[test]
fn a_property_list_reads_as_plutil_converts_it() {
    use std::process::Command;
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("profile.plist");
    let path = path.to_str().unwrap();
    let plutil = |arguments: &[&str]| {
        Command::new("/usr/bin/plutil")
            .args(arguments)
            .arg(path)
            .output()
            .unwrap()
    };
    for (body, readable) in [
        (
            "<dict><key>z</key><integer>-5</integer><key>a</key><real>1.5</real><key>r</key><real>2</real><key>long</key><integer>9007199254740993</integer><key>wide</key><integer>18446744073709551615</integer><key>t</key><true/><key>s</key><string>é &amp; 日本</string><key>n</key><dict><key>list</key><array><string>x</string><integer>1</integer></array><key>empty</key><dict/></dict></dict>",
            true,
        ),
        ("<array><string>x</string></array>", true),
        ("<dict/>", true),
        ("<string>x</string>", false),
        ("<integer>3</integer>", false),
        (
            "<dict><key>d</key><date>2026-01-01T00:00:00Z</date></dict>",
            false,
        ),
        ("<dict><key>d</key><data>AAEC</data></dict>", false),
        ("<dict><key>d</key><real>nan</real></dict>", false),
        ("<dict><key>d</key>", false),
    ] {
        std::fs::write(
            path,
            format!("<?xml version=\"1.0\"?><plist version=\"1.0\">{body}</plist>"),
        )
        .unwrap();
        // Device management installs binary property lists.
        for binary in [false, true] {
            if binary && !plutil(&["-convert", "binary1"]).status.success() {
                continue;
            }
            let theirs = plutil(&["-convert", "json", "-o", "-"]);
            let ours = ThisMachine.read_property_list(path);
            assert_eq!(theirs.status.success(), readable, "plutil: {body}");
            assert_eq!(ours.is_ok(), readable, "{body}: {ours:?}");
            if readable {
                // Through f64, as JavaScript reads both.
                let theirs: serde_json::Value = serde_json::from_slice(&theirs.stdout).unwrap();
                assert_eq!(numbers(ours.unwrap()), numbers(theirs), "{body}");
            }
        }
    }
    std::fs::write(path, "").unwrap();
    assert!(ThisMachine.read_property_list(path).is_err());
}

#[cfg(target_os = "macos")]
fn numbers(value: serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match value {
        Value::Number(number) => serde_json::json!(number.as_f64()),
        Value::Array(items) => items.into_iter().map(numbers).collect(),
        Value::Object(entries) => entries.into_iter().map(|(k, v)| (k, numbers(v))).collect(),
        other => other,
    }
}
