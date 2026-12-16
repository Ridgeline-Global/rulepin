//! Loads real files from disk. `dev_trust_current_user` stands in for root so
//! the checks on mode, links and directories run without privileges.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use rulepin::{ErrorCode, LoadOptions, Manifest, Origin, Policy, PolicyError, Source, load_with};

const VALID: &str = r#"{"rulepin":1,"locked":{"browser":false},"defaults":{"mode":"open"}}"#;

fn manifest(platforms: &str) -> Manifest {
    Manifest::from_json(&format!(
        r#"{{"rulepin":1,"application":{{"id":"com.example.app","name":"App","vendor":"Example"}},
            "policies":{{"browser":{{"type":"boolean"}},"mode":{{"type":"enum","values":["open","closed"]}}}},
            "platforms":{platforms}}}"#
    ))
    .unwrap()
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// A fresh directory holding `policy.json`, both with tight permissions.
fn fixture(content: impl AsRef<[u8]>) -> (tempfile::TempDir, PathBuf, PathBuf) {
    let root = tempfile::tempdir().unwrap();
    // The umask decides a new directory's mode, and a common one leaves it
    // group-writable.
    chmod(root.path(), 0o700);
    let directory = root.path().canonicalize().unwrap().join("case");
    fs::create_dir(&directory).unwrap();
    chmod(&directory, 0o755);
    let file = directory.join("policy.json");
    fs::write(&file, content).unwrap();
    chmod(&file, 0o644);
    (root, directory, file)
}

fn load(file: &Path) -> Result<Policy, PolicyError> {
    let options = LoadOptions {
        file: Some(file.to_owned()),
        dev_trust_current_user: true,
    };
    load_with(&manifest("{}"), &options)
}

fn expect_error(file: &Path, code: ErrorCode, message: &str) {
    let error = load(file).unwrap_err();
    assert_eq!(error.code, code, "{error}");
    assert!(error.message.contains(message), "{error}");
    assert_eq!(
        error.origin,
        Some(Origin::File {
            path: file.to_str().unwrap().to_owned()
        })
    );
}

fn is_root() -> bool {
    let probe = tempfile::tempdir().unwrap();
    std::os::unix::fs::MetadataExt::uid(&fs::metadata(probe.path()).unwrap()) == 0
}

#[test]
fn a_file_with_a_trusted_owner_and_tight_modes_is_the_policy() {
    let (_root, _, file) = fixture(VALID);
    let policy = load(&file).unwrap();
    assert!(policy.is_managed());
    assert_eq!(
        policy.origin(),
        Some(&Origin::File {
            path: file.to_str().unwrap().to_owned()
        })
    );
    assert_eq!(policy.get("browser").and_then(|v| v.as_bool()), Some(false));
    assert!(policy.is_locked("browser"));
    assert_eq!(policy.get("mode").and_then(|v| v.as_str()), Some("open"));
    assert_eq!(policy.source("mode"), Source::Default);
    assert!(!policy.is_locked("mode"));
    assert_eq!(policy.source("other"), Source::Unset);
    assert_eq!(policy.get("other"), None);
    assert_eq!(policy.iter().count(), 2);
}

#[test]
fn a_missing_file_or_directory_is_unmanaged() {
    let (_root, directory, _) = fixture(VALID);
    for path in [
        directory.join("other.json"),
        directory.join("nope").join("policy.json"),
    ] {
        let policy = load(&path).unwrap();
        assert!(!policy.is_managed());
        assert_eq!(policy.origin(), None);
    }
}

#[test]
fn a_file_not_owned_by_root_is_untrusted_by_default() {
    if is_root() {
        return;
    }
    let (_root, _, file) = fixture(VALID);
    let options = LoadOptions {
        file: Some(file),
        dev_trust_current_user: false,
    };
    let error = load_with(&manifest("{}"), &options).unwrap_err();
    assert_eq!(error.code, ErrorCode::Untrusted);
    assert!(error.message.contains("not by root"), "{error}");
}

#[test]
fn a_group_or_world_writable_file_is_untrusted() {
    for mode in [0o664, 0o646, 0o666] {
        let (_root, _, file) = fixture(VALID);
        chmod(&file, mode);
        expect_error(&file, ErrorCode::Untrusted, "writable by group or others");
    }
}

#[test]
fn a_writable_directory_above_the_file_is_untrusted_unless_sticky() {
    let (_root, directory, file) = fixture(VALID);
    chmod(&directory, 0o777);
    expect_error(&file, ErrorCode::Untrusted, "writable by group or others");
    chmod(&directory, 0o1777);
    assert!(load(&file).unwrap().is_managed());
}

#[test]
fn a_symbolic_link_to_a_policy_file_is_untrusted() {
    let (_root, directory, file) = fixture(VALID);
    let link = directory.join("link.json");
    symlink(&file, &link).unwrap();
    expect_error(&link, ErrorCode::Untrusted, "is a symbolic link");
}

#[test]
fn a_path_through_a_linked_directory_or_dot_dot_is_untrusted() {
    let (_root, directory, _) = fixture(VALID);
    let alias = directory.parent().unwrap().join("alias");
    symlink(&directory, &alias).unwrap();
    expect_error(
        &alias.join("policy.json"),
        ErrorCode::Untrusted,
        "canonical path",
    );
    let dotted = directory.join("..").join("case").join("policy.json");
    expect_error(&dotted, ErrorCode::Untrusted, "canonical path");
}

#[test]
fn a_directory_in_place_of_the_file_is_untrusted() {
    let (_root, directory, _) = fixture(VALID);
    expect_error(&directory, ErrorCode::Untrusted, "not a regular file");
}

#[test]
fn an_unreadable_file_is_unreadable_not_unmanaged() {
    if is_root() {
        return;
    }
    let (_root, _, file) = fixture(VALID);
    chmod(&file, 0o000);
    expect_error(&file, ErrorCode::Unreadable, "cannot open");
}

#[test]
fn a_relative_path_is_invalid() {
    let options = LoadOptions {
        file: Some("policy.json".into()),
        dev_trust_current_user: true,
    };
    let error = load_with(&manifest("{}"), &options).unwrap_err();
    assert_eq!(error.code, ErrorCode::Invalid);
    assert!(error.message.contains("must be absolute"));
}

#[test]
fn bad_json_non_utf8_and_oversized_files_are_invalid() {
    for content in [&b"{"[..], b"", b"[]", b"null", &[0xff, 0xfe, 0x00]] {
        let (_root, _, file) = fixture(content);
        expect_error(&file, ErrorCode::Invalid, "");
    }
    let mut big = VALID.as_bytes().to_vec();
    big.resize(1024 * 1024 + 1, b' ');
    let (_root, _, file) = fixture(big);
    expect_error(&file, ErrorCode::Invalid, "larger than 1048576 bytes");
}

#[test]
fn a_byte_order_mark_is_tolerated() {
    let (_root, _, file) = fixture(format!("\u{feff}{VALID}"));
    assert!(load(&file).unwrap().is_locked("browser"));
}

#[test]
fn an_invalid_policy_names_what_is_wrong() {
    let (_root, _, file) = fixture(r#"{"rulepin":1,"locked":{"browsr":false}}"#);
    expect_error(&file, ErrorCode::Invalid, "unknown policy \"browsr\"");
}

/// The default source on Linux, and the optional second source on macOS, is a
/// file named by the manifest.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn the_manifest_names_the_platform_file() {
    let (_root, directory, file) = fixture(VALID);
    let platforms = format!(
        r#"{{"macos":{{"file":"{0}"}},"linux":{{"file":"{0}"}}}}"#,
        file.to_str().unwrap()
    );
    let options = LoadOptions {
        file: None,
        dev_trust_current_user: true,
    };
    let policy = load_with(&manifest(&platforms), &options).unwrap();
    assert!(policy.is_locked("browser"));
    assert_eq!(
        policy.origin(),
        Some(&Origin::File {
            path: file.to_str().unwrap().to_owned()
        })
    );

    // A broken file is an error even though the other macOS source is empty.
    chmod(&directory, 0o777);
    assert_eq!(
        load_with(&manifest(&platforms), &options).unwrap_err().code,
        ErrorCode::Untrusted
    );
}

/// With nothing configured for this made-up application, the real platform
/// source reports an unmanaged machine.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[test]
fn an_unconfigured_machine_is_unmanaged() {
    let policy = rulepin::load(&manifest("{}")).unwrap();
    assert!(!policy.is_managed());
}
