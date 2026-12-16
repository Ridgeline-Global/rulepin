//! Runs the built `rulepin` binary.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn repo(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path)
}

fn rulepin(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rulepin"))
        .args(args)
        .output()
        .unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn path(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// A manifest with every policy type, and a policy that sets each of them.
fn every_type(directory: &Path) -> (PathBuf, PathBuf) {
    let fixtures: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(repo("spec/v1/conformance/policy-cases.json")).unwrap(),
    )
    .unwrap();
    let manifest = directory.join("rulepin.json");
    std::fs::write(&manifest, fixtures["manifest"].to_string()).unwrap();
    let policy = directory.join("policy.json");
    std::fs::write(
        &policy,
        r#"{"rulepin":1,
            "locked":{"telemetry":true,"retries":5,"allowedHosts":["a.example","say \"hi\" <&>"]},
            "defaults":{"mode":"approval-required","homepage":"C:\\Users\\x"}}"#,
    )
    .unwrap();
    (manifest, policy)
}

#[test]
fn generate_reproduces_the_committed_anchor_files() {
    let out = tempfile::tempdir().unwrap();
    let output = rulepin(&[
        "generate",
        path(&repo("examples/anchor/rulepin.json")),
        "--policy",
        path(&repo("examples/anchor/policy.json")),
        "--out",
        path(out.path()),
    ]);
    assert!(output.status.success(), "{output:?}");
    for file in [
        "windows/Anchor.admx",
        "windows/en-US/Anchor.adml",
        "windows/Anchor.reg",
        "macos/com.ridgelineapplied.anchor.mobileconfig",
        "linux/policy.json",
        "policy.schema.json",
    ] {
        let committed = std::fs::read(repo("examples/anchor/admin").join(file)).unwrap();
        let generated = std::fs::read(out.path().join(file)).unwrap();
        assert!(
            committed == generated,
            "{file} is stale; rerun `rulepin generate` (see docs/cli.md)"
        );
    }
}

#[test]
fn the_group_policy_template_is_well_formed_and_its_references_resolve() {
    let out = tempfile::tempdir().unwrap();
    let (manifest, _) = every_type(out.path());
    let output = rulepin(&["generate", path(&manifest), "--out", path(out.path())]);
    assert!(output.status.success(), "{output:?}");
    assert!(stdout(&output).contains("pass --policy"));
    assert!(!out.path().join("linux").exists());

    let admx = std::fs::read_to_string(out.path().join("windows/App.admx")).unwrap();
    let adml = std::fs::read_to_string(out.path().join("windows/en-US/App.adml")).unwrap();
    let admx = roxmltree::Document::parse(&admx).unwrap();
    let adml = roxmltree::Document::parse(&adml).unwrap();
    let ids = |tag: &str| -> HashSet<String> {
        adml.descendants()
            .filter(|node| node.has_tag_name(tag))
            .map(|node| node.attribute("id").unwrap().to_owned())
            .collect()
    };
    let (strings, presentations) = (ids("string"), ids("presentation"));

    let mut references = 0;
    for attribute in admx.descendants().flat_map(|node| node.attributes()) {
        let value = attribute.value();
        if let Some(id) = value
            .strip_prefix("$(string.")
            .and_then(|v| v.strip_suffix(')'))
        {
            assert!(strings.contains(id), "missing string {id}");
            references += 1;
        } else if let Some(id) = value
            .strip_prefix("$(presentation.")
            .and_then(|v| v.strip_suffix(')'))
        {
            assert!(presentations.contains(id), "missing presentation {id}");
            references += 1;
        }
    }
    assert!(references > 20);

    // Five policies, each once to lock and once as a default.
    let policies: Vec<_> = admx
        .descendants()
        .filter(|node| node.has_tag_name("policy"))
        .collect();
    assert_eq!(policies.len(), 10);
    let keys: HashSet<_> = policies
        .iter()
        .map(|policy| policy.attribute("key").unwrap())
        .collect();
    assert_eq!(
        keys,
        HashSet::from([
            r"SOFTWARE\Policies\Example\App",
            r"SOFTWARE\Policies\Example\App\Defaults"
        ])
    );
    let list_keys: Vec<_> = admx
        .descendants()
        .filter(|node| node.has_tag_name("list"))
        .map(|node| node.attribute("key").unwrap())
        .collect();
    assert_eq!(
        list_keys,
        [
            r"SOFTWARE\Policies\Example\App\allowedHosts",
            r"SOFTWARE\Policies\Example\App\Defaults\allowedHosts"
        ]
    );
    // Every element a presentation control refers to exists in the policy.
    for control in adml
        .descendants()
        .filter(|node| node.attribute("refId").is_some())
    {
        let id = control.attribute("refId").unwrap();
        assert!(
            admx.descendants()
                .any(|node| node.attribute("id") == Some(id)),
            "{id}"
        );
    }
}

#[test]
fn generated_policy_files_carry_the_policy() {
    let out = tempfile::tempdir().unwrap();
    let directory = out.path().canonicalize().unwrap();
    let (manifest, policy) = every_type(&directory);
    let output = rulepin(&[
        "generate",
        path(&manifest),
        "--policy",
        path(&policy),
        "--out",
        path(&directory),
    ]);
    assert!(output.status.success(), "{output:?}");

    // The Linux file reads back as the same policy. Under a umask that leaves
    // new files group-writable, the loader would rightly refuse it.
    let linux = directory.join("linux/policy.json");
    #[cfg(unix)]
    for (tight, mode) in [
        (&directory, 0o755),
        (&directory.join("linux"), 0o755),
        (&linux, 0o644),
    ] {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tight, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    let inspected = rulepin(&[
        "inspect",
        path(&manifest),
        "--file",
        path(&linux),
        "--dev-trust-current-user",
        "--json",
    ]);
    assert!(inspected.status.success(), "{inspected:?}");
    let inspected: serde_json::Value = serde_json::from_slice(&inspected.stdout).unwrap();
    assert_eq!(
        inspected["policies"]["retries"],
        serde_json::json!({"value": 5, "source": "locked"})
    );
    assert_eq!(inspected["policies"]["mode"]["source"], "default");
    assert_eq!(
        inspected["policies"]["allowedHosts"]["value"][1],
        "say \"hi\" <&>"
    );
    assert_eq!(inspected["origin"]["kind"], "file");

    // The generated schema accepts the generated file and rejects a typo.
    let schema: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(directory.join("policy.schema.json")).unwrap(),
    )
    .unwrap();
    let schema = jsonschema::validator_for(&schema).unwrap();
    let document: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&linux).unwrap()).unwrap();
    assert!(schema.is_valid(&document));
    assert!(!schema.is_valid(&serde_json::json!({"rulepin": 1, "locked": {"telemetri": true}})));
    assert!(!schema.is_valid(&serde_json::json!({"rulepin": 1, "locked": {"retries": 6}})));

    // The profile is a property list holding the same values.
    let profile =
        std::fs::read_to_string(directory.join("macos/com.example.app.mobileconfig")).unwrap();
    let profile = roxmltree::Document::parse_with_options(
        &profile,
        roxmltree::ParsingOptions {
            allow_dtd: true,
            ..Default::default()
        },
    )
    .unwrap();
    let texts: Vec<_> = profile
        .descendants()
        .filter_map(|node| node.text())
        .map(str::trim)
        .collect();
    for expected in [
        "telemetry",
        "Defaults",
        "approval-required",
        "say \"hi\" <&>",
        "C:\\Users\\x",
    ] {
        assert!(texts.contains(&expected), "{expected}");
    }

    // The registry file is UTF-16 and escapes quotes and backslashes.
    let reg = std::fs::read(directory.join("windows/App.reg")).unwrap();
    assert_eq!(&reg[..2], &[0xff, 0xfe]);
    let units: Vec<u16> = reg[2..]
        .chunks(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let reg = String::from_utf16(&units).unwrap();
    for expected in [
        "[-HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Example\\App]\r\n",
        "\"telemetry\"=dword:00000001\r\n",
        "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Example\\App\\allowedHosts]\r\n\"1\"=\"a.example\"\r\n\"2\"=\"say \\\"hi\\\" <&>\"\r\n",
        "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Example\\App\\Defaults]\r\n\"homepage\"=\"C:\\\\Users\\\\x\"\r\n\"mode\"=\"approval-required\"\r\n",
    ] {
        assert!(reg.contains(expected), "{expected}\n---\n{reg}");
    }
}

#[cfg(target_os = "macos")]
#[test]
fn the_profile_passes_plutil() {
    let profile = repo("examples/anchor/admin/macos/com.ridgelineapplied.anchor.mobileconfig");
    let lint = Command::new("/usr/bin/plutil")
        .arg("-lint")
        .arg(profile)
        .output()
        .unwrap();
    assert!(lint.status.success(), "{lint:?}");
}

#[test]
fn check_and_inspect_report_failures_with_exit_code_1() {
    let directory = tempfile::tempdir().unwrap();
    let (manifest, policy) = every_type(directory.path());
    let ok = rulepin(&["check", path(&manifest), "--policy", path(&policy)]);
    assert!(ok.status.success());
    assert!(stdout(&ok).contains(r"HKLM\SOFTWARE\Policies\Example\App"));
    assert!(stdout(&ok).contains("/etc/com.example.app/policy.json"));

    std::fs::write(&policy, r#"{"rulepin":1,"locked":{"mode":"yolo"}}"#).unwrap();
    let bad = rulepin(&["check", path(&manifest), "--policy", path(&policy)]);
    assert_eq!(bad.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("is not one of"));

    let broken = directory.path().join("broken.json");
    std::fs::write(&broken, r#"{"rulepin":1,"application":{"id":"app"}}"#).unwrap();
    let bad = rulepin(&["check", path(&broken)]);
    assert_eq!(bad.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("invalid manifest"));

    // An invalid policy file is an error, not an unmanaged machine.
    let inspected = rulepin(&[
        "inspect",
        path(&manifest),
        "--file",
        path(&policy),
        "--dev-trust-current-user",
    ]);
    assert_eq!(inspected.status.code(), Some(1));
    assert!(stdout(&inspected).contains("status:      error"));

    assert_eq!(rulepin(&["frobnicate"]).status.code(), Some(2));
}
