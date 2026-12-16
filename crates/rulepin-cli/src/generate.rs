//! Writes the files an administrator deploys: a Group Policy template, a
//! macOS configuration profile, a Linux policy file and a registry file.

use std::fmt::Write as _;

use rulepin::{DEFAULTS_KEY, Manifest, Policy, PolicyDefinition, PolicyKind, Source, Value};
use serde_json::{Map, Value as JsonValue, json};
use uuid::Uuid;

fn xml(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn title<'a>(name: &'a str, definition: &'a PolicyDefinition) -> &'a str {
    definition.title.as_deref().unwrap_or(name)
}

const DEFAULT_NOTE: &str = "This sets a default. Users can change it.";

/// The Group Policy template. Each policy appears twice: under the
/// application's category, where it locks the setting, and under its
/// "Defaults" category, where it sets a default.
pub fn admx(manifest: &Manifest) -> String {
    let key = manifest.windows_key();
    let mut policies = String::new();
    for (level, category, key) in [
        ("", "Application", key.to_owned()),
        ("_Default", "Defaults", format!("{key}\\{DEFAULTS_KEY}")),
    ] {
        let key = xml(&key);
        for (name, definition) in manifest.policies() {
            let id = format!("{name}{level}");
            let open = format!(
                "    <policy name=\"{id}\" class=\"Machine\" displayName=\"$(string.{name})\" explainText=\"$(string.{id}_Explain)\" key=\"{key}\""
            );
            let parents = format!(
                "      <parentCategory ref=\"{category}\"/>\n      <supportedOn ref=\"Supported\"/>\n"
            );
            let element = match &definition.kind {
                PolicyKind::Boolean => {
                    let _ = write!(
                        policies,
                        "{open} valueName=\"{name}\">\n{parents}      <enabledValue><decimal value=\"1\"/></enabledValue>\n      <disabledValue><decimal value=\"0\"/></disabledValue>\n    </policy>\n"
                    );
                    continue;
                }
                PolicyKind::String => {
                    format!("<text id=\"{name}\" valueName=\"{name}\" required=\"true\"/>")
                }
                PolicyKind::Integer { minimum, maximum } => format!(
                    "<decimal id=\"{name}\" valueName=\"{name}\" required=\"true\" minValue=\"{minimum}\" maxValue=\"{maximum}\"/>"
                ),
                PolicyKind::Enum { values } => {
                    let mut items = String::new();
                    for (index, value) in values.iter().enumerate() {
                        let _ = write!(
                            items,
                            "\n          <item displayName=\"$(string.{name}_Value{})\"><value><string>{}</string></value></item>",
                            index + 1,
                            xml(value)
                        );
                    }
                    format!(
                        "<enum id=\"{name}\" valueName=\"{name}\" required=\"true\">{items}\n        </enum>"
                    )
                }
                PolicyKind::List => {
                    format!("<list id=\"{name}\" key=\"{key}\\{name}\" valuePrefix=\"\"/>")
                }
            };
            let _ = write!(
                policies,
                "{open} presentation=\"$(presentation.{name})\">\n{parents}      <elements>\n        {element}\n      </elements>\n    </policy>\n"
            );
        }
    }
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<policyDefinitions xmlns="http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions" revision="1.0" schemaVersion="1.0">
  <policyNamespaces>
    <target prefix="app" namespace="{namespace}"/>
  </policyNamespaces>
  <resources minRequiredRevision="1.0"/>
  <supportedOn>
    <definitions>
      <definition name="Supported" displayName="$(string.Supported)"/>
    </definitions>
  </supportedOn>
  <categories>
    <category name="Vendor" displayName="$(string.Vendor)"/>
    <category name="Application" displayName="$(string.Application)">
      <parentCategory ref="Vendor"/>
    </category>
    <category name="Defaults" displayName="$(string.Defaults)" explainText="$(string.Defaults_Explain)">
      <parentCategory ref="Application"/>
    </category>
  </categories>
  <policies>
{policies}  </policies>
</policyDefinitions>
"#,
        namespace = xml(&manifest.application().id),
    )
}

/// The en-US language file that goes with [`admx`].
pub fn adml(manifest: &Manifest) -> String {
    let application = manifest.application();
    let mut strings = String::new();
    let mut presentations = String::new();
    let mut string = |id: &str, text: &str| {
        let _ = writeln!(strings, "      <string id=\"{id}\">{}</string>", xml(text));
    };
    string(
        "Supported",
        &format!("{} on Windows 10 and later", application.name),
    );
    string("Vendor", &application.vendor);
    string("Application", &application.name);
    string("Defaults", "Defaults (users can change)");
    string(
        "Defaults_Explain",
        "Policies in this category set defaults. A user's own choice takes precedence. Do not set the same policy here and in the parent category.",
    );
    for (name, definition) in manifest.policies() {
        let label = xml(title(name, definition));
        let explain = definition
            .description
            .as_deref()
            .unwrap_or(title(name, definition));
        string(name, title(name, definition));
        string(&format!("{name}_Explain"), explain);
        string(
            &format!("{name}_Default_Explain"),
            &format!("{explain}\n\n{DEFAULT_NOTE}"),
        );
        let control = match &definition.kind {
            PolicyKind::Boolean => continue,
            PolicyKind::String => {
                format!("<textBox refId=\"{name}\"><label>{label}</label></textBox>")
            }
            PolicyKind::Integer { minimum, .. } => format!(
                "<decimalTextBox refId=\"{name}\" defaultValue=\"{minimum}\">{label}</decimalTextBox>"
            ),
            PolicyKind::Enum { values } => {
                for (index, value) in values.iter().enumerate() {
                    string(&format!("{name}_Value{}", index + 1), value);
                }
                format!(
                    "<dropdownList refId=\"{name}\" noSort=\"true\" defaultItem=\"0\">{label}</dropdownList>"
                )
            }
            PolicyKind::List => format!("<listBox refId=\"{name}\">{label}</listBox>"),
        };
        let _ = writeln!(
            presentations,
            "      <presentation id=\"{name}\">{control}</presentation>"
        );
    }
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<policyDefinitionResources xmlns="http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions" revision="1.0" schemaVersion="1.0">
  <displayName>{name} policy</displayName>
  <description>Policy settings for {name}.</description>
  <resources>
    <stringTable>
{strings}    </stringTable>
    <presentationTable>
{presentations}    </presentationTable>
  </resources>
</policyDefinitionResources>
"#,
        name = xml(&application.name),
    )
}

fn plist_value(value: &Value, indent: &str) -> String {
    match value {
        Value::Boolean(true) => format!("{indent}<true/>\n"),
        Value::Boolean(false) => format!("{indent}<false/>\n"),
        Value::Integer(number) => format!("{indent}<integer>{number}</integer>\n"),
        Value::String(text) => format!("{indent}<string>{}</string>\n", xml(text)),
        Value::List(items) => {
            let mut out = format!("{indent}<array>\n");
            for item in items {
                let _ = writeln!(out, "{indent}\t<string>{}</string>", xml(item));
            }
            out + &format!("{indent}</array>\n")
        }
    }
}

fn plist_entries(policy: &Policy, source: Source, indent: &str) -> String {
    policy
        .iter()
        .filter(|(_, _, s)| *s == source)
        .map(|(name, value, _)| {
            format!("{indent}<key>{name}</key>\n{}", plist_value(value, indent))
        })
        .collect()
}

/// A device-level configuration profile that forces `policy` for the
/// application's preference domain. Identifiers are derived from the domain,
/// so installing a regenerated profile replaces the earlier one.
pub fn mobileconfig(manifest: &Manifest, policy: &Policy) -> String {
    let domain = manifest.macos_domain();
    let name = xml(&manifest.application().name);
    let uuid = |what: &str| {
        Uuid::new_v5(
            &Uuid::NAMESPACE_DNS,
            format!("{what}.rulepin.{domain}").as_bytes(),
        )
        .hyphenated()
        .to_string()
        .to_uppercase()
    };
    let mut settings = plist_entries(policy, Source::Locked, "\t\t\t");
    let defaults = plist_entries(policy, Source::Default, "\t\t\t\t");
    if !defaults.is_empty() {
        let _ = write!(
            settings,
            "\t\t\t<key>{DEFAULTS_KEY}</key>\n\t\t\t<dict>\n{defaults}\t\t\t</dict>\n"
        );
    }
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>PayloadDisplayName</key>
			<string>{name} policy settings</string>
			<key>PayloadIdentifier</key>
			<string>{domain}.policy.settings</string>
			<key>PayloadType</key>
			<string>{domain}</string>
			<key>PayloadUUID</key>
			<string>{payload_uuid}</string>
			<key>PayloadVersion</key>
			<integer>1</integer>
{settings}		</dict>
	</array>
	<key>PayloadDescription</key>
	<string>Organization policy for {name}.</string>
	<key>PayloadDisplayName</key>
	<string>{name} policy</string>
	<key>PayloadIdentifier</key>
	<string>{domain}.policy</string>
	<key>PayloadScope</key>
	<string>System</string>
	<key>PayloadType</key>
	<string>Configuration</string>
	<key>PayloadUUID</key>
	<string>{profile_uuid}</string>
	<key>PayloadVersion</key>
	<integer>1</integer>
</dict>
</plist>
"#,
        payload_uuid = uuid("settings"),
        profile_uuid = uuid("profile"),
    )
}

/// The policy document in its canonical form: the Linux policy file.
pub fn policy_json(policy: &Policy) -> String {
    let section = |source: Source| -> Map<String, JsonValue> {
        policy
            .iter()
            .filter(|(_, _, s)| *s == source)
            .map(|(name, value, _)| (name.to_owned(), serde_json::to_value(value).unwrap()))
            .collect()
    };
    let mut document = Map::new();
    document.insert("rulepin".into(), json!(rulepin::SPEC_VERSION));
    for (key, source) in [("locked", Source::Locked), ("defaults", Source::Default)] {
        let values = section(source);
        if !values.is_empty() {
            document.insert(key.into(), values.into());
        }
    }
    serde_json::to_string_pretty(&document).unwrap() + "\n"
}

/// A registry file that replaces the application's policy key with `policy`.
/// Returns an error for a string a `.reg` file cannot hold.
pub fn reg(manifest: &Manifest, policy: &Policy) -> Result<String, String> {
    fn quoted(name: &str, text: &str) -> Result<String, String> {
        if text.contains(char::is_control) {
            return Err(format!(
                "policy \"{name}\" has a control character, which a .reg file cannot hold"
            ));
        }
        Ok(format!(
            "\"{}\"",
            text.replace('\\', "\\\\").replace('"', "\\\"")
        ))
    }
    let root = format!("HKEY_LOCAL_MACHINE\\{}", manifest.windows_key());
    let mut out = format!("Windows Registry Editor Version 5.00\r\n\r\n[-{root}]\r\n");
    for (key, source) in [
        (root.clone(), Source::Locked),
        (format!("{root}\\{DEFAULTS_KEY}"), Source::Default),
    ] {
        let mut values = String::new();
        let mut lists = String::new();
        for (name, value, _) in policy.iter().filter(|(_, _, s)| *s == source) {
            let _ = match value {
                Value::Boolean(flag) => {
                    write!(values, "\"{name}\"=dword:{:08x}\r\n", u32::from(*flag))
                }
                Value::Integer(number) => write!(values, "\"{name}\"=dword:{number:08x}\r\n"),
                Value::String(text) => write!(values, "\"{name}\"={}\r\n", quoted(name, text)?),
                Value::List(items) => {
                    let _ = write!(lists, "\r\n[{key}\\{name}]\r\n");
                    for (index, item) in items.iter().enumerate() {
                        let _ = write!(lists, "\"{}\"={}\r\n", index + 1, quoted(name, item)?);
                    }
                    Ok(())
                }
            };
        }
        if !values.is_empty() || !lists.is_empty() || source == Source::Locked {
            let _ = write!(out, "\r\n[{key}]\r\n{values}{lists}");
        }
    }
    Ok(out)
}

/// A JSON Schema for this application's policy document, for editors and CI.
pub fn policy_schema(manifest: &Manifest) -> String {
    let mut properties = Map::new();
    for (name, definition) in manifest.policies() {
        let mut schema = match &definition.kind {
            PolicyKind::Boolean => json!({ "type": "boolean" }),
            PolicyKind::String => json!({ "type": "string" }),
            PolicyKind::Integer { minimum, maximum } => {
                json!({ "type": "integer", "minimum": minimum, "maximum": maximum })
            }
            PolicyKind::Enum { values } => json!({ "enum": values }),
            PolicyKind::List => json!({ "type": "array", "items": { "type": "string" } }),
        };
        schema["title"] = json!(title(name, definition));
        if let Some(description) = &definition.description {
            schema["description"] = json!(description);
        }
        properties.insert(name.to_owned(), schema);
    }
    let section = |description: &str| json!({ "type": "object", "description": description, "additionalProperties": false, "properties": properties });
    let schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": format!("{} policy", manifest.application().name),
        "type": "object",
        "required": ["rulepin"],
        "additionalProperties": false,
        "properties": {
            "$schema": { "type": "string" },
            "rulepin": { "const": rulepin::SPEC_VERSION },
            "locked": section("Values the organization requires. Users cannot change them."),
            "defaults": section("Values the organization suggests. A user's own choice wins. Do not repeat a policy that is locked."),
        },
    });
    serde_json::to_string_pretty(&schema).unwrap() + "\n"
}
