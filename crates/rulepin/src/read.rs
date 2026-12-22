//! Finds the policy on a machine and turns what each source holds into
//! Anchor's policy document.
//!
//! The rules and their wording are Anchor's. Its tests compare this module
//! with the reader it replaced, case by case, so change both together.

use indexmap::IndexMap;
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::machine::{Machine, RegistryFailure, RegistryValue};
use crate::manifest::{Manifest, ValueKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    Macos,
    Windows,
    /// Linux, and anything else: a policy file and nothing more.
    Linux,
}

impl Platform {
    /// From Node's `process.platform`.
    pub fn from_node(name: &str) -> Platform {
        match name {
            "darwin" => Platform::Macos,
            "win32" => Platform::Windows,
            _ => Platform::Linux,
        }
    }

    pub fn current() -> Platform {
        if cfg!(target_os = "macos") {
            Platform::Macos
        } else if cfg!(windows) {
            Platform::Windows
        } else {
            Platform::Linux
        }
    }
}

/// Why a source that exists cannot be used. The application must not start as
/// if it had no policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Failure {
    pub path: String,
    /// Completes "Anchor cannot use the managed policy at <path>: …".
    pub reason: String,
    /// The system's own words, for logs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// What one source holds.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(untagged)]
pub enum Source {
    /// JSON text as the administrator wrote it, not parsed yet.
    Text {
        source: String,
        text: String,
    },
    /// A document built from a profile or from Group Policy values.
    Document {
        source: String,
        document: Value,
    },
    Failure(Failure),
}

/// Every source that holds a policy, in the order to decode them. None means
/// the machine has no policy.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Reading {
    pub sources: Vec<Source>,
    /// Set when two sources hold a policy. It applies once both have decoded,
    /// so a mistake inside one is reported first.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conflict: Option<Failure>,
}

fn failure(path: &str, reason: impl Into<String>, detail: Option<String>) -> Failure {
    Failure {
        path: path.to_owned(),
        reason: reason.into(),
        detail,
    }
}

/// Reads the policy `platform` keeps for the application on `machine`.
pub fn read(manifest: &Manifest, platform: Platform, machine: &dyn Machine) -> Reading {
    let locations = &manifest.locations;
    let (native, native_path, file) = match platform {
        Platform::Macos => (
            read_profile(manifest, machine),
            locations.macos.profile.clone(),
            &locations.macos.file,
        ),
        Platform::Windows => (
            read_registry(manifest, machine),
            manifest.windows_key(),
            &locations.windows.file,
        ),
        Platform::Linux => (Ok(None), String::new(), &locations.linux.file),
    };
    let mut sources = Vec::new();
    match native {
        Ok(None) => {}
        Ok(Some(source)) => sources.push(source),
        Err(error) => {
            return Reading {
                sources: vec![Source::Failure(error)],
                conflict: None,
            };
        }
    }
    let has_native = !sources.is_empty();
    match read_file(file, machine) {
        Ok(None) => {}
        Ok(Some(text)) => sources.push(Source::Text {
            source: file.clone(),
            text,
        }),
        Err(error) => sources.push(Source::Failure(error)),
    }
    let conflict = (has_native && sources.len() == 2).then(|| {
        failure(
            &native_path,
            format!("a policy file at {file} also exists; deploy the policy one way"),
            None,
        )
    });
    Reading { sources, conflict }
}

fn read_file(path: &str, machine: &dyn Machine) -> Result<Option<String>, Failure> {
    let exists = machine
        .exists(path)
        .map_err(|error| failure(path, "the file cannot be checked", Some(error)))?;
    if !exists {
        return Ok(None);
    }
    machine
        .read_text(path)
        .map(Some)
        .map_err(|error| failure(path, "the file cannot be read", Some(error)))
}

fn read_profile(manifest: &Manifest, machine: &dyn Machine) -> Result<Option<Source>, Failure> {
    let path = &manifest.locations.macos.profile;
    let exists = machine
        .exists(path)
        .map_err(|error| failure(path, "the profile cannot be checked", Some(error)))?;
    if !exists {
        return Ok(None);
    }
    let preferences = machine
        .read_property_list(path)
        .map_err(|error| failure(path, "the profile cannot be read", Some(error)))?;
    Ok(Some(Source::Document {
        source: path.clone(),
        document: unwrap_forced(preferences),
    }))
}

/// macOS writes `PayloadUUID` and `_manualProfile` beside the profile's own
/// keys. No policy key starts that way, so dropping them hides no restriction.
fn without_profile_keys(value: Value) -> Value {
    match value {
        Value::Object(entries) => Value::Object(
            entries
                .into_iter()
                .filter(|(key, _)| !key.starts_with("Payload") && !key.starts_with('_'))
                .collect(),
        ),
        other => other,
    }
}

/// Managed preferences hold the profile's keys directly, but MCX-style
/// profiles keep them under `Forced[0].mcx_preference_settings`. Keys beside
/// that wrapper, or a second entry, leave the document as it is, and Anchor's
/// schema then refuses it.
fn unwrap_forced(preferences: Value) -> Value {
    let preferences = without_profile_keys(preferences);
    let settings = match &preferences {
        Value::Object(entries) if entries.len() == 1 => match entries.get("Forced") {
            Some(Value::Array(forced)) => match forced.as_slice() {
                [Value::Object(entry)] if entry.len() == 1 => entry.get("mcx_preference_settings"),
                _ => None,
            },
            _ => None,
        },
        _ => None,
    };
    match settings {
        Some(settings) => without_profile_keys(settings.clone()),
        None => preferences,
    }
}

/// A registry value, and the list subkey it sits in.
struct Placed<'a> {
    list: Option<&'a str>,
    value: RegistryValue,
}

fn read_registry(manifest: &Manifest, machine: &dyn Machine) -> Result<Option<Source>, Failure> {
    let path = manifest.windows_key();
    let policy_key = &manifest.locations.windows.key;
    let refuse = |reason: String| failure(&path, reason, None);
    let read_key = |key: &str| {
        machine.read_key(key).map_err(|RegistryFailure { code }| {
            refuse(format!(
                "the registry cannot be read (Windows error {code})"
            ))
        })
    };
    let Some(root) = read_key(policy_key)? else {
        return Ok(None);
    };

    if let Some(whole) = root
        .values
        .iter()
        .find(|value| value.name().to_lowercase() == "policy")
    {
        // Not Configured clears a list policy's values but can leave its empty
        // subkey behind.
        let mut template_settings = root.values.len() > 1;
        for subkey in &root.subkeys {
            if template_settings {
                break;
            }
            template_settings = read_key(&format!("{policy_key}\\{subkey}"))?
                .is_some_and(|child| !child.values.is_empty() || !child.subkeys.is_empty());
        }
        if template_settings {
            return Err(refuse(
                "it holds both a Policy value and Group Policy settings; deploy the policy one way"
                    .into(),
            ));
        }
        let RegistryValue::Sz { data, .. } = whole else {
            return Err(refuse("its Policy value is not a string (REG_SZ)".into()));
        };
        return Ok(Some(Source::Text {
            source: path.clone(),
            text: data.clone(),
        }));
    }

    let name = &manifest.application.name;
    let mut values: Vec<Placed> = root
        .values
        .into_iter()
        .map(|value| Placed { list: None, value })
        .collect();
    for subkey in &root.subkeys {
        let Some(list) = manifest
            .group_policy
            .lists
            .keys()
            .find(|list| list.to_lowercase() == subkey.to_lowercase())
        else {
            return Err(refuse(format!("{subkey} is not an {name} policy key")));
        };
        let Some(checkboxes) = read_key(&format!("{policy_key}\\{subkey}"))? else {
            continue;
        };
        if let Some(nested) = checkboxes.subkeys.first() {
            return Err(refuse(format!(
                "{subkey}\\{nested} is not an {name} policy key"
            )));
        }
        values.extend(checkboxes.values.into_iter().map(|value| Placed {
            list: Some(list.as_str()),
            value,
        }));
    }
    let document = group_policy_document(manifest, &values).map_err(refuse)?;
    Ok(document.map(|document| Source::Document {
        source: path.clone(),
        document,
    }))
}

fn set_path(target: &mut Map<String, Value>, path: &[String], value: Value) {
    match path {
        [] => {}
        [last] => {
            target.insert(last.clone(), value);
        }
        [head, rest @ ..] => {
            let child = target
                .entry(head.clone())
                .or_insert_with(|| Value::Object(Map::new()));
            if let Value::Object(child) = child {
                set_path(child, rest, value);
            }
        }
    }
}

/// The document the Group Policy values describe, `None` when they describe
/// none, or why they do not describe one.
fn group_policy_document(manifest: &Manifest, values: &[Placed]) -> Result<Option<Value>, String> {
    let policy = &manifest.group_policy;
    // Registry names ignore case; a hand-written `organization` is still Organization.
    let canonical = |name: &str| -> String {
        let lower = name.to_lowercase();
        policy
            .groups
            .keys()
            .chain(policy.values.keys())
            .find(|known| known.to_lowercase() == lower)
            .cloned()
            .unwrap_or_else(|| name.to_owned())
    };
    let switch = |label: &str, value: &RegistryValue| {
        value
            .flag()
            .ok_or_else(|| format!("{label} must be a DWORD of 0 or 1"))
    };

    // A disabled policy leaves its checkboxes' values behind, so the policy's
    // own DWORD says whether they count.
    let mut lists: IndexMap<String, Vec<Value>> = IndexMap::new();
    let mut disabled: Vec<&[String]> = Vec::new();
    for placed in values.iter().filter(|placed| placed.list.is_none()) {
        let name = canonical(placed.value.name());
        let Some(path) = policy.groups.get(&name) else {
            continue;
        };
        if !switch(&name, &placed.value)? {
            disabled.push(path);
        } else if policy.lists.contains_key(&name) {
            lists.insert(name, Vec::new());
        }
    }

    let mut document = Map::new();
    document.insert("schemaVersion".into(), json!(1));
    let mut put = |path: &[String], value: Value| {
        if !disabled.iter().any(|prefix| path.starts_with(prefix)) {
            set_path(&mut document, path, value);
        }
    };
    for Placed { list, value } in values {
        if let Some(list) = list {
            let checked = switch(&format!("{list}\\{}", value.name()), value)?;
            let entries = lists.entry((*list).to_owned()).or_default();
            if checked {
                let lower = value.name().to_lowercase();
                let known = policy.lists[*list]
                    .names
                    .iter()
                    .find(|known| known.to_lowercase() == lower);
                entries.push(json!(known.map_or(value.name(), String::as_str)));
            }
            continue;
        }
        let name = canonical(value.name());
        if policy.groups.contains_key(&name) {
            continue;
        }
        let Some(field) = policy.values.get(&name) else {
            return Err(format!(
                "{name} is not an {} policy value",
                manifest.application.name
            ));
        };
        if field.kind == ValueKind::Boolean {
            put(&field.path, Value::Bool(switch(&name, value)?));
            continue;
        }
        let RegistryValue::Sz { data, .. } = value else {
            return Err(format!("{name} must be a string (REG_SZ)"));
        };
        // Group Policy writes an empty string for a box left blank.
        if data.is_empty() {
            continue;
        }
        let parsed = match field.kind {
            ValueKind::Json => {
                serde_json::from_str(data).map_err(|_| format!("{name} is not valid JSON"))?
            }
            _ => json!(data),
        };
        put(&field.path, parsed);
    }
    for (list, entries) in lists {
        put(&policy.lists[&list].path, Value::Array(entries));
    }

    // Policies set to Disabled leave values behind that restrict nothing.
    if document.len() == 1 {
        return Ok(None);
    }
    // Anchor's schema would name a key, which an administrator cannot map to a
    // Group Policy setting.
    if !document.contains_key("organization") {
        return Err(format!(
            "set the Organization policy whenever another {} policy is set",
            manifest.application.name
        ));
    }
    Ok(Some(Value::Object(document)))
}
