//! Windows Group Policy: values under `HKLM\SOFTWARE\Policies\<Vendor>\<App>`.
//!
//! A value named after a policy locks it. The same value under the `Defaults`
//! subkey is an administrator default. A list policy is a subkey named after
//! the policy whose values are named `1`, `2`, `3` and so on.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::json::Json;
use crate::manifest::{DEFAULTS_KEY, Manifest, PolicyKind};
use crate::policy::{ErrorCode, PolicyError, RawPolicy};

/// One value under a registry key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryValue {
    Dword(u32),
    Sz(String),
    /// Any other type, by name (`REG_BINARY`, `REG_MULTI_SZ` and so on).
    Other(String),
}

/// A registry key: its values and its subkeys.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryKey {
    #[serde(default)]
    pub values: BTreeMap<String, RegistryValue>,
    #[serde(default)]
    pub subkeys: BTreeMap<String, RegistryKey>,
}

impl RegistryKey {
    /// Group Policy removes values but can leave empty keys behind.
    fn is_empty(&self) -> bool {
        self.values.is_empty() && self.subkeys.values().all(RegistryKey::is_empty)
    }
}

/// The form used in conformance fixtures: `{"type": "REG_DWORD", "data": 1}`.
impl<'de> Deserialize<'de> for RegistryValue {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Raw {
            r#type: String,
            data: Option<serde_json::Value>,
        }
        let raw = Raw::deserialize(deserializer)?;
        let bad = || serde::de::Error::custom(format!("{} has the wrong kind of data", raw.r#type));
        match raw.r#type.as_str() {
            "REG_DWORD" => raw
                .data
                .as_ref()
                .and_then(serde_json::Value::as_u64)
                .and_then(|data| u32::try_from(data).ok())
                .map(RegistryValue::Dword)
                .ok_or_else(bad),
            "REG_SZ" => match raw.data {
                Some(serde_json::Value::String(data)) => Ok(RegistryValue::Sz(data)),
                _ => Err(bad()),
            },
            _ => Ok(RegistryValue::Other(raw.r#type)),
        }
    }
}

fn invalid(message: String) -> PolicyError {
    PolicyError::new(ErrorCode::Invalid, message)
}

fn insert(values: &mut BTreeMap<String, Json>, name: &str, json: Json) -> Result<(), PolicyError> {
    match values.insert(name.to_owned(), json) {
        None => Ok(()),
        Some(_) => Err(invalid(format!("policy \"{name}\" appears more than once"))),
    }
}

fn list_items(name: &str, key: &RegistryKey) -> Result<Json, PolicyError> {
    if !key.subkeys.values().all(RegistryKey::is_empty) {
        return Err(invalid(format!("list policy \"{name}\" has subkeys")));
    }
    let mut items = BTreeMap::new();
    for (value_name, value) in &key.values {
        let index = value_name.parse::<u32>().ok().filter(|index| *index >= 1);
        let (Some(index), RegistryValue::Sz(item)) = (index, value) else {
            return Err(invalid(format!(
                "list policy \"{name}\": value \"{value_name}\" must be a REG_SZ named 1, 2, 3 and so on"
            )));
        };
        if items.insert(index, Json::String(item.clone())).is_some() {
            return Err(invalid(format!(
                "list policy \"{name}\" has two items numbered {index}"
            )));
        }
    }
    Ok(Json::Array(items.into_values().collect()))
}

/// Reads one level: the policy key itself, or its `Defaults` subkey.
fn collect(
    manifest: &Manifest,
    key: &RegistryKey,
    is_defaults: bool,
) -> Result<BTreeMap<String, Json>, PolicyError> {
    let mut found = BTreeMap::new();
    for (value_name, value) in &key.values {
        let Some((name, definition)) = manifest.policy_ignoring_case(value_name) else {
            // Kept under the name as written; the manifest check reports it.
            insert(&mut found, value_name, Json::Null)?;
            continue;
        };
        let json = match (&definition.kind, value) {
            (PolicyKind::Boolean, RegistryValue::Dword(0)) => Json::Bool(false),
            (PolicyKind::Boolean, RegistryValue::Dword(1)) => Json::Bool(true),
            (PolicyKind::Boolean, _) => {
                return Err(invalid(format!(
                    "policy \"{name}\" must be a REG_DWORD of 0 or 1"
                )));
            }
            (PolicyKind::Integer { .. }, RegistryValue::Dword(number)) => {
                Json::Integer(i64::from(*number))
            }
            (PolicyKind::Integer { .. }, _) => {
                return Err(invalid(format!("policy \"{name}\" must be a REG_DWORD")));
            }
            (PolicyKind::String | PolicyKind::Enum { .. }, RegistryValue::Sz(text)) => {
                Json::String(text.clone())
            }
            (PolicyKind::String | PolicyKind::Enum { .. }, _) => {
                return Err(invalid(format!("policy \"{name}\" must be a REG_SZ")));
            }
            (PolicyKind::List, _) => {
                return Err(invalid(format!(
                    "list policy \"{name}\" must be a subkey holding one REG_SZ per item"
                )));
            }
        };
        insert(&mut found, name, json)?;
    }
    for (subkey_name, subkey) in &key.subkeys {
        if subkey.is_empty() || (!is_defaults && subkey_name.eq_ignore_ascii_case(DEFAULTS_KEY)) {
            continue;
        }
        match manifest.policy_ignoring_case(subkey_name) {
            Some((name, definition)) if definition.kind == PolicyKind::List => {
                insert(&mut found, name, list_items(name, subkey)?)?;
            }
            Some((name, _)) => {
                return Err(invalid(format!(
                    "policy \"{name}\" must be a value, not a subkey"
                )));
            }
            None => insert(&mut found, subkey_name, Json::Null)?,
        }
    }
    Ok(found)
}

/// Turns the contents of the policy key into locked policies and defaults.
pub(crate) fn from_key(manifest: &Manifest, key: &RegistryKey) -> Result<RawPolicy, PolicyError> {
    let locked = collect(manifest, key, false)?;
    let mut defaults = BTreeMap::new();
    for (name, subkey) in &key.subkeys {
        if name.eq_ignore_ascii_case(DEFAULTS_KEY) {
            for (name, json) in collect(manifest, subkey, true)? {
                insert(&mut defaults, &name, json)?;
            }
        }
    }
    Ok(RawPolicy { locked, defaults })
}

/// Reads a key from the 64-bit view of `HKEY_LOCAL_MACHINE`, three levels
/// deep: the key, `Defaults` and list subkeys. `None` means the key does not
/// exist.
#[cfg(windows)]
pub(crate) fn read_key(path: &str) -> Result<Option<RegistryKey>, PolicyError> {
    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, REG_DWORD, REG_SZ};

    fn read(key: &RegKey, depth: u8) -> std::io::Result<RegistryKey> {
        let mut out = RegistryKey::default();
        for entry in key.enum_values() {
            let (name, value) = entry?;
            let converted = match value.vtype {
                REG_DWORD => key.get_value::<u32, _>(&name).map(RegistryValue::Dword)?,
                REG_SZ => key.get_value::<String, _>(&name).map(RegistryValue::Sz)?,
                other => RegistryValue::Other(format!("{other:?}")),
            };
            out.values.insert(name, converted);
        }
        for name in key.enum_keys() {
            let name = name?;
            let subkey = if depth == 0 {
                // Deeper keys are never policy. A placeholder value marks the
                // subkey as not empty so that it is reported.
                let mut marker = RegistryKey::default();
                marker
                    .values
                    .insert(String::new(), RegistryValue::Other("a subkey".into()));
                marker
            } else {
                read(
                    &key.open_subkey_with_flags(&name, KEY_READ | KEY_WOW64_64KEY)?,
                    depth - 1,
                )?
            };
            out.subkeys.insert(name, subkey);
        }
        Ok(out)
    }

    let root = RegKey::predef(HKEY_LOCAL_MACHINE);
    let unreadable = |e: std::io::Error| {
        PolicyError::new(
            ErrorCode::Unreadable,
            format!("cannot read HKLM\\{path}: {e}"),
        )
    };
    match root.open_subkey_with_flags(path, KEY_READ | KEY_WOW64_64KEY) {
        Ok(key) => read(&key, 2).map(Some).map_err(unreadable),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(unreadable(e)),
    }
}
