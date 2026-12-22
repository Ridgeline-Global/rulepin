//! What a policy is read from: this machine, or a snapshot given as data.

use std::collections::BTreeMap;

use indexmap::IndexMap;
use serde::Deserialize;
use serde_json::Value;

/// One registry value. Types Anchor does not use, and a DWORD of the wrong
/// size, read as `Other`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "type")]
pub enum RegistryValue {
    #[serde(rename = "REG_SZ")]
    Sz { name: String, data: String },
    #[serde(rename = "REG_DWORD")]
    Dword { name: String, data: u32 },
    #[serde(rename = "other")]
    Other { name: String },
}

impl RegistryValue {
    pub fn name(&self) -> &str {
        match self {
            RegistryValue::Sz { name, .. }
            | RegistryValue::Dword { name, .. }
            | RegistryValue::Other { name } => name,
        }
    }

    /// The value as a switch, which is a DWORD of 0 or 1.
    pub(crate) fn flag(&self) -> Option<bool> {
        match self {
            RegistryValue::Dword { data: 0, .. } => Some(false),
            RegistryValue::Dword { data: 1, .. } => Some(true),
            _ => None,
        }
    }
}

/// A key's values and the names of its subkeys, in the order Windows lists them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryKey {
    pub values: Vec<RegistryValue>,
    #[serde(default)]
    pub subkeys: Vec<String>,
}

/// A registry read that failed, with the Win32 error such as 5 for access denied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryFailure {
    pub code: i32,
}

/// Where policies are read from. Errors are the system's own words.
pub trait Machine {
    fn exists(&self, path: &str) -> Result<bool, String>;
    fn read_text(&self, path: &str) -> Result<String, String>;
    /// A property list as JSON. One that has no JSON form is an error.
    fn read_property_list(&self, path: &str) -> Result<Value, String>;
    /// A key of `HKEY_LOCAL_MACHINE` in the 64-bit view, `None` when absent.
    fn read_key(&self, key: &str) -> Result<Option<RegistryKey>, RegistryFailure>;
}

/// The computer this process runs on.
#[derive(Debug, Clone, Copy, Default)]
pub struct ThisMachine;

impl Machine for ThisMachine {
    fn exists(&self, path: &str) -> Result<bool, String> {
        std::path::Path::new(path)
            .try_exists()
            .map_err(|error| error.to_string())
    }

    fn read_text(&self, path: &str) -> Result<String, String> {
        let bytes = std::fs::read(path).map_err(|error| error.to_string())?;
        let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes);
        Ok(String::from_utf8_lossy(bytes).into_owned())
    }

    #[cfg(target_os = "macos")]
    fn read_property_list(&self, path: &str) -> Result<Value, String> {
        let bytes = std::fs::read(path).map_err(|error| error.to_string())?;
        property_list::to_json(&bytes)
    }

    #[cfg(not(target_os = "macos"))]
    fn read_property_list(&self, _path: &str) -> Result<Value, String> {
        Err("property lists are read on macOS only".into())
    }

    #[cfg(windows)]
    fn read_key(&self, key: &str) -> Result<Option<RegistryKey>, RegistryFailure> {
        registry::read_key(key)
    }

    #[cfg(not(windows))]
    fn read_key(&self, _key: &str) -> Result<Option<RegistryKey>, RegistryFailure> {
        Ok(None)
    }
}

/// CoreFoundation parses the profile, as it does for `plutil`, so both accept
/// the same files.
#[cfg(target_os = "macos")]
mod property_list {
    use core_foundation::array::CFArray;
    use core_foundation::base::{CFType, TCFType};
    use core_foundation::boolean::CFBoolean;
    use core_foundation::data::CFData;
    use core_foundation::dictionary::CFDictionary;
    use core_foundation::number::{
        CFNumber, CFNumberGetValue, CFNumberIsFloatType, kCFNumberFloat64Type,
    };
    use core_foundation::propertylist::{create_with_data, kCFPropertyListImmutable};
    use core_foundation::string::CFString;
    use serde_json::{Map, Number, Value};

    pub fn to_json(bytes: &[u8]) -> Result<Value, String> {
        let (list, _) = create_with_data(CFData::from_buffer(bytes), kCFPropertyListImmutable)
            .map_err(|error| error.description().to_string())?;
        // SAFETY: create_with_data returns an object this code owns.
        let list = unsafe { CFType::wrap_under_create_rule(list.cast()) };
        match convert(&list)? {
            json @ (Value::Object(_) | Value::Array(_)) => Ok(json),
            _ => Err("it is neither a dictionary nor an array".into()),
        }
    }

    fn convert(value: &CFType) -> Result<Value, String> {
        if let Some(boolean) = value.downcast::<CFBoolean>() {
            return Ok(Value::Bool(boolean.into()));
        }
        if let Some(string) = value.downcast::<CFString>() {
            return Ok(Value::String(string.to_string()));
        }
        if let Some(number) = value.downcast::<CFNumber>() {
            let mut float = f64::NAN;
            // SAFETY: `number` is a live CFNumber, and `float` is the type asked for.
            // The call reports a rounded value as a failure but still writes it.
            let is_float = unsafe {
                let number = number.as_concrete_TypeRef();
                CFNumberGetValue(number, kCFNumberFloat64Type, (&raw mut float).cast());
                CFNumberIsFloatType(number) != 0
            };
            return match number.to_i64() {
                // An integer past 64 bits wraps around here instead of failing.
                Some(integer) if !is_float && integer as f64 == float => {
                    Some(Number::from(integer))
                }
                _ => Number::from_f64(float),
            }
            .map(Value::Number)
            .ok_or_else(|| "it holds a number JSON cannot".into());
        }
        if let Some(array) = value.downcast::<CFArray>() {
            return array
                .get_all_values()
                .into_iter()
                // SAFETY: the array owns its items for as long as `array` lives.
                .map(|item| convert(&unsafe { CFType::wrap_under_get_rule(item.cast()) }))
                .collect::<Result<_, _>>()
                .map(Value::Array);
        }
        if let Some(dictionary) = value.downcast::<CFDictionary>() {
            let (keys, values) = dictionary.get_keys_and_values();
            let mut entries = Map::new();
            for (key, item) in keys.into_iter().zip(values) {
                // SAFETY: the dictionary owns its keys and values while it lives.
                let (key, item) = unsafe {
                    (
                        CFType::wrap_under_get_rule(key.cast()),
                        CFType::wrap_under_get_rule(item.cast()),
                    )
                };
                let key = key
                    .downcast::<CFString>()
                    .ok_or("it holds a key that is not a string")?;
                entries.insert(key.to_string(), convert(&item)?);
            }
            return Ok(Value::Object(entries));
        }
        Err("it holds a date, data or another value JSON cannot".into())
    }
}

#[cfg(windows)]
mod registry {
    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, REG_DWORD, REG_SZ};

    use super::{RegistryFailure, RegistryKey, RegistryValue};

    const ERROR_FILE_NOT_FOUND: i32 = 2;

    fn failure(error: std::io::Error) -> RegistryFailure {
        RegistryFailure {
            code: error.raw_os_error().unwrap_or_default(),
        }
    }

    pub fn read_key(path: &str) -> Result<Option<RegistryKey>, RegistryFailure> {
        let root = RegKey::predef(HKEY_LOCAL_MACHINE);
        let key = match root.open_subkey_with_flags(path, KEY_READ | KEY_WOW64_64KEY) {
            Ok(key) => key,
            Err(error) if error.raw_os_error() == Some(ERROR_FILE_NOT_FOUND) => return Ok(None),
            Err(error) => return Err(failure(error)),
        };
        let values = key
            .enum_values()
            .map(|entry| {
                let (name, value) = entry.map_err(failure)?;
                let bytes: &[u8] = &value.bytes;
                Ok(match value.vtype {
                    REG_SZ => {
                        let units: Vec<u16> = bytes
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|pair| u16::from_le_bytes(*pair))
                            .collect();
                        let text = String::from_utf16_lossy(&units);
                        RegistryValue::Sz {
                            name,
                            data: text.trim_end_matches('\0').to_owned(),
                        }
                    }
                    REG_DWORD if bytes.len() == 4 => RegistryValue::Dword {
                        name,
                        data: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
                    },
                    _ => RegistryValue::Other { name },
                })
            })
            .collect::<Result<_, _>>()?;
        let subkeys = key
            .enum_keys()
            .map(|name| name.map_err(failure))
            .collect::<Result<_, _>>()?;
        Ok(Some(RegistryKey { values, subkeys }))
    }
}

/// A machine given as data, for tests and for trying a policy out.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Snapshot {
    /// Files by path. `null` is a file that cannot be read.
    #[serde(default)]
    pub files: BTreeMap<String, Option<String>>,
    /// Property lists by path, as JSON. `null` is one that cannot be read.
    #[serde(default)]
    pub property_lists: BTreeMap<String, Value>,
    /// Keys of `HKEY_LOCAL_MACHINE` by path.
    #[serde(default)]
    pub registry: IndexMap<String, RegistryKey>,
    /// Makes every registry read fail.
    #[serde(default)]
    pub registry_failure: Option<RegistryFailure>,
}

impl Machine for Snapshot {
    fn exists(&self, path: &str) -> Result<bool, String> {
        Ok(self.files.contains_key(path) || self.property_lists.contains_key(path))
    }

    fn read_text(&self, path: &str) -> Result<String, String> {
        match self.files.get(path) {
            Some(Some(text)) => Ok(text.clone()),
            _ => Err("it cannot be read".into()),
        }
    }

    fn read_property_list(&self, path: &str) -> Result<Value, String> {
        match self.property_lists.get(path) {
            None | Some(Value::Null) => Err("it cannot be read".into()),
            Some(json) => Ok(json.clone()),
        }
    }

    fn read_key(&self, key: &str) -> Result<Option<RegistryKey>, RegistryFailure> {
        match self.registry_failure {
            Some(failure) => Err(failure),
            None => Ok(self.registry.get(key).cloned()),
        }
    }
}
