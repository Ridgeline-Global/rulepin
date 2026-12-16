//! macOS managed preferences: the keys a configuration profile forces for the
//! application's preference domain.
//!
//! A forced key named after a policy locks it. A forced dictionary named
//! `Defaults` holds the administrator's defaults.

use std::collections::BTreeMap;

use crate::json::Json;
use crate::manifest::DEFAULTS_KEY;
use crate::policy::{ErrorCode, PolicyError, RawPolicy};

/// Splits a domain's forced keys into locked policies and defaults.
pub(crate) fn from_forced(mut forced: BTreeMap<String, Json>) -> Result<RawPolicy, PolicyError> {
    let defaults = match forced.remove(DEFAULTS_KEY) {
        None => BTreeMap::new(),
        Some(Json::Object(values)) => values,
        Some(other) => {
            return Err(PolicyError::new(
                ErrorCode::Invalid,
                format!(
                    "\"{DEFAULTS_KEY}\": expected a dictionary, got {}",
                    other.type_name()
                ),
            ));
        }
    };
    Ok(RawPolicy {
        locked: forced,
        defaults,
    })
}

/// Reads the forced values of the manifest's policies from CFPreferences.
///
/// Only keys the manifest declares are asked for, so a preference the user
/// set, or a forced key the manifest does not know, is never returned.
#[cfg(target_os = "macos")]
pub(crate) fn read_forced(
    manifest: &crate::manifest::Manifest,
) -> Result<BTreeMap<String, Json>, PolicyError> {
    use core_foundation::base::{CFType, TCFType};
    use core_foundation::string::CFString;
    use core_foundation_sys::preferences::{
        CFPreferencesAppSynchronize, CFPreferencesAppValueIsForced, CFPreferencesCopyAppValue,
    };

    let domain = CFString::new(manifest.macos_domain());
    let mut forced = BTreeMap::new();
    // SAFETY: every argument is a live CFString. CFPreferencesCopyAppValue
    // returns null or an object this code owns (the create rule).
    unsafe {
        CFPreferencesAppSynchronize(domain.as_concrete_TypeRef());
        let names = manifest
            .policies()
            .map(|(name, _)| name)
            .chain([DEFAULTS_KEY]);
        for name in names {
            let key = CFString::new(name);
            let value =
                CFPreferencesCopyAppValue(key.as_concrete_TypeRef(), domain.as_concrete_TypeRef());
            if value.is_null() {
                continue;
            }
            let value = CFType::wrap_under_create_rule(value);
            let is_forced = CFPreferencesAppValueIsForced(
                key.as_concrete_TypeRef(),
                domain.as_concrete_TypeRef(),
            ) != 0;
            if is_forced {
                let json = to_json(&value).map_err(|kind| {
                    PolicyError::new(
                        ErrorCode::Invalid,
                        format!("\"{name}\" holds {kind}, which no policy type accepts"),
                    )
                })?;
                forced.insert(name.to_owned(), json);
            }
        }
    }
    Ok(forced)
}

/// Converts a property-list value. Dates and data have no policy type.
#[cfg(target_os = "macos")]
fn to_json(value: &core_foundation::base::CFType) -> Result<Json, &'static str> {
    use core_foundation::array::CFArray;
    use core_foundation::base::{CFType, TCFType};
    use core_foundation::boolean::CFBoolean;
    use core_foundation::dictionary::CFDictionary;
    use core_foundation::number::CFNumber;
    use core_foundation::string::CFString;

    if let Some(boolean) = value.downcast::<CFBoolean>() {
        return Ok(Json::Bool(boolean.into()));
    }
    if let Some(string) = value.downcast::<CFString>() {
        return Ok(Json::String(string.to_string()));
    }
    if let Some(number) = value.downcast::<CFNumber>() {
        // SAFETY: `number` is a live CFNumber.
        let is_float = unsafe {
            core_foundation_sys::number::CFNumberIsFloatType(number.as_concrete_TypeRef()) != 0
        };
        return match (is_float, number.to_i64(), number.to_f64()) {
            (false, Some(integer), _) => Ok(Json::Integer(integer)),
            (_, _, Some(float)) => Ok(Json::Float(float)),
            _ => Err("an unreadable number"),
        };
    }
    if let Some(array) = value.downcast::<CFArray>() {
        return array
            .get_all_values()
            .into_iter()
            // SAFETY: the array owns its items for as long as `array` lives.
            .map(|item| to_json(&unsafe { CFType::wrap_under_get_rule(item.cast()) }))
            .collect::<Result<_, _>>()
            .map(Json::Array);
    }
    if let Some(dictionary) = value.downcast::<CFDictionary>() {
        let (keys, values) = dictionary.get_keys_and_values();
        let mut entries = BTreeMap::new();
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
                .ok_or("a dictionary with a non-string key")?;
            entries.insert(key.to_string(), to_json(&item)?);
        }
        return Ok(Json::Object(entries));
    }
    Err("a date, data or other unsupported value")
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use core_foundation::array::CFArray;
    use core_foundation::base::TCFType;
    use core_foundation::boolean::CFBoolean;
    use core_foundation::data::CFData;
    use core_foundation::dictionary::CFDictionary;
    use core_foundation::number::CFNumber;
    use core_foundation::string::CFString;

    #[test]
    fn property_list_values_convert() {
        assert_eq!(
            to_json(&CFBoolean::true_value().as_CFType()),
            Ok(Json::Bool(true))
        );
        assert_eq!(
            to_json(&CFNumber::from(7i64).as_CFType()),
            Ok(Json::Integer(7))
        );
        assert_eq!(
            to_json(&CFNumber::from(1.5f64).as_CFType()),
            Ok(Json::Float(1.5))
        );
        let list = CFArray::from_CFTypes(&[CFString::new("a"), CFString::new("b")]);
        assert_eq!(
            to_json(&list.as_CFType()),
            Ok(Json::Array(vec![
                Json::String("a".into()),
                Json::String("b".into())
            ]))
        );
        let dictionary = CFDictionary::from_CFType_pairs(&[(
            CFString::new("mode").as_CFType(),
            CFString::new("open").as_CFType(),
        )]);
        assert_eq!(
            to_json(&dictionary.as_CFType()),
            Ok(Json::Object(BTreeMap::from([(
                "mode".into(),
                Json::String("open".into())
            )])))
        );
        assert!(to_json(&CFData::from_buffer(&[1, 2]).as_CFType()).is_err());
    }
}
