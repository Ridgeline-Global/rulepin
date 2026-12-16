//! The JSON policy document: the format of the Linux policy file.

use crate::json::Json;
use crate::manifest::SPEC_VERSION;
use crate::policy::{ErrorCode, PolicyError, RawPolicy};

fn invalid(message: impl Into<String>) -> PolicyError {
    PolicyError::new(ErrorCode::Invalid, message)
}

/// Parses the bytes of a policy document.
pub(crate) fn from_bytes(bytes: &[u8]) -> Result<RawPolicy, PolicyError> {
    let text = std::str::from_utf8(bytes).map_err(|_| invalid("not UTF-8 text"))?;
    from_text(text)
}

pub(crate) fn from_text(text: &str) -> Result<RawPolicy, PolicyError> {
    let json = Json::parse(text).map_err(|error| invalid(format!("not valid JSON: {error}")))?;
    from_json(json)
}

pub(crate) fn from_json(json: Json) -> Result<RawPolicy, PolicyError> {
    let Json::Object(mut document) = json else {
        return Err(invalid(format!(
            "expected an object, got {}",
            json.type_name()
        )));
    };
    document.remove("$schema");
    match document.remove("rulepin") {
        Some(Json::Integer(version)) if version == i64::from(SPEC_VERSION) => {}
        Some(Json::Integer(version)) => {
            return Err(invalid(format!(
                "\"rulepin\" is {version}, but this application reads policy version {SPEC_VERSION}"
            )));
        }
        _ => return Err(invalid(format!("\"rulepin\": {SPEC_VERSION} is required"))),
    }
    let mut section = |name: &str| match document.remove(name) {
        None => Ok(Default::default()),
        Some(Json::Object(values)) => Ok(values),
        Some(other) => Err(invalid(format!(
            "\"{name}\": expected an object, got {}",
            other.type_name()
        ))),
    };
    let raw = RawPolicy {
        locked: section("locked")?,
        defaults: section("defaults")?,
    };
    if let Some(key) = document.keys().next() {
        return Err(invalid(format!("unknown key \"{key}\"")));
    }
    Ok(raw)
}
