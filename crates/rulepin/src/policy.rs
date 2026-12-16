//! The result of a load: typed values, each either locked or a default.

use std::collections::BTreeMap;
use std::fmt;

use serde::Serialize;

use crate::json::Json;
use crate::manifest::{Manifest, PolicyKind};

/// A policy value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Value {
    Boolean(bool),
    Integer(u32),
    String(String),
    List(Vec<String>),
}

impl Value {
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Boolean(value) => Some(*value),
            _ => None,
        }
    }
    pub fn as_integer(&self) -> Option<u32> {
        match self {
            Value::Integer(value) => Some(*value),
            _ => None,
        }
    }
    /// The value of a string or enum policy.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(value) => Some(value),
            _ => None,
        }
    }
    pub fn as_list(&self) -> Option<&[String]> {
        match self {
            Value::List(value) => Some(value),
            _ => None,
        }
    }
}

/// How the organization set a policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    /// The organization requires this value. The user cannot change it.
    Locked,
    /// The organization suggests this value. A user's own choice wins.
    Default,
    /// The organization said nothing about this policy.
    Unset,
}

/// Where a policy was read from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Origin {
    MacosManagedPreferences {
        domain: String,
    },
    /// A key under `HKEY_LOCAL_MACHINE`.
    WindowsRegistry {
        key: String,
    },
    File {
        path: String,
    },
}

impl fmt::Display for Origin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Origin::MacosManagedPreferences { domain } => {
                write!(formatter, "managed preferences domain {domain}")
            }
            Origin::WindowsRegistry { key } => write!(formatter, "registry key HKLM\\{key}"),
            Origin::File { path } => write!(formatter, "file {path}"),
        }
    }
}

/// Why a load failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ErrorCode {
    /// This platform or source cannot be read.
    Unsupported,
    /// The source exists but reading it failed.
    Unreadable,
    /// The source exists but someone other than an administrator could have written it.
    Untrusted,
    /// The source was read but its contents were rejected.
    Invalid,
    /// Two sources hold a policy, or one policy is both locked and a default.
    Conflict,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorCode::Unsupported => "unsupported",
            ErrorCode::Unreadable => "unreadable",
            ErrorCode::Untrusted => "untrusted",
            ErrorCode::Invalid => "invalid",
            ErrorCode::Conflict => "conflict",
        }
    }
}

/// The application cannot tell whether it is managed. It must not carry on as
/// if it were unmanaged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyError {
    pub code: ErrorCode,
    /// A complete sentence for an administrator. It names the source.
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
}

impl PolicyError {
    pub(crate) fn new(code: ErrorCode, message: impl Into<String>) -> PolicyError {
        PolicyError {
            code,
            message: message.into(),
            origin: None,
        }
    }

    /// Records where the error arose, once, and names the place in the message.
    pub(crate) fn at(mut self, origin: &Origin) -> PolicyError {
        if self.origin.is_none() {
            self.message = format!("{origin}: {}", self.message);
            self.origin = Some(origin.clone());
        }
        self
    }
}

impl fmt::Display for PolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for PolicyError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Setting {
    value: Value,
    source: Source,
}

/// The organization's policy for this application, read once.
///
/// An unmanaged machine yields a `Policy` in which every policy is
/// [`Source::Unset`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Policy {
    managed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    origin: Option<Origin>,
    policies: BTreeMap<String, Setting>,
}

impl Policy {
    pub(crate) fn unmanaged() -> Policy {
        Policy {
            managed: false,
            origin: None,
            policies: BTreeMap::new(),
        }
    }

    /// Whether the organization set at least one policy.
    pub fn is_managed(&self) -> bool {
        self.managed
    }

    /// Where the policy was read from, when the machine is managed.
    pub fn origin(&self) -> Option<&Origin> {
        self.origin.as_ref()
    }

    /// The organization's value for a policy, whether locked or a default.
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.policies.get(name).map(|setting| &setting.value)
    }

    /// Whether the organization requires its value for this policy.
    pub fn is_locked(&self, name: &str) -> bool {
        self.source(name) == Source::Locked
    }

    pub fn source(&self, name: &str) -> Source {
        self.policies
            .get(name)
            .map_or(Source::Unset, |setting| setting.source)
    }

    /// Every policy the organization set, ordered by name.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Value, Source)> {
        self.policies
            .iter()
            .map(|(name, setting)| (name.as_str(), &setting.value, setting.source))
    }
}

/// What one source holds, before it is checked against the manifest. Policy
/// names are already spelled as the manifest spells them, or are unknown.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct RawPolicy {
    pub locked: BTreeMap<String, Json>,
    pub defaults: BTreeMap<String, Json>,
}

impl RawPolicy {
    pub fn is_empty(&self) -> bool {
        self.locked.is_empty() && self.defaults.is_empty()
    }
}

fn invalid(message: String) -> PolicyError {
    PolicyError::new(ErrorCode::Invalid, message)
}

fn coerce(name: &str, kind: &PolicyKind, json: &Json) -> Result<Value, PolicyError> {
    let wrong = |expected: &str| {
        invalid(format!(
            "policy \"{name}\": expected {expected}, got {}",
            json.type_name()
        ))
    };
    match kind {
        PolicyKind::Boolean => match json {
            Json::Bool(value) => Ok(Value::Boolean(*value)),
            _ => Err(wrong("true or false")),
        },
        PolicyKind::String => match json {
            Json::String(value) => Ok(Value::String(value.clone())),
            _ => Err(wrong("a string")),
        },
        PolicyKind::Enum { values } => match json {
            Json::String(value) if values.contains(value) => Ok(Value::String(value.clone())),
            Json::String(value) => Err(invalid(format!(
                "policy \"{name}\": \"{value}\" is not one of {}",
                values
                    .iter()
                    .map(|v| format!("\"{v}\""))
                    .collect::<Vec<_>>()
                    .join(", ")
            ))),
            _ => Err(wrong("a string")),
        },
        PolicyKind::Integer { minimum, maximum } => match json {
            Json::Integer(value) => u32::try_from(*value)
                .ok()
                .filter(|value| minimum <= value && value <= maximum)
                .map(Value::Integer)
                .ok_or_else(|| {
                    invalid(format!(
                        "policy \"{name}\": {value} is not between {minimum} and {maximum}"
                    ))
                }),
            Json::Float(_) => Err(invalid(format!(
                "policy \"{name}\": expected a whole number"
            ))),
            _ => Err(wrong("a whole number")),
        },
        PolicyKind::List => match json {
            Json::Array(items) => items
                .iter()
                .map(|item| match item {
                    Json::String(value) => Ok(value.clone()),
                    other => Err(invalid(format!(
                        "policy \"{name}\": expected a list of strings, found {}",
                        other.type_name()
                    ))),
                })
                .collect::<Result<_, _>>()
                .map(Value::List),
            _ => Err(wrong("a list of strings")),
        },
    }
}

/// Checks what a source holds against the manifest. One unknown name or one
/// bad value rejects the whole policy.
pub(crate) fn resolve(
    manifest: &Manifest,
    raw: &RawPolicy,
    origin: &Origin,
) -> Result<Policy, PolicyError> {
    let mut policies = BTreeMap::new();
    for (values, source) in [
        (&raw.locked, Source::Locked),
        (&raw.defaults, Source::Default),
    ] {
        for (name, json) in values {
            let Some(definition) = manifest.policy(name) else {
                return Err(invalid(format!("unknown policy \"{name}\"")).at(origin));
            };
            let value = coerce(name, &definition.kind, json).map_err(|error| error.at(origin))?;
            if policies
                .insert(name.clone(), Setting { value, source })
                .is_some()
            {
                return Err(PolicyError::new(
                    ErrorCode::Conflict,
                    format!("policy \"{name}\" is set both as locked and as a default"),
                )
                .at(origin));
            }
        }
    }
    if policies.is_empty() {
        return Ok(Policy::unmanaged());
    }
    Ok(Policy {
        managed: true,
        origin: Some(origin.clone()),
        policies,
    })
}
