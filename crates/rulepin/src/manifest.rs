//! The manifest: which application this is and which policies it accepts.

use std::collections::BTreeMap;
use std::fmt;

use serde::Deserialize;

/// The manifest format this crate reads (`"rulepin": 1`).
pub const SPEC_VERSION: u32 = 1;

/// The name of the container that holds administrator defaults in the macOS
/// and Windows stores. No policy may use it.
pub const DEFAULTS_KEY: &str = "Defaults";

/// A manifest that could not be accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestError(pub(crate) String);

impl fmt::Display for ManifestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "invalid manifest: {}", self.0)
    }
}

impl std::error::Error for ManifestError {}

/// What a policy's value must be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyKind {
    Boolean,
    String,
    /// A whole number from `minimum` to `maximum`, both inclusive.
    Integer {
        minimum: u32,
        maximum: u32,
    },
    /// One of the listed strings.
    Enum {
        values: Vec<String>,
    },
    /// A list of strings.
    List,
}

impl PolicyKind {
    /// The manifest's name for this type.
    pub fn name(&self) -> &'static str {
        match self {
            PolicyKind::Boolean => "boolean",
            PolicyKind::String => "string",
            PolicyKind::Integer { .. } => "integer",
            PolicyKind::Enum { .. } => "enum",
            PolicyKind::List => "list",
        }
    }
}

/// One policy an administrator may set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDefinition {
    pub kind: PolicyKind,
    /// Shown to administrators. Falls back to the policy's name.
    pub title: Option<String>,
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Application {
    /// Reverse-DNS identifier, such as `com.example.app`. On macOS this is the
    /// bundle identifier.
    pub id: String,
    pub name: String,
    pub vendor: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    application: Application,
    policies: BTreeMap<String, PolicyDefinition>,
    macos_domain: String,
    macos_file: Option<String>,
    windows_key: String,
    linux_file: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManifest {
    #[serde(rename = "$schema")]
    _schema: Option<String>,
    rulepin: u32,
    application: Application,
    policies: BTreeMap<String, RawPolicy>,
    #[serde(default)]
    platforms: RawPlatforms,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicy {
    #[serde(rename = "type")]
    kind: String,
    title: Option<String>,
    description: Option<String>,
    values: Option<Vec<String>>,
    minimum: Option<u32>,
    maximum: Option<u32>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPlatforms {
    #[serde(default)]
    macos: RawMacos,
    #[serde(default)]
    windows: RawWindows,
    #[serde(default)]
    linux: RawLinux,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMacos {
    domain: Option<String>,
    file: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWindows {
    key: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLinux {
    file: Option<String>,
}

fn fail<T>(message: impl Into<String>) -> Result<T, ManifestError> {
    Err(ManifestError(message.into()))
}

fn check_identifier(what: &str, id: &str) -> Result<(), ManifestError> {
    let segments: Vec<&str> = id.split('.').collect();
    let segment_ok = |segment: &&str| {
        segment.starts_with(|c: char| c.is_ascii_alphanumeric())
            && segment
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    if id.len() > 255 || segments.len() < 2 || !segments.iter().all(segment_ok) {
        return fail(format!(
            "{what} must be a reverse-DNS identifier such as com.example.app, got \"{id}\""
        ));
    }
    Ok(())
}

/// Names become a registry key segment and file names, so they exclude the
/// characters Windows forbids there.
fn check_display_name(what: &str, name: &str) -> Result<(), ManifestError> {
    let forbidden = |c: char| c.is_control() || r#"\/:*?"<>|"#.contains(c);
    if name.is_empty()
        || name.chars().count() > 64
        || name.trim() != name
        || name.ends_with('.')
        || name.contains(forbidden)
    {
        return fail(format!(
            "{what} must be 1 to 64 characters with no surrounding spaces, no trailing dot and none of \\ / : * ? \" < > |"
        ));
    }
    Ok(())
}

fn check_absolute_path(what: &str, path: &str) -> Result<(), ManifestError> {
    if !path.starts_with('/') || path.ends_with('/') || path.contains('\0') {
        return fail(format!(
            "{what} must be an absolute path to a file, got \"{path}\""
        ));
    }
    Ok(())
}

fn check_windows_key(key: &str) -> Result<(), ManifestError> {
    let lower = key.to_ascii_lowercase();
    let segments: Vec<&str> = key.split('\\').collect();
    if !lower.starts_with("software\\policies\\")
        || segments.len() < 4
        || segments
            .iter()
            .any(|segment| segment.is_empty() || segment.trim() != *segment)
    {
        return fail(format!(
            "platforms.windows.key must look like SOFTWARE\\Policies\\Vendor\\App, got \"{key}\""
        ));
    }
    if lower.starts_with("software\\policies\\microsoft\\") {
        return fail("platforms.windows.key must not be under SOFTWARE\\Policies\\Microsoft");
    }
    Ok(())
}

fn build_policy(name: &str, raw: RawPolicy) -> Result<PolicyDefinition, ManifestError> {
    let at = format!("policies.{name}");
    let mut chars = name.chars();
    let name_ok = chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric())
        && name.len() <= 64;
    if !name_ok {
        return fail(format!(
            "{at}: a policy name is 1 to 64 ASCII letters and digits, starting with a letter"
        ));
    }
    // macOS adds its own Payload… keys to a managed domain.
    let lower = name.to_ascii_lowercase();
    if lower == DEFAULTS_KEY.to_ascii_lowercase() || lower.starts_with("payload") {
        return fail(format!(
            "{at}: \"{DEFAULTS_KEY}\" and names starting with \"Payload\" are reserved"
        ));
    }
    if raw.kind != "enum" && raw.values.is_some() {
        return fail(format!("{at}: only an enum policy has values"));
    }
    if raw.kind != "integer" && (raw.minimum.is_some() || raw.maximum.is_some()) {
        return fail(format!(
            "{at}: only an integer policy has minimum and maximum"
        ));
    }
    let kind = match raw.kind.as_str() {
        "boolean" => PolicyKind::Boolean,
        "string" => PolicyKind::String,
        "list" => PolicyKind::List,
        "integer" => {
            let minimum = raw.minimum.unwrap_or(0);
            let maximum = raw.maximum.unwrap_or(u32::MAX);
            if minimum > maximum {
                return fail(format!("{at}: minimum is greater than maximum"));
            }
            PolicyKind::Integer { minimum, maximum }
        }
        "enum" => {
            let values = raw.values.unwrap_or_default();
            if values.is_empty() {
                return fail(format!("{at}: an enum policy needs at least one value"));
            }
            for (index, value) in values.iter().enumerate() {
                if value.is_empty() || value.len() > 255 || value.contains(char::is_control) {
                    return fail(format!(
                        "{at}.values[{index}]: must be 1 to 255 printable characters"
                    ));
                }
                if values[..index].contains(value) {
                    return fail(format!("{at}.values: \"{value}\" is listed twice"));
                }
            }
            PolicyKind::Enum { values }
        }
        other => {
            return fail(format!(
                "{at}.type: expected boolean, string, integer, enum or list, got \"{other}\""
            ));
        }
    };
    if raw
        .title
        .as_deref()
        .is_some_and(|title| title.trim().is_empty())
    {
        return fail(format!("{at}.title: must not be empty"));
    }
    Ok(PolicyDefinition {
        kind,
        title: raw.title,
        description: raw.description,
    })
}

impl Manifest {
    /// Parses and validates a manifest.
    pub fn from_json(text: &str) -> Result<Manifest, ManifestError> {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let raw: RawManifest =
            serde_json::from_str(text).map_err(|error| ManifestError(error.to_string()))?;

        if raw.rulepin != SPEC_VERSION {
            return fail(format!(
                "\"rulepin\" is {}, but this version reads manifest version {SPEC_VERSION}",
                raw.rulepin
            ));
        }
        check_identifier("application.id", &raw.application.id)?;
        check_display_name("application.name", &raw.application.name)?;
        check_display_name("application.vendor", &raw.application.vendor)?;

        if raw.policies.is_empty() {
            return fail("policies: declare at least one policy");
        }
        let mut policies: BTreeMap<String, PolicyDefinition> = BTreeMap::new();
        for (name, policy) in raw.policies {
            // Registry value names are case-insensitive.
            if let Some(twin) = policies
                .keys()
                .find(|other| other.eq_ignore_ascii_case(&name))
            {
                return fail(format!(
                    "policies: \"{twin}\" and \"{name}\" differ only by case"
                ));
            }
            let definition = build_policy(&name, policy)?;
            policies.insert(name, definition);
        }

        let macos_domain = raw
            .platforms
            .macos
            .domain
            .unwrap_or_else(|| raw.application.id.clone());
        check_identifier("platforms.macos.domain", &macos_domain)?;
        if let Some(file) = &raw.platforms.macos.file {
            check_absolute_path("platforms.macos.file", file)?;
        }
        let windows_key = raw.platforms.windows.key.unwrap_or_else(|| {
            format!(
                "SOFTWARE\\Policies\\{}\\{}",
                raw.application.vendor, raw.application.name
            )
        });
        check_windows_key(&windows_key)?;
        let linux_file = raw
            .platforms
            .linux
            .file
            .unwrap_or_else(|| format!("/etc/{}/policy.json", raw.application.id));
        check_absolute_path("platforms.linux.file", &linux_file)?;

        Ok(Manifest {
            application: raw.application,
            policies,
            macos_domain,
            macos_file: raw.platforms.macos.file,
            windows_key,
            linux_file,
        })
    }

    pub fn application(&self) -> &Application {
        &self.application
    }

    /// Every declared policy, ordered by name.
    pub fn policies(&self) -> impl Iterator<Item = (&str, &PolicyDefinition)> {
        self.policies
            .iter()
            .map(|(name, definition)| (name.as_str(), definition))
    }

    pub fn policy(&self, name: &str) -> Option<&PolicyDefinition> {
        self.policies.get(name)
    }

    /// Finds a policy by a name whose case may differ, as registry names do.
    pub(crate) fn policy_ignoring_case(&self, name: &str) -> Option<(&str, &PolicyDefinition)> {
        self.policies()
            .find(|(declared, _)| declared.eq_ignore_ascii_case(name))
    }

    /// The preference domain a macOS configuration profile targets.
    pub fn macos_domain(&self) -> &str {
        &self.macos_domain
    }

    /// An optional root-owned policy file for Macs without device management.
    pub fn macos_file(&self) -> Option<&str> {
        self.macos_file.as_deref()
    }

    /// The key under `HKEY_LOCAL_MACHINE` that holds locked policies.
    pub fn windows_key(&self) -> &str {
        &self.windows_key
    }

    /// The root-owned policy file on Linux.
    pub fn linux_file(&self) -> &str {
        &self.linux_file
    }
}
