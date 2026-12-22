//! The manifest: where Anchor's policy lives, how Group Policy values map
//! onto it, and what the documentation says. Anchor generates it.

use std::fmt;

use indexmap::IndexMap;
use serde::Deserialize;
use serde_json::Value;

/// The manifest format this crate reads (`"rulepin": 2`).
pub const SPEC_VERSION: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestError(pub(crate) String);

impl fmt::Display for ManifestError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "invalid manifest: {}", self.0)
    }
}

impl std::error::Error for ManifestError {}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Manifest {
    pub rulepin: u32,
    pub application: Application,
    pub locations: Locations,
    pub group_policy: GroupPolicy,
    /// Only the documentation needs this; reading a policy does not.
    #[serde(default)]
    pub docs: Option<Docs>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Application {
    pub name: String,
    /// The preference domain a configuration profile targets.
    pub id: String,
    /// The command line tool administrators check a policy with.
    pub command: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Locations {
    pub macos: MacosLocations,
    pub windows: WindowsLocations,
    pub linux: LinuxLocations,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MacosLocations {
    /// Where macOS writes an installed profile's managed preferences.
    pub profile: String,
    pub file: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsLocations {
    /// The policy key, relative to `HKEY_LOCAL_MACHINE`.
    pub key: String,
    pub file: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxLocations {
    pub file: String,
}

/// How the registry values Group Policy writes form a policy document.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupPolicy {
    /// Registry value name to its place in the document.
    pub values: IndexMap<String, MappedValue>,
    /// Subkeys of checkboxes: each value set to 1 is one entry of a list.
    pub lists: IndexMap<String, MappedList>,
    /// Policies whose own DWORD says whether the values under a path count.
    /// Every list is one as well.
    pub groups: IndexMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MappedValue {
    #[serde(rename = "type")]
    pub kind: ValueKind,
    pub path: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ValueKind {
    String,
    /// A string holding JSON.
    Json,
    /// A DWORD of 0 or 1.
    Boolean,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MappedList {
    pub path: Vec<String>,
    /// The spelling of the entries Anchor knows; registry names ignore case.
    pub names: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Docs {
    /// A complete policy document, used in the deployment guides.
    pub example: Value,
    /// What administrators should know about managing settings.
    #[serde(default)]
    pub settings_notes: Vec<String>,
    pub groups: Vec<Group>,
}

/// One page of the reference.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Group {
    /// The page's file name, without `.md`.
    pub id: String,
    pub title: String,
    pub description: String,
    pub entries: Vec<Entry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// A top-level key of the document, such as `organization`.
    Document,
    /// A path under `limits`.
    Limit,
    /// A key of `settings`, which holds a value and whether it is locked.
    Setting,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Entry {
    pub scope: Scope,
    pub key: String,
    pub title: String,
    pub description: String,
    /// What the value must be, in words.
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub values: Vec<Choice>,
    /// Anchor's own default. Absent when there is none.
    #[serde(default)]
    pub default: Option<Value>,
    pub example: Value,
    /// Whether a setting's example is locked. Some cannot be locked alone.
    #[serde(default = "locked")]
    pub example_locked: bool,
    #[serde(default)]
    pub notes: Vec<String>,
    /// The name of the policy in the Group Policy editor.
    #[serde(default)]
    pub group_policy: Option<String>,
    /// The parts of a value that is an object.
    #[serde(default)]
    pub fields: Vec<Field>,
}

fn locked() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Choice {
    pub value: Value,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Field {
    pub key: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub default: Option<Value>,
    pub description: String,
}

impl Manifest {
    pub fn from_json(text: &str) -> Result<Manifest, ManifestError> {
        let manifest: Manifest =
            serde_json::from_str(text).map_err(|error| ManifestError(error.to_string()))?;
        if manifest.rulepin != SPEC_VERSION {
            return Err(ManifestError(format!(
                "\"rulepin\" is {}, but this version reads manifest version {SPEC_VERSION}",
                manifest.rulepin
            )));
        }
        let policy = &manifest.group_policy;
        let paths = policy
            .values
            .values()
            .map(|value| &value.path)
            .chain(policy.lists.values().map(|list| &list.path))
            .chain(policy.groups.values());
        if paths.into_iter().any(Vec::is_empty) {
            return Err(ManifestError("a Group Policy path is empty".into()));
        }
        if let Some(name) = policy
            .lists
            .keys()
            .find(|name| !policy.groups.contains_key(*name))
        {
            return Err(ManifestError(format!(
                "the list \"{name}\" is not one of groupPolicy.groups"
            )));
        }
        Ok(manifest)
    }

    /// The policy key as administrators write it, `HKLM\…`.
    pub fn windows_key(&self) -> String {
        format!("HKLM\\{}", self.locations.windows.key)
    }
}
