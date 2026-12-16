//! Rulepin reads the policy an organization set for a desktop application.
//!
//! The application ships a [`Manifest`] that names it and declares its
//! policies. [`load`] reads the place administrators already use on each
//! platform, once:
//!
//! | Platform | Source |
//! |---|---|
//! | macOS | Preferences a configuration profile forces for the application's domain |
//! | Windows | `HKLM\SOFTWARE\Policies\<Vendor>\<App>` |
//! | Linux | A root-owned JSON file, `/etc/<application id>/policy.json` by default |
//!
//! Each policy the organization set is either locked or a default. A source
//! that exists but is unreadable, untrusted, invalid or in conflict is an
//! error, never an unmanaged machine.
//!
//! ```
//! let manifest = rulepin::Manifest::from_json(r#"{
//!   "rulepin": 1,
//!   "application": { "id": "com.example.app", "name": "App", "vendor": "Example" },
//!   "policies": { "telemetry": { "type": "boolean" } }
//! }"#)?;
//!
//! match rulepin::load(&manifest) {
//!     Ok(policy) => {
//!         let user_choice = true;
//!         let telemetry = match (policy.get("telemetry"), policy.source("telemetry")) {
//!             (Some(value), rulepin::Source::Locked) => value.as_bool().unwrap(),
//!             _ => user_choice,
//!         };
//!         # let _ = telemetry;
//!     }
//!     // Fail closed: stop, or run with the most restrictive settings.
//!     Err(error) => eprintln!("managed policy could not be read: {error}"),
//! }
//! # Ok::<(), rulepin::ManifestError>(())
//! ```

mod json;
mod manifest;
mod policy;
mod sources;

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::Deserialize;

pub use json::Json;
pub use manifest::{
    Application, DEFAULTS_KEY, Manifest, ManifestError, PolicyDefinition, PolicyKind, SPEC_VERSION,
};
pub use policy::{ErrorCode, Origin, Policy, PolicyError, Source, Value};
pub use sources::registry::{RegistryKey, RegistryValue};

use policy::RawPolicy;

/// Changes where [`load_with`] reads from. The defaults read the platform's
/// real source.
#[derive(Debug, Clone, Default)]
pub struct LoadOptions {
    /// Read this JSON policy file instead of the platform's source.
    pub file: Option<PathBuf>,
    /// Also accept policy files owned by the current user, and on Windows
    /// accept a policy file at all. For tests and demos only: with this set, a
    /// user can write their own policy.
    pub dev_trust_current_user: bool,
}

/// Reads this machine's policy for the application.
pub fn load(manifest: &Manifest) -> Result<Policy, PolicyError> {
    load_with(manifest, &LoadOptions::default())
}

/// Reads the policy with non-default options.
pub fn load_with(manifest: &Manifest, options: &LoadOptions) -> Result<Policy, PolicyError> {
    let mut readers: Vec<Reader> = Vec::new();
    if let Some(file) = &options.file {
        let path = file.clone();
        let trust = options.dev_trust_current_user;
        readers.push((
            file_origin(file),
            Box::new(move |_| read_file(&path, trust)),
        ));
    } else {
        platform_readers(manifest, options, &mut readers)?;
    }

    // Every source is read even after one yields a policy, so a broken or
    // conflicting second source is an error rather than something the first hides.
    let mut found = Vec::new();
    let mut first_error = None;
    for (origin, read) in readers {
        match read(manifest) {
            Ok(Some(raw)) if !raw.is_empty() => found.push((origin, raw)),
            Ok(_) => {}
            Err(error) => {
                first_error.get_or_insert(error.at(&origin));
            }
        }
    }
    if let Some(error) = first_error {
        return Err(error);
    }
    if found.len() > 1 {
        let places: Vec<String> = found.iter().map(|(origin, _)| origin.to_string()).collect();
        return Err(PolicyError::new(
            ErrorCode::Conflict,
            format!(
                "{} policy is set in more than one place: {}",
                manifest.application().name,
                places.join(" and ")
            ),
        ));
    }
    match found.pop() {
        Some((origin, raw)) => policy::resolve(manifest, &raw, &origin),
        None => Ok(Policy::unmanaged()),
    }
}

type Reader = (
    Origin,
    Box<dyn FnOnce(&Manifest) -> Result<Option<RawPolicy>, PolicyError>>,
);

fn file_origin(path: &std::path::Path) -> Origin {
    Origin::File {
        path: path.to_string_lossy().into_owned(),
    }
}

fn read_file(path: &std::path::Path, trust: bool) -> Result<Option<RawPolicy>, PolicyError> {
    sources::file::read_trusted(path, trust)?
        .map(|bytes| sources::document::from_bytes(&bytes))
        .transpose()
}

#[cfg(target_os = "macos")]
fn platform_readers(
    manifest: &Manifest,
    options: &LoadOptions,
    readers: &mut Vec<Reader>,
) -> Result<(), PolicyError> {
    readers.push((
        Origin::MacosManagedPreferences {
            domain: manifest.macos_domain().to_owned(),
        },
        Box::new(|manifest| {
            sources::preferences::read_forced(manifest)
                .and_then(sources::preferences::from_forced)
                .map(Some)
        }),
    ));
    if let Some(file) = manifest.macos_file() {
        let path = PathBuf::from(file);
        let trust = options.dev_trust_current_user;
        readers.push((
            file_origin(&path),
            Box::new(move |_| read_file(&path, trust)),
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn platform_readers(
    manifest: &Manifest,
    _options: &LoadOptions,
    readers: &mut Vec<Reader>,
) -> Result<(), PolicyError> {
    readers.push((
        Origin::WindowsRegistry {
            key: manifest.windows_key().to_owned(),
        },
        Box::new(|manifest| {
            sources::registry::read_key(manifest.windows_key())?
                .map(|key| sources::registry::from_key(manifest, &key))
                .transpose()
        }),
    ));
    Ok(())
}

#[cfg(target_os = "linux")]
fn platform_readers(
    manifest: &Manifest,
    options: &LoadOptions,
    readers: &mut Vec<Reader>,
) -> Result<(), PolicyError> {
    let path = PathBuf::from(manifest.linux_file());
    let trust = options.dev_trust_current_user;
    readers.push((
        file_origin(&path),
        Box::new(move |_| read_file(&path, trust)),
    ));
    Ok(())
}

#[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
fn platform_readers(
    manifest: &Manifest,
    _options: &LoadOptions,
    _readers: &mut Vec<Reader>,
) -> Result<(), PolicyError> {
    Err(PolicyError::new(
        ErrorCode::Unsupported,
        format!(
            "{} policy is not supported on this platform",
            manifest.application().name
        ),
    ))
}

/// What a policy source holds, given as data instead of read from the machine.
///
/// This is the input format of the conformance fixtures in `spec/v1`.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Input {
    /// The text of a JSON policy document, as a Linux policy file holds it.
    Document { text: String },
    /// The Windows policy key, or `null` when the key does not exist.
    Registry { key: Option<RegistryKey> },
    /// The keys macOS forces for the application's domain.
    Preferences { forced: BTreeMap<String, Json> },
}

/// Applies the manifest to a source's contents without touching the machine.
///
/// Use it to check a policy before deploying it, and to run the conformance
/// fixtures.
pub fn evaluate(manifest: &Manifest, input: &Input) -> Result<Policy, PolicyError> {
    let (origin, raw) = match input {
        Input::Document { text } => (
            Origin::File {
                path: "policy.json".into(),
            },
            sources::document::from_text(text),
        ),
        Input::Registry { key } => (
            Origin::WindowsRegistry {
                key: manifest.windows_key().to_owned(),
            },
            key.as_ref().map_or(Ok(RawPolicy::default()), |key| {
                sources::registry::from_key(manifest, key)
            }),
        ),
        Input::Preferences { forced } => (
            Origin::MacosManagedPreferences {
                domain: manifest.macos_domain().to_owned(),
            },
            sources::preferences::from_forced(forced.clone()),
        ),
    };
    let raw = raw.map_err(|error| error.at(&origin))?;
    policy::resolve(manifest, &raw, &origin)
}
