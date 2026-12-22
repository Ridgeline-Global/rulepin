//! Rulepin finds and reads the policy an administrator deployed for Anchor,
//! and generates the documentation administrators deploy it from.
//!
//! [`read`] answers what the machine holds. It does not judge the policy:
//! Anchor decodes the document against its own schema and enforces it.

pub mod docs;
mod machine;
mod manifest;
mod read;

pub use machine::{Machine, RegistryFailure, RegistryKey, RegistryValue, Snapshot, ThisMachine};
pub use manifest::{
    Application, Choice, Docs, Entry, Field, Group, GroupPolicy, Locations, Manifest,
    ManifestError, Scope, ValueKind,
};
pub use read::{Failure, Platform, Reading, Source, read};
