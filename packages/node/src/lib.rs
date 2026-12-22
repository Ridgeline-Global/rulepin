//! The native half of the `rulepin` npm package. Everything crosses the
//! boundary as JSON text; `lib/index.ts` gives it types.

use napi_derive::napi;
use rulepin::{Machine, Manifest, Platform, Snapshot, ThisMachine};
use serde_json::json;

fn answer(manifest: &str, run: impl FnOnce(&Manifest) -> serde_json::Value) -> String {
    match Manifest::from_json(manifest) {
        Err(error) => json!({ "manifestError": error.to_string() }),
        Ok(manifest) => run(&manifest),
    }
    .to_string()
}

fn read_from(manifest: &str, platform: Platform, machine: &dyn Machine) -> String {
    answer(
        manifest,
        |manifest| json!({ "reading": rulepin::read(manifest, platform, machine) }),
    )
}

/// Reads the policy this machine holds.
#[napi]
pub fn read(manifest: String) -> String {
    read_from(&manifest, Platform::current(), &ThisMachine)
}

/// Reads the policy a machine given as data holds, on any platform.
#[napi]
pub fn evaluate(manifest: String, platform: String, snapshot: String) -> String {
    match serde_json::from_str::<Snapshot>(&snapshot) {
        Ok(snapshot) => read_from(&manifest, Platform::from_node(&platform), &snapshot),
        Err(error) => json!({ "snapshotError": error.to_string() }).to_string(),
    }
}

/// The documentation's files by name.
#[napi]
pub fn docs(manifest: String) -> String {
    answer(&manifest, |manifest| {
        match rulepin::docs::generate(manifest) {
            Ok(files) => json!({ "files": files }),
            Err(error) => json!({ "manifestError": error.to_string() }),
        }
    })
}
