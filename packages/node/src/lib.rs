//! The native half of the `rulepin` npm package. Everything crosses the
//! boundary as JSON text; `lib/index.ts` gives it types.

use napi_derive::napi;
use rulepin::{Input, LoadOptions, Manifest, Policy, PolicyError};
use serde_json::json;

fn answer(manifest: &str, run: impl FnOnce(&Manifest) -> Result<Policy, PolicyError>) -> String {
    match Manifest::from_json(manifest) {
        Err(error) => json!({ "manifestError": error.to_string() }),
        Ok(manifest) => match run(&manifest) {
            Ok(policy) => json!({ "policy": policy }),
            Err(error) => json!({ "error": error }),
        },
    }
    .to_string()
}

/// Reads this machine's policy for the application the manifest describes.
#[napi]
pub fn load(
    manifest: String,
    file: Option<String>,
    dev_trust_current_user: Option<bool>,
) -> String {
    let options = LoadOptions {
        file: file.map(Into::into),
        dev_trust_current_user: dev_trust_current_user.unwrap_or(false),
    };
    answer(&manifest, |manifest| rulepin::load_with(manifest, &options))
}

/// Applies the manifest to a source's contents, given as a conformance input.
#[napi]
pub fn evaluate(manifest: String, input: String) -> String {
    match serde_json::from_str::<Input>(&input) {
        Ok(input) => answer(&manifest, |manifest| rulepin::evaluate(manifest, &input)),
        Err(error) => json!({ "inputError": error.to_string() }).to_string(),
    }
}
