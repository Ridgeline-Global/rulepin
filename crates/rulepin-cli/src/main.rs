//! The `rulepin` command: check a manifest or a policy, inspect what this
//! machine applies, and generate the files administrators deploy.

mod generate;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use rulepin::{Input, LoadOptions, Manifest, Policy, Source};

#[derive(Parser)]
#[command(name = "rulepin", version, about, propagate_version = true)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Validate a manifest, and optionally a policy document against it
    Check {
        /// The application's manifest (rulepin.json)
        manifest: PathBuf,
        /// A JSON policy document to validate against the manifest
        #[arg(long, value_name = "FILE")]
        policy: Option<PathBuf>,
    },
    /// Show the policy this machine applies to the application
    Inspect {
        /// The application's manifest (rulepin.json)
        manifest: PathBuf,
        /// Read this JSON policy file instead of the platform's source
        #[arg(long, value_name = "FILE")]
        file: Option<PathBuf>,
        /// Accept a policy file the current user owns. For tests and demos
        #[arg(long)]
        dev_trust_current_user: bool,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Write the files administrators deploy
    ///
    /// Always writes the Group Policy template (windows/<App>.admx and
    /// windows/en-US/<App>.adml) and policy.schema.json. With --policy it also
    /// writes that policy as macos/<domain>.mobileconfig, linux/policy.json
    /// and windows/<App>.reg.
    Generate {
        /// The application's manifest (rulepin.json)
        manifest: PathBuf,
        /// Directory to write into; created if missing
        #[arg(long, value_name = "DIR")]
        out: PathBuf,
        /// The policy to deploy, as a JSON policy document
        #[arg(long, value_name = "FILE")]
        policy: Option<PathBuf>,
    },
}

fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))
}

fn read_manifest(path: &Path) -> Result<Manifest, String> {
    Manifest::from_json(&read(path)?).map_err(|error| format!("{}: {error}", path.display()))
}

fn read_policy(manifest: &Manifest, path: &Path) -> Result<Policy, String> {
    rulepin::evaluate(manifest, &Input::Document { text: read(path)? }).map_err(|error| {
        let message = error
            .message
            .replacen("file policy.json", &path.display().to_string(), 1);
        format!("{message} ({})", error.code.as_str())
    })
}

fn print_policy(manifest: &Manifest, policy: &Policy) {
    let width = manifest
        .policies()
        .map(|(name, _)| name.len())
        .max()
        .unwrap_or(0);
    for (name, _) in manifest.policies() {
        let source = match policy.source(name) {
            Source::Locked => "locked",
            Source::Default => "default",
            Source::Unset => "unset",
        };
        let value = policy
            .get(name)
            .map(|v| serde_json::to_string(v).unwrap())
            .unwrap_or_default();
        println!("  {name:width$}  {source:7}  {value}");
    }
}

fn write(path: &Path, contents: impl AsRef<[u8]>) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("cannot create {}: {error}", parent.display()))?;
    }
    std::fs::write(path, contents)
        .map_err(|error| format!("cannot write {}: {error}", path.display()))?;
    println!("wrote {}", path.display());
    Ok(())
}

fn run(command: Command) -> Result<ExitCode, String> {
    match command {
        Command::Check { manifest, policy } => {
            let manifest = read_manifest(&manifest)?;
            let application = manifest.application();
            println!(
                "manifest ok: {} ({}) by {}",
                application.name, application.id, application.vendor
            );
            println!("  policies: {}", manifest.policies().count());
            println!(
                "  macOS:    forced preferences for {}",
                manifest.macos_domain()
            );
            if let Some(file) = manifest.macos_file() {
                println!("            or the root-owned file {file}");
            }
            println!("  Windows:  HKLM\\{}", manifest.windows_key());
            println!("  Linux:    {}", manifest.linux_file());
            if let Some(path) = policy {
                let policy = read_policy(&manifest, &path)?;
                println!("policy ok: {}", path.display());
                print_policy(&manifest, &policy);
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Inspect {
            manifest,
            file,
            dev_trust_current_user,
            json,
        } => {
            let manifest = read_manifest(&manifest)?;
            let file = file
                .map(|file| {
                    std::path::absolute(&file).map_err(|e| format!("{}: {e}", file.display()))
                })
                .transpose()?;
            let result = rulepin::load_with(
                &manifest,
                &LoadOptions {
                    file,
                    dev_trust_current_user,
                },
            );
            if json {
                let value = match &result {
                    Ok(policy) => serde_json::to_value(policy).unwrap(),
                    Err(error) => serde_json::json!({ "error": error }),
                };
                println!("{}", serde_json::to_string_pretty(&value).unwrap());
                return Ok(if result.is_ok() {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                });
            }
            println!(
                "application: {} ({})",
                manifest.application().name,
                manifest.application().id
            );
            match result {
                Ok(policy) => {
                    match policy.origin() {
                        Some(origin) => println!("status:      managed by {origin}"),
                        None => println!("status:      unmanaged (no policy is set)"),
                    }
                    print_policy(&manifest, &policy);
                    Ok(ExitCode::SUCCESS)
                }
                Err(error) => {
                    println!("status:      error ({})", error.code.as_str());
                    println!("  {}", error.message);
                    println!("  The application must not start as if it were unmanaged.");
                    Ok(ExitCode::FAILURE)
                }
            }
        }
        Command::Generate {
            manifest,
            out,
            policy,
        } => {
            let manifest = read_manifest(&manifest)?;
            let name = &manifest.application().name;
            let windows = out.join("windows");
            write(
                &windows.join(format!("{name}.admx")),
                generate::admx(&manifest),
            )?;
            write(
                &windows.join("en-US").join(format!("{name}.adml")),
                generate::adml(&manifest),
            )?;
            write(
                &out.join("policy.schema.json"),
                generate::policy_schema(&manifest),
            )?;
            let Some(path) = policy else {
                println!(
                    "pass --policy to also write a macOS profile, a Linux policy file and a .reg file"
                );
                return Ok(ExitCode::SUCCESS);
            };
            let policy = read_policy(&manifest, &path)?;
            write(
                &out.join("macos")
                    .join(format!("{}.mobileconfig", manifest.macos_domain())),
                generate::mobileconfig(&manifest, &policy),
            )?;
            write(
                &out.join("linux").join("policy.json"),
                generate::policy_json(&policy),
            )?;
            // Registry files are UTF-16 with a byte order mark.
            let reg: Vec<u8> = std::iter::once(0xfeff)
                .chain(generate::reg(&manifest, &policy)?.encode_utf16())
                .flat_map(u16::to_le_bytes)
                .collect();
            write(&windows.join(format!("{name}.reg")), reg)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn main() -> ExitCode {
    run(Cli::parse().command).unwrap_or_else(|message| {
        eprintln!("error: {message}");
        ExitCode::FAILURE
    })
}
