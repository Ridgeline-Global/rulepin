//! The `rulepin` command: generate the policy documentation, and show what a
//! machine holds.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use rulepin::{Manifest, Platform, Source, ThisMachine};

#[derive(Parser)]
#[command(name = "rulepin", version, about, propagate_version = true)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Write the administrator documentation as Markdown
    Docs {
        /// The manifest Anchor generates (rulepin.json)
        manifest: PathBuf,
        /// Directory to write into; created if missing
        #[arg(long, value_name = "DIR")]
        out: PathBuf,
        /// Write nothing; fail when the directory's Markdown is not up to date
        #[arg(long)]
        check: bool,
    },
    /// Print the policy this machine holds, before Anchor validates it
    Read {
        /// The manifest Anchor generates (rulepin.json)
        manifest: PathBuf,
    },
}

fn read_manifest(path: &Path) -> Result<Manifest, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    Manifest::from_json(&text).map_err(|error| format!("{}: {error}", path.display()))
}

/// Markdown files in `directory` that the documentation no longer has.
fn left_over(directory: &Path, files: &std::collections::BTreeMap<String, String>) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Vec::new();
    };
    entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "md"))
        .filter(|path| {
            path.file_name()
                .is_none_or(|name| !files.contains_key(&*name.to_string_lossy()))
        })
        .collect()
}

fn docs(manifest: &Path, out: &Path, check: bool) -> Result<ExitCode, String> {
    let files = rulepin::docs::generate(&read_manifest(manifest)?).map_err(|e| e.to_string())?;
    let stale = left_over(out, &files);
    if check {
        let mut current = true;
        for (name, contents) in &files {
            let path = out.join(name);
            if std::fs::read_to_string(&path).ok().as_ref() != Some(contents) {
                eprintln!("out of date: {}", path.display());
                current = false;
            }
        }
        for path in &stale {
            eprintln!("no longer generated: {}", path.display());
            current = false;
        }
        return Ok(if current {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }
    std::fs::create_dir_all(out)
        .map_err(|error| format!("cannot create {}: {error}", out.display()))?;
    for (name, contents) in &files {
        let path = out.join(name);
        std::fs::write(&path, contents)
            .map_err(|error| format!("cannot write {}: {error}", path.display()))?;
        println!("wrote {}", path.display());
    }
    for path in &stale {
        println!("no longer generated, delete it: {}", path.display());
    }
    Ok(ExitCode::SUCCESS)
}

fn read(manifest: &Path) -> Result<ExitCode, String> {
    let manifest = read_manifest(manifest)?;
    let reading = rulepin::read(&manifest, Platform::current(), &ThisMachine);
    println!(
        "{}",
        serde_json::to_string_pretty(&reading).map_err(|error| error.to_string())?
    );
    let failed = reading.conflict.is_some()
        || reading
            .sources
            .iter()
            .any(|source| matches!(source, Source::Failure(_)));
    Ok(if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Command::Docs {
            manifest,
            out,
            check,
        } => docs(&manifest, &out, check),
        Command::Read { manifest } => read(&manifest),
    };
    result.unwrap_or_else(|message| {
        eprintln!("error: {message}");
        ExitCode::FAILURE
    })
}
