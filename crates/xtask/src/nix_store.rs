//! The nix store paths the nix image carries: the programs the dev shell
//! names for a target, fetched from the binary cache, and every path they
//! reference at run time.

use std::env;
use std::path::PathBuf;
use std::process::Command;

use crate::platform::Target;
use crate::utils::run_command;

pub(crate) struct Store {
    /// The programs, whose `bin` directories the image links into its
    /// profile.
    pub(crate) programs: Vec<PathBuf>,
    /// Every store path the programs need, themselves included, sorted.
    pub(crate) closure: Vec<PathBuf>,
}

/// Fetches the programs of `target` and their closure into the local store.
pub(crate) fn fetch(target: Target) -> Result<Store, String> {
    let name = target.nix_programs_env();
    let programs: Vec<String> = env::var(name)
        .map_err(|_| format!("missing ${name}; enter the Nix dev shell"))?
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    if programs.is_empty() {
        return Err(format!("${name} names no store paths"));
    }
    realize(
        &programs,
        &format!("the nix image programs for {}", target.as_str()),
    )?;
    let output = Command::new("nix")
        .args(["path-info", "--recursive"])
        .args(&programs)
        .output()
        .map_err(|err| format!("failed to start nix path-info: {err}"))?;
    if !output.status.success() {
        return Err(format!(
            "nix path-info failed with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let mut closure: Vec<PathBuf> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(PathBuf::from)
        .collect();
    closure.sort();
    Ok(Store {
        programs: programs.into_iter().map(PathBuf::from).collect(),
        closure,
    })
}

/// Fetches `paths` into the local store, naming them `what` in an error.
/// Nothing is built: `--max-jobs 0` makes a path missing from the binary
/// cache an error.
pub(crate) fn realize(paths: &[String], what: &str) -> Result<(), String> {
    run_command(
        Command::new("nix")
            .args(["build", "--max-jobs", "0", "--no-link"])
            .args(paths),
        &format!("fetch {what}"),
    )
}
