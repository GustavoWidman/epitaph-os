//! The nix store paths the test images carry: the programs the dev shell
//! names for a target, fetched from the binary cache, and every path they
//! reference at run time.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::utils::run_command;

pub(crate) struct Store {
    /// The programs, whose `bin` directories the image links into its
    /// profile.
    pub(crate) programs: Vec<PathBuf>,
    /// Every store path the programs need, themselves included, sorted.
    pub(crate) closure: Vec<PathBuf>,
}

/// Fetches the programs that the variable `name` lists, and their closure,
/// into the local store.
pub(crate) fn fetch(name: &str) -> Result<Store, String> {
    let programs: Vec<String> = env::var(name)
        .map_err(|_| format!("missing ${name}; enter the Nix dev shell"))?
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    if programs.is_empty() {
        return Err(format!("${name} names no store paths"));
    }
    realize(&programs, &format!("the programs of ${name}"))?;
    let programs: Vec<PathBuf> = programs.into_iter().map(PathBuf::from).collect();
    Ok(Store {
        closure: closure(&programs)?,
        programs,
    })
}

/// Every store path that `paths` need, themselves included, sorted.
pub(crate) fn closure(paths: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let output = run("nix", &["path-info", "--recursive"], paths)?;
    let mut closure: Vec<PathBuf> = String::from_utf8_lossy(&output)
        .lines()
        .map(PathBuf::from)
        .collect();
    closure.sort();
    Ok(closure)
}

/// What the local store's database knows of `paths`, as `nix-store
/// --load-db` reads it.
pub(crate) fn registration(paths: &[PathBuf]) -> Result<Vec<u8>, String> {
    run("nix-store", &["--dump-db"], paths)
}

/// What `program` prints when run with `args` and `paths`.
fn run(program: &str, args: &[&str], paths: &[impl AsRef<Path>]) -> Result<Vec<u8>, String> {
    let name = format!("{program} {}", args[0]);
    let output = Command::new(program)
        .args(args)
        .args(paths.iter().map(AsRef::as_ref))
        .output()
        .map_err(|err| format!("failed to start {name}: {err}"))?;
    match output.status.success() {
        true => Ok(output.stdout),
        false => Err(format!(
            "{name} failed with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )),
    }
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
