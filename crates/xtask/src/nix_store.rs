//! The nix store paths the test images carry: the programs the dev shell
//! names for a target, fetched from the binary cache, and every path they
//! reference at run time.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs, slice};

use crate::platform::Target;
use crate::utils::{path_as_str, run_command, run_for_output, workspace_root};

#[derive(Clone)]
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
    fetch_with(name, realize)
}

/// Packages for a foreign machine come from public substitutes alone.
pub(crate) fn foreign(name: &str) -> Result<Store, String> {
    fetch_with(name, |paths, what| {
        run_command(
            Command::new("nix")
                .args(["build", "--builders", "", "--max-jobs", "0", "--no-link"])
                .args(paths),
            what,
        )
    })
}

fn fetch_with(
    name: &str,
    realize: impl FnOnce(&[String], &str) -> Result<(), String>,
) -> Result<Store, String> {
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

/// What an image with any packages has besides them: the shell its `/init`
/// starts, the certificates that HTTPS takes, and, for programs that nix did
/// not build, the loader that finds them their libraries and the libraries
/// they ask for the most.
const BASE_PACKAGES: [&str; 10] = [
    "bash",
    "cacert",
    "nix-ld",
    "stdenv.cc.cc.lib",
    "bzip2.out",
    "curl.out",
    "openssl.out",
    "xz.out",
    "zlib.out",
    "zstd.out",
];

/// Fetches `packages` of the workspace's nixpkgs for `target`, each named by
/// its attribute, and [`BASE_PACKAGES`], with their closure.
pub(crate) fn fetch_packages(target: Target, packages: &[String]) -> Result<Store, String> {
    let names: Vec<&str> = packages
        .iter()
        .map(String::as_str)
        .chain(BASE_PACKAGES)
        .collect();
    fetch_only(target, &names)
}

/// Fetches `packages` as [`fetch_packages`] does, and nothing beside them.
pub(crate) fn fetch_only(target: Target, packages: &[&str]) -> Result<Store, String> {
    let root = workspace_root();
    let installables = packages
        .iter()
        .map(|name| format!("nixpkgs#legacyPackages.{}-linux.{name}", target.as_str()));
    let output = run_for_output(
        Command::new("nix")
            .args(["build", "--max-jobs", "0", "--no-link", "--print-out-paths"])
            .args(["--inputs-from", path_as_str(&root)?])
            .args(installables),
        &format!("fetch {}", packages.join(", ")),
    )?;
    let programs: Vec<PathBuf> = String::from_utf8_lossy(&output)
        .lines()
        .map(PathBuf::from)
        .collect();
    Ok(Store {
        closure: closure(&programs)?,
        programs,
    })
}

impl Store {
    /// Adds `program` and what it needs.
    pub(crate) fn add(&mut self, program: PathBuf) -> Result<(), String> {
        self.closure.extend(closure(slice::from_ref(&program))?);
        self.closure.sort();
        self.closure.dedup();
        self.programs.push(program);
        Ok(())
    }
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

/// A derivation to build in a boot.
pub(crate) struct Package {
    /// The derivation and what it is built from, with all they reference.
    pub(crate) inputs: Vec<PathBuf>,
    /// For a shell to read: `DERIVATION`, `OUTPUT`, the store path it builds,
    /// and `HASH`, what the binary cache's build of that hashes to.
    pub(crate) variables: String,
}

/// Fetches what the derivation that the variable `name` holds is built from,
/// into the local store. Of each derivation it needs, that is the output
/// `out`.
pub(crate) fn fetch_inputs(name: &str) -> Result<Package, String> {
    let derivation =
        env::var(name).map_err(|_| format!("missing ${name}; enter the Nix dev shell"))?;
    let query = |what: &str| {
        let output = run("nix-store", &["--query", what], &[&derivation])?;
        Ok::<_, String>(String::from_utf8_lossy(&output).trim().to_string())
    };
    let inputs: Vec<String> = query("--references")?
        .lines()
        .filter(|path| path.ends_with(".drv"))
        .map(|path| format!("{path}^out"))
        .collect();
    let output = query("--outputs")?;
    realize(&inputs, &format!("the inputs of ${name}"))?;
    realize(slice::from_ref(&output), &format!("the output of ${name}"))?;
    let built = run("nix", &["path-info"], &inputs)?;
    let mut needed: Vec<PathBuf> = String::from_utf8_lossy(&built)
        .lines()
        .map(PathBuf::from)
        .collect();
    needed.push(derivation.clone().into());
    let hash = run("nix-store", &["--query", "--hash"], &[&output])?;
    let hash = String::from_utf8_lossy(&hash);
    Ok(Package {
        inputs: closure(&needed)?,
        variables: format!(
            "DERIVATION={derivation}\nOUTPUT={output}\nHASH={}\n",
            hash.trim()
        ),
    })
}

/// Names a file with the store paths of packages of the flake as it is, each
/// after its name. Nix takes minutes to find out some of them. Whoever sets it
/// has a substituter with what the paths hold.
const KNOWN: &str = "EPITAPH_FLAKE_PACKAGES";

/// The store path of the flake's package `name`, built if the store has it
/// not, by this machine alone.
pub(crate) fn build(name: &str) -> Result<PathBuf, String> {
    build_all(&[name.to_string()]).map(|paths| paths[0].clone())
}

/// The store paths of the flake's packages `names`, in that order. Nix reads
/// its package set once for all of them.
pub(crate) fn build_all(names: &[String]) -> Result<Vec<PathBuf>, String> {
    let known = env::var_os(KNOWN).and_then(|list| fs::read_to_string(list).ok());
    if let Some(paths) = known.and_then(|list| paths_of(names, &list)) {
        match realize(&paths, &names.join(", ")) {
            Ok(()) => return Ok(paths.into_iter().map(PathBuf::from).collect()),
            Err(err) => eprintln!("{err}; building from the flake"),
        }
    }
    let names: Vec<String> = names.iter().map(|name| format!(".#{name}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let paths = built_paths(&names)?;
    if paths.len() != names.len() {
        return Err(format!(
            "nix built {} paths for {}",
            paths.len(),
            names.join(" ")
        ));
    }
    Ok(paths)
}

pub(crate) fn build_with(args: &[&str]) -> Result<PathBuf, String> {
    match built_paths(args)?.as_slice() {
        [path] => Ok(path.clone()),
        paths => Err(format!(
            "nix build {} made {} paths",
            args.join(" "),
            paths.len()
        )),
    }
}

/// The paths that `list` has for `names`, if it has all.
fn paths_of(names: &[String], list: &str) -> Option<Vec<String>> {
    let known: HashMap<&str, &str> = list.lines().filter_map(|it| it.split_once(' ')).collect();
    let path = |name: &String| known.get(name.as_str()).map(|path| path.to_string());
    names.iter().map(path).collect()
}

fn built_paths(args: &[&str]) -> Result<Vec<PathBuf>, String> {
    let output = run_for_output(
        Command::new("nix")
            .current_dir(workspace_root())
            .args(["build", "--no-link", "--print-out-paths", "--builders", ""])
            .args(args),
        &format!("nix build {}", args.join(" ")),
    )?;
    let output = String::from_utf8_lossy(&output);
    Ok(output.lines().map(PathBuf::from).collect())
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
/// cache an error. A second try goes on where the first one ended, as a cache
/// may let a connection run into its time limit.
pub(crate) fn realize(paths: &[String], what: &str) -> Result<(), String> {
    let fetch = || {
        run_command(
            Command::new("nix")
                .args(["build", "--max-jobs", "0", "--no-link"])
                .args(paths),
            &format!("fetch {what}"),
        )
    };
    fetch().or_else(|_| fetch())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_without_all_the_names_says_nothing() {
        let list = "nixos-x86_64 /nix/store/a-nixos\nltp-tests-x86_64 /nix/store/b-ltp\n";
        let paths = |names: &[&str]| {
            let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
            paths_of(&names, list)
        };
        let both = ["/nix/store/b-ltp", "/nix/store/a-nixos"].map(str::to_string);
        assert_eq!(
            paths(&["ltp-tests-x86_64", "nixos-x86_64"]),
            Some(both.to_vec())
        );
        assert_eq!(paths(&["nixos-x86_64", "nixos-x86_64-mixed"]), None);
    }
}
