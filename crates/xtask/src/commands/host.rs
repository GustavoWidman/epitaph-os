//! `cargo xtask host`: every test that runs on the host, as CI runs them.

use std::process::Command;

use super::initramfs;
use crate::platform::Target;
use crate::utils::{run_command, side_by_side, workspace_root, Lane};

/// What CI gives a machine of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum HostPart {
    /// The tests of the crates, which take the longest to build.
    Crates,
    /// Those of the service manager and of the NixOS systems, and all that
    /// needs a release build.
    Services,
}

/// The crate whose tests compare hundreds of service scripts with Bash, which
/// takes more than a minute on one CPU.
const SCRIPTS: &str = "service-script";

/// The service manager, which is in a workspace of its own.
const MANAGER: &str = "init";

/// A test of [`UNPACKER`] that unpacks the initramfs, for which the service
/// manager is built as for a release.
const UNPACKS: &str = "the_built_initramfs_runs_sh_through_busybox";
const UNPACKER: &str = "vfs";

/// Tests of about a minute, each on one CPU for most of it, which would leave
/// the others idle while the rest wait for them: changes to an indexed ext4
/// directory with each of their allocations and reads failing in turn, and
/// all tests of `cairn` on volumes that lose leaves. Each with its crate.
const ALONE: [(&str, &str); 2] = [
    ("ext4", "names_in_an_index"),
    ("cairn", "tests::everything_again_with_leaves_that_go"),
];

/// What looks at NixOS systems from outside: a comparison of the units of two
/// versions of the modules, and a look for packages that the binary cache does
/// not have. Then which run of the checks a release believes, which images it
/// deletes, which checks a change needs and which a night, how long the tests of
/// a run took, and what `nix run` keeps of the images that it downloads.
const PYTHON: [&str; 8] = [
    "nixos/test_restarts.py",
    "nixos/test_cached.py",
    ".github/scripts/test_checked.py",
    ".github/scripts/test_nightly.py",
    ".github/scripts/test_old_images.py",
    ".github/scripts/test_plan.py",
    ".github/scripts/test_seconds.py",
    "apps/run/test_run.py",
];

/// Runs the tests of `part`, or all of them. With `names` it runs those of these
/// crates and these scripts alone.
pub(crate) fn host(part: Option<HostPart>, names: &[String]) -> Result<(), String> {
    let mut lanes: Vec<Lane> = Vec::new();
    if part != Some(HostPart::Services) {
        if let Some(packages) = packages(names)? {
            lanes.push(Box::new(move || crates(&packages, names)));
        }
    }
    if part != Some(HostPart::Crates) {
        lanes.extend(services(names));
    }
    side_by_side(lanes)
}

/// Whether the tests called `name` are to run.
fn is_named(names: &[String], name: &str) -> bool {
    names.is_empty() || names.iter().any(|it| it == name)
}

/// The options that give cargo the packages of the first part, if it has any.
fn packages(names: &[String]) -> Result<Option<Vec<String>>, String> {
    if names.is_empty() {
        let without = ["kernel", "loader", SCRIPTS];
        let without = without.map(|package| format!("--exclude={package}"));
        let all = std::iter::once("--workspace".to_string());
        return Ok(Some(all.chain(without).collect()));
    }
    let (scripts, crates): (Vec<_>, Vec<_>) = names.iter().partition(|name| name.contains('/'));
    if let Some(unknown) = scripts.iter().find(|it| !PYTHON.contains(&it.as_str())) {
        return Err(format!("no test on the host is called {unknown}"));
    }
    let packages: Vec<String> = crates
        .into_iter()
        .filter(|name| ![SCRIPTS, MANAGER].contains(&name.as_str()))
        .map(|name| format!("--package={name}"))
        .collect();
    Ok((!packages.is_empty()).then_some(packages))
}

fn crates(packages: &[String], names: &[String]) -> Result<(), String> {
    // The packages are the same each time, as cargo builds them for the
    // features that all of them together ask for.
    let test = |action: &str, options: &[&str]| {
        let packages = packages.iter().map(String::as_str);
        let all: Vec<&str> = packages.chain(options.iter().copied()).collect();
        cargo_test(action, &all)
    };
    test("build the tests of the crates", &["--no-run"])?;
    let mut others = vec!["--", "--exact", "--skip", UNPACKS];
    let mut lanes: Vec<Lane> = Vec::new();
    for (package, alone) in ALONE {
        others.extend(["--skip", alone]);
        if is_named(names, package) {
            lanes.push(Box::new(move || {
                test(alone, &["--tests", "--", "--exact", alone])
            }));
        }
    }
    lanes.push(Box::new(move || test("tests of the crates", &others)));
    side_by_side(lanes)
}

fn services(names: &[String]) -> Vec<Lane<'_>> {
    let mut lanes: Vec<Lane> = Vec::new();
    if is_named(names, SCRIPTS) {
        lanes.push(Box::new(|| {
            cargo_test("tests of the service scripts", &["-p", SCRIPTS])
        }));
    }
    if is_named(names, UNPACKER) || is_named(names, MANAGER) {
        lanes.push(Box::new(|| {
            initramfs(Target::X86_64)?;
            let options = [
                "-p",
                UNPACKER,
                "--test",
                "initramfs",
                "--",
                "--exact",
                UNPACKS,
            ];
            cargo_test(UNPACKS, &options)
        }));
    }
    if is_named(names, MANAGER) {
        lanes.push(Box::new(|| {
            // A workspace of its own, which `--workspace` leaves out.
            let mut command = Command::new("cargo");
            command
                .current_dir(workspace_root().join("userspace/init"))
                .args(["test", "--locked"]);
            run_command(&mut command, "tests of the service manager")
        }));
    }
    lanes.push(Box::new(|| {
        for script in PYTHON.iter().filter(|script| is_named(names, script)) {
            let mut command = Command::new("python3");
            command.current_dir(workspace_root()).arg(script);
            run_command(&mut command, script)?;
        }
        Ok(())
    }));
    lanes
}

fn cargo_test(action: &str, options: &[&str]) -> Result<(), String> {
    let mut command = Command::new("cargo");
    command
        .current_dir(workspace_root())
        .args(["test", "--locked"])
        .args(options);
    run_command(&mut command, action)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_a_crate_or_a_script() {
        let of = |names: &[&str]| {
            let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
            packages(&names)
        };
        let all = of(&[]).unwrap().unwrap();
        assert_eq!(all[..2], ["--workspace", "--exclude=kernel"]);
        let some = of(&["ext4", MANAGER, SCRIPTS, PYTHON[0], "vfs"]).unwrap();
        assert_eq!(some.unwrap(), ["--package=ext4", "--package=vfs"]);
        assert_eq!(of(&[MANAGER, PYTHON[1]]), Ok(None));
        assert!(of(&["ext4", "nixos/test_nothing.py"]).is_err());
    }
}
