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

/// A test of `vfs` that unpacks the initramfs, for which the service manager
/// is built as for a release.
const UNPACKS: &str = "the_built_initramfs_runs_sh_through_busybox";

/// Tests of about a minute, each on one CPU for most of it, which would leave
/// the others idle while the rest wait for them: changes to an indexed ext4
/// directory with each of their allocations and reads failing in turn, and
/// all tests of `cairn` on volumes that lose leaves.
const ALONE: [&str; 2] = [
    "names_in_an_index",
    "tests::everything_again_with_leaves_that_go",
];

/// What looks at NixOS systems from outside: a comparison of the units of two
/// versions of the modules, and a look for packages that the binary cache does
/// not have. Then which run of the checks a release believes, which images it
/// deletes, how long the tests of a run took, and what `nix run` keeps of the
/// images that it downloads.
const PYTHON: [&str; 6] = [
    "nixos/test_restarts.py",
    "nixos/test_cached.py",
    ".github/scripts/test_checked.py",
    ".github/scripts/test_old_images.py",
    ".github/scripts/test_seconds.py",
    "apps/run/test_run.py",
];

/// Runs the tests of `part`, or all of them.
pub(crate) fn host(part: Option<HostPart>) -> Result<(), String> {
    let mut lanes: Vec<Lane> = Vec::new();
    if part != Some(HostPart::Services) {
        lanes.push(Box::new(crates));
    }
    if part != Some(HostPart::Crates) {
        lanes.extend(services());
    }
    side_by_side(lanes)
}

fn crates() -> Result<(), String> {
    // The packages are the same each time, as cargo builds them for the
    // features that all of them together ask for.
    let test = |action: &str, options: &[&str]| {
        let mut all = vec!["--workspace"];
        for package in ["kernel", "loader", SCRIPTS] {
            all.extend(["--exclude", package]);
        }
        all.extend(options);
        cargo_test(action, &all)
    };
    test("build the tests of the crates", &["--no-run"])?;
    let mut others = vec!["--", "--exact", "--skip", UNPACKS];
    let mut lanes: Vec<Lane> = Vec::new();
    for alone in ALONE {
        others.extend(["--skip", alone]);
        // In whatever crate it is: it is left out of all of them below.
        lanes.push(Box::new(move || {
            test(alone, &["--tests", "--", "--exact", alone])
        }));
    }
    lanes.push(Box::new(move || test("tests of the crates", &others)));
    side_by_side(lanes)
}

fn services() -> [Lane<'static>; 4] {
    [
        Box::new(|| cargo_test("tests of the service scripts", &["-p", SCRIPTS])),
        Box::new(|| {
            initramfs(Target::X86_64)?;
            let options = ["-p", "vfs", "--test", "initramfs", "--", "--exact", UNPACKS];
            cargo_test(UNPACKS, &options)
        }),
        Box::new(|| {
            // A workspace of its own, which `--workspace` leaves out.
            let mut command = Command::new("cargo");
            command
                .current_dir(workspace_root().join("userspace/init"))
                .args(["test", "--locked"]);
            run_command(&mut command, "tests of the service manager")
        }),
        Box::new(|| {
            for script in PYTHON {
                let mut command = Command::new("python3");
                command.current_dir(workspace_root()).arg(script);
                run_command(&mut command, script)?;
            }
            Ok(())
        }),
    ]
}

fn cargo_test(action: &str, options: &[&str]) -> Result<(), String> {
    let mut command = Command::new("cargo");
    command
        .current_dir(workspace_root())
        .args(["test", "--locked"])
        .args(options);
    run_command(&mut command, action)
}
