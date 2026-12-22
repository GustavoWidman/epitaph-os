//! `cargo xtask host`: every test that runs on the host, as CI runs them.

use std::process::Command;

use super::initramfs;
use crate::platform::Target;
use crate::utils::{run_command, side_by_side, workspace_root, Lane};

/// Tests of more than a minute on one CPU, which would leave the others idle
/// while the rest wait for them: the comparison of hundreds of service scripts
/// with Bash, and changes to an indexed ext4 directory with each of their
/// allocations and reads failing in turn.
const ALONE: [&str; 2] = ["compare_with_bash", "names_in_an_index"];

/// What looks at NixOS systems from outside: a comparison of the units of two
/// versions of the modules, and a look for packages that the binary cache does
/// not have.
const SYSTEMS: [&str; 2] = ["nixos/test_restarts.py", "nixos/test_cached.py"];

pub(crate) fn host() -> Result<(), String> {
    side_by_side(vec![
        Box::new(|| {
            side_by_side(vec![
                // The tests of `vfs` unpack it.
                Box::new(|| initramfs(Target::X86_64)),
                Box::new(|| cargo_test("build the host tests", &["--no-run"])),
            ])?;
            let mut others = vec!["--", "--exact"];
            let mut lanes: Vec<Lane> = Vec::new();
            for test in ALONE {
                others.extend(["--skip", test]);
                // In whatever crate it is: it is left out of all of them below.
                lanes.push(Box::new(move || cargo_test(test, &["--", "--exact", test])));
            }
            lanes.push(Box::new(move || cargo_test("host tests", &others)));
            side_by_side(lanes)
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
            for script in SYSTEMS {
                let mut command = Command::new("python3");
                command.current_dir(workspace_root()).arg(script);
                run_command(&mut command, script)?;
            }
            Ok(())
        }),
    ])
}

/// The packages are the same each time, as cargo builds them for the features
/// that all of them together ask for.
fn cargo_test(action: &str, options: &[&str]) -> Result<(), String> {
    let mut command = Command::new("cargo");
    command
        .current_dir(workspace_root())
        .args(["test", "--locked", "--workspace"])
        .args(["--exclude", "kernel", "--exclude", "loader"])
        .args(options);
    run_command(&mut command, action)
}
