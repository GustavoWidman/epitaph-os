use std::process::Command;

use crate::platform::Target;
use crate::utils::{run_command, workspace_root};

pub(crate) fn build(target: Target) -> Result<(), String> {
    build_kernel(target, &[])
}

pub(crate) fn build_kernel(target: Target, features: &[&str]) -> Result<(), String> {
    let mut command = Command::new("cargo");
    command.current_dir(workspace_root());
    command.args(["build", "-p", "kernel", "--target", target.kernel_target()]);
    if !features.is_empty() {
        command.args(["--features", &features.join(",")]);
    }
    run_command(
        &mut command,
        &format!("build kernel for {}", target.as_str()),
    )
}

pub(crate) fn build_loader(target: Target) -> Result<(), String> {
    let mut command = Command::new("cargo");
    command.current_dir(workspace_root());
    command.args([
        "build",
        "-p",
        "loader",
        "--release",
        "--target",
        target.loader_target(),
    ]);
    run_command(
        &mut command,
        &format!("build loader for {}", target.as_str()),
    )
}
