use std::process::Command;

use crate::platform::Target;
use crate::utils::run_command;

pub(crate) fn build(target: Target) -> Result<(), String> {
    run_command(
        Command::new("cargo").args(["build", "-p", "kernel", "--target", target.kernel_target()]),
        &format!("build kernel for {}", target.as_str()),
    )
}

pub(crate) fn build_loader(target: Target) -> Result<(), String> {
    run_command(
        Command::new("cargo").args([
            "build",
            "-p",
            "loader",
            "--release",
            "--target",
            target.loader_target(),
        ]),
        &format!("build loader for {}", target.as_str()),
    )
}
