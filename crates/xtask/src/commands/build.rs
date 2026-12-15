use std::process::Command;

use crate::platform::Target;
use crate::utils::{run_command, workspace_root};

pub(crate) fn build(target: Target) -> Result<(), String> {
    build_kernel(target, &[], Flavor::Debug)
}

/// How a kernel is compiled.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Flavor {
    /// With debug assertions and overflow checks.
    Debug,
    Release,
    /// As released, but for its `profile` feature and what that and the
    /// report need: frame pointers and line tables.
    Profile,
}

impl Flavor {
    /// Profiled kernels have a directory of their own, since their flags
    /// rebuild every crate.
    pub(crate) fn target_dir(self) -> &'static str {
        match self {
            Self::Debug | Self::Release => "target",
            Self::Profile => "target/profile",
        }
    }
}

/// Builds the kernel with `features` into
/// `Target::kernel_output_path(flavor)`.
pub(crate) fn build_kernel(
    target: Target,
    features: &[&str],
    flavor: Flavor,
) -> Result<(), String> {
    let mut command = Command::new("cargo");
    command.current_dir(workspace_root());
    command.args(["build", "-p", "kernel", "--target", target.kernel_target()]);
    command.args(["--target-dir", flavor.target_dir()]);
    let mut features = features.to_vec();
    if flavor != Flavor::Debug {
        command.arg("--release");
    }
    if flavor == Flavor::Profile {
        features.push("profile");
        let flags = format!(
            r#"target.{}.rustflags=["-C","force-frame-pointers=yes"]"#,
            target.kernel_target()
        );
        command.args(["--config", &flags]);
        command.args(["--config", r#"profile.release.debug="line-tables-only""#]);
    }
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
