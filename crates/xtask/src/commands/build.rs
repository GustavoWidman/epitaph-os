use std::path::{Path, PathBuf};
use std::process::Command;

use crate::platform::Target;
use crate::utils::{run_command, workspace_root};

pub(crate) fn build(target: Target) -> Result<(), String> {
    build_kernel(target, &[], Flavor::Debug, &[])
}

/// How a kernel is compiled.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Flavor {
    /// With debug assertions and overflow checks.
    Debug,
    /// As `Debug`, with a heap that checks itself.
    CheckHeap,
    Release,
    /// As released, but for its `profile` feature and what that and the
    /// report need: frame pointers and line tables.
    Profile,
}

impl Flavor {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::CheckHeap => "check-heap",
            Self::Release => "release",
            Self::Profile => "profile",
        }
    }

    /// Profiled kernels have a directory of their own, since their flags
    /// rebuild every crate.
    pub(crate) fn target_dir(self) -> &'static str {
        match self {
            Self::Debug | Self::CheckHeap | Self::Release => "target",
            Self::Profile => "target/profile",
        }
    }
}

/// Builds the kernel with `features` into
/// `Target::kernel_output_path(flavor)`, linked with `linker_args` as well.
pub(crate) fn build_kernel(
    target: Target,
    features: &[&str],
    flavor: Flavor,
    linker_args: &[&str],
) -> Result<(), String> {
    let mut command = Command::new("cargo");
    command.current_dir(workspace_root());
    command.args(["rustc", "-p", "kernel", "--bin", "kernel"]);
    command.args(["--target", target.kernel_target()]);
    command.args(["--target-dir", flavor.target_dir()]);
    let mut features = features.to_vec();
    match flavor {
        Flavor::Debug => {}
        Flavor::CheckHeap => features.push("check-heap"),
        Flavor::Release | Flavor::Profile => {
            command.arg("--release");
        }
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
    command.arg("--");
    for argument in linker_args {
        command.args(["-C", &format!("link-arg={argument}")]);
    }
    run_command(
        &mut command,
        &format!("build kernel for {}", target.as_str()),
    )
}

/// The command that builds the service manager and its activation
/// helpers, and the file of the manager; [`helpers`] names the others. Its
/// lockfile names the version of workspace crates, which releases raise, so it
/// builds without `--locked`. A feature of the manager is `init/<feature>`.
pub(crate) fn service_manager(target: Target) -> (Command, PathBuf) {
    let dir = workspace_root().join("userspace").join("init");
    let mut command = Command::new("cargo");
    command
        .current_dir(&dir)
        .args(["build", "--release", "--target", target.linux_target()])
        .args(["-p", "init", "-p", "activation"])
        .args([
            "--bin",
            "init",
            "--bin",
            "agenix-decrypt",
            "--bin",
            "home-activate",
        ]);
    let file = dir
        .join("target")
        .join(target.linux_target())
        .join("release")
        .join("init");
    (command, file)
}

/// The programs that go beside the manager `init` in `/usr/lib/epitaph`.
pub(crate) fn helpers(init: &Path) -> Vec<(String, PathBuf)> {
    ["agenix-decrypt", "home-activate"]
        .into_iter()
        .map(|name| (name.into(), init.with_file_name(name)))
        .collect()
}

pub(crate) fn build_service_manager(target: Target) -> Result<PathBuf, String> {
    let (mut command, file) = service_manager(target);
    let action = format!("build the service manager for {}", target.as_str());
    run_command(&mut command, &action)?;
    Ok(file)
}

pub(crate) fn build_translator(target: Target) -> Result<PathBuf, String> {
    translator_with(target, &[])
}

/// Builds the translator with more arguments for cargo.
pub(crate) fn translator_with(target: Target, options: &[&str]) -> Result<PathBuf, String> {
    let dir = workspace_root().join("userspace/translator");
    run_command(
        Command::new(dir.join("build"))
            .arg(target.as_str())
            .args(options),
        "build the translator",
    )?;
    Ok(dir
        .join("target")
        .join(target.linux_target())
        .join("release/translator"))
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
