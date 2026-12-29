use std::path::{Path, PathBuf};
use std::process::Command;

use crate::platform::Target;
use crate::products::Part;
use crate::utils::{run_command, workspace_root};

pub(crate) fn build(target: Target) -> Result<(), String> {
    build_kernel(target, Flavor::Debug).map(drop)
}

/// How a kernel is compiled.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Flavor {
    /// With debug assertions and overflow checks.
    Debug,
    /// As `Debug`, but without line tables. The service manager that goes with
    /// it is not optimized as a whole.
    Quick,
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
            Self::Quick => "quick",
            Self::CheckHeap => "check-heap",
            Self::Release => "release",
            Self::Profile => "profile",
        }
    }

    /// Whether a backtrace says where in the source each of its calls is.
    pub(crate) fn has_line_tables(self) -> bool {
        match self {
            Self::Debug | Self::CheckHeap | Self::Profile => true,
            Self::Quick | Self::Release => false,
        }
    }

    pub(crate) fn describe(self) -> &'static str {
        match self {
            Self::Debug => "a debug build",
            Self::Quick => {
                "a quick build: kernels without line tables, and a service manager that is \
                 not optimized as a whole"
            }
            Self::CheckHeap => "a debug build with a heap that checks itself",
            Self::Release => "a release build",
            Self::Profile => "a release build with a profiler",
        }
    }

    /// Profiled kernels have a directory of their own, since their flags
    /// rebuild every crate.
    pub(crate) fn target_dir(self) -> &'static str {
        match self {
            Self::Debug | Self::Quick | Self::CheckHeap | Self::Release => "target",
            Self::Profile => "target/profile",
        }
    }

    /// The profile of the service manager that goes with the kernel.
    fn service_manager(self) -> &'static str {
        match self {
            Self::Quick => "quick",
            Self::Debug | Self::CheckHeap | Self::Release | Self::Profile => "release",
        }
    }
}

/// Builds the kernel. The next one of the flavor may replace the file that this
/// returns.
pub(crate) fn build_kernel(target: Target, flavor: Flavor) -> Result<PathBuf, String> {
    build_kernel_with(target, flavor, &[], &[], flavor.target_dir())
}

/// The same with `features`, linked with `linker_args` as well. Cargo builds it
/// in `target_dir`, into which it lets one command at a time.
pub(crate) fn build_kernel_with(
    target: Target,
    flavor: Flavor,
    features: &[&str],
    linker_args: &[&str],
    target_dir: &str,
) -> Result<PathBuf, String> {
    let name = [&["kernel"], features, &[flavor.as_str()]]
        .concat()
        .join("-");
    let made = target.kernel_dir(flavor, target_dir);
    let kernel = Part::new(target, name, made, &["kernel"]);
    let mut command = Command::new("cargo");
    command.current_dir(workspace_root());
    command.args(["rustc", "-p", "kernel", "--bin", "kernel"]);
    command.args(["--target", target.kernel_target()]);
    command.args(["--target-dir", target_dir]);
    let mut features = features.to_vec();
    match flavor {
        Flavor::Debug => {}
        Flavor::Quick => {
            command.args(["--profile", "quick"]);
        }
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
    let action = format!("build kernel for {}", target.as_str());
    let dir = kernel.make(|| run_command(&mut command, &action))?;
    Ok(dir.join("kernel"))
}

/// The service manager and its activation helpers.
const SERVICE_MANAGER: [&str; 3] = ["init", "agenix-decrypt", "home-activate"];

/// Builds the service manager and its helpers with `features`, of which one of
/// the manager itself is `init/<feature>`. Returns the file of the manager;
/// [`helpers`] names the others.
pub(crate) fn build_service_manager(
    target: Target,
    flavor: Flavor,
    features: &[&str],
) -> Result<PathBuf, String> {
    let mut command = Command::new("cargo");
    command
        .current_dir(service_manager_dir())
        // Its lockfile names the version of workspace crates, which releases
        // raise, so it builds without `--locked`.
        .args(["build", "--profile", flavor.service_manager()])
        .args(["--target", target.linux_target()])
        .args(["-p", "init", "-p", "activation"]);
    for bin in SERVICE_MANAGER {
        command.args(["--bin", bin]);
    }
    for feature in features {
        command.args(["--features", feature]);
    }
    let action = format!("build the service manager for {}", target.as_str());
    let part = service_manager(target, flavor, features);
    let dir = part.make(|| run_command(&mut command, &action))?;
    Ok(dir.join("init"))
}

fn service_manager(target: Target, flavor: Flavor, features: &[&str]) -> Part {
    let profile = flavor.service_manager();
    let name = [&["service-manager", profile], features].concat().join("-");
    let made = service_manager_dir()
        .join("target")
        .join(target.linux_target())
        .join(profile);
    Part::new(target, name.replace('/', "-"), made, &SERVICE_MANAGER)
}

fn service_manager_dir() -> PathBuf {
    workspace_root().join("userspace").join("init")
}

/// The programs that go beside the manager `init` in `/usr/lib/epitaph`.
pub(crate) fn helpers(init: &Path) -> Vec<(String, PathBuf)> {
    SERVICE_MANAGER[1..]
        .iter()
        .map(|name| (name.to_string(), init.with_file_name(name)))
        .collect()
}

pub(crate) fn build_translator(target: Target) -> Result<PathBuf, String> {
    let file = translator_file(target, "target");
    let made = file.parent().expect("it is in a directory").to_path_buf();
    let part = Part::new(target, "translator", made, &["translator"]);
    let dir = part.make(|| translator_with(target, "target", &[]).map(drop))?;
    Ok(dir.join("translator"))
}

fn translator_file(target: Target, dir: &str) -> PathBuf {
    workspace_root()
        .join("userspace/translator")
        .join(dir)
        .join(target.linux_target())
        .join("release/translator")
}

/// Builds the translator in the target directory `into` of its workspace, with
/// more arguments for cargo.
pub(crate) fn translator_with(
    target: Target,
    into: &str,
    options: &[&str],
) -> Result<PathBuf, String> {
    let dir = workspace_root().join("userspace/translator");
    run_command(
        Command::new(dir.join("build"))
            .arg(target.as_str())
            .args(["--target-dir", into])
            .args(options),
        "build the translator",
    )?;
    Ok(translator_file(target, into))
}

/// Where the loader is once [`build_loader`] has returned.
pub(crate) fn loader_path(target: Target) -> PathBuf {
    loader(target).dir().join(LOADER)
}

const LOADER: &str = "loader.efi";

fn loader(target: Target) -> Part {
    let made = workspace_root()
        .join("target")
        .join(target.loader_target())
        .join("release");
    Part::new(target, "loader", made, &[LOADER])
}

pub(crate) fn build_loader(target: Target) -> Result<PathBuf, String> {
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
    let action = format!("build loader for {}", target.as_str());
    let dir = loader(target).make(|| run_command(&mut command, &action))?;
    Ok(dir.join(LOADER))
}
