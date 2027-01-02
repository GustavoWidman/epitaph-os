use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::elf::loadable_kernel;
use crate::platform::Target;
use crate::products::Part;
use crate::utils::{hold, run_command, share_file, workspace_root};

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

/// What cargo makes for an image, beside the kernels and the programs of the
/// tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Made {
    /// The service manager with its helpers.
    Manager,
    /// The same with what the tests want of it.
    TestedManager,
    Translator,
    /// What the translator runs in the tests.
    Guests,
    /// A program of this name that helps to test the translator.
    Example(&'static str),
}

/// The compilers, for somebody who may have only some of what they make. The
/// boots of a run share it, so what is made for one is there for another that
/// asks for it as well. An image has compilers for its own boots alone, and so
/// fails with all of them as it would without the others.
#[derive(Clone)]
pub(crate) struct Compilers {
    pub(crate) target: Target,
    pub(crate) flavor: Flavor,
    /// All of it if it is `None`.
    only: Option<Vec<Made>>,
}

impl Compilers {
    pub(crate) fn new(target: Target, flavor: Flavor) -> Self {
        Self {
            target,
            flavor,
            only: None,
        }
    }

    pub(crate) fn only(target: Target, flavor: Flavor, made: Vec<Made>) -> Self {
        Self {
            only: Some(made),
            ..Self::new(target, flavor)
        }
    }

    pub(crate) fn may_make(&self, made: Made) -> bool {
        self.only.as_ref().is_none_or(|only| only.contains(&made))
    }

    pub(crate) fn permit(&self, made: Made) -> Result<(), String> {
        match self.may_make(made) {
            true => Ok(()),
            false => Err(format!(
                "an image takes {made:?}, which `cargo xtask products` would not make for its \
                 boots alone: `Needs::made` has to name it"
            )),
        }
    }
}

/// Builds the kernel, and beside it [its EFI program](program_of). The next one of
/// the flavor may replace the file that this returns.
pub(crate) fn build_kernel(target: Target, flavor: Flavor) -> Result<PathBuf, String> {
    build_kernel_with(target, flavor, &[], &[], flavor.target_dir())
}

/// How large, in instructions of LLVM, a function of another codegen unit may
/// be for a quick kernel to inline it: a tenth of the default. A unit is
/// compiled again whenever a function that it inlined changes.
const QUICK_INLINING: &str = "llvm-args=-import-instr-limit=10";

/// Has the linker compress the line tables of a kernel, which are most of its
/// file and which only `llvm-symbolizer` and debuggers read.
const COMPRESSED_TABLES: &str = "link-arg=--compress-debug-sections=zlib";

/// The setting of cargo that gives the crates of a kernel one more option for
/// the code, beside those in `.cargo/config.toml`.
fn rustflags(target: Target, option: &str) -> String {
    format!(
        r#"target.{}.rustflags=["-C","{option}"]"#,
        target.kernel_target()
    )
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
    let built = made.join("kernel");
    let kernel = Part::new(target, name, made, &["kernel", "kernel.efi"]);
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
            command.args(["--config", &rustflags(target, QUICK_INLINING)]);
        }
        Flavor::CheckHeap => features.push("check-heap"),
        Flavor::Release | Flavor::Profile => {
            command.arg("--release");
        }
    }
    if flavor == Flavor::Profile {
        features.push("profile");
        command.args(["--config", &rustflags(target, "force-frame-pointers=yes")]);
        command.args(["--config", r#"profile.release.debug="line-tables-only""#]);
    }
    if !features.is_empty() {
        command.args(["--features", &features.join(",")]);
    }
    command.arg("--");
    if flavor.has_line_tables() {
        command.args(["-C", COMPRESSED_TABLES]);
    }
    for argument in linker_args {
        command.args(["-C", &format!("link-arg={argument}")]);
    }
    let action = format!("build kernel for {}", target.as_str());
    let dir = kernel.make(|| {
        run_command(&mut command, &action)?;
        build_program(target, &built, target_dir, &program_of(&built))
    })?;
    Ok(dir.join("kernel"))
}

/// The EFI program with the kernel `kernel` in it.
pub(crate) fn program_of(kernel: &Path) -> PathBuf {
    kernel.with_extension("efi")
}

/// Builds the loader in `target_dir` with the kernel `kernel` in it, as the EFI
/// program `program`.
pub(crate) fn build_program(
    target: Target,
    kernel: &Path,
    target_dir: &str,
    program: &Path,
) -> Result<(), String> {
    let loadable = program.with_extension("loadable");
    hold(&loadable, &self::loadable(kernel)?)?;
    let triple = target.loader_target();
    let mut command = Command::new("cargo");
    command
        .current_dir(workspace_root())
        .args(["build", "-p", "loader", "--release"])
        .args(["--target", triple, "--target-dir", target_dir])
        // Every change of the kernel links it again, which takes twice as long
        // with that.
        .args(["--config", r#"profile.release.lto="off""#])
        .env("EPITAPH_KERNEL", &loadable);
    run_command(
        &mut command,
        &format!("build loader for {}", target.as_str()),
    )?;
    let made = workspace_root().join(target_dir).join(triple);
    share_file(&made.join("release/loader.efi"), program)
}

/// What the loader needs of `kernel`.
pub(crate) fn loadable(kernel: &Path) -> Result<Vec<u8>, String> {
    let file =
        fs::read(kernel).map_err(|err| format!("failed to read {}: {err}", kernel.display()))?;
    loadable_kernel(&file)
}

/// The service manager and its activation helpers.
const SERVICE_MANAGER: [&str; 3] = ["init", "agenix-decrypt", "home-activate"];

/// Builds the service manager and its helpers with `features`, of which one of
/// the manager itself is `init/<feature>`. Returns the file of the manager;
/// [`helpers`] names the others.
pub(crate) fn build_service_manager(
    compilers: &Compilers,
    features: &[&str],
) -> Result<PathBuf, String> {
    compilers.permit(match features {
        [] => Made::Manager,
        _ => Made::TestedManager,
    })?;
    let (target, flavor) = (compilers.target, compilers.flavor);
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

pub(crate) fn build_translator(compilers: &Compilers) -> Result<PathBuf, String> {
    compilers.permit(Made::Translator)?;
    let target = compilers.target;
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
