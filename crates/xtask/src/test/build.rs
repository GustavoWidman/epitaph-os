//! Builds everything the selected boots need, once, before any boot starts.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::catalog::{userspace_dir, Boot, BootKind, Image, Kernel, Suites, UserTest};
use crate::commands::build::{build_kernel, build_loader};
use crate::commands::image::assemble;
use crate::disk::{build_disk, build_spare, build_store_disk, write_file};
use crate::initramfs::{
    build_disk_initramfs, build_initramfs, build_test_initramfs, test_initramfs_path,
};
use crate::linux_modules;
use crate::nix_store;
use crate::platform::Target;
use crate::utils::{build_dir, run_command};

#[derive(Clone, Copy, PartialEq, Eq)]
enum KernelBuild {
    Default,
    Ktest,
    Probe,
}

impl KernelBuild {
    fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Ktest => "ktest",
            Self::Probe => "probe",
        }
    }

    fn features(self) -> &'static [&'static str] {
        match self {
            Self::Default => &[],
            Self::Ktest => &["ktest"],
            Self::Probe => &["probe"],
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Initramfs {
    Default,
    User,
    Nix,
    Disk,
}

fn parts(kind: BootKind) -> (KernelBuild, Initramfs) {
    match kind {
        BootKind::Image(Image::Ktest) => (KernelBuild::Ktest, Initramfs::Default),
        BootKind::Image(Image::User) => (KernelBuild::Default, Initramfs::User),
        BootKind::Image(Image::Nix) => (KernelBuild::Default, Initramfs::Nix),
        BootKind::Image(
            Image::Disk
            | Image::Scsi
            | Image::Nvme
            | Image::Pressure
            | Image::Net
            | Image::Bench
            | Image::Store
            | Image::Hello,
        )
        | BootKind::Crash(_) => (KernelBuild::Default, Initramfs::Disk),
        BootKind::Image(Image::Default) => (KernelBuild::Default, Initramfs::Default),
        BootKind::Exception(_) => (KernelBuild::Probe, Initramfs::Default),
    }
}

fn test_dir(target: Target) -> PathBuf {
    build_dir(target).join("test")
}

pub(crate) fn kernel_path(target: Target, kind: BootKind) -> PathBuf {
    test_dir(target).join(format!("kernel-{}.elf", parts(kind).0.as_str()))
}

/// The initramfs `kernel` boots for `kind`. The user and disk boots' differ
/// by kernel: Linux's hold the modules their tests need, such as those that
/// read the disk.
pub(crate) fn initramfs_path(target: Target, kernel: Kernel, kind: BootKind) -> PathBuf {
    match (parts(kind).1, kernel) {
        (Initramfs::Default, _) => target.initramfs_path(),
        (Initramfs::User, Kernel::Linux) => test_initramfs_path(target, "user-linux"),
        (Initramfs::User, Kernel::Epitaph) => test_initramfs_path(target, "user"),
        (Initramfs::Nix, _) => test_initramfs_path(target, "nix"),
        (Initramfs::Disk, Kernel::Linux) => test_initramfs_path(target, "disk-linux"),
        (Initramfs::Disk, Kernel::Epitaph) => test_initramfs_path(target, "disk"),
    }
}

pub(crate) fn image_path(target: Target, kind: BootKind) -> PathBuf {
    let (kernel, initramfs) = parts(kind);
    let initramfs = match initramfs {
        Initramfs::Default => "default",
        Initramfs::User => "user",
        Initramfs::Nix => "nix",
        Initramfs::Disk => "disk",
    };
    test_dir(target).join(format!("{}-{initramfs}.img", kernel.as_str()))
}

/// Builds every image `boots` need, with optimized kernels when `release`
/// is set.
pub(crate) fn build(boots: &[Boot], suites: &Suites, release: bool) -> Result<(), String> {
    let mut targets: Vec<Target> = boots.iter().map(|boot| boot.target).collect();
    targets.sort();
    targets.dedup();
    for target in targets {
        let boots: Vec<&Boot> = boots.iter().filter(|boot| boot.target == target).collect();
        build_initramfs(target)?;
        let needs = |initramfs, kernel: Option<Kernel>| {
            boots.iter().any(|boot| {
                parts(boot.kind).1 == initramfs
                    && kernel.is_none_or(|kernel| boot.kernels().contains(&kernel))
            })
        };
        let is =
            |image| move |boot: &&Boot| matches!(boot.kind, BootKind::Image(it) if it == image);
        let (store, hello) = (
            boots.iter().any(is(Image::Store)),
            boots.iter().any(is(Image::Hello)),
        );
        let (user, nix, disk) = (
            needs(Initramfs::User, None),
            needs(Initramfs::Nix, None),
            boots
                .iter()
                .any(|boot| boot.uses_disk() && !is(Image::Store)(boot) && !is(Image::Hello)(boot)),
        );
        if user || nix || disk || store || hello {
            let binaries = build_userspace(target)?;
            let runner = binaries.join("runner");
            if user {
                let tests = files(&suites.user, &binaries);
                if needs(Initramfs::User, Some(Kernel::Linux)) {
                    let modules = linux_modules::modules(target, &linux_modules::USER)?;
                    build_test_initramfs(
                        target,
                        "user",
                        Image::User.test_deadline(),
                        &runner,
                        &tests,
                        None,
                        Some(&modules),
                    )?;
                }
                if needs(Initramfs::User, Some(Kernel::Epitaph)) {
                    build_test_initramfs(
                        target,
                        "user",
                        Image::User.test_deadline(),
                        &runner,
                        &tests,
                        None,
                        None,
                    )?;
                }
            }
            if nix || disk {
                let store = nix_store::fetch(target.nix_programs_env())?;
                if nix {
                    let tests = files(&suites.nix, &binaries);
                    build_test_initramfs(
                        target,
                        "nix",
                        Image::Nix.test_deadline(),
                        &runner,
                        &tests,
                        Some(&store),
                        None,
                    )?;
                }
                if disk {
                    let mut programs: Vec<(String, PathBuf)> =
                        ["crash", "pressure", "fsync_append", "direct_reads"]
                            .iter()
                            .map(|name| (name.to_string(), binaries.join(name)))
                            .collect();
                    for (image, tests) in [(Image::Net, &suites.net), (Image::Bench, &suites.bench)]
                    {
                        programs.extend(tests.iter().filter_map(|test| match test {
                            UserTest::Script(name, path) => {
                                Some((format!("{}/{name}.sh", image.as_str()), path.clone()))
                            }
                            UserTest::Program(_) => None,
                        }));
                    }
                    build_disk(
                        target,
                        Image::Disk.test_deadline(),
                        &runner,
                        &files(&suites.disk, &binaries),
                        &programs,
                        &store,
                    )?;
                    build_spare(target)?;
                }
            }
            if store || hello {
                let lib = userspace_dir().join("store/lib");
                let mut programs = ["setup.sh", "run.nix"]
                    .map(|name| (format!("store/{name}"), lib.join(name)))
                    .to_vec();
                let mut paths = nix_store::fetch(target.store_programs_env())?;
                let build = |image: Image, tests, programs: &[_], paths: &_| {
                    build_store_disk(
                        target,
                        image.as_str(),
                        image.test_deadline(),
                        &runner,
                        &files(tests, &binaries),
                        programs,
                        paths,
                    )
                };
                if store {
                    build(Image::Store, &suites.store, &programs, &paths)?;
                }
                if hello {
                    let package = nix_store::fetch_inputs(target.hello_env())?;
                    paths.closure.extend(package.inputs);
                    paths.closure.sort();
                    paths.closure.dedup();
                    let file = test_dir(target).join("package");
                    write_file(&file, package.variables.as_bytes())?;
                    programs.push(("store/package".to_string(), file));
                    build(Image::Hello, &suites.hello, &programs, &paths)?;
                }
            }
        }
        if needs(Initramfs::Disk, Some(Kernel::Linux)) {
            let modules = linux_modules::modules(target, &linux_modules::DISK)?;
            build_disk_initramfs(target, "disk-linux", &modules)?;
        }
        if needs(Initramfs::Disk, Some(Kernel::Epitaph)) {
            build_disk_initramfs(target, "disk", &[])?;
        }

        let epitaph: Vec<BootKind> = boots
            .iter()
            .filter(|boot| boot.kernels().contains(&Kernel::Epitaph))
            .map(|boot| boot.kind)
            .collect();
        if epitaph.is_empty() {
            continue;
        }
        build_loader(target)?;
        fs::create_dir_all(test_dir(target))
            .map_err(|err| format!("failed to create {}: {err}", test_dir(target).display()))?;
        let mut built = Vec::new();
        for &kind in &epitaph {
            let (kernel, _) = parts(kind);
            if !built.contains(&kernel) {
                // Every feature set builds to the same output path, so each
                // build is copied away before the next.
                build_kernel(target, kernel.features(), release)?;
                copy(
                    &target.kernel_output_path(release),
                    &kernel_path(target, kind),
                )?;
                built.push(kernel);
            }
        }
        let mut images = Vec::new();
        for &kind in &epitaph {
            let image = image_path(target, kind);
            if !images.contains(&image) {
                assemble(
                    target,
                    &kernel_path(target, kind),
                    &initramfs_path(target, Kernel::Epitaph, kind),
                    &image,
                )?;
                images.push(image);
            }
        }
    }
    Ok(())
}

/// Builds the runner and the test programs, and returns the directory that
/// holds them.
fn build_userspace(target: Target) -> Result<PathBuf, String> {
    let dir = userspace_dir();
    run_command(
        Command::new("cargo").current_dir(&dir).args([
            "build",
            "--release",
            "--locked",
            "--target",
            target.linux_target(),
        ]),
        &format!("build the userspace tests for {}", target.as_str()),
    )?;
    Ok(dir
        .join("target")
        .join(target.linux_target())
        .join("release"))
}

/// `(name in the image, file)` of each of `tests`, whose programs are in
/// `binaries`.
fn files(tests: &[UserTest], binaries: &Path) -> Vec<(String, PathBuf)> {
    tests
        .iter()
        .map(|test| match test {
            UserTest::Program(name) => (name.clone(), binaries.join(name)),
            UserTest::Script(name, path) => (format!("{name}.sh"), path.clone()),
        })
        .collect()
}

fn copy(from: &Path, to: &Path) -> Result<(), String> {
    fs::copy(from, to).map(drop).map_err(|err| {
        format!(
            "failed to copy {} to {}: {err}",
            from.display(),
            to.display()
        )
    })
}
