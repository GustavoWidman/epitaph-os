//! Builds everything the selected boots need, once, before any boot starts.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use super::catalog::{userspace_dir, Boot, BootKind, Image, Kernel, UserTest};
use crate::commands::build::{build_kernel, build_loader};
use crate::commands::image::assemble;
use crate::initramfs::{build_initramfs, build_test_initramfs};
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
}

fn parts(kind: BootKind) -> (KernelBuild, Initramfs) {
    match kind {
        BootKind::Image(Image::Ktest) => (KernelBuild::Ktest, Initramfs::Default),
        BootKind::Image(Image::User) => (KernelBuild::Default, Initramfs::User),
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

pub(crate) fn initramfs_path(target: Target, kind: BootKind) -> PathBuf {
    match parts(kind).1 {
        Initramfs::Default => target.initramfs_path(),
        Initramfs::User => build_dir(target).join("initramfs-user.cpio"),
    }
}

pub(crate) fn image_path(target: Target, kind: BootKind) -> PathBuf {
    let (kernel, initramfs) = parts(kind);
    let initramfs = match initramfs {
        Initramfs::Default => "default",
        Initramfs::User => "user",
    };
    test_dir(target).join(format!("{}-{initramfs}.img", kernel.as_str()))
}

/// Builds every image `boots` need, with optimized kernels when `release`
/// is set.
pub(crate) fn build(boots: &[Boot], user_tests: &[UserTest], release: bool) -> Result<(), String> {
    let mut targets: Vec<Target> = boots.iter().map(|boot| boot.target).collect();
    targets.sort();
    targets.dedup();
    for target in targets {
        let boots: Vec<&Boot> = boots.iter().filter(|boot| boot.target == target).collect();
        build_initramfs(target)?;
        if boots
            .iter()
            .any(|boot| parts(boot.kind).1 == Initramfs::User)
        {
            build_userspace(target, user_tests)?;
        }

        let epitaph: Vec<BootKind> = boots
            .iter()
            .filter(|boot| boot.kernel == Kernel::Epitaph)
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
                    &initramfs_path(target, kind),
                    &image,
                )?;
                images.push(image);
            }
        }
    }
    Ok(())
}

/// Builds the runner and the test programs, and packs them with the test
/// scripts into the test initramfs.
fn build_userspace(target: Target, tests: &[UserTest]) -> Result<(), String> {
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
    let binaries = dir
        .join("target")
        .join(target.linux_target())
        .join("release");
    let files: Vec<(String, PathBuf)> = tests
        .iter()
        .map(|test| match test {
            UserTest::Program(name) => (name.clone(), binaries.join(name)),
            UserTest::Script(name, path) => (format!("{name}.sh"), path.clone()),
        })
        .collect();
    build_test_initramfs(target, &binaries.join("runner"), &files)?;
    Ok(())
}

fn copy(from: &std::path::Path, to: &std::path::Path) -> Result<(), String> {
    fs::copy(from, to).map(drop).map_err(|err| {
        format!(
            "failed to copy {} to {}: {err}",
            from.display(),
            to.display()
        )
    })
}
