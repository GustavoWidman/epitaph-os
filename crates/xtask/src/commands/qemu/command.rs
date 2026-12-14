use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::platform::Target;
use crate::utils::{build_dir, image_path_as_str, make_writable, path_as_str, required_env};

pub(super) fn run_qemu(target: Target) -> Result<(), String> {
    let image_path = target.image_path();
    ensure_image_exists(&image_path, target)?;

    let firmware_vars = prepare_firmware_vars(target)?;
    let runtime_image = prepare_runtime_image(target, &image_path)?;
    let status = qemu_command(target, &firmware_vars, &runtime_image)?
        .status()
        .map_err(|err| format!("failed to start qemu for {}: {err}", target.as_str()))?;

    if status.success() {
        Ok(())
    } else {
        Err(format!("qemu exited with {status}"))
    }
}

pub(super) fn prepare_runtime_image(target: Target, source: &Path) -> Result<PathBuf, String> {
    let destination = build_dir(target).join("qemu-epitaph.img");
    if destination.exists() {
        fs::remove_file(&destination)
            .map_err(|err| format!("failed to remove {}: {err}", destination.display()))?;
    }
    fs::copy(source, &destination).map_err(|err| {
        format!(
            "failed to copy {} to {}: {err}",
            source.display(),
            destination.display()
        )
    })?;
    Ok(destination)
}

pub(super) fn prepare_firmware_vars(target: Target) -> Result<PathBuf, String> {
    let destination = build_dir(target).join(target.firmware_vars_name());
    let source = required_env(target.firmware_vars_env())?;
    fs::create_dir_all(build_dir(target))
        .map_err(|err| format!("failed to create {}: {err}", build_dir(target).display()))?;

    if destination.exists() {
        make_writable(&destination)?;
        fs::remove_file(&destination)
            .map_err(|err| format!("failed to remove {}: {err}", destination.display()))?;
    }

    fs::copy(&source, &destination).map_err(|err| {
        format!(
            "failed to copy firmware vars from {} to {}: {err}",
            source.display(),
            destination.display()
        )
    })?;
    make_writable(&destination)?;

    Ok(destination)
}

pub(super) fn qemu_command(
    target: Target,
    firmware_vars: &Path,
    image_path: &Path,
) -> Result<Command, String> {
    match target {
        Target::X86_64 => {
            let mut command = Command::new("qemu-system-x86_64");
            let firmware_code = required_env(target.firmware_code_env())?;
            command.args([
                "-machine",
                "q35",
                "-cpu",
                "qemu64",
                "-m",
                "512M",
                "-serial",
                "stdio",
                "-drive",
                &format!(
                    "if=pflash,format=raw,readonly=on,file={}",
                    path_as_str(&firmware_code)?
                ),
                "-drive",
                &format!("if=pflash,format=raw,file={}", path_as_str(firmware_vars)?),
                "-drive",
                &format!(
                    "if=none,format=raw,file={},id=esp",
                    image_path_as_str(image_path)?
                ),
                "-device",
                "virtio-blk-pci,drive=esp,bootindex=0",
            ]);
            Ok(command)
        }
        Target::Aarch64 => {
            let mut command = Command::new("qemu-system-aarch64");
            let firmware_code = required_env(target.firmware_code_env())?;
            command.args([
                "-machine",
                "virt,gic-version=3",
                "-cpu",
                "cortex-a72",
                "-m",
                "512M",
                "-serial",
                "stdio",
                "-drive",
                &format!(
                    "if=pflash,format=raw,readonly=on,file={}",
                    path_as_str(&firmware_code)?
                ),
                "-drive",
                &format!("if=pflash,format=raw,file={}", path_as_str(firmware_vars)?),
                "-drive",
                &format!(
                    "if=none,format=raw,file={},id=esp",
                    image_path_as_str(image_path)?
                ),
                "-device",
                "virtio-blk-device,drive=esp,bootindex=0",
            ]);
            Ok(command)
        }
    }
}

pub(super) fn boot_timeout() -> Duration {
    env::var("EPITAPH_BOOT_TIMEOUT_SECS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or_else(|| Duration::from_secs(30))
}

fn ensure_image_exists(image_path: &Path, target: Target) -> Result<(), String> {
    if image_path.exists() {
        Ok(())
    } else {
        Err(format!(
            "missing boot image: {}; run image {} first",
            image_path.display(),
            target.as_str()
        ))
    }
}
