use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::image::{
    copy_into_image, create_esp_layout, create_fat_image, systemd_boot_path, write_loader_configs,
};
use crate::qemu::{
    prepare_firmware_vars, prepare_runtime_image, qemu_command, wait_for_boot_message,
};
use crate::targets::Target;
use crate::util::{build_dir, run_command};

pub(crate) fn build(target: Target) -> Result<(), String> {
    run_command(
        Command::new("cargo").args(["build", "-p", "kernel", "--target", target.kernel_target()]),
        &format!("build kernel for {}", target.as_str()),
    )
}

pub(crate) fn image(target: Target) -> Result<(), String> {
    build_loader(target)?;

    let build_dir = build_dir(target);
    fs::create_dir_all(&build_dir)
        .map_err(|err| format!("failed to create {}: {err}", build_dir.display()))?;

    let image_path = target.image_path();
    create_fat_image(&image_path)?;
    create_esp_layout(&image_path)?;

    let systemd_boot = systemd_boot_path(target)?;
    copy_into_image(
        &image_path,
        &systemd_boot,
        &format!("::/EFI/BOOT/{}", target.boot_binary_name()),
    )?;
    copy_into_image(
        &image_path,
        &target.loader_output_path(),
        &format!("::/EFI/epitaph/{}", target.loader_binary_name()),
    )?;

    let generated_loader_conf = build_dir.join("loader.conf");
    let generated_entry_conf = build_dir.join("epitaph.conf");
    write_loader_configs(target, &generated_loader_conf, &generated_entry_conf)?;

    copy_into_image(&image_path, &generated_loader_conf, "::/loader/loader.conf")?;
    copy_into_image(
        &image_path,
        &generated_entry_conf,
        "::/loader/entries/epitaph.conf",
    )?;

    println!("wrote {}", image_path.display());
    Ok(())
}

pub(crate) fn flash(target: Target, destination: &str, force: bool) -> Result<(), String> {
    let image_path = target.image_path();
    if !image_path.exists() {
        return Err(format!(
            "missing boot image: {}; run image {} first",
            image_path.display(),
            target.as_str()
        ));
    }

    if destination.starts_with("/dev/") && !force {
        return Err(format!(
            "refusing to write {} without --force; flash to a regular file or rerun with explicit approval",
            destination
        ));
    }

    let destination_path = PathBuf::from(destination);
    if destination_path.is_dir() {
        return Err(format!(
            "destination is a directory: {}",
            destination_path.display()
        ));
    }

    if let Some(parent) = destination_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|err| format!("failed to create {}: {err}", parent.display()))?;
        }
    }

    if destination.starts_with("/dev/") {
        eprintln!(
            "warning: writing {} to {}",
            image_path.display(),
            destination
        );
    }

    fs::copy(&image_path, &destination_path).map_err(|err| {
        format!(
            "failed to copy {} to {}: {err}",
            image_path.display(),
            destination_path.display()
        )
    })?;

    println!(
        "copied {} to {}",
        image_path.display(),
        destination_path.display()
    );
    Ok(())
}

pub(crate) fn run_qemu(target: Target) -> Result<(), String> {
    ensure_image_exists(target)?;

    let firmware_vars = prepare_firmware_vars(target)?;
    let runtime_image = prepare_runtime_image(target)?;
    let status = qemu_command(target, &firmware_vars, &runtime_image)?
        .status()
        .map_err(|err| format!("failed to start qemu for {}: {err}", target.as_str()))?;

    if status.success() {
        Ok(())
    } else {
        Err(format!("qemu exited with {status}"))
    }
}

pub(crate) fn test_boot(target: Target) -> Result<(), String> {
    ensure_image_exists(target)?;

    let firmware_vars = prepare_firmware_vars(target)?;
    let runtime_image = prepare_runtime_image(target)?;
    let mut command = qemu_command(target, &firmware_vars, &runtime_image)?;
    command.args(["-display", "none", "-no-reboot", "-no-shutdown"]);
    command.stdout(Stdio::piped()).stderr(Stdio::piped());

    let child = command.spawn().map_err(|err| {
        format!(
            "failed to start qemu boot test for {}: {err}",
            target.as_str()
        )
    })?;

    wait_for_boot_message(child, Duration::from_secs(8))
}

fn build_loader(target: Target) -> Result<(), String> {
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

fn ensure_image_exists(target: Target) -> Result<(), String> {
    let image_path = target.image_path();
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
