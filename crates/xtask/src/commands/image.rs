use std::fs;

use super::build::{build, build_kernel, build_loader};
use crate::image::{
    copy_into_image, create_esp_layout, create_fat_image, systemd_boot_path, write_loader_configs,
};
use crate::initramfs::build_initramfs;
use crate::platform::Target;
use crate::utils::build_dir;

pub(crate) fn image(target: Target) -> Result<(), String> {
    image_with_features(target, target.image_path(), &[])
}

pub(crate) fn image_with_features(
    target: Target,
    image_path: std::path::PathBuf,
    features: &[&str],
) -> Result<(), String> {
    if features.is_empty() {
        build(target)?;
    } else {
        build_kernel(target, features)?;
    }
    build_loader(target)?;
    let initramfs = build_initramfs(target)?;

    let build_dir = build_dir(target);
    fs::create_dir_all(&build_dir)
        .map_err(|err| format!("failed to create {}: {err}", build_dir.display()))?;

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
    copy_into_image(
        &image_path,
        &target.kernel_output_path(),
        &format!("::/EFI/epitaph/{}", target.kernel_binary_name()),
    )?;
    copy_into_image(
        &image_path,
        &initramfs,
        &format!("::/EFI/epitaph/{}", target.initramfs_binary_name()),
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
