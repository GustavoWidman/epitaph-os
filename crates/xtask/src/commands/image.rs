use std::fs;
use std::path::Path;

use super::build::{build_kernel, build_loader, Flavor};
use crate::elf::loadable_kernel;
use crate::image::{
    copy_into_image, create_esp_layout, create_fat_image, systemd_boot_path, write_loader_configs,
};
use crate::initramfs::build_initramfs;
use crate::platform::Target;
use crate::utils::build_dir;

pub(crate) fn image(target: Target, flavor: Flavor) -> Result<(), String> {
    let initramfs = build_initramfs(target)?;
    image_with(target, flavor, &initramfs)
}

/// Builds the image of `target` with a kernel of `flavor` that boots
/// `initramfs`.
pub(crate) fn image_with(target: Target, flavor: Flavor, initramfs: &Path) -> Result<(), String> {
    build_kernel(target, &[], flavor, &[])?;
    build_loader(target)?;
    assemble(
        target,
        &target.kernel_output_path(flavor),
        Some(initramfs),
        &target.image_path(),
    )
}

/// Writes a bootable image of `kernel` and `initramfs`. The loader must be
/// built already.
pub(crate) fn assemble(
    target: Target,
    kernel: &Path,
    initramfs: Option<&Path>,
    image_path: &Path,
) -> Result<(), String> {
    let build_dir = build_dir(target);
    fs::create_dir_all(&build_dir)
        .map_err(|err| format!("failed to create {}: {err}", build_dir.display()))?;

    let loadable = build_dir.join(target.kernel_binary_name());
    write_loadable(kernel, &loadable)?;
    let systemd_boot = systemd_boot_path(target)?;
    let files = [
        systemd_boot.as_path(),
        &target.loader_output_path(),
        &loadable,
    ];
    let mut content_bytes = 0;
    for file in files.into_iter().chain(initramfs) {
        content_bytes += fs::metadata(file)
            .map_err(|err| format!("failed to stat {}: {err}", file.display()))?
            .len();
    }
    create_fat_image(image_path, content_bytes)?;
    create_esp_layout(image_path)?;

    copy_into_image(
        image_path,
        &systemd_boot,
        &format!("::/EFI/BOOT/{}", target.boot_binary_name()),
    )?;
    copy_into_image(
        image_path,
        &target.loader_output_path(),
        &format!("::/EFI/epitaph/{}", target.loader_binary_name()),
    )?;
    copy_into_image(
        image_path,
        &loadable,
        &format!("::/EFI/epitaph/{}", target.kernel_binary_name()),
    )?;
    if let Some(initramfs) = initramfs {
        copy_into_image(
            image_path,
            initramfs,
            &format!("::/EFI/epitaph/{}", target.initramfs_binary_name()),
        )?;
    }

    let generated_loader_conf = build_dir.join("loader.conf");
    let generated_entry_conf = build_dir.join("epitaph.conf");
    write_loader_configs(target, &generated_loader_conf, &generated_entry_conf)?;

    copy_into_image(image_path, &generated_loader_conf, "::/loader/loader.conf")?;
    copy_into_image(
        image_path,
        &generated_entry_conf,
        "::/loader/entries/epitaph.conf",
    )?;

    println!("wrote {}", image_path.display());
    Ok(())
}

/// Writes what the loader needs of `kernel` to `loadable`. The firmware reads
/// the whole file into memory, at no great speed.
pub(super) fn write_loadable(kernel: &Path, loadable: &Path) -> Result<(), String> {
    let file =
        fs::read(kernel).map_err(|err| format!("failed to read {}: {err}", kernel.display()))?;
    fs::write(loadable, loadable_kernel(&file)?)
        .map_err(|err| format!("failed to write {}: {err}", loadable.display()))
}
