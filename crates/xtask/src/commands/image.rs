use std::path::Path;
use std::{env, fs};

use super::build::{build_kernel, build_loader, Flavor};
use super::package::package;
use crate::disk::{add_esp, build_packages_disk, write_file, ROOT_LABEL};
use crate::elf::loadable_kernel;
use crate::image::{
    copy_into_image, create_esp_layout, create_fat_image, systemd_boot_path, write_loader_configs,
};
use crate::initramfs::{build_disk_initramfs, build_initramfs};
use crate::nix_store::fetch_packages;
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
    write_loader_configs(target, &generated_loader_conf, &generated_entry_conf, None)?;

    copy_into_image(image_path, &generated_loader_conf, "::/loader/loader.conf")?;
    copy_into_image(
        image_path,
        &generated_entry_conf,
        "::/loader/entries/epitaph.conf",
    )?;

    println!("wrote {}", image_path.display());
    Ok(())
}

/// Files on the disk of [`disk`] that mke2fs and mtools make are from then,
/// the first second that FAT has.
const MADE_AT: &str = "315532800";

/// Writes one disk with all that a machine needs to boot into a shell with
/// `packages` of nixpkgs: an ESP and the root of `cargo xtask run --with`. The
/// kernel, the loader and the service manager are those of the directory
/// `given`, as [`package`] makes it, or built if there is none. The same
/// inputs give the same bytes.
pub(crate) fn disk(
    target: Target,
    packages: &[String],
    given: Option<&Path>,
) -> Result<(), String> {
    env::set_var("SOURCE_DATE_EPOCH", MADE_AT);
    let dir = build_dir(target);
    let built = dir.join("package");
    let programs = match given {
        Some(given) => given,
        None => {
            package(target, &[], Flavor::Release, &built)?;
            &built
        }
    };
    let initramfs = build_disk_initramfs(target, "run", &[])?;
    let store = fetch_packages(target, packages)?;
    let manager = programs.join("lib/epitaph/init");
    let image = build_packages_disk(target, &manager, &store, None, None)?;

    let options = format!("root=LABEL={ROOT_LABEL} {}", target.serial_console());
    let loader_conf = dir.join("loader.conf");
    let entry_conf = dir.join("epitaph.conf");
    write_loader_configs(target, &loader_conf, &entry_conf, Some(&options))?;
    // systemd-boot adds what SMBIOS has for the command line to entries of
    // this type alone.
    let entry = fs::read_to_string(&entry_conf)
        .map_err(|err| format!("failed to read {}: {err}", entry_conf.display()))?
        .replace("\nefi ", "\nlinux ");
    write_file(&entry_conf, entry.as_bytes())?;
    let on_esp = |name: &str| format!("/EFI/epitaph/{name}");
    add_esp(
        &image,
        &[
            (
                &systemd_boot_path(target)?,
                &format!("/EFI/BOOT/{}", target.boot_binary_name()),
            ),
            (
                &programs.join("loader.efi"),
                &on_esp(target.loader_binary_name()),
            ),
            (
                &programs.join("kernel.elf"),
                &on_esp(target.kernel_binary_name()),
            ),
            (&initramfs, &on_esp(&target.initramfs_binary_name())),
            (&loader_conf, "/loader/loader.conf"),
            (&entry_conf, "/loader/entries/epitaph.conf"),
        ],
    )?;
    println!("wrote {}", image.display());
    Ok(())
}

/// Writes what the loader needs of `kernel` to `loadable`. The firmware reads
/// the whole file into memory, at no great speed.
pub(super) fn write_loadable(kernel: &Path, loadable: &Path) -> Result<(), String> {
    fs::write(loadable, self::loadable(kernel)?)
        .map_err(|err| format!("failed to write {}: {err}", loadable.display()))
}

/// What a loader needs of `kernel`.
pub(crate) fn loadable(kernel: &Path) -> Result<Vec<u8>, String> {
    let file =
        fs::read(kernel).map_err(|err| format!("failed to read {}: {err}", kernel.display()))?;
    loadable_kernel(&file)
}
