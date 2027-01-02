use std::path::Path;
use std::{env, fs};

use super::build::{build_kernel, program_of, Compilers, Flavor};
use super::package::package;
use crate::disk::{add_esp, build_packages_disk, ROOT_LABEL};
use crate::image::{
    copy_into_image, create_esp_layout, create_fat_image, surtr_path, write_loader_configs,
};
use crate::initramfs::{build_disk_initramfs, build_initramfs};
use crate::nix_store::fetch_packages;
use crate::platform::Target;
use crate::utils::{build_dir, sync};

pub(crate) fn image(target: Target, flavor: Flavor) -> Result<(), String> {
    let initramfs = build_initramfs(&Compilers::new(target, Flavor::Release))?;
    image_with(target, flavor, &initramfs)
}

/// Builds the image of `target` with a kernel of `flavor` that boots
/// `initramfs`.
pub(crate) fn image_with(target: Target, flavor: Flavor, initramfs: &Path) -> Result<(), String> {
    let kernel = build_kernel(target, flavor)?;
    assemble(
        target,
        &program_of(&kernel),
        Some(initramfs),
        &target.image_path(),
    )
}

/// Writes a bootable image of `program`, which has the kernel in it, and
/// `initramfs`.
pub(crate) fn assemble(
    target: Target,
    program: &Path,
    initramfs: Option<&Path>,
    image_path: &Path,
) -> Result<(), String> {
    let build_dir = build_dir(target);
    fs::create_dir_all(&build_dir)
        .map_err(|err| format!("failed to create {}: {err}", build_dir.display()))?;

    let surtr = surtr_path(target)?;
    let files = [surtr.as_path(), program];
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
        &surtr,
        &format!("::/EFI/BOOT/{}", target.boot_binary_name()),
    )?;
    copy_into_image(image_path, program, "::/EFI/epitaph/kernel.efi")?;
    if let Some(initramfs) = initramfs {
        copy_into_image(image_path, initramfs, "::/EFI/epitaph/initramfs.cpio")?;
    }

    let generated_loader_conf = build_dir.join("loader.conf");
    let generated_entry_conf = build_dir.join("epitaph.conf");
    write_loader_configs(
        &generated_loader_conf,
        &generated_entry_conf,
        initramfs.is_some(),
        None,
    )?;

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
/// kernel and the service manager are those of the directory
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
            package(&Compilers::new(target, Flavor::Release), &[], &built)?;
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
    write_loader_configs(&loader_conf, &entry_conf, true, Some(&options))?;
    add_esp(
        &image,
        &[
            (
                &surtr_path(target)?,
                &format!("/EFI/BOOT/{}", target.boot_binary_name()),
            ),
            (&programs.join("kernel"), "/EFI/epitaph/kernel.efi"),
            (&initramfs, "/EFI/epitaph/initramfs.cpio"),
            (&loader_conf, "/loader/loader.conf"),
            (&entry_conf, "/loader/entries/epitaph.conf"),
        ],
    )?;
    sync(&image)?;
    println!("wrote {}", image.display());
    Ok(())
}
