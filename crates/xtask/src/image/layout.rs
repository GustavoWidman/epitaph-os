use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::Command;

use super::config::mtools_image_arg;
use super::copy::copy_into_image;
use crate::utils::{path_as_str, run_command, workspace_root};

pub(crate) fn create_esp_layout(image_path: &Path) -> Result<(), String> {
    let mtools_image = mtools_image_arg(image_path)?;
    for directory in [
        "::/EFI",
        "::/EFI/BOOT",
        "::/EFI/epitaph",
        "::/loader",
        "::/loader/entries",
    ] {
        run_command(
            Command::new("mmd").args(["-i", &mtools_image, directory]),
            &format!("create {directory} in {}", image_path.display()),
        )?;
    }

    Ok(())
}

/// Writes what surtr reads. The kernel gets `options` as its command line.
pub(crate) fn write_loader_configs(
    loader_conf_path: &Path,
    entry_conf_path: &Path,
    has_initramfs: bool,
    options: Option<&str>,
) -> Result<(), String> {
    let mut entry = fs::read_to_string(workspace_root().join("loader/entries/epitaph.conf"))
        .map_err(|err| format!("failed to read loader/entries/epitaph.conf: {err}"))?;
    if has_initramfs {
        entry += "initrd /EFI/epitaph/initramfs.cpio\n";
    }
    if let Some(options) = options {
        entry += &format!("options {options}\n");
    }
    let loader_conf = fs::read_to_string(workspace_root().join("loader").join("loader.conf"))
        .map_err(|err| format!("failed to read loader/loader.conf: {err}"))?;
    fs::write(loader_conf_path, loader_conf)
        .map_err(|err| format!("failed to write {}: {err}", loader_conf_path.display()))?;
    fs::write(entry_conf_path, entry)
        .map_err(|err| format!("failed to write {}: {err}", entry_conf_path.display()))?;
    Ok(())
}

/// Has the boot entry of the image at `image_path` give the kernel
/// `options` as its command line. `scratch` is a directory to stage the
/// entry in.
pub(crate) fn set_kernel_options(
    image_path: &Path,
    options: &str,
    scratch: &Path,
) -> Result<(), String> {
    let staged = scratch.join("epitaph.conf");
    let entry = "::/loader/entries/epitaph.conf";
    run_command(
        Command::new("mcopy")
            .args(["-o", "-i", &mtools_image_arg(image_path)?, entry])
            .arg(path_as_str(&staged)?),
        &format!("copy the boot entry out of {}", image_path.display()),
    )?;
    fs::OpenOptions::new()
        .append(true)
        .open(&staged)
        .and_then(|mut file| writeln!(file, "options {options}"))
        .map_err(|err| format!("failed to write {}: {err}", staged.display()))?;
    copy_into_image(image_path, &staged, entry)
}
