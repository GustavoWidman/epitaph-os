use std::fs;
use std::path::Path;
use std::process::Command;

use super::config::mtools_image_arg;
use super::copy::copy_into_image;
use crate::platform::Target;
use crate::utils::{run_command, workspace_root};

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

pub(crate) fn write_loader_configs(
    target: Target,
    loader_conf_path: &Path,
    entry_conf_path: &Path,
    options: Option<&str>,
) -> Result<(), String> {
    let entry_conf = entry_config(target, options)?;
    let loader_conf = fs::read_to_string(workspace_root().join("loader").join("loader.conf"))
        .map_err(|err| format!("failed to read loader/loader.conf: {err}"))?;
    fs::write(loader_conf_path, loader_conf)
        .map_err(|err| format!("failed to write {}: {err}", loader_conf_path.display()))?;
    fs::write(entry_conf_path, entry_conf)
        .map_err(|err| format!("failed to write {}: {err}", entry_conf_path.display()))?;
    Ok(())
}

/// The boot entry of Epitaph for `target`, which gives the kernel `options`
/// as its command line.
fn entry_config(target: Target, options: Option<&str>) -> Result<String, String> {
    let entries = workspace_root().join("loader").join("entries");
    let template = fs::read_to_string(entries.join("epitaph.conf"))
        .map_err(|err| format!("failed to read loader/entries/epitaph.conf: {err}"))?;
    let mut entry = template.replace("$arch", target.as_str());
    if let Some(options) = options {
        entry += &format!("options {options}\n");
    }
    Ok(entry)
}

/// Has the boot entry of the image at `image_path` give the kernel
/// `options` as its command line. `scratch` is a directory to stage the
/// entry in.
pub(crate) fn set_kernel_options(
    target: Target,
    image_path: &Path,
    options: &str,
    scratch: &Path,
) -> Result<(), String> {
    let staged = scratch.join("epitaph.conf");
    let entry = entry_config(target, Some(options))?;
    fs::write(&staged, entry)
        .map_err(|err| format!("failed to write {}: {err}", staged.display()))?;
    copy_into_image(image_path, &staged, "::/loader/entries/epitaph.conf")
}
