use std::fs;
use std::fs::File;
use std::path::Path;
use std::process::Command;

use crate::targets::Target;
use crate::util::{image_path_as_str, path_as_str, required_env, run_command};

const ESP_OFFSET_BYTES: u64 = 1024 * 1024;
const IMAGE_SIZE_BYTES: u64 = 72 * 1024 * 1024;

pub(crate) fn create_fat_image(image_path: &Path) -> Result<(), String> {
    if let Some(parent) = image_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create {}: {err}", parent.display()))?;
    }

    let image = File::create(image_path)
        .map_err(|err| format!("failed to create {}: {err}", image_path.display()))?;
    image
        .set_len(IMAGE_SIZE_BYTES)
        .map_err(|err| format!("failed to size {}: {err}", image_path.display()))?;

    run_command(
        Command::new("parted").args([
            "-s",
            image_path_as_str(image_path)?,
            "mklabel",
            "gpt",
            "mkpart",
            "ESP",
            "fat32",
            "1MiB",
            "65MiB",
            "set",
            "1",
            "esp",
            "on",
        ]),
        &format!("partition {} with an ESP", image_path.display()),
    )?;

    let mtools_image = mtools_image_arg(image_path)?;
    run_command(
        Command::new("mformat").args(["-i", &mtools_image, "-F", "::"]),
        &format!("format {} ESP as FAT", image_path.display()),
    )
}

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
) -> Result<(), String> {
    let loader_conf = fs::read_to_string("loader/loader.conf")
        .map_err(|err| format!("failed to read loader/loader.conf: {err}"))?;
    let entry_template = fs::read_to_string("loader/entries/epitaph.conf")
        .map_err(|err| format!("failed to read loader/entries/epitaph.conf: {err}"))?;
    let entry_conf = entry_template.replace("$arch", target.as_str());

    fs::write(loader_conf_path, loader_conf)
        .map_err(|err| format!("failed to write {}: {err}", loader_conf_path.display()))?;
    fs::write(entry_conf_path, entry_conf)
        .map_err(|err| format!("failed to write {}: {err}", entry_conf_path.display()))?;
    Ok(())
}

pub(crate) fn copy_into_image(
    image_path: &Path,
    source: &Path,
    destination: &str,
) -> Result<(), String> {
    let mtools_image = mtools_image_arg(image_path)?;
    run_command(
        Command::new("mcopy").args(["-i", &mtools_image, "-o", path_as_str(source)?, destination]),
        &format!("copy {} to {}", source.display(), destination),
    )
}

pub(crate) fn systemd_boot_path(target: Target) -> Result<std::path::PathBuf, String> {
    required_env(target.systemd_boot_env())
}

fn mtools_image_arg(image_path: &Path) -> Result<String, String> {
    Ok(format!(
        "{}@@{}",
        image_path_as_str(image_path)?,
        ESP_OFFSET_BYTES
    ))
}
