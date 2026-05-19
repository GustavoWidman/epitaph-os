use std::fs;
use std::fs::File;
use std::path::Path;
use std::process::Command;

use super::config::{mtools_image_arg, IMAGE_SIZE_BYTES};
use crate::utils::{image_path_as_str, run_command};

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
