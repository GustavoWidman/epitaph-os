use std::fs;
use std::fs::File;
use std::path::Path;
use std::process::Command;

use super::config::{layout, mtools_image_arg, ESP_OFFSET_BYTES};
use super::gpt::{write_gpt, Partition};
use crate::utils::run_command;

/// Creates a GPT image with one FAT ESP large enough for files of
/// `content_bytes` in all.
pub(crate) fn create_fat_image(image_path: &Path, content_bytes: u64) -> Result<(), String> {
    let (esp_end, image_size) = layout(content_bytes);
    if let Some(parent) = image_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create {}: {err}", parent.display()))?;
    }

    let image = File::create(image_path)
        .map_err(|err| format!("failed to create {}: {err}", image_path.display()))?;
    image
        .set_len(image_size)
        .map_err(|err| format!("failed to size {}: {err}", image_path.display()))?;
    drop(image);

    let esp = Partition {
        name: "Epitaph ESP",
        kind: gpt::partition_types::EFI,
        start: ESP_OFFSET_BYTES,
        end: esp_end,
        guid: None,
    };
    write_gpt(image_path, 512, None, &[esp])?;

    let mtools_image = mtools_image_arg(image_path)?;
    run_command(
        Command::new("mformat").args(["-i", &mtools_image, "-F", "::"]),
        &format!("format {} ESP as FAT", image_path.display()),
    )
}
