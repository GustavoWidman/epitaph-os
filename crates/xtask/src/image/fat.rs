use std::fs;
use std::fs::{File, OpenOptions};
use std::path::Path;
use std::process::Command;

use gpt::disk::LogicalBlockSize;

use super::config::{mtools_image_arg, ESP_OFFSET_BYTES, IMAGE_SIZE_BYTES};
use crate::utils::run_command;

const SECTOR_SIZE: u64 = 512;
const ESP_END_BYTES: u64 = 65 * 1024 * 1024;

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
    drop(image);

    write_gpt(image_path)?;

    let mtools_image = mtools_image_arg(image_path)?;
    run_command(
        Command::new("mformat").args(["-i", &mtools_image, "-F", "::"]),
        &format!("format {} ESP as FAT", image_path.display()),
    )
}

fn write_gpt(image_path: &Path) -> Result<(), String> {
    let mut image = OpenOptions::new()
        .read(true)
        .write(true)
        .open(image_path)
        .map_err(|err| format!("failed to open {}: {err}", image_path.display()))?;

    let esp_first_lba = ESP_OFFSET_BYTES / SECTOR_SIZE;
    let esp_length_lba = (ESP_END_BYTES - ESP_OFFSET_BYTES) / SECTOR_SIZE;
    let protective_mbr = gpt::mbr::ProtectiveMBR::with_lb_size(
        u32::try_from((IMAGE_SIZE_BYTES / SECTOR_SIZE) - 1).unwrap_or(u32::MAX),
    );
    protective_mbr.overwrite_lba0(&mut image).map_err(|err| {
        format!(
            "failed to write protective MBR to {}: {err}",
            image_path.display()
        )
    })?;

    let mut disk = gpt::GptConfig::new()
        .writable(true)
        .logical_block_size(LogicalBlockSize::Lb512)
        .create_from_device(image, None)
        .map_err(|err| {
            format!(
                "failed to initialize GPT for {}: {err}",
                image_path.display()
            )
        })?;

    disk.add_partition_at(
        "Epitaph ESP",
        1,
        esp_first_lba,
        esp_length_lba,
        gpt::partition_types::EFI,
        0,
    )
    .map_err(|err| {
        format!(
            "failed to add ESP partition to {}: {err}",
            image_path.display()
        )
    })?;
    disk.write()
        .map(|_| ())
        .map_err(|err| format!("failed to write GPT to {}: {err}", image_path.display()))
}
