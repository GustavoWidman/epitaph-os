use std::fs::OpenOptions;
use std::path::Path;

use gpt::disk::LogicalBlockSize;
use gpt::partition_types::Type;

const SECTOR_SIZE: u64 = 512;

/// Writes a protective MBR and a GPT, primary and backup, to the image at
/// `image_path`, with one partition named `name` of type `kind` over the
/// bytes `start..end`, both multiples of the sector size.
pub(crate) fn write_gpt(
    image_path: &Path,
    name: &str,
    kind: Type,
    start: u64,
    end: u64,
) -> Result<(), String> {
    let mut image = OpenOptions::new()
        .read(true)
        .write(true)
        .open(image_path)
        .map_err(|err| format!("failed to open {}: {err}", image_path.display()))?;
    let image_size = image
        .metadata()
        .map_err(|err| format!("failed to stat {}: {err}", image_path.display()))?
        .len();

    let protective_mbr = gpt::mbr::ProtectiveMBR::with_lb_size(
        u32::try_from((image_size / SECTOR_SIZE) - 1).unwrap_or(u32::MAX),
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
        name,
        1,
        start / SECTOR_SIZE,
        (end - start) / SECTOR_SIZE,
        kind,
        0,
    )
    .map_err(|err| {
        format!(
            "failed to add partition {name} to {}: {err}",
            image_path.display()
        )
    })?;
    disk.write()
        .map(|_| ())
        .map_err(|err| format!("failed to write GPT to {}: {err}", image_path.display()))
}
