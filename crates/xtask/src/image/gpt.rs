use std::fs::OpenOptions;
use std::path::Path;

use gpt::disk::LogicalBlockSize;
use gpt::partition_types::Type;

/// A partition to write into a GPT.
pub(crate) struct Partition<'a> {
    pub(crate) name: &'a str,
    pub(crate) kind: Type,
    /// The bytes it covers, a whole number of logical blocks.
    pub(crate) start: u64,
    pub(crate) end: u64,
    /// Its own GUID; a random one if not given.
    pub(crate) guid: Option<&'a str>,
}

/// Writes a protective MBR and a GPT, primary and backup, that holds
/// `partitions` in order to the image at `image_path`, for a disk with logical blocks
/// of `block` bytes: 512 or 4096. `guid` is the disk's own; a random one if not given.
pub(crate) fn write_gpt(
    image_path: &Path,
    block: u64,
    guid: Option<&str>,
    partitions: &[Partition],
) -> Result<(), String> {
    let failed = |what: &str, err: &dyn std::fmt::Display| {
        format!("failed to {what} {}: {err}", image_path.display())
    };
    let mut image = OpenOptions::new()
        .read(true)
        .write(true)
        .open(image_path)
        .map_err(|err| failed("open", &err))?;
    let image_size = image.metadata().map_err(|err| failed("stat", &err))?.len();

    let protective_mbr = gpt::mbr::ProtectiveMBR::with_lb_size(
        u32::try_from((image_size / block) - 1).unwrap_or(u32::MAX),
    );
    protective_mbr
        .overwrite_lba0(&mut image)
        .map_err(|err| failed("write a protective MBR to", &err))?;

    let block_size = match block {
        512 => LogicalBlockSize::Lb512,
        4096 => LogicalBlockSize::Lb4096,
        _ => return Err(format!("no GPT has logical blocks of {block} bytes")),
    };
    let guid = guid
        .map(str::parse)
        .transpose()
        .map_err(|err| failed("name the disk of", &err))?;
    let mut disk = gpt::GptConfig::new()
        .writable(true)
        .logical_block_size(block_size)
        .create_from_device(image, guid)
        .map_err(|err| failed("initialize the GPT of", &err))?;
    for (number, partition) in (1..).zip(partitions) {
        disk.add_partition_at(
            partition.name,
            number,
            partition.start / block,
            (partition.end - partition.start) / block,
            partition.kind.clone(),
            0,
        )
        .map_err(|err| failed("add a partition to", &err))?;
    }
    let mut table = disk.partitions().clone();
    for (number, partition) in (1..).zip(partitions) {
        if let Some(guid) = partition.guid {
            table
                .get_mut(&number)
                .expect("the partition was just added")
                .part_guid = guid
                .parse()
                .map_err(|err| failed("name a partition of", &err))?;
        }
    }
    disk.update_partitions(table)
        .map_err(|err| failed("name the partitions of", &err))?;
    disk.write()
        .map(|_| ())
        .map_err(|err| failed("write the GPT of", &err))
}
