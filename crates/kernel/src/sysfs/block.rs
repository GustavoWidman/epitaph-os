//! What a disk and a partition have in their directories.

use alloc::{format, string::String};

use abi::{
    loop_device::{LO_FLAGS_AUTOCLEAR, LO_FLAGS_DIRECT_IO, LO_FLAGS_PARTSCAN},
    Errno,
};
use vfs::Result;

use super::file::{count, says, File, Files, Read, Table, Write};
use crate::{
    block::{zram::Zram, BlockDevice, Disk, SECTOR_SIZE},
    fs::pseudo::size,
    mm::PAGE_SIZE,
};

const LOOP: &[File<crate::block::loop_device::Loop>] = &[
    File::name("backing_file", |driver| driver.backing_name()),
    File::text("offset", |driver| line(driver.info()?.lo_offset)),
    File::text("sizelimit", |driver| line(driver.info()?.lo_sizelimit)),
    File::text("autoclear", |driver| {
        line((driver.info()?.lo_flags & LO_FLAGS_AUTOCLEAR != 0).into())
    }),
    File::text("partscan", |driver| {
        line((driver.info()?.lo_flags & LO_FLAGS_PARTSCAN != 0).into())
    }),
    File::text("dio", |driver| {
        line((driver.info()?.lo_flags & LO_FLAGS_DIRECT_IO != 0).into())
    }),
];

const MAPPER: &[File<crate::block::mapper::Mapped>] = &[
    File::text("name", |disk| Ok(format!("{}\n", disk.names().0))),
    File::text("suspended", |disk| line(disk.is_suspended().into())),
    File::text("uuid", |disk| Ok(format!("{}\n", disk.names().1))),
];

/// What a disk in memory has in its own directory.
const IN_MEMORY: &[File<Zram>] = &[
    taking("compact", |disk, _| match disk.is_set_up() {
        true => Ok(()),
        false => Err(Errno::EINVAL),
    }),
    File::setting(
        "comp_algorithm",
        |disk| Ok(disk.algorithms()),
        |disk, text| disk.set_algorithm(str::from_utf8(text).map_err(|_| Errno::EINVAL)?),
    ),
    File::setting(
        "disksize",
        |disk| line(disk.size()),
        |disk, text| disk.set_size(bytes_in(text)?),
    ),
    File::text("initstate", |disk| line(disk.is_set_up().into())),
    File::text("io_stat", |disk| Ok(disk.io_stat())),
    taking("mem_limit", |disk, text| {
        disk.set_limit(bytes_in(text)?);
        Ok(())
    }),
    taking("mem_used_max", |disk, text| match count(text)? {
        0 => {
            disk.forget_most();
            Ok(())
        }
        _ => Err(Errno::EINVAL),
    }),
    File::text("mm_stat", |disk| Ok(disk.mm_stat())),
    taking("reset", |disk, text| match count(text)? {
        0 => Err(Errno::EINVAL),
        _ => disk.reset(),
    }),
];

/// A file that only takes writes.
const fn taking<T>(name: &'static str, write: Write<T>) -> File<T> {
    File {
        name,
        read: Read::Never,
        write: Some(write),
    }
}

/// A size such as `512M`.
fn bytes_in(text: &[u8]) -> Result<u64> {
    let text = str::from_utf8(text).map_err(|_| Errno::EINVAL)?;
    Ok(size(text)?.0)
}

const OWN: &[File<BlockDevice>] = &[
    File::text("alignment_offset", |device| line(device.alignment().into())),
    File::fixed("discard_alignment", "0\n"),
    File::text("inflight", |device| {
        let [reads, writes] = device.stats().inflight();
        Ok(format!("{reads:8} {writes:8}\n"))
    }),
    File::text("ro", |device| line(device.read_only().into())),
    File::text("size", |device| line(device.sectors())),
    File::text("stat", |device| Ok(device.stats().line())),
];

const PARTITION: &[File<BlockDevice>] = &[
    File::text("partition", |device| {
        let partition = device.partition.as_ref().ok_or(Errno::ENODEV)?;
        line(partition.number.into())
    }),
    File::text("start", |device| line(device.start)),
];

const DISK: &[File<Disk>] = &[
    File::fixed("capability", "0\n"),
    File::text("diskseq", |disk| line(disk.diskseq())),
    File::fixed("events", "\n"),
    File::fixed("events_async", "\n"),
    File::fixed("events_poll_msecs", "-1\n"),
    File::fixed("ext_range", "256\n"),
    File::fixed("hidden", "0\n"),
    File::fixed("range", "16\n"),
    File::text("removable", |disk| line(disk.removable().into())),
];

const NAMED: &[File<Disk>] = &[
    File::text("nsid", |disk| line(disk.namespace.unwrap_or(0).into())),
    File::text("wwid", |disk| {
        let name = disk.wwid.as_deref().unwrap_or_default();
        Ok(format!("{name}\n"))
    }),
];

const READ_AHEAD: File<Disk> = File::setting(
    "read_ahead_kb",
    |disk| line(disk.read_ahead() * (PAGE_SIZE as u64 / 1024)),
    |disk, text| {
        let kb = core::str::from_utf8(text)
            .ok()
            .and_then(|s| s.strip_suffix('\n').unwrap_or(s).parse::<u32>().ok())
            .ok_or(Errno::EINVAL)?;
        disk.set_read_ahead(u64::from(kb) / (PAGE_SIZE as u64 / 1024));
        Ok(())
    },
);

/// `queue`: how the disk takes requests.
const QUEUE: &[File<Disk>] = &[
    File::fixed("add_random", "0\n"),
    File::fixed("chunk_sectors", "0\n"),
    File::fixed("dax", "0\n"),
    File::text("discard_granularity", |disk| {
        line(disk.discard_granularity().into())
    }),
    File::text("discard_max_bytes", |disk| line(discard_max(disk))),
    File::text("discard_max_hw_bytes", |disk| line(discard_max(disk))),
    File::fixed("discard_zeroes_data", "0\n"),
    File::text("fua", |disk| line(disk.features().fua.into())),
    File::text("hw_sector_size", |disk| line(disk.logical().into())),
    File::fixed("io_poll", "0\n"),
    File::fixed("io_poll_delay", "-1\n"),
    File::fixed("iostats", "1\n"),
    File::text("dma_alignment", |_| line(SECTOR_SIZE - 1)),
    File::text("logical_block_size", |disk| line(disk.logical().into())),
    File::text("max_discard_segments", |disk| line(disk.discards().into())),
    File::text("max_hw_sectors_kb", |disk| line(largest(disk))),
    File::fixed("max_integrity_segments", "0\n"),
    File::text("max_sectors_kb", |disk| line(largest(disk))),
    File::text("max_segment_size", |disk| {
        line(disk.limits.max_segment_bytes.into())
    }),
    File::text("max_segments", |disk| line(disk.limits.max_segments as u64)),
    File::text("minimum_io_size", |disk| line(disk.physical().into())),
    File::fixed("nomerges", "0\n"),
    File::fixed("nr_zones", "0\n"),
    File::fixed("optimal_io_size", "0\n"),
    File::text("physical_block_size", |disk| line(disk.physical().into())),
    READ_AHEAD,
    File::text("rotational", |disk| line(disk.features().rotational.into())),
    File::fixed("rq_affinity", "1\n"),
    File {
        name: "scheduler",
        read: Read::Fixed("[none]\n"),
        write: Some(|_, text| match says(text, "none") {
            true => Ok(()),
            false => Err(Errno::EINVAL),
        }),
    },
    File::fixed("stable_writes", "0\n"),
    File::text("virt_boundary_mask", |disk| {
        let pages = PAGE_SIZE as u64 - 1;
        line(if disk.limits.whole_pages { pages } else { 0 })
    }),
    File::text("write_cache", |disk| {
        let back = disk.features().flush;
        Ok(if back {
            "write back\n"
        } else {
            "write through\n"
        }
        .into())
    }),
    File::text("write_zeroes_max_bytes", |disk| {
        let most = disk.limits.max_write_zeroes_sectors * SECTOR_SIZE;
        line(if disk.features().write_zeroes {
            most
        } else {
            0
        })
    }),
    File::fixed("zoned", "none\n"),
];

fn line(value: u64) -> Result<String> {
    Ok(format!("{value}\n"))
}

fn discard_max(disk: &Disk) -> u64 {
    match disk.discards() {
        true => disk.limits.max_discard_sectors * SECTOR_SIZE,
        false => 0,
    }
}

/// The largest request, in KiB.
fn largest(disk: &Disk) -> u64 {
    disk.limits.max_sectors * SECTOR_SIZE / 1024
}

/// Calls `then` with the files about `device` that only a disk or a
/// partition has.
pub fn with_files<R>(device: &BlockDevice, then: impl FnOnce(&[&dyn Files]) -> R) -> R {
    let of_device = |files| Table {
        directory: "",
        files,
        of: device,
    };
    let of_disk = |directory, files| Table {
        directory,
        files,
        of: &*device.disk,
    };
    let own = of_device(OWN);
    let holders = of_disk("holders", &[]);
    if device.partition.is_some() {
        return then(&[&own, &of_device(PARTITION), &holders]);
    }
    let named = device.disk.wwid.as_ref().map_or(&[][..], |_| NAMED);
    let loop_files = device
        .disk
        .loop_device()
        .filter(|driver| driver.bound())
        .map(|driver| Table {
            directory: "loop",
            files: LOOP,
            of: &**driver,
        });
    let mapper_files = device.disk.mapped().map(|driver| Table {
        directory: "dm",
        files: MAPPER,
        of: &**driver,
    });
    let in_memory = device.disk.in_memory().map(|driver| Table {
        directory: "",
        files: IN_MEMORY,
        of: &**driver,
    });
    let extra = loop_files.as_ref().map(|files| files as &dyn Files);
    let extra = extra.or(mapper_files.as_ref().map(|files| files as &dyn Files));
    let extra = extra.or(in_memory.as_ref().map(|files| files as &dyn Files));
    let disk = of_disk("", DISK);
    let names = of_disk("", named);
    let queue = of_disk("queue", QUEUE);
    let slaves = of_disk("slaves", &[]);
    let bdi = of_disk("bdi", &[READ_AHEAD]);
    match extra {
        None => then(&[&own, &disk, &names, &queue, &bdi, &holders, &slaves]),
        Some(extra) => then(&[&own, &disk, &names, &queue, &bdi, &holders, &slaves, extra]),
    }
}
