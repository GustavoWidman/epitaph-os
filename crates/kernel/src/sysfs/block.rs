//! What a disk and a partition have in their directories.

use alloc::{format, string::String};
use core::sync::atomic::{AtomicU64, Ordering};

use abi::{
    loop_device::{LO_FLAGS_AUTOCLEAR, LO_FLAGS_DIRECT_IO, LO_FLAGS_PARTSCAN},
    Errno,
};
use vfs::Result;

use super::file::{says, File, Files, Read, Table};
use crate::{
    block::{BlockDevice, Disk, SECTOR_SIZE},
    mm::PAGE_SIZE,
};

const LOOP: &[File<crate::block::loop_device::Loop>] = &[
    File::text("backing_file", |driver| driver.backing_name()),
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

const OWN: &[File<BlockDevice>] = &[
    File::fixed("alignment_offset", "0\n"),
    File::fixed("discard_alignment", "0\n"),
    File::fixed("inflight", "       0        0\n"),
    File::text("ro", |device| line(device.read_only().into())),
    File::text("size", |device| line(device.sectors())),
    File::text("stat", |device| Ok(requests(device))),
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
    File::fixed("removable", "0\n"),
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
            .and_then(|s| s.trim().parse::<u64>().ok())
            .ok_or(Errno::EINVAL)?;
        disk.set_read_ahead(kb / (PAGE_SIZE as u64 / 1024))
    },
);

/// `queue`: how the disk takes requests.
const QUEUE: &[File<Disk>] = &[
    File::fixed("add_random", "0\n"),
    File::fixed("chunk_sectors", "0\n"),
    File::fixed("dax", "0\n"),
    File::text("discard_granularity", |disk| {
        let block = u64::from(disk.logical());
        line(if disk.features.discard { block } else { 0 })
    }),
    File::text("discard_max_bytes", |disk| line(discard_max(disk))),
    File::text("discard_max_hw_bytes", |disk| line(discard_max(disk))),
    File::fixed("discard_zeroes_data", "0\n"),
    File::text("fua", |disk| line(disk.features.fua.into())),
    File::text("hw_sector_size", |disk| line(disk.logical().into())),
    File::fixed("io_poll", "0\n"),
    File::fixed("io_poll_delay", "-1\n"),
    File::fixed("iostats", "1\n"),
    File::text("dma_alignment", |_| line(SECTOR_SIZE - 1)),
    File::text("logical_block_size", |disk| line(disk.logical().into())),
    File::text("max_discard_segments", |disk| {
        line(disk.features.discard.into())
    }),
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
    File::text("rotational", |disk| line(disk.features.rotational.into())),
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
        let back = disk.features.flush;
        Ok(if back {
            "write back\n"
        } else {
            "write through\n"
        }
        .into())
    }),
    File::text("write_zeroes_max_bytes", |disk| {
        let most = disk.limits.max_write_zeroes_sectors * SECTOR_SIZE;
        line(if disk.features.write_zeroes { most } else { 0 })
    }),
    File::fixed("zoned", "none\n"),
];

fn line(value: u64) -> Result<String> {
    Ok(format!("{value}\n"))
}

fn discard_max(disk: &Disk) -> u64 {
    match disk.features.discard {
        true => disk.limits.max_discard_sectors * SECTOR_SIZE,
        false => 0,
    }
}

/// The largest request, in KiB.
fn largest(disk: &Disk) -> u64 {
    disk.limits.max_sectors * SECTOR_SIZE / 1024
}

/// The requests sent, of reads, writes and discards how many, how many were
/// merged, their sectors and the time they took, and of flushes how many
/// and the time. Nothing here counts the zeros.
fn requests(device: &BlockDevice) -> String {
    let stats = device.stats();
    let count = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
    let [reads, read_sectors] = [&stats.reads, &stats.read_sectors].map(count);
    let [writes, write_sectors] = [&stats.writes, &stats.write_sectors].map(count);
    let [discards, discarded] = [&stats.discards, &stats.discard_sectors].map(count);
    let flushes = count(&stats.flushes);
    let busy = if device.partition.is_none() {
        device.disk.busy_ms()
    } else {
        0
    };
    format!(
        "{reads:8} {0:8} {read_sectors:8} {0:8} {writes:8} {0:8} {write_sectors:8} {0:8} \
         {0:8} {busy:8} {0:8} {discards:8} {0:8} {discarded:8} {0:8} {flushes:8} {0:8}\n",
        0
    )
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
    let disk = of_disk("", DISK);
    let names = of_disk("", named);
    let queue = of_disk("queue", QUEUE);
    let slaves = of_disk("slaves", &[]);
    let bdi = of_disk("bdi", &[READ_AHEAD]);
    match loop_files {
        None => then(&[&own, &disk, &names, &queue, &bdi, &holders, &slaves]),
        Some(extra) => then(&[&own, &disk, &names, &queue, &bdi, &holders, &slaves, &extra]),
    }
}
