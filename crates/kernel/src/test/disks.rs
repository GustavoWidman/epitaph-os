//! The drivers of virtio-scsi and NVMe disks, on a disk of each that xtask
//! gives the machine: 16 MiB that read as zeros.

use alloc::{sync::Arc, vec::Vec};

use abi::Errno;

use super::{check, Test, TestResult};
use crate::{
    block::{self, watchdog, Batch, BlockDevice, Op, Segment, SECTOR_SIZE},
    mm::{frame, PAGE_SIZE},
};

pub(super) const TESTS: &[Test] = &[
    ("names_and_sizes", names_and_sizes),
    ("a_lost_command_is_sent_again", a_lost_command_is_sent_again),
    (
        "a_command_lost_every_time_fails",
        a_command_lost_every_time_fails,
    ),
];

const PAGE_SECTORS: u64 = PAGE_SIZE as u64 / SECTOR_SIZE;

fn disk(name: &str) -> Result<Arc<BlockDevice>, &'static str> {
    let mut devices = block::devices().into_iter();
    devices
        .find(|device| device.name == name)
        .ok_or("a disk is missing")
}

fn disks() -> Result<[Arc<BlockDevice>; 2], &'static str> {
    Ok([disk("sda")?, disk("nvme0n1")?])
}

fn names_and_sizes() -> TestResult {
    for (disk, (major, minor)) in disks()?.iter().zip([(8, 0), (259, 0)]) {
        check(
            (disk.dev.major, disk.dev.minor) == (major, minor),
            "a disk has another number",
        )?;
        check(disk.bytes() == 16 << 20, "a disk has another size")?;
        check(disk.disk.sector_size == 512, "a disk has another block")?;
        check(!disk.read_only(), "a disk is read-only")?;
    }
    Ok(())
}

/// Reads a page from each disk into memory that holds something else,
/// having the drivers lose `lose` commands in all, and returns how each
/// read ended.
fn read_losing(lose: u32) -> Result<Vec<Result<(), Errno>>, &'static str> {
    let disks = disks()?;
    let memory = frame::alloc_zeroed_frames(1).ok_or("no frames")?;
    let start = memory.to_virt().as_ptr::<u8>();
    // SAFETY: both frames are this function's until it frees them.
    unsafe { core::ptr::write_bytes(start, 0xa5, 2 * PAGE_SIZE) };
    watchdog::LOSE.store(lose, core::sync::atomic::Ordering::SeqCst);
    let mut reads = Vec::new();
    for (index, disk) in disks.iter().enumerate() {
        let segment = Segment {
            phys: memory.as_u64() + (index * PAGE_SIZE) as u64,
            len: PAGE_SIZE as u32,
        };
        let mut batch = Batch::new(disk);
        let pushed = batch.push(Op::Read, PAGE_SECTORS, PAGE_SECTORS, Some(segment));
        pushed.map_err(|_| "a read was refused")?;
        reads.push(batch.submit());
    }
    let ended: Vec<_> = reads.iter().map(|read| read.wait()).collect();
    watchdog::LOSE.store(0, core::sync::atomic::Ordering::SeqCst);
    // SAFETY: as above, and the disks are done with them.
    let bytes = unsafe { core::slice::from_raw_parts(start, 2 * PAGE_SIZE) };
    let filled = bytes
        .chunks(PAGE_SIZE)
        .zip(&ended)
        .all(|(page, ended)| ended.is_err() || page.iter().all(|&byte| byte == 0));
    frame::free_frames(memory, 1);
    check(filled, "a read that succeeds leaves the memory as it was")?;
    Ok(ended)
}

fn a_lost_command_is_sent_again() -> TestResult {
    check(
        read_losing(0)? == [Ok(()), Ok(())],
        "a read fails without trouble",
    )?;
    check(
        read_losing(2)? == [Ok(()), Ok(())],
        "a read fails for one lost command",
    )?;
    check(
        read_losing(0)? == [Ok(()), Ok(())],
        "a read fails after a reset",
    )
}

fn a_command_lost_every_time_fails() -> TestResult {
    check(
        read_losing(u32::MAX)? == [Err(Errno::EIO), Err(Errno::EIO)],
        "a read the disk never saw succeeds",
    )?;
    check(
        read_losing(0)? == [Ok(()), Ok(())],
        "a disk does not work after a read that failed",
    )
}
