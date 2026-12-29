//! How many disks may be made of each other.

use alloc::{collections::BTreeMap, format, string::String, sync::Arc, vec::Vec};

use abi::Errno;
use handover::{
    stack::{lower_first, MOST_ON_EACH_OTHER},
    Record, Why,
};
use vfs::Dev;

use super::{mapper, Backend, BlockDevice, Disk};
use crate::{kexec::programs::refused, log};

/// The most mapped and loop disks on top of each other. A mapped disk sends
/// its requests on from its caller's stack, where each takes less than 400
/// bytes and the lowest up to 1.5 KiB. With this many that is 3.3 KiB, and the
/// deepest callers leave 5 KiB ([`crate::mm::stack::TASK_STACK_PAGES`]).
pub(crate) const MOST: usize = 6;
// What the next kernel takes is what this one lets programs make.
const _: () = assert!(MOST == MOST_ON_EACH_OTHER as usize);

/// Which disk `disk` is, if it is made of others or of a file.
fn made(disk: &Disk) -> Option<usize> {
    match &disk.driver {
        Backend::Hardware(_) => None,
        Backend::File(driver) => Some(Arc::as_ptr(driver).addr()),
        Backend::Mapped(driver) => Some(Arc::as_ptr(driver).addr()),
    }
}

/// `EMLINK` if more than [`MOST`] disks were on top of each other once the
/// driver at `own` has its disk on `below`, whether what is too much is below
/// it or above. The caller holds [`super::loop_device::ATTACH`], and knows
/// that this makes no circle.
pub(super) fn check(own: usize, below: &[Arc<BlockDevice>]) -> Result<(), Errno> {
    let on = |lowers: &[Arc<BlockDevice>]| -> Vec<usize> {
        lowers
            .iter()
            .filter_map(|lower| made(&lower.disk))
            .collect()
    };
    let mut all = BTreeMap::new();
    for device in super::devices() {
        if let Some(disk) = made(&device.disk) {
            // A loop disk without a file is on nothing.
            let lowers = device.disk.below().unwrap_or_default();
            all.insert(disk, on(&lowers));
        }
    }
    all.insert(own, on(below));

    // Each round has the depth right for the disks that are one deeper.
    let mut depths: BTreeMap<usize, usize> = all.keys().map(|&disk| (disk, 1)).collect();
    for _ in 0..MOST {
        for (disk, lowers) in &all {
            let deepest = lowers.iter().filter_map(|lower| depths.get(lower)).max();
            let depth = 1 + deepest.copied().unwrap_or(0);
            depths.insert(*disk, depth);
        }
    }
    if depths.values().all(|&depth| depth <= MOST) {
        return Ok(());
    }
    log!(
        Warning,
        "Epitaph refuses to stack more than {MOST} mapped and loop disks"
    );
    Err(Errno::EMLINK)
}

/// Fails, and says why, unless the next kernel can make the disks of `record`
/// one after the other.
pub(crate) fn has_order(record: &Record) -> Result<(), Errno> {
    lower_first(record).map(drop).map_err(|none| {
        let (disk, why) = (name_in(record, none.device), none.why);
        match why {
            Why::NoMemory => Errno::ENOMEM,
            why => refused(&format_args!("disks: {disk}: {why}")),
        }
    })
}

/// What messages call the disk with the number `device` in `record`.
pub(crate) fn name_in(record: &Record, device: u64) -> String {
    let dev = Dev::decode(device);
    let mut mapped = record.mapped_disks.iter();
    if let Some(disk) = mapped.find(|disk| disk.device == device) {
        return mapper::record::called(dev, &disk.name.0);
    }
    match super::device(dev) {
        Some(device) => device.name.clone(),
        None => format!("{}:{}", dev.major, dev.minor),
    }
}
