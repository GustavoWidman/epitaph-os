//! The `io` controller: what each group read from the disks and wrote to them.
//!
//! The counters are at the disks, a table for each CPU, where a request finds
//! that of its CPU ([`IoStats::count`](crate::block::IoStats)). A group has the
//! sums of its own lines and of those of the groups below it. The lines of a
//! group that goes, or that is no longer controlled, become those of the one
//! above.

use alloc::{string::String, sync::Arc, vec::Vec};

use abi::Errno;
use cgroup::{
    io::{setting, Disk},
    Controllers, Id, ROOT,
};
use vfs::Dev;

use super::{memory, with_tree, Tree};
use crate::{
    block::{self, BlockDevice},
    sync::{Mutex, MutexGuard},
};

/// Held while lines go from one group to another, so that nobody who adds them
/// up misses them on their way or counts them twice. It comes before the lock of
/// the hierarchy.
static MOVING: Mutex<()> = Mutex::new(());

/// Keeps every line with the group that has it.
pub(crate) fn hold_still() -> MutexGuard<'static, ()> {
    MOVING.lock()
}

fn disks() -> impl Iterator<Item = Arc<BlockDevice>> {
    let devices = block::devices().into_iter();
    devices.filter(|device| device.is_whole())
}

pub(super) fn number(device: &BlockDevice) -> Disk {
    (device.dev.major, device.dev.minor)
}

/// `io.stat`: a line for each disk that the group and those below it sent
/// something to, or for the root anybody.
pub(super) fn stat(id: Id) -> Result<String, Errno> {
    let _still = hold_still();
    let mut groups = with_tree(|tree| {
        tree.find(id).ok_or(Errno::ENODEV)?;
        Ok::<_, Errno>(ids(tree, id))
    })?;
    groups.sort_unstable();
    let mut text = String::new();
    for device in disks() {
        let stats = &device.disk.stats;
        let sent = match id {
            ROOT => stats.done(),
            _ => stats.sent_by(&groups),
        };
        // As on Linux, a disk that only discarded has no line.
        if [sent.requests, sent.bytes]
            .iter()
            .any(|of| of[..2] != [0, 0])
        {
            text += &sent.line(number(&device));
        }
    }
    Ok(text)
}

/// The group `id` and all below it.
fn ids(tree: &Tree, id: Id) -> Vec<Id> {
    tree.within(id).iter().map(|dir| dir.id()).collect()
}

/// Has what is written of the pages of group `id` and of those below it count for
/// the nearest group that has the controller, which may have changed.
pub(super) fn charge(tree: &Tree, id: Id) {
    for dir in tree.within(id) {
        if let Some(account) = dir.memory() {
            let group = tree.nearest_with(dir.id(), Controllers::IO);
            memory::count_io_for(&account, group.unwrap_or(0));
        }
    }
}

/// Gives the lines of `groups`, which nothing counts for any more, to `above`,
/// which was directly above them. The caller holds them [still](hold_still) since
/// before they went.
pub(crate) fn fold(groups: &[Id], above: Id) {
    if groups.is_empty() {
        return;
    }
    let mut most = 0;
    for device in disks() {
        let stats = &device.disk.stats;
        groups.iter().for_each(|&group| stats.fold(group, above));
        most = most.max(stats.most_groups());
    }
    // A request that was on its way when its group went may have left a line.
    if most > with_tree(|tree| tree.count()) {
        forget_gone();
    }
}

/// Drops the lines of groups that are not there or have no `io`.
fn forget_gone() {
    let mut left = with_tree(|tree| {
        let mut all = ids(tree, ROOT);
        all.retain(|&id| tree.controllers(id).contains(Controllers::IO));
        all
    });
    left.sort_unstable();
    for device in disks() {
        device.disk.stats.keep_groups(&left);
    }
}

/// Makes sure that the disk is there which `data`, a write to `io.weight`, is
/// about, if it is about one. A partition is none. With the hierarchy locked it
/// stays true until that is written: whoever takes a disk away
/// [forgets](forget) its weights after nobody finds it any more.
pub(super) fn check_disk(data: &[u8]) -> Result<(), Errno> {
    match setting(cgroup::number::trimmed(data)?)? {
        (Some((major, minor)), _) if !block::has_disk(Dev::new(major, minor)) => Err(Errno::ENODEV),
        _ => Ok(()),
    }
}

/// Forgets the weights of `device`, which is gone.
pub fn forget(device: &BlockDevice) {
    if device.is_whole() {
        with_tree(|tree| tree.forget_disk(number(device)));
    }
}
