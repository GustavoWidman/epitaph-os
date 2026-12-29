//! What programs set of disks, which the next kernel goes on with: `BLKROSET`,
//! and how much is read ahead. A disk is known again by where it is, whether or
//! not it has a filesystem that somebody mounted. If there may be several, its
//! length says which one it is.

use alloc::{collections::BTreeMap, string::String, vec::Vec};

use abi::Errno;
use handover::{parts::DiskSettings, sort_by_key, Bytes};

use super::{Backend, BlockDevice, Disk, Window, PAGE_SECTORS};
use crate::{
    device::{self, lasting_place, Device, What},
    kexec::memory::push,
    log,
    sync::Mutex,
};

/// Those of the last kernel's disks that no driver has found yet.
static KNOWN: Mutex<Vec<DiskSettings>> = Mutex::new(Vec::new());

/// The settings of all disks that drivers found and programs changed, in the
/// order of their places.
pub(crate) fn recorded() -> Result<Vec<DiskSettings>, Errno> {
    let mut all = Vec::new();
    let mut disks = BTreeMap::new();
    // A partition comes after its disk.
    for entry in device::all().iter() {
        let What::Block(block) = &entry.what else {
            continue;
        };
        let disk = &block.disk;
        if !matches!(disk.driver, Backend::Hardware(_)) {
            continue;
        }
        let Some(partition) = &block.partition else {
            disks.insert(disk.sequence, all.len());
            let on = entry.parent.as_deref();
            push(&mut all, settings_of(on, block)?)?;
            continue;
        };
        if let Some(&at) = disks.get(&disk.sequence).filter(|_| block.is_protected()) {
            let protected = &mut all[at].protected_partitions;
            push(protected, partition.number)?;
        }
    }
    all.retain(|disk| {
        let is_as_found = disk.read_ahead == Window::default().pages() * PAGE_SECTORS;
        !is_as_found || disk.is_protected || !disk.protected_partitions.is_empty()
    });
    for disk in &mut all {
        sort_by_key(&mut disk.protected_partitions, |number| *number);
    }
    all.sort_unstable_by(|one, next| one.place.0.cmp(&next.place.0));
    Ok(all)
}

/// Those of a whole disk on the device `on`, without its partitions.
fn settings_of(on: Option<&Device>, whole: &BlockDevice) -> Result<DiskSettings, Errno> {
    let disk = &whole.disk;
    Ok(DiskSettings {
        place: Bytes(lasting_place(on.map_or("", |on| &on.path))?),
        namespace: disk.namespace,
        sectors: disk.sectors,
        read_ahead: disk.read_ahead() * PAGE_SECTORS,
        is_protected: whole.is_protected(),
        protected_partitions: Vec::new(),
    })
}

/// Has the disks of the last kernel get the settings `left` as drivers find
/// them, which they do after this.
#[cfg(not(feature = "ktest"))]
pub(crate) fn expect(left: &[DiskSettings]) {
    *KNOWN.lock() = left.to_vec();
}

/// Those that `disk` on the device `on` had under the last kernel, once.
pub(super) fn take(on: &Device, disk: &Disk) -> Option<DiskSettings> {
    take_from(&mut KNOWN.lock(), &on.path, disk)
}

/// [`take`] for a disk on the device with this `path`, out of `known`.
pub(crate) fn take_from(
    known: &mut Vec<DiskSettings>,
    path: &str,
    disk: &Disk,
) -> Option<DiskSettings> {
    if known.is_empty() {
        return None;
    }
    let place = lasting_place(path).ok()?;
    let is_there = |left: &DiskSettings| left.place.0 == place && left.namespace == disk.namespace;
    let find = |fits: fn(&u64, &u64) -> bool| {
        let mut known = known.iter();
        known.position(|left| is_there(left) && fits(&left.sectors, &disk.sectors))
    };
    // It may have grown.
    let at = find(u64::eq).or_else(|| find(u64::lt))?;
    Some(known.remove(at))
}

/// Names the disks that no driver has found. One that comes later gets its
/// settings then.
pub(super) fn tell_of_missing() {
    for left in KNOWN.lock().iter() {
        let is_protected = left.is_protected || !left.protected_partitions.is_empty();
        log!(
            Warning,
            "Epitaph does not find the disk at /sys/{}, {}",
            String::from_utf8_lossy(&left.place.0),
            match is_protected {
                true => "which was read-only",
                false => "whose read-ahead was changed",
            }
        );
    }
}
