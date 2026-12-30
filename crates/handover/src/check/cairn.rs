//! Whether each volume of Cairn is a filesystem on a disk, and has nothing of
//! another kind.

use super::{each, find, rising, Checked};
use crate::{
    parts::{CairnVolume, DiskFilesystem},
    Error, Record,
};

/// The number of the root directory. All others are above it.
const ROOT: u64 = 1;

/// Needs the filesystems on disks to be in order.
pub fn check(record: &Record) -> Result<(), Error> {
    rising(&record.cairn_volumes, |volume| volume.filesystem)?;
    each(&record.cairn_volumes, |volume| {
        let filesystems = &record.disk_filesystems;
        let own = find(filesystems, |at| at.number, volume.filesystem);
        check_volume(volume, own.ok_or("no such filesystem")?)
    })
}

fn check_volume(volume: &CairnVolume, filesystem: &DiskFilesystem) -> Checked {
    // Without `..`, as whoever adds a field has to say whose it is.
    let DiskFilesystem {
        number: _,
        disk: _,
        disk_device: _,
        is_disk_protected: _,
        partition: _,
        device: _,
        is_protected: _,
        len: _,
        superblock: _,
        sequence,
        is_read_only: _,
        is_frozen,
        synchrony: _,
        source: _,
        options: _,
        unnamed,
        fat,
    } = filesystem;
    if *sequence != 0 || *is_frozen || !unnamed.is_empty() || fat.is_some() {
        return Err("a filesystem of another kind");
    }
    let files = &volume.unnamed;
    if !files.is_sorted_by(|one, next| one.inode < next.inode) {
        return Err("files out of order");
    }
    match files.first().is_none_or(|first| first.inode > ROOT) {
        true => Ok(()),
        false => Err("a root without a name"),
    }
}
