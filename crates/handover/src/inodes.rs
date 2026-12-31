//! The files on disks that the next kernel asks for by their numbers. The last
//! one has them in memory, and each is a read or more to one that has not.

use alloc::vec::Vec;

use crate::{
    batches::Batches,
    check::{filesystem_of, find, list_of},
    order::sort_by_key,
    parts::{DiskInode, DiskInodes},
    wire::Bytes,
    Record, Why,
};

/// A file, by the number of its filesystem and its own there.
pub type OnDisk = (u32, u64);

impl Record {
    /// The files on disks that are mounted, open, mapped, watched or in an
    /// overlay, each once and in order. They need not have a name any more.
    pub fn files_on_disks(&self) -> Result<Vec<OnDisk>, Why> {
        let named = self.named_files.iter().filter_map(|file| {
            let filesystem = filesystem_of(self, file.mounted).ok()?;
            Some((filesystem, file.inode?))
        });
        let watched = self.watches.iter().flat_map(|own| &own.watches);
        let watched = watched.map(|watch| (watch.filesystem, watch.inode));
        let layered = self.overlay_files.iter().flat_map(|own| {
            let files = own.files.iter().map(move |file| (own.filesystem, file));
            files.flat_map(|(overlay, file)| {
                let upper = file.upper.map(|inode| (0, inode));
                let lower = file.lower.iter().map(|own| (own.layer, own.inode));
                let all = upper.into_iter().chain(lower);
                all.filter_map(move |(layer, inode)| Some((self.of_layer(overlay, layer)?, inode)))
            })
        });
        let working = self.overlays.iter().flat_map(|own| {
            let inodes = [own.work_base, own.work, own.index].into_iter().flatten();
            inodes.filter_map(|inode| Some((self.of_layer(own.filesystem, 0)?, inode)))
        });
        let is_on_disk = |&(filesystem, _): &OnDisk| {
            find(&self.disk_filesystems, |at| at.number, filesystem).is_some()
        };
        let all = named.chain(watched).chain(layered).chain(working);
        let all = all.filter(is_on_disk);
        let mut files = list_of(all.clone().count())?;
        files.extend(all);
        sort_by_key(&mut files, |file| *file);
        files.dedup();
        Ok(files)
    }

    /// The filesystem of a layer of the `overlay`.
    fn of_layer(&self, overlay: u32, layer: u32) -> Option<u32> {
        let own = find(&self.overlays, |own| own.filesystem, overlay)?;
        let mount = own.layers.get(layer as usize)?.mount;
        let mounted = find(&self.mounts, |at| at.number, mount)?.mounted;
        filesystem_of(self, mounted).ok()
    }

    /// Adds what the disk has of the `inodes` of a filesystem, whose numbers
    /// rise. Those of each filesystem come after those of the ones before it.
    pub fn add_disk_inodes(
        &mut self,
        filesystem: u32,
        inodes: impl Iterator<Item = Result<(u64, Vec<u8>), Why>>,
    ) -> Result<(), Why> {
        let mut batches = Batches::default();
        for own in inodes {
            let (inode, bytes) = own?;
            let len = bytes.len();
            let bytes = Bytes(bytes);
            batches.add(len, DiskInode { inode, bytes })?;
        }
        let batches = batches.finish();
        let room = self.disk_inodes.try_reserve_exact(batches.len());
        room.map_err(|_| Why::NoMemory)?;
        let sections = batches.into_iter();
        self.disk_inodes
            .extend(sections.map(|inodes| DiskInodes { filesystem, inodes }));
        Ok(())
    }
}

/// What the disk has of the file with the number `inode` in a filesystem, if
/// that is in one of the `sections` of a record.
pub fn on_disk(sections: &[DiskInodes], filesystem: u32, inode: u64) -> Option<&[u8]> {
    let next = sections.partition_point(|section| {
        let first = section.inodes.first().map_or(0, |first| first.inode);
        (section.filesystem, first) <= (filesystem, inode)
    });
    let section = &sections[next.checked_sub(1)?];
    let inodes = &section.inodes;
    let at = inodes.binary_search_by_key(&inode, |own| own.inode).ok()?;
    (section.filesystem == filesystem).then(|| &inodes[at].bytes.0[..])
}
