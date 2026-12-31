//! What Cairn needs to come [to rest](crate::fs::rest) before another kernel
//! takes the machine.

use alloc::{
    format,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use core::sync::atomic::Ordering;

use abi::Errno;
use cairn::{Kind, Volume};
use handover::parts::{CairnVolume, DiskFilesystem, UnnamedNode};

use super::{disk::Disk, mounted, report, sched, Shared};
use crate::{
    block::BlockDevice,
    fs::{
        rest::{part_on, CanRest, Left},
        resume::may_go_on,
    },
    kexec::memory::{bytes_of, list_of},
};

/// The volumes that have their disks.
pub(in crate::fs) fn in_use() -> impl Iterator<Item = Arc<dyn CanRest>> {
    let all = mounted().into_iter();
    let all = all.filter(|shared| !shared.mounts.is_gone());
    all.map(|shared| shared as _)
}

impl CanRest for Shared {
    fn device(&self) -> &Arc<BlockDevice> {
        &self.device
    }

    fn is_read_only(&self) -> bool {
        self.read_only.load(Ordering::Relaxed)
    }

    fn is_frozen(&self) -> bool {
        false
    }

    /// With a checkpoint, however old the last one is. The log would keep up to
    /// 30 s of changes for the one that programs stand still for.
    fn write_ahead(&self) -> Result<(), Errno> {
        self.is_up()?;
        if self.read_only.load(Ordering::Relaxed) {
            return Ok(());
        }
        self.write_back_all()?;
        self.save_if(|| true)
    }

    fn why_no_rest(&self) -> Option<String> {
        if self.is_down() {
            return Some("is shut down until its next mount".to_string());
        }
        if self.has_failed() {
            return Some("failed, and takes no changes".to_string());
        }
        // Nobody may bring them to their places on the disk.
        if self.read_only.load(Ordering::Relaxed) && self.volume.read().logged() != 0 {
            return Some("is read-only, with changes in its log".to_string());
        }
        let lossy = {
            let nodes = self.nodes.lock();
            let mut lossy = nodes.values().filter(|node| node.lost.is_untold());
            lossy.next().map(|node| node.id)
        };
        let name = self.name_of(lossy?);
        Some(format!("{name} lost data, which no fsync has told of yet"))
    }

    /// Fails with `ENOMEM` before it changes anything if there is no memory for
    /// the checkpoint. Programs stand still, so none of them gives any back.
    fn freeze(&self) -> Result<(), Errno> {
        self.is_at_rest.store(true, Ordering::Release);
        // Whichever thread of the volume was at work before that is done.
        drop(self.at_work.write());
        let saved = self.save_to_rest();
        if saved.is_err() {
            self.end_rest();
        }
        saved
    }

    fn thaw(&self) -> Result<(), Errno> {
        self.end_rest();
        Ok(())
    }

    fn leave(&self, _: bool) -> Result<Left, String> {
        let checked = self.volume.write_anyway().check_rest();
        let known = checked.map_err(|err| format!("is not at rest on its disk: {err:?}"))?;
        let unnamed = self.unnamed()?;
        let index = self.volume.read().index() as u64;
        let part = || {
            Ok::<_, Errno>(DiskFilesystem {
                superblock: known.superblock,
                is_read_only: self.read_only.load(Ordering::Relaxed),
                synchrony: self.synchrony.get(),
                source: bytes_of(&self.source)?,
                ..part_on(&self.device)?
            })
        };
        let part = part().map_err(|err| format!("has no place in a record: {err:?}"))?;
        may_go_on(&self.device, &part)?;
        let volume = CairnVolume {
            filesystem: part.number,
            generation: known.generation,
            index,
            unnamed,
        };
        Ok(Left {
            part,
            volume: Some(volume),
        })
    }
}

impl Shared {
    /// Lets the threads of the volume go on once it rests no more. `false` if
    /// they are to end instead.
    pub(super) fn wait_out_rest(&self, queue: &sched::WaitQueue) -> bool {
        queue.wait_until(|| {
            let is_over = !self.is_at_rest.load(Ordering::Acquire);
            (is_over || self.stop.load(Ordering::Acquire)).then_some(())
        });
        !self.stop.load(Ordering::Acquire)
    }

    fn end_rest(&self) {
        self.is_at_rest.store(false, Ordering::Release);
        self.saver.wake_all();
        self.flusher.wake_all();
    }

    /// Writes everything out and takes a checkpoint, unless the last one has it
    /// all. Files without a name stay, also those that nobody has open any more:
    /// the next kernel frees them.
    fn save_to_rest(&self) -> Result<(), Errno> {
        if self.read_only.load(Ordering::Relaxed) {
            return Ok(());
        }
        self.write_back_all()?;
        self.send_unsent()?;
        let _one = self.committing.lock();
        {
            let mut volume = self.volume.write_anyway();
            if !volume.is_saved() {
                volume.checkpoint().map_err(report)?;
            }
            self.saved_now(&volume);
        }
        // Nobody waits for the second superblock otherwise.
        self.writes.flush()
    }

    /// The files without a name that somebody may have open, for the record.
    ///
    /// The next kernel cannot go back if it does not find one of them. So this
    /// looks at what the disk has of each, as that one will.
    fn unnamed(&self) -> Result<Vec<UnnamedNode>, String> {
        let no_room = |err| format!("has no place in a record: {err:?}");
        // Nobody adds one while the volume rests.
        let count = self.orphans.lock().len();
        if count > CairnVolume::MOST {
            return Err(format!(
                "has {count} files without a name, of which a record takes {}",
                CairnVolume::MOST
            ));
        }
        let mut unnamed = list_of(count).map_err(no_room)?;
        let lost = {
            let orphans = self.orphans.lock();
            let nodes = self.nodes.lock();
            let mut lost = None;
            for &inode in orphans.iter().take(count) {
                match nodes.get(&inode) {
                    Some(node) => unnamed.push(UnnamedNode {
                        inode,
                        is_linkable: node.is_linkable(),
                    }),
                    None => lost = Some(inode),
                }
            }
            lost
        };
        if let Some(id) = lost {
            return Err(format!("lost inode {id}, which has no name"));
        }
        // The disk has all of them, so what is in memory can go.
        self.volume.drop_leaves();
        let unreadable = |err| format!("has a file without a name that cannot be read: {err:?}");
        let on_disk = self.volume.look(|volume| volume.without_names());
        let on_disk = on_disk.map_err(unreadable)?;
        for file in &unnamed {
            let looked = self.volume.look(|volume| can_be_found(volume, file.inode));
            let is_there = looked.map_err(unreadable)?;
            if !is_there || on_disk.binary_search(&file.inode).is_err() {
                let id = file.inode;
                return Err(format!("does not have inode {id} as a file without a name"));
            }
        }
        Ok(unnamed)
    }

    /// A name of the object `id` from the root of the volume.
    fn name_of(&self, id: u64) -> String {
        /// Longer paths have their end only.
        const MOST: usize = 64;
        let mut parts = Vec::new();
        let mut at = id;
        while at != cairn::ROOT && parts.len() < MOST {
            let above = self.volume.look(|volume| {
                let above = volume.names(at).next().transpose()?;
                Ok(above.map(|(directory, name)| (directory, name.to_vec())))
            });
            let Ok(Some((directory, name))) = above else {
                break;
            };
            parts.push(String::from_utf8_lossy(&name).escape_debug().to_string());
            at = directory;
        }
        parts.reverse();
        match parts.is_empty() {
            true => format!("the file with inode {id}"),
            false => parts.join("/"),
        }
    }
}

/// Whether `volume` has the object `id`, without a name. Reads whatever the next
/// kernel needs to have it open.
fn can_be_found(volume: &Volume<Disk>, id: u64) -> cairn::Result<bool> {
    let inode = volume.inode(id)?;
    if inode.kind == Kind::File {
        volume.blocks(id)?;
    }
    volume.attributes(id).next().transpose()?;
    Ok(inode.links == 0)
}

#[cfg(feature = "ktest")]
impl super::CairnFs {
    /// Writes out and freezes as before a start, and returns what each came to.
    pub fn come_to_rest(&self) -> [Result<(), Errno>; 2] {
        let shared: &dyn CanRest = &**self.shared.filesystem();
        [shared.write_ahead(), shared.freeze()]
    }
}
