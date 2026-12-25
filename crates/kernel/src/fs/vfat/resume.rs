//! Going on with a FAT volume that the last kernel left at rest.
//!
//! If the machine loses power before the first change, the next ordinary mount
//! finds what one after an unmount does.

use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    sync::{Arc, Weak},
    vec,
};

use fat::{Filesystem, NoResume, Rest};
use handover::parts::{DiskFilesystem, NumberedFile};
use vfs::{Cred, FileSystem, Inode};

use super::{share, Mount, Mounted, Options, Settings, Slot, Source};
use crate::{
    block::{BlockDevice, BlockFile},
    cgroup::memory::ForAll,
    fs::resume::may_go_on,
    log,
};

/// A volume of the last kernel, which stays mounted for as long as this is
/// there.
pub struct Resumed(Arc<Mounted>);

impl Resumed {
    /// Another mount of it.
    pub fn mount(&self) -> Option<Arc<dyn FileSystem>> {
        let volume = Mount::another(self.0 .0.filesystem())?;
        Some(Arc::new(Mounted(volume)))
    }

    /// The file with this number, if it was in memory under the last kernel or
    /// is in memory now.
    pub fn inode(&self, number: u64) -> Option<Arc<dyn Inode>> {
        let root = &self.0.root;
        if root.metadata().ino == number {
            return Some(root.clone());
        }
        // Whatever is in memory keeps the directories above it there, so all of
        // those have numbers.
        let mut left = vec![root.clone()];
        while let Some(directory) = left.pop() {
            let mut state = directory.shared.state.lock();
            for entry in state.fs.list(directory.dir?).ok()? {
                let Some(slot) = state.slots.get(&entry.position) else {
                    continue;
                };
                let is_it = slot.ino == number;
                if is_it || entry.is_dir() {
                    let node = directory.child(&mut state, &entry).ok()?;
                    if is_it {
                        return Some(node);
                    }
                    left.push(node);
                }
            }
        }
        None
    }
}

/// Goes on with the volume `part` on `device`.
pub fn one(device: Arc<BlockDevice>, part: &DiskFilesystem) -> Result<Resumed, String> {
    let claim = BlockFile::open(device, true).map_err(|err| format!("it is in use: {err:?}"))?;
    let numbers = part.fat.as_ref().ok_or("it has no numbers")?;
    let _for_all = ForAll::begin();
    let (fs, settings) = open(&claim.device, part)?;
    let slot = |file: &NumberedFile| {
        let slot = Slot {
            ino: file.inode,
            node: Weak::new(),
        };
        (file.position, slot)
    };
    let slots: BTreeMap<_, _> = numbers.files.iter().map(slot).collect();
    let known = (numbers.last_inode, slots);
    let source = part.source.0.clone();
    let mounted = share(fs, claim, source, settings, known);
    let mounted = mounted.map_err(|err| format!("it does not start: {err:?}"))?;
    mounted.root.shared.synchrony.mounted(part.synchrony);
    log!(
        Info,
        "Epitaph vfat: {}: going on, with the numbers of {} files",
        mounted.device.name,
        numbers.files.len()
    );
    Ok(Resumed(mounted))
}

/// Fails, with the reason, unless `device` has a volume that was left at `rest`,
/// and nobody used it since.
pub fn is_left_on(device: &Arc<BlockDevice>, rest: Rest) -> Result<(), String> {
    let opened = Filesystem::resume(Source(device.clone()), false, Default::default(), rest);
    opened.map(drop).map_err(said)
}

/// The volume `part` as it is on `device`, if the disk is as it was left, or why
/// it is not, and the options it is mounted with. Writes nothing.
#[inline(never)]
pub(super) fn open(
    device: &Arc<BlockDevice>,
    part: &DiskFilesystem,
) -> Result<(Filesystem<Source>, Settings), String> {
    may_go_on(device, part)?;
    // They name an owner and masks, so that nobody else's count.
    let options = Options::parse_for(&part.options.0, &Cred::root(), 0);
    let settings = options.map_err(|_| "its options are not known")?.settings;
    let rest = Rest {
        boot: part.superblock,
        table: part.sequence,
    };
    let source = Source(device.clone());
    let opened = Filesystem::resume(source, !part.is_read_only, settings.short, rest);
    let mut fs = opened.map_err(said)?;
    fs.set_code_page(settings.page);
    Ok((fs, settings))
}

fn said(why: NoResume) -> String {
    match why {
        NoResume::Unusable(err) => format!("the disk cannot be used: {err:?}"),
        NoResume::Changed => "the disk is not as it was left".to_string(),
    }
}
