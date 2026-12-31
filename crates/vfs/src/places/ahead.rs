//! The names that a [record](super::Leaving) will look up, looked up before.
//!
//! What comes of a look is not kept: a name may lead elsewhere by the time all
//! programs stand still. But the filesystem has the directory in memory from
//! then on, and nobody waits for a disk while the record is made.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    vec::Vec,
};

use crate::{
    dentry::Dentry, hold::Hold, propagation::Stock, FileSystem, FsContext, MountNs, Path, Result,
    NAME_MAX,
};

/// Says whether nothing but a disk may have whoever looks up a name of a
/// filesystem wait. In any other one no name is looked up.
pub type IsOnDisk<'a> = dyn Fn(&Arc<dyn FileSystem>) -> bool + 'a;

/// Runs what it gets on a namespace, if that is still there, and has no
/// reference to it otherwise.
pub type WithTree<'a> = dyn Fn(&mut dyn FnMut(&MountNs)) + 'a;

/// The looks so far.
///
/// Programs run meanwhile, and what one of them closes, leaves or removes has to
/// be gone once its call is over: the end of a pipe, the blocks of a file, a
/// mount. So a look has no reference to a file. It notes the directory and the
/// name of one while a program still has it, and keeps nothing but that
/// directory. An unmount waits for a look, as for a reader of the mount table.
pub struct LookAhead<'a> {
    is_on_disk: &'a IsOnDisk<'a>,
    /// The addresses of the dentries whose names were looked up. One that is
    /// gone may have left its own to another, whose name is left for the
    /// record.
    seen: BTreeSet<*const Dentry>,
    /// The mounts up to which number were looked at, by the serial numbers of
    /// their namespaces.
    trees: BTreeMap<u64, u64>,
    names: usize,
    stock: Stock,
    /// The name of the last [`Step`], with room for any, so that no memory is
    /// taken for one with a lock held.
    name: Vec<u8>,
    noted: Option<Noted>,
}

/// A file whose turn is next.
struct Noted {
    /// Goes before the mount, whose filesystem may end after that.
    step: Step,
    mount: Hold,
}

/// One of the names on the way up from a file.
struct Step {
    of: *const Dentry,
    /// `None` for the root of a filesystem.
    directory: Option<Arc<Dentry>>,
    /// The directory has no such name any more.
    is_unlinked: bool,
}

impl<'a> LookAhead<'a> {
    pub fn new(is_on_disk: &'a IsOnDisk<'a>) -> Self {
        Self {
            is_on_disk,
            seen: BTreeSet::new(),
            trees: BTreeMap::new(),
            names: 0,
            stock: Stock::default(),
            name: Vec::with_capacity(NAME_MAX),
            noted: None,
        }
    }

    /// How many names it looked up.
    pub fn names(&self) -> usize {
        self.names
    }

    /// Notes the file at `path` for the next [`LookAhead::look`]. False if
    /// there is one already, if this one had its turn, or if its mount is in no
    /// tree, as that of a pipe. The caller has `path` from somebody who cannot
    /// let go of it meanwhile. This takes no memory and does not sleep.
    pub fn note(&mut self, path: &Path) -> bool {
        if self.noted.is_some() || self.seen.contains(&Arc::as_ptr(&path.dentry)) {
            return false;
        }
        let Some(mount) = path.mount.listed.hold() else {
            return false;
        };
        let step = self.step(&path.dentry);
        self.noted = Some(Noted { step, mount });
        true
    }

    /// Notes one of the two directories that a program has in `fs`, in the same
    /// way.
    pub fn note_place(&mut self, fs: &FsContext) -> bool {
        fs.look(|places| self.note(&places.root) || self.note(&places.cwd))
    }

    /// Looks up the name of the file that was noted and those of the
    /// directories that it is in, and what the layers of its filesystem show.
    /// The caller has no lock.
    pub fn look(&mut self) -> Result<()> {
        match self.noted.take() {
            Some(Noted { step, mount }) => self.climb(&mount.fs, step),
            None => Ok(()),
        }
    }

    /// Looks up what all mounts of the namespace that `with` leads to show and
    /// where they are, until that is gone.
    pub fn tree(&mut self, with: &WithTree<'_>) -> Result<()> {
        let mut serial = None;
        with(&mut |namespace| serial = Some(namespace.serial()));
        let Some(serial) = serial else {
            return Ok(());
        };
        let mut next = self.trees.get(&serial).copied().unwrap_or(0);
        loop {
            let mut found = None;
            with(&mut |namespace| {
                if namespace.serial() == serial {
                    found = namespace.listed_from(next);
                }
            });
            let Some(mount) = found else {
                return Ok(());
            };
            self.stock.take()?;
            // No mount has the last number.
            next = mount.id + 1;
            self.trees.insert(serial, next);
            let step = self.step(&mount.root);
            self.climb(&mount.fs, step)?;
            mount.with_mountpoint(|at| self.note(at));
            self.look()?;
        }
    }

    fn step(&mut self, dentry: &Dentry) -> Step {
        Step {
            of: dentry,
            directory: dentry.place_with(&mut self.name),
            is_unlinked: dentry.is_unlinked(),
        }
    }

    /// Goes up from `step`, whose name was the last one. The caller keeps
    /// `filesystem` from its end.
    fn climb(&mut self, filesystem: &Arc<dyn FileSystem>, mut step: Step) -> Result<()> {
        let is_on_disk = (self.is_on_disk)(filesystem);
        loop {
            self.stock.take()?;
            if !self.seen.insert(step.of) {
                return Ok(());
            }
            let Some(directory) = step.directory else {
                break;
            };
            if is_on_disk && !step.is_unlinked {
                self.names += 1;
                // One that fails does so again for the record, which says why.
                let _ = directory.inode().read_name(&self.name);
            }
            step = self.step(&directory);
        }
        // Once for each filesystem, as only its root is in no directory. It
        // keeps its layers itself.
        let mut layers = (0..).map_while(|at| filesystem.layer(at));
        layers.try_for_each(|layer| {
            let step = self.step(&layer.dentry);
            self.climb(layer.filesystem(), step)
        })
    }
}
