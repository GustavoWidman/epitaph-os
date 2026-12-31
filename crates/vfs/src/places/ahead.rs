//! The names that a [record](super::Leaving) will look up, looked up before.
//!
//! What comes of a look is not kept: a name may lead elsewhere by the time all
//! programs stand still. But the filesystem has the directory in memory from
//! then on, and nobody waits for a disk while the record is made.

use alloc::{collections::BTreeSet, sync::Arc};

use super::leave::leads;
use crate::{dentry::Dentry, propagation::Stock, FileSystem, MountNs, Path, Result};

/// Says whether nothing but a disk may have whoever looks up a name of a
/// filesystem wait. In any other one no name is looked up.
pub type IsOnDisk<'a> = dyn Fn(&Arc<dyn FileSystem>) -> bool + 'a;

/// The looks so far, which others may have had to wait for: a place is in use
/// only during a look at it, and an unmount waits for one at a mount.
pub struct LookAhead<'a> {
    is_on_disk: &'a IsOnDisk<'a>,
    /// The addresses of the dentries whose names were looked up. One that is
    /// gone may have left its own to another, whose name is left for the
    /// record.
    seen: BTreeSet<*const Dentry>,
    /// The serial numbers of the namespaces whose mounts were looked at.
    trees: BTreeSet<u64>,
    names: usize,
    stock: Stock,
}

impl<'a> LookAhead<'a> {
    pub fn new(is_on_disk: &'a IsOnDisk<'a>) -> Self {
        Self {
            is_on_disk,
            seen: BTreeSet::new(),
            trees: BTreeSet::new(),
            names: 0,
            stock: Stock::default(),
        }
    }

    /// How many names it looked up.
    pub fn names(&self) -> usize {
        self.names
    }

    /// Whether the file at `path` had its turn.
    pub fn has(&self, path: &Path) -> bool {
        self.seen.contains(&Arc::as_ptr(&path.dentry))
    }

    /// Looks up what all mounts of `namespace` show and where they are.
    pub fn tree(&mut self, namespace: &MountNs) -> Result<()> {
        self.stock.take()?;
        if !self.trees.insert(namespace.serial()) {
            return Ok(());
        }
        let mut done = Ok(());
        namespace.visit_roots_from(0, |root| {
            done = self.path(root).and_then(|()| {
                let at = root.mount.mountpoint();
                at.map_or(Ok(()), |at| self.path(&at))
            });
            done.is_ok()
        });
        done
    }

    /// Looks up the name of the file at `path` and those of the directories that
    /// it is in, and what the layers of its filesystem show.
    pub fn path(&mut self, path: &Path) -> Result<()> {
        let filesystem = path.filesystem();
        let is_on_disk = (self.is_on_disk)(filesystem);
        let mut at = path.dentry.clone();
        loop {
            self.stock.take()?;
            if !self.seen.insert(Arc::as_ptr(&at)) {
                return Ok(());
            }
            let Some((directory, name)) = at.place() else {
                break;
            };
            if is_on_disk && !at.is_unlinked() {
                self.names += 1;
                // One that fails does so again for the record, which says why.
                let _ = leads(&directory, &name, &at);
            }
            at = directory;
        }
        // Once for each filesystem, as only its root is in no directory.
        let mut layers = (0..).map_while(|at| filesystem.layer(at));
        layers.try_for_each(|layer| self.path(layer))
    }
}
