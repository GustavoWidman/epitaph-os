//! The files of an autofs: its root and, in an indirect one, the directories
//! and symlinks that the daemon makes there.

use alloc::{sync::Arc, vec::Vec};

use ::autofs::{names, state::Place};
use abi::{Errno, Timespec};
use vfs::{
    Access, Dev, DirEntry, FileType, Inode, Metadata, NewNode, NodeKind, Path, RenameMode, Result,
    SetAttr,
};

use super::{now, Shared, ROOT};
use crate::{fs::attributes::Attributes, sync::IrqSpinLock};

/// How many entries a listing takes at a time.
const SOME: usize = 32;

/// What changes of a file.
pub(super) struct Own {
    pub attributes: Attributes,
    pub place: IrqSpinLock<Place>,
}

impl Own {
    pub fn new(perm: u32, uid: u32, gid: u32) -> Own {
        Own {
            attributes: Attributes::new(perm, uid, gid),
            place: IrqSpinLock::new(Place::new(now())),
        }
    }

    /// That of a file of the last kernel.
    pub fn arrived(perm: u32, uid: u32, gid: u32, times: [Timespec; 3], place: Place) -> Own {
        Own {
            attributes: Attributes::arrived(perm, uid, gid, times),
            place: IrqSpinLock::new(place),
        }
    }
}

pub(super) struct Node {
    pub autofs: Arc<Shared>,
    pub number: u64,
    file_type: FileType,
    /// `None` for the root, whose is in `autofs`.
    own: Option<Own>,
    /// Where a symlink leads.
    pub target: Vec<u8>,
    /// Of the directory it is in.
    parent: u64,
    /// What it is called, from the root on, which never changes. Empty for a
    /// root that something is mounted on, and `None` for one with names.
    pub name: Option<Vec<u8>>,
}

/// A [`Node`] in the tree of names.
#[derive(Clone)]
pub(super) struct Entry(pub Arc<Node>);

impl names::Node for Entry {
    fn number(&self) -> u64 {
        self.0.number
    }

    fn is_directory(&self) -> bool {
        self.0.file_type == FileType::Directory
    }
}

impl Node {
    pub fn root(autofs: Arc<Shared>) -> Node {
        let is_place = !autofs.shown.is_indirect();
        Node {
            autofs,
            number: ROOT,
            file_type: FileType::Directory,
            own: None,
            target: Vec::new(),
            parent: ROOT,
            name: is_place.then(Vec::new),
        }
    }

    /// The one that `at` is, if it is in an autofs.
    pub fn at(at: &Path) -> Option<&Node> {
        let inode: &dyn core::any::Any = &**at.inode();
        inode.downcast_ref()
    }

    pub fn own(&self) -> &Own {
        self.own.as_ref().unwrap_or(&self.autofs.root)
    }

    pub fn is_root(&self) -> bool {
        self.number == ROOT
    }

    pub fn is_symlink(&self) -> bool {
        self.file_type == FileType::Symlink
    }

    /// Whether something is mounted on it once somebody comes, and not only
    /// below it.
    pub fn is_place(&self) -> bool {
        self.parent == ROOT && self.name.is_some()
    }

    /// Whether something is in it.
    pub fn is_filled(&self) -> bool {
        !self.autofs.names.lock().is_empty(self.number)
    }

    /// Whether it still has its name.
    pub fn is_there(&self) -> bool {
        match &self.name {
            Some(name) if !self.is_root() => {
                let name = name.rsplit(|&byte| byte == b'/').next().unwrap_or(name);
                let names = self.autofs.names.lock();
                let there = names.find(self.parent, name);
                there.is_some_and(|there| there.0.number == self.number)
            }
            _ => true,
        }
    }

    /// The first name in it at `place` or after, with the place that follows.
    pub fn name_from(&self, place: u64) -> Option<(u64, Vec<u8>)> {
        let mut some = self.autofs.names.lock().list(self.number, place, 1);
        some.pop().map(|(next, name, _)| (next, name))
    }

    /// What `name` in it is called from the root on.
    fn path_to(&self, name: &[u8]) -> Vec<u8> {
        match &self.name {
            Some(own) => [own, name].join(&b'/'),
            None => name.to_vec(),
        }
    }

    /// A file for `name` in it: a symlink to `target`, or a directory.
    pub fn with_file(&self, number: u64, name: &[u8], target: Option<&[u8]>, own: Own) -> Node {
        Node {
            autofs: self.autofs.clone(),
            number,
            file_type: match target {
                Some(_) => FileType::Symlink,
                None => FileType::Directory,
            },
            own: Some(own),
            target: target.unwrap_or_default().to_vec(),
            parent: self.number,
            name: self.autofs.shown.is_indirect().then(|| self.path_to(name)),
        }
    }

    fn remove(&self, name: &[u8], is_directory: bool) -> Result<()> {
        let removed = self
            .autofs
            .names
            .lock()
            .remove(self.number, name, is_directory);
        // Dropped without the lock.
        drop(removed?);
        self.own().attributes.modified();
        Ok(())
    }
}

impl Inode for Node {
    fn metadata(&self) -> Metadata {
        let attributes = &self.own().attributes;
        let mut metadata = attributes.metadata(self.number, self.file_type, Dev::new(0, 0));
        if self.file_type == FileType::Directory {
            metadata.nlink += self.autofs.names.lock().directories_in(self.number) as u32;
        }
        metadata.size = self.target.len() as u64;
        metadata
    }

    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        self.own().attributes.set(attr)
    }

    /// Below a place too, where whoever comes waits while it goes.
    fn awaits_visitors(&self) -> bool {
        self.name.is_some()
    }

    /// Only the daemon changes the names.
    fn withholds(&self, access: Access) -> bool {
        access.contains(Access::WRITE)
            && self.file_type == FileType::Directory
            && !self.autofs.is_changed_by_caller()
    }

    /// Whoever comes by its name has something mounted on an empty directory.
    /// One who got here another way finds nothing, rather than a directory
    /// that looks empty.
    fn check_open(&self, _: Access) -> Result<()> {
        let is_bare = !self.is_root()
            && self.file_type == FileType::Directory
            && self.autofs.is_withheld_from_caller()
            && !self.is_filled();
        match is_bare {
            true => Err(Errno::ENOENT),
            false => Ok(()),
        }
    }

    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn Inode>> {
        let names = self.autofs.names.lock();
        let entry = names.find(self.number, name).ok_or(Errno::ENOENT)?;
        Ok(entry.0.clone())
    }

    fn create(&self, name: &[u8], node: NewNode<'_>) -> Result<Arc<dyn Inode>> {
        let (perm, target) = match node.kind {
            NodeKind::Directory => (node.perm, None),
            NodeKind::Symlink { target } => (0o555, Some(target)),
            NodeKind::Regular => return Err(Errno::EACCES),
            _ => return Err(Errno::EPERM),
        };
        let root = &self.autofs.root.attributes;
        let root = root.metadata(ROOT, FileType::Directory, Dev::new(0, 0));
        let own = Own::new(perm, root.uid, root.gid);
        let number = self.autofs.next_number();
        let new = Arc::new(self.with_file(number, name, target, own));
        let entry = Entry(new.clone());
        self.autofs.names.lock().add(self.number, name, entry)?;
        self.own().attributes.modified();
        Ok(new)
    }

    fn link(&self, _: &[u8], _: &Arc<dyn Inode>) -> Result<()> {
        Err(Errno::EPERM)
    }

    fn rename(&self, _: &[u8], _: &Arc<dyn Inode>, _: &[u8], _: RenameMode) -> Result<()> {
        Err(Errno::EPERM)
    }

    fn unlink(&self, name: &[u8]) -> Result<()> {
        self.remove(name, false)
    }

    fn rmdir(&self, name: &[u8]) -> Result<()> {
        self.remove(name, true)
    }

    fn readdir(&self, mut from: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<()> {
        loop {
            let some = self.autofs.names.lock().list(self.number, from, SOME);
            for (next, name, Entry(node)) in &some {
                let entry = DirEntry {
                    ino: node.number,
                    file_type: Some(node.file_type),
                    name,
                    next: *next,
                };
                if !emit(entry) {
                    return Ok(());
                }
                from = *next;
            }
            if some.len() < SOME {
                return Ok(());
            }
        }
    }

    fn readlink(&self) -> Result<Vec<u8>> {
        if !self.is_symlink() {
            return Err(Errno::EINVAL);
        }
        // The only use that anybody makes of one.
        if !self.autofs.is_changed_by_caller() {
            self.own().place.lock().touch(now());
        }
        Ok(self.target.clone())
    }
}
