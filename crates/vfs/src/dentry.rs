//! Names. A dentry is one name of an inode, with a pointer to the dentry of
//! its directory, so a path can be turned back into a string.
//!
//! A directory caches its live child dentries so that a name resolved twice
//! yields the same dentry while anyone holds it; mounts and renames rely on
//! that identity. The cache holds weak references, and a dentry removes itself
//! from it when dropped. Lookups always ask the inode, so a stale cache entry
//! is never returned.
//!
//! Lock order: a directory's `children` lock is never held while a dentry is
//! dropped, because the drop takes its parent's `children` lock.

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use spin::Mutex;

use crate::inode::same_inode;
use crate::{Inode, Result};

pub(crate) struct Dentry {
    inode: Arc<dyn Inode>,
    link: Mutex<Link>,
    children: Mutex<BTreeMap<Vec<u8>, Weak<Dentry>>>,
    unlinked: AtomicBool,
    /// How many mounts of the table sit on this dentry, through any mount
    /// of its filesystem; changed under the table's lock, so a lookup that
    /// reads 0 needs no look at the table.
    mounted: AtomicUsize,
}

struct Link {
    name: Vec<u8>,
    /// `None` only for the root dentry of a filesystem.
    parent: Option<Arc<Dentry>>,
}

impl Dentry {
    pub(crate) fn root(inode: Arc<dyn Inode>) -> Arc<Dentry> {
        Dentry::new(Vec::new(), None, inode)
    }

    fn new(name: Vec<u8>, parent: Option<Arc<Dentry>>, inode: Arc<dyn Inode>) -> Arc<Dentry> {
        Arc::new(Dentry {
            inode,
            link: Mutex::new(Link { name, parent }),
            children: Mutex::new(BTreeMap::new()),
            unlinked: AtomicBool::new(false),
            mounted: AtomicUsize::new(0),
        })
    }

    /// A child of `parent` that its directory does not list, unlinked from
    /// the start.
    pub(crate) fn unnamed(parent: &Arc<Dentry>, name: &[u8], inode: Arc<dyn Inode>) -> Arc<Dentry> {
        let dentry = Dentry::new(name.to_vec(), Some(parent.clone()), inode);
        dentry.unlinked.store(true, Ordering::Relaxed);
        dentry
    }

    pub(crate) fn inode(&self) -> &Arc<dyn Inode> {
        &self.inode
    }

    pub(crate) fn parent(&self) -> Option<Arc<Dentry>> {
        self.link.lock().parent.clone()
    }

    pub(crate) fn name(&self) -> Vec<u8> {
        self.link.lock().name.clone()
    }

    /// Whether a mount of the table may sit on this dentry.
    pub(crate) fn may_be_mountpoint(&self) -> bool {
        self.mounted.load(Ordering::Acquire) != 0
    }

    /// Counts a mount put on this dentry (`true`) or taken off it.
    pub(crate) fn count_mount(&self, on: bool) {
        match on {
            true => self.mounted.fetch_add(1, Ordering::AcqRel),
            false => self.mounted.fetch_sub(1, Ordering::AcqRel),
        };
    }

    pub(crate) fn is_unlinked(&self) -> bool {
        self.unlinked.load(Ordering::Relaxed)
    }

    /// The dentry of entry `name`, which must not be `.` or `..`.
    pub(crate) fn lookup(self: &Arc<Self>, name: &[u8]) -> Result<Arc<Dentry>> {
        let inode = self.inode.lookup(name)?;
        Ok(self.instantiate(name, inode))
    }

    /// The dentry for `name` now naming `inode`: the cached one if it names
    /// the same inode, or a new one.
    pub(crate) fn instantiate(self: &Arc<Self>, name: &[u8], inode: Arc<dyn Inode>) -> Arc<Dentry> {
        let cached = self.children.lock().get(name).and_then(Weak::upgrade);
        if let Some(cached) = cached {
            if same_inode(&cached.inode, &inode) {
                return cached;
            }
        }
        let dentry = Dentry::new(name.to_vec(), Some(self.clone()), inode);
        self.children
            .lock()
            .insert(name.to_vec(), Arc::downgrade(&dentry));
        dentry
    }

    /// Marks `child` as no longer in the tree after its entry was removed.
    pub(crate) fn detach(&self, child: &Arc<Dentry>) {
        child.unlinked.store(true, Ordering::Relaxed);
        let name = child.name();
        let mut children = self.children.lock();
        if children
            .get(&name)
            .is_some_and(|weak| weak.as_ptr() == Arc::as_ptr(child))
        {
            children.remove(&name);
        }
    }

    /// Moves `child` to entry `name` of `self`, after the filesystem renamed it.
    pub(crate) fn adopt(self: &Arc<Self>, child: &Arc<Dentry>, name: &[u8]) {
        let old = {
            let mut link = child.link.lock();
            let old_name = core::mem::replace(&mut link.name, name.to_vec());
            let old_parent = link.parent.replace(self.clone());
            (old_name, old_parent)
        };
        if let (old_name, Some(old_parent)) = &old {
            let mut children = old_parent.children.lock();
            if children
                .get(old_name)
                .is_some_and(|weak| weak.as_ptr() == Arc::as_ptr(child))
            {
                children.remove(old_name);
            }
        }
        self.children
            .lock()
            .insert(name.to_vec(), Arc::downgrade(child));
        // The old parent drops here, after every `children` lock is released.
        drop(old);
    }

    /// Whether `self` is `other` or lies under it, by following parents.
    pub(crate) fn is_within(self: &Arc<Self>, other: &Arc<Dentry>) -> bool {
        let mut current = Some(self.clone());
        while let Some(dentry) = current {
            if same_inode(&dentry.inode, &other.inode) {
                return true;
            }
            current = dentry.parent();
        }
        false
    }
}

impl Drop for Dentry {
    fn drop(&mut self) {
        let this: *const Dentry = self;
        let link = self.link.get_mut();
        if let Some(parent) = &link.parent {
            let mut children = parent.children.lock();
            if children
                .get(&link.name)
                .is_some_and(|weak| weak.as_ptr() == this)
            {
                children.remove(&link.name);
            }
        }
    }
}
