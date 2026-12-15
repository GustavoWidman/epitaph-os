//! Names. A dentry is one name of an inode, with a pointer to the dentry of
//! its directory, so a path can be turned back into a string.
//!
//! A directory caches its live child dentries so that a name resolved twice
//! yields the same dentry while anyone holds it; mounts and renames rely on
//! that identity. The cache holds weak references, and a dentry removes itself
//! from it when dropped. Lookups always ask the inode, so a stale cache entry
//! is never returned.
//!
//! What the inode said may be old by the time its dentry is made: a file that
//! has been moved meanwhile would get a second dentry, in the directory it
//! left. So a directory counts the entries that leave it or come from
//! elsewhere, each from before the filesystem changes it until its dentry is
//! where it belongs. A lookup during which that count changed, and that has a
//! dentry to make, asks again while it keeps the entries from changing.
//!
//! The dentries looked up last, on filesystems that ask for it, stay alive
//! in a ring of [`KEPT`], so walking the same names again finds them instead
//! of making them anew. A dentry leaves the ring when it is detached, when
//! `drop_caches` or an unmount empties the ring, when newer ones push it
//! out, or with [`forget_removed`], which a filesystem calls to free a file
//! that another mount's dentry was detached from.
//!
//! Lock order: a directory's `children` lock is never held while a dentry is
//! dropped, because the drop takes its parent's `children` lock, and
//! neither is the ring's lock.

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use abi::WatchMask;
use spin::Mutex;

use crate::inode::{same_inode, same_object};
use crate::inotify;
use crate::{FileType, Inode, Result, SleepyMutex};

pub(crate) struct Dentry {
    inode: Arc<dyn Inode>,
    /// The inode's type, which never changes: a walk asks for it at every
    /// component.
    file_type: FileType,
    link: Mutex<Link>,
    children: Mutex<BTreeMap<Vec<u8>, Weak<Dentry>>>,
    /// Held by who changes entries of the directory, from before the
    /// filesystem does until the dentries follow. Only who has the lock of
    /// the namespace takes two of them.
    entries: SleepyMutex<()>,
    /// How many times an entry left or came from elsewhere: once when it
    /// starts to and once when it has.
    moves: AtomicU64,
    unlinked: AtomicBool,
    /// Whether it is an entry of a directory, or was: the root of a
    /// filesystem is not, nor is a file that the kernel makes without a name.
    entry: bool,
    /// How many mounts of the table sit on this dentry, through any mount
    /// of its filesystem; changed under the table's lock, so a lookup that
    /// reads 0 needs no look at the table.
    mounted: AtomicUsize,
    /// The ring's count when it last took this dentry, 0 if never.
    kept_at: AtomicU64,
}

/// How many dentries the ring keeps.
const KEPT: usize = 16384;

/// The dentries looked up last, each in the slot of the count that took it,
/// modulo [`KEPT`].
static RING: Mutex<[Option<Arc<Dentry>>; KEPT]> = Mutex::new([const { None }; KEPT]);
/// How many dentries the ring took so far.
static TAKEN: AtomicU64 = AtomicU64::new(0);

/// Keeps `dentry`, just looked up, in the ring, unless it went in recently
/// enough to be there still.
pub(crate) fn keep(dentry: &Arc<Dentry>) {
    let at = dentry.kept_at.load(Ordering::Relaxed);
    if at != 0 && TAKEN.load(Ordering::Relaxed).saturating_sub(at) < KEPT as u64 / 2 {
        return;
    }
    // Another task may have removed the file since the lookup found it: the
    // ring would keep its blocks from being freed.
    if dentry.inode.metadata().nlink == 0 {
        return;
    }
    let out = {
        let mut ring = RING.lock();
        if dentry.is_unlinked() {
            return;
        }
        let before = leave(&mut ring, dentry);
        let count = TAKEN.fetch_add(1, Ordering::Relaxed) + 1;
        dentry.kept_at.store(count, Ordering::Relaxed);
        let pushed = ring[count as usize % KEPT].replace(dentry.clone());
        if let Some(pushed) = &pushed {
            pushed.kept_at.store(0, Ordering::Relaxed);
        }
        (before, pushed)
    };
    drop(out);
}

/// Lets go of every dentry the ring keeps.
pub(crate) fn forget_kept() {
    let out: Vec<Arc<Dentry>> = {
        let mut ring = RING.lock();
        let out: Vec<Arc<Dentry>> = ring.iter_mut().filter_map(Option::take).collect();
        for dentry in &out {
            dentry.kept_at.store(0, Ordering::Relaxed);
        }
        out
    };
    drop(out);
}

/// Lets go of every dentry the ring keeps of a file without a name.
pub fn forget_removed() {
    let out: Vec<Arc<Dentry>> = {
        let mut ring = RING.lock();
        let removed = ring
            .iter_mut()
            .filter_map(|slot| slot.take_if(|dentry| dentry.inode.metadata().nlink == 0));
        let out: Vec<Arc<Dentry>> = removed.collect();
        for dentry in &out {
            dentry.kept_at.store(0, Ordering::Relaxed);
        }
        out
    };
    drop(out);
}

/// Takes `dentry`, marked unlinked, out of the ring. The ring's lock makes
/// a [`keep`] that comes later see the mark.
fn unkeep(dentry: &Arc<Dentry>) {
    let out = leave(&mut RING.lock(), dentry);
    drop(out);
}

/// Takes `dentry` out of the slot it is in, for the caller to drop once it
/// let go of the ring.
fn leave(ring: &mut [Option<Arc<Dentry>>; KEPT], dentry: &Arc<Dentry>) -> Option<Arc<Dentry>> {
    match dentry.kept_at.swap(0, Ordering::Relaxed) {
        0 => None,
        at => ring[at as usize % KEPT].take(),
    }
}

/// The entries of a directory stay as they are but for what the holder does.
pub(crate) type Entries<'a> = spin::mutex::MutexGuard<'a, ()>;

/// [`Entries`] that are moving: no lookup meanwhile makes a dentry.
pub(crate) struct Moving<'a> {
    directory: &'a Dentry,
    _entries: Entries<'a>,
}

impl Drop for Moving<'_> {
    fn drop(&mut self) {
        self.directory.moves.fetch_add(1, Ordering::AcqRel);
    }
}

struct Link {
    name: Vec<u8>,
    /// `None` only for the root dentry of a filesystem.
    parent: Option<Arc<Dentry>>,
}

impl Dentry {
    pub(crate) fn root(inode: Arc<dyn Inode>) -> Arc<Dentry> {
        Dentry::new(Vec::new(), None, inode, false)
    }

    fn new(
        name: Vec<u8>,
        parent: Option<Arc<Dentry>>,
        inode: Arc<dyn Inode>,
        entry: bool,
    ) -> Arc<Dentry> {
        Arc::new(Dentry {
            file_type: inode.metadata().file_type,
            inode,
            link: Mutex::new(Link { name, parent }),
            children: Mutex::new(BTreeMap::new()),
            entries: SleepyMutex::new(()),
            moves: AtomicU64::new(0),
            unlinked: AtomicBool::new(false),
            entry,
            mounted: AtomicUsize::new(0),
            kept_at: AtomicU64::new(0),
        })
    }

    /// A child of `parent` that its directory does not list, unlinked from
    /// the start.
    pub(crate) fn unnamed(parent: &Arc<Dentry>, name: &[u8], inode: Arc<dyn Inode>) -> Arc<Dentry> {
        let dentry = Dentry::new(name.to_vec(), Some(parent.clone()), inode, false);
        dentry.unlinked.store(true, Ordering::Relaxed);
        dentry
    }

    /// A file with a name that is in no directory, and that is all it shows
    /// wherever it is mounted.
    pub(crate) fn alone(name: &[u8], inode: Arc<dyn Inode>) -> Arc<Dentry> {
        Dentry::new(name.to_vec(), None, inode, false)
    }

    /// The name of one made by [`Dentry::alone`].
    pub(crate) fn name_alone(&self) -> Option<Vec<u8>> {
        let link = self.link.lock();
        (link.parent.is_none() && !link.name.is_empty()).then(|| link.name.clone())
    }

    pub(crate) fn is_entry(&self) -> bool {
        self.entry
    }

    pub(crate) fn inode(&self) -> &Arc<dyn Inode> {
        &self.inode
    }

    pub(crate) fn file_type(&self) -> FileType {
        self.file_type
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
        let before = self.moves.load(Ordering::Acquire);
        let inode = self.inode.lookup(name)?;
        if let Some(dentry) = self.child(name, inode, || {
            before.is_multiple_of(2) && self.moves.load(Ordering::Acquire) == before
        }) {
            return Ok(dentry);
        }
        let _entries = self.keep_entries();
        let inode = self.inode.lookup(name)?;
        Ok(self.instantiate(name, inode))
    }

    /// The dentry for `name`, which names `inode` for as long as the caller
    /// keeps the entries from changing.
    pub(crate) fn instantiate(self: &Arc<Self>, name: &[u8], inode: Arc<dyn Inode>) -> Arc<Dentry> {
        self.child(name, inode, || true).expect("the entry stays")
    }

    /// The dentry for `name` naming `inode`: the cached one if it names the
    /// same object, or a new one unless the entry has changed by then.
    #[inline]
    fn child(
        self: &Arc<Self>,
        name: &[u8],
        inode: Arc<dyn Inode>,
        stands: impl FnOnce() -> bool,
    ) -> Option<Arc<Dentry>> {
        let cached = self.children.lock().get(name).and_then(Weak::upgrade);
        if let Some(cached) = cached {
            if same_object(&cached.inode, &inode) {
                return Some(cached);
            }
        }
        let dentry = Dentry::new(name.to_vec(), Some(self.clone()), inode, true);
        let stale = {
            let mut children = self.children.lock();
            if !stands() {
                return None;
            }
            match children.get(name).and_then(Weak::upgrade) {
                Some(cached) if same_object(&cached.inode, &dentry.inode) => return Some(cached),
                stale => {
                    children.insert(name.to_vec(), Arc::downgrade(&dentry));
                    stale
                }
            }
        };
        drop(stale);
        Some(dentry)
    }

    /// Keeps others from changing the entries of the directory.
    pub(crate) fn keep_entries(&self) -> Entries<'_> {
        self.entries.lock()
    }

    /// [`Dentry::keep_entries`] for who moves or removes some of them.
    pub(crate) fn move_entries(&self) -> Moving<'_> {
        let entries = self.keep_entries();
        self.moves.fetch_add(1, Ordering::AcqRel);
        Moving {
            directory: self,
            _entries: entries,
        }
    }

    /// Tells the watches on the file and on its directory that `event`
    /// happened to it through this name.
    #[inline]
    pub(crate) fn tell(&self, event: WatchMask) {
        if inotify::wanted(event) {
            self.tell_directory(event);
            self.tell_itself(event);
        }
    }

    /// [`Dentry::tell`] for the watches on the directory alone.
    fn tell_directory(&self, event: WatchMask) {
        let named = {
            let link = self.link.lock();
            let directory = link.parent.as_ref().map(|parent| parent.inode.identity());
            directory
                .filter(|&directory| inotify::near(directory))
                .map(|directory| (directory, link.name.clone()))
        };
        if let Some((directory, name)) = named {
            let event = event | inotify::kind(self.file_type);
            inotify::tell(directory, event, 0, &name, self.is_unlinked());
        }
    }

    /// [`Dentry::tell`] for the watches on the file alone.
    pub(crate) fn tell_itself(&self, event: WatchMask) {
        inotify::inode(&*self.inode, event | inotify::kind(self.file_type));
    }

    /// Marks `child` as no longer in the tree after its entry was removed.
    pub(crate) fn detach(&self, child: &Arc<Dentry>) {
        child.unlinked.store(true, Ordering::Relaxed);
        unkeep(child);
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
        inotify::released(&*self.inode);
    }
}
