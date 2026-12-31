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
//! The [table of names](crate::names) keeps the dentries that were looked
//! up last alive, so walking the same names again finds them instead of
//! making them anew.
//!
//! Lock order: a directory's `children` lock is never held while a dentry is
//! dropped, because the drop takes its parent's `children` lock.

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{fence, AtomicBool, AtomicU64, AtomicUsize, Ordering};

use abi::WatchMask;
use lock::Mutex;

use crate::cpus::Count;
use crate::inode::{same_inode, same_object};
use crate::mount::mounted_files;
use crate::names;
use crate::notify::{self, Happened, Place};
use crate::{FileType, Handle, Inode, OpenFile, Result, SleepyGuard, SleepyMutex};

static LIVE: Count = Count::new();

/// How many dentries there are, of all filesystems.
pub fn dentries() -> usize {
    LIVE.get()
}

/// How many of them somebody may use. The others are files that only the table
/// of names has, which lets go of them when memory is short. Who uses a file
/// has it open or mounted, or mapped, and then it is open. Each open file
/// counts for itself, also if it has no name. Directories all count, as the
/// table does not know who is in one.
pub fn dentries_in_use() -> usize {
    // First, as a name that comes meanwhile is not one to go then.
    let kept = names::files();
    let used = OpenFile::allocated() as usize + mounted_files();
    dentries().saturating_sub(kept.saturating_sub(used))
}

pub(crate) struct Dentry {
    inode: Arc<dyn Inode>,
    /// The inode's type, which never changes: a walk asks for it at every
    /// component.
    file_type: FileType,
    /// What the table of names knows a directory by, or 0.
    number: u64,
    link: Mutex<Link>,
    children: Mutex<BTreeMap<Vec<u8>, Weak<Dentry>>>,
    /// See [`Dentry::entries`], for a directory without a lock of its own.
    entries: SleepyMutex<()>,
    /// How many times an entry left or came from elsewhere: once when it
    /// starts to and once when it has.
    moves: AtomicU64,
    unlinked: AtomicBool,
    /// Whether it is an entry of a directory, or was: the root of a
    /// filesystem is not, nor is a file that the kernel makes without a name.
    entry: bool,
    /// Whether a mount shows only what is under it, or did.
    is_top: AtomicBool,
    /// How many mounts of the table sit on this dentry, through any mount
    /// of its filesystem, and one more if its inode awaits visitors. Changed
    /// under the table's lock, so a lookup that reads 0 needs no look at the
    /// table.
    mounted: AtomicUsize,
}

/// The entries of a directory stay as they are but for what the holder does.
pub(crate) type Entries<'a> = SleepyGuard<'a, ()>;

/// [`Entries`] that are moving: no lookup meanwhile makes a dentry.
pub(crate) struct Moving<'a>(&'a Dentry);

impl Drop for Moving<'_> {
    fn drop(&mut self) {
        self.0.moves.fetch_add(1, Ordering::AcqRel);
    }
}

/// A dentry whose entry is being removed. It gets back to its place if it is
/// not.
pub(crate) struct Leaving<'a> {
    directory: &'a Dentry,
    child: &'a Arc<Dentry>,
    counted: Option<&'a AtomicUsize>,
}

impl Drop for Leaving<'_> {
    fn drop(&mut self) {
        if let Some(count) = self.counted {
            count.fetch_sub(1, Ordering::AcqRel);
        }
        if !self.child.is_unlinked() {
            self.directory
                .children
                .lock()
                .insert(self.child.name(), Arc::downgrade(self.child));
        }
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
        let file_type = inode.metadata().file_type;
        let awaits_visitors = inode.awaits_visitors();
        LIVE.add(1);
        Arc::new(Dentry {
            file_type,
            number: match file_type {
                FileType::Directory => names::number(),
                _ => 0,
            },
            inode,
            link: Mutex::new(Link { name, parent }),
            children: Mutex::new(BTreeMap::new()),
            entries: SleepyMutex::new(()),
            moves: AtomicU64::new(0),
            unlinked: AtomicBool::new(false),
            entry,
            is_top: AtomicBool::new(false),
            // Has walks stop here and ask, at no cost to others.
            mounted: AtomicUsize::new(awaits_visitors.into()),
        })
    }

    /// A child of `parent` that its directory does not list, unlinked from
    /// the start.
    pub(crate) fn unnamed(parent: &Arc<Dentry>, name: &[u8], inode: Arc<dyn Inode>) -> Arc<Dentry> {
        let dentry = Dentry::unlisted(parent, name, inode);
        dentry.unlinked.store(true, Ordering::Relaxed);
        dentry
    }

    /// A child of `parent` that its directory does not list, though nobody
    /// removed it.
    pub(crate) fn unlisted(
        parent: &Arc<Dentry>,
        name: &[u8],
        inode: Arc<dyn Inode>,
    ) -> Arc<Dentry> {
        Dentry::new(name.to_vec(), Some(parent.clone()), inode, false)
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

    pub(crate) fn number(&self) -> u64 {
        self.number
    }

    pub(crate) fn parent(&self) -> Option<Arc<Dentry>> {
        self.link.lock().parent.clone()
    }

    pub(crate) fn name(&self) -> Vec<u8> {
        self.link.lock().name.clone()
    }

    /// The directory it is in, and its name there.
    pub(crate) fn place(&self) -> Option<(Arc<Dentry>, Vec<u8>)> {
        let link = self.link.lock();
        Some((link.parent.clone()?, link.name.clone()))
    }

    /// The same, with the name in `name`. That takes no memory if there is room.
    pub(crate) fn place_with(&self, name: &mut Vec<u8>) -> Option<Arc<Dentry>> {
        let link = self.link.lock();
        name.clear();
        name.extend_from_slice(&link.name);
        link.parent.clone()
    }

    /// The dentries in it that are alive.
    pub(crate) fn children(&self) -> Vec<Arc<Dentry>> {
        let children = self.children.lock();
        children.values().filter_map(Weak::upgrade).collect()
    }

    /// Whether a mount of the table may sit on this dentry, or a walk that
    /// comes here has something mounted.
    pub(crate) fn may_be_mountpoint(&self) -> bool {
        self.mounted.load(Ordering::Acquire) != 0
    }

    /// Whether anybody has it besides the caller, who does once, and those of
    /// its entries. One that comes from an entry as this looks counts.
    pub(crate) fn is_held(self: &Arc<Self>) -> bool {
        // An entry gets it before it is among the children, and is no more
        // among those that live before it lets go. So this errs only to one
        // side as long as the children are counted last.
        let children = self.children.lock();
        let all = Arc::strong_count(self);
        let of_children = children.values().filter(|child| child.strong_count() > 0);
        all > 1 + of_children.count()
    }

    /// Counts a mount put on this dentry (`true`) or taken off it.
    pub(crate) fn count_mount(&self, on: bool) {
        match on {
            true => self.mounted.fetch_add(1, Ordering::AcqRel),
            false => self.mounted.fetch_sub(1, Ordering::AcqRel),
        };
        names::forget(self);
    }

    /// Notes that a mount shows only what is under the dentry.
    pub(crate) fn set_top(&self) {
        self.is_top.store(true, Ordering::Relaxed);
    }

    /// Whether what moved from the directory to `other` is no longer under a
    /// dentry that a mount shows alone.
    pub(crate) fn leaves_top(self: &Arc<Self>, other: &Arc<Dentry>) -> bool {
        let mut current = Some(self.clone());
        let mut beside = Some(other.clone());
        while let Some(dentry) = current {
            // Both are under this one and those above it. Two directories
            // that move into each other are most often as deep.
            if beside.as_ref().is_some_and(|it| Arc::ptr_eq(it, &dentry)) {
                return false;
            }
            if dentry.is_top.load(Ordering::Relaxed) && !other.is_within(&dentry) {
                return true;
            }
            current = dentry.parent();
            beside = beside.and_then(|it| it.parent());
        }
        false
    }

    /// Whether the name went by the time a mount was put on the dentry, for
    /// who put it there: whoever removed the name may not have seen it.
    pub(crate) fn went(&self) -> bool {
        fence(Ordering::SeqCst);
        self.is_unlinked()
    }

    pub(crate) fn is_unlinked(&self) -> bool {
        self.unlinked.load(Ordering::Relaxed)
    }

    /// The dentry of entry `name`, which must not be `.` or `..`. Who holds
    /// [`Dentry::entries`] may ask too, before it moves some: nothing else
    /// does then, so the first look is good and the lock is not taken again.
    pub(crate) fn lookup(self: &Arc<Self>, name: &[u8]) -> Result<Arc<Dentry>> {
        if let Some(dentry) = self.lookup_at_once(name)? {
            return Ok(dentry);
        }
        let _entries = self.keep_entries()?;
        let inode = self.inode.lookup(name)?;
        Ok(self.instantiate(name, inode))
    }

    /// [`Dentry::lookup`], but `None` where that has to wait for an entry
    /// that moves.
    pub(crate) fn lookup_at_once(self: &Arc<Self>, name: &[u8]) -> Result<Option<Arc<Dentry>>> {
        let before = self.moves.load(Ordering::Acquire);
        let inode = self.inode.lookup(name)?;
        Ok(self.child(name, inode, || {
            before.is_multiple_of(2) && self.moves.load(Ordering::Acquire) == before
        }))
    }

    /// A dentry of entry `name` that no walk finds, for a look at the file
    /// that may be old by the time the caller has it.
    pub(crate) fn glance(self: &Arc<Self>, name: &[u8]) -> Result<Arc<Dentry>> {
        let inode = self.inode.lookup(name)?;
        Ok(Dentry::new(name.to_vec(), Some(self.clone()), inode, true))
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
        if let Some(stale) = stale {
            // The entry changed through another mount of the filesystem, so
            // no walk comes to what is below the old dentry any more.
            names::forget_below(&stale);
        }
        Some(dentry)
    }

    /// Held by who changes entries of the directory, from before the
    /// filesystem does until the dentries follow. That of the inode, if it
    /// has one: a directory may have two dentries where its place changed
    /// behind the VFS.
    pub(crate) fn entries(&self) -> &SleepyMutex<()> {
        self.inode.entries().unwrap_or(&self.entries)
    }

    /// Keeps others from changing the entries of the directory. `EINTR` once
    /// the caller is killed while it waits for one who does.
    pub(crate) fn keep_entries(&self) -> Result<Entries<'_>> {
        self.entries().lock_killable()
    }

    /// Says that entries of the directory move or go, for as long as the
    /// result is there. The caller holds [`Dentry::entries`].
    pub(crate) fn move_entries(&self) -> Moving<'_> {
        self.moves.fetch_add(1, Ordering::AcqRel);
        Moving(self)
    }

    /// Tells the watches on the file and on its directory that `event`
    /// happened to it through this name.
    #[inline]
    pub(crate) fn tell(&self, event: WatchMask) {
        notify::tell(event, || Happened::through(self));
    }

    /// [`Dentry::tell`] for the watches on the file alone.
    #[inline]
    pub(crate) fn tell_itself(&self, event: WatchMask) {
        notify::tell(event, || self.happened_itself());
    }

    pub(crate) fn happened_itself(&self) -> Happened<'_> {
        Happened::to(&*self.inode).of_directory(self.file_type == FileType::Directory)
    }

    /// The directory of the file and its name there, if a watch on the
    /// directory may want `event` or somebody else asks for `any`; with the
    /// handle of the directory if one is wanted.
    pub(crate) fn place_if_heard(
        &self,
        event: WatchMask,
        any: bool,
        with_handle: bool,
    ) -> Option<Place> {
        let (parent, name) = {
            let link = self.link.lock();
            let parent = link.parent.as_ref()?;
            if !any && !notify::hears(&*parent.inode, event) {
                return None;
            }
            (parent.clone(), link.name.clone())
        };
        Some(Place {
            directory: parent.inode.identity(),
            name,
            handle: with_handle.then(|| Handle::of(&*parent.inode)),
            unlinked: self.is_unlinked(),
        })
    }

    /// Takes `child` out of where walks find it, while its entry is being
    /// removed. If only the caller has it then, it tells the inode of its
    /// reference, for as long as the result is there. `None` if the inode
    /// does not ask.
    pub(crate) fn leaving<'a>(&'a self, child: &'a Arc<Dentry>) -> Option<Leaving<'a>> {
        let count = child.inode.leaving()?;
        names::forget(child);
        self.disown(child);
        // Nobody finds it any more, so nobody else gets to have it.
        let is_alone = Arc::strong_count(child) == 1 && Arc::weak_count(child) == 0;
        if is_alone {
            count.fetch_add(1, Ordering::AcqRel);
        }
        Some(Leaving {
            directory: self,
            child,
            counted: is_alone.then_some(count),
        })
    }

    /// Marks `child` as no longer in the tree after its entry was removed.
    /// The caller then unmounts what [`Dentry::may_be_mountpoint`] tells of.
    pub(crate) fn detach(&self, child: &Arc<Dentry>) {
        child.unlinked.store(true, Ordering::Relaxed);
        // With the one in `went`: a mount that is put there meanwhile is seen
        // here, or who puts it sees the mark.
        fence(Ordering::SeqCst);
        self.disown(child);
    }

    /// Forgets that `child` is the dentry of its name.
    fn disown(&self, child: &Arc<Dentry>) {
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

impl Dentry {
    /// Has the directory of the dentry, which was at `address`, forget it,
    /// and returns the directory.
    fn leave(&mut self, address: *const Dentry) -> Option<Arc<Dentry>> {
        let link = self.link.get_mut();
        let parent = link.parent.take()?;
        let mut children = parent.children.lock();
        let known = children.get(&link.name);
        if known.is_some_and(|weak| weak.as_ptr() == address) {
            children.remove(&link.name);
        }
        drop(children);
        Some(parent)
    }
}

impl Drop for Dentry {
    fn drop(&mut self) {
        LIVE.add(-1);
        let this: *const Dentry = self;
        let mut next = self.leave(this);
        notify::released(&*self.inode);
        // The directories above go one after the other, not one within the
        // other: a tree has no greatest depth.
        while let Some(parent) = next {
            let address = Arc::as_ptr(&parent);
            let Some(mut parent) = Arc::into_inner(parent) else {
                break;
            };
            // Without a parent its own drop goes no further.
            next = parent.leave(address);
        }
    }
}
