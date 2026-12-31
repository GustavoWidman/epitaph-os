//! Mounts and the trees they form.
//!
//! A mount shows a filesystem, or the part of it under one of its files, at
//! a place: a dentry seen through the mount below. Each mount knows its
//! place and what sits on it, so a walk that comes to a mount point looks
//! at the mounts on one mount alone, and a walk over anything else at none.
//!
//! [`TREE`] is held by whoever changes a tree. A walk takes only the lock of
//! the mount it is at.

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::ops::{BitAnd, BitOr, Deref, Not};
use core::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use abi::Errno;
use cred::UserNs;
use lock::{Mutex, MutexGuard};
use spin::{Once, RwLock};

use crate::confine::Ruled;
use crate::dentry::Dentry;
use crate::hold::{Hold, Listed, Shares};
use crate::mount_ns::{MountNs, NewMount};
use crate::names;
use crate::notify;
use crate::propagation::{Copied, Sharing};
use crate::{FileSystem, FileType, Path, Result};

/// What a mount does not let its files do and when it counts reads, with
/// the values `statfs` shows. They hold for the one mount: another of the
/// same files may differ.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MountFlags(pub u32);

impl MountFlags {
    /// Nothing changes through the mount.
    pub const RDONLY: MountFlags = MountFlags(1);
    /// Programs run without the privileges their set-ID bits and file
    /// capabilities give.
    pub const NOSUID: MountFlags = MountFlags(2);
    /// Device nodes do not open.
    pub const NODEV: MountFlags = MountFlags(4);
    /// Programs do not run, nor map as code.
    pub const NOEXEC: MountFlags = MountFlags(8);
    /// Reads leave the access time alone.
    pub const NOATIME: MountFlags = MountFlags(1 << 10);
    /// Reads of directories do.
    pub const NODIRATIME: MountFlags = MountFlags(1 << 11);
    /// Reads set the access time when it is older than the last change, or
    /// than a day.
    pub const RELATIME: MountFlags = MountFlags(1 << 12);
    /// Symbolic links are not followed.
    pub const NOSYMFOLLOW: MountFlags = MountFlags(1 << 13);

    /// When reads count.
    pub const ATIME: MountFlags =
        MountFlags(MountFlags::NOATIME.0 | MountFlags::NODIRATIME.0 | MountFlags::RELATIME.0);
    /// What a less privileged namespace may not take off a mount it got.
    const LOCKABLE: MountFlags = MountFlags(0b1111);

    pub const fn contains(self, other: MountFlags) -> bool {
        self.0 & other.0 == other.0
    }
}

impl BitOr for MountFlags {
    type Output = MountFlags;
    fn bitor(self, other: MountFlags) -> MountFlags {
        MountFlags(self.0 | other.0)
    }
}

impl BitAnd for MountFlags {
    type Output = MountFlags;
    fn bitand(self, other: MountFlags) -> MountFlags {
        MountFlags(self.0 & other.0)
    }
}

impl Not for MountFlags {
    type Output = MountFlags;
    fn not(self) -> MountFlags {
        MountFlags(!self.0)
    }
}

/// The flags of a mount or a filesystem, and above them in the same word how
/// many files are open for writing through it: no file opens for writing
/// while it becomes read-only.
pub(crate) struct Usage(AtomicU64);

impl Usage {
    const WRITER: u64 = 1 << 32;

    fn new(flags: MountFlags) -> Usage {
        Usage(AtomicU64::new(flags.0.into()))
    }

    pub(crate) fn flags(&self) -> MountFlags {
        MountFlags(self.0.load(Ordering::Relaxed) as u32)
    }

    /// `EBUSY` if it would become read-only with a file open for writing.
    fn set_flags(&self, flags: MountFlags) -> Result<()> {
        let change = |usage: u64| {
            let turns = flags.contains(MountFlags::RDONLY)
                && !MountFlags(usage as u32).contains(MountFlags::RDONLY);
            let writers = usage & !u64::from(u32::MAX);
            (!turns || writers == 0).then_some(writers | u64::from(flags.0))
        };
        match self
            .0
            .try_update(Ordering::AcqRel, Ordering::Relaxed, change)
        {
            Ok(_) => Ok(()),
            Err(_) => Err(Errno::EBUSY),
        }
    }

    /// Counts a file that opens for writing. `EROFS` where nothing is written.
    fn add_writer(&self) -> Result<()> {
        let add = |usage: u64| {
            let read_only = MountFlags(usage as u32).contains(MountFlags::RDONLY);
            (!read_only).then_some(usage + Usage::WRITER)
        };
        match self.0.try_update(Ordering::AcqRel, Ordering::Relaxed, add) {
            Ok(_) => Ok(()),
            Err(_) => Err(Errno::EROFS),
        }
    }

    fn remove_writer(&self) {
        self.0.fetch_sub(Usage::WRITER, Ordering::Release);
    }
}

/// A filesystem for as long as any mount shows it.
pub(crate) struct Mounted {
    pub(crate) fs: Arc<dyn FileSystem>,
    pub(crate) root: Arc<Dentry>,
    /// The user namespace it was mounted from, which says whose its files
    /// may be.
    pub(crate) owner: UserNs,
    /// What it was said to be mounted from, if anything was.
    pub(crate) source: Option<Vec<u8>>,
    /// The files open for writing through any mount of it, and
    /// [`MountFlags::RDONLY`] if nothing changes through any.
    pub(crate) usage: Usage,
    /// How many directories were moved out of the part of the filesystem that
    /// a mount shows, and one for each that is on its way.
    pub(crate) strays: AtomicUsize,
    /// Whether a mount shows a part of it alone, or did.
    pub(crate) shows_part: AtomicBool,
    /// What Landlock has rules for.
    pub(crate) ruled: Arc<Ruled>,
}

impl Mounted {
    /// `fs` as it is mounted, and the dentry of its root.
    pub(crate) fn new(fs: Arc<dyn FileSystem>, with: NewMount) -> (Arc<Mounted>, Arc<Dentry>) {
        let root = Dentry::root(fs.root());
        let mounted = Mounted {
            fs,
            root: root.clone(),
            owner: with.owner,
            source: with.source,
            usage: Usage::new(read_only_flag(with.read_only)),
            strays: AtomicUsize::new(0),
            shows_part: AtomicBool::new(false),
            ruled: Arc::default(),
        };
        (Arc::new(mounted), root)
    }

    pub(crate) fn source(&self) -> Vec<u8> {
        match (&self.source, self.fs.source()) {
            (Some(source), _) => source.clone(),
            (None, Some(source)) => source,
            (None, None) => self.fs.name().into(),
        }
    }

    pub(crate) fn read_only(&self) -> bool {
        self.usage.flags().contains(MountFlags::RDONLY) || self.fs.read_only()
    }

    /// Notes that a mount shows only what is under `top`, before anyone gets
    /// to it through the mount.
    fn show_part(&self, top: &Dentry) {
        self.shows_part.store(true, Ordering::Relaxed);
        top.set_top();
        // With the one in `move_directories`.
        fence(Ordering::SeqCst);
    }

    /// Has `adopt` give directories their new places, each from the first to
    /// the second of a pair in `ways`.
    pub(crate) fn move_directories(&self, ways: &[[&Arc<Dentry>; 2]], adopt: impl FnOnce()) {
        // Whoever finds one in its new place finds the count, too.
        self.strays.fetch_add(1, Ordering::Relaxed);
        adopt();
        // Nobody who may miss the note of a mount here got to one in its old
        // place through that mount.
        fence(Ordering::SeqCst);
        let leaves = || ways.iter().any(|[from, to]| from.leaves_top(to));
        if !self.shows_part.load(Ordering::Relaxed) || !leaves() {
            self.strays.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Takes changes again, or stops taking them, which is `EBUSY` with a
    /// file open for writing.
    pub(crate) fn remount(&self, read_only: bool) -> Result<()> {
        if !read_only {
            self.fs.remount(false)?;
            return self.usage.set_flags(MountFlags::default());
        }
        let before = self.usage.flags();
        self.usage.set_flags(MountFlags::RDONLY)?;
        self.fs.remount(true).inspect_err(|_| {
            let _ = self.usage.set_flags(before);
        })
    }
}

fn read_only_flag(read_only: bool) -> MountFlags {
    match read_only {
        true => MountFlags::RDONLY,
        false => MountFlags::default(),
    }
}

impl Deref for Mounted {
    type Target = Arc<dyn FileSystem>;
    fn deref(&self) -> &Arc<dyn FileSystem> {
        &self.fs
    }
}

impl Drop for Mounted {
    fn drop(&mut self) {
        crate::ending();
        self.ruled.unmounted();
        // The dentries in the table would hold its inodes on.
        names::forget_below(&self.root);
        // A filesystem that the kernel keeps for itself is still there.
        if Arc::strong_count(&self.fs) == 1 {
            notify::unmounted(&self.fs);
        }
        self.fs.unmounted();
    }
}

/// Held while a tree of mounts changes, and by who needs one to stay as it
/// is. No mount is dropped under it, since the last of a filesystem may
/// write to a disk. [`tree`] and [`try_tree`] take it.
pub(crate) static TREE: Mutex<()> = Mutex::new(());

/// Namespaces whose last reference went as an [`NsRef`] while somebody held
/// [`TREE`], for whoever lets go of it to end.
static ENDED: Mutex<Vec<MountNs>> = Mutex::new(Vec::new());

/// [`TREE`], held. Letting go of it ends the namespaces that lost their
/// last reference meanwhile.
pub(crate) struct TreeLock(Option<MutexGuard<'static, ()>>);

pub(crate) fn tree() -> TreeLock {
    crate::ending();
    TreeLock(Some(TREE.lock()))
}

pub(crate) fn try_tree() -> Option<TreeLock> {
    TREE.try_lock().map(|guard| TreeLock(Some(guard)))
}

impl Drop for TreeLock {
    fn drop(&mut self) {
        drop(self.0.take());
        end_namespaces();
    }
}

fn end_namespaces() {
    loop {
        let ended = core::mem::take(&mut *ENDED.lock());
        if ended.is_empty() {
            return;
        }
        drop(ended);
    }
}

/// A namespace looked up from one of its mounts. Its processes can let go
/// of it meanwhile, which makes this the last reference, possibly under
/// [`TREE`]. The end of a namespace takes [`TREE`], so the last one of
/// these leaves it to whoever lets go of that lock, which may be its own
/// holder.
pub(crate) struct NsRef(Option<Arc<MountNs>>);

impl NsRef {
    pub(crate) fn into_arc(mut self) -> Arc<MountNs> {
        self.0.take().expect("a namespace")
    }
}

impl Deref for NsRef {
    type Target = Arc<MountNs>;

    fn deref(&self) -> &Arc<MountNs> {
        self.0.as_ref().expect("a namespace")
    }
}

impl Drop for NsRef {
    fn drop(&mut self) {
        let Some(ns) = self.0.take().and_then(Arc::into_inner) else {
            return;
        };
        ENDED.lock().push(ns.for_others());
        // Whoever holds it now lets go after the push, and ends it.
        if let Some(guard) = TREE.try_lock() {
            drop(guard);
            end_namespaces();
        }
    }
}

/// The id of the next mount.
pub(crate) static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// An id that no mount has had.
pub(crate) fn next_id() -> u64 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

/// Counts the mounts that show a file and no directory.
static OF_FILES: AtomicUsize = AtomicUsize::new(0);

/// See [`OF_FILES`].
pub(crate) fn mounted_files() -> usize {
    OF_FILES.load(Ordering::Relaxed)
}

pub(crate) struct Mount {
    pub(crate) id: u64,
    pub(crate) slots: notify::Slots,
    /// Shared with the bind mounts of the same filesystem.
    pub(crate) fs: Arc<Mounted>,
    /// What the mount shows at its mount point.
    pub(crate) root: Arc<Dentry>,
    /// Held by the kernel outside every tree, such as the filesystem behind
    /// `memfd_create`: its names print from its own root.
    pub(crate) internal: bool,
    /// The mount's [`MountFlags`], which `MS_REMOUNT` changes, and the files
    /// open for writing through it.
    pub(crate) usage: Usage,
    /// Those of them that stay, because a more privileged namespace set
    /// them.
    pub(crate) kept_flags: AtomicU32,
    /// Came from a more privileged namespace together with the mount below,
    /// and so may not show what it covers.
    pub(crate) locked: AtomicBool,
    /// Whether a locked mount sits on this one, or did. [`Mount::put`] and
    /// [`Mount::lock`] mark it, with the tree or before others know the mount.
    pub(crate) has_locked: AtomicBool,
    /// Marked by MNT_EXPIRE and not visited since.
    pub(crate) expiring: AtomicBool,
    /// The user namespace whose ids own the files, if it is an ID-mapped
    /// mount. It stays once it is there.
    pub(crate) owners: Once<UserNs>,
    pub(crate) place: RwLock<Place>,
    pub(crate) above: RwLock<BTreeMap<Spot, Above>>,
    /// Mounts on this one that went out of the tree with it, and go on
    /// covering what they cover.
    pub(crate) covers: Mutex<Vec<Arc<Mount>>>,
    pub(crate) sharing: Mutex<Sharing>,
    pub(crate) shares: Shares,
    pub(crate) listed: Arc<Listed>,
}

#[derive(Default)]
pub(crate) struct Place {
    /// Where it is attached; `None` for the root of a tree and for what is
    /// out of any.
    pub(crate) at: Option<Path>,
    /// Where it was attached until it went, for as long as that must not be
    /// dropped.
    left: Option<Path>,
    /// The namespace whose tree it is in.
    ns: Weak<MountNs>,
}

/// Where a mount sits on another: the number of the dentry, which only a
/// directory has, and its address.
pub(crate) type Spot = (u64, usize);

fn spot(dentry: &Arc<Dentry>) -> Spot {
    (dentry.number(), Arc::as_ptr(dentry) as usize)
}

/// A mount as the one below it knows it.
pub(crate) struct Above {
    on: Arc<Dentry>,
    mount: Weak<Mount>,
    /// Somebody finds out whether the mount can go, see [`Closed`].
    is_closed: bool,
    /// Grows with each that comes to sit on another.
    turn: u64,
}

/// A mount on another, with its [`Above::turn`].
type Child = (u64, Arc<Mount>);

/// The last [`Above::turn`].
static TURNS: AtomicU64 = AtomicU64::new(0);

impl Mount {
    pub(crate) fn new(
        fs: Arc<Mounted>,
        root: Arc<Dentry>,
        flags: MountFlags,
        internal: bool,
    ) -> Arc<Mount> {
        Mount::numbered(next_id(), fs, root, flags, internal)
    }

    /// One with an id that no other has.
    pub(crate) fn numbered(
        id: u64,
        fs: Arc<Mounted>,
        root: Arc<Dentry>,
        flags: MountFlags,
        internal: bool,
    ) -> Arc<Mount> {
        if !Arc::ptr_eq(&root, &fs.root) {
            fs.show_part(&root);
        }
        if root.file_type() != FileType::Directory {
            OF_FILES.fetch_add(1, Ordering::Relaxed);
        }
        Arc::new(Mount {
            id,
            slots: notify::Slots::of(id, fs.dev()),
            fs,
            root,
            internal,
            usage: Usage::new(flags),
            kept_flags: AtomicU32::new(0),
            locked: AtomicBool::new(false),
            has_locked: AtomicBool::new(false),
            expiring: AtomicBool::new(false),
            owners: Once::new(),
            place: RwLock::default(),
            above: RwLock::default(),
            covers: Mutex::default(),
            sharing: Mutex::default(),
            shares: Shares::default(),
            listed: Arc::default(),
        })
    }

    /// Another mount of the same filesystem that shows what is under `root`,
    /// and hears of the same changes as `how` says.
    pub(crate) fn copy(self: &Arc<Self>, root: &Arc<Dentry>, how: Copied) -> Arc<Mount> {
        let copy = Mount::new(self.fs.clone(), root.clone(), self.flags(), false);
        copy.kept_flags
            .store(self.kept_flags.load(Ordering::Relaxed), Ordering::Relaxed);
        copy.lock(self.is_locked());
        if let Some(owners) = self.owners().filter(|_| how != Copied::Unmapped) {
            copy.set_owners(owners);
        }
        crate::propagation::relate(self, &copy, how);
        copy
    }

    pub(crate) fn flags(&self) -> MountFlags {
        self.usage.flags()
    }

    /// Whether the mount shows its whole filesystem, and not a part of it.
    fn is_whole(&self) -> bool {
        Arc::ptr_eq(&self.root, &self.fs.root)
    }

    /// The directory above `dentry`, which is not the root of the mount, or
    /// itself at the root of the filesystem. `ENOENT` where that is not in
    /// the part the mount shows: a rename through another mount may take a
    /// directory out of it, and `..` must not lead on from there.
    pub(crate) fn directory_above(&self, dentry: &Arc<Dentry>) -> Result<Arc<Dentry>> {
        let above = dentry.parent().unwrap_or_else(|| dentry.clone());
        let has_strays = || self.fs.strays.load(Ordering::Relaxed) != 0;
        match self.is_whole() || !has_strays() || above.is_within(&self.root) {
            true => Ok(above),
            false => Err(Errno::ENOENT),
        }
    }

    /// Counts a walk that came to the mount. One that many come to gets a
    /// share for each CPU. The caller has no lock.
    #[inline]
    pub(crate) fn count_walk(self: &Arc<Self>) {
        if self.shares.wanted() {
            self.split();
        }
    }

    fn split(self: &Arc<Self>) {
        // If it goes here, then after the lock, which its end takes.
        let Some(ns) = self.ns() else {
            return;
        };
        // While somebody changes a tree, more walks will come.
        if let Some(_tree) = try_tree() {
            if self.is_in(&ns) {
                ns.split(self);
            }
        }
    }

    /// `EBUSY` if the mount would become read-only with a file open for
    /// writing through it.
    pub(crate) fn set_flags(&self, flags: MountFlags) -> Result<()> {
        self.usage.set_flags(flags)
    }

    /// Whether the flags may become `flags`: those that a more privileged
    /// namespace set stay.
    pub(crate) fn may_set_flags(&self, flags: MountFlags) -> bool {
        let kept = MountFlags(self.kept_flags.load(Ordering::Relaxed));
        let hold = kept & MountFlags::LOCKABLE;
        let atime = kept == MountFlags::default()
            || flags & MountFlags::ATIME == self.flags() & MountFlags::ATIME;
        flags.contains(hold) && atime
    }

    /// Keeps the flags as a less privileged namespace gets them.
    pub(crate) fn keep_flags(&self) {
        let kept = self.flags() & MountFlags::LOCKABLE | MountFlags::ATIME;
        self.kept_flags.fetch_or(kept.0, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn owners(&self) -> Option<&UserNs> {
        self.owners.get()
    }

    pub(crate) fn set_owners(&self, owners: &UserNs) {
        self.owners.call_once(|| owners.clone());
    }

    pub(crate) fn is_locked(&self) -> bool {
        self.locked.load(Ordering::Relaxed)
    }

    pub(crate) fn lock(&self, locked: bool) {
        self.locked.store(locked, Ordering::Relaxed);
        if locked {
            self.with_mountpoint(|at| at.mount.has_locked.store(true, Ordering::Relaxed));
        }
    }

    /// Whether a locked mount sits on `dentry` of this one or below that. The
    /// caller has the tree.
    pub(crate) fn has_locked_under(&self, dentry: &Arc<Dentry>) -> bool {
        // How many are held at a time, as there is no limit to their number.
        const SOME: usize = 128;
        // Most mounts have none.
        if !self.has_locked.load(Ordering::Relaxed) {
            return false;
        }
        let mut next = (0, 0);
        loop {
            let mut some = Vec::with_capacity(SOME);
            let mut last = None;
            for (spot, above) in self.above.read().range(next..).take(SOME) {
                last = Some(*spot);
                some.extend(above.mount.upgrade());
            }
            let covers = |at: &Path| at.dentry.is_within(dentry);
            let mut locked = some.iter().filter(|mount| mount.is_locked());
            if locked.any(|mount| mount.with_mountpoint(covers) == Some(true)) {
                return true;
            }
            // No dentry has the last address.
            next = match last {
                Some((number, address)) => (number, address + 1),
                None => return false,
            };
        }
    }

    pub(crate) fn mountpoint(&self) -> Option<Path> {
        self.with_mountpoint(Path::clone)
    }

    pub(crate) fn with_mountpoint<R>(&self, look: impl FnOnce(&Path) -> R) -> Option<R> {
        self.place.read().at.as_ref().map(look)
    }

    pub(crate) fn ns(&self) -> Option<NsRef> {
        self.place.read().ns.upgrade().map(|ns| NsRef(Some(ns)))
    }

    /// The namespace of a mount that is known to be in one.
    pub(crate) fn in_tree(&self) -> NsRef {
        self.ns().expect("the mount is in a tree")
    }

    pub(crate) fn is_in(&self, ns: &MountNs) -> bool {
        core::ptr::eq(self.place.read().ns.as_ptr(), ns)
    }

    pub(crate) fn set_ns(&self, ns: Weak<MountNs>) {
        self.place.write().ns = ns;
    }

    pub(crate) fn sits_on(&self, dentry: &Arc<Dentry>) -> bool {
        let place = self.place.read();
        let at = place.at.as_ref();
        at.is_some_and(|at| Arc::ptr_eq(&at.dentry, dentry))
    }

    /// Counts a file that opens for writing through the mount, which keeps
    /// it and the filesystem from becoming read-only. `EROFS` if either is.
    pub(crate) fn add_writer(&self) -> Result<()> {
        self.fs.usage.add_writer()?;
        let added = self.usage.add_writer();
        added.inspect_err(|_| self.fs.usage.remove_writer())
    }

    pub(crate) fn remove_writer(&self) {
        self.usage.remove_writer();
        self.fs.usage.remove_writer();
    }

    /// The location the mount shows first.
    pub(crate) fn root_path(self: &Arc<Self>) -> Path {
        Path {
            dentry: self.root.clone(),
            mount: Hold::from(self),
        }
    }

    /// The mount that sits on `dentry` of this one. Waits while somebody
    /// finds out whether it can go.
    pub(crate) fn on(&self, dentry: &Arc<Dentry>) -> Option<Arc<Mount>> {
        loop {
            let above = self.above.read();
            let there = above.get(&spot(dentry))?;
            if !there.is_closed {
                return there.mount.upgrade();
            }
            drop(above);
            drop(tree());
        }
    }

    /// The same for who has the tree, whether or not it can go.
    pub(crate) fn on_in_tree(&self, dentry: &Arc<Dentry>) -> Option<Arc<Mount>> {
        self.above.read().get(&spot(dentry))?.mount.upgrade()
    }

    /// Closes the mount's place to walks, or opens it.
    fn close(&self, is_closed: bool) {
        self.with_mountpoint(|at| {
            let mut above = at.mount.above.write();
            if let Some(there) = above.get_mut(&spot(&at.dentry)) {
                there.is_closed = is_closed;
            }
        });
    }

    /// Whether one sits there, without a reference to it.
    pub(crate) fn is_under_one(&self, dentry: &Arc<Dentry>) -> bool {
        let above = self.above.read();
        let there = above.get(&spot(dentry));
        there.is_some_and(|there| there.mount.strong_count() > 0)
    }

    /// Like [`Mount::on`] for a directory from the name table. Its
    /// dentry number is unique across all trees and never reused. A bind
    /// mount may show the same dentry with different mounts on it.
    /// Recheck the name with this mount's children held still.
    pub(crate) fn on_directory(
        &self,
        number: u64,
        current: impl FnOnce() -> bool,
    ) -> Option<Arc<Mount>> {
        if number == 0 {
            return None;
        }
        let above = self.above.read();
        let (_, found) = above.range((number, 0)..=(number, usize::MAX)).next()?;
        // The slow way waits for one that is closed.
        if !current() || found.is_closed {
            return None;
        }
        found.mount.upgrade()
    }

    /// The mounts that sit on this one, in the order they came. `ENOMEM` if
    /// there is no memory for a list of so many.
    pub(crate) fn children(&self) -> Result<Vec<Arc<Mount>>> {
        self.children_in(crate::room)
    }

    /// The same in a list that `room` makes for as many.
    fn children_in(&self, room: fn(usize) -> Result<Vec<Child>>) -> Result<Vec<Arc<Mount>>> {
        // Nobody else changes it, as the caller has the tree.
        let count = self.above.read().len();
        let mut all = room(count)?;
        let above = self.above.read();
        let mounts = above.values();
        all.extend(mounts.filter_map(|above| Some((above.turn, above.mount.upgrade()?))));
        drop(above);
        all.sort_unstable_by_key(|(turn, _)| *turn);
        // In the same memory.
        Ok(all.into_iter().map(|(_, mount)| mount).collect())
    }

    /// Whether a mount sits on this one.
    pub(crate) fn has_children(&self) -> bool {
        let above = self.above.read();
        above.values().any(|above| above.mount.strong_count() > 0)
    }

    /// Puts the mount at `at`, where no other is.
    pub(crate) fn put(self: &Arc<Self>, at: Path) {
        let above = Above {
            on: at.dentry.clone(),
            mount: Arc::downgrade(self),
            is_closed: false,
            turn: TURNS.fetch_add(1, Ordering::Relaxed),
        };
        if self.is_locked() {
            at.mount.has_locked.store(true, Ordering::Relaxed);
        }
        let before = at.mount.above.write().insert(spot(&at.dentry), above);
        // One that went without being taken off.
        if before.is_none() {
            at.dentry.count_mount(true);
        }
        self.place.write().at = Some(at);
    }

    /// Takes the mount off its place, which is returned.
    pub(crate) fn take_off(&self) -> Option<Path> {
        let at = self.place.write().at.take()?;
        let gone = at.mount.above.write().remove(&spot(&at.dentry));
        debug_assert!(gone.is_some_and(|gone| core::ptr::eq(gone.mount.as_ptr(), self)));
        at.dentry.count_mount(false);
        Some(at)
    }

    /// Takes `other` off its place, which is returned, and puts this mount
    /// there. Who removes the name of the place meanwhile sees a mount on it
    /// all the time, and so takes the one off that is there in the end.
    pub(crate) fn replace(self: &Arc<Self>, other: &Mount) -> Option<Path> {
        let at = other.mountpoint()?;
        at.dentry.count_mount(true);
        other.take_off();
        self.put(at.clone());
        at.dentry.count_mount(false);
        Some(at)
    }

    /// Takes the mount off its place if it has one, and keeps that until
    /// [`Mount::forget_place`]. With `covering` it goes on covering what it
    /// covers below, which is out of any tree and keeps it from here on, with
    /// no way back down from it.
    pub(crate) fn leave(self: &Arc<Self>, covering: bool) {
        let at = match covering {
            true => self.place.write().at.take(),
            false => self.take_off(),
        };
        if let Some(at) = at.as_ref().filter(|_| covering) {
            at.mount.covers.lock().push(self.clone());
        }
        self.keep_place(at);
    }

    /// Keeps `at`, which the mount was taken off, until then.
    pub(crate) fn keep_place(&self, at: Option<Path>) {
        if at.is_some() {
            self.place.write().left = at;
        }
    }

    /// Drops the place that the mount left. The caller has no lock.
    pub(crate) fn forget_place(&self) {
        let left = self.place.write().left.take();
        drop(left);
    }

    /// The mount and all that sit on it, each after the one it is on.
    /// `ENOMEM` if there is no memory for a list of so many.
    pub(crate) fn tree(self: &Arc<Self>) -> Result<Vec<Arc<Mount>>> {
        self.walk(crate::room, |all, more| {
            let count = all.len() + more;
            if count > all.capacity() {
                let mut longer = crate::room(2 * count)?;
                longer.append(all);
                *all = longer;
            }
            Ok(())
        })
    }

    /// The same for who has to have it.
    pub(crate) fn whole_tree(self: &Arc<Self>) -> Vec<Arc<Mount>> {
        let tree = self.walk(|count| Ok(Vec::with_capacity(count)), |_, _| Ok(()));
        tree.expect("nothing failed")
    }

    /// The same, with `room` for the list of the mounts on one and `grow` for
    /// that of all.
    fn walk(
        self: &Arc<Self>,
        room: fn(usize) -> Result<Vec<Child>>,
        grow: fn(&mut Vec<Arc<Mount>>, usize) -> Result<()>,
    ) -> Result<Vec<Arc<Mount>>> {
        let mut all = alloc::vec![self.clone()];
        let mut next = 0;
        while let Some(mount) = all.get(next).cloned() {
            next += 1;
            if mount.has_children() {
                let children = mount.children_in(room)?;
                grow(&mut all, children.len())?;
                all.extend(children);
            }
        }
        Ok(all)
    }

    /// Whether the mount is `other` or sits somewhere on it.
    pub(crate) fn is_on_top_of(self: &Arc<Self>, other: &Arc<Mount>) -> bool {
        let mut at = self.clone();
        loop {
            if Arc::ptr_eq(&at, other) {
                return true;
            }
            match at.mountpoint() {
                Some(below) => at = Arc::clone(&below.mount),
                None => return false,
            }
        }
    }
}

/// Mounts that no walk comes to for as long as this is there. Without that a
/// walk could take a hold of one between the look at its holds and its
/// removal, and end the filesystem long after the unmount. The caller has
/// the tree.
pub(crate) struct Closed(Vec<Arc<Mount>>);

impl Closed {
    pub(crate) fn new(mounts: Vec<Arc<Mount>>) -> Closed {
        mounts.iter().for_each(|mount| mount.close(true));
        Closed(mounts)
    }
}

impl Deref for Closed {
    type Target = [Arc<Mount>];

    fn deref(&self) -> &[Arc<Mount>] {
        &self.0
    }
}

impl Drop for Closed {
    fn drop(&mut self) {
        self.0.iter().for_each(|mount| mount.close(false));
    }
}

impl Mount {
    /// Takes the references out that the mount has to others: to the one it
    /// is on and to those that go on covering it.
    fn take_others(&mut self) -> Vec<Arc<Mount>> {
        let mut others = core::mem::take(self.covers.get_mut());
        let at = self.place.get_mut().at.take();
        others.extend(at.and_then(|at| at.mount.into_mount()));
        others
    }
}

impl Drop for Mount {
    fn drop(&mut self) {
        notify::unmounted_at(self.id);
        if self.root.file_type() != FileType::Directory {
            OF_FILES.fetch_sub(1, Ordering::Relaxed);
        }
        for above in self.above.get_mut().values() {
            above.on.count_mount(false);
        }
        // The others go one after the other, not one within the other: there
        // may be a hundred thousand in a line.
        let mut others = self.take_others();
        while let Some(other) = others.pop() {
            if let Some(mut other) = Arc::into_inner(other) {
                others.extend(other.take_others());
            }
        }
    }
}

/// The location after descending through every mount stacked on `path`.
#[inline]
pub(crate) fn cover(mut path: Path) -> Path {
    while let Some(mount) = path.covering() {
        path = mount.root_path();
    }
    path
}
