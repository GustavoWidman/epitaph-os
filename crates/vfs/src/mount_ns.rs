//! Mount namespaces, each with a tree of mounts of its own, and what
//! changes the trees.

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::ops::{Deref, RangeInclusive};
use core::sync::atomic::{AtomicU64, Ordering};
use core::{mem, ptr};

use cred::{Capability, Cred, NsCount, NsKind, UserNs};
use lock::Mutex;
use spin::Once;

use crate::dentry::Dentry;
use crate::hold::{holders, is_free, Hold, Member};
use crate::mount::{cover, tree, Closed, Mount, MountFlags, Mounted, NsRef};
use crate::propagation::{self, Copied, Ids, Propagation, Stock, Tree, Unbindable};
use crate::{
    Dev, DirEntry, Errno, FileSystem, FileType, FsContext, Inode, Metadata, NameLock, Path, Result,
    SetAttr,
};

/// `MNT_NS_INIT_INO`, which names the initial namespace.
const INITIAL_INODE: u64 = 0xefff_fff8;
/// `fs.mount-max`, how many mounts a namespace may have.
const MOUNTS_MAX: usize = 100_000;

/// A tree of mounts, for the processes that see files through it.
///
/// Its methods are the calls of a process in the namespace: they fail with
/// `EINVAL` for a mount of another one.
pub struct MountNs {
    /// Those made later have higher ones.
    serial: u64,
    /// The number that names it, as its file in `/proc/<pid>/ns` shows.
    inode: u64,
    /// Says who may change the tree.
    owner: UserNs,
    /// For a tree that only a descriptor holds, such as `open_tree` makes:
    /// nothing mounted elsewhere shows in it.
    pub(crate) anonymous: bool,
    /// The mount that has no other below it, set once.
    root: Once<Weak<Mount>>,
    /// Every mount of the tree, by id.
    mounts: Mutex<BTreeMap<u64, Member>>,
    /// How often the tree changed.
    changes: AtomicU64,
    family: Arc<Family>,
    /// Whether somebody ends it who happened to change a tree, and may be
    /// looking at mounts.
    is_left: bool,
    counted: Option<NsCount>,
}

/// The first namespace and those made from it.
#[derive(Default)]
struct Family(Mutex<Vec<Weak<MountNs>>>);

impl Family {
    /// Those that are gone go only once there is no room, and there is room for
    /// as many more then as are left: each costs the same, however many there
    /// are. The room for many is not made with the lock held.
    fn add(&self, ns: &Arc<MountNs>) {
        let mut room = Vec::new();
        let mut all = self.0.lock();
        if all.len() == all.capacity() {
            loop {
                // Also after a wait for the lock, as others may have come and
                // gone meanwhile.
                all.retain(|one| one.strong_count() != 0);
                let wanted = 2 * all.len().max(2);
                if all.capacity() >= wanted {
                    break;
                }
                if room.capacity() >= wanted {
                    room.append(&mut all);
                    mem::swap(&mut *all, &mut room);
                    break;
                }
                drop(all);
                room = Vec::with_capacity(wanted);
                all = self.0.lock();
            }
        }
        all.push(Arc::downgrade(ns));
    }

    fn all(&self) -> Vec<Arc<MountNs>> {
        self.0.lock().iter().filter_map(Weak::upgrade).collect()
    }
}

/// The filesystem at the bottom of every tree, which is one directory.
struct Nothing;

/// What [`FileSystem::name`] says of the filesystem at the bottom.
pub const NOTHING: &str = "nullfs";

/// The filesystem at the bottom of every tree.
pub fn nothing() -> Arc<dyn FileSystem> {
    Arc::new(Nothing)
}

impl FileSystem for Nothing {
    fn root(&self) -> Arc<dyn Inode> {
        Arc::new(Nothing)
    }

    fn name_lock(&self) -> Option<&NameLock> {
        None
    }

    fn dev(&self) -> Dev {
        Dev::default()
    }

    fn name(&self) -> &'static str {
        NOTHING
    }
}

impl Inode for Nothing {
    fn metadata(&self) -> Metadata {
        Metadata::kept_by_kernel(1, FileType::Directory, 0o555)
    }

    fn setattr(&self, _attr: &SetAttr) -> Result<()> {
        Err(Errno::EPERM)
    }

    fn lookup(&self, _name: &[u8]) -> Result<Arc<dyn Inode>> {
        Err(Errno::ENOENT)
    }

    fn readdir(&self, _cookie: u64, _emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<()> {
        Ok(())
    }
}

/// What a mount is made with.
#[derive(Clone, Debug, Default)]
pub struct NewMount {
    pub flags: MountFlags,
    /// The user namespace it is mounted from.
    pub owner: UserNs,
    /// What the tables of mounts show as its source; `None` for what the
    /// filesystem itself says.
    pub source: Option<Vec<u8>>,
    /// Whether the filesystem takes no changes, through any mount.
    pub read_only: bool,
}

impl From<MountFlags> for NewMount {
    fn from(flags: MountFlags) -> NewMount {
        NewMount {
            flags,
            ..NewMount::default()
        }
    }
}

/// What is out of the trees, for who changed them to drop once it let go of
/// [`TREE`](crate::mount::TREE): the last of a filesystem may write to a
/// disk. Whoever drops this waits for those that look at one of the mounts
/// in a table. So it is here that a filesystem ends of which nothing is in
/// use, and not with a reader some time after the unmount returned.
#[derive(Default)]
struct Gone {
    mounts: Vec<Arc<Mount>>,
    places: Vec<Path>,
    /// Whether not to wait, as the caller may be such a reader.
    is_left: bool,
}

/// What it took to put a mount at a place.
struct Spot {
    root: Arc<Mount>,
    /// Where the mount was before.
    before: Option<Path>,
    /// What was at the place before, and covers the mount and what covers that.
    over: Option<Arc<Mount>>,
}

impl Spot {
    /// Puts `root` at `at`. What is there already goes on top of it.
    fn take(root: &Arc<Mount>, at: &Path) -> Spot {
        let before = root.take_off();
        let over = at.mount.on(&at.dentry);
        match &over {
            Some(over) => {
                root.replace(over);
                over.put(cover(root.root_path()));
            }
            None => root.put(at.clone()),
        }
        let root = root.clone();
        Spot { root, before, over }
    }

    /// Puts all back in its place. The memory for that is what goes with the
    /// places they leave.
    fn give_back(self) {
        match &self.over {
            Some(over) => {
                over.take_off();
                over.replace(&self.root);
            }
            None => drop(self.root.take_off()),
        }
        if let Some(before) = self.before {
            self.root.put(before);
        }
    }
}

/// How many mounts each namespace has once it has those that room was taken
/// for. None of them ends meanwhile.
#[derive(Default)]
struct Room(BTreeMap<u64, (usize, NsRef)>);

impl Room {
    /// Takes room for `more` mounts in the namespace `on` is in. `ENOSPC` if
    /// that is more than it may have.
    fn take(&mut self, on: &Arc<Mount>, more: usize) -> Result<()> {
        let ns = on.ns().ok_or(Errno::EINVAL)?;
        let has = ns.mounts.lock().len();
        let (count, _) = self.0.entry(ns.serial).or_insert((has, ns));
        *count += more;
        match *count > MOUNTS_MAX {
            true => Err(Errno::ENOSPC),
            false => Ok(()),
        }
    }
}

impl MountNs {
    fn new(
        family: &Arc<Family>,
        inode: u64,
        owner: UserNs,
        counted: Option<NsCount>,
    ) -> Arc<MountNs> {
        static SERIALS: AtomicU64 = AtomicU64::new(1);
        let ns = Arc::new(MountNs {
            serial: SERIALS.fetch_add(1, Ordering::Relaxed),
            inode,
            owner,
            anonymous: inode == 0,
            root: Once::new(),
            mounts: Mutex::default(),
            changes: AtomicU64::new(0),
            family: family.clone(),
            is_left: false,
            counted,
        });
        family.add(&ns);
        ns
    }

    /// One for a tree that only a descriptor holds.
    fn apart(&self) -> Arc<MountNs> {
        MountNs::new(&self.family, 0, self.owner.clone(), None)
    }

    /// The first namespace, whose tree has `fs` on a directory that stays
    /// empty, so that `pivot_root` may take it from there.
    pub(crate) fn initial(fs: Arc<dyn FileSystem>) -> Arc<MountNs> {
        let ns = MountNs::new(&Arc::default(), INITIAL_INODE, UserNs::INITIAL, None);
        let bottom = new_mount(Arc::new(Nothing), MountFlags::RDONLY.into());
        let root = new_mount(fs, MountFlags::default().into());
        root.put(bottom.root_path());
        ns.settle_few(&[bottom, root]);
        ns
    }

    /// The first namespace as an earlier kernel left it, for
    /// [`MountNs::settle_again`] to give it its tree.
    pub(crate) fn arrived() -> Arc<MountNs> {
        MountNs::new(&Arc::default(), INITIAL_INODE, UserNs::INITIAL, None)
    }

    /// Gives the namespace the `tree` that it had under an earlier kernel, each
    /// mount after the one it is on. That is no change to anybody who saw it
    /// there.
    pub(crate) fn settle_again(self: &Arc<Self>, tree: &[Arc<Mount>]) -> Result<()> {
        self.settle(tree, &mut Stock::default())?;
        self.changes.store(0, Ordering::Relaxed);
        Ok(())
    }

    /// The same of one that was made after this one and all that came back so
    /// far. It counts for the user `maker` of `owner`, whatever the limits are.
    pub(crate) fn next_arrived(&self, inode: u64, owner: UserNs, maker: u32) -> Arc<MountNs> {
        let counted = owner.count_on(NsKind::Mount, maker).named(inode);
        MountNs::new(&self.family, inode, owner, Some(counted))
    }

    /// The same of a tree that only a descriptor holds.
    pub(crate) fn apart_again(&self, owner: UserNs) -> Arc<MountNs> {
        MountNs::new(&self.family, 0, owner, None)
    }

    /// Whether it still has its tree, which `move_mount` takes from one that only
    /// a descriptor holds.
    pub fn has_mounts(&self) -> bool {
        !self.mounts.lock().is_empty()
    }

    /// The mount that has no other below it.
    pub(crate) fn bottom(&self) -> Arc<Mount> {
        let root = self.root.get().and_then(Weak::upgrade);
        root.expect("a namespace in use has its root")
    }

    /// A named namespace containing just the inaccessible bottom of
    /// the mount stack. It cannot expose any of the caller's files.
    pub fn empty(&self, owner: UserNs, inode: u64, counted: NsCount) -> Arc<MountNs> {
        let ns = MountNs::new(&self.family, inode, owner, Some(counted));
        let bottom = new_mount(Arc::new(Nothing), MountFlags::RDONLY.into());
        ns.settle_few(&[bottom]);
        ns
    }

    /// FSMOUNT_NAMESPACE puts the new filesystem over nullfs. A namespace
    /// owned by a less privileged user keeps the inherited restrictions.
    pub fn mount_namespace(
        &self,
        owner: UserNs,
        inode: u64,
        counted: NsCount,
        fs: Arc<dyn FileSystem>,
        with: NewMount,
    ) -> Arc<MountNs> {
        let ns = MountNs::new(&self.family, inode, owner, Some(counted));
        let tree = [
            new_mount(Arc::new(Nothing), MountFlags::RDONLY.into()),
            new_mount(fs, with),
        ];
        self.over_nullfs(&ns, &tree[0], &tree[1..]);
        ns.settle_few(&tree);
        ns
    }

    /// Puts `tree` on `bottom`.
    fn over_nullfs(&self, ns: &Arc<MountNs>, bottom: &Arc<Mount>, tree: &[Arc<Mount>]) {
        tree[0].put(bottom.root_path());
        tree[0].lock(self.root().mount.is_locked());
        if ns.owner != self.owner {
            bottom.keep_flags();
            lock_tree(tree);
            tree[0].lock(true);
        }
    }

    /// The namespace with `serial`, of all that came from the first one.
    pub fn family_member(&self, serial: u64) -> Option<Arc<MountNs>> {
        let mut all = self.family.all().into_iter();
        all.find(|ns| cred::namespace_id(ns.inode) == serial && !ns.anonymous)
    }

    pub fn inode(&self) -> u64 {
        self.inode
    }

    /// Those made later have higher ones.
    pub fn serial(&self) -> u64 {
        self.serial
    }

    pub fn is_initial(&self) -> bool {
        self.inode == INITIAL_INODE
    }

    /// The user of the owner for whom it counts.
    pub fn maker(&self) -> u32 {
        self.counted.as_ref().map_or(0, NsCount::uid)
    }

    /// The user namespace that owns it: a capability over that one is one
    /// over the tree.
    pub fn owner(&self) -> &UserNs {
        &self.owner
    }

    /// How often the tree changed.
    pub fn changes(&self) -> u64 {
        self.changes.load(Ordering::Relaxed)
    }

    fn changed(&self) {
        self.changes.fetch_add(1, Ordering::Relaxed);
    }

    /// The root of every mount of the tree, the oldest mount first.
    pub fn mount_roots(&self) -> Vec<Path> {
        self.mounts
            .lock()
            .values()
            .map(|it| it.root_path())
            .collect()
    }

    /// Shows the roots without making a concurrent unmount fail, which waits
    /// until the visit of the mount is over. So the visitor waits for no
    /// program and unmounts nothing. It can keep a path by cloning it, which
    /// does hold the mount.
    pub fn visit_roots(&self, mut visit: impl FnMut(&Path)) {
        self.visit_roots_from(0, |root| {
            visit(root);
            true
        });
    }

    /// Shows the roots of the mounts with the id `first` or a greater one in
    /// the same way, until `visit` is false for one. This holds only one of
    /// them at a time, so what others mount or unmount meanwhile may show or
    /// not.
    pub fn visit_roots_from(&self, first: u64, visit: impl FnMut(&Path) -> bool) {
        self.visit_roots_in(first..=u64::MAX, false, visit);
    }

    /// The same for the mounts with the id `last` or a smaller one, the
    /// newest first.
    pub fn visit_roots_back_from(&self, last: u64, visit: impl FnMut(&Path) -> bool) {
        self.visit_roots_in(0..=last, true, visit);
    }

    fn visit_roots_in(
        &self,
        mut ids: RangeInclusive<u64>,
        back: bool,
        mut visit: impl FnMut(&Path) -> bool,
    ) {
        while !ids.is_empty() {
            let found = {
                let mounts = self.mounts.lock();
                let mut there = mounts.range(ids.clone()).map(|(_, member)| member);
                match back {
                    true => there.next_back().map(Member::listed),
                    false => there.next().map(Member::listed),
                }
            };
            let Some(mount) = found else {
                return;
            };
            // No mount has the first number or the last.
            ids = match back {
                true => *ids.start()..=mount.id - 1,
                false => mount.id + 1..=*ids.end(),
            };
            let dentry = mount.root.clone();
            if !visit(&Path { mount, dentry }) {
                return;
            }
        }
    }

    /// The mount with the id `first` or the next greater one, held as one that
    /// [`Self::visit_roots`] shows.
    pub(crate) fn listed_from(&self, first: u64) -> Option<Hold> {
        let mounts = self.mounts.lock();
        let next = mounts.range(first..).next();
        next.map(|(_, member)| member.listed())
    }

    /// The root of the mount `id` of the tree, as [`Self::visit_roots`]
    /// shows it. An unmount waits until it is dropped.
    pub fn listed_root(&self, id: u64) -> Option<Path> {
        let mounts = self.mounts.lock();
        let mount = mounts.get(&id)?.listed();
        let dentry = mount.root.clone();
        Some(Path { mount, dentry })
    }

    /// The same root, which keeps the mount busy.
    pub fn held_root(&self, id: u64) -> Option<Path> {
        // One that is unmounted meanwhile is not found, or busy.
        let _tree = tree();
        let mounts = self.mounts.lock();
        Some(mounts.get(&id)?.root_path())
    }

    /// What `/` is to a process that enters the namespace.
    pub fn root(&self) -> Path {
        cover(self.bottom().root_path())
    }

    /// Makes `tree` that of the namespace, which nobody knows yet. If `stock`
    /// has no memory for that nothing changes but the shares of the mounts,
    /// and it fails with `ENOMEM`.
    fn settle(self: &Arc<Self>, tree: &[Arc<Mount>], stock: &mut Stock) -> Result<()> {
        self.list(tree, stock)?;
        self.root.call_once(|| Arc::downgrade(&tree[0]));
        self.take_in(tree);
        Ok(())
    }

    /// The same for a tree of a few mounts.
    fn settle_few(self: &Arc<Self>, tree: &[Arc<Mount>]) {
        let settled = self.settle(tree, &mut Stock::default());
        settled.expect("a few take no more than any call does");
    }

    /// Adds the mounts of `tree` to the list of the namespace's, or none with
    /// `ENOMEM` if `stock` has no memory for that. Until they are on a mount
    /// that is in the namespace nobody finds them from its root.
    fn list(&self, tree: &[Arc<Mount>], stock: &mut Stock) -> Result<()> {
        for (index, mount) in tree.iter().enumerate() {
            if let Err(err) = stock.take() {
                self.unlist(&tree[..index]);
                return Err(err);
            }
            let member = Member::from(mount.clone());
            self.mounts.lock().insert(mount.id, member);
        }
        Ok(())
    }

    /// Takes the mounts of `tree`, which the caller has, off the list again.
    fn unlist(&self, tree: &[Arc<Mount>]) {
        for mount in tree {
            let member = self.mounts.lock().remove(&mount.id);
            drop(member);
        }
    }

    /// Makes the mounts of `tree`, which are listed, part of the namespace.
    fn take_in(self: &Arc<Self>, tree: &[Arc<Mount>]) {
        for mount in tree {
            mount.set_ns(Arc::downgrade(self));
        }
        self.changed();
    }

    /// Gives `mount` a share for each CPU if it is in the tree.
    pub(crate) fn split(&self, mount: &Arc<Mount>) {
        let mut mounts = self.mounts.lock();
        mounts
            .get_mut(&mount.id)
            .into_iter()
            .for_each(Member::split);
    }

    /// Takes the shares of `mount`, for [`is_free`].
    fn take_shares(&self, mount: &Arc<Mount>) -> impl Sized {
        let mut mounts = self.mounts.lock();
        mounts.get_mut(&mount.id).map(Member::take_shares)
    }

    /// Whether a mount of the tree sits on `dentry`.
    pub(crate) fn mounts_on(&self, dentry: &Arc<Dentry>) -> bool {
        let mounts = self.mounts.lock();
        mounts.values().any(|mount| mount.sits_on(dentry))
    }

    /// `EINVAL` unless `path` is in the namespace's tree.
    fn check(&self, path: &Path) -> Result<()> {
        if path.mount.is_in(self) {
            Ok(())
        } else {
            Err(Errno::EINVAL)
        }
    }

    /// `EINVAL` unless the mount of `path` is in the namespace's tree or in
    /// one that a descriptor holds, which is returned.
    fn check_changeable(&self, path: &Path) -> Result<bool> {
        let anonymous = path.mount.ns().is_some_and(|ns| ns.anonymous);
        if !anonymous {
            self.check(path)?;
        }
        Ok(anonymous)
    }

    /// Attaches `fs` on `at`, over whatever is mounted there. Fails with
    /// `ENOTDIR` if `at` is no directory.
    pub fn mount(
        &self,
        at: &Path,
        fs: Arc<dyn FileSystem>,
        with: impl Into<NewMount>,
    ) -> Result<()> {
        let mount = new_mount(fs, with.into());
        self.graft(alloc::vec![mount], at)
    }

    /// Attaches the new tree `new` at `to`.
    fn graft(&self, new: Tree, to: &Path) -> Result<()> {
        self.graft_with(|_| Ok(new), to)
    }

    /// Attaches the new tree that `make` returns at `to`. No mount in it goes
    /// unseen by who removes the name of the file it is on: until the tree is
    /// attached nobody finds it from the namespaces.
    fn graft_with(&self, make: impl FnOnce(&mut Stock) -> Result<Tree>, to: &Path) -> Result<()> {
        let mut gone = Gone::default();
        let mut stock = Stock::default();
        let tree = tree();
        let new = make(&mut stock)?;
        let top = new[0].clone();
        let grafted = self.graft_locked(&new, to, &mut gone, &mut stock);
        if grafted.is_err() {
            gone.dissolve(new);
        }
        drop(tree);
        self.keep_named(&top);
        grafted
    }

    /// Takes `mount`, which the caller has just put on a file, off again if
    /// the name of the file went meanwhile, as if that came after.
    fn keep_named(&self, mount: &Mount) {
        if let Some(at) = mount.mountpoint().filter(|at| at.dentry.went()) {
            self.unmount_from(&at);
        }
    }

    fn graft_locked(
        &self,
        new: &Tree,
        to: &Path,
        gone: &mut Gone,
        stock: &mut Stock,
    ) -> Result<()> {
        let to = cover(to.clone());
        if to.is_unlinked() || !to.inode().mountable() {
            return Err(Errno::ENOENT);
        }
        self.check(&to)?;
        if to.is_dir() != (new[0].root.file_type() == crate::FileType::Directory) {
            return Err(Errno::ENOTDIR);
        }
        self.attach(new, to, false, gone, stock)
    }

    /// Attaches `tree` at `to`, which nothing covers, and copies
    /// of it on every mount that hears of it. `listed` is whether its mounts
    /// are in the namespace's list already. Fails with `ENOSPC` when that is
    /// more than a namespace may have, and with `ENOMEM` if there is no memory
    /// for so many. Everything is as it was then, though what was put on a
    /// mount may have shown there meanwhile.
    fn attach(
        &self,
        tree: &Tree,
        to: Path,
        listed: bool,
        gone: &mut Gone,
        stock: &mut Stock,
    ) -> Result<()> {
        let mut room = Room::default();
        room.take(&to.mount, if listed { 0 } else { tree.len() })?;
        let (mut echoes, mut done) = (Vec::new(), Ok(()));
        let mut since = None;
        if let Some(group) = propagation::peers(&to.mount) {
            since = Some(propagation::share(tree, stock)?);
            let may = &mut |on: &Arc<Mount>| room.take(on, tree.len());
            (echoes, done) =
                propagation::echoes(&tree[0], &to.mount, &group, &to.dentry, may, stock);
            // One of these could be the namespace's own.
            if !echoes.is_empty() && tree[0].root.inode().pins_mounts().is_some() {
                done = done.and(Err(Errno::EINVAL));
            }
        }
        for echo in &echoes {
            if echo.at.mount.in_tree().owner != self.owner {
                lock_tree(&echo.tree);
            }
        }
        let trees = |from: usize| {
            let here = core::iter::once((&tree[..], &to));
            let there = echoes.iter().map(|echo| (&echo.tree[..], &echo.at));
            here.chain(there).skip(from)
        };
        let first = usize::from(listed);
        let mut lists = first;
        let mut spots = Vec::new();
        for (tree, at) in trees(first) {
            done = done.and_then(|()| at.mount.in_tree().list(tree, stock));
            lists += usize::from(done.is_ok());
        }
        if done.is_ok() {
            let list = crate::room(1 + echoes.len());
            done = list.map(|list| spots = list);
        }
        for (tree, at) in trees(0) {
            done = done.and_then(|()| stock.take());
            if done.is_ok() {
                spots.push(Spot::take(&tree[0], at));
            }
        }
        if done.is_err() {
            spots.into_iter().rev().for_each(Spot::give_back);
            for (tree, at) in trees(first).take(lists - first) {
                at.mount.in_tree().unlist(tree);
            }
            for echo in echoes {
                gone.dissolve(echo.tree);
            }
            if let Some(since) = since {
                propagation::unshare(tree, since);
            }
            return done;
        }
        for (tree, at) in trees(0) {
            at.mount.in_tree().take_in(tree);
        }
        let first = spots.into_iter().next();
        gone.places.extend(first.and_then(|spot| spot.before));
        Ok(())
    }

    /// `MS_BIND`: shows the file or directory `from` at `to` as well, over
    /// whatever is mounted there. With `recursive` (`MS_REC`) the mounts
    /// under `from` show under `to` too. Fails with `ENOTDIR` if one is a
    /// directory and the other is not, and with `EINVAL` if `from` is on an
    /// unbindable mount, or showed without the mounts under it would give
    /// away what they cover. A recursive one that would do so by leaving out
    /// an unbindable mount fails with `EPERM`.
    pub fn bind(&self, from: &Path, to: &Path, recursive: bool) -> Result<()> {
        if from.is_dir() != to.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        if from.is_unlinked() {
            return Err(Errno::ENOENT);
        }
        // The files of namespaces below it are not copied.
        if self.would_stay(from.inode()) {
            return Err(Errno::EINVAL);
        }
        self.graft_with(
            |stock| self.copied(from, recursive, Copied::Alike, stock),
            to,
        )
    }

    /// Whether the namespace would keep itself, through others or not, and
    /// never go, if `inode` was mounted in it: a mount of a namespace's file
    /// keeps that one, so only those made later may be mounted here.
    fn would_stay(&self, inode: &Arc<dyn Inode>) -> bool {
        let kept = inode.pins_mounts();
        kept.is_some_and(|ns| ns.serial <= self.serial)
    }

    /// A tree of its own with a copy of what `from` shows.
    fn copied(&self, from: &Path, recursive: bool, how: Copied, stock: &mut Stock) -> Result<Tree> {
        if propagation::is_unbindable(&from.mount) {
            return Err(Errno::EINVAL);
        }
        let alone = from.mount.internal && from.dentry.name_alone().is_some();
        let anonymous = from.mount.ns().is_some_and(|ns| ns.anonymous);
        if !from.mount.is_in(self) && !alone && !anonymous {
            return Err(Errno::EINVAL);
        }
        let copy = match recursive {
            true => {
                let skip = if matches!(how, Copied::Slave) {
                    Unbindable::Copy
                } else {
                    propagation::may_skip_unbindable(&from.mount, &from.dentry)?;
                    Unbindable::Skip
                };
                propagation::copy_tree(&from.mount, &from.dentry, how, skip, stock)?.new
            }
            false
                if matches!(how, Copied::Slave)
                    && from.mount.children()?.iter().any(|child| {
                        child
                            .mountpoint()
                            .is_some_and(|at| at.dentry.is_within(&from.dentry))
                    }) =>
            {
                return Err(Errno::EINVAL)
            }
            false if from.mount.has_locked_under(&from.dentry) => return Err(Errno::EINVAL),
            false => alloc::vec![from.mount.copy(&from.dentry, how)],
        };
        copy[0].lock(false);
        Ok(copy)
    }

    /// What `from` shows in a mount that is in no tree, as
    /// [`Path::apart`] makes it, for a filesystem of files of others that
    /// `cred` mounts. `EINVAL` for a mount that is unbindable, that is not in
    /// the namespace, or that has one on it which must go on covering what it
    /// covers. The mount may be the first of a tree that only a descriptor
    /// holds, for who has `CAP_SYS_ADMIN` over that.
    pub fn layer(&self, from: &Path, cred: &Cred) -> Result<Path> {
        let _tree = tree();
        let mount = &from.mount;
        if propagation::is_unbindable(mount) {
            return Err(Errno::EINVAL);
        }
        if !mount.is_in(self) {
            let ns = mount.ns().filter(|ns| ns.anonymous);
            let ns = ns.ok_or(Errno::EINVAL)?;
            let tree = mount.tree()?;
            let stays = tree.iter().any(|it| self.would_stay(it.root.inode()));
            if mount.mountpoint().is_some() || stays {
                return Err(Errno::EINVAL);
            }
            cred.require_in(&ns.owner, Capability::SysAdmin)?;
        }
        if from.mount.has_locked_under(&from.dentry) {
            return Err(Errno::EINVAL);
        }
        Ok(from.apart())
    }

    /// `MS_MOVE`: attaches the mount whose root is `from` at `to` instead,
    /// on top of whatever is mounted there. Fails with `EINVAL` if `from`
    /// is not the root of a mount, or is the root of the tree, or must stay
    /// where it is, and with `ELOOP` if `to` lies inside the mount it moves
    /// or the namespace would keep itself with it.
    ///
    /// `from` may also be the root of a tree that only a descriptor holds,
    /// which is a tree no more then.
    pub fn move_mount(&self, from: &Path, to: &Path) -> Result<()> {
        let (mut gone, mut stock) = <(Gone, Stock)>::default();
        let tree = tree();
        let moved = self.move_locked(from, cover(to.clone()), &mut gone, &mut stock);
        drop(tree);
        self.keep_named(&from.mount);
        moved
    }

    /// `MOVE_MOUNT_BENEATH`: attaches the mount whose root is `from` below
    /// the topmost one at `over`, a mount's root, so that it shows once that
    /// one is unmounted. Fails as [`MountNs::move_mount`] does, and with
    /// `EINVAL` below the mount with `root`, the caller's root directory,
    /// below one that must stay, and where what is mounted would come back
    /// on top of either mount.
    pub fn move_beneath(&self, from: &Path, over: &Path, root: &Path) -> Result<()> {
        let (mut gone, mut stock) = <(Gone, Stock)>::default();
        let tree = tree();
        let moved = beneath(from, over, root)
            .and_then(|place| self.move_locked(from, place, &mut gone, &mut stock));
        drop(tree);
        self.keep_named(&from.mount);
        moved
    }

    fn move_locked(&self, from: &Path, to: Path, gone: &mut Gone, stock: &mut Stock) -> Result<()> {
        if to.is_unlinked() || !to.inode().mountable() {
            return Err(Errno::ENOENT);
        }
        self.check(&to)?;
        if !from.is_mount_root() || from.is_dir() != to.is_dir() {
            return Err(Errno::EINVAL);
        }
        let mount = &from.mount;
        let ns = mount.ns().ok_or(Errno::EINVAL)?;
        let below = mount.mountpoint();
        let movable = match &below {
            Some(below) => {
                mount.is_in(self) && !mount.is_locked() && !propagation::is_shared(&below.mount)
            }
            None => ns.anonymous,
        };
        let tree = mount.tree()?;
        let unbindable = || tree.iter().any(|it| propagation::is_unbindable(it));
        if !movable || propagation::is_shared(&to.mount) && unbindable() {
            return Err(Errno::EINVAL);
        }
        let stays = tree.iter().any(|it| self.would_stay(it.root.inode()));
        if stays || to.mount.is_on_top_of(mount) {
            return Err(Errno::ELOOP);
        }
        let here = ptr::eq(Arc::as_ptr(&ns), self);
        self.attach(&tree, to, here, gone, stock)?;
        if !here {
            ns.unlist(&tree);
            ns.changed();
        }
        Ok(())
    }

    /// Takes `gone` out of the list of the tree's mounts, and returns what
    /// the list had of those that CPUs have shares of. The caller has the
    /// mounts.
    fn let_go(&self, gone: &Ids) -> Vec<Member> {
        let mut mounts = self.mounts.lock();
        let before = mounts.len();
        let members = gone.iter().filter_map(|id| mounts.remove(id));
        let split = members.filter(Member::is_split).collect();
        let is_same = mounts.len() == before;
        drop(mounts);
        if !is_same {
            self.changed();
        }
        split
    }

    /// `EINVAL` if `at` is no root of a mount here, or of one that must stay.
    pub fn may_unmount(&self, at: &Path) -> Result<()> {
        if !at.is_mount_root() {
            return Err(Errno::EINVAL);
        }
        let at = cover(at.clone());
        self.check(&at)?;
        match at.mount.is_locked() {
            true => Err(Errno::EINVAL),
            false => Ok(()),
        }
    }

    /// `umount2`: takes the mount whose root is `at` out of the tree, and
    /// what hears of it out of the others. Fails with `EINVAL` if `at` is no
    /// mount's root, is the root of the tree or must stay, and with `EBUSY`
    /// while something else is mounted inside it or anything but `at` holds
    /// a place in it, such as an open file or a working directory. With
    /// `detach` (`MNT_DETACH`) it goes out of the tree at once, with the
    /// mounts inside it, and the filesystem learns it is unmounted once the
    /// last place in it goes.
    pub fn unmount(&self, at: Path, detach: bool) -> Result<()> {
        self.remove_mount(at, detach, false)
    }

    /// Marks a free mount and removes it on a second request without a visit.
    pub fn expire(&self, at: Path) -> Result<()> {
        self.remove_mount(at, false, true)
    }

    fn remove_mount(&self, at: Path, detach: bool, expire: bool) -> Result<()> {
        self.may_unmount(&at)?;
        // Without a hold at the share of a CPU.
        let mount = &Arc::clone(&cover(at).mount);
        let (mut gone, mut stock) = <(Gone, Stock)>::default();
        {
            let _tree = tree();
            if mount.mountpoint().is_none() || mount.is_locked() {
                return Err(Errno::EINVAL);
            }
            let mut closed = None;
            if !detach {
                if mount.has_children() {
                    return Err(Errno::EBUSY);
                }
                // `mount` holds the mount, and the list of its echoes each of
                // them; anything more is a user.
                let mut free = propagation::echoes_at(mount, &mut stock)?;
                free.retain(|echo| !echo.has_children());
                free.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
                free.push(mount.clone());
                let free = closed.insert(Closed::new(free));
                let (mount, echoes) = free.split_last().expect("it has the mount");
                if holders(mount) > 2 || echoes.iter().any(|echo| holders(echo) > 1) {
                    return Err(Errno::EBUSY);
                }
            }
            if expire && !mount.expiring.swap(true, Ordering::Relaxed) {
                return Err(Errno::EAGAIN);
            }
            if let Some(closed) = &closed {
                // One that is found in use after all keeps no shares, which
                // only makes it slower.
                for mount in closed.iter() {
                    drop(mount.ns().map(|ns| ns.take_shares(mount)));
                }
                let (mount, echoes) = closed.split_last().expect("it has the mount");
                if !is_free(mount, 2) || !echoes.iter().all(|echo| is_free(echo, 1)) {
                    return Err(Errno::EBUSY);
                }
            }
            let tree = mount.tree()?;
            let echoes = propagation::echoes_of_unmount(&tree, &mut stock)?;
            let mut doomed = crate::room(tree.len() + echoes.len())?;
            doomed.extend(tree);
            doomed.extend(echoes);
            let ids = Ids::of(&doomed)?;
            gone.take_out(doomed, &ids);
        }
        drop(gone);
        Ok(())
    }

    /// `mount` with `MS_SHARED`, `MS_SLAVE`, `MS_PRIVATE` or
    /// `MS_UNBINDABLE`: how the mount whose root is `at`, and with
    /// `recursive` those on it, take part in each other's changes. `ENOMEM`
    /// if there is no memory for the groups of shared ones.
    pub fn set_propagation(&self, at: &Path, to: Propagation, recursive: bool) -> Result<()> {
        if !at.is_mount_root() {
            return Err(Errno::EINVAL);
        }
        let _tree = tree();
        self.check_changeable(at)?;
        let mounts = part(&at.mount, recursive)?;
        match to {
            Propagation::Shared => {
                propagation::share(&mounts, &mut Stock::default())?;
            }
            _ => mounts.iter().for_each(|it| propagation::change(it, to)),
        }
        self.changed();
        Ok(())
    }

    /// Whether the mount whose root is `at` may get the flags that `change`
    /// gives for those there are: `EPERM` if one is locked.
    pub fn may_set_flags(
        &self,
        at: &Path,
        change: impl Fn(MountFlags) -> MountFlags,
    ) -> Result<()> {
        let _tree = tree();
        self.check_changeable(at)?;
        match at.mount.may_set_flags(change(at.mount.flags())) {
            true => Ok(()),
            false => Err(Errno::EPERM),
        }
    }

    /// Changes what the mount whose root is `at`, and with `recursive` those
    /// on it, do not let their files do: `change` gives the flags for those
    /// there are. With `owners` it makes them ID-mapped mounts of that user
    /// namespace, for a caller with these credentials. Changes none if one
    /// may not have what it would get, which is `EPERM` or what
    /// [`may_own`] says, or would become read-only with a file open for
    /// writing through it, which is `EBUSY`. `EINVAL` for a namespace that
    /// lacks a map of users or of groups.
    pub fn set_flags(
        &self,
        at: &Path,
        recursive: bool,
        owners: Option<(&UserNs, &Cred)>,
        change: impl Fn(MountFlags) -> MountFlags,
    ) -> Result<()> {
        if !at.is_mount_root() || owners.is_some_and(|(owners, _)| !owners.is_mapped()) {
            return Err(Errno::EINVAL);
        }
        let _tree = tree();
        let anonymous = self.check_changeable(at)?;
        let mounts = part(&at.mount, recursive)?;
        if !mounts.iter().all(|it| it.may_set_flags(change(it.flags()))) {
            return Err(Errno::EPERM);
        }
        if let Some((owners, cred)) = owners {
            for mount in &mounts {
                may_own(mount, owners, cred, anonymous)?;
            }
        }
        let mut changed = crate::room(mounts.len())?;
        for mount in &mounts {
            let before = mount.flags();
            if let Err(err) = mount.set_flags(change(before)) {
                for (mount, before) in changed {
                    let _ = Mount::set_flags(mount, before);
                }
                return Err(err);
            }
            changed.push((mount, before));
        }
        if let Some((owners, _)) = owners {
            mounts.iter().for_each(|mount| mount.set_owners(owners));
        }
        self.changed();
        Ok(())
    }

    /// `CLONE_NEWNS`: a namespace with a copy of this one's tree, owned by
    /// `owner`, for the process whose root and working directory `fs` has,
    /// which go over to the copies of the mounts they are on. If `owner` is
    /// another user namespace the copies only hear of changes, and keep
    /// what they cover and forbid. `ENOMEM` if there is no memory for them.
    pub fn copy(
        &self,
        owner: UserNs,
        inode: u64,
        counted: NsCount,
        fs: &FsContext,
    ) -> Result<Arc<MountNs>> {
        let ns = MountNs::new(&self.family, inode, owner, Some(counted));
        let (mut gone, mut stock) = <(Gone, Stock)>::default();
        let _tree = tree();
        let old = self.root.get().and_then(Weak::upgrade);
        let old = old.expect("a namespace in use has its root");
        let privileged = ns.owner == self.owner;
        let how = if privileged {
            Copied::Alike
        } else {
            Copied::Slave
        };
        let all = Unbindable::Copy;
        let copies = propagation::copy_tree(&old, &old.root, how, all, &mut stock)?;
        if !privileged {
            lock_tree(&copies.new);
        }
        if let Err(err) = ns.settle(&copies.new, &mut stock) {
            gone.dissolve(copies.new);
            return Err(err);
        }
        // The copies of the mounts `fs` is on, which are where those are.
        for (from, to) in copies.old.iter().zip(&copies.new) {
            fs.carry_over(from, to);
        }
        drop(_tree);
        Ok(ns)
    }

    /// `open_tree` with `OPEN_TREE_CLONE`: a copy of what `from` shows, as a
    /// tree that only the namespace returned holds.
    pub fn copy_apart(&self, from: &Path, recursive: bool) -> Result<(Path, Arc<MountNs>)> {
        self.copy_with(from, recursive, self.apart(), None)
    }

    /// A clone for open_tree_attr that clears or replaces the inherited
    /// ID map before the caller can observe the new tree.
    pub fn copy_unmapped(
        &self,
        from: &Path,
        recursive: bool,
        cred: &Cred,
    ) -> Result<(Path, Arc<MountNs>)> {
        self.copy_with(from, recursive, self.apart(), Some(cred))
    }

    /// OPEN_TREE_NAMESPACE copies a directory over the bottom of a new
    /// namespace. An owner with less authority must keep every child mount.
    pub fn copy_namespace(
        &self,
        owner: UserNs,
        inode: u64,
        counted: NsCount,
        from: &Path,
        recursive: bool,
    ) -> Result<Arc<MountNs>> {
        if !from.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        let ns = MountNs::new(&self.family, inode, owner, Some(counted));
        Ok(self.copy_with(from, recursive, ns, None)?.1)
    }

    fn copy_with(
        &self,
        from: &Path,
        recursive: bool,
        ns: Arc<MountNs>,
        reset: Option<&Cred>,
    ) -> Result<(Path, Arc<MountNs>)> {
        let (mut gone, mut stock) = <(Gone, Stock)>::default();
        let _tree = tree();
        let how = if ns.owner != self.owner {
            Copied::Slave
        } else if reset.is_some() {
            Copied::Unmapped
        } else {
            Copied::Alike
        };
        let mut copy = self.copied(from, recursive, how, &mut stock)?;
        let made = reset.map_or(Ok(()), |cred| {
            copy.iter().try_for_each(|mount| may_map(mount, cred))
        });
        let root = copy[0].root_path();
        let settled = made.and_then(|()| {
            if ns.anonymous {
                return ns.settle(&copy, &mut stock);
            }
            let mut tree = crate::room(1 + copy.len())?;
            tree.push(new_mount(Arc::new(Nothing), MountFlags::RDONLY.into()));
            tree.append(&mut copy);
            copy = tree;
            self.over_nullfs(&ns, &copy[0], &copy[1..]);
            ns.settle(&copy, &mut stock)
        });
        match settled {
            Ok(()) => Ok((root, ns)),
            Err(err) => {
                gone.dissolve(copy);
                Err(err)
            }
        }
    }

    /// `fsmount`: `fs` mounted in a tree that only the namespace returned
    /// holds.
    pub fn mount_apart(
        &self,
        fs: Arc<dyn FileSystem>,
        with: impl Into<NewMount>,
    ) -> (Path, Arc<MountNs>) {
        let ns = self.apart();
        let mount = new_mount(fs, with.into());
        let root = mount.root_path();
        ns.settle_few(&[mount]);
        (root, ns)
    }

    pub(crate) fn visit_every_mount(&self, mut visit: impl FnMut(&Path)) {
        for ns in self.family.all() {
            ns.visit_roots(&mut visit);
        }
    }

    /// Takes what is mounted on the file at `path`, whose name is gone, out
    /// of every tree. Only other namespaces than the caller's have any
    /// there.
    pub(crate) fn unmount_from(&self, path: &Path) {
        if !path.dentry.may_be_mountpoint() {
            return;
        }
        let mut gone = Gone::default();
        let tree = tree();
        // Whoever makes a copy of one of them has it in there by the time it
        // lets go of the trees, so one that comes later has no such mount.
        let all = self.family.all();
        for ns in &all {
            let on = |mount: &&Arc<Mount>| mount.sits_on(&path.dentry);
            let mounts = ns.mounts.lock();
            let found: Vec<_> = mounts
                .values()
                .map(Deref::deref)
                .filter(on)
                .cloned()
                .collect();
            drop(mounts);
            for mount in found {
                let doomed = mount.whole_tree();
                let ids = Ids::of_all(&doomed);
                gone.take_out(doomed, &ids);
            }
        }
        drop(tree);
    }

    /// `pivot_root`: the mount whose root is `new` takes the place of the
    /// one whose root is `root`, the caller's, which goes to `old` under
    /// `new`. The processes at `root` are for the caller to move. Fails
    /// with `EINVAL` for anything but a mount on another that is below the
    /// root, with `old` below it, and for shared ones, and with `EBUSY` if
    /// `new` or `old` is on the root's mount.
    pub fn pivot_root(&self, root: &Path, new: &Path, old: &Path) -> Result<()> {
        if !new.is_dir() || !old.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        let mut gone = Gone::default();
        let tree = tree();
        let pivoted = self.pivot_locked(root, new, old, &mut gone);
        drop(tree);
        self.keep_named(&root.mount);
        pivoted
    }

    fn pivot_locked(&self, root: &Path, new: &Path, old: &Path, gone: &mut Gone) -> Result<()> {
        let old = cover(old.clone());
        if old.is_unlinked() {
            return Err(Errno::ENOENT);
        }
        let below = |mount: &Arc<Mount>| mount.mountpoint().map(|at| Arc::clone(&at.mount));
        let shared =
            |mount: Option<Arc<Mount>>| mount.is_some_and(|it| propagation::is_shared(&it));
        if propagation::is_shared(&old.mount)
            || shared(below(&new.mount))
            || shared(below(&root.mount))
            || !root.mount.is_in(self)
            || !new.mount.is_in(self)
            || !old.mount.is_in(self)
            || new.mount.is_locked()
        {
            return Err(Errno::EINVAL);
        }
        if new.is_unlinked() {
            return Err(Errno::ENOENT);
        }
        if Arc::ptr_eq(&new.mount, &root.mount) || Arc::ptr_eq(&old.mount, &root.mount) {
            return Err(Errno::EBUSY);
        }
        if !root.is_mount_root()
            || !new.is_mount_root()
            || below(&root.mount).is_none()
            || below(&new.mount).is_none()
            || !old.is_under(new)
            || !new.is_under(root)
        {
            return Err(Errno::EINVAL);
        }
        gone.places.extend(new.mount.take_off());
        new.mount.lock(root.mount.is_locked());
        root.mount.lock(false);
        new.mount
            .replace(&root.mount)
            .expect("the root is on a mount");
        root.mount.put(old);
        self.changed();
        Ok(())
    }

    /// Whether the tree shows a whole filesystem of the type `name`, with no
    /// more than `flags` takes from it and nothing of it covered by a mount
    /// that must stay, but for empty directories. Who may not mount
    /// anything may mount one of those, which shows nothing new. `ENOMEM` if
    /// there is no memory to find out.
    pub fn shows_all_of(&self, name: &str, flags: MountFlags) -> Result<bool> {
        let _tree = tree();
        let mounts = self.mounts.lock();
        let whole = mounts.values().filter(|mount| {
            mount.fs.name() == name
                && mount.root.parent().is_none()
                && mount.may_set_flags(flags | !(MountFlags::RDONLY | MountFlags::ATIME))
        });
        for mount in whole {
            let covered = mount.children()?.iter().any(|child| {
                let at = child.mountpoint().expect("a child has a place");
                child.is_locked() && !is_empty(&at.dentry)
            });
            if !covered {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

impl MountNs {
    /// The namespace for somebody else to end than who let go of it last.
    pub(crate) fn for_others(mut self) -> MountNs {
        self.is_left = true;
        self
    }

    /// Takes the mounts out that are left. Returns the namespaces that they
    /// kept.
    fn end(&mut self) -> Vec<Arc<MountNs>> {
        let mounts = core::mem::take(self.mounts.get_mut());
        if mounts.is_empty() {
            return Vec::new();
        }
        let pinned = mounts.values().map(|it| it.root.inode().pins_mounts());
        let kept = pinned.flatten().cloned().collect();
        let mut gone = Gone::default();
        gone.is_left = self.is_left;
        let tree = tree();
        gone.dissolve(mounts.values().map(|it| Arc::clone(it)).collect());
        drop(tree);
        // The list looks at them too.
        drop(mounts);
        kept
    }
}

impl Drop for MountNs {
    /// The namespaces that only mounts here kept end one after the other,
    /// not one within the other: there may be any number in a line.
    fn drop(&mut self) {
        let mut next = self.end();
        while let Some(ns) = next.pop() {
            if let Some(mut ns) = Arc::into_inner(ns) {
                next.extend(ns.end());
            }
            crate::pause();
        }
    }
}

/// The place of the topmost mount at `over`, for the mount of `from` to go
/// there below it.
fn beneath(from: &Path, over: &Path, root: &Path) -> Result<Path> {
    if !over.is_mount_root() {
        return Err(Errno::EINVAL);
    }
    let top = cover(over.clone()).mount;
    let place = top.mountpoint().ok_or(Errno::EINVAL)?;
    let (moved, below) = (&from.mount, &place.mount);
    let covered = moved.on(&moved.root).is_some();
    let comes_back =
        |on: &Arc<Mount>| Arc::ptr_eq(&on.root, &place.dentry) && propagation::reaches(below, on);
    if top.is_locked()
        || covered
        || Arc::ptr_eq(&top, &root.mount)
        || moved.is_on_top_of(&top)
        || comes_back(&top)
        || moved.mountpoint().is_some() && comes_back(moved)
    {
        return Err(Errno::EINVAL);
    }
    Ok(place)
}

/// Whether whoever has `cred` may give the files of `mount` the owners of
/// `owners`. `EPERM` for a mount that has others already and for who does not
/// rule over the filesystem, and `EINVAL` for a filesystem that takes none,
/// for its own namespace and for a mount that is in a tree others see, which
/// `apart` says it is not: they may have files of it open.
fn may_own(mount: &Mount, owners: &UserNs, cred: &Cred, apart: bool) -> Result<()> {
    let own = &mount.fs.owner;
    if owners == own {
        return Err(Errno::EINVAL);
    }
    if mount.owners().is_some() {
        return Err(Errno::EPERM);
    }
    may_map(mount, cred)?;
    match apart {
        true => Ok(()),
        false => Err(Errno::EINVAL),
    }
}

/// Creating, replacing and removing a mapping all require authority
/// over the filesystem behind each mount in the copy.
fn may_map(mount: &Mount, cred: &Cred) -> Result<()> {
    if !mount.fs.takes_owners() {
        return Err(Errno::EINVAL);
    }
    cred.require_in(&mount.fs.owner, Capability::SysAdmin)
}

fn new_mount(fs: Arc<dyn FileSystem>, with: NewMount) -> Arc<Mount> {
    let flags = with.flags;
    let (fs, root) = Mounted::new(fs, with);
    Mount::new(fs, root, flags, false)
}

/// `mount` alone, or with all that sit on it.
fn part(mount: &Arc<Mount>, recursive: bool) -> Result<Vec<Arc<Mount>>> {
    match recursive {
        true => mount.tree(),
        false => Ok(alloc::vec![mount.clone()]),
    }
}

/// Makes `tree` one that came from a more privileged namespace: its mounts
/// keep what they forbid, and all but the first stay where they cover
/// something.
fn lock_tree(tree: &[Arc<Mount>]) {
    for (index, mount) in tree.iter().enumerate() {
        mount.keep_flags();
        mount.lock(index != 0);
    }
}

/// Whether it is a directory without anything in it.
fn is_empty(dentry: &Dentry) -> bool {
    let mut empty = true;
    let listed = dentry.inode().readdir(0, &mut |entry| {
        empty = matches!(entry.name, b"." | b"..");
        empty
    });
    empty && listed.is_ok()
}

impl Gone {
    /// Takes `doomed`, which have the ids `ids`, out of their trees. What
    /// covers one whole and stays moves down to its place.
    fn take_out(&mut self, doomed: Vec<Arc<Mount>>, ids: &Ids) {
        let goes = |mount: &Arc<Mount>| ids.has(mount);
        let mut spaces: BTreeMap<u64, NsRef> = BTreeMap::new();
        for mount in &doomed {
            if let Some(ns) = mount.ns() {
                spaces.entry(ns.serial).or_insert(ns);
            }
            if mount.mountpoint().is_none_or(|at| goes(&at.mount)) {
                continue;
            }
            let at = match propagation::cover_left(mount, &goes) {
                Some(left) => {
                    left.take_off();
                    left.replace(mount)
                }
                None => mount.take_off(),
            };
            mount.keep_place(at);
        }
        for ns in spaces.values() {
            drop(ns.let_go(ids));
        }
        self.dissolve(doomed);
    }

    /// Ends what the mounts of a tree are to each other and to those that
    /// hear of them. A locked mount goes on covering what it covers, for who
    /// still holds a place in the mount below.
    fn dissolve(&mut self, mut mounts: Vec<Arc<Mount>>) {
        propagation::end(&mut mounts);
        for mount in &mounts {
            mount.set_ns(Weak::new());
            mount.leave(mount.is_locked());
        }
        match self.mounts.is_empty() {
            true => self.mounts = mounts,
            false => self.mounts.extend(mounts),
        }
    }
}

impl Drop for Gone {
    fn drop(&mut self) {
        self.mounts.iter().for_each(|mount| mount.forget_place());
        if !self.is_left {
            crate::ending();
            let looks = self.mounts.iter().map(|mount| &mount.listed);
            looks.for_each(|listed| listed.wait_for_looks());
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    use super::*;

    /// Whoever has the last reference to a namespace from one of its mounts
    /// may be a reader of the mount table, which does not wait for itself.
    #[test]
    fn a_reader_ends_the_namespace_of_what_it_looks_at() {
        let (done, is_done) = mpsc::channel();
        thread::spawn(move || {
            let ns = MountNs::initial(Arc::new(Nothing));
            let look = ns.listed_root(ns.root().mount_id()).unwrap();
            let last = look.mount.ns().unwrap();
            drop(ns);
            drop(last);
            assert!(look.mount.ns().is_none());
            done.send(()).unwrap();
        });
        is_done.recv_timeout(Duration::from_secs(10)).unwrap();
    }

    /// One that nobody has yet, beside `first`.
    fn beside(first: &MountNs) -> Arc<MountNs> {
        MountNs::new(&first.family, 0, first.owner().clone(), None)
    }

    fn serials(all: &[Arc<MountNs>]) -> Vec<u64> {
        let mut serials: Vec<_> = all.iter().map(|ns| ns.serial()).collect();
        serials.sort_unstable();
        serials
    }

    #[test]
    fn a_family_forgets_those_that_are_gone() {
        let first = MountNs::initial(Arc::new(Nothing));
        for _ in 0..1000 {
            drop(beside(&first));
        }
        assert!(first.family.0.lock().len() <= 4);
        let mut live = std::vec![first.clone()];
        for _ in 0..100 {
            live.push(beside(&first));
            for _ in 0..20 {
                drop(beside(&first));
            }
        }
        assert_eq!(serials(&first.family.all()), serials(&live));
        assert!(first.family.0.lock().len() <= 2 * live.len());
    }

    /// While one makes room for more, others come.
    #[test]
    fn a_family_keeps_those_that_come_at_once() {
        let first = MountNs::initial(Arc::new(Nothing));
        let come = || {
            let make = |at| {
                let ns = beside(&first);
                (at % 4 == 0).then_some(ns)
            };
            (0..2000).filter_map(make).collect::<Vec<_>>()
        };
        let mut live = std::vec![first.clone()];
        thread::scope(|scope| {
            let all: Vec<_> = (0..8).map(|_| scope.spawn(come)).collect();
            for one in all {
                live.extend(one.join().unwrap());
            }
        });
        assert_eq!(serials(&first.family.all()), serials(&live));
        assert!(first.family.0.lock().len() <= 2 * live.len());
    }
}
