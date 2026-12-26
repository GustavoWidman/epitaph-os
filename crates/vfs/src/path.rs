use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::Deref;
use core::sync::atomic::{AtomicBool, Ordering};

use abi::{OpenFlags, Stat, Statx, StatxTimestamp, Timespec, WatchMask};
use cred::{Capability, Cred, UserNs};
use landlock::Fs;
use lock::Mutex;
use spin::Once;

use crate::cpus::{self, Apart, Heat};
use crate::dentry::Dentry;
use crate::hold::{holders, Hold};
use crate::idmap::NOBODY;
use crate::mount::{tree, Mount, NsRef};
use crate::mount_ns::MountNs;
use crate::propagation::{self, Stock};
use crate::{
    notify, Access, AccessTimes, Dev, Errno, FileSystem, FileType, FileUsage, Inode, Metadata,
    MountFlags, NameLock, Result, SetAttr, TimeSet, Vfs, PATH_MAX, S_ISGID,
};

/// A change on its way in a filesystem, which does not freeze before the end
/// of it.
pub struct Changing<'a> {
    filesystem: &'a dyn FileSystem,
    started: usize,
}

impl Drop for Changing<'_> {
    fn drop(&mut self) {
        self.filesystem.end_change(self.started);
    }
}

/// A location in the tree: a dentry as seen through a mount.
#[derive(Clone)]
pub struct Path {
    pub(crate) mount: Hold,
    pub(crate) dentry: Arc<Dentry>,
}

/// The groups of mounts one takes part in, by their numbers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeerGroups {
    /// The group it tells of changes and hears from.
    pub shared: Option<u32>,
    /// The group it only hears from.
    pub master: Option<u32>,
    /// The nearest group it hears from, through others or not, that has a
    /// mount where it is seen.
    pub seen_master: Option<u32>,
    pub unbindable: bool,
}

/// The absolute name made of `components`, the last one first.
fn join(components: &[Vec<u8>]) -> Vec<u8> {
    if components.is_empty() {
        return b"/".to_vec();
    }
    let mut name = Vec::new();
    for component in components.iter().rev() {
        name.push(b'/');
        name.extend_from_slice(component);
    }
    name
}

pub(crate) const STATX_SIZE: u32 = 0x200;
pub(crate) const STATX_BASIC_STATS: u32 = 0x7ff;
const STATX_MNT_ID: u32 = 0x1000;
const STATX_ATTR_AUTOMOUNT: u64 = 0x1000;
const STATX_ATTR_MOUNT_ROOT: u64 = 0x2000;
const STATX_ATTR_DAX: u64 = 0x20_0000;
/// The attributes that a `statx` result says the file has or has not.
pub(crate) const STATX_ATTRS_KNOWN: u64 =
    STATX_ATTR_AUTOMOUNT | STATX_ATTR_MOUNT_ROOT | STATX_ATTR_DAX;

impl Path {
    pub fn inode(&self) -> &Arc<dyn Inode> {
        self.dentry.inode()
    }

    /// The metadata of the file, with the owner it has through the mount.
    pub fn metadata(&self) -> Metadata {
        self.shown(self.inode().metadata())
    }

    /// Its name in its directory, empty for the root of a filesystem.
    pub fn name(&self) -> Vec<u8> {
        self.dentry.name()
    }

    pub fn file_type(&self) -> FileType {
        self.dentry.file_type()
    }

    pub fn is_dir(&self) -> bool {
        self.file_type() == FileType::Directory
    }

    /// Whether both name the same dentry through the same mount.
    pub fn same(&self, other: &Path) -> bool {
        Arc::ptr_eq(&self.mount, &other.mount) && Arc::ptr_eq(&self.dentry, &other.dentry)
    }

    /// Whether the name was unlinked or renamed over after it was resolved.
    pub fn is_unlinked(&self) -> bool {
        self.dentry.is_unlinked()
    }

    /// The mount that sits here.
    #[inline]
    pub(crate) fn covering(&self) -> Option<Arc<Mount>> {
        match self.dentry.may_be_mountpoint() {
            true => self.mount.on(&self.dentry),
            false => None,
        }
    }

    /// Whether something is mounted here. Any lock may be held.
    pub fn is_covered(&self) -> bool {
        self.dentry.may_be_mountpoint() && self.mount.is_under_one(&self.dentry)
    }

    /// The root of what is mounted here.
    pub fn above(&self) -> Option<Path> {
        self.covering().map(|mount| mount.root_path())
    }

    /// Where the location's mount sits.
    pub fn beneath(&self) -> Option<Path> {
        self.mount.mountpoint()
    }

    /// Whether anybody but the caller, who has this one location in it, uses
    /// the location's mount, or what would go with it in the other trees
    /// that hear of it. So it is without the memory to find out.
    pub fn is_used_by_others(&self) -> bool {
        let mut stock = Stock::default();
        let _tree = tree();
        if holders(&self.mount) > 1 {
            return true;
        }
        let echoes = propagation::echoes_at(&self.mount, &mut stock);
        echoes.map_or(true, |echoes| echoes.iter().any(|echo| holders(echo) > 1))
    }

    /// The entry `name` of this directory itself, whatever is mounted on it.
    pub fn entry(&self, name: &[u8]) -> Result<Path> {
        Ok(Path {
            mount: self.mount.clone(),
            dentry: self.dentry.lookup(name)?,
        })
    }

    /// Whether anybody but the caller, who has this one location, is at the
    /// file itself: stands in the directory, has it open or walks through.
    /// Only for a filesystem that keeps out of the table of names, which holds
    /// what it knows.
    pub fn is_held(&self) -> bool {
        self.dentry.is_held()
    }

    /// Whether anything is mounted on the mount that this is in.
    pub fn has_mounts(&self) -> bool {
        self.mount.has_children()
    }

    /// Whether anybody uses what is mounted here, or what would go with it
    /// in the other trees that hear of it. So it is without the memory to
    /// find out.
    pub fn is_used_above(&self) -> bool {
        self.find_use_above().unwrap_or(true)
    }

    fn find_use_above(&self) -> Result<bool> {
        let mut stock = Stock::default();
        let _tree = tree();
        let Some(mount) = self.mount.on_in_tree(&self.dentry) else {
            return Ok(false);
        };
        let doomed = mount.tree()?;
        drop(mount);
        let echoes = propagation::echoes_of_unmount(&doomed, &mut stock)?;
        for mount in doomed.iter().chain(&echoes) {
            // The list has one hold, and each mount on another has one of that.
            if holders(mount) > 1 + mount.children()?.len() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The location in a mount of its own, which is in no tree and shows
    /// nothing that is mounted below it. [`MountNs::layer`] asks whether that
    /// may be seen.
    pub fn apart(&self) -> Path {
        let (fs, root) = (self.mount.fs.clone(), self.dentry.clone());
        let apart = Mount::new(fs, root, self.mount_flags(), true);
        if let Some(owners) = self.owners() {
            apart.set_owners(owners);
        }
        apart.root_path()
    }

    /// The inodes of the file and of the directories it is in, from the
    /// file to the root of its filesystem.
    pub fn lineage(&self) -> Vec<Arc<dyn Inode>> {
        let mut inodes = alloc::vec![self.inode().clone()];
        let mut at = self.dentry.parent();
        while let Some(dentry) = at {
            inodes.push(dentry.inode().clone());
            at = dentry.parent();
        }
        inodes
    }

    /// The id `statx` reports in `stx_mnt_id`.
    pub fn mount_id(&self) -> u64 {
        self.mount.id
    }

    /// Where the marks on its mount and filesystem say what they want.
    #[inline]
    pub(crate) fn slots(&self) -> notify::Slots {
        self.mount.slots
    }

    /// The same location. One from a listing of the mounts stays part of it
    /// and does not keep its mount busy, as a clone would.
    pub(crate) fn for_look(&self) -> Path {
        Path {
            mount: self.mount.for_walk(),
            dentry: self.dentry.clone(),
        }
    }

    /// The filesystem the location is in.
    pub fn filesystem(&self) -> &Arc<dyn FileSystem> {
        &self.mount.fs
    }

    /// Whether the location takes no changes, because of its filesystem or
    /// of the mount it is seen through.
    pub fn read_only(&self) -> bool {
        self.mount_flags().contains(MountFlags::RDONLY) || self.filesystem_read_only()
    }

    /// Whether the filesystem takes no changes, whichever mount it is seen
    /// through.
    pub fn filesystem_read_only(&self) -> bool {
        self.mount.fs.read_only()
    }

    /// [`FileSystem::start_change`] for the filesystem the location is in.
    pub fn start_change(&self) -> Result<Changing<'_>> {
        let filesystem = &**self.filesystem();
        Ok(Changing {
            started: filesystem.start_change()?,
            filesystem,
        })
    }

    /// Counts the file as open for writing, until [`Path::stop_writing`]:
    /// `EROFS` where nothing is written, `ETXTBSY` while it runs.
    pub(crate) fn start_writing(&self) -> Result<()> {
        self.mount.add_writer()?;
        let added = self.inode().usage().map_or(Ok(()), FileUsage::write);
        added.inspect_err(|_| self.mount.remove_writer())
    }

    pub(crate) fn stop_writing(&self) {
        if let Some(usage) = self.inode().usage() {
            usage.stop_writing();
        }
        self.mount.remove_writer();
    }

    pub(crate) fn regular_usage(&self) -> Option<&FileUsage> {
        if self.file_type() == FileType::Regular {
            self.inode().usage()
        } else {
            None
        }
    }

    /// Exclude execution and read-only remounts for a temporary write.
    pub(crate) fn with_write_access<T>(&self, change: impl FnOnce() -> Result<T>) -> Result<T> {
        self.start_writing()?;
        let result = change();
        self.stop_writing();
        result
    }

    /// Reserve access before a truncate by name or an overlay copy-up.
    pub(crate) fn while_writing<T>(
        &self,
        flags: OpenFlags,
        change: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        self.with_write_access(|| {
            let Some(usage) = self.regular_usage() else {
                return change();
            };
            let write = flags & OpenFlags::O_ACCMODE != OpenFlags::O_RDONLY;
            usage.open(write, flags)?;
            let result = change();
            usage.close(write);
            result
        })
    }

    /// Runs the file as a program, which nobody writes until the result is
    /// dropped. `ETXTBSY` while somebody does.
    pub fn run(&self) -> Result<Running> {
        self.inode().usage().map_or(Ok(()), FileUsage::run)?;
        Ok(Running(self.clone()))
    }

    /// Holds the file open for writing, for `swapon`: see
    /// [`Path::start_writing`].
    pub fn swap(&self) -> Result<Swapping> {
        self.start_writing()?;
        Ok(Swapping(self.clone()))
    }

    /// `ETXTBSY` for a swap file.
    pub fn check_swap(&self) -> Result<()> {
        self.inode().usage().map_or(Ok(()), FileUsage::check_swap)
    }

    /// Lets the filesystem take changes again, or stops it: `EBUSY` with a
    /// file open for writing.
    pub fn remount_filesystem(&self, read_only: bool) -> Result<()> {
        self.mount.fs.remount(read_only)
    }

    /// What the mount the location is in does not let its files do.
    pub fn mount_flags(&self) -> MountFlags {
        self.mount.flags()
    }

    /// Whether device nodes open here: not on a filesystem that came from a
    /// lesser user namespace, whose nodes are anyone's, but for the
    /// terminals the kernel itself makes in a devpts.
    pub(crate) fn opens_devices(&self) -> bool {
        let trusted = self.filesystem_owner().is_initial() || self.filesystem_name() == "devpts";
        trusted && !self.mount_flags().contains(MountFlags::NODEV)
    }

    /// The user namespace the filesystem was mounted from. Only ids that
    /// have a name there may own its files.
    pub fn filesystem_owner(&self) -> &UserNs {
        &self.mount.fs.owner
    }

    /// The root of the filesystem as the mount has it, whether or not that
    /// shows it.
    pub fn filesystem_root(&self) -> Path {
        Path {
            mount: self.mount.clone(),
            dentry: self.mount.fs.root.clone(),
        }
    }

    /// Whether somebody has the file open for writing.
    pub fn is_written(&self) -> bool {
        self.inode().usage().is_some_and(FileUsage::is_written)
    }

    /// What the filesystem was mounted from, as the tables of mounts show it.
    pub fn filesystem_source(&self) -> Vec<u8> {
        self.mount.fs.source()
    }

    /// The mount namespace whose tree the location is in. `None` for what
    /// was unmounted and what the kernel holds for itself.
    pub fn namespace(&self) -> Option<Arc<MountNs>> {
        self.mount.ns().map(NsRef::into_arc)
    }

    /// Whether the location is in the tree of `mounts`.
    pub fn is_seen_in(&self, mounts: &MountNs) -> bool {
        self.mount.is_in(mounts)
    }

    /// The numbers of the groups the location's mount is in and hears from.
    /// For who sees the tree from `root`.
    pub fn peer_groups(&self, root: &Path) -> PeerGroups {
        let seen = |mount: &Hold| {
            let top = Path {
                mount: mount.for_walk(),
                dentry: mount.root.clone(),
            };
            let ns = self.mount.ns();
            ns.is_some_and(|ns| mount.is_in(&ns)) && top.is_under(root)
        };
        let seen_master = propagation::nearest_master(&self.mount, seen);
        let sharing = self.mount.sharing.lock();
        PeerGroups {
            shared: sharing.peers.as_ref().map(|group| group.id),
            master: sharing.master.as_ref().map(|group| group.id),
            seen_master,
            unbindable: sharing.unbindable,
        }
    }

    /// Whether a mount that somebody makes elsewhere can never come to this
    /// one: it is in no group and hears from none.
    pub fn is_private(&self) -> bool {
        let sharing = self.mount.sharing.lock();
        sharing.peers.is_none() && sharing.master.is_none()
    }

    /// Whether `..` from here comes to `root`.
    pub fn is_under(&self, root: &Path) -> bool {
        let mut at = self.for_look();
        while !Arc::ptr_eq(&at.mount, &root.mount) {
            match at.mount.mountpoint() {
                Some(below) => at = below,
                None => return false,
            }
        }
        at.dentry.is_within(&root.dentry)
    }

    /// The type name of the filesystem the location is in.
    pub fn filesystem_name(&self) -> &'static str {
        self.mount.fs.name()
    }

    /// A location under this directory for `inode`, which no entry of the
    /// directory names: it prints as `name` and reads as unlinked from the
    /// start.
    pub fn unnamed(&self, name: &[u8], inode: Arc<dyn Inode>) -> Path {
        Path {
            mount: self.mount.clone(),
            dentry: Dentry::unnamed(&self.dentry, name, inode),
        }
    }

    /// The location of this file under its name with `inode` instead, which
    /// reads as unlinked. A root stays as it is.
    pub fn unlinked_as(&self, inode: Arc<dyn Inode>) -> Path {
        let Some(directory) = self.dentry.parent() else {
            return self.clone();
        };
        Path {
            mount: self.mount.clone(),
            dentry: Dentry::unnamed(&directory, &self.dentry.name(), inode),
        }
    }

    /// A location in the same mount for `inode`, which is in no directory
    /// and prints as `name` alone. It may be bound into any tree.
    pub fn standing_alone(&self, name: &[u8], inode: Arc<dyn Inode>) -> Path {
        Path {
            mount: self.mount.clone(),
            dentry: Dentry::alone(name, inode),
        }
    }

    /// Whether a filesystem is mounted with its root here.
    pub fn is_mount_root(&self) -> bool {
        Arc::ptr_eq(&self.dentry, &self.mount.root)
    }

    /// The id of the mount the location's mount sits on; its own for the
    /// root of the tree.
    pub fn parent_mount_id(&self) -> u64 {
        match self.mount.mountpoint() {
            Some(at) => at.mount.id,
            None => self.mount.id,
        }
    }

    /// The name, within its filesystem, of what the location's mount shows:
    /// `/` but for a bind mount of something deeper.
    pub fn mounted_part(&self) -> Vec<u8> {
        if let Some(name) = self.mount.root.name_alone() {
            return name;
        }
        let mut components = Vec::new();
        let mut at = self.mount.root.clone();
        while let Some(parent) = at.parent() {
            components.push(at.name());
            at = parent;
        }
        let mut name = join(&components);
        if self.mount.root.is_unlinked() {
            name.extend_from_slice(b"//deleted");
        }
        name
    }

    /// The absolute name of this location as a task whose root is `root`
    /// sees it, the way `/proc/self/fd` prints it. For a location outside
    /// `root`, such as one in another mount namespace, it is the name from
    /// the topmost mount over it.
    pub fn name_from(&self, root: &Path) -> Vec<u8> {
        self.name_and_reach(root).0
    }

    /// The name of this location from `root`; `None` outside it.
    pub fn name_within(&self, root: &Path) -> Option<Vec<u8>> {
        let (name, reachable) = self.name_and_reach(root);
        reachable.then_some(name)
    }

    /// [`Self::name_from`], and whether the location is within `root`.
    fn name_and_reach(&self, root: &Path) -> (Vec<u8>, bool) {
        if self.mount.internal {
            if let Some(name) = self.dentry.name_alone() {
                return (name, true);
            }
        }
        let mut components = Vec::new();
        let mut at = self.for_look();
        let mut reachable = true;
        loop {
            if at.same(root) {
                break;
            }
            if at.is_mount_root() {
                match at.mount.mountpoint() {
                    Some(mountpoint) => {
                        at = mountpoint;
                        continue;
                    }
                    None => {
                        reachable = at.mount.internal;
                        break;
                    }
                }
            }
            // A directory moved out of the part a bind mount shows has no
            // name through that mount.
            let Some(parent) = at.dentry.parent() else {
                reachable = false;
                break;
            };
            components.push(at.dentry.name());
            at.dentry = parent;
        }
        (join(&components), reachable)
    }

    /// The `st_dev` of the file.
    pub fn dev(&self) -> Dev {
        self.inode().dev().unwrap_or_else(|| self.mount.fs.dev())
    }

    pub fn stat(&self) -> Stat {
        let meta = self.shown(self.inode().metadata_to_show());
        Stat {
            dev: self.dev().encode(),
            ino: meta.ino,
            nlink: meta.nlink,
            mode: meta.mode(),
            uid: meta.uid,
            gid: meta.gid,
            rdev: meta.rdev.encode(),
            size: meta.size as i64,
            blksize: self.inode().block_size(),
            blocks: meta.blocks as i64,
            atime: meta.atime,
            mtime: meta.mtime,
            ctime: meta.ctime,
        }
    }

    /// The `statx` result, with every basic field and the mount id filled.
    pub fn statx(&self, mask: u32) -> Statx {
        let meta = self.shown(self.inode().metadata_to_show());
        let dev = self.dev();
        let mut statx = <Statx as abi::Pod>::zeroed();
        statx.stx_mask = STATX_BASIC_STATS | STATX_MNT_ID;
        statx.stx_blksize = self.inode().block_size();
        statx.stx_nlink = meta.nlink;
        statx.stx_uid = meta.uid;
        statx.stx_gid = meta.gid;
        statx.stx_mode = meta.mode() as u16;
        statx.stx_ino = meta.ino;
        statx.stx_size = meta.size;
        statx.stx_blocks = meta.blocks;
        statx.stx_atime = statx_time(meta.atime);
        statx.stx_mtime = statx_time(meta.mtime);
        statx.stx_ctime = statx_time(meta.ctime);
        statx.stx_rdev_major = meta.rdev.major;
        statx.stx_rdev_minor = meta.rdev.minor;
        statx.stx_dev_major = dev.major;
        statx.stx_dev_minor = dev.minor;
        statx.stx_mnt_id = self.mount.id;
        statx.stx_attributes_mask = STATX_ATTRS_KNOWN;
        if self.is_mount_root() {
            statx.stx_attributes = STATX_ATTR_MOUNT_ROOT;
        }
        self.inode().statx_fields(mask, &mut statx);
        statx
    }

    /// What of a [`Path::statx`] is about the mount and not the file.
    pub fn statx_of_mount(full: &Statx) -> Statx {
        Statx {
            stx_mask: full.stx_mask & STATX_MNT_ID,
            stx_attributes: full.stx_attributes & STATX_ATTR_MOUNT_ROOT,
            stx_attributes_mask: full.stx_attributes_mask,
            stx_dev_major: full.stx_dev_major,
            stx_dev_minor: full.stx_dev_minor,
            stx_mnt_id: full.stx_mnt_id,
            ..<Statx as abi::Pod>::zeroed()
        }
    }

    /// Tells the [`notify`] watches on the file and on its directory that
    /// `event` happened to it.
    #[inline]
    pub fn tell(&self, event: WatchMask) {
        self.dentry.tell(event);
    }

    /// Changes attributes of the file, and tells of it. A new size of a
    /// synchronous file is on the disk then, as on Linux; an owner, a mode or
    /// a time is not.
    pub(crate) fn change(&self, attr: &SetAttr) -> Result<()> {
        self.change_through(&**self.inode(), attr)
    }

    /// [`Path::change`] through `inode`, which may be what [`Inode::open_view`]
    /// gave for the file.
    pub(crate) fn change_through(&self, inode: &dyn Inode, attr: &SetAttr) -> Result<()> {
        if attr.size.is_none() {
            let touch = (attr.atime, attr.mtime) == (Some(TimeSet::Now), Some(TimeSet::Now));
            if self.has_flag(crate::flags::IMMUTABLE)
                || !touch && self.has_flag(crate::flags::APPEND)
            {
                return Err(Errno::EPERM);
            }
        }
        {
            let _changing = self.start_change()?;
            inode.setattr(attr)?;
        }
        if let Some(event) = event_of(attr) {
            self.tell(event);
        }
        match attr.size {
            Some(_) => self.settle(),
            None => Ok(()),
        }
    }

    /// `readlink` on the located file itself.
    pub fn readlink(&self) -> Result<Vec<u8>> {
        if self.file_type() != FileType::Symlink {
            return Err(Errno::EINVAL);
        }
        let target = self.inode().readlink()?;
        self.accessed();
        Ok(target)
    }

    /// Records in the access time that the file was read or, a symlink,
    /// followed, if the mount keeps access times of files like it.
    #[inline]
    pub fn accessed(&self) {
        let flags = self.mount_flags();
        let times = match flags.contains(MountFlags::RELATIME) {
            true => AccessTimes::Relative,
            false => AccessTimes::Strict,
        };
        let is_left = flags.contains(MountFlags::NOATIME)
            || self.is_dir() && flags.contains(MountFlags::NODIRATIME);
        if !is_left && self.inode().awaits_access(times) && !self.read_only() {
            self.inode().accessed(times);
        }
    }

    /// `chmod`: the owner sets the permission bits, without set-group-ID
    /// for a group it is not in.
    pub fn chmod(&self, cred: &Cred, mode: u32) -> Result<()> {
        let meta = self.metadata();
        if self.read_only() {
            return Err(Errno::EROFS);
        }
        if meta.lacks_owner() {
            return Err(Errno::EOVERFLOW);
        }
        let heeds_owner = self.inode().heeds_owner();
        if heeds_owner && !meta.owned_by(cred) {
            return Err(Errno::EPERM);
        }
        let mut perm = mode & 0o7777;
        if heeds_owner && !meta.may_set_group_id(cred) {
            perm &= !S_ISGID;
        }
        self.change(&SetAttr {
            perm: Some(perm),
            ..SetAttr::default()
        })
    }

    /// `chown`: `CAP_CHOWN` changes either id; without it the owner may
    /// only move the file to one of their groups. `None` leaves an id as
    /// is. The privileges of a program do not pass to its new owner.
    pub fn chown(&self, cred: &Cred, uid: Option<u32>, gid: Option<u32>) -> Result<()> {
        let meta = self.metadata();
        if self.read_only() {
            return Err(Errno::EROFS);
        }
        let owner = cred.fsuid == meta.uid;
        let keeps_owner = uid.is_none_or(|uid| owner && uid == meta.uid);
        let own_group = gid.is_none_or(|gid| owner && (gid == meta.gid || cred.in_group(gid)));
        // An id without a name here is replaced by who rules the filesystem.
        let rules = || cred.capable_in(self.filesystem_owner(), Capability::Chown);
        let names_owner = || meta.uid == NOBODY && rules();
        let names_group = || meta.gid == NOBODY && rules();
        let allowed = (keeps_owner || names_owner()) && (own_group || names_group())
            || meta.yields_to(cred, Capability::Chown);
        let heeds_owner = self.inode().heeds_owner();
        if heeds_owner && !allowed {
            return Err(Errno::EPERM);
        }
        let stored = self.stored(uid.unwrap_or(meta.uid), gid.unwrap_or(meta.gid))?;
        let mut attr = SetAttr {
            uid: uid.map(|_| stored.0),
            gid: gid.map(|_| stored.1),
            ..SetAttr::default()
        };
        if !meta.is_dir() {
            let bits = meta.set_id_bits(cred);
            if bits != 0 {
                if heeds_owner && !meta.owned_by(cred) {
                    return Err(Errno::EPERM);
                }
                attr.perm = Some(meta.perm & !bits);
            }
            self.remove_file_caps()?;
        }
        self.change(&attr)
    }

    /// `utimensat`: setting both times to now needs write permission or
    /// ownership; anything else needs ownership.
    pub fn set_times(
        &self,
        cred: &Cred,
        atime: Option<TimeSet>,
        mtime: Option<TimeSet>,
    ) -> Result<()> {
        if self.read_only() {
            return Err(Errno::EROFS);
        }
        let meta = self.metadata();
        if meta.lacks_owner() {
            return Err(Errno::EOVERFLOW);
        }
        if !meta.owned_by(cred) && !self.inode().allows_utime(cred) {
            if (atime, mtime) == (Some(TimeSet::Now), Some(TimeSet::Now)) {
                self.access(cred, Access::WRITE)?;
            } else if self.inode().heeds_owner() {
                return Err(Errno::EPERM);
            }
        }
        self.change(&SetAttr {
            atime,
            mtime,
            ..SetAttr::default()
        })
    }

    /// `truncate` by name.
    pub fn truncate(&self, cred: &Cred, size: i64) -> Result<()> {
        match self.file_type() {
            FileType::Directory => return Err(Errno::EISDIR),
            FileType::Regular => {}
            _ => return Err(Errno::EINVAL),
        }
        self.access(cred, Access::WRITE)?;
        self.confine(cred, Fs::LANDLOCK_ACCESS_FS_TRUNCATE)?;
        self.while_writing(OpenFlags::O_WRONLY, || {
            self.shed_privileges(cred)?;
            self.resize(size)
        })
    }

    /// Sets the size of a regular file.
    pub(crate) fn resize(&self, size: i64) -> Result<()> {
        self.resize_through(&**self.inode(), size)
    }

    pub(crate) fn resize_through(&self, inode: &dyn Inode, size: i64) -> Result<()> {
        let size = u64::try_from(size).map_err(|_| Errno::EINVAL)?;
        if self.has_flag(crate::flags::APPEND) {
            return Err(Errno::EPERM);
        }
        let attr = SetAttr {
            size: Some(size),
            ..SetAttr::default()
        };
        self.change_through(inode, &attr)
    }
}

/// A program that runs, from the file at this location. Each copy keeps
/// writers out by itself.
pub struct Running(Path);

impl Deref for Running {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Clone for Running {
    fn clone(&self) -> Running {
        if let Some(usage) = self.0.inode().usage() {
            usage.run_again();
        }
        Running(self.0.clone())
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(usage) = self.0.inode().usage() {
            usage.stop_running();
        }
    }
}

/// A file that is a swap file once its filesystem says so with
/// [`FileUsage::start_swap`], and no more when this is dropped.
pub struct Swapping(Path);

impl Drop for Swapping {
    fn drop(&mut self) {
        if let Some(usage) = self.0.inode().usage() {
            usage.stop_swap();
        }
        self.0.stop_writing();
    }
}

/// What watches hear of a change of attributes; `None` for one of nothing.
fn event_of(attr: &SetAttr) -> Option<WatchMask> {
    if attr.size.is_some() {
        return Some(WatchMask::IN_MODIFY);
    }
    if attr.perm.is_some() || attr.uid.is_some() || attr.gid.is_some() {
        return Some(WatchMask::IN_ATTRIB);
    }
    match (attr.atime, attr.mtime) {
        (Some(_), Some(_)) => Some(WatchMask::IN_ATTRIB),
        (Some(_), None) => Some(WatchMask::IN_ACCESS),
        (None, Some(_)) => Some(WatchMask::IN_MODIFY),
        (None, None) => None,
    }
}

fn statx_time(time: Timespec) -> StatxTimestamp {
    StatxTimestamp {
        tv_sec: time.tv_sec,
        tv_nsec: time.tv_nsec as u32,
        __reserved: 0,
    }
}

/// The root, working directory, and umask of the tasks that share them.
/// The kernel holds one in an `Arc` and shares it per `CLONE_FS`.
pub struct FsContext {
    places: Mutex<Places>,
    /// What `places` has, for each CPU, once several threads use it a lot.
    /// Whoever changes it holds the lock of `places` and changes them all.
    copies: Once<Box<[Apart<Mutex<Places>>]>>,
    is_shared: AtomicBool,
    heat: Heat,
}

impl Drop for FsContext {
    fn drop(&mut self) {
        crate::ending();
    }
}

#[derive(Clone)]
pub(crate) struct Places {
    pub root: Path,
    pub cwd: Path,
    umask: u32,
}

impl FsContext {
    /// A context rooted at `root`, working in `root`, with umask `022`.
    pub fn new(root: Path) -> FsContext {
        FsContext::with(Places {
            cwd: root.clone(),
            root,
            umask: 0o022,
        })
    }

    fn with(places: Places) -> FsContext {
        FsContext {
            places: Mutex::new(places),
            copies: Once::new(),
            is_shared: AtomicBool::new(false),
            heat: Heat::default(),
        }
    }

    /// An unshared copy, for `fork` without `CLONE_FS`.
    pub fn fork(&self) -> FsContext {
        FsContext::with(self.look(Places::clone))
    }

    /// Another thread has the context too from here on.
    pub fn share(&self) {
        self.is_shared.store(true, Ordering::Relaxed);
    }

    /// Counts a walk of one of those who have the context.
    #[inline]
    pub(crate) fn count_walk(&self) {
        if self.is_shared.load(Ordering::Relaxed)
            && !self.copies.is_completed()
            && self.heat.rises()
            && cpus::count() > 1
        {
            let places = self.places.lock();
            let copy = |_| Apart(Mutex::new(places.clone()));
            self.copies
                .call_once(|| (0..cpus::count()).map(copy).collect());
        }
    }

    /// Runs `f`, which must not block, on the places.
    #[inline]
    pub(crate) fn look<R>(&self, f: impl FnOnce(&Places) -> R) -> R {
        let copies = self.copies.get().zip(cpus::here());
        match copies.and_then(|(copies, here)| copies.get(here)) {
            Some(copy) => f(&copy.lock()),
            None => f(&self.places.lock()),
        }
    }

    /// Runs `change` on the places, and makes every copy say the same.
    fn change<R>(&self, change: impl FnOnce(&mut Places) -> R) -> R {
        let mut places = self.places.lock();
        // The last place in a mount may write to a disk as it goes, which
        // has to wait until the locks are free.
        let mut old = alloc::vec![places.clone()];
        let result = change(&mut places);
        for copy in self.copies.get().into_iter().flatten() {
            old.push(core::mem::replace(&mut copy.lock(), places.clone()));
        }
        drop(places);
        drop(old);
        result
    }

    /// Sets the root or working directory to the singleton directory that
    /// refuses every walk, including a walk of the directory itself.
    pub fn use_failfs(&self, root: bool) {
        static PLACE: Once<Path> = Once::new();
        let path = PLACE.call_once(|| Vfs::detached(Arc::new(FailFs))).clone();
        self.change(|places| {
            if root {
                places.root = path;
            } else {
                places.cwd = path;
            }
        });
    }

    /// The root, the working directory and the umask, which is all that a
    /// program has here.
    pub fn all(&self) -> (Path, Path, u32) {
        // Without `..`, as whoever adds a field has to see to it here.
        let FsContext {
            places: _,
            copies: _,
            is_shared: _,
            heat: _,
        } = self;
        let Places { root, cwd, umask } = self.look(Places::clone);
        (root, cwd, umask)
    }

    pub fn root(&self) -> Path {
        self.look(|places| places.root.clone())
    }

    pub fn cwd(&self) -> Path {
        self.look(|places| places.cwd.clone())
    }

    pub fn umask(&self) -> u32 {
        self.look(|places| places.umask)
    }

    /// Sets the umask and returns the previous one.
    pub fn set_umask(&self, umask: u32) -> u32 {
        self.change(|places| core::mem::replace(&mut places.umask, umask & 0o777))
    }

    /// `chdir` and `fchdir` to a resolved location.
    pub fn chdir(&self, cred: &Cred, to: Path) -> Result<()> {
        if !to.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        to.access(cred, Access::EXEC | Access::ASKED)?;
        self.change(|places| places.cwd = to);
        Ok(())
    }

    /// Has the context go on where it was under another kernel, which it may
    /// though it could not go there.
    pub fn go_on_at(&self, root: Path, cwd: Path) {
        self.change(|places| (places.root, places.cwd) = (root, cwd));
    }

    /// `chroot` to a resolved location. The working directory stays.
    pub fn chroot(&self, cred: &Cred, to: Path) -> Result<()> {
        if !to.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        to.access(cred, Access::EXEC | Access::ASKED)?;
        cred.require_here(Capability::SysChroot)?;
        self.change(|places| places.root = to);
        Ok(())
    }

    /// Moves the root and the working directory from `from` to `to` where
    /// they are there: what `pivot_root` does to every process.
    pub fn replace(&self, from: &Path, to: &Path) {
        self.change(|Places { root, cwd, .. }| {
            for at in [root, cwd] {
                if at.same(from) {
                    *at = to.clone();
                }
            }
        });
    }

    /// Makes `to` the root and the working directory, for a process that
    /// enters another mount namespace.
    pub fn enter(&self, to: Path) {
        self.change(|places| {
            places.cwd = to.clone();
            places.root = to;
        });
    }

    /// Moves the root and the working directory from the mount `from` to
    /// its copy `to`.
    pub(crate) fn carry_over(&self, from: &Arc<Mount>, to: &Arc<Mount>) {
        self.change(|Places { root, cwd, .. }| {
            for at in [root, cwd] {
                if at.mount.is_of(from) {
                    at.mount = Hold::from(to);
                }
            }
        });
    }

    /// `getcwd`: `ENOENT` once the working directory was removed. One
    /// outside the root gets the `(unreachable)` prefix Linux gives it.
    pub fn getcwd(&self) -> Result<Vec<u8>> {
        let Places { root, cwd, .. } = self.look(Places::clone);
        if cwd.is_unlinked() {
            return Err(Errno::ENOENT);
        }
        let name = match cwd.name_and_reach(&root) {
            (name, true) => name,
            (name, false) => [b"(unreachable)", name.as_slice()].concat(),
        };
        match name.len() < PATH_MAX {
            true => Ok(name),
            false => Err(Errno::ENAMETOOLONG),
        }
    }
}

struct FailFs;

impl FileSystem for FailFs {
    fn root(&self) -> Arc<dyn Inode> {
        Arc::new(FailFs)
    }

    fn name_lock(&self) -> Option<&NameLock> {
        None
    }

    fn dev(&self) -> Dev {
        Dev::default()
    }

    fn name(&self) -> &'static str {
        "failfs"
    }
}

impl Inode for FailFs {
    fn metadata(&self) -> Metadata {
        Metadata::kept_by_kernel(1, FileType::Directory, 0)
    }

    fn setattr(&self, _attr: &SetAttr) -> Result<()> {
        Err(Errno::EOPNOTSUPP)
    }
}

impl Path {
    pub(crate) fn check_lookup(&self) -> Result<()> {
        if self.mount.internal && self.filesystem_name() == "failfs" {
            return Err(Errno::EOPNOTSUPP);
        }
        Ok(())
    }
}
