use alloc::sync::Arc;
use alloc::vec::Vec;

use abi::{Stat, Statx, StatxTimestamp, Timespec};
use spin::{Mutex, RwLock};

use crate::dentry::Dentry;
use crate::{
    Access, Cred, Errno, FileSystem, FileType, Inode, Metadata, Result, SetAttr, TimeSet,
    PAGE_SIZE, S_ISGID, S_ISUID,
};

/// A filesystem attached to the tree.
pub(crate) struct Mount {
    pub(crate) id: u64,
    pub(crate) fs: Arc<dyn FileSystem>,
    pub(crate) root: Arc<Dentry>,
    /// Where it is attached; `None` for the root mount and detached ones.
    /// `MS_MOVE` changes it.
    pub(crate) mountpoint: RwLock<Option<Path>>,
    /// Held by the kernel outside the tree, such as the filesystem behind
    /// `memfd_create`: its names print from its own root.
    pub(crate) detached: bool,
}

impl Drop for Mount {
    fn drop(&mut self) {
        self.fs.unmounted();
    }
}

impl Mount {
    pub(crate) fn mountpoint(&self) -> Option<Path> {
        self.mountpoint.read().clone()
    }

    pub(crate) fn is_on(&self, path: &Path) -> bool {
        self.mountpoint
            .read()
            .as_ref()
            .is_some_and(|at| at.same(path))
    }
}

/// A location in the tree: a dentry as seen through a mount.
#[derive(Clone)]
pub struct Path {
    pub(crate) mount: Arc<Mount>,
    pub(crate) dentry: Arc<Dentry>,
}

pub(crate) const STATX_BASIC_STATS: u32 = 0x7ff;
const STATX_MNT_ID: u32 = 0x1000;

impl Path {
    pub fn inode(&self) -> &Arc<dyn Inode> {
        self.dentry.inode()
    }

    pub fn metadata(&self) -> Metadata {
        self.inode().metadata()
    }

    pub fn file_type(&self) -> FileType {
        self.metadata().file_type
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

    /// The id `statx` reports in `stx_mnt_id`.
    pub fn mount_id(&self) -> u64 {
        self.mount.id
    }

    /// The filesystem the location is in.
    pub fn filesystem(&self) -> &Arc<dyn FileSystem> {
        &self.mount.fs
    }

    /// Whether the filesystem the location is in takes no changes.
    pub fn read_only(&self) -> bool {
        self.mount.fs.read_only()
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

    pub(crate) fn is_mount_root(&self) -> bool {
        Arc::ptr_eq(&self.dentry, &self.mount.root)
    }

    /// The absolute name of this location as a task whose root is `root`
    /// sees it, the way `getcwd` and `/proc/self/fd` print it. A location
    /// outside `root` gets the `(unreachable)` prefix Linux gives it.
    pub fn name_from(&self, root: &Path) -> Vec<u8> {
        let mut components = Vec::new();
        let mut at = self.clone();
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
                        reachable = at.mount.detached;
                        break;
                    }
                }
            }
            let parent = at.dentry.parent().expect("a non-root dentry has a parent");
            components.push(at.dentry.name());
            at.dentry = parent;
        }
        let mut name = Vec::new();
        if !reachable {
            name.extend_from_slice(b"(unreachable)");
        }
        for component in components.iter().rev() {
            name.push(b'/');
            name.extend_from_slice(component);
        }
        if name.is_empty() || !reachable && components.is_empty() {
            name.push(b'/');
        }
        name
    }

    pub fn stat(&self) -> Stat {
        let meta = self.metadata();
        Stat {
            dev: self.mount.fs.dev().encode(),
            ino: meta.ino,
            nlink: meta.nlink,
            mode: meta.mode(),
            uid: meta.uid,
            gid: meta.gid,
            rdev: meta.rdev.encode(),
            size: meta.size as i64,
            blksize: PAGE_SIZE as u32,
            blocks: meta.blocks as i64,
            atime: meta.atime,
            mtime: meta.mtime,
            ctime: meta.ctime,
        }
    }

    /// The `statx` result, with every basic field and the mount id filled.
    pub fn statx(&self) -> Statx {
        let meta = self.metadata();
        let dev = self.mount.fs.dev();
        let mut statx = <Statx as abi::Pod>::zeroed();
        statx.stx_mask = STATX_BASIC_STATS | STATX_MNT_ID;
        statx.stx_blksize = PAGE_SIZE as u32;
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
        statx
    }

    /// The `access` check. Pass [`Cred::for_access`] unless the call has
    /// `AT_EACCESS`.
    pub fn access(&self, cred: &Cred, access: Access) -> Result<()> {
        cred.check(&self.metadata(), access)
    }

    /// `readlink` on the located file itself.
    pub fn readlink(&self) -> Result<Vec<u8>> {
        if self.file_type() != FileType::Symlink {
            return Err(Errno::EINVAL);
        }
        self.inode().readlink()
    }

    /// `chmod`: the owner or root sets the permission bits.
    pub fn chmod(&self, cred: &Cred, mode: u32) -> Result<()> {
        let meta = self.metadata();
        if !cred.owns(&meta) {
            return Err(Errno::EPERM);
        }
        let mut perm = mode & 0o7777;
        if !cred.is_root() && !cred.in_group(meta.gid) {
            perm &= !S_ISGID;
        }
        self.inode().setattr(&SetAttr {
            perm: Some(perm),
            ..SetAttr::default()
        })
    }

    /// `chown`: root changes either id; the owner may only move the file
    /// to one of their groups. `None` leaves an id as is.
    pub fn chown(&self, cred: &Cred, uid: Option<u32>, gid: Option<u32>) -> Result<()> {
        let meta = self.metadata();
        if !cred.is_root() {
            let uid_ok = uid.is_none_or(|uid| uid == meta.uid);
            let gid_ok = gid.is_none_or(|gid| gid == meta.gid || cred.in_group(gid));
            if cred.fsuid != meta.uid || !uid_ok || !gid_ok {
                return Err(Errno::EPERM);
            }
        }
        let mut attr = SetAttr {
            uid,
            gid,
            ..SetAttr::default()
        };
        if meta.file_type != FileType::Directory && (uid.is_some() || gid.is_some()) {
            let mut kill = S_ISUID;
            if meta.perm & 0o010 != 0 {
                kill |= S_ISGID;
            }
            if meta.perm & kill != 0 {
                attr.perm = Some(meta.perm & !kill);
            }
        }
        self.inode().setattr(&attr)
    }

    /// `utimensat`: setting both times to now needs write permission or
    /// ownership; any explicit time needs ownership.
    pub fn set_times(
        &self,
        cred: &Cred,
        atime: Option<TimeSet>,
        mtime: Option<TimeSet>,
    ) -> Result<()> {
        let meta = self.metadata();
        let only_now = [atime, mtime]
            .iter()
            .all(|time| matches!(time, None | Some(TimeSet::Now)));
        if !cred.owns(&meta) {
            if !only_now {
                return Err(Errno::EPERM);
            }
            cred.check(&meta, Access::WRITE)?;
        }
        self.inode().setattr(&SetAttr {
            atime,
            mtime,
            ..SetAttr::default()
        })
    }

    /// `truncate` by name.
    pub fn truncate(&self, cred: &Cred, size: i64) -> Result<()> {
        let meta = self.metadata();
        match meta.file_type {
            FileType::Directory => return Err(Errno::EISDIR),
            FileType::Regular => {}
            _ => return Err(Errno::EINVAL),
        }
        cred.check(&meta, Access::WRITE)?;
        truncate(self.inode(), size)
    }
}

pub(crate) fn truncate(inode: &Arc<dyn Inode>, size: i64) -> Result<()> {
    let size = u64::try_from(size).map_err(|_| Errno::EINVAL)?;
    inode.setattr(&SetAttr {
        size: Some(size),
        ..SetAttr::default()
    })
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
    inner: Mutex<FsInner>,
}

#[derive(Clone)]
struct FsInner {
    root: Path,
    cwd: Path,
    umask: u32,
}

impl FsContext {
    /// A context rooted at `root`, working in `root`, with umask `022`.
    pub fn new(root: Path) -> FsContext {
        FsContext {
            inner: Mutex::new(FsInner {
                cwd: root.clone(),
                root,
                umask: 0o022,
            }),
        }
    }

    /// An unshared copy, for `fork` without `CLONE_FS`.
    pub fn fork(&self) -> FsContext {
        FsContext {
            inner: Mutex::new(self.inner.lock().clone()),
        }
    }

    pub fn root(&self) -> Path {
        self.inner.lock().root.clone()
    }

    pub fn cwd(&self) -> Path {
        self.inner.lock().cwd.clone()
    }

    pub fn umask(&self) -> u32 {
        self.inner.lock().umask
    }

    /// Sets the umask and returns the previous one.
    pub fn set_umask(&self, umask: u32) -> u32 {
        core::mem::replace(&mut self.inner.lock().umask, umask & 0o777)
    }

    /// `chdir` and `fchdir` to a resolved location.
    pub fn chdir(&self, cred: &Cred, to: Path) -> Result<()> {
        let meta = to.metadata();
        if !meta.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        cred.check(&meta, Access::EXEC)?;
        self.inner.lock().cwd = to;
        Ok(())
    }

    /// `chroot` to a resolved location. The working directory stays.
    pub fn chroot(&self, cred: &Cred, to: Path) -> Result<()> {
        let meta = to.metadata();
        if !meta.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        cred.check(&meta, Access::EXEC)?;
        if !cred.is_root() {
            return Err(Errno::EPERM);
        }
        self.inner.lock().root = to;
        Ok(())
    }

    /// `getcwd`: `ENOENT` once the working directory was removed.
    pub fn getcwd(&self) -> Result<Vec<u8>> {
        let FsInner { root, cwd, .. } = self.inner.lock().clone();
        if cwd.is_unlinked() {
            return Err(Errno::ENOENT);
        }
        Ok(cwd.name_from(&root))
    }
}
