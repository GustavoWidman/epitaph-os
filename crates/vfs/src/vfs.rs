//! The mount table and the system calls that work on names.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use abi::{AtFlags, OpenFlags, WatchMask, AT_FDCWD};
use cred::{Capability, Cred};
use spin::RwLock;

use crate::dentry::Dentry;
use crate::file::{AccessMode, OpenFile, SpecialFiles};
use crate::inode::same_inode;
use crate::inotify;
use crate::path::{Mount, MountFlags, Mounted, Path};
use crate::walk::{Last, Parent, Walk};
use crate::{
    Access, Dev, Errno, FdTable, FileSystem, FileType, FsContext, NewNode, NodeKind, RenameMode,
    Result, SleepyMutex, PATH_MAX, S_ISGID,
};

pub const RENAME_NOREPLACE: u32 = 1;
pub const RENAME_EXCHANGE: u32 = 2;
pub const RENAME_WHITEOUT: u32 = 4;

/// The parts of the calling task a name lookup needs.
#[derive(Clone, Copy)]
pub struct Caller<'a> {
    pub fs: &'a FsContext,
    pub files: &'a FdTable,
    pub cred: &'a Cred,
}

/// The mount table and the kernel's special-file provider.
pub struct Vfs {
    mounts: RwLock<Vec<Arc<Mount>>>,
    next_mount_id: AtomicU64,
    special: Arc<dyn SpecialFiles>,
    /// Serializes the calls that remove or move names, so a name cannot
    /// change between its lookup and the change, and no rename can race
    /// another into a loop.
    namespace: SleepyMutex<()>,
}

impl Vfs {
    pub fn new(root: Arc<dyn FileSystem>, special: Arc<dyn SpecialFiles>) -> Vfs {
        let mount = Arc::new(Mount {
            id: 1,
            root: Dentry::root(root.root()),
            fs: Mounted::new(root),
            mountpoint: RwLock::new(None),
            detached: false,
            flags: AtomicU32::new(0),
        });
        Vfs {
            mounts: RwLock::new(alloc::vec![mount]),
            next_mount_id: AtomicU64::new(2),
            special,
            namespace: SleepyMutex::new(()),
        }
    }

    /// The root of the root filesystem, for the first [`FsContext`].
    pub fn root(&self) -> Path {
        let mount = self.mounts.read()[0].clone();
        Path {
            dentry: mount.root.clone(),
            mount,
        }
    }

    /// Attaches `fs` on the directory `at`, over whatever is mounted there.
    pub fn mount(&self, at: &Path, fs: Arc<dyn FileSystem>, flags: MountFlags) -> Result<()> {
        if !at.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        let mount = Arc::new(Mount {
            id: self.next_mount_id.fetch_add(1, Ordering::Relaxed),
            root: Dentry::root(fs.root()),
            fs: Mounted::new(fs),
            mountpoint: RwLock::new(Some(at.clone())),
            detached: false,
            flags: AtomicU32::new(flags.0),
        });
        self.attach(alloc::vec![mount]);
        Ok(())
    }

    /// Puts `new` in the table, on the mount points they have.
    fn attach(&self, new: Vec<Arc<Mount>>) {
        let mut mounts = self.mounts.write();
        for mount in new {
            if let Some(at) = mount.mountpoint() {
                at.dentry.count_mount(true);
            }
            mounts.push(mount);
        }
    }

    /// `MS_BIND`: shows the file or directory `from` at `to` as well, over
    /// whatever is mounted there. The new mount starts with what the one
    /// `from` is seen through does not let files do. With `recursive`
    /// (`MS_REC`) the mounts under `from` show under `to` too. Fails with
    /// `ENOTDIR` if one is a directory and the other is not.
    pub fn bind(&self, from: &Path, to: &Path, recursive: bool) -> Result<()> {
        if from.is_dir() != to.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        if from.is_unlinked() || to.is_unlinked() {
            return Err(Errno::ENOENT);
        }
        let copy = |mount: &Arc<Mount>, root: &Arc<Dentry>, at: Path| {
            Arc::new(Mount {
                id: self.next_mount_id.fetch_add(1, Ordering::Relaxed),
                fs: mount.fs.clone(),
                root: root.clone(),
                mountpoint: RwLock::new(Some(at)),
                detached: false,
                flags: AtomicU32::new(mount.flags.load(Ordering::Relaxed)),
            })
        };
        // The copies by what they are of, so that a mount on a copied one
        // finds the copy to sit on. A mount comes after those it sits on,
        // but for one moved, so the table is gone over until nothing is
        // added.
        let mut copies = alloc::vec![(
            from.mount.clone(),
            copy(&from.mount, &from.dentry, to.clone())
        )];
        let mut left = match recursive {
            true => self.mounts.read().clone(),
            false => Vec::new(),
        };
        loop {
            let before = left.len();
            left.retain(|mount| {
                let Some(at) = mount.mountpoint() else {
                    return false;
                };
                let Some((_, below)) = copies.iter().find(|(of, _)| Arc::ptr_eq(of, &at.mount))
                else {
                    return true;
                };
                if Arc::ptr_eq(&at.mount, &from.mount) && !at.dentry.is_within(&from.dentry) {
                    return true;
                }
                let at = Path {
                    mount: below.clone(),
                    dentry: at.dentry,
                };
                copies.push((mount.clone(), copy(mount, &mount.root, at)));
                false
            });
            if left.len() == before {
                break;
            }
        }
        self.attach(copies.into_iter().map(|(_, copy)| copy).collect());
        Ok(())
    }

    /// `MS_MOVE`: attaches the mount whose root is `from` on the directory
    /// `to` instead, on top of whatever is mounted there. Fails with
    /// `EINVAL` if `from` is not the root of a mount, or is the root of the
    /// tree, and with `ELOOP` if `to` lies inside the mount it moves.
    pub fn move_mount(&self, from: &Path, to: &Path) -> Result<()> {
        if !to.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        if !from.is_mount_root() || from.mount.mountpoint().is_none() {
            return Err(Errno::EINVAL);
        }
        let mut at = to.clone();
        while let Some(below) = at.mount.mountpoint() {
            if Arc::ptr_eq(&at.mount, &from.mount) {
                return Err(Errno::ELOOP);
            }
            at = below;
        }
        if Arc::ptr_eq(&at.mount, &from.mount) {
            return Err(Errno::ELOOP);
        }
        let mut mounts = self.mounts.write();
        let below = from.mount.mountpoint.write().replace(to.clone());
        // The moved mount goes on top of the mounts already on `to`.
        if let Some(index) = mounts
            .iter()
            .position(|mount| Arc::ptr_eq(mount, &from.mount))
        {
            let mount = mounts.remove(index);
            mounts.push(mount);
            if let Some(below) = below {
                below.dentry.count_mount(false);
            }
            to.dentry.count_mount(true);
        }
        Ok(())
    }

    /// `umount2`: takes the mount whose root is `at` out of the tree.
    /// Fails with `EINVAL` if `at` is no mount's root or is the root of
    /// the tree, and with `EBUSY` while something else is mounted inside
    /// it or anything but `at` holds a place in it, such as an open file
    /// or a working directory. With `detach` (`MNT_DETACH`) it goes out of
    /// the tree at once, with the mounts inside it, and the filesystem
    /// learns it is unmounted once the last place in it goes.
    pub fn unmount(&self, at: Path, detach: bool) -> Result<()> {
        if !at.is_mount_root() || at.mount.mountpoint().is_none() {
            return Err(Errno::EINVAL);
        }
        let mut mounts = self.mounts.write();
        let inside = |mount: &Arc<Mount>, outer: &Arc<Mount>| {
            let mut below = mount.mountpoint();
            while let Some(path) = below {
                if Arc::ptr_eq(&path.mount, outer) {
                    return true;
                }
                below = path.mount.mountpoint();
            }
            false
        };
        let nested: Vec<Arc<Mount>> = mounts
            .iter()
            .filter(|mount| inside(mount, &at.mount))
            .cloned()
            .collect();
        if !detach {
            // The table and `at` hold the mount; anything more is a user.
            if !nested.is_empty() || Arc::strong_count(&at.mount) > 2 {
                return Err(Errno::EBUSY);
            }
        }
        mounts.retain(|mount| {
            let gone =
                Arc::ptr_eq(mount, &at.mount) || nested.iter().any(|gone| Arc::ptr_eq(gone, mount));
            if gone {
                if let Some(below) = mount.mountpoint() {
                    below.dentry.count_mount(false);
                }
            }
            !gone
        });
        drop(mounts);
        drop(nested);
        drop(at);
        // Kept dentries would hold the filesystem's inodes on.
        crate::dentry::forget_kept();
        Ok(())
    }

    /// Lets go of the directory dentries kept for walks, for
    /// `drop_caches`: the inodes they hold may go then.
    pub fn forget_dentries(&self) {
        crate::dentry::forget_kept();
    }

    /// The root of `fs` mounted nowhere in the tree, for files the kernel
    /// makes without a name, such as those of `memfd_create`.
    pub fn detached(&self, fs: Arc<dyn FileSystem>) -> Path {
        let mount = Arc::new(Mount {
            id: self.next_mount_id.fetch_add(1, Ordering::Relaxed),
            root: Dentry::root(fs.root()),
            fs: Mounted::new(fs),
            mountpoint: RwLock::new(None),
            detached: true,
            flags: AtomicU32::new((MountFlags::NOSUID | MountFlags::NODEV).0),
        });
        Path {
            dentry: mount.root.clone(),
            mount,
        }
    }

    /// The root of every mount, in the order they were made.
    pub fn mount_roots(&self) -> Vec<Path> {
        self.mounts
            .read()
            .iter()
            .map(|mount| Path {
                dentry: mount.root.clone(),
                mount: mount.clone(),
            })
            .collect()
    }

    /// The location after descending through every mount stacked on `path`.
    pub(crate) fn cover(&self, mut path: Path) -> Path {
        loop {
            if !path.dentry.may_be_mountpoint() {
                return path;
            }
            let covering = self
                .mounts
                .read()
                .iter()
                .rev()
                .find(|mount| mount.is_on(&path))
                .cloned();
            match covering {
                Some(mount) => {
                    path = Path {
                        dentry: mount.root.clone(),
                        mount,
                    }
                }
                None => return path,
            }
        }
    }

    /// Whether something is mounted on the file at `path`, whichever mount
    /// it was seen through.
    fn is_mountpoint(&self, path: &Path) -> bool {
        path.dentry.may_be_mountpoint()
    }

    /// Where a relative `path` starts: the working directory for `AT_FDCWD`,
    /// otherwise the directory open as `dirfd`. With `empty_path` an empty
    /// `path` names `dirfd` itself, of any type.
    fn start(&self, caller: &Caller, dirfd: i32, path: &[u8], empty_path: bool) -> Result<Path> {
        if path.first() == Some(&b'/') {
            return Ok(caller.fs.root());
        }
        if path.is_empty() && !empty_path {
            return Err(Errno::ENOENT);
        }
        let start = if dirfd == AT_FDCWD {
            caller.fs.cwd()
        } else {
            let file = caller.files.get(dirfd)?;
            file.path().cloned().ok_or(Errno::ENOTDIR)?
        };
        if !path.is_empty() && !start.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        Ok(start)
    }

    fn walk<'a>(&'a self, caller: &Caller<'a>) -> Walk<'a> {
        Walk::new(self, caller.cred, caller.fs.root())
    }

    fn parent(&self, caller: &Caller, dirfd: i32, path: &[u8]) -> Result<Parent> {
        let start = self.start(caller, dirfd, path, false)?;
        self.walk(caller).parent(start, path)
    }

    /// Resolves a name for `stat`, `statx`, `faccessat`, `execve`, `chdir`,
    /// and the other calls that act on an existing file. Honors
    /// `AT_SYMLINK_NOFOLLOW` and `AT_EMPTY_PATH`.
    pub fn lookup(&self, caller: &Caller, dirfd: i32, path: &[u8], flags: AtFlags) -> Result<Path> {
        let start = self.start(caller, dirfd, path, flags.contains(AtFlags::AT_EMPTY_PATH))?;
        if path.is_empty() {
            return Ok(start);
        }
        let follow = !flags.contains(AtFlags::AT_SYMLINK_NOFOLLOW);
        self.walk(caller).resolve(start, path, follow)
    }

    /// `openat` without installing a descriptor: for `execve` and the like.
    pub fn open(
        &self,
        caller: &Caller,
        dirfd: i32,
        path: &[u8],
        flags: OpenFlags,
        mode: u32,
    ) -> Result<Arc<OpenFile>> {
        let flags = if flags.contains(OpenFlags::O_PATH) {
            flags
                & (OpenFlags::O_PATH
                    | OpenFlags::O_DIRECTORY
                    | OpenFlags::O_NOFOLLOW
                    | OpenFlags::O_CLOEXEC)
        } else {
            flags
        };
        if flags.contains(OpenFlags::__O_TMPFILE) {
            return Err(Errno::EOPNOTSUPP);
        }
        if flags.contains(OpenFlags::O_CREAT | OpenFlags::O_DIRECTORY) {
            return Err(Errno::EINVAL);
        }
        let start = self.start(caller, dirfd, path, false)?;
        let (target, created) = if flags.contains(OpenFlags::O_CREAT) {
            self.open_create(caller, start, path, flags, mode)?
        } else {
            let follow = !flags.contains(OpenFlags::O_NOFOLLOW);
            (self.walk(caller).resolve(start, path, follow)?, false)
        };
        let meta = target.metadata();
        if flags.contains(OpenFlags::O_DIRECTORY) && !meta.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        if flags.contains(OpenFlags::O_PATH) {
            return Ok(Arc::new(OpenFile::open_path(target, flags)));
        }
        if meta.file_type == FileType::Symlink {
            return Err(Errno::ELOOP);
        }
        let access = AccessMode::from_flags(flags)?;
        let truncate = flags.contains(OpenFlags::O_TRUNC);
        if meta.is_dir() && (access.writable() || truncate || flags.contains(OpenFlags::O_CREAT)) {
            return Err(Errno::EISDIR);
        }
        let device = matches!(meta.file_type, FileType::CharDevice | FileType::BlockDevice);
        if device && target.mount_flags().contains(MountFlags::NODEV) {
            return Err(Errno::EACCES);
        }
        if !created {
            let mut wanted = Access::NONE;
            if access.readable() {
                wanted = wanted | Access::READ;
            }
            if access.writable() || truncate {
                wanted = wanted | Access::WRITE;
            }
            target.access(caller.cred, wanted)?;
            target.inode().check_open()?;
        }
        if flags.contains(OpenFlags::O_NOATIME) && !meta.owned_by(caller.cred) {
            return Err(Errno::EPERM);
        }
        let file = match meta.file_type {
            FileType::Regular => match target.inode().open(caller.cred) {
                Some(ops) => OpenFile::open_ops(Some(target), access, ops, flags),
                None => OpenFile::open_inode(target, access, flags),
            },
            FileType::Directory => OpenFile::open_inode(target, access, flags),
            FileType::CharDevice => {
                let ops = self.special.open_char_device(&target, meta.rdev, flags)?;
                OpenFile::open_ops(Some(target), access, ops, flags)
            }
            FileType::Fifo => {
                let ops = self.special.open_fifo(&target, flags)?;
                // A pipe without a name stays without one.
                let path = Some(target).filter(|target| !target.mount.detached);
                OpenFile::open_ops(path, access, ops, flags)
            }
            FileType::BlockDevice => {
                let ops = self.special.open_block_device(meta.rdev, flags)?;
                OpenFile::open_ops(Some(target), access, ops, flags)
            }
            FileType::Socket | FileType::Symlink => return Err(Errno::ENXIO),
        };
        file.opened();
        if truncate && !created && meta.file_type == FileType::Regular {
            file.empty(caller.cred)?;
        }
        Ok(Arc::new(file))
    }

    /// Opens the character device at `target` without asking whether the
    /// caller may, for the kernel.
    pub fn open_device(&self, target: Path, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        let access = AccessMode::from_flags(flags)?;
        let rdev = target.metadata().rdev;
        let ops = self.special.open_char_device(&target, rdev, flags)?;
        let file = OpenFile::open_ops(Some(target), access, ops, flags);
        Ok(Arc::new(file))
    }

    /// The directory `path` is in, or the root itself. For the kernel: no
    /// permission is asked.
    pub fn parent_of(&self, path: &Path) -> Path {
        let mut at = path.clone();
        while at.is_mount_root() {
            match at.mount.mountpoint() {
                Some(mountpoint) => at = mountpoint,
                None => return at,
            }
        }
        match at.dentry.parent() {
            Some(dentry) => self.cover(Path {
                mount: at.mount,
                dentry,
            }),
            None => at,
        }
    }

    /// Entry `name` of the directory `dir`, and what is mounted on it. For
    /// the kernel: no permission is asked and no symlink followed.
    pub fn entry(&self, dir: &Path, name: &[u8]) -> Result<Path> {
        let dentry = dir.dentry.lookup(name)?;
        Ok(self.cover(Path {
            mount: dir.mount.clone(),
            dentry,
        }))
    }

    /// Opens the program `path` names for `execve`, which needs execute
    /// permission on it and not read permission. Fails with `EACCES` for
    /// anything but a regular file, and on a mount that runs no programs.
    pub fn open_program(
        &self,
        caller: &Caller,
        dirfd: i32,
        path: &[u8],
        flags: AtFlags,
    ) -> Result<Arc<OpenFile>> {
        let target = self.lookup(caller, dirfd, path, flags)?;
        if target.file_type() == FileType::Symlink {
            return Err(Errno::ELOOP);
        }
        if target.file_type() != FileType::Regular
            || target.mount_flags().contains(MountFlags::NOEXEC)
        {
            return Err(Errno::EACCES);
        }
        target.access(caller.cred, Access::EXEC)?;
        let file = OpenFile::open_inode(target, AccessMode::Read, OpenFlags::O_RDONLY);
        file.opened();
        Ok(Arc::new(file))
    }

    /// `openat`: opens and installs the lowest free descriptor.
    pub fn openat(
        &self,
        caller: &Caller,
        dirfd: i32,
        path: &[u8],
        flags: OpenFlags,
        mode: u32,
    ) -> Result<i32> {
        let file = self.open(caller, dirfd, path, flags, mode)?;
        caller
            .files
            .insert(file, flags.contains(OpenFlags::O_CLOEXEC))
    }

    /// The `O_CREAT` part of `open`: finds or creates the last component,
    /// following a final symlink to create its target as Linux does.
    fn open_create(
        &self,
        caller: &Caller,
        start: Path,
        path: &[u8],
        flags: OpenFlags,
        mode: u32,
    ) -> Result<(Path, bool)> {
        let mut walk = self.walk(caller);
        let mut parent = walk.parent(start, path)?;
        loop {
            let name = match &parent.last {
                Last::Name(name) => name,
                Last::Here if !parent.dir.is_dir() => return Ok((parent.dir, false)),
                _ => return Err(Errno::EISDIR),
            };
            if parent.trailing_slash {
                return Err(Errno::EISDIR);
            }
            match walk.step(&parent.dir, name) {
                Ok(_) if flags.contains(OpenFlags::O_EXCL) => return Err(Errno::EEXIST),
                Ok(existing) if existing.file_type() == FileType::Symlink => {
                    if flags.contains(OpenFlags::O_NOFOLLOW) {
                        return Err(Errno::ELOOP);
                    }
                    parent = walk.follow(&parent.dir, &existing)?;
                }
                Ok(existing) => return Ok((existing, false)),
                Err(Errno::ENOENT) => {
                    let perm = mode & 0o7777 & !caller.fs.umask();
                    match self.create(caller, &parent.dir, name, NodeKind::Regular, perm) {
                        Ok(created) => return Ok((created, true)),
                        Err(Errno::EEXIST) if !flags.contains(OpenFlags::O_EXCL) => {}
                        Err(err) => return Err(err),
                    }
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Creates entry `name` in `dir` owned by the caller, after the
    /// permission check, with the group inherited from a setgid directory.
    fn create(
        &self,
        caller: &Caller,
        dir: &Path,
        name: &[u8],
        kind: NodeKind,
        mut perm: u32,
    ) -> Result<Path> {
        let dir_meta = dir.metadata();
        dir.access(caller.cred, Access::WRITE | Access::EXEC)?;
        match kind {
            // A whiteout stands for no device.
            NodeKind::CharDevice(Dev { major: 0, minor: 0 }) => {}
            NodeKind::CharDevice(_) | NodeKind::BlockDevice(_) => {
                caller.cred.require(Capability::Mknod)?;
            }
            _ => {}
        }
        if dir.is_unlinked() || dir_meta.nlink == 0 {
            return Err(Errno::ENOENT);
        }
        let gid = if dir_meta.perm & S_ISGID != 0 {
            if kind == NodeKind::Directory {
                perm |= S_ISGID;
            }
            dir_meta.gid
        } else {
            caller.cred.fsgid
        };
        // In a set-group-ID directory a caller outside its group would make a
        // program that runs as it.
        if kind != NodeKind::Directory
            && perm & (S_ISGID | 0o010) == S_ISGID | 0o010
            && !caller.cred.in_group(gid)
            && !caller.cred.capable(Capability::Fsetid)
        {
            perm &= !S_ISGID;
        }
        let inode = dir.inode().create(
            name,
            NewNode {
                kind,
                perm,
                uid: caller.cred.fsuid,
                gid,
            },
        )?;
        let is_dir = match kind {
            NodeKind::Directory => WatchMask::IN_ISDIR,
            _ => WatchMask::empty(),
        };
        inotify::entry(&**dir.inode(), WatchMask::IN_CREATE | is_dir, name);
        Ok(Path {
            mount: dir.mount.clone(),
            dentry: dir.dentry.instantiate(name, inode),
        })
    }

    /// The parent and new name for a call that creates an entry: `EEXIST`
    /// when the name is taken (even by a dangling symlink), `ENOENT` for a
    /// trailing slash unless `directory`.
    fn new_entry(
        &self,
        caller: &Caller,
        dirfd: i32,
        path: &[u8],
        directory: bool,
    ) -> Result<(Path, Vec<u8>)> {
        let parent = self.parent(caller, dirfd, path)?;
        let Last::Name(name) = parent.last else {
            return Err(Errno::EEXIST);
        };
        match self.walk(caller).step(&parent.dir, &name) {
            Ok(_) => return Err(Errno::EEXIST),
            Err(Errno::ENOENT) => {}
            Err(err) => return Err(err),
        }
        if parent.trailing_slash && !directory {
            return Err(Errno::ENOENT);
        }
        Ok((parent.dir, name))
    }

    pub fn mkdirat(&self, caller: &Caller, dirfd: i32, path: &[u8], mode: u32) -> Result<()> {
        let (dir, name) = self.new_entry(caller, dirfd, path, true)?;
        let perm = mode & 0o1777 & !caller.fs.umask();
        self.create(caller, &dir, &name, NodeKind::Directory, perm)?;
        Ok(())
    }

    /// `mknodat`: regular files, FIFOs, sockets, and (with `CAP_MKNOD`)
    /// device nodes.
    pub fn mknodat(
        &self,
        caller: &Caller,
        dirfd: i32,
        path: &[u8],
        mode: u32,
        dev: Dev,
    ) -> Result<()> {
        let kind = match FileType::from_mode(mode) {
            _ if mode & 0o170000 == 0 => NodeKind::Regular,
            Some(FileType::Regular) => NodeKind::Regular,
            Some(FileType::Fifo) => NodeKind::Fifo,
            Some(FileType::Socket) => NodeKind::Socket,
            Some(FileType::CharDevice) => NodeKind::CharDevice(dev),
            Some(FileType::BlockDevice) => NodeKind::BlockDevice(dev),
            Some(FileType::Directory) => return Err(Errno::EPERM),
            Some(FileType::Symlink) | None => return Err(Errno::EINVAL),
        };
        let (dir, name) = self.new_entry(caller, dirfd, path, false)?;
        let perm = mode & 0o7777 & !caller.fs.umask();
        self.create(caller, &dir, &name, kind, perm)?;
        Ok(())
    }

    pub fn symlinkat(&self, caller: &Caller, target: &[u8], dirfd: i32, path: &[u8]) -> Result<()> {
        if target.is_empty() {
            return Err(Errno::ENOENT);
        }
        if target.len() >= PATH_MAX {
            return Err(Errno::ENAMETOOLONG);
        }
        let (dir, name) = self.new_entry(caller, dirfd, path, false)?;
        self.create(caller, &dir, &name, NodeKind::Symlink { target }, 0o777)?;
        Ok(())
    }

    /// `linkat`, with `AT_SYMLINK_FOLLOW` and `AT_EMPTY_PATH`.
    pub fn linkat(
        &self,
        caller: &Caller,
        old_dirfd: i32,
        old_path: &[u8],
        new_dirfd: i32,
        new_path: &[u8],
        flags: AtFlags,
    ) -> Result<()> {
        if flags.0 & !(AtFlags::AT_SYMLINK_FOLLOW | AtFlags::AT_EMPTY_PATH).0 != 0 {
            return Err(Errno::EINVAL);
        }
        let follow = if flags.contains(AtFlags::AT_SYMLINK_FOLLOW) {
            AtFlags::empty()
        } else {
            AtFlags::AT_SYMLINK_NOFOLLOW
        };
        // A descriptor may name a file its holder could not reach.
        if old_path.is_empty()
            && flags.contains(AtFlags::AT_EMPTY_PATH)
            && !caller.cred.capable(Capability::DacReadSearch)
        {
            return Err(Errno::ENOENT);
        }
        let old = self.lookup(
            caller,
            old_dirfd,
            old_path,
            follow | (flags & AtFlags::AT_EMPTY_PATH),
        )?;
        let (dir, name) = self.new_entry(caller, new_dirfd, new_path, false)?;
        if !Arc::ptr_eq(&old.mount, &dir.mount) {
            return Err(Errno::EXDEV);
        }
        dir.access(caller.cred, Access::WRITE | Access::EXEC)?;
        if old.is_dir() {
            return Err(Errno::EPERM);
        }
        let _namespace = self.namespace.lock();
        dir.inode().link(&name, old.inode())?;
        dir.dentry.instantiate(&name, old.inode().clone());
        inotify::inode(&**old.inode(), WatchMask::IN_ATTRIB);
        inotify::entry(&**dir.inode(), WatchMask::IN_CREATE, &name);
        Ok(())
    }

    /// `unlinkat`, and `rmdir` with `AT_REMOVEDIR`.
    pub fn unlinkat(&self, caller: &Caller, dirfd: i32, path: &[u8], flags: AtFlags) -> Result<()> {
        if flags.0 & !AtFlags::AT_REMOVEDIR.0 != 0 {
            return Err(Errno::EINVAL);
        }
        let remove_dir = flags.contains(AtFlags::AT_REMOVEDIR);
        let parent = self.parent(caller, dirfd, path)?;
        let name = match parent.last {
            Last::Name(name) => name,
            Last::Dot if remove_dir => return Err(Errno::EINVAL),
            Last::DotDot if remove_dir => return Err(Errno::ENOTEMPTY),
            _ if remove_dir => return Err(Errno::EBUSY),
            _ => return Err(Errno::EISDIR),
        };
        if parent.dir.read_only() {
            return Err(Errno::EROFS);
        }
        let walk = self.walk(caller);
        let _namespace = self.namespace.lock();
        let child = walk.step(&parent.dir, &name)?;
        let is_dir = child.is_dir();
        let wrong_type = match (remove_dir, is_dir) {
            (true, false) => Some(Errno::ENOTDIR),
            (false, true) => Some(Errno::EISDIR),
            (false, false) if parent.trailing_slash => return Err(Errno::ENOTDIR),
            _ => None,
        };
        self.may_delete(caller.cred, &parent.dir, &child)?;
        if let Some(err) = wrong_type {
            return Err(err);
        }
        if !Arc::ptr_eq(&child.mount, &parent.dir.mount) || self.is_mountpoint(&child) {
            return Err(Errno::EBUSY);
        }
        if remove_dir {
            parent.dir.inode().rmdir(&name)?;
        } else {
            parent.dir.inode().unlink(&name)?;
            inotify::inode(&**child.inode(), WatchMask::IN_ATTRIB);
        }
        parent.dir.dentry.detach(&child.dentry);
        let event = WatchMask::IN_DELETE | inotify::kind(child.file_type());
        // The watches on a file nobody has open end before the directory's
        // hear that its name is gone.
        drop(child);
        inotify::entry(&**parent.dir.inode(), event, &name);
        Ok(())
    }

    /// Write and search permission on `dir`, and the sticky-bit rule.
    fn may_delete(&self, cred: &Cred, dir: &Path, child: &Path) -> Result<()> {
        dir.access(cred, Access::WRITE | Access::EXEC)?;
        if dir.metadata().spares(cred, &child.metadata()) {
            return Err(Errno::EPERM);
        }
        Ok(())
    }

    /// `renameat2` with `RENAME_NOREPLACE` and `RENAME_EXCHANGE`.
    pub fn renameat2(
        &self,
        caller: &Caller,
        old_dirfd: i32,
        old_path: &[u8],
        new_dirfd: i32,
        new_path: &[u8],
        flags: u32,
    ) -> Result<()> {
        let mode = match flags {
            0 => RenameMode::Replace,
            RENAME_NOREPLACE => RenameMode::NoReplace,
            RENAME_EXCHANGE => RenameMode::Exchange,
            _ => return Err(Errno::EINVAL),
        };
        let old = self.parent(caller, old_dirfd, old_path)?;
        let new = self.parent(caller, new_dirfd, new_path)?;
        if !Arc::ptr_eq(&old.dir.mount, &new.dir.mount) {
            return Err(Errno::EXDEV);
        }
        let Last::Name(old_name) = &old.last else {
            return Err(Errno::EBUSY);
        };
        let Last::Name(new_name) = &new.last else {
            return Err(if mode == RenameMode::NoReplace {
                Errno::EEXIST
            } else {
                Errno::EBUSY
            });
        };
        if old.dir.read_only() {
            return Err(Errno::EROFS);
        }
        let walk = self.walk(caller);
        let _namespace = self.namespace.lock();
        let source = walk.step(&old.dir, old_name)?;
        let target = match walk.step(&new.dir, new_name) {
            Ok(target) => Some(target),
            Err(Errno::ENOENT) => None,
            Err(err) => return Err(err),
        };
        match (&target, mode) {
            (Some(_), RenameMode::NoReplace) => return Err(Errno::EEXIST),
            (None, RenameMode::Exchange) => return Err(Errno::ENOENT),
            _ => {}
        }
        let source_dir = source.is_dir();
        let target_dir = target.as_ref().is_some_and(Path::is_dir);
        let wants_dir = |trailing_slash: bool, is_dir: bool| !trailing_slash || is_dir;
        if !wants_dir(old.trailing_slash, source_dir)
            || mode == RenameMode::Exchange && !wants_dir(new.trailing_slash, target_dir)
            || mode != RenameMode::Exchange && new.trailing_slash && !source_dir
        {
            return Err(Errno::ENOTDIR);
        }
        if let Some(target) = &target {
            if same_inode(target.inode(), source.inode()) {
                return Ok(());
            }
        }
        // Moving a directory under itself would cut it loose from the tree.
        if source_dir && new.dir.dentry.is_within(&source.dentry) {
            return Err(Errno::EINVAL);
        }
        if let Some(target) = &target {
            if old.dir.dentry.is_within(&target.dentry) {
                return Err(if mode == RenameMode::Exchange {
                    Errno::EINVAL
                } else {
                    Errno::ENOTEMPTY
                });
            }
        }
        self.may_delete(caller.cred, &old.dir, &source)?;
        match &target {
            Some(target) => {
                self.may_delete(caller.cred, &new.dir, target)?;
                if mode != RenameMode::Exchange && source_dir != target_dir {
                    return Err(if source_dir {
                        Errno::ENOTDIR
                    } else {
                        Errno::EISDIR
                    });
                }
            }
            None => new.dir.access(caller.cred, Access::WRITE | Access::EXEC)?,
        }
        let moves_dir_across = !Arc::ptr_eq(&old.dir.dentry, &new.dir.dentry);
        if moves_dir_across {
            // A moved directory's `..` entry changes.
            if source_dir {
                source.access(caller.cred, Access::WRITE)?;
            }
            if let Some(target) = target.as_ref().filter(|_| mode == RenameMode::Exchange) {
                if target_dir {
                    target.access(caller.cred, Access::WRITE)?;
                }
            }
        }
        let busy =
            |path: &Path| !Arc::ptr_eq(&path.mount, &old.dir.mount) || self.is_mountpoint(path);
        if busy(&source) || target.as_ref().is_some_and(busy) {
            return Err(Errno::EBUSY);
        }
        old.dir
            .inode()
            .rename(old_name, new.dir.inode(), new_name, mode)?;
        let (from, to) = ((&old.dir, &old_name[..]), (&new.dir, &new_name[..]));
        match (&target, mode) {
            (Some(target), RenameMode::Exchange) => {
                new.dir.dentry.adopt(&source.dentry, new_name);
                old.dir.dentry.adopt(&target.dentry, old_name);
                tell_move(&source, from, to, None);
                tell_move(target, to, from, None);
            }
            (target, _) => {
                if let Some(target) = target {
                    new.dir.dentry.detach(&target.dentry);
                }
                new.dir.dentry.adopt(&source.dentry, new_name);
                tell_move(&source, from, to, target.as_ref());
            }
        }
        Ok(())
    }
}

/// Tells the [`inotify`] watches that `moved` went from one entry of a
/// directory to another, where it took the place of `replaced`.
fn tell_move(moved: &Path, from: (&Path, &[u8]), to: (&Path, &[u8]), replaced: Option<&Path>) {
    let moves = WatchMask::IN_MOVED_FROM | WatchMask::IN_MOVED_TO;
    if inotify::wanted(moves) {
        let cookie = inotify::cookie();
        let kind = inotify::kind(moved.file_type());
        for ((dir, name), event) in [
            (from, WatchMask::IN_MOVED_FROM),
            (to, WatchMask::IN_MOVED_TO),
        ] {
            inotify::tell(dir.inode().identity(), event | kind, cookie, name, false);
        }
    }
    if let Some(replaced) = replaced {
        replaced.dentry.tell_itself(WatchMask::IN_ATTRIB);
    }
    inotify::inode(&**moved.inode(), WatchMask::IN_MOVE_SELF);
}
