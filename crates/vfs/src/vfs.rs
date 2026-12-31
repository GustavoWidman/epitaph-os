//! The mount table and the system calls that work on names.

use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;

use abi::resolve::{RESOLVE_IN_ROOT, RESOLVE_NO_MAGICLINKS, RESOLVE_NO_SYMLINKS};
use abi::{AtFlags, OpenFlags, WatchMask, AT_FDCWD};
use cred::{Capability, Cred, UserNs};
use landlock::Fs;

use crate::confine::{making, removing, Move};
use crate::directories::{in_turn, Held, Wait};
use crate::file::{AccessMode, DeviceUse, OpenFile, SpecialFiles};
use crate::flags::settle_names;
use crate::inode::same_inode;
use crate::mount::{self, cover, Mount, MountFlags, Mounted};
use crate::mount_ns::{MountNs, NewMount};
use crate::notify::{self, Happened};
use crate::path::Path;
use crate::walk::{Last, Parent, Role, Start, Visit, Walk};
use crate::{
    shared_dirs, Access, AclKind, Acls, Change, Created, Dev, Errno, FdTable, FileSystem, FileType,
    FsContext, Handle, Inode, Metadata, NewNode, NodeKind, RenameMode, Result, PATH_MAX, S_ISGID,
    WHITEOUT_DEV,
};

pub const RENAME_NOREPLACE: u32 = 1;
pub const RENAME_EXCHANGE: u32 = 2;
pub const RENAME_WHITEOUT: u32 = 4;
const RENAME_WHITEOUT_NOREPLACE: u32 = RENAME_WHITEOUT | RENAME_NOREPLACE;

/// Extra constraints requested through `openat2`.
#[derive(Clone, Copy, Default)]
pub struct OpenChecks {
    pub resolve: u64,
    pub regular: bool,
}

/// The file that `open` came to.
struct Found {
    path: Path,
    /// This call made it.
    created: bool,
    /// What its filesystem opened as it made the file.
    view: Option<Arc<dyn Inode>>,
}

impl Found {
    fn there(path: Path) -> Found {
        Found {
            path,
            created: false,
            view: None,
        }
    }
}

/// Does `attempt`, which finds a file by its name, once more if the file is
/// gone. A filesystem that others change goes by the names that it remembers
/// for a while, and asks for them anew after it saw that.
pub fn past_stale<T>(mut attempt: impl FnMut() -> Result<T>) -> Result<T> {
    match attempt() {
        Err(Errno::ESTALE) => attempt(),
        done => done,
    }
}

/// The parts of the calling task a name lookup needs.
#[derive(Clone, Copy)]
pub struct Caller<'a> {
    pub fs: &'a FsContext,
    pub files: &'a FdTable,
    pub cred: &'a Arc<Cred>,
}

/// `FILEID_INO32_GEN`: an inode number and a generation of 32 bits each.
const INO32_GENERATION: i32 = 1;
/// `FILEID_INO32_GEN_PARENT`: those of a file and those of its directory.
const INO32_GENERATION_PARENT: i32 = 2;

/// A location of `inode` in the directory `dir`; `ESTALE` if it has none.
fn named(dir: &Path, inode: &Arc<dyn Inode>) -> Result<Path> {
    let ino = inode.metadata().ino;
    let mut name = None;
    dir.inode().readdir(0, &mut |entry| {
        if entry.ino == ino {
            name = Some(entry.name.to_vec());
        }
        name.is_none()
    })?;
    let dentry = dir.dentry.lookup(&name.ok_or(Errno::ESTALE)?)?;
    match same_inode(dentry.inode(), inode) {
        true => Ok(Path {
            mount: dir.mount.clone(),
            dentry,
        }),
        false => Err(Errno::ESTALE),
    }
}

/// The location of the directory `dir` under `root`; `ESTALE` if it is
/// elsewhere.
fn locate(root: &Path, dir: Arc<dyn Inode>) -> Result<Path> {
    let mut below = Vec::new();
    let mut at = dir;
    while !same_inode(root.inode(), &at) {
        let above = at.above()?;
        below.push(core::mem::replace(&mut at, above));
        // The root of the filesystem is in itself, and on a damaged disk
        // directories may be in each other. A circle comes back to the one
        // looked at here before the next power of two that is as long.
        let seen = below.len().next_power_of_two() / 2;
        if same_inode(&below[seen], &at) {
            return Err(Errno::ESTALE);
        }
    }
    let mut location = root.clone();
    while let Some(dir) = below.pop() {
        location = named(&location, &dir)?;
    }
    Ok(location)
}

/// Counts a walk of `caller` that came to `target`.
fn count_walk(caller: &Caller, target: &Path) {
    caller.fs.count_walk();
    target.mount.count_walk();
}

/// The initial mount namespace and the kernel's special-file provider.
pub struct Vfs {
    mounts: Arc<MountNs>,
    special: Arc<dyn SpecialFiles>,
}

impl Vfs {
    /// A tree with `root` alone.
    pub fn new(root: Arc<dyn FileSystem>, special: Arc<dyn SpecialFiles>) -> Vfs {
        Vfs {
            mounts: MountNs::initial(root),
            special,
        }
    }

    /// The tree that an earlier kernel left.
    pub fn arrived(mounts: Arc<MountNs>, special: Arc<dyn SpecialFiles>) -> Vfs {
        Vfs { mounts, special }
    }

    /// The mount namespace the first process starts in.
    pub fn mounts(&self) -> &Arc<MountNs> {
        &self.mounts
    }

    /// The root of the root filesystem, for the first [`FsContext`].
    pub fn root(&self) -> Path {
        self.mounts.root()
    }

    /// Lets go of the dentries kept for walks, for `drop_caches` and for a
    /// machine short of memory: the inodes they hold may go then.
    pub fn forget_dentries(&self) {
        crate::names::forget_all();
    }

    /// The root of `fs` mounted nowhere in the tree, for files the kernel
    /// makes without a name, such as those of `memfd_create`.
    pub fn detached(fs: Arc<dyn FileSystem>) -> Path {
        Self::detached_as(mount::next_id(), fs)
    }

    /// The same with the id that the mount had under the last kernel.
    pub fn detached_as(id: u64, fs: Arc<dyn FileSystem>) -> Path {
        let flags = MountFlags::NOSUID | MountFlags::NODEV;
        let (fs, root) = Mounted::new(fs, NewMount::default());
        Mount::numbered(id, fs, root, flags, true).root_path()
    }

    /// Shows the root of every mount of every namespace, as
    /// [`MountNs::visit_roots`] does.
    pub fn visit_every_mount(&self, visit: impl FnMut(&Path)) {
        self.mounts.visit_every_mount(visit);
    }

    /// Whether something is mounted on the file at `path` in the namespace
    /// it is seen in, whichever mount it is seen through.
    fn is_mountpoint(&self, path: &Path) -> bool {
        path.dentry.may_be_mountpoint()
            && path.mount.ns().is_some_and(|ns| ns.mounts_on(&path.dentry))
    }

    /// Where a relative `path` starts: the working directory for `AT_FDCWD`,
    /// otherwise the directory open as `dirfd`. With `empty_path` an empty
    /// `path` names `dirfd` itself, of any type.
    fn start<'a>(
        &self,
        caller: &Caller<'a>,
        dirfd: i32,
        path: &[u8],
        empty_path: bool,
    ) -> Result<Start<'a>> {
        if path.first() == Some(&b'/') {
            return Ok(Start::Root(caller.fs));
        }
        if path.is_empty() && !empty_path {
            return Err(Errno::ENOENT);
        }
        if dirfd == AT_FDCWD {
            return Ok(Start::Cwd(caller.fs));
        }
        let file = caller.files.get(dirfd)?;
        let start = file.path().ok_or(Errno::ENOTDIR)?;
        if !path.is_empty() && !start.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        Ok(Start::At(start.clone()))
    }

    fn walk<'a>(&'a self, caller: &Caller<'a>) -> Walk<'a> {
        Walk::new(caller.cred, caller.fs)
    }

    fn parent(&self, caller: &Caller, dirfd: i32, path: &[u8]) -> Result<Parent> {
        let start = self.start(caller, dirfd, path, false)?;
        self.walk(caller).parent(start, path)
    }

    /// Resolves a name for `stat`, `faccessat`, and the other calls that
    /// look at an existing file or change it. Honors `AT_SYMLINK_NOFOLLOW`
    /// and `AT_EMPTY_PATH`. A mount there that waits for a visitor gets none.
    pub fn lookup(&self, caller: &Caller, dirfd: i32, path: &[u8], flags: AtFlags) -> Result<Path> {
        past_stale(|| self.find(caller, dirfd, path, flags, false))
    }

    /// Resolves a name like [`Vfs::lookup`] for `statx`, `statfs`, `execve`,
    /// `chdir`, and the other calls that a mount which waits for a visitor
    /// has something mounted for, unless `flags` have `AT_NO_AUTOMOUNT`.
    pub fn visit(&self, caller: &Caller, dirfd: i32, path: &[u8], flags: AtFlags) -> Result<Path> {
        let asks = !flags.contains(AtFlags::AT_NO_AUTOMOUNT);
        past_stale(|| self.find(caller, dirfd, path, flags, asks))
    }

    fn find(
        &self,
        caller: &Caller,
        dirfd: i32,
        path: &[u8],
        flags: AtFlags,
        asks: bool,
    ) -> Result<Path> {
        let start = self.start(caller, dirfd, path, flags.contains(AtFlags::AT_EMPTY_PATH))?;
        if path.is_empty() {
            let path = start.path();
            path.check_lookup()?;
            return Ok(path);
        }
        let follow = !flags.contains(AtFlags::AT_SYMLINK_NOFOLLOW);
        let found = self
            .walk(caller)
            .asking(asks)
            .resolve(start, path, follow)?;
        count_walk(caller, &found);
        Ok(found)
    }

    /// Resolves `path`, on which no symlink is followed, from the root of
    /// `caller`.
    pub fn lookup_plain(&self, caller: &Caller, path: &[u8]) -> Result<Path> {
        let start = self.start(caller, AT_FDCWD, path, false)?.path();
        let rules = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
        let mut walk = self.walk(caller).within(&start, rules);
        match walk.resolve(Start::At(start), path, false)? {
            link if link.file_type() == FileType::Symlink => Err(Errno::ELOOP),
            found => Ok(found),
        }
    }

    /// Resolves the target of umount without counting a visit to the mount.
    pub fn unmount_target(&self, caller: &Caller, path: &[u8], follow: bool) -> Result<Path> {
        let start = self.start(caller, AT_FDCWD, path, false)?;
        self.walk(caller).unmounting().resolve(start, path, follow)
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
        self.open_within(caller, dirfd, path, flags, mode, OpenChecks::default())
    }

    /// Opens as [`Vfs::open`] does, following `path` only where the
    /// `RESOLVE_*` flags in `rules` let it.
    pub fn open_within(
        &self,
        caller: &Caller,
        dirfd: i32,
        path: &[u8],
        flags: OpenFlags,
        mode: u32,
        checks: OpenChecks,
    ) -> Result<Arc<OpenFile>> {
        past_stale(|| self.open_once(caller, dirfd, path, flags, mode, checks))
    }

    fn open_once(
        &self,
        caller: &Caller,
        dirfd: i32,
        path: &[u8],
        flags: OpenFlags,
        mode: u32,
        checks: OpenChecks,
    ) -> Result<Arc<OpenFile>> {
        let rules = checks.resolve;
        let flags = if flags.contains(OpenFlags::O_PATH) {
            flags
                & (OpenFlags::O_PATH
                    | OpenFlags::O_DIRECTORY
                    | OpenFlags::O_NOFOLLOW
                    | OpenFlags::O_CLOEXEC
                    | OpenFlags::O_EMPTYPATH)
        } else {
            flags
        };
        if flags.contains(OpenFlags::O_CREAT | OpenFlags::O_DIRECTORY) {
            return Err(Errno::EINVAL);
        }
        let start = match path.first() {
            // The directory is the root of such a path.
            Some(b'/') if rules & RESOLVE_IN_ROOT != 0 => self.start(caller, dirfd, b".", false)?,
            None if dirfd != AT_FDCWD && flags.contains(OpenFlags::O_EMPTYPATH) => {
                let file = caller.files.get(dirfd)?;
                let target = file
                    .path()
                    .cloned()
                    .or_else(|| self.special.nameless(&file));
                Start::At(target.ok_or(Errno::ENXIO)?)
            }
            _ => self.start(caller, dirfd, path, flags.contains(OpenFlags::O_EMPTYPATH))?,
        };
        let opens = !flags.contains(OpenFlags::O_PATH) || flags.contains(OpenFlags::O_DIRECTORY);
        let (mut walk, mut start) = (self.walk(caller).asking(opens), start);
        if rules != 0 {
            let path = start.path();
            walk = walk.within(&path, rules);
            start = Start::At(path);
        }
        if flags.contains(OpenFlags::__O_TMPFILE) {
            return self.open_unnamed(caller, walk, start, path, flags, mode);
        }
        let found = if path.is_empty() {
            if flags.contains(OpenFlags::O_CREAT | OpenFlags::O_EXCL) {
                return Err(Errno::EEXIST);
            }
            let target = start.path();
            target.check_lookup()?;
            Found::there(target)
        } else if flags.contains(OpenFlags::O_CREAT) {
            self.open_create(caller, walk, start, path, flags, mode)?
        } else {
            let follow = !flags.contains(OpenFlags::O_NOFOLLOW);
            Found::there(walk.resolve(start, path, follow)?)
        };
        count_walk(caller, &found.path);
        if checks.regular && found.path.file_type() != FileType::Regular {
            if flags.contains(OpenFlags::O_CREAT) && found.path.is_dir() {
                return Err(Errno::EISDIR);
            }
            return Err(Errno::EFTYPE);
        }
        self.open_found(caller, found, flags)
    }

    /// Opens the file at `target`, which needs no name.
    pub fn open_at(
        &self,
        caller: &Caller,
        target: Path,
        flags: OpenFlags,
    ) -> Result<Arc<OpenFile>> {
        self.open_found(caller, Found::there(target), flags)
    }

    /// Opens the regular file or directory at `target` for a program that is
    /// told of an event of it, whatever permissions that has there. No watch
    /// hears of what it does with the file.
    pub fn open_unheard(
        &self,
        cred: &Cred,
        target: Path,
        flags: OpenFlags,
    ) -> Result<Arc<OpenFile>> {
        let access = AccessMode::from_flags(flags)?;
        let rights = target.confine_opening(cred, access, false)?;
        let file = match target.file_type() {
            FileType::Regular => match target.inode().open(cred)? {
                Some(ops) => OpenFile::open_ops(Some(target), access, ops, flags)?,
                None => {
                    let change = access.writable().then_some(Change::Data);
                    self.open_regular(target, access, flags, change)?
                }
            },
            FileType::Directory if access.writable() => return Err(Errno::EISDIR),
            FileType::Directory => OpenFile::open_inode(target, access, flags)?,
            _ => return Err(Errno::ENXIO),
        };
        Ok(Arc::new(file.with_rights(rights).unheard()))
    }

    fn open_found(&self, caller: &Caller, found: Found, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        let Found {
            path: target,
            created,
            view,
        } = found;
        let meta = target.metadata();
        if flags.contains(OpenFlags::O_DIRECTORY) && !meta.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        if flags.contains(OpenFlags::O_PATH) {
            return Ok(opened(OpenFile::open_path(target, flags), caller));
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
        if device && !target.opens_devices() {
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
            target.access_with(&meta, caller.cred, wanted)?;
            if (truncate || access.writable() && !flags.contains(OpenFlags::O_APPEND))
                && target.has_flag(crate::flags::APPEND)
            {
                return Err(Errno::EPERM);
            }
            self.permit_device(&meta, wanted)?;
            target.inode().check_open(wanted)?;
        }
        if flags.contains(OpenFlags::O_NOATIME) && !meta.owned_by(caller.cred) {
            return Err(Errno::EPERM);
        }
        let rights = target.confine_opening(caller.cred, access, false)?;
        let empties = truncate && !created && meta.file_type == FileType::Regular;
        if empties && !rights.contains(Fs::LANDLOCK_ACCESS_FS_TRUNCATE) {
            return Err(Errno::EACCES);
        }
        let file = match meta.file_type {
            FileType::Regular => match target.inode().open(caller.cred)? {
                Some(ops) => OpenFile::open_ops(Some(target), access, ops, flags)?,
                None if view.is_some() => OpenFile::seen_through(target, access, flags, view)?,
                None => {
                    let change = match (empties, access.writable()) {
                        (true, _) => Some(Change::Emptied),
                        (false, writable) => writable.then_some(Change::Data),
                    };
                    self.open_regular(target, access, flags, change)?
                }
            },
            FileType::Directory => OpenFile::open_inode(target, access, flags)?,
            FileType::CharDevice => {
                let ops = self.special.open_char_device(&target, meta.rdev, flags)?;
                OpenFile::open_ops(Some(target), access, ops, flags)?
            }
            FileType::Fifo => {
                let ops = self.special.open_fifo(&target, flags)?;
                // A pipe without a name stays without one.
                let path = Some(target).filter(|target| !target.mount.internal);
                OpenFile::open_ops(path, access, ops, flags)?
            }
            FileType::BlockDevice => {
                let ops = self.special.open_block_device(meta.rdev, flags)?;
                OpenFile::open_ops(Some(target), access, ops, flags)?
            }
            FileType::Socket | FileType::Symlink => return Err(Errno::ENXIO),
        };
        let mut file = file.with_rights(rights);
        file.created = created;
        file.opened();
        if empties {
            file.empty(caller.cred)?;
        }
        Ok(opened(file, caller))
    }

    /// Opens the regular file at `target`, which its filesystem readies for
    /// `change` if the file has its data from another one.
    fn open_regular(
        &self,
        target: Path,
        access: AccessMode,
        flags: OpenFlags,
        change: Option<Change>,
    ) -> Result<OpenFile> {
        match change.filter(|_| target.inode().backing().is_some()) {
            // A program that runs is not touched.
            Some(change) => target.while_writing(flags, || {
                {
                    let _changing = target.start_change()?;
                    target.inode().ready_change(change)?;
                }
                OpenFile::open_inode(target.clone(), access, flags)
            }),
            None => OpenFile::open_inode(target, access, flags),
        }
    }

    /// The `O_TMPFILE` part of `open`: a file in the filesystem of the
    /// directory `path` names, that is in no directory.
    fn open_unnamed<'a>(
        &self,
        caller: &Caller<'a>,
        mut walk: Walk<'a>,
        start: Start<'a>,
        path: &[u8],
        flags: OpenFlags,
        mode: u32,
    ) -> Result<Arc<OpenFile>> {
        let access = AccessMode::from_flags(flags)?;
        if !flags.contains(OpenFlags::O_DIRECTORY) || !access.writable() {
            return Err(Errno::EINVAL);
        }
        let follow = !flags.contains(OpenFlags::O_NOFOLLOW);
        let dir = if path.is_empty() {
            let dir = start.path();
            dir.check_lookup()?;
            dir
        } else {
            walk.resolve(start, path, follow)?
        };
        if !dir.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        dir.access(caller.cred, Access::WRITE | Access::EXEC)?;
        let node = new_node(caller, &dir, NodeKind::Regular, mode & 0o7777)?;
        let linkable = !flags.contains(OpenFlags::O_EXCL);
        let Created { inode, view } = {
            let _changing = dir.start_change()?;
            dir.inode().unnamed_open(node, linkable, flags)?
        };
        let name = format!("#{}", inode.metadata().ino);
        let file = dir.unnamed(name.as_bytes(), inode);
        let rights = file.confine_opening(caller.cred, access, false)?;
        let file = match view {
            Some(view) => OpenFile::seen_through(file, access, flags, Some(view))?,
            None => OpenFile::open_inode(file, access, flags)?,
        };
        let file = file.with_rights(rights);
        file.opened();
        Ok(opened(file, caller))
    }

    /// The file and device checks of `faccessat`. No file is a program on a
    /// mount that runs none.
    pub fn access(&self, target: &Path, cred: &Cred, access: Access) -> Result<()> {
        let meta = target.metadata();
        let runs = meta.file_type == FileType::Regular && access.contains(Access::EXEC);
        if runs && target.mount_flags().contains(MountFlags::NOEXEC) {
            return Err(Errno::EACCES);
        }
        target.access_with(&meta, cred, access | Access::ASKED)?;
        self.permit_device(&meta, access)
    }

    /// Whether the caller may have `access` to the file that `meta` is of as
    /// far as it is a device: `EPERM` if not.
    pub fn permit_device(&self, meta: &Metadata, access: Access) -> Result<()> {
        match meta.file_type {
            FileType::CharDevice if meta.rdev == WHITEOUT_DEV => Ok(()),
            kind @ (FileType::CharDevice | FileType::BlockDevice) => {
                let what = DeviceUse::Open(access);
                self.special.permit_device(kind, meta.rdev, what)
            }
            _ => Ok(()),
        }
    }

    /// Opens the character device at `target`, which the kernel found for
    /// `cred`, without asking for permissions on it. `EACCES` if the Landlock
    /// domain of `cred` keeps it from the device.
    pub fn open_device(
        &self,
        target: Path,
        cred: &Cred,
        flags: OpenFlags,
    ) -> Result<Arc<OpenFile>> {
        let access = AccessMode::from_flags(flags)?;
        let rights = target.confine_opening(cred, access, false)?;
        let rdev = target.metadata().rdev;
        let ops = self.special.open_char_device(&target, rdev, flags)?;
        let file = OpenFile::open_ops(Some(target), access, ops, flags)?;
        Ok(Arc::new(file.with_rights(rights)))
    }

    /// The directory `path` is in, or the root itself. `ENOENT` if a rename
    /// took it out of what its mount shows. For the kernel: no permission is
    /// asked.
    pub fn parent_of(&self, path: &Path) -> Result<Path> {
        let mut at = path.clone();
        while at.is_mount_root() {
            match at.mount.mountpoint() {
                Some(mountpoint) => at = mountpoint,
                None => return Ok(at),
            }
        }
        let dentry = at.mount.directory_above(&at.dentry)?;
        Ok(cover(Path {
            mount: at.mount,
            dentry,
        }))
    }

    /// Entry `name` of the directory `dir`, and what is mounted on it. For
    /// the kernel: no permission is asked and no symlink followed.
    pub fn entry(&self, dir: &Path, name: &[u8]) -> Result<Path> {
        let dentry = dir.dentry.lookup(name)?;
        Ok(cover(Path {
            mount: dir.mount.clone(),
            dentry,
        }))
    }

    /// The handle of the file at `location` that says which directory has
    /// the file too. A directory says so itself, as do handles that are not
    /// an inode number and a generation.
    pub fn connectable_handle(&self, location: &Path) -> Option<Handle> {
        let mut handle = location.inode().handle()?;
        if handle.kind == INO32_GENERATION && !location.is_dir() {
            let dir = location.dentry.parent()?.inode().handle()?;
            handle.kind = INO32_GENERATION_PARENT;
            handle.bytes.extend(dir.bytes);
        }
        Some(handle)
    }

    /// The file of the mount `on` is in that gave `handle`. A directory is
    /// found with its name, under whose directory the filesystem says it is.
    /// Any other file, which may have several, has one only if the handle or
    /// the filesystem names a directory that has it.
    pub fn by_handle(&self, on: &Path, handle: &Handle) -> Result<Path> {
        let root = on.mount.root_path();
        let fs = on.filesystem();
        if handle.kind == INO32_GENERATION_PARENT {
            let [file, dir] = [0, 8].map(|at| {
                let bytes = handle.bytes.get(at..at + 8)?.to_vec();
                Some(Handle {
                    kind: INO32_GENERATION,
                    bytes,
                })
            });
            let file = fs.by_handle(&file.ok_or(Errno::ESTALE)?)?;
            let dir = fs.by_handle(&dir.ok_or(Errno::ESTALE)?)?;
            return named(&locate(&root, dir)?, &file);
        }
        let found = fs.by_handle(handle)?;
        if found.metadata().is_dir() {
            return locate(&root, found);
        }
        let named = found
            .above()
            .and_then(|dir| named(&locate(&root, dir)?, &found));
        Ok(named.unwrap_or_else(|_| root.unnamed(b"", found)))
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
        past_stale(|| self.open_program_once(caller, dirfd, path, flags))
    }

    fn open_program_once(
        &self,
        caller: &Caller,
        dirfd: i32,
        path: &[u8],
        flags: AtFlags,
    ) -> Result<Arc<OpenFile>> {
        let target = self.visit(caller, dirfd, path, flags)?;
        if target.file_type() == FileType::Symlink {
            return Err(Errno::ELOOP);
        }
        if target.file_type() != FileType::Regular
            || target.mount_flags().contains(MountFlags::NOEXEC)
        {
            return Err(Errno::EACCES);
        }
        target.access(caller.cred, Access::EXEC)?;
        target.inode().check_open(Access::EXEC)?;
        let rights = target.confine_opening(caller.cred, AccessMode::Read, true)?;
        let file = OpenFile::open_inode(target, AccessMode::Read, OpenFlags::O_RDONLY)?;
        let file = file.with_rights(rights);
        file.opened_to_run();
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
    fn open_create<'a>(
        &self,
        caller: &Caller<'a>,
        mut walk: Walk<'a>,
        start: Start<'a>,
        path: &[u8],
        flags: OpenFlags,
        mode: u32,
    ) -> Result<Found> {
        let mut parent = walk.parent(start, path)?;
        loop {
            let name = match &parent.last {
                Last::Name(name) => name,
                Last::Here if !parent.dir.is_dir() => return Ok(Found::there(parent.dir)),
                _ => return Err(Errno::EISDIR),
            };
            if parent.trailing_slash {
                return Err(Errno::EISDIR);
            }
            if flags.contains(OpenFlags::O_EXCL) {
                parent.dir.inode().will_name(name);
            }
            match walk.step(&parent.dir, name, Visit::Make) {
                Ok(_) if flags.contains(OpenFlags::O_EXCL) => return Err(Errno::EEXIST),
                Ok(existing) if existing.file_type() == FileType::Symlink => {
                    if flags.contains(OpenFlags::O_NOFOLLOW) {
                        return Err(Errno::ELOOP);
                    }
                    parent = walk.follow(&parent.dir, &existing, Role::Target)?;
                }
                Ok(existing) => {
                    shared_dirs::may_open_instead(caller.cred, &parent.dir, &existing)?;
                    return Ok(Found::there(existing));
                }
                Err(Errno::ENOENT) => {
                    if parent.dir.read_only() {
                        return Err(Errno::EROFS);
                    }
                    let perm = mode & 0o7777;
                    let kind = NodeKind::Regular;
                    match self.make(caller, &parent.dir, name, kind, perm, Some(flags)) {
                        Ok(created) => return Ok(created),
                        Err(Errno::EEXIST) if !flags.contains(OpenFlags::O_EXCL) => {}
                        Err(err) => return Err(err),
                    }
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Creates entry `name` in `dir` after the permission check, as
    /// [`new_node`] says. `perm` is what the caller asks for.
    fn create(
        &self,
        caller: &Caller,
        dir: &Path,
        name: &[u8],
        kind: NodeKind,
        perm: u32,
    ) -> Result<Path> {
        let made = self.make(caller, dir, name, kind, perm, None)?;
        Ok(made.path)
    }

    /// [`Vfs::create`], and with `open` to open it with those flags.
    fn make(
        &self,
        caller: &Caller,
        dir: &Path,
        name: &[u8],
        kind: NodeKind,
        perm: u32,
        open: Option<OpenFlags>,
    ) -> Result<Found> {
        let right = match kind {
            NodeKind::CharDevice(Dev { major: 0, minor: 0 }) => Fs::LANDLOCK_ACCESS_FS_MAKE_REG,
            _ => making(kind.file_type()),
        };
        dir.confine(caller.cred, right)?;
        may_create(caller.cred, dir)?;
        match kind {
            // A whiteout stands for no device.
            NodeKind::CharDevice(Dev { major: 0, minor: 0 }) => {}
            NodeKind::CharDevice(dev) | NodeKind::BlockDevice(dev) => {
                let file_type = match kind {
                    NodeKind::BlockDevice(_) => FileType::BlockDevice,
                    _ => FileType::CharDevice,
                };
                caller.cred.require(Capability::Mknod)?;
                self.special
                    .permit_device(file_type, dev, DeviceUse::Make)?;
            }
            _ => {}
        }
        let node = new_node(caller, dir, kind, perm)?;
        let changing = dir.start_change()?;
        // Nobody moves the file before it has its dentry.
        let entries = dir.dentry.keep_entries()?;
        takes_names(dir)?;
        let Created { inode, view } = match open {
            Some(flags) => dir.inode().create_open(name, node, flags)?,
            None => Created {
                inode: dir.inode().create(name, node)?,
                view: None,
            },
        };
        let dentry = dir.dentry.instantiate(name, inode);
        notify::tell(WatchMask::IN_CREATE, || {
            Happened::in_directory(&**dir.inode(), name)
                .of_directory(matches!(kind, NodeKind::Directory))
                .of(&**dentry.inode())
        });
        drop(entries);
        drop(changing);
        settle_names(&[dir])?;
        Ok(Found {
            path: Path {
                mount: dir.mount.clone(),
                dentry,
            },
            created: true,
            view,
        })
    }

    /// The parent and new name for a call that creates an entry: `EEXIST`
    /// when the name is taken (even by a dangling symlink), `ENOENT` for a
    /// trailing slash unless `directory`, `EROFS` where nothing is made.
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
        parent.dir.inode().will_name(&name);
        match self.walk(caller).step(&parent.dir, &name, Visit::Pass) {
            Ok(_) => return Err(Errno::EEXIST),
            Err(Errno::ENOENT) => {}
            Err(err) => return Err(err),
        }
        if parent.trailing_slash && !directory {
            return Err(Errno::ENOENT);
        }
        if parent.dir.read_only() {
            return Err(Errno::EROFS);
        }
        Ok((parent.dir, name))
    }

    /// Makes a file where there is none, and returns it.
    pub fn make_at(
        &self,
        caller: &Caller,
        dirfd: i32,
        path: &[u8],
        kind: NodeKind,
        mode: u32,
    ) -> Result<Path> {
        let perm = match kind {
            NodeKind::Directory => mode & 0o1777,
            NodeKind::Symlink { target: b"" } => return Err(Errno::ENOENT),
            NodeKind::Symlink { target } if target.len() >= PATH_MAX => {
                return Err(Errno::ENAMETOOLONG);
            }
            NodeKind::Symlink { .. } => 0o777,
            _ => mode & 0o7777,
        };
        let (dir, name) = self.new_entry(caller, dirfd, path, kind == NodeKind::Directory)?;
        self.create(caller, &dir, &name, kind, perm)
    }

    pub fn mkdirat(&self, caller: &Caller, dirfd: i32, path: &[u8], mode: u32) -> Result<()> {
        self.make_at(caller, dirfd, path, NodeKind::Directory, mode)?;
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
        self.make_at(caller, dirfd, path, kind, mode)?;
        Ok(())
    }

    pub fn symlinkat(&self, caller: &Caller, target: &[u8], dirfd: i32, path: &[u8]) -> Result<()> {
        self.make_at(caller, dirfd, path, NodeKind::Symlink { target }, 0o777)?;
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
        // A descriptor may name a file its holder could not reach, unless the
        // holder opened it or may read everything where that was.
        if old_path.is_empty() && flags.contains(AtFlags::AT_EMPTY_PATH) {
            let file = caller.files.get(old_dirfd).ok();
            let opener = file.as_ref().and_then(|file| file.opener.as_ref());
            let own = opener.is_some_and(|opener| Arc::ptr_eq(opener, caller.cred));
            let opened_in = opener.map_or(&UserNs::INITIAL, |opener| &opener.user_ns);
            let reads_all = Capability::DacReadSearch;
            if !own && caller.cred.require_in(opened_in, reads_all).is_err() {
                return Err(Errno::ENOENT);
            }
        }
        let old = self.lookup(
            caller,
            old_dirfd,
            old_path,
            follow | (flags & AtFlags::AT_EMPTY_PATH),
        )?;
        self.link_at(caller, &old, new_dirfd, new_path)
    }

    /// Gives the file at `old` another name.
    pub fn link_at(
        &self,
        caller: &Caller,
        old: &Path,
        new_dirfd: i32,
        new_path: &[u8],
    ) -> Result<()> {
        let (dir, name) = self.new_entry(caller, new_dirfd, new_path, false)?;
        if !Arc::ptr_eq(&old.mount, &dir.mount) {
            return Err(Errno::EXDEV);
        }
        shared_dirs::may_link(caller.cred, old)?;
        if old.has_flag(crate::flags::PROTECTED) {
            return Err(Errno::EPERM);
        }
        self.link(caller, old, &dir, &name)?;
        settle_names(&[&dir])
    }

    /// Gives `old` the name `name` in `dir`.
    fn link(&self, caller: &Caller, old: &Path, dir: &Path, name: &[u8]) -> Result<()> {
        let _changing = dir.start_change()?;
        // What fails here fails again below, in the order errors have.
        if !old.is_dir()
            && dir
                .access(caller.cred, Access::WRITE | Access::EXEC)
                .is_ok()
        {
            old.inode().ready_change(Change::Names)?;
        }
        let _held = Held::of_paths(dir, dir, false)?;
        // A link to a directory is none, and the root of a mount is one.
        if let Some(dentry) = old.dentry.parent() {
            let from = Path {
                mount: old.mount.clone(),
                dentry,
            };
            Move {
                file: old,
                from: &from,
                to: dir,
                replaced: None,
                rename: None,
            }
            .check(caller.cred)?;
        }
        may_create(caller.cred, dir)?;
        if old.is_dir() || old.metadata().lacks_owner() {
            return Err(Errno::EPERM);
        }
        takes_names(dir)?;
        dir.inode().link(name, old.inode())?;
        dir.dentry.instantiate(name, old.inode().clone());
        notify::tell(WatchMask::IN_ATTRIB, || Happened::to(&**old.inode()));
        notify::tell(WatchMask::IN_CREATE, || {
            Happened::in_directory(&**dir.inode(), name).of(&**old.inode())
        });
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
        let changing = parent.dir.start_change()?;
        let covered = in_turn(Wait::Killable, |in_order| {
            let held = Held::of_paths(&parent.dir, &parent.dir, in_order)?;
            let child = walk.step(&parent.dir, &name, Visit::Pass)?;
            let is_dir = child.is_dir();
            let wrong_type = match (remove_dir, is_dir) {
                (true, false) => Some(Errno::ENOTDIR),
                (false, true) => Some(Errno::EISDIR),
                (false, false) if parent.trailing_slash => return Err(Errno::ENOTDIR.into()),
                _ => None,
            };
            parent.dir.confine(caller.cred, removing(remove_dir))?;
            self.may_delete(caller.cred, &parent.dir, &child)?;
            if let Some(err) = wrong_type {
                return Err(err.into());
            }
            if !Arc::ptr_eq(&child.mount, &parent.dir.mount) || self.is_mountpoint(&child) {
                return Err(Errno::EBUSY.into());
            }
            {
                let gone = child.inode();
                let _closed = match remove_dir {
                    true => held.close(gone, Errno::ENOTEMPTY)?,
                    false => None,
                };
                let _moving = parent.dir.dentry.move_entries();
                let _leaving = parent.dir.dentry.leaving(&child.dentry);
                if remove_dir {
                    parent.dir.inode().rmdir(&name)?;
                } else {
                    let has_less = parent.dir.inode().take_name(&name)?;
                    if has_less {
                        notify::tell(WatchMask::IN_ATTRIB, || Happened::to(&**gone));
                    }
                }
                parent.dir.dentry.detach(&child.dentry);
            }
            let covered = child.dentry.may_be_mountpoint().then(|| child.clone());
            let handle = notify::handle_of_leaving(&**child.inode());
            // The watches on a file nobody has open end before the
            // directory's hear that its name is gone.
            drop(child);
            notify::tell(WatchMask::IN_DELETE, || {
                Happened::in_directory(&**parent.dir.inode(), &name[..])
                    .of_directory(remove_dir)
                    .of_gone(handle)
            });
            Ok(covered)
        })?;
        // The last mount of another filesystem may take long to go, and a
        // freeze of this one does not wait for it.
        drop(changing);
        if let Some(covered) = covered {
            self.mounts.unmount_from(&covered);
        }
        settle_names(&[&parent.dir])
    }

    /// Write and search permission on `dir`, and the sticky-bit rule.
    /// `EOVERFLOW` for a file whose owner has no name in the mount.
    fn may_delete(&self, cred: &Cred, dir: &Path, child: &Path) -> Result<()> {
        let (dir_meta, meta) = (dir.metadata(), child.metadata());
        if meta.lacks_owner() {
            return Err(Errno::EOVERFLOW);
        }
        dir.access_with(&dir_meta, cred, Access::WRITE | Access::EXEC)?;
        Path::may_take_name((&**dir.inode(), &dir_meta), (&**child.inode(), &meta), cred)
    }

    /// `renameat2` with `RENAME_NOREPLACE`, `RENAME_EXCHANGE` and
    /// `RENAME_WHITEOUT`.
    pub fn renameat2(
        &self,
        caller: &Caller,
        old_dirfd: i32,
        old_path: &[u8],
        new_dirfd: i32,
        new_path: &[u8],
        flags: u32,
    ) -> Result<()> {
        let known = [
            0,
            RENAME_NOREPLACE,
            RENAME_EXCHANGE,
            RENAME_WHITEOUT,
            RENAME_WHITEOUT_NOREPLACE,
        ];
        if !known.contains(&flags) {
            return Err(Errno::EINVAL);
        }
        let old = self.parent(caller, old_dirfd, old_path)?;
        let mode = match flags {
            0 => RenameMode::Replace,
            RENAME_NOREPLACE => RenameMode::NoReplace,
            RENAME_EXCHANGE => RenameMode::Exchange,
            _ => {
                let (uid, gid) = old.dir.stored(caller.cred.fsuid, caller.cred.fsgid)?;
                RenameMode::Whiteout {
                    replace: flags == RENAME_WHITEOUT,
                    uid,
                    gid,
                }
            }
        };
        let new = self.parent(caller, new_dirfd, new_path)?;
        if !Arc::ptr_eq(&old.dir.mount, &new.dir.mount) {
            return Err(Errno::EXDEV);
        }
        let Last::Name(old_name) = &old.last else {
            return Err(Errno::EBUSY);
        };
        let Last::Name(new_name) = &new.last else {
            return Err(if mode.spares_target() {
                Errno::EEXIST
            } else {
                Errno::EBUSY
            });
        };
        if old.dir.read_only() {
            return Err(Errno::EROFS);
        }
        new.dir.inode().will_name(new_name);
        let walk = self.walk(caller);
        let changing = old.dir.start_change()?;
        // What fails here fails again below, in the order errors have.
        let ready = |from: &Parent, name, to: &Parent, new_name| {
            let moved = walk.glance(&from.dir, name)?;
            let there = walk.glance(&to.dir, new_name);
            if there.is_ok_and(|there| stays(&moved, &there, mode)) {
                return Ok(());
            }
            self.may_delete(caller.cred, &from.dir, &moved)?;
            moved.inode().ready_change(Change::Names)
        };
        let _ = ready(&old, old_name, &new, new_name);
        if mode == RenameMode::Exchange {
            let _ = ready(&new, new_name, &old, old_name);
        }
        let replaced = in_turn(Wait::Killable, |in_order| {
            let held = Held::of_paths(&old.dir, &new.dir, in_order)?;
            let source = walk.step(&old.dir, old_name, Visit::Pass)?;
            let target = match walk.step(&new.dir, new_name, Visit::Pass) {
                Ok(target) => Some(target),
                Err(Errno::ENOENT) => None,
                Err(err) => return Err(err.into()),
            };
            match (&target, mode) {
                (Some(_), mode) if mode.spares_target() => return Err(Errno::EEXIST.into()),
                (None, RenameMode::Exchange) => return Err(Errno::ENOENT.into()),
                _ => {}
            }
            let source_dir = source.is_dir();
            let target_dir = target.as_ref().is_some_and(Path::is_dir);
            let wants_dir = |trailing_slash: bool, is_dir: bool| !trailing_slash || is_dir;
            if !wants_dir(old.trailing_slash, source_dir)
                || mode == RenameMode::Exchange && !wants_dir(new.trailing_slash, target_dir)
                || mode != RenameMode::Exchange && new.trailing_slash && !source_dir
            {
                return Err(Errno::ENOTDIR.into());
            }
            // Moving a directory under itself would cut it loose from the tree.
            if source_dir && new.dir.dentry.is_within(&source.dentry) {
                return Err(Errno::EINVAL.into());
            }
            if let Some(target) = &target {
                if old.dir.dentry.is_within(&target.dentry) {
                    return Err(match mode {
                        RenameMode::Exchange => Errno::EINVAL.into(),
                        _ => Errno::ENOTEMPTY.into(),
                    });
                }
            }
            Move {
                file: &source,
                from: &old.dir,
                to: &new.dir,
                replaced: target.as_ref(),
                rename: Some(mode),
            }
            .check(caller.cred)?;
            if let Some(target) = &target {
                if same_inode(target.inode(), source.inode()) {
                    return Ok(None);
                }
            }
            self.may_delete(caller.cred, &old.dir, &source)?;
            match &target {
                Some(target) => {
                    self.may_delete(caller.cred, &new.dir, target)?;
                    if mode != RenameMode::Exchange && source_dir != target_dir {
                        return Err(match source_dir {
                            true => Errno::ENOTDIR.into(),
                            false => Errno::EISDIR.into(),
                        });
                    }
                }
                None => {
                    may_create(caller.cred, &new.dir)?;
                    takes_names(&new.dir)?;
                }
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
                return Err(Errno::EBUSY.into());
            }
            let exchanged = target.as_ref().filter(|_| mode == RenameMode::Exchange);
            let replaced = target.as_ref().filter(|_| mode != RenameMode::Exchange);
            {
                let there = target.as_ref().map(Path::inode);
                let _closed = held.close_moved(source.inode(), there, mode, moves_dir_across)?;
                let _moving = old.dir.dentry.move_entries();
                let _there = moves_dir_across.then(|| new.dir.dentry.move_entries());
                let _leaving =
                    replaced.and_then(|replaced| new.dir.dentry.leaving(&replaced.dentry));
                let (from, to) = (old.dir.inode(), new.dir.inode());
                from.rename(old_name, to, new_name, mode)?;
                if let Some(replaced) = replaced {
                    new.dir.dentry.detach(&replaced.dentry);
                }
                let (here, there) = (&old.dir.dentry, &new.dir.dentry);
                let adopt = || {
                    there.adopt(&source.dentry, new_name);
                    if let Some(exchanged) = exchanged {
                        here.adopt(&exchanged.dentry, old_name);
                    }
                };
                let fs = &old.dir.mount.fs;
                let comes_back = exchanged.is_some() && target_dir;
                match (source_dir, comes_back) {
                    _ if !moves_dir_across => adopt(),
                    (true, true) => fs.move_directories(&[[here, there], [there, here]], adopt),
                    (true, false) => fs.move_directories(&[[here, there]], adopt),
                    (false, true) => fs.move_directories(&[[there, here]], adopt),
                    (false, false) => adopt(),
                }
            }
            let (from, to) = ((&old.dir, &old_name[..]), (&new.dir, &new_name[..]));
            tell_move(&source, from, to, replaced);
            if let Some(exchanged) = exchanged {
                tell_move(exchanged, to, from, None);
            }
            Ok(replaced.cloned())
        })?;
        // As in `unlinkat`.
        drop(changing);
        if let Some(replaced) = replaced {
            self.mounts.unmount_from(&replaced);
        }
        match Arc::ptr_eq(&old.dir.dentry, &new.dir.dentry) {
            true => settle_names(&[&old.dir]),
            false => settle_names(&[&old.dir, &new.dir]),
        }
    }
}

/// The description `file` that `caller` opened by a name.
fn opened(mut file: OpenFile, caller: &Caller) -> Arc<OpenFile> {
    file.opener = Some(caller.cred.clone());
    Arc::new(file)
}

/// `ENOENT` for a directory that was removed, which takes no entries any
/// more.
fn takes_names(dir: &Path) -> Result<()> {
    match dir.is_unlinked() || dir.inode().is_removed() {
        true => Err(Errno::ENOENT),
        false => Ok(()),
    }
}

/// Whether `cred` may add a name to `dir`: `EOVERFLOW` for a user or group
/// without a name in the mount, whatever its rights to the directory.
fn may_create(cred: &Cred, dir: &Path) -> Result<()> {
    dir.stored(cred.fsuid, cred.fsgid)?;
    dir.access(cred, Access::WRITE | Access::EXEC)
}

/// What `caller` makes in `dir` with the permissions `perm`: its own, with
/// the group inherited from a set-group-ID directory, and without the
/// permissions that a default access control list of the directory or else
/// the umask takes.
fn new_node<'a>(
    caller: &Caller,
    dir: &Path,
    kind: NodeKind<'a>,
    mut perm: u32,
) -> Result<NewNode<'a>> {
    let dir_meta = dir.metadata();
    let (uid, own) = dir.stored(caller.cred.fsuid, caller.cred.fsgid)?;
    let (gid, stored_gid) = if dir_meta.perm & S_ISGID != 0 {
        if kind == NodeKind::Directory {
            perm |= S_ISGID;
        }
        (dir_meta.gid, dir.inode().metadata().gid)
    } else {
        (caller.cred.fsgid, own)
    };
    // In a set-group-ID directory a caller outside its group would make a
    // program that runs as it.
    if kind != NodeKind::Directory
        && perm & (S_ISGID | 0o010) == S_ISGID | 0o010
        && !caller.cred.in_group(gid)
        && !dir_meta.yields_to(caller.cred, Capability::Fsetid)
    {
        perm &= !S_ISGID;
    }
    let mut acls = Acls::default();
    if kind.file_type() != FileType::Symlink {
        let default = match dir.inode().hands_down_acls() {
            true => dir.inode().acl(AclKind::Default)?,
            false => None,
        };
        match default {
            Some(default) => (acls, perm) = default.inherited(kind, perm),
            None if dir.inode().heeds_umask() => perm &= !caller.fs.umask(),
            None => {}
        }
    }
    Ok(NewNode {
        kind,
        perm,
        uid,
        gid: stored_gid,
        acls,
    })
}

/// Whether a rename in this `mode` leaves `moved` where it is, as `there` has
/// the name it would get: it is spared, the same file, or of another kind.
fn stays(moved: &Path, there: &Path, mode: RenameMode) -> bool {
    mode.spares_target()
        || same_inode(moved.inode(), there.inode())
        || mode != RenameMode::Exchange && moved.is_dir() != there.is_dir()
}

/// Tells the [`notify`] watches that `moved` went from one entry of a
/// directory to another, where it took the place of `replaced`.
fn tell_move(moved: &Path, from: (&Path, &[u8]), to: (&Path, &[u8]), replaced: Option<&Path>) {
    notify::tell(notify::RENAME, || {
        Happened::in_directory(&**from.0.inode(), from.1)
            .of_directory(moved.is_dir())
            .of(&**moved.inode())
            .renamed_to(&**to.0.inode(), to.1)
    });
    let moves = WatchMask::IN_MOVED_FROM | WatchMask::IN_MOVED_TO;
    if notify::wanted(moves) {
        let cookie = notify::cookie();
        for ((dir, name), event) in [
            (from, WatchMask::IN_MOVED_FROM),
            (to, WatchMask::IN_MOVED_TO),
        ] {
            notify::tell(event, || {
                Happened::in_directory(&**dir.inode(), name)
                    .of_directory(moved.is_dir())
                    .of(&**moved.inode())
                    .with_cookie(cookie)
            });
        }
    }
    if let Some(replaced) = replaced {
        replaced.dentry.tell_itself(WatchMask::IN_ATTRIB);
    }
    moved.dentry.tell_itself(WatchMask::IN_MOVE_SELF);
}
