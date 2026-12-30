//! Names and metadata: links, renames, permissions, owners, times, sizes,
//! and what a filesystem reports about itself.

use alloc::{sync::Arc, vec, vec::Vec};

use abi::{
    AtFlags, Cachestat, CachestatRange, Errno, FallocFlags, Pod, Statfs, Timespec, Timeval,
    WatchMask, XattrArgs, AT_FDCWD,
};
use cred::{Capability, FileCaps, IdKind, FILE_CAPS_XATTR};
use vfs::{
    Access, AclKind, Cached, Caller, Dev, FileOps, FileType, FsStats, Inode, OpenFile, Path,
    TimeSet, S_ISVTX,
};

use super::{by_name, read_path, with_caller, Result};
use crate::{
    fs::{nameless, vfs},
    mm::PAGE_SIZE,
    pidfd::PidFd,
    process::{self, file, file_to_use, pass_gate},
    uaccess,
};

const UTIME_NOW: i64 = (1 << 30) - 1;
const UTIME_OMIT: i64 = (1 << 30) - 2;

/// The location of the file open as `fd`, that of a pipe or a socket without
/// a name too. `EOPNOTSUPP` for another file without one, whose attributes
/// are nobody's to change.
fn location(fd: i32) -> Result<Path> {
    pass_gate(&[fd]);
    let file = super::fs::opened(fd)?;
    let named = file.path().cloned();
    let location = named.or_else(|| nameless::location(&file));
    location.ok_or(Errno::EOPNOTSUPP)
}

/// The location `path` names from `dirfd`, or `dirfd` itself for an empty
/// path under `AT_EMPTY_PATH`.
fn lookup(caller: &Caller, dirfd: i32, path: &[u8], flags: AtFlags) -> Result<Path> {
    if path.is_empty() && flags.contains(AtFlags::AT_EMPTY_PATH) {
        let open = file(dirfd).ok();
        if let Some(location) = open.and_then(|file| nameless::location(&file)) {
            return Ok(location);
        }
    }
    vfs().lookup(caller, dirfd, path, flags)
}

/// The flags of `struct file_attr` and `struct fsxattr` that filesystems here
/// have, each beside its number there.
const XFLAGS: [(u32, u64); 6] = [
    (vfs::flags::IMMUTABLE, 0x8),
    (vfs::flags::APPEND, 0x10),
    (vfs::flags::SYNC, 0x20),
    (vfs::flags::NOATIME, 0x40),
    (vfs::flags::NODUMP, 0x80),
    (vfs::flags::DAX, 0x8000),
];
/// All numbers that these structures give a meaning.
const KNOWN_XFLAGS: u64 = 0x800f_ffff;
/// Those of them that a change ignores.
const READ_ONLY_XFLAGS: u64 = 0x8000_0002;
/// The bytes of `struct file_attr` as it was first.
const FILE_ATTR_BYTES: u64 = 24;

/// The size of `struct fsxattr` in words.
const FSXATTR_WORDS: usize = 7;

/// `flags` as the structures number them.
fn to_xflags(flags: u32) -> u64 {
    let has = XFLAGS.iter().filter(|&&(flag, _)| flags & flag != 0);
    has.map(|&(_, xflag)| xflag).sum()
}

/// Gives `path` the flags `xflags`, and leaves alone those that the structures
/// have no number for.
fn set_xflags(path: &Path, xflags: u64, extents: [u32; 2], project: u32) -> Result<()> {
    let old = path.inode().file_flags().ok_or(Errno::EOPNOTSUPP)?;
    // Nothing here has sizes of extents, for writes in place or copies, or
    // projects.
    let served = to_xflags(u32::MAX);
    if xflags & !served & !READ_ONLY_XFLAGS != 0 || extents != [0; 2] || project != 0 {
        return Err(Errno::EOPNOTSUPP);
    }
    let known = XFLAGS.iter().fold(0, |flags, &(flag, _)| flags | flag);
    let asked = XFLAGS.iter().filter(|&&(_, xflag)| xflags & xflag != 0);
    let flags = asked.fold(old & !known, |flags, &(flag, _)| flags | flag);
    let holds_data = matches!(path.file_type(), FileType::Regular | FileType::Directory);
    if flags & vfs::flags::DAX != 0 && !holds_data {
        return Err(Errno::EINVAL);
    }
    path.set_file_flags(&process::cred(), flags)
}

/// `FS_IOC_FSGETXATTR`, or `FS_IOC_FSSETXATTR` with `set`, on an open file.
pub fn fsxattr(path: &Path, arg: u64, set: bool) -> Result {
    let flags = path.inode().file_flags().ok_or(Errno::ENOTTY)?;
    if set {
        let [xflags, extent, _, project, copied, ..] = uaccess::read::<[u32; FSXATTR_WORDS]>(arg)?;
        set_xflags(path, xflags.into(), [extent, copied], project)?;
    } else {
        let mut attr = [0; FSXATTR_WORDS];
        attr[0] = to_xflags(flags) as u32;
        uaccess::write(arg, &attr)?;
    }
    Ok(0)
}

/// `file_getattr`, or `file_setattr` with `set`.
pub fn file_attr(dirfd: i32, name: u64, buf: u64, size: u64, flags: u32, set: bool) -> Result {
    let flags = AtFlags(flags);
    let allowed = AtFlags::AT_EMPTY_PATH | AtFlags::AT_SYMLINK_NOFOLLOW;
    if flags.0 & !allowed.0 != 0 || size < FILE_ATTR_BYTES {
        return Err(Errno::EINVAL);
    }
    if size > PAGE_SIZE as u64 {
        return Err(Errno::E2BIG);
    }
    let input = if set {
        let attr = uaccess::read_sized::<[u64; 3]>(buf, size as usize)?;
        if attr[0] & !KNOWN_XFLAGS != 0 {
            return Err(Errno::EINVAL);
        }
        Some(attr)
    } else {
        None
    };
    let path = if flags.contains(AtFlags::AT_EMPTY_PATH) && name == 0 {
        Vec::new()
    } else {
        read_path(name)?.into()
    };
    let at = with_caller(|caller| lookup(caller, dirfd, &path, flags))?;
    if let Some([xflags, extent, project]) = input {
        // The upper half of `extent` is the number of extents, only to read.
        let extents = [extent as u32, (project >> 32) as u32];
        set_xflags(&at, xflags, extents, project as u32)?;
    } else {
        let flags = at.inode().file_flags().ok_or(Errno::EOPNOTSUPP)?;
        let mut attr = vec![0; size as usize];
        attr[..size_of::<u64>()].copy_from_slice(&to_xflags(flags).to_ne_bytes());
        uaccess::copy_to_user(buf, &attr)?;
    }
    Ok(0)
}

pub fn renameat2(old_dirfd: i32, old: u64, new_dirfd: i32, new: u64, flags: u32) -> Result {
    rename(
        (old_dirfd, &read_path(old)?),
        (new_dirfd, &read_path(new)?),
        flags,
    )
}

/// [`renameat2`] with the names out of user memory, as the next ones are of
/// the calls before them.
pub(crate) fn rename(old: (i32, &[u8]), new: (i32, &[u8]), flags: u32) -> Result {
    with_caller(|caller| vfs().renameat2(caller, old.0, old.1, new.0, new.1, flags))?;
    Ok(0)
}

pub fn linkat(old_dirfd: i32, old: u64, new_dirfd: i32, new: u64, flags: u32) -> Result {
    link(
        (old_dirfd, &read_path(old)?),
        (new_dirfd, &read_path(new)?),
        flags,
    )
}

pub(crate) fn link(old: (i32, &[u8]), new: (i32, &[u8]), flags: u32) -> Result {
    with_caller(|caller| vfs().linkat(caller, old.0, old.1, new.0, new.1, AtFlags(flags)))?;
    Ok(0)
}

pub fn symlinkat(target: u64, dirfd: i32, path: u64) -> Result {
    symlink(&read_path(target)?, dirfd, &read_path(path)?)
}

pub(crate) fn symlink(target: &[u8], dirfd: i32, path: &[u8]) -> Result {
    with_caller(|caller| vfs().symlinkat(caller, target, dirfd, path))?;
    Ok(0)
}

pub fn mknodat(dirfd: i32, path: u64, mode: u32, dev: u64) -> Result {
    let path = read_path(path)?;
    with_caller(|caller| vfs().mknodat(caller, dirfd, &path, mode, Dev::decode(dev)))?;
    Ok(0)
}

/// `fchmodat` passes no flags and `fchmodat2` may pass
/// `AT_SYMLINK_NOFOLLOW`, which Linux refuses for a link itself.
pub fn fchmodat(dirfd: i32, path: u64, mode: u32, flags: u32) -> Result {
    let flags = AtFlags(flags);
    let allowed = AtFlags::AT_SYMLINK_NOFOLLOW | AtFlags::AT_EMPTY_PATH;
    if flags.0 & !allowed.0 != 0 {
        return Err(Errno::EINVAL);
    }
    let path = read_path(path)?;
    with_caller(|caller| {
        let location = lookup(caller, dirfd, &path, flags)?;
        if location.file_type() == FileType::Symlink {
            return Err(Errno::EOPNOTSUPP);
        }
        location.chmod(caller.cred, mode)
    })?;
    Ok(0)
}

pub fn fchmod(fd: i32, mode: u32) -> Result {
    let location = location(fd)?;
    with_caller(|caller| location.chmod(caller.cred, mode))?;
    Ok(0)
}

/// `chown` of `location` to the user `uid` and the group `gid` of the
/// caller's user namespace. An id of `-1` leaves it unchanged, and `EINVAL`
/// is for one the namespace does not have.
fn chown(caller: &Caller, location: &Path, uid: u32, gid: u32) -> Result<()> {
    let names = &caller.cred.user_ns;
    let given = |kind, id| match id {
        u32::MAX => Ok(None),
        id => names.global(kind, id).ok_or(Errno::EINVAL).map(Some),
    };
    let (uid, gid) = (given(IdKind::User, uid)?, given(IdKind::Group, gid)?);
    location.chown(caller.cred, uid, gid)
}

pub fn fchownat(dirfd: i32, path: u64, uid: u32, gid: u32, flags: u32) -> Result {
    let flags = AtFlags(flags);
    let allowed = AtFlags::AT_SYMLINK_NOFOLLOW | AtFlags::AT_EMPTY_PATH;
    if flags.0 & !allowed.0 != 0 {
        return Err(Errno::EINVAL);
    }
    let path = read_path(path)?;
    with_caller(|caller| {
        let location = lookup(caller, dirfd, &path, flags)?;
        chown(caller, &location, uid, gid)
    })?;
    Ok(0)
}

pub fn fchown(fd: i32, uid: u32, gid: u32) -> Result {
    let location = location(fd)?;
    with_caller(|caller| chown(caller, &location, uid, gid))?;
    Ok(0)
}

/// `utimensat`, and `futimens` as a null `path`.
pub fn utimensat(dirfd: i32, path: u64, times: u64, flags: u32) -> Result {
    let flags = AtFlags(flags);
    let allowed = AtFlags::AT_SYMLINK_NOFOLLOW | AtFlags::AT_EMPTY_PATH;
    if flags.0 & !allowed.0 != 0 {
        return Err(Errno::EINVAL);
    }
    let (atime, mtime) = if times == 0 {
        (Some(TimeSet::Now), Some(TimeSet::Now))
    } else {
        let [atime, mtime]: [Timespec; 2] = uaccess::read(times)?;
        (time_set(atime)?, time_set(mtime)?)
    };
    if atime.is_none() && mtime.is_none() {
        return Ok(0);
    }
    set_times(dirfd, path, atime, mtime, flags)
}

/// `futimesat`, and `utimes` for `AT_FDCWD`: `utimensat` in microseconds.
pub fn futimesat(dirfd: i32, path: u64, times: u64) -> Result {
    if times == 0 {
        return utimensat(dirfd, path, 0, 0);
    }
    let times: [Timeval; 2] = uaccess::read(times)?;
    if times.iter().any(|t| !(0..1_000_000).contains(&t.tv_usec)) {
        return Err(Errno::EINVAL);
    }
    let [atime, mtime] = times.map(|time| {
        Some(TimeSet::At(Timespec {
            tv_sec: time.tv_sec,
            tv_nsec: time.tv_usec * 1000,
        }))
    });
    set_times(dirfd, path, atime, mtime, AtFlags(0))
}

/// `utime`: whole seconds.
pub fn utime(path: u64, times: u64) -> Result {
    if times == 0 {
        return utimensat(AT_FDCWD, path, 0, 0);
    }
    let times: [i64; 2] = uaccess::read(times)?;
    let [atime, mtime] = times.map(|tv_sec| Some(TimeSet::At(Timespec { tv_sec, tv_nsec: 0 })));
    set_times(AT_FDCWD, path, atime, mtime, AtFlags(0))
}

fn set_times(
    dirfd: i32,
    path: u64,
    atime: Option<TimeSet>,
    mtime: Option<TimeSet>,
    flags: AtFlags,
) -> Result {
    let location = if path == 0 && dirfd != AT_FDCWD {
        if flags.0 != 0 {
            return Err(Errno::EINVAL);
        }
        location(dirfd)?
    } else {
        let path = read_path(path)?;
        with_caller(|caller| lookup(caller, dirfd, &path, flags))?
    };
    with_caller(|caller| location.set_times(caller.cred, atime, mtime))?;
    Ok(0)
}

fn time_set(time: Timespec) -> Result<Option<TimeSet>> {
    match time.tv_nsec {
        UTIME_NOW => Ok(Some(TimeSet::Now)),
        UTIME_OMIT => Ok(None),
        0..=999_999_999 => Ok(Some(TimeSet::At(time))),
        _ => Err(Errno::EINVAL),
    }
}

/// `EFBIG` when growing a file to `size` takes it past `RLIMIT_FSIZE`.
fn check_new_size(location: &Path, size: u64) -> Result<()> {
    if process::limits_file_size()
        && location.file_type() == FileType::Regular
        && size > location.metadata().size
    {
        process::file_size_room(size - 1, 1)?;
    }
    Ok(())
}

pub fn truncate(path: u64, size: i64) -> Result {
    let path = read_path(path)?;
    let location = with_caller(|caller| {
        let location = lookup(caller, AT_FDCWD, &path, AtFlags::empty())?;
        check_new_size(&location, size.max(0) as u64)?;
        location.truncate(caller.cred, size)?;
        Ok(location)
    })?;
    unmap_truncated(&location, size as u64);
    Ok(0)
}

pub fn ftruncate(fd: i32, size: i64) -> Result {
    truncate_file(&*file_to_use(fd)?, size)
}

pub(crate) fn truncate_file(file: &OpenFile, size: i64) -> Result {
    if let Some(location) = file.path() {
        check_new_size(location, size.max(0) as u64)?;
    }
    super::rw::writing(file, || file.truncate(size))?;
    if let Some(location) = file.path() {
        unmap_truncated(location, size as u64);
    }
    Ok(0)
}

/// Takes the pages that a truncate to `size` cut from the file at `location`
/// out of every address space that maps them, so a later touch raises
/// `SIGBUS`, or finds what the file has there if somebody made it longer
/// since. A private copy of a page that the file has by now stays, as it may
/// be younger than the cut.
pub(super) fn unmap_truncated(location: &Path, size: u64) {
    let pages = |bytes: u64| bytes.div_ceil(PAGE_SIZE as u64);
    let (cut, end) = (pages(size), pages(location.metadata().size));
    let inode = vfs::holder_of(location.inode());
    process::for_each_mm(|mm| {
        mm.with(|space| {
            space.file_truncated(&inode, end);
            if cut < end {
                space.file_punched(&inode, cut..end);
            }
        })
    });
}

/// `fsync`, and `fdatasync` with `datasync`: makes the file's data, and
/// its metadata, durable. A file whose data lives in memory has nothing
/// to write.
pub fn fsync(fd: i32, datasync: bool) -> Result {
    sync_file(&*file_to_use(fd)?, datasync)
}

pub(crate) fn sync_file(file: &OpenFile, datasync: bool) -> Result {
    if file.is_path_only() {
        return Err(Errno::EBADF);
    }
    let location = file.path().ok_or(Errno::EINVAL)?;
    match location.file_type() {
        FileType::BlockDevice => file
            .ops_as::<crate::block::BlockFile>()
            .ok_or(Errno::ENXIO)?
            .sync()?,
        FileType::Regular | FileType::Directory => file.fsync(datasync)?,
        _ => return Err(Errno::EINVAL),
    }
    Ok(0)
}

/// `syncfs`: makes everything the filesystem of `fd` holds durable.
pub fn syncfs(fd: i32) -> Result {
    let file = file_to_use(fd)?;
    if file.is_path_only() {
        return Err(Errno::EBADF);
    }
    file.sync_filesystem()?;
    Ok(0)
}

const SYNC_FILE_RANGE_WAIT_BEFORE: u32 = 1;
const SYNC_FILE_RANGE_WRITE: u32 = 2;
const SYNC_FILE_RANGE_WAIT_AFTER: u32 = 4;

/// `sync_file_range`: a write that waits for the disk makes all of the
/// file's data durable. One that does not has the dirty pages of the range
/// written without a wait, and the waits are for pages on their way.
pub fn sync_file_range(fd: i32, offset: i64, len: i64, flags: u32) -> Result {
    sync_range(&*file_to_use(fd)?, offset, len, flags)
}

pub(crate) fn sync_range(file: &OpenFile, offset: i64, len: i64, flags: u32) -> Result {
    let all = SYNC_FILE_RANGE_WAIT_BEFORE | SYNC_FILE_RANGE_WRITE | SYNC_FILE_RANGE_WAIT_AFTER;
    if flags & !all != 0 || offset < 0 || len < 0 || offset.checked_add(len).is_none() {
        return Err(Errno::EINVAL);
    }
    if file.is_path_only() {
        return Err(Errno::EBADF);
    }
    let location = file.path().ok_or(Errno::ESPIPE)?;
    match location.file_type() {
        FileType::Regular | FileType::Directory | FileType::BlockDevice => {}
        _ => return Err(Errno::ESPIPE),
    }
    let wait = SYNC_FILE_RANGE_WRITE | SYNC_FILE_RANGE_WAIT_AFTER;
    if flags & wait == wait {
        return sync_file(file, true);
    }
    let first = offset as u64 / PAGE_SIZE as u64;
    let pages = match len {
        0 => first..u64::MAX,
        _ => first..((offset + len) as u64).div_ceil(PAGE_SIZE as u64),
    };
    if flags & SYNC_FILE_RANGE_WAIT_BEFORE != 0 {
        file.finish_writing(pages.clone())?;
    }
    if flags & SYNC_FILE_RANGE_WRITE != 0 {
        let inode = file.inode().ok_or(Errno::ESPIPE)?;
        inode.start_writing(pages.clone());
    }
    if flags & SYNC_FILE_RANGE_WAIT_AFTER != 0 {
        file.finish_writing(pages)?;
    }
    Ok(0)
}

/// `fallocate`: room for a range of a regular file, a hole punched in it,
/// or a range zeroed, as the file's filesystem supports.
pub fn fallocate(fd: i32, mode: u32, offset: i64, len: i64) -> Result {
    allocate(&*file_to_use(fd)?, mode, offset, len)
}

pub(crate) fn allocate(file: &OpenFile, mode: u32, offset: i64, len: i64) -> Result {
    let mode = FallocFlags(mode);
    if offset < 0 || len <= 0 {
        return Err(Errno::EINVAL);
    }
    if !file.access().is_some_and(|access| access.writable()) {
        return Err(Errno::EBADF);
    }
    let location = file.path().ok_or(Errno::ESPIPE)?;
    let inode = file.inode().ok_or(Errno::ESPIPE)?;
    match location.file_type() {
        FileType::Regular => {}
        FileType::Directory => return Err(Errno::EISDIR),
        FileType::Fifo | FileType::Socket => return Err(Errno::ESPIPE),
        _ => return Err(Errno::ENODEV),
    }
    if location.read_only() {
        return Err(Errno::EROFS);
    }
    if location.has_flag(vfs::flags::IMMUTABLE)
        || mode & !FallocFlags::FALLOC_FL_KEEP_SIZE != FallocFlags(0)
            && location.has_flag(vfs::flags::APPEND)
    {
        return Err(Errno::EPERM);
    }
    let shifts = mode
        .intersects(FallocFlags::FALLOC_FL_COLLAPSE_RANGE | FallocFlags::FALLOC_FL_INSERT_RANGE);
    if !shifts && !mode.contains(FallocFlags::FALLOC_FL_KEEP_SIZE) {
        check_new_size(location, offset.saturating_add(len) as u64)?;
    }
    super::rw::writing(file, || inode.fallocate(mode, offset as u64, len as u64))?;
    location.tell(WatchMask::IN_MODIFY);
    if mode.intersects(FallocFlags::FALLOC_FL_PUNCH_HOLE | FallocFlags::FALLOC_FL_ZERO_RANGE) {
        // Whole pages left the file. The rest of it was zeroed in place.
        let page = PAGE_SIZE as u64;
        let pages = (offset as u64).div_ceil(page)..(offset + len) as u64 / page;
        let inode = vfs::holder_of(inode);
        process::for_each_mm(|mm| mm.with(|space| space.file_punched(&inode, pages.clone())));
    }
    file.sync_allocated()?;
    Ok(0)
}

const ANON_INODE_FS_MAGIC: i64 = 0x0904_1934;
const PID_FS_MAGIC: i64 = 0x5049_4446;
const SYSFS_MAGIC: i64 = 0x6265_6572;
const PROC_SUPER_MAGIC: i64 = 0x9fa0;
const DEVPTS_SUPER_MAGIC: i64 = 0x1cd1;
const MQUEUE_MAGIC: i64 = 0x1980_0202;
const PIPEFS_MAGIC: i64 = 0x5049_5045;
const SOCKFS_MAGIC: i64 = 0x534f_434b;
const ST_RDONLY: i64 = 1;
const ST_VALID: i64 = 0x20;

/// What `statfs` reports for the filesystem holding `location`: its own
/// counts, or none for one the kernel makes up, such as procfs.
pub(super) fn statfs_of(location: &Path) -> Result<Statfs> {
    let read_only = if location.read_only() { ST_RDONLY } else { 0 };
    let flags = ST_VALID | read_only | i64::from(location.mount_flags().0);
    let stats = location.filesystem().stats_at(&**location.inode())?;
    let stats = stats.unwrap_or_else(|| {
        let dev = location.stat().dev;
        FsStats {
            magic: magic_of(location),
            block_size: PAGE_SIZE as u64,
            name_max: vfs::NAME_MAX as u64,
            fsid: [dev as i32, (dev >> 32) as i32],
            ..FsStats::default()
        }
    });
    Ok(Statfs {
        f_type: stats.magic,
        f_bsize: stats.transfer_size.unwrap_or(stats.block_size) as i64,
        f_blocks: stats.blocks,
        f_bfree: stats.free_blocks,
        f_bavail: stats.available_blocks,
        f_files: stats.files,
        f_ffree: stats.free_files,
        f_fsid: stats.fsid,
        f_namelen: stats.name_max as i64,
        f_frsize: stats.block_size as i64,
        f_flags: flags,
        f_spare: [0; 4],
    })
}

/// The number that tells the type of the filesystem `location` is in.
pub(crate) fn magic_of(location: &Path) -> i64 {
    match (location.filesystem().stats(), location.filesystem_name()) {
        (Some(stats), _) => stats.magic,
        (None, "proc") => PROC_SUPER_MAGIC,
        (None, "sysfs") => SYSFS_MAGIC,
        (None, "devpts") => DEVPTS_SUPER_MAGIC,
        (None, "mqueue") => MQUEUE_MAGIC,
        (None, "pipefs") => PIPEFS_MAGIC,
        (None, "sockfs") => SOCKFS_MAGIC,
        (None, _) => 0,
    }
}

pub fn statfs(path: u64, buf: u64) -> Result {
    let path = read_path(path)?;
    let stats = by_name(|caller| {
        let location = vfs().visit(caller, AT_FDCWD, &path, AtFlags::empty())?;
        statfs_of(&location)
    })?;
    uaccess::write(buf, &stats)?;
    Ok(0)
}

pub fn fstatfs(fd: i32, buf: u64) -> Result {
    let file = file_to_use(fd)?;
    let location = file.path().cloned().or_else(|| nameless::location(&file));
    let stats = match location {
        Some(path) => statfs_of(&path)?,
        None => Statfs {
            f_type: match file.ops_as::<PidFd>() {
                Some(_) => PID_FS_MAGIC,
                None => ANON_INODE_FS_MAGIC,
            },
            f_bsize: PAGE_SIZE as i64,
            f_frsize: PAGE_SIZE as i64,
            f_namelen: vfs::NAME_MAX as i64,
            f_flags: ST_VALID,
            ..Statfs::zeroed()
        },
    };
    uaccess::write(buf, &stats)?;
    Ok(0)
}

const POSIX_FADV_WILLNEED: u32 = 3;
const POSIX_FADV_DONTNEED: u32 = 4;
const POSIX_FADV_NOREUSE: u32 = 5;

/// `fadvise64`: advice about the use of a file's range, of which only that
/// it will be needed soon changes anything. A pipe fails as on Linux.
pub fn fadvise64(fd: i32, offset: i64, len: i64, advice: u32) -> Result {
    advise_file(&*file_to_use(fd)?, offset, len, advice)
}

pub(crate) fn advise_file(file: &OpenFile, offset: i64, len: i64, advice: u32) -> Result {
    let Some((location, inode)) = file.path().zip(file.inode()) else {
        return Err(Errno::ESPIPE);
    };
    if location.file_type() == FileType::Fifo {
        return Err(Errno::ESPIPE);
    }
    if len < 0 || advice > POSIX_FADV_NOREUSE {
        return Err(Errno::EINVAL);
    }
    if advice == POSIX_FADV_WILLNEED {
        // No length means to the end.
        let len = if len == 0 { i64::MAX } else { len };
        will_need(inode, offset.max(0) as u64, len as u64);
    }
    if advice == POSIX_FADV_DONTNEED && location.file_type() == FileType::Regular {
        // A page that is only partly in the range may still be needed, but
        // not past the end of the file.
        let page = PAGE_SIZE as u64;
        let start = offset.max(0) as u64;
        let end = match start.checked_add(len as u64) {
            Some(end) if len > 0 && end < location.metadata().size => end / page,
            _ => u64::MAX,
        };
        if start.div_ceil(page) < end {
            inode.wont_need(start.div_ceil(page)..end);
        }
    }
    Ok(0)
}

/// `cachestat`: how much of a range of a file is in memory, which only those
/// who could change the file may learn.
pub fn cachestat(fd: i32, range: u64, out: u64, flags: u32) -> Result {
    let file = file(fd)?;
    let range: CachestatRange = uaccess::read(range)?;
    let access = file.access().ok_or(Errno::EBADF)?;
    let anonymous = nameless::location(&file);
    let location = file.path().or(anonymous.as_ref());
    let cred = process::cred();
    let permitted = access.writable()
        || cred.owns(file.stat().uid)
        || location.is_some_and(|path| path.access(&cred, Access::WRITE).is_ok());
    if !permitted {
        return Err(Errno::EPERM);
    }
    if flags != 0 {
        return Err(Errno::EINVAL);
    }
    let page = PAGE_SIZE as u64;
    let end = match range.len {
        0 => u64::MAX,
        len => range.off.saturating_add(len).div_ceil(page),
    };
    let cached = match location {
        Some(path) if path.file_type() == FileType::Regular => {
            path.inode().cached(range.off / page..end)?
        }
        _ => Cached::default(),
    };
    let stat = Cachestat {
        nr_cache: cached.pages,
        nr_dirty: cached.dirty,
        nr_writeback: cached.writing,
        ..Cachestat::zeroed()
    };
    uaccess::write(out, &stat)?;
    Ok(0)
}

/// `readahead`: starts to read a range of a file into memory.
pub fn readahead(fd: i32, offset: i64, count: u64) -> Result {
    let file = file_to_use(fd)?;
    if !file.access().is_some_and(|access| access.readable()) {
        return Err(Errno::EBADF);
    }
    let location = file.path().ok_or(Errno::EINVAL)?;
    if !matches!(
        location.file_type(),
        FileType::Regular | FileType::BlockDevice
    ) {
        return Err(Errno::EINVAL);
    }
    let inode = file.inode().ok_or(Errno::EINVAL)?;
    will_need(inode, offset.max(0) as u64, count);
    Ok(0)
}

/// The most pages one call reads ahead of their use, as many as Linux
/// would have on their way at once for a fast disk.
const MAX_AHEAD: u64 = (2 << 20) / PAGE_SIZE as u64;

fn will_need(inode: &Arc<dyn Inode>, offset: u64, len: u64) {
    let metadata = inode.metadata();
    if metadata.file_type != FileType::Regular {
        return;
    }
    let page = PAGE_SIZE as u64;
    let file_pages = metadata.size.div_ceil(page);
    let start = offset / page;
    let end = offset.saturating_add(len).div_ceil(page).min(file_pages);
    if start < end {
        inode.will_need(start..end.min(start + MAX_AHEAD));
    }
}

/// Which file an extended attribute call names: a path, followed or not,
/// a descriptor, or what the calls with `at` in their names take.
pub enum XattrTarget {
    Path { path: u64, follow: bool },
    Fd(i32),
    At { dirfd: i32, path: u64, flags: u32 },
}

impl XattrTarget {
    /// The location it names; `None` for a descriptor without a path,
    /// which holds no attributes.
    fn resolve(&self) -> Result<Option<Path>> {
        match *self {
            XattrTarget::Path { path, follow } => {
                let path = read_path(path)?;
                let flags = if follow {
                    AtFlags::empty()
                } else {
                    AtFlags::AT_SYMLINK_NOFOLLOW
                };
                locate(&path, flags).map(Some)
            }
            XattrTarget::Fd(fd) => {
                pass_gate(&[fd]);
                Ok(xattr_location(&*super::fs::opened(fd)?))
            }
            XattrTarget::At { dirfd, path, flags } => {
                let flags = AtFlags(flags);
                if flags.intersects(!(AtFlags::AT_SYMLINK_NOFOLLOW | AtFlags::AT_EMPTY_PATH)) {
                    return Err(Errno::EINVAL);
                }
                let empty = flags.contains(AtFlags::AT_EMPTY_PATH);
                let path = match path {
                    0 if empty => Vec::new(),
                    _ => read_path(path)?.into(),
                };
                if empty && path.is_empty() && dirfd >= 0 {
                    return XattrTarget::Fd(dirfd).resolve();
                }
                with_caller(|caller| lookup(caller, dirfd, &path, flags)).map(Some)
            }
        }
    }
}

/// Socket descriptors name their sockfs inode even when bound to a path.
pub(crate) fn xattr_location(file: &OpenFile) -> Option<Path> {
    file.path()
        .cloned()
        .or_else(|| nameless::location(file).filter(|path| path.file_type() == FileType::Socket))
}

/// The value that `getxattrat` fills and `setxattrat` takes, and its flags.
fn xattr_args(args: u64, size: u64) -> Result<XattrArgs> {
    if size < size_of::<XattrArgs>() as u64 {
        return Err(Errno::EINVAL);
    }
    if size > PAGE_SIZE as u64 {
        return Err(Errno::E2BIG);
    }
    uaccess::read_sized(args, size as usize)
}

/// The location of `path` for the calling thread.
pub(crate) fn locate(path: &[u8], flags: AtFlags) -> Result<Path> {
    with_caller(|caller| lookup(caller, AT_FDCWD, path, flags))
}

/// `XATTR_NAME_MAX` and `XATTR_LIST_MAX`.
const XATTR_NAME_MAX: usize = 255;
const XATTR_SIZE_MAX: usize = 65536;

/// The name of an attribute call: `ERANGE` past 255 bytes.
pub(crate) fn xattr_name(name: u64) -> Result<Vec<u8>> {
    let name = match uaccess::read_c_string(name, XATTR_NAME_MAX + 1) {
        Err(Errno::ENAMETOOLONG) => return Err(Errno::ERANGE),
        other => other?,
    };
    if name.is_empty() || name.len() > XATTR_NAME_MAX {
        return Err(Errno::ERANGE);
    }
    Ok(name)
}

/// `EOPNOTSUPP` for an attribute `name` outside the namespaces that Linux
/// knows, unless the filesystem of `location` takes any.
fn check_namespace(location: Option<&Path>, name: &[u8]) -> Result<()> {
    let known = [&b"user."[..], b"trusted.", b"security.", b"system."];
    let is_known = known.iter().any(|prefix| name.starts_with(prefix));
    if is_known || location.is_some_and(|location| location.inode().takes_any_xattr()) {
        return Ok(());
    }
    Err(Errno::EOPNOTSUPP)
}

/// Hands back `bytes` the way the attribute calls do: their length for a
/// zero `size`, `ERANGE` if they do not fit, or copied to `buf`.
fn xattr_out(bytes: &[u8], buf: u64, size: u64) -> Result {
    if size == 0 {
        return Ok(bytes.len() as u64);
    }
    if (size as usize) < bytes.len() {
        return Err(Errno::ERANGE);
    }
    uaccess::copy_to_user(buf, bytes)?;
    Ok(bytes.len() as u64)
}

pub fn getxattr(target: XattrTarget, name: u64, value: u64, size: u64) -> Result {
    let location = target.resolve()?;
    let name = xattr_name(name)?;
    read_attribute(location.as_ref(), &name, value, size)
}

pub fn getxattrat(target: XattrTarget, name: u64, args: u64, size: u64) -> Result {
    let XattrArgs { value, size, flags } = xattr_args(args, size)?;
    if flags != 0 {
        return Err(Errno::EINVAL);
    }
    getxattr(target, name, value, size.into())
}

/// Copies attribute `name` of `location` to the `size` bytes at `value`.
pub(crate) fn read_attribute(
    location: Option<&Path>,
    name: &[u8],
    value: u64,
    size: u64,
) -> Result {
    if let Some(kind) = AclKind::of_xattr(name) {
        let location = location.ok_or(Errno::EOPNOTSUPP)?;
        let acl = with_caller(|caller| location.acl(caller.cred, kind))?;
        return xattr_out(&acl, value, size);
    }
    check_namespace(location, name)?;
    let location = location.ok_or(Errno::ENODATA)?;
    with_caller(|caller| may_use_xattr(caller, location, name, Access::READ))?;
    let mut value_bytes = location.inode().getxattr(name)?;
    if name == FILE_CAPS_XATTR {
        let shown = |root| location.shown_id(IdKind::User, root);
        value_bytes = FileCaps::for_member(value_bytes, &process::user_ns(), shown)?;
    }
    if value_bytes.len() > XATTR_SIZE_MAX {
        return Err(Errno::E2BIG);
    }
    xattr_out(&value_bytes, value, size)
}

/// The names of a file's extended attributes, each ended by a NUL. Those
/// under `trusted.` show only to a caller that may read them.
pub fn listxattr(target: XattrTarget, list: u64, size: u64) -> Result {
    let mut names = match target.resolve()? {
        Some(location) => location.inode().listxattr()?,
        None => Vec::new(),
    };
    if !process::capable(Capability::SysAdmin) {
        names = names
            .split_inclusive(|&byte| byte == 0)
            .filter(|name| !name.starts_with(b"trusted."))
            .flatten()
            .copied()
            .collect();
    }
    xattr_out(&names, list, size)
}

/// Whether the caller may read or change attribute `name` of `location`.
/// `user.` attributes on regular files, directories and sockets follow
/// their permission bits. Attributes under `trusted.` take
/// `CAP_SYS_ADMIN`, and without it are not there to read. The others are
/// anyone's to read, and [`may_change_xattr`] says who changes them.
fn may_use_xattr(caller: &Caller, location: &Path, name: &[u8], access: Access) -> Result<()> {
    let refused = match access {
        Access::READ => Errno::ENODATA,
        _ => Errno::EPERM,
    };
    if name.starts_with(b"trusted.") {
        let trusted = caller.cred.capable(Capability::SysAdmin);
        return if trusted { Ok(()) } else { Err(refused) };
    }
    if !name.starts_with(b"user.") {
        return Ok(());
    }
    let meta = location.metadata();
    // Permission to write a socket or a sticky directory alone does not
    // give permission to change its attributes.
    let owner_only = match meta.file_type {
        FileType::Regular => false,
        FileType::Directory => meta.perm & S_ISVTX != 0,
        FileType::Socket => true,
        _ => return Err(refused),
    };
    if owner_only && access == Access::WRITE && !meta.owned_by(caller.cred) {
        return Err(Errno::EPERM);
    }
    location.access(caller.cred, access)?;
    if meta.file_type == FileType::Socket && name == b"user." {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

/// Whether the caller may set attribute `name` of `location` to `value`, or
/// remove it.
fn may_change_xattr(location: &Path, name: &[u8], value: Option<&[u8]>) -> Result<()> {
    if location.read_only() {
        return Err(Errno::EROFS);
    }
    if location.has_flag(vfs::flags::PROTECTED) {
        return Err(Errno::EPERM);
    }
    with_caller(|caller| {
        may_use_xattr(caller, location, name, Access::WRITE)?;
        if name == FILE_CAPS_XATTR {
            if value.is_some_and(|value| !FileCaps::is_settable(value)) {
                return Err(Errno::EINVAL);
            }
            let over = location
                .metadata()
                .yields_to(caller.cred, Capability::Setfcap);
            return if over { Ok(()) } else { Err(Errno::EPERM) };
        }
        if name.starts_with(b"security.") {
            let owner = location.filesystem_owner();
            return caller.cred.require_in(owner, Capability::SysAdmin);
        }
        if name.starts_with(b"system.") {
            return Err(Errno::EOPNOTSUPP);
        }
        Ok(())
    })
}

/// `setxattr`: `flags` is `XATTR_CREATE`, `XATTR_REPLACE` or 0.
pub fn setxattr(target: XattrTarget, name: u64, value: u64, size: u64, flags: u32) -> Result {
    let location = target.resolve()?.ok_or(Errno::EOPNOTSUPP)?;
    let name = xattr_name(name)?;
    let value = xattr_value(value, size, flags)?;
    write_attribute(&location, &name, &value, flags)
}

pub fn setxattrat(target: XattrTarget, name: u64, args: u64, size: u64) -> Result {
    let XattrArgs { value, size, flags } = xattr_args(args, size)?;
    setxattr(target, name, value, size.into(), flags)
}

/// The value that `setxattr` is given, if `flags` are its own.
pub(crate) fn xattr_value(value: u64, size: u64, flags: u32) -> Result<Vec<u8>> {
    if flags & !(vfs::XATTR_CREATE | vfs::XATTR_REPLACE) != 0 {
        return Err(Errno::EINVAL);
    }
    if size as usize > XATTR_SIZE_MAX {
        return Err(Errno::E2BIG);
    }
    uaccess::read_vec(value, size as usize)
}

pub(crate) fn write_attribute(location: &Path, name: &[u8], value: &[u8], flags: u32) -> Result {
    if let Some(kind) = AclKind::of_xattr(name) {
        // It takes the place of one or not, whatever `flags` ask for.
        with_caller(|caller| location.set_acl(caller.cred, kind, value))?;
        return Ok(0);
    }
    check_namespace(Some(location), name)?;
    may_change_xattr(location, name, Some(value))?;
    let for_member;
    let value = match name == FILE_CAPS_XATTR {
        true => {
            let stored = |root| location.stored_id(IdKind::User, root);
            for_member = FileCaps::from_member(value, &process::user_ns(), stored)?;
            &for_member
        }
        false => value,
    };
    {
        let _changing = location.start_change()?;
        location.inode().setxattr(name, value, flags)?;
    }
    location.tell(WatchMask::IN_ATTRIB);
    location.settle()?;
    Ok(0)
}

pub fn removexattr(target: XattrTarget, name: u64) -> Result {
    let location = target.resolve()?.ok_or(Errno::EOPNOTSUPP)?;
    let name = xattr_name(name)?;
    if let Some(kind) = AclKind::of_xattr(&name) {
        with_caller(|caller| location.set_acl(caller.cred, kind, b""))?;
        return Ok(0);
    }
    check_namespace(Some(&location), &name)?;
    may_change_xattr(&location, &name, None)?;
    {
        let _changing = location.start_change()?;
        location.inode().removexattr(&name)?;
    }
    location.tell(WatchMask::IN_ATTRIB);
    location.settle()?;
    Ok(0)
}
