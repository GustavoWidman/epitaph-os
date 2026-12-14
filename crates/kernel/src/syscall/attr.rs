//! Names and metadata: links, renames, permissions, owners, times, sizes,
//! and what a filesystem reports about itself.

use alloc::sync::Arc;

use abi::{AtFlags, Errno, Statfs, Timespec, AT_FDCWD};
use vfs::{Caller, Dev, OpenFile, Path, TimeSet};

use super::{read_path, with_caller, Result};
use crate::{
    fs::vfs,
    mm::PAGE_SIZE,
    process::{self, current},
    uaccess,
};

const UTIME_NOW: i64 = (1 << 30) - 1;
const UTIME_OMIT: i64 = (1 << 30) - 2;

fn file(fd: i32) -> Result<Arc<OpenFile>> {
    current().thread().files().get(fd)
}

/// The location `path` names from `dirfd`, or `dirfd` itself for an empty
/// path under `AT_EMPTY_PATH`.
fn lookup(caller: &Caller, dirfd: i32, path: &[u8], flags: AtFlags) -> Result<Path> {
    vfs().lookup(caller, dirfd, path, flags)
}

pub fn renameat2(old_dirfd: i32, old: u64, new_dirfd: i32, new: u64, flags: u32) -> Result {
    let (old, new) = (read_path(old)?, read_path(new)?);
    with_caller(|caller| vfs().renameat2(caller, old_dirfd, &old, new_dirfd, &new, flags))?;
    Ok(0)
}

pub fn linkat(old_dirfd: i32, old: u64, new_dirfd: i32, new: u64, flags: u32) -> Result {
    let (old, new) = (read_path(old)?, read_path(new)?);
    with_caller(|caller| vfs().linkat(caller, old_dirfd, &old, new_dirfd, &new, AtFlags(flags)))?;
    Ok(0)
}

pub fn symlinkat(target: u64, dirfd: i32, path: u64) -> Result {
    let (target, path) = (read_path(target)?, read_path(path)?);
    with_caller(|caller| vfs().symlinkat(caller, &target, dirfd, &path))?;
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
        if location.file_type() == vfs::FileType::Symlink {
            return Err(Errno::EOPNOTSUPP);
        }
        location.chmod(caller.cred, mode)
    })?;
    Ok(0)
}

pub fn fchmod(fd: i32, mode: u32) -> Result {
    let file = file(fd)?;
    let location = file.path().ok_or(Errno::EBADF)?;
    with_caller(|caller| location.chmod(caller.cred, mode))?;
    Ok(0)
}

/// An id of `-1` leaves it unchanged.
fn owner_id(id: u32) -> Option<u32> {
    (id != u32::MAX).then_some(id)
}

pub fn fchownat(dirfd: i32, path: u64, uid: u32, gid: u32, flags: u32) -> Result {
    let flags = AtFlags(flags);
    let allowed = AtFlags::AT_SYMLINK_NOFOLLOW | AtFlags::AT_EMPTY_PATH;
    if flags.0 & !allowed.0 != 0 {
        return Err(Errno::EINVAL);
    }
    let path = read_path(path)?;
    with_caller(|caller| {
        lookup(caller, dirfd, &path, flags)?.chown(caller.cred, owner_id(uid), owner_id(gid))
    })?;
    Ok(0)
}

pub fn fchown(fd: i32, uid: u32, gid: u32) -> Result {
    let file = file(fd)?;
    let location = file.path().ok_or(Errno::EBADF)?;
    with_caller(|caller| location.chown(caller.cred, owner_id(uid), owner_id(gid)))?;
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
    let location = if path == 0 {
        file(dirfd)?.path().cloned().ok_or(Errno::EBADF)?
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

pub fn truncate(path: u64, size: i64) -> Result {
    let path = read_path(path)?;
    let location = with_caller(|caller| {
        let location = lookup(caller, AT_FDCWD, &path, AtFlags::empty())?;
        location.truncate(caller.cred, size)?;
        Ok(location)
    })?;
    unmap_truncated(&location);
    Ok(0)
}

pub fn ftruncate(fd: i32, size: i64) -> Result {
    let file = file(fd)?;
    file.truncate(size)?;
    if let Some(location) = file.path() {
        unmap_truncated(location);
    }
    Ok(0)
}

/// Takes the pages a truncate cut from the file at `location` out of every
/// address space that maps them, so a later touch raises `SIGBUS`.
pub(super) fn unmap_truncated(location: &Path) {
    let pages = location.metadata().size.div_ceil(PAGE_SIZE as u64);
    process::for_each_mm(|mm| mm.with(|space| space.file_truncated(location.inode(), pages)));
}

/// `fsync`, `fdatasync` and `syncfs`: every file lives in memory, so there
/// is nothing to write back once the descriptor is valid.
pub fn fsync(fd: i32) -> Result {
    file(fd)?;
    Ok(0)
}

const TMPFS_MAGIC: i64 = 0x0102_1994;
const PROC_SUPER_MAGIC: i64 = 0x9fa0;

/// What `statfs` reports for the filesystem holding `location`: tmpfs
/// counts free memory as its free blocks.
fn statfs_of(location: &Path) -> Statfs {
    let memory = crate::mm::stats();
    let page = PAGE_SIZE as u64;
    let magic = match location.filesystem_name() {
        "proc" => PROC_SUPER_MAGIC,
        _ => TMPFS_MAGIC,
    };
    let dev = location.stat().dev;
    Statfs {
        f_type: magic,
        f_bsize: page as i64,
        f_blocks: memory.total_bytes / page,
        f_bfree: memory.free_bytes / page,
        f_bavail: memory.free_bytes / page,
        f_files: memory.total_bytes / page,
        f_ffree: memory.free_bytes / page,
        f_fsid: [dev as i32, (dev >> 32) as i32],
        f_namelen: vfs::NAME_MAX as i64,
        f_frsize: page as i64,
        f_flags: 0x20, // ST_VALID
        f_spare: [0; 4],
    }
}

pub fn statfs(path: u64, buf: u64) -> Result {
    let path = read_path(path)?;
    let location = with_caller(|caller| lookup(caller, AT_FDCWD, &path, AtFlags::empty()))?;
    uaccess::write(buf, &statfs_of(&location))?;
    Ok(0)
}

pub fn fstatfs(fd: i32, buf: u64) -> Result {
    let file = file(fd)?;
    let location = file.path().ok_or(Errno::ENOSYS)?;
    uaccess::write(buf, &statfs_of(location))?;
    Ok(0)
}

/// `fadvise64`: advice about a file's access pattern, which changes nothing
/// for files that live in memory. A pipe fails as on Linux.
pub fn fadvise64(fd: i32, advice: u32) -> Result {
    let file = file(fd)?;
    if file.path().is_none() {
        return Err(Errno::ESPIPE);
    }
    if advice > 5 {
        return Err(Errno::EINVAL);
    }
    Ok(0)
}

const MS_RDONLY: u64 = 1;
const MS_NOSUID: u64 = 2;
const MS_NODEV: u64 = 4;
const MS_NOEXEC: u64 = 8;
const MS_REMOUNT: u64 = 32;
const MS_NOATIME: u64 = 1024;
const MS_NODIRATIME: u64 = 2048;
const MS_BIND: u64 = 4096;
const MS_SILENT: u64 = 32768;
const MS_RELATIME: u64 = 1 << 21;
const MS_STRICTATIME: u64 = 1 << 24;
const MS_MGC_VAL: u64 = 0xc0ed_0000;
/// The flags that only qualify a mount, which every mount here takes and
/// ignores: everything is read-write, and access times follow `relatime`.
const QUALIFIERS: u64 = MS_RDONLY
    | MS_NOSUID
    | MS_NODEV
    | MS_NOEXEC
    | MS_NOATIME
    | MS_NODIRATIME
    | MS_SILENT
    | MS_RELATIME
    | MS_STRICTATIME;

/// `mount` of a new tmpfs or procfs, or of the devtmpfs, on a directory.
/// A remount changes nothing; bind mounts and other filesystems fail.
pub fn mount(_source: u64, target: u64, fstype: u64, flags: u64, _data: u64) -> Result {
    let flags = if flags & 0xffff_0000 == MS_MGC_VAL {
        flags & 0xffff
    } else {
        flags
    };
    if !current().process().cred().is_root() {
        return Err(Errno::EPERM);
    }
    let target = read_path(target)?;
    let at = with_caller(|caller| lookup(caller, AT_FDCWD, &target, AtFlags::empty()))?;
    if flags & MS_REMOUNT != 0 {
        return Ok(0);
    }
    if flags & MS_BIND != 0 || flags & !QUALIFIERS != 0 {
        return Err(Errno::EINVAL);
    }
    let fstype = read_path(fstype)?;
    let filesystem = crate::fs::filesystem(&fstype)?;
    vfs().mount(&at, filesystem)?;
    Ok(0)
}

/// Which file an extended attribute call names: a path, followed or not,
/// or a descriptor.
pub enum XattrTarget {
    Path { path: u64, follow: bool },
    Fd(i32),
}

impl XattrTarget {
    /// Finds the file, for the errors a missing one gives.
    fn resolve(&self) -> Result<()> {
        match *self {
            XattrTarget::Path { path, follow } => {
                let path = read_path(path)?;
                let flags = if follow {
                    AtFlags::empty()
                } else {
                    AtFlags::AT_SYMLINK_NOFOLLOW
                };
                with_caller(|caller| lookup(caller, AT_FDCWD, &path, flags))?;
            }
            XattrTarget::Fd(fd) => {
                file(fd)?;
            }
        }
        Ok(())
    }
}

/// No file holds extended attributes: every one is missing, as on a tmpfs
/// that has none set.
pub fn getxattr(target: XattrTarget) -> Result {
    target.resolve()?;
    Err(Errno::ENODATA)
}

/// The list of a file's extended attributes, which is empty.
pub fn listxattr(target: XattrTarget) -> Result {
    target.resolve()?;
    Ok(0)
}

/// Setting an extended attribute is not supported.
pub fn setxattr(target: XattrTarget) -> Result {
    target.resolve()?;
    Err(Errno::EOPNOTSUPP)
}

pub fn removexattr(target: XattrTarget) -> Result {
    target.resolve()?;
    Err(Errno::ENODATA)
}
