//! Names and metadata: links, renames, permissions, owners, times, sizes,
//! and what a filesystem reports about itself.

use alloc::{sync::Arc, vec::Vec};

use abi::{AtFlags, Errno, FallocFlags, Statfs, Timespec, WatchMask, AT_FDCWD};
use cred::{Capability, FileCaps, FILE_CAPS_XATTR};
use vfs::{Access, Caller, Dev, FileType, MountFlags, OpenFile, Path, TimeSet, S_ISVTX};

use super::{read_path, with_caller, Result};
use crate::{
    fs::vfs,
    mm::PAGE_SIZE,
    process::{self, current},
    procfs, uaccess,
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
        if location.file_type() == FileType::Symlink {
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
    unmap_truncated(&location);
    Ok(0)
}

pub fn ftruncate(fd: i32, size: i64) -> Result {
    let file = file(fd)?;
    if let Some(location) = file.path() {
        check_new_size(location, size.max(0) as u64)?;
    }
    super::fs::writing(&file, || file.truncate(size))?;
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

/// `fsync`, and `fdatasync` with `datasync`: makes the file's data, and
/// its metadata, durable. A file whose data lives in memory has nothing
/// to write.
pub fn fsync(fd: i32, datasync: bool) -> Result {
    if let Some(location) = file(fd)?.path() {
        location.inode().fsync(datasync)?;
    }
    Ok(0)
}

/// `syncfs`: makes everything the filesystem of `fd` holds durable.
pub fn syncfs(fd: i32) -> Result {
    if let Some(location) = file(fd)?.path() {
        location.filesystem().sync()?;
    }
    Ok(0)
}

const SYNC_FILE_RANGE_WAIT_BEFORE: u32 = 1;
const SYNC_FILE_RANGE_WRITE: u32 = 2;
const SYNC_FILE_RANGE_WAIT_AFTER: u32 = 4;

/// `sync_file_range`: a write that waits for the disk makes the file's
/// data durable, which is all of it here; the other requests change
/// nothing a caller can see.
pub fn sync_file_range(fd: i32, offset: i64, len: i64, flags: u32) -> Result {
    let all = SYNC_FILE_RANGE_WAIT_BEFORE | SYNC_FILE_RANGE_WRITE | SYNC_FILE_RANGE_WAIT_AFTER;
    if flags & !all != 0 || offset < 0 || len < 0 || offset.checked_add(len).is_none() {
        return Err(Errno::EINVAL);
    }
    let file = file(fd)?;
    let location = file.path().ok_or(Errno::ESPIPE)?;
    match location.file_type() {
        FileType::Regular | FileType::Directory | FileType::BlockDevice => {}
        _ => return Err(Errno::ESPIPE),
    }
    let wait = SYNC_FILE_RANGE_WRITE | SYNC_FILE_RANGE_WAIT_AFTER;
    if flags & wait == wait {
        location.inode().fsync(true)?;
    }
    Ok(0)
}

/// `fallocate`: room for a range of a regular file, a hole punched in it,
/// or a range zeroed, as the file's filesystem supports.
pub fn fallocate(fd: i32, mode: u32, offset: i64, len: i64) -> Result {
    let mode = FallocFlags(mode);
    if offset < 0 || len <= 0 {
        return Err(Errno::EINVAL);
    }
    let file = file(fd)?;
    if !file.access().is_some_and(|access| access.writable()) {
        return Err(Errno::EBADF);
    }
    let location = file.path().ok_or(Errno::ESPIPE)?;
    match location.file_type() {
        FileType::Regular => {}
        FileType::Directory => return Err(Errno::EISDIR),
        FileType::Fifo | FileType::Socket => return Err(Errno::ESPIPE),
        _ => return Err(Errno::ENODEV),
    }
    if location.read_only() {
        return Err(Errno::EROFS);
    }
    if !mode.contains(FallocFlags::FALLOC_FL_KEEP_SIZE) {
        check_new_size(location, offset.saturating_add(len) as u64)?;
    }
    super::fs::writing(&file, || {
        location.inode().fallocate(mode, offset as u64, len as u64)
    })?;
    location.tell(WatchMask::IN_MODIFY);
    if mode.intersects(FallocFlags::FALLOC_FL_PUNCH_HOLE | FallocFlags::FALLOC_FL_ZERO_RANGE) {
        // Whole pages left the file. The rest of it was zeroed in place.
        let page = PAGE_SIZE as u64;
        let pages = (offset as u64).div_ceil(page)..(offset + len) as u64 / page;
        process::for_each_mm(|mm| {
            mm.with(|space| space.file_punched(location.inode(), pages.clone()))
        });
    }
    Ok(0)
}

const MNT_FORCE: u32 = 1;
const MNT_DETACH: u32 = 2;
const MNT_EXPIRE: u32 = 4;
const UMOUNT_NOFOLLOW: u32 = 8;

/// `umount2`: takes the mount at `target` out of the tree; `EBUSY` while
/// it is in use, unless `MNT_DETACH` lets it go once it no longer is.
pub fn umount2(target: u64, flags: u32) -> Result {
    if flags & !(MNT_FORCE | MNT_DETACH | MNT_EXPIRE | UMOUNT_NOFOLLOW) != 0
        || flags & MNT_EXPIRE != 0 && flags & (MNT_FORCE | MNT_DETACH) != 0
    {
        return Err(Errno::EINVAL);
    }
    process::require(Capability::SysAdmin)?;
    if flags & MNT_EXPIRE != 0 {
        return Err(Errno::EAGAIN);
    }
    let target = read_path(target)?;
    let follow = match flags & UMOUNT_NOFOLLOW {
        0 => AtFlags::empty(),
        _ => AtFlags::AT_SYMLINK_NOFOLLOW,
    };
    let at = with_caller(|caller| lookup(caller, AT_FDCWD, &target, follow))?;
    vfs().unmount(at, flags & MNT_DETACH != 0)?;
    procfs::mounts_changed();
    Ok(0)
}

const TMPFS_MAGIC: i64 = 0x0102_1994;
const RAMFS_MAGIC: i64 = 0x8584_58f6;
const SYSFS_MAGIC: i64 = 0x6265_6572;
const PROC_SUPER_MAGIC: i64 = 0x9fa0;
const DEVPTS_SUPER_MAGIC: i64 = 0x1cd1;
const MQUEUE_MAGIC: i64 = 0x1980_0202;
const ST_RDONLY: i64 = 1;
const ST_VALID: i64 = 0x20;

/// What `statfs` reports for the filesystem holding `location`: its own
/// counts for a disk filesystem, and free memory as the free blocks of the
/// ones in memory.
fn statfs_of(location: &Path) -> Statfs {
    let dev = location.stat().dev;
    let read_only = if location.read_only() { ST_RDONLY } else { 0 };
    let flags = ST_VALID | read_only | i64::from(location.mount_flags().0);
    if let Some(stats) = location.filesystem().stats() {
        return Statfs {
            f_type: stats.magic,
            f_bsize: stats.block_size as i64,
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
        };
    }
    let memory = crate::mm::stats();
    let page = PAGE_SIZE as u64;
    let magic = match location.filesystem_name() {
        "proc" => PROC_SUPER_MAGIC,
        "ramfs" => RAMFS_MAGIC,
        "sysfs" => SYSFS_MAGIC,
        "devpts" => DEVPTS_SUPER_MAGIC,
        "mqueue" => MQUEUE_MAGIC,
        _ => TMPFS_MAGIC,
    };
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
        f_flags: flags,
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

const POSIX_FADV_WILLNEED: u32 = 3;
const POSIX_FADV_NOREUSE: u32 = 5;

/// `fadvise64`: advice about the use of a file's range, of which only that
/// it will be needed soon changes anything. A pipe fails as on Linux.
pub fn fadvise64(fd: i32, offset: i64, len: i64, advice: u32) -> Result {
    let file = file(fd)?;
    let Some(location) = file.path() else {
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
        will_need(location, offset.max(0) as u64, len as u64);
    }
    Ok(0)
}

/// `readahead`: starts to read a range of a file into memory.
pub fn readahead(fd: i32, offset: i64, count: u64) -> Result {
    let file = file(fd)?;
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
    will_need(location, offset.max(0) as u64, count);
    Ok(0)
}

/// The most pages one call reads ahead of their use, as many as Linux
/// would have on their way at once for a fast disk.
const MAX_AHEAD: u64 = (2 << 20) / PAGE_SIZE as u64;

fn will_need(location: &Path, offset: u64, len: u64) {
    if location.file_type() != FileType::Regular {
        return;
    }
    let page = PAGE_SIZE as u64;
    let file_pages = location.metadata().size.div_ceil(page);
    let start = offset / page;
    let end = offset.saturating_add(len).div_ceil(page).min(file_pages);
    if start < end {
        let inode = location.inode();
        inode.will_need(start..end.min(start + MAX_AHEAD));
    }
}

const MS_RDONLY: u64 = 1;
const MS_NOSUID: u64 = 2;
const MS_NODEV: u64 = 4;
const MS_NOEXEC: u64 = 8;
const MS_REMOUNT: u64 = 32;
const MS_NOATIME: u64 = 1024;
const MS_NODIRATIME: u64 = 2048;
const MS_BIND: u64 = 4096;
const MS_MOVE: u64 = 8192;
const MS_REC: u64 = 16384;
const MS_SILENT: u64 = 32768;
const MS_UNBINDABLE: u64 = 1 << 17;
const MS_PRIVATE: u64 = 1 << 18;
const MS_SLAVE: u64 = 1 << 19;
const MS_SHARED: u64 = 1 << 20;
const MS_RELATIME: u64 = 1 << 21;
const MS_STRICTATIME: u64 = 1 << 24;
const MS_MGC_VAL: u64 = 0xc0ed_0000;
/// The flags that only qualify a mount, which every mount here takes.
/// `MS_RDONLY`, `MS_NOSUID`, `MS_NODEV` and `MS_NOEXEC` hold for the mount,
/// and `MS_RDONLY` for a disk filesystem as a whole. Access times follow
/// `relatime` whatever the flags say.
const QUALIFIERS: u64 = MS_RDONLY
    | MS_NOSUID
    | MS_NODEV
    | MS_NOEXEC
    | MS_NOATIME
    | MS_NODIRATIME
    | MS_SILENT
    | MS_RELATIME
    | MS_STRICTATIME;

/// How mounts under a mount reach its copies in other mount namespaces and
/// its bind mounts.
const PROPAGATION: u64 = MS_UNBINDABLE | MS_PRIVATE | MS_SLAVE | MS_SHARED;

/// `mount` of a new tmpfs or procfs, of the devtmpfs, or of the ext4 on
/// the block device `source`, on a directory; `MS_BIND` of a file or
/// directory to another place; `MS_MOVE` of a mount to another directory;
/// and `MS_REMOUNT`, which changes the mount's flags and, without
/// `MS_BIND`, makes an ext4 read-only or read-write. The propagation types
/// change nothing: there is one mount namespace, and no mount under a bind
/// mount's source reaches the bind mount. Other filesystems fail.
pub fn mount(source: u64, target: u64, fstype: u64, flags: u64, data: u64) -> Result {
    let flags = if flags & 0xffff_0000 == MS_MGC_VAL {
        flags & 0xffff
    } else {
        flags
    };
    process::require(Capability::SysAdmin)?;
    let target = read_path(target)?;
    let options = match data {
        0 => Vec::new(),
        address => uaccess::read_c_string(address, PAGE_SIZE)?,
    };
    let at = with_caller(|caller| lookup(caller, AT_FDCWD, &target, AtFlags::empty()))?;
    if flags & MS_REMOUNT != 0 {
        if !at.is_mount_root() {
            return Err(Errno::EINVAL);
        }
        if flags & MS_BIND == 0 {
            at.filesystem().reconfigure(&options)?;
            at.filesystem().remount(flags & MS_RDONLY != 0)?;
        }
        at.set_mount_flags(mount_flags(flags));
        procfs::mounts_changed();
        return Ok(0);
    }
    if flags & MS_BIND != 0 {
        let source = read_path(source)?;
        let from = with_caller(|caller| lookup(caller, AT_FDCWD, &source, AtFlags::empty()))?;
        vfs().bind(&from, &at, flags & MS_REC != 0)?;
        procfs::mounts_changed();
        return Ok(0);
    }
    if flags & PROPAGATION != 0 {
        let others = flags & !(PROPAGATION | MS_REC | MS_SILENT);
        if others != 0 || !(flags & PROPAGATION).is_power_of_two() || !at.is_mount_root() {
            return Err(Errno::EINVAL);
        }
        return Ok(0);
    }
    if flags & MS_MOVE != 0 {
        let source = read_path(source)?;
        let from = with_caller(|caller| lookup(caller, AT_FDCWD, &source, AtFlags::empty()))?;
        vfs().move_mount(&from, &at)?;
        procfs::mounts_changed();
        return Ok(0);
    }
    if flags & !QUALIFIERS != 0 {
        return Err(Errno::EINVAL);
    }
    let fstype = read_path(fstype)?;
    let filesystem = match fstype.as_slice() {
        b"ext4" => {
            let source = read_path(source)?;
            let device = with_caller(|caller| lookup(caller, AT_FDCWD, &source, AtFlags::empty()))?;
            let meta = device.metadata();
            if meta.file_type != FileType::BlockDevice {
                return Err(Errno::ENOTBLK);
            }
            let device = crate::block::device(meta.rdev).ok_or(Errno::ENXIO)?;
            let name = alloc::string::String::from_utf8_lossy(&source).into_owned();
            crate::fs::ext4::mount(device, name, flags & MS_RDONLY != 0)?
        }
        _ => crate::fs::filesystem(&fstype, &options)?,
    };
    vfs().mount(&at, filesystem, mount_flags(flags))?;
    procfs::mounts_changed();
    Ok(0)
}

/// What `flags` say a mount does not let its files do.
fn mount_flags(flags: u64) -> MountFlags {
    [
        (MS_RDONLY, MountFlags::RDONLY),
        (MS_NOSUID, MountFlags::NOSUID),
        (MS_NODEV, MountFlags::NODEV),
        (MS_NOEXEC, MountFlags::NOEXEC),
    ]
    .into_iter()
    .filter(|&(flag, _)| flags & flag != 0)
    .fold(MountFlags::default(), |all, (_, held)| all | held)
}

/// Which file an extended attribute call names: a path, followed or not,
/// or a descriptor.
pub enum XattrTarget {
    Path { path: u64, follow: bool },
    Fd(i32),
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
                Ok(Some(with_caller(|caller| {
                    lookup(caller, AT_FDCWD, &path, flags)
                })?))
            }
            XattrTarget::Fd(fd) => Ok(file(fd)?.path().cloned()),
        }
    }
}

/// `XATTR_NAME_MAX` and `XATTR_LIST_MAX`.
const XATTR_NAME_MAX: usize = 255;
const XATTR_SIZE_MAX: usize = 65536;

/// The name of an attribute call: `ERANGE` past 255 bytes, and
/// `EOPNOTSUPP` outside the namespaces Linux knows.
fn xattr_name(name: u64) -> Result<Vec<u8>> {
    let name = match uaccess::read_c_string(name, XATTR_NAME_MAX + 1) {
        Err(Errno::ENAMETOOLONG) => return Err(Errno::ERANGE),
        other => other?,
    };
    if name.is_empty() || name.len() > XATTR_NAME_MAX {
        return Err(Errno::ERANGE);
    }
    let known = [&b"user."[..], b"trusted.", b"security.", b"system."];
    if !known.iter().any(|prefix| name.starts_with(prefix)) {
        return Err(Errno::EOPNOTSUPP);
    }
    Ok(name)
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
    let location = location.ok_or(Errno::ENODATA)?;
    with_caller(|caller| may_use_xattr(caller, &location, &name, Access::READ))?;
    let value_bytes = location.inode().getxattr(&name)?;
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
/// `user.` attributes belong to the contents of regular files and
/// directories, and follow their permission bits; `trusted.` ones take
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
    if !matches!(meta.file_type, FileType::Regular | FileType::Directory) {
        return Err(refused);
    }
    // Everyone may write to a directory such as `/tmp`, and only its owner
    // to its attributes.
    let sticky = meta.is_dir() && meta.perm & S_ISVTX != 0;
    if sticky && access == Access::WRITE && !meta.owned_by(caller.cred) {
        return Err(Errno::EPERM);
    }
    location.access(caller.cred, access)
}

/// Whether the caller may set attribute `name` of `location` to `value`, or
/// remove it.
fn may_change_xattr(location: &Path, name: &[u8], value: Option<&[u8]>) -> Result<()> {
    if location.read_only() {
        return Err(Errno::EROFS);
    }
    with_caller(|caller| {
        may_use_xattr(caller, location, name, Access::WRITE)?;
        if name == FILE_CAPS_XATTR {
            if value.is_some_and(|value| !FileCaps::is_settable(value)) {
                return Err(Errno::EINVAL);
            }
            return caller.cred.require(Capability::Setfcap);
        }
        if name.starts_with(b"security.") {
            return caller.cred.require(Capability::SysAdmin);
        }
        // Access control lists, which no check here follows.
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
    if flags & !(vfs::XATTR_CREATE | vfs::XATTR_REPLACE) != 0 {
        return Err(Errno::EINVAL);
    }
    if size as usize > XATTR_SIZE_MAX {
        return Err(Errno::E2BIG);
    }
    let value = uaccess::read_vec(value, size as usize)?;
    may_change_xattr(&location, &name, Some(&value))?;
    location.inode().setxattr(&name, &value, flags)?;
    location.tell(WatchMask::IN_ATTRIB);
    Ok(0)
}

pub fn removexattr(target: XattrTarget, name: u64) -> Result {
    let location = target.resolve()?.ok_or(Errno::EOPNOTSUPP)?;
    let name = xattr_name(name)?;
    may_change_xattr(&location, &name, None)?;
    location.inode().removexattr(&name)?;
    location.tell(WatchMask::IN_ATTRIB);
    Ok(0)
}
