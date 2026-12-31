//! Descriptors, file I/O and names.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, Ordering};

use abi::{
    resolve::{self, RESOLVE_BENEATH, RESOLVE_CACHED, RESOLVE_IN_ROOT},
    AtFlags, Dirent64, Errno, FcntlCmd, Flock, FlockOp, Ioctl, MemfdFlags, OpenFlags, OpenHow,
    Personality, Seals, Stat, AT_FDCWD,
};
use cred::Capability;
use landlock::Fs;
use vfs::{
    Access, FdTable, FileType, LastWrites, OpenFile, Path, Refresh, Shown, TrimRange, Whence,
};

use super::{
    by_name, mount_ids, net::AnySocket, read_path, rw::is_append_only, with_caller, Result,
};
use crate::{
    fs::vfs,
    locks,
    mm::{asked, PAGE_SIZE},
    process::{self, current, file, file_for_call, file_to_use, pass_gate, with_files},
    sched,
    sigio::{self, Owner},
    uaccess,
};

/// The `STATX_*` fields that `stat` shows.
const STATX_BASIC_STATS: u32 = 0x7ff;

/// The most bytes of a directory one call lists.
const LIST_MAX: usize = 1 << 20;

/// A description usable for operations that require more than a path.
pub(crate) fn opened(fd: i32) -> Result<Arc<OpenFile>> {
    let file = file(fd)?;
    if file.is_path_only() {
        return Err(Errno::EBADF);
    }
    Ok(file)
}

/// How to open a file: the arguments of `openat` or `openat2`, checked.
#[derive(Clone, Copy)]
pub(crate) struct How {
    pub flags: OpenFlags,
    mode: u32,
    /// `RESOLVE_*`.
    rules: vfs::OpenChecks,
}

impl How {
    /// As `openat` has it, which takes no notice of what it does not know.
    pub fn loose(personality: Personality, flags: u32, mode: u32) -> How {
        How {
            flags: OpenFlags::decode(personality, flags),
            mode,
            rules: vfs::OpenChecks::default(),
        }
    }

    /// As `openat2` has it, which fails with `EINVAL` for that.
    pub fn strict(personality: Personality, how: OpenHow) -> Result<How> {
        const OPENAT2_REGULAR: u64 = 1 << 32;
        let regular = how.flags & OPENAT2_REGULAR != 0;
        let flags = u32::try_from(how.flags & !OPENAT2_REGULAR).map_err(|_| Errno::EINVAL)?;
        let flags = OpenFlags::decode(personality, flags);
        let has = |flag| flags.contains(flag);
        let creates = has(OpenFlags::O_CREAT) || has(OpenFlags::__O_TMPFILE);
        let path_flags = OpenFlags::O_PATH
            | OpenFlags::O_DIRECTORY
            | OpenFlags::O_NOFOLLOW
            | OpenFlags::O_CLOEXEC
            | OpenFlags::O_EMPTYPATH;
        let exclusive = RESOLVE_BENEATH | RESOLVE_IN_ROOT;
        let unknown = OpenFlags::ALL
            .iter()
            .fold(flags, |left, (_, flag)| left & !*flag);
        let unknown_rules = resolve::ALL
            .iter()
            .fold(how.resolve, |left, (_, rule)| left & !(*rule as u64));
        if unknown != OpenFlags::empty()
            || unknown_rules != 0
            || regular && flags.intersects(OpenFlags::O_PATH | OpenFlags::O_DIRECTORY)
            || how.resolve & exclusive == exclusive
            || how.mode & !0o7777 != 0
            || how.mode != 0 && !creates
            || has(OpenFlags::O_PATH) && flags & !path_flags != OpenFlags::empty()
        {
            return Err(Errno::EINVAL);
        }
        let changes = creates || has(OpenFlags::O_TRUNC);
        if how.resolve & RESOLVE_CACHED != 0 && changes {
            return Err(Errno::EAGAIN);
        }
        Ok(How {
            flags,
            mode: how.mode as u32,
            rules: vfs::OpenChecks {
                resolve: how.resolve,
                regular,
            },
        })
    }

    /// The argument of `openat2`, which says how long it is.
    pub fn read(address: u64, size: u64) -> Result<OpenHow> {
        if size < size_of::<OpenHow>() as u64 {
            return Err(Errno::EINVAL);
        }
        if size > PAGE_SIZE as u64 {
            return Err(Errno::E2BIG);
        }
        uaccess::read_sized(address, size as usize)
    }

    pub fn closes_on_exec(&self) -> bool {
        self.flags.contains(OpenFlags::O_CLOEXEC)
    }

    /// Opens the file, without giving it a descriptor.
    pub fn open(&self, dirfd: i32, path: &[u8]) -> Result<Arc<OpenFile>> {
        let open = || {
            with_caller(|caller| {
                vfs().open_within(caller, dirfd, path, self.flags, self.mode, self.rules)
            })
        };
        let file = match self.rules.resolve & RESOLVE_CACHED {
            0 => open(),
            _ => sched::attempt(open),
        }?;
        if self.flags.contains(OpenFlags::O_TRUNC) {
            if let Some(location) = file.path() {
                super::attr::unmap_truncated(location, 0);
            }
        }
        Ok(file)
    }
}

fn open(dirfd: i32, path: u64, how: How) -> Result {
    let open = || how.open(dirfd, &read_path(path)?);
    Ok(process::install_with(how.closes_on_exec(), open)? as u64)
}

pub fn openat(personality: Personality, dirfd: i32, path: u64, flags: u32, mode: u32) -> Result {
    open(dirfd, path, How::loose(personality, flags, mode))
}

pub fn openat2(personality: Personality, dirfd: i32, path: u64, how: u64, size: u64) -> Result {
    let how = How::strict(personality, How::read(how, size)?)?;
    open(dirfd, path, how)
}

pub fn close(fd: i32) -> Result {
    with_files(|files| files.close(fd))?;
    Ok(0)
}

const CLOSE_RANGE_UNSHARE: u32 = 1 << 1;
const CLOSE_RANGE_CLOEXEC: u32 = 1 << 2;

pub fn close_range(first: u32, last: u32, flags: u32) -> Result {
    if flags & !(CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC) != 0 || first > last {
        return Err(Errno::EINVAL);
    }
    let current = current();
    if flags & CLOSE_RANGE_UNSHARE != 0 {
        current.thread().unshare_files()?;
    }
    current
        .thread()
        .files()
        .close_range(first, last, flags & CLOSE_RANGE_CLOEXEC != 0)?;
    Ok(0)
}

pub fn lseek(fd: i32, offset: i64, whence: u32) -> Result {
    file_for_call(fd)?.seek(offset, Whence::from_raw(whence)?)
}

fn write_stat(personality: Personality, address: u64, mut stat: Stat) -> Result {
    let names = process::user_ns();
    stat.uid = names.shown_uid(stat.uid);
    stat.gid = names.shown_gid(stat.gid);
    let mut bytes = [0u8; 256];
    let len = stat.encode(personality, &mut bytes);
    uaccess::copy_to_user(address, &bytes[..len])?;
    Ok(0)
}

pub fn newfstatat(personality: Personality, dirfd: i32, path: u64, buf: u64, flags: u32) -> Result {
    let flags = AtFlags(flags);
    let allowed = AtFlags::AT_SYMLINK_NOFOLLOW | AtFlags::AT_EMPTY_PATH | AtFlags::AT_NO_AUTOMOUNT;
    if flags.0 & !allowed.0 != 0 {
        return Err(Errno::EINVAL);
    }
    let path = read_path(path)?;
    if let Some(file) = descriptor_itself(dirfd, &path, flags)? {
        return stat_open(personality, &file, buf);
    }
    let location = by_name(|caller| {
        let location = vfs().lookup(caller, dirfd, &path, flags)?;
        let inode = location.inode();
        inode.refresh(STATX_BASIC_STATS, Refresh::AsNeeded)?;
        Ok(location)
    })?;
    write_stat(personality, buf, location.stat())
}

pub fn fstat(personality: Personality, fd: i32, buf: u64) -> Result {
    stat_open(personality, &*file_to_use(fd)?, buf)
}

fn stat_open(personality: Personality, file: &OpenFile, buf: u64) -> Result {
    if let Some(inode) = file.inode() {
        inode.refresh(STATX_BASIC_STATS, Refresh::AsNeeded)?;
    }
    write_stat(personality, buf, file.stat())
}

/// The open file an `AT_EMPTY_PATH` call with an empty path names, which
/// may have no path to look up, such as a pipe.
fn descriptor_itself(dirfd: i32, path: &[u8], flags: AtFlags) -> Result<Option<Arc<OpenFile>>> {
    if path.is_empty() && flags.0 & AtFlags::AT_EMPTY_PATH.0 != 0 && dirfd != AT_FDCWD {
        Ok(Some(file_to_use(dirfd)?))
    } else {
        Ok(None)
    }
}

pub fn statx(dirfd: i32, path: u64, flags: u32, mask: u32, buf: u64) -> Result {
    let flags = statx_flags(flags)?;
    stat_path(dirfd, &read_path(path)?, flags, mask, buf)
}

pub(crate) fn statx_flags(flags: u32) -> Result<AtFlags> {
    let flags = AtFlags(flags);
    let allowed = AtFlags::AT_SYMLINK_NOFOLLOW
        | AtFlags::AT_EMPTY_PATH
        | AtFlags::AT_NO_AUTOMOUNT
        | AtFlags::AT_STATX_SYNC_TYPE;
    if flags.0 & !allowed.0 != 0
        || flags.0 & AtFlags::AT_STATX_SYNC_TYPE.0 == AtFlags::AT_STATX_SYNC_TYPE.0
    {
        return Err(Errno::EINVAL);
    }
    Ok(flags)
}

/// [`statx`] of a path out of user memory.
pub(crate) fn stat_path(dirfd: i32, path: &[u8], flags: AtFlags, mask: u32, buf: u64) -> Result {
    const RESERVED: u32 = 1 << 31;
    if mask & RESERVED != 0 {
        return Err(Errno::EINVAL);
    }
    let how = match flags & AtFlags::AT_STATX_SYNC_TYPE {
        AtFlags::AT_STATX_FORCE_SYNC => Refresh::Always,
        AtFlags::AT_STATX_DONT_SYNC => Refresh::Never,
        _ => Refresh::AsNeeded,
    };
    let (shown, mut statx) = match descriptor_itself(dirfd, path, flags)? {
        Some(file) => {
            let refresh = |inode: &Arc<dyn vfs::Inode>| inode.refresh(mask, how);
            let shown = file.inode().map_or(Ok(Shown::All), refresh)?;
            (shown, file.statx(mask))
        }
        None => {
            let (location, shown) = by_name(|caller| {
                let location = vfs().visit(caller, dirfd, path, flags)?;
                let shown = location.inode().refresh(mask, how)?;
                Ok((location, shown))
            })?;
            (shown, location.statx(mask))
        }
    };
    if shown == Shown::Device {
        statx = Path::statx_of_mount(&statx);
    }
    let names = process::user_ns();
    statx.stx_uid = names.shown_uid(statx.stx_uid);
    statx.stx_gid = names.shown_gid(statx.stx_gid);
    if mask & vfs::flags::STATX_DIOALIGN != 0
        && FileType::from_mode(statx.stx_mode.into()) == Some(FileType::BlockDevice)
    {
        let dev = vfs::Dev::new(statx.stx_rdev_major, statx.stx_rdev_minor);
        if let Some(device) = crate::block::device(dev) {
            statx.stx_mask |= vfs::flags::STATX_DIOALIGN;
            statx.stx_dio_mem_align = crate::block::SECTOR_SIZE as u32;
            statx.stx_dio_offset_align = device.disk.logical();
        }
    }
    mount_ids::show_unique(&mut statx, mask);
    uaccess::write(buf, &statx)?;
    Ok(0)
}

/// `getdents64`, or `getdents` for the `old` form of the records.
pub fn getdents64(fd: i32, buf: u64, count: u32, old: bool) -> Result {
    let file = file_for_call(fd)?;
    let mut data = asked::filled(0u8, (count as usize).min(LIST_MAX))?;
    let written = file.getdents64(&mut data)?;
    if old {
        Dirent64::make_old(&mut data[..written]);
    }
    file.listed();
    uaccess::copy_to_user(buf, &data[..written])?;
    Ok(written as u64)
}

pub fn readlinkat(dirfd: i32, path: u64, buf: u64, size: i64) -> Result {
    if size <= 0 {
        return Err(Errno::EINVAL);
    }
    let path = read_path(path)?;
    let target = by_name(|caller| {
        let flags = AtFlags::AT_SYMLINK_NOFOLLOW | AtFlags::AT_EMPTY_PATH;
        let location = vfs().lookup(caller, dirfd, &path, flags)?;
        if path.is_empty() && location.file_type() != FileType::Symlink {
            return Err(Errno::ENOENT);
        }
        location.readlink()
    })?;
    let len = target.len().min(size as usize);
    uaccess::copy_to_user(buf, &target[..len])?;
    Ok(len as u64)
}

pub fn getcwd(buf: u64, size: u64) -> Result {
    let mut name = current().thread().fs().getcwd()?;
    name.push(0);
    if name.len() as u64 > size {
        return Err(Errno::ERANGE);
    }
    uaccess::copy_to_user(buf, &name)?;
    Ok(name.len() as u64)
}

pub fn chdir(path: u64) -> Result {
    let path = read_path(path)?;
    by_name(|caller| {
        let to = vfs().visit(caller, AT_FDCWD, &path, AtFlags::empty())?;
        caller.fs.chdir(caller.cred, to)
    })?;
    Ok(0)
}

pub fn chroot(path: u64) -> Result {
    let path = read_path(path)?;
    by_name(|caller| {
        let to = vfs().visit(caller, AT_FDCWD, &path, AtFlags::empty())?;
        caller.fs.chroot(caller.cred, to)
    })?;
    Ok(0)
}

const FD_FAILFS_ROOT: i32 = -10004;

pub fn fchroot(fd: i32, flags: u32) -> Result {
    if flags != 0 {
        return Err(Errno::EINVAL);
    }
    if fd == FD_FAILFS_ROOT {
        let task = current();
        let thread = task.thread();
        let fs = thread.fs();
        if !thread.cred().capable_here(Capability::SysChroot) {
            if !thread.no_new_privs() {
                return Err(Errno::EPERM);
            }
            if process::shares_fs(thread) {
                return Err(Errno::EINVAL);
            }
            if !fs.root().same(&thread.namespaces().mounts.root()) {
                return Err(Errno::EPERM);
            }
        }
        fs.use_failfs(true);
        return Ok(0);
    }
    let to = file_to_use(fd)?.path().cloned().ok_or(Errno::ENOTDIR)?;
    with_caller(|caller| caller.fs.chroot(caller.cred, to))?;
    Ok(0)
}

pub fn fchdir(fd: i32) -> Result {
    if fd == FD_FAILFS_ROOT {
        current().thread().fs().use_failfs(false);
        return Ok(0);
    }
    let to = file_to_use(fd)?.path().cloned().ok_or(Errno::ENOTDIR)?;
    with_caller(|caller| caller.fs.chdir(caller.cred, to))?;
    Ok(0)
}

/// `faccessat` and `faccessat2`; `faccessat` passes no flags.
pub fn faccessat(dirfd: i32, path: u64, mode: u32, flags: u32) -> Result {
    let flags = AtFlags(flags);
    let allowed = AtFlags::AT_EACCESS | AtFlags::AT_SYMLINK_NOFOLLOW | AtFlags::AT_EMPTY_PATH;
    if flags.0 & !allowed.0 != 0 {
        return Err(Errno::EINVAL);
    }
    let access = Access::from_bits(mode).ok_or(Errno::EINVAL)?;
    let path = read_path(path)?;
    by_name(|caller| {
        let location = vfs().lookup(caller, dirfd, &path, flags & !AtFlags::AT_EACCESS)?;
        if flags.contains(AtFlags::AT_EACCESS) {
            vfs().access(&location, caller.cred, access)
        } else {
            vfs().access(&location, &caller.cred.for_access(), access)
        }
    })?;
    Ok(0)
}

pub fn fcntl(personality: Personality, fd: i32, cmd: u32, arg: u64) -> Result {
    if is_about_a_lock(FcntlCmd(cmd)) {
        pass_gate(&[fd]);
    }
    with_files(|files| control(files, personality, fd, cmd, arg))
}

/// Whether `command` is one for a descriptor that only names a file: those
/// about the descriptor itself and its flags.
fn is_of_descriptor(command: FcntlCmd) -> bool {
    matches!(
        command,
        FcntlCmd::F_DUPFD
            | FcntlCmd::F_DUPFD_CLOEXEC
            | FcntlCmd::F_DUPFD_QUERY
            | FcntlCmd::F_GETFD
            | FcntlCmd::F_SETFD
            | FcntlCmd::F_GETFL
            | FcntlCmd::F_CREATED_QUERY
    )
}

/// Whether `command` is one for locks on a part of a file, which a server may
/// keep.
fn is_about_a_lock(command: FcntlCmd) -> bool {
    matches!(
        command,
        FcntlCmd::F_GETLK
            | FcntlCmd::F_SETLK
            | FcntlCmd::F_SETLKW
            | FcntlCmd::F_OFD_GETLK
            | FcntlCmd::F_OFD_SETLK
            | FcntlCmd::F_OFD_SETLKW
    )
}

fn control(files: &FdTable, personality: Personality, fd: i32, cmd: u32, arg: u64) -> Result {
    if !is_of_descriptor(FcntlCmd(cmd)) && files.get(fd)?.is_path_only() {
        return Err(Errno::EBADF);
    }
    match FcntlCmd(cmd) {
        FcntlCmd::F_DUPFD => files.dup_min(fd, arg as i32, false).map(|fd| fd as u64),
        FcntlCmd::F_DUPFD_CLOEXEC => files.dup_min(fd, arg as i32, true).map(|fd| fd as u64),
        FcntlCmd::F_GETFD => Ok(u64::from(files.cloexec(fd)?)),
        FcntlCmd::F_SETFD => {
            files.set_cloexec(fd, arg & u64::from(FcntlCmd::FD_CLOEXEC.0) != 0)?;
            Ok(0)
        }
        FcntlCmd::F_DUPFD_QUERY => {
            let file = files.get(fd)?;
            Ok(u64::from(Arc::ptr_eq(&file, &files.get(arg as i32)?)))
        }
        FcntlCmd::F_CREATED_QUERY => Ok(u64::from(files.get(fd)?.created())),
        FcntlCmd::F_GETFL => Ok(locks::leases::flags(&*files.get(fd)?)
            .encode(personality)
            .into()),
        FcntlCmd::F_GET_SEALS => {
            let file = files.get(fd)?;
            Ok(sealable(&file)?.seals()?.0.into())
        }
        FcntlCmd::F_ADD_SEALS => {
            let file = files.get(fd)?;
            let seals = Seals(arg as u32);
            if seals.0 & !SEALS.0 != 0 {
                return Err(Errno::EINVAL);
            }
            let inode = sealable(&file)?;
            if !file.access().is_some_and(|access| access.writable()) {
                return Err(Errno::EPERM);
            }
            inode.add_seals(seals)?;
            Ok(0)
        }
        FcntlCmd::F_GETPIPE_SZ => {
            let file = files.get(fd)?;
            crate::pipe::size(&file).map(|size| size as u64)
        }
        FcntlCmd::F_SETPIPE_SZ => {
            let file = files.get(fd)?;
            let privileged = process::capable(Capability::SysResource);
            crate::pipe::set_size(&file, arg as u32, privileged).map(|size| size as u64)
        }
        FcntlCmd::F_SETFL => {
            let file = files.get(fd)?;
            let flags = OpenFlags::decode(personality, arg as u32);
            if flags.contains(OpenFlags::O_APPEND) != file.flags().contains(OpenFlags::O_APPEND)
                && is_append_only(&file)
            {
                return Err(Errno::EPERM);
            }
            let hides = flags.contains(OpenFlags::O_NOATIME)
                && !file.flags().contains(OpenFlags::O_NOATIME);
            if let (true, Some(location)) = (hides, file.path()) {
                if !location.metadata().owned_by(&process::cred()) {
                    return Err(Errno::EPERM);
                }
            }
            match sigio::set_async(&file, fd, flags.contains(OpenFlags::FASYNC)) {
                // The flag shows, and nothing signals.
                Ok(()) | Err(Errno::ENOTTY) => {}
                Err(err) => return Err(err),
            }
            file.set_status_flags(flags);
            Ok(0)
        }
        command if is_about_a_lock(command) => {
            let flock: Flock = uaccess::read(arg)?;
            if let Some(answer) = locks::fcntl(files, fd, command, &flock)? {
                uaccess::write(arg, &answer)?;
            }
            Ok(0)
        }
        FcntlCmd::F_GETLEASE => locks::leases::get(&*files.get(fd)?),
        FcntlCmd::F_SETLEASE => locks::leases::set(&*files.get(fd)?, fd, arg as i32),
        FcntlCmd::F_GETSIG => Ok(sigio::signal(&*files.get(fd)?).into()),
        FcntlCmd::F_SETSIG => sigio::set_signal(&*files.get(fd)?, arg as u32).map(|()| 0),
        FcntlCmd::F_SETOWN => set_owner(&files.get(fd)?, arg as i32),
        FcntlCmd::F_GETOWN => Ok(i64::from(get_owner(&files.get(fd)?)) as u64),
        FcntlCmd::F_SETOWN_EX => {
            let file = files.get(fd)?;
            let [kind, pid]: [i32; 2] = uaccess::read(arg)?;
            let owner = match kind {
                F_OWNER_TID | F_OWNER_PID | F_OWNER_PGRP if pid == 0 => Owner::Nobody,
                F_OWNER_TID => {
                    let (_, task) = super::signal::find_thread(None, pid)?;
                    let tid = task.user().ok_or(Errno::ESRCH)?.tid();
                    Owner::Thread(tid, Arc::downgrade(&task))
                }
                F_OWNER_PID => owner_process(pid)?,
                F_OWNER_PGRP => owner_group(pid)?,
                _ => return Err(Errno::EINVAL),
            };
            sigio::set_owner(&file, owner);
            Ok(0)
        }
        FcntlCmd::F_GETOWN_EX => {
            let owner = sigio::owner(&*files.get(fd)?);
            let (kind, number) = match owner {
                Owner::Nobody => (F_OWNER_PID, 0),
                Owner::Thread(tid, _) => (F_OWNER_TID, tid),
                Owner::Process(pid, _) => (F_OWNER_PID, pid),
                Owner::Group(pgid) => (F_OWNER_PGRP, pgid),
            };
            let number = match owner.is_there() {
                true => process::shown(number),
                false => 0,
            };
            uaccess::write(arg, &[kind, number])?;
            Ok(0)
        }
        _ => Err(Errno::EINVAL),
    }
}

pub fn flock(fd: i32, operation: u32) -> Result {
    // Linux takes no notice of these since they never kept anybody out.
    if operation & FlockOp::LOCK_MAND.0 != 0 {
        return Ok(0);
    }
    locks::flock(&*file_to_use(fd)?, operation)
}

/// The kinds of owner `F_SETOWN_EX` takes.
const F_OWNER_TID: i32 = 0;
const F_OWNER_PID: i32 = 1;
const F_OWNER_PGRP: i32 = 2;

fn owner_process(pid: i32) -> Result<Owner> {
    let process = process::find_here(pid).ok_or(Errno::ESRCH)?;
    Ok(Owner::Process(process.pid(), Arc::downgrade(&process)))
}

fn owner_group(pgid: i32) -> Result<Owner> {
    let pgid = process::named(pgid).ok_or(Errno::ESRCH)?;
    process::group::exists(pgid)
        .then_some(Owner::Group(pgid))
        .ok_or(Errno::ESRCH)
}

/// Every seal `F_ADD_SEALS` knows.
const SEALS: Seals = Seals(
    Seals::F_SEAL_SEAL.0
        | Seals::F_SEAL_SHRINK.0
        | Seals::F_SEAL_GROW.0
        | Seals::F_SEAL_WRITE.0
        | Seals::F_SEAL_FUTURE_WRITE.0
        | Seals::F_SEAL_EXEC.0,
);

/// The inode of a regular file for the seal commands.
fn sealable(file: &OpenFile) -> Result<&Arc<dyn vfs::Inode>> {
    match file.path() {
        Some(path) if file.ops().is_none() && path.file_type() == vfs::FileType::Regular => {
            Ok(path.inode())
        }
        _ => Err(Errno::EINVAL),
    }
}

/// The longest memfd name, without the `memfd:` prefix.
const MEMFD_NAME_MAX: usize = 249;

/// `/proc/sys/vm/memfd_noexec`: 1 has a memfd whose maker does not say whether
/// it may be run be one that may not, and 2 refuses any that may.
pub static MEMFD_NOEXEC: AtomicU32 = AtomicU32::new(0);

/// `memfd_create`: an anonymous regular file in memory, which can be
/// mapped shared and, with `MFD_ALLOW_SEALING`, sealed.
pub fn memfd_create(name: u64, flags: u32) -> Result {
    let known = MemfdFlags::MFD_CLOEXEC
        | MemfdFlags::MFD_ALLOW_SEALING
        | MemfdFlags::MFD_NOEXEC_SEAL
        | MemfdFlags::MFD_EXEC;
    let mut flags = MemfdFlags(flags);
    let either = MemfdFlags::MFD_EXEC | MemfdFlags::MFD_NOEXEC_SEAL;
    if flags.0 & !known.0 != 0 || flags.contains(either) {
        return Err(Errno::EINVAL);
    }
    let policy = MEMFD_NOEXEC.load(Ordering::Relaxed);
    if policy > 0 && !flags.intersects(either) {
        flags |= MemfdFlags::MFD_NOEXEC_SEAL;
    }
    if policy > 1 && !flags.contains(MemfdFlags::MFD_NOEXEC_SEAL) {
        return Err(Errno::EACCES);
    }
    let name = match uaccess::read_c_string(name, MEMFD_NAME_MAX + 1) {
        Err(Errno::ENAMETOOLONG) => return Err(Errno::EINVAL),
        other => other?,
    };
    let (perm, sealable, seals) = if flags.contains(MemfdFlags::MFD_NOEXEC_SEAL) {
        (0o666, true, Seals::F_SEAL_EXEC)
    } else {
        let sealable = flags.contains(MemfdFlags::MFD_ALLOW_SEALING);
        (0o777, sealable, Seals::empty())
    };
    let cred = process::cred();
    let path = crate::fs::memfd(&name, perm, &cred, sealable, seals)?;
    let file = OpenFile::regular(path, OpenFlags::O_RDWR | OpenFlags::O_LARGEFILE)?;
    let cloexec = flags.contains(MemfdFlags::MFD_CLOEXEC);
    Ok(process::install(file, cloexec)? as u64)
}

pub fn dup(fd: i32) -> Result {
    Ok(with_files(|files| files.dup(fd))? as u64)
}

pub fn dup2(old: i32, new: i32) -> Result {
    Ok(with_files(|files| files.dup2(old, new))? as u64)
}

pub fn dup3(personality: Personality, old: i32, new: i32, flags: u32) -> Result {
    let flags = OpenFlags::decode(personality, flags);
    Ok(with_files(|files| files.dup3(old, new, flags))? as u64)
}

fn set_owner(file: &Arc<OpenFile>, pid: i32) -> Result {
    let owner = match pid {
        0 => Owner::Nobody,
        1.. => owner_process(pid)?,
        _ => owner_group(pid.checked_neg().ok_or(Errno::EINVAL)?)?,
    };
    sigio::set_owner(file, owner);
    Ok(0)
}

fn get_owner(file: &Arc<OpenFile>) -> i32 {
    match sigio::owner(file) {
        gone if !gone.is_there() => 0,
        Owner::Nobody => 0,
        Owner::Thread(pid, _) | Owner::Process(pid, _) => process::shown(pid),
        Owner::Group(pgid) => -process::shown(pgid),
    }
}

pub fn ioctl(fd: i32, cmd: u32, arg: u64) -> Result {
    let file = opened(fd)?;
    match Ioctl(cmd) {
        Ioctl::FIOSETOWN | Ioctl::SIOCSPGRP if AnySocket::of(&file).is_ok() => {
            set_owner(&file, uaccess::read(arg)?)
        }
        Ioctl::FIOGETOWN | Ioctl::SIOCGPGRP if AnySocket::of(&file).is_ok() => {
            uaccess::write(arg, &get_owner(&file))?;
            Ok(0)
        }
        Ioctl::FIOCLEX => with_files(|files| files.set_cloexec(fd, true)).map(|()| 0),
        Ioctl::FIONCLEX => with_files(|files| files.set_cloexec(fd, false)).map(|()| 0),
        Ioctl::FS_IOC_GETFLAGS | Ioctl::FS_IOC_SETFLAGS if !is_device(&file) => {
            let path = file.path().ok_or(Errno::ENOTTY)?;
            let Some(flags) = path.inode().file_flags() else {
                if Ioctl(cmd) == Ioctl::FS_IOC_SETFLAGS && path.read_only() {
                    return Err(Errno::EROFS);
                }
                // The filesystem may have to ask somebody.
                return file.ioctl(cmd, arg);
            };
            if Ioctl(cmd) == Ioctl::FS_IOC_GETFLAGS {
                uaccess::write(arg, &flags)?;
            } else {
                path.set_file_flags(&process::cred(), uaccess::read(arg)?)?;
            }
            Ok(0)
        }
        Ioctl::FS_IOC_FSGETXATTR | Ioctl::FS_IOC_FSSETXATTR if !is_device(&file) => {
            let path = file.path().ok_or(Errno::ENOTTY)?;
            super::attr::fsxattr(path, arg, Ioctl(cmd) == Ioctl::FS_IOC_FSSETXATTR)
        }
        Ioctl::FICLONE | Ioctl::FICLONERANGE => {
            let source = if Ioctl(cmd) == Ioctl::FICLONERANGE {
                uaccess::read::<[u64; 4]>(arg)?[0]
            } else {
                arg
            };
            let input = opened(source as i32)?;
            if input.stat().dev != file.stat().dev {
                return Err(Errno::EXDEV);
            }
            super::splice::check_copy(&input, &file)?;
            Err(Errno::EOPNOTSUPP)
        }
        Ioctl::FS_IOC_FIEMAP => {
            let path = file.path().ok_or(Errno::EOPNOTSUPP)?;
            crate::fs::ext4::fiemap(&**path.inode(), arg)?;
            Ok(0)
        }
        Ioctl::FIBMAP
            if file
                .path()
                .is_some_and(|path| path.file_type() == FileType::Regular) =>
        {
            process::require(Capability::SysRawio)?;
            let block: i32 = uaccess::read(arg)?;
            let block = u32::try_from(block).map_err(|_| Errno::EINVAL)?;
            let path = file.path().ok_or(Errno::ENOTTY)?;
            let found = crate::fs::ext4::physical_block(&**path.inode(), block);
            let found = found.and_then(|at| i32::try_from(at).map_err(|_| Errno::ERANGE));
            uaccess::write(arg, &found.unwrap_or(0))?;
            found.map(|_| 0)
        }
        Ioctl::FIGETBSZ if file.path().is_some() => {
            let stats = file.path().and_then(|path| path.filesystem().stats());
            let size = stats.map_or(PAGE_SIZE as u64, |stats| stats.block_size);
            uaccess::write(arg, &(size as i32))?;
            Ok(0)
        }
        Ioctl::FIFREEZE | Ioctl::FITHAW => {
            process::require(Capability::SysAdmin)?;
            let filesystem = file.path().map(|path| path.filesystem());
            match (Ioctl(cmd), filesystem) {
                (Ioctl::FIFREEZE, Some(filesystem)) => filesystem.freeze()?,
                (Ioctl::FIFREEZE, None) => return Err(Errno::EOPNOTSUPP),
                (_, Some(filesystem)) => filesystem.thaw()?,
                (_, None) => return Err(Errno::EINVAL),
            }
            Ok(0)
        }
        Ioctl::FITRIM if !is_device(&file) => trim(file.path().ok_or(Errno::ENOTTY)?, arg),
        Ioctl::EXT4_IOC_SHUTDOWN if !is_device(&file) => {
            shut_down(file.path().ok_or(Errno::ENOTTY)?, arg)
        }
        Ioctl::EXT4_IOC_RESIZE_FS if !is_device(&file) => {
            resize(file.path().ok_or(Errno::ENOTTY)?, arg)
        }
        Ioctl::FS_IOC_GETFSLABEL | Ioctl::FS_IOC_SETFSLABEL if !is_device(&file) => {
            let sets = Ioctl(cmd) == Ioctl::FS_IOC_SETFSLABEL;
            label(file.path().ok_or(Errno::ENOTTY)?, sets, arg)
        }
        Ioctl::EXT4_IOC_GETFSUUID | Ioctl::EXT4_IOC_SETFSUUID if !is_device(&file) => {
            let sets = Ioctl(cmd) == Ioctl::EXT4_IOC_SETFSUUID;
            uuid(file.path().ok_or(Errno::ENOTTY)?, sets, arg)
        }
        Ioctl::FS_IOC_GETFSUUID => {
            let uuid = file.path().and_then(|path| path.filesystem().uuid());
            // `struct fsuuid2`: a byte that says how long it is comes first.
            let mut answer = [16; 17];
            answer[1..].copy_from_slice(&uuid.ok_or(Errno::ENOTTY)?);
            uaccess::write(arg, &answer)?;
            Ok(0)
        }
        Ioctl::FIONREAD
            if file
                .path()
                .is_some_and(|path| path.file_type() == FileType::Regular) =>
        {
            let bytes = file.stat().size.wrapping_sub(file.position() as i64);
            uaccess::write(arg, &(bytes as i32))?;
            Ok(0)
        }
        Ioctl::FIONBIO => {
            let on: i32 = uaccess::read(arg)?;
            let mut flags = file.flags();
            flags = if on != 0 {
                flags | OpenFlags::O_NONBLOCK
            } else {
                flags & !OpenFlags::O_NONBLOCK
            };
            file.set_status_flags(flags);
            Ok(0)
        }
        Ioctl::FIOASYNC => {
            let on: i32 = uaccess::read(arg)?;
            sigio::set_async(&file, fd, on != 0).map(|()| 0)
        }
        request
            if !file.has_rights(Fs::LANDLOCK_ACCESS_FS_IOCTL_DEV)
                && is_device(&file)
                && !is_of_files(request) =>
        {
            Err(Errno::EACCES)
        }
        _ => file.ioctl(cmd, arg),
    }
}

/// `FITRIM` on the filesystem of `path`: a `struct fstrim_range`, whose
/// length says afterwards how much was discarded.
fn trim(path: &Path, arg: u64) -> Result {
    let file_type = path.file_type();
    if !matches!(file_type, FileType::Regular | FileType::Directory) {
        return Err(Errno::ENOTTY);
    }
    let filesystem = path.filesystem();
    let may = filesystem.may_trim();
    if may != Err(Errno::ENOTTY) {
        process::require(Capability::SysAdmin)?;
    }
    may?;
    let [start, len, shortest]: [u64; 3] = uaccess::read(arg)?;
    let trimmed = filesystem.trim(TrimRange {
        start,
        len,
        shortest,
    })?;
    uaccess::write(arg, &[start, trimmed, shortest])?;
    Ok(0)
}

/// `EXT4_IOC_SHUTDOWN`, which other filesystems have under names of their own,
/// on the filesystem of `path`.
fn shut_down(path: &Path, arg: u64) -> Result {
    let filesystem = path.filesystem();
    if !filesystem.can_shut_down() {
        return Err(Errno::ENOTTY);
    }
    process::require(Capability::SysAdmin)?;
    let last = match uaccess::read::<u32>(arg)? {
        0 => LastWrites::Everything,
        1 => LastWrites::Changes,
        2 => LastWrites::Nothing,
        _ => return Err(Errno::EINVAL),
    };
    filesystem.shut_down(last)?;
    Ok(0)
}

/// `EXT4_IOC_RESIZE_FS` on the filesystem of `path`.
fn resize(path: &Path, arg: u64) -> Result {
    let filesystem = path.filesystem();
    if !filesystem.can_resize() {
        return Err(Errno::ENOTTY);
    }
    let blocks = uaccess::read(arg)?;
    process::require(Capability::SysResource)?;
    if path.read_only() {
        return Err(Errno::EROFS);
    }
    filesystem.resize(blocks)?;
    Ok(0)
}

/// `FS_IOC_GETFSLABEL` and `FS_IOC_SETFSLABEL` on the filesystem of `path`.
fn label(path: &Path, sets: bool, arg: u64) -> Result {
    let filesystem = path.filesystem();
    let old = filesystem.label().ok_or(Errno::ENOTTY)?;
    // One byte more than a label can have, for the zero after its end.
    let mut label = [0; 17];
    if !sets {
        label[..old.len()].copy_from_slice(&old);
        uaccess::write(arg, &label)?;
        return Ok(0);
    }
    process::require(Capability::SysAdmin)?;
    label = uaccess::read(arg)?;
    let len = label.iter().position(|&byte| byte == 0);
    label[len.ok_or(Errno::EINVAL)?..].fill(0);
    if path.read_only() {
        return Err(Errno::EROFS);
    }
    let mut new = old;
    new.copy_from_slice(&label[..old.len()]);
    filesystem.set_label(new)?;
    Ok(0)
}

/// `EXT4_IOC_GETFSUUID` and `EXT4_IOC_SETFSUUID` on the filesystem of `path`:
/// a `struct fsuuid` of a length, flags and that many bytes.
fn uuid(path: &Path, sets: bool, arg: u64) -> Result {
    const LEN: u32 = 16;
    const HEADER_BYTES: u64 = 8;
    let filesystem = path.filesystem();
    let may = filesystem.may_set_uuid();
    if may == Err(Errno::ENOTTY) {
        return Err(Errno::ENOTTY);
    }
    if sets {
        process::require(Capability::SysAdmin)?;
        may?;
    }
    let [len, flags]: [u32; 2] = uaccess::read(arg)?;
    let at = arg.checked_add(HEADER_BYTES).ok_or(Errno::EFAULT)?;
    if !sets && len == 0 {
        uaccess::write(arg, &LEN)?;
        return Ok(0);
    }
    if flags != 0 || len < LEN || sets && len != LEN {
        return Err(Errno::EINVAL);
    }
    if !sets {
        uaccess::write(arg, &[LEN, 0])?;
        uaccess::write(at, &filesystem.uuid().ok_or(Errno::ENOTTY)?)?;
        return Ok(0);
    }
    let new: [u8; LEN as usize] = uaccess::read(at)?;
    if path.read_only() {
        return Err(Errno::EROFS);
    }
    filesystem.set_uuid(new)?;
    Ok(0)
}

/// Whether Linux answers `request` for any file, and passes none on to a
/// device: no Landlock domain withholds it.
fn is_of_files(request: Ioctl) -> bool {
    matches!(
        request,
        Ioctl::FIOQSIZE
            | Ioctl::FIFREEZE
            | Ioctl::FITHAW
            | Ioctl::FIGETBSZ
            | Ioctl::FICLONE
            | Ioctl::FICLONERANGE
            | Ioctl::FIDEDUPERANGE
            | Ioctl::FS_IOC_FIEMAP
            | Ioctl::FS_IOC_GETFSUUID
            | Ioctl::FS_IOC_GETFSSYSFSPATH
    )
}

fn is_device(file: &OpenFile) -> bool {
    let file_type = file.path().map(|path| path.file_type());
    matches!(
        file_type,
        Some(FileType::CharDevice | FileType::BlockDevice)
    )
}

pub fn mkdirat(dirfd: i32, path: u64, mode: u32) -> Result {
    make_directory(dirfd, &read_path(path)?, mode)
}

pub(crate) fn make_directory(dirfd: i32, path: &[u8], mode: u32) -> Result {
    with_caller(|caller| vfs().mkdirat(caller, dirfd, path, mode))?;
    Ok(0)
}

pub fn unlinkat(dirfd: i32, path: u64, flags: u32) -> Result {
    unlink(dirfd, &read_path(path)?, flags)
}

pub(crate) fn unlink(dirfd: i32, path: &[u8], flags: u32) -> Result {
    with_caller(|caller| vfs().unlinkat(caller, dirfd, path, AtFlags(flags)))?;
    Ok(0)
}

pub fn umask(mask: u32) -> Result {
    Ok(current().thread().fs().set_umask(mask).into())
}

/// The two ends of a new pipe, open without descriptors.
pub(crate) fn open_pipe(flags: OpenFlags) -> Result<(Arc<OpenFile>, Arc<OpenFile>)> {
    let allowed = OpenFlags::O_CLOEXEC | OpenFlags::O_NONBLOCK | OpenFlags::O_DIRECT;
    if flags.0 & !allowed.0 != 0 {
        return Err(Errno::EINVAL);
    }
    let status = OpenFlags(flags.0 & OpenFlags::O_NONBLOCK.0);
    let (reader, writer) = crate::pipe::new()?;
    Ok((
        OpenFile::anonymous(reader, status | OpenFlags::O_RDONLY)?,
        OpenFile::anonymous(writer, status | OpenFlags::O_WRONLY)?,
    ))
}

/// `pipe2`: a pipe whose read end goes in `fds[0]` and write end in
/// `fds[1]`. `O_DIRECT` (packet mode) is accepted and behaves as a byte
/// stream.
pub fn pipe2(personality: Personality, fds: u64, raw_flags: u32) -> Result {
    let flags = OpenFlags::decode(personality, raw_flags);
    let (reader, writer) = open_pipe(flags)?;
    let cloexec = flags.contains(OpenFlags::O_CLOEXEC);
    with_files(|files| {
        let (first, second) = (files.reserve()?, files.reserve()?);
        uaccess::write(fds, &[first.number(), second.number()])?;
        first.fill(reader, cloexec);
        second.fill(writer, cloexec);
        Ok(0)
    })
}
