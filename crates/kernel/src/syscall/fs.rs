//! Descriptors, file I/O and names.

use alloc::{sync::Arc, vec, vec::Vec};

use abi::{
    AtFlags, Errno, FcntlCmd, Flock, Ioctl, Iovec, MemfdFlags, OpenFlags, Personality, Pod, Seals,
    Stat, AT_FDCWD,
};
use cred::Capability;
use landlock::Fs;
use vfs::{Access, FileType, OpenFile, Whence};

use super::{mount_ids, read_path, with_caller, Result};
use crate::{
    cgroup::memory,
    fs::vfs,
    locks,
    process::{self, current, signal},
    sigio::{self, Owner},
    uaccess,
};

/// The most a `read` or `write` moves before it looks at the limits of the
/// caller's memory, or through a buffer of the kernel.
const IO_CHUNK: usize = 1 << 20;
/// The most one call moves, Linux's `MAX_RW_COUNT`.
pub(super) const MAX_COUNT: usize = 0x7fff_f000;
/// `UIO_MAXIOV`.
const IOV_MAX: u64 = 1024;

fn file(fd: i32) -> Result<Arc<OpenFile>> {
    current().thread().files().get(fd)
}

/// A sink for [`OpenFile::read_to`] that copies each piece to the user
/// buffer at `buf`, one after the other, up to the first byte it cannot
/// write, as Linux does.
pub(super) fn to_user(mut buf: u64) -> impl FnMut(&[u8]) -> vfs::Result<usize> {
    move |bytes| {
        let copied = uaccess::copy_to_user_partial(buf, bytes);
        if copied == 0 && !bytes.is_empty() {
            return Err(Errno::EFAULT);
        }
        buf += copied as u64;
        Ok(copied)
    }
}

/// Reads up to `count` bytes with `read`, which is given how many it has read
/// so far and how many more to read. A file that only comes up short at its
/// end is read to there, and any other once, as it may have no more for now.
fn read_all(
    file: &OpenFile,
    count: u64,
    mut read: impl FnMut(usize, usize) -> Result<usize>,
) -> Result {
    let count = (count as usize).min(MAX_COUNT);
    let mut done = 0;
    loop {
        let len = (count - done).min(IO_CHUNK);
        match read(done, len) {
            Ok(read) => {
                done += read;
                if read < len || done == count || !file.reads_whole() || interrupted() {
                    break;
                }
            }
            Err(err) if done == 0 => return Err(err),
            Err(_) => break,
        }
    }
    file.accessed(done);
    Ok(done as u64)
}

/// Whether a long read or write is to end early: the caller is to end, or may
/// not have the memory to go on.
fn interrupted() -> bool {
    memory::settle().is_err() || signal::is_ending(current().thread().process())
}

/// `EINVAL` for a user buffer `O_DIRECT` cannot take: one not aligned as
/// the file's disk needs.
fn check_direct(file: &OpenFile, buf: u64) -> Result<()> {
    match file.direct_alignment() {
        Some(align) if !buf.is_multiple_of(align) => Err(Errno::EINVAL),
        _ => Ok(()),
    }
}

pub fn read(fd: i32, buf: u64, count: u64) -> Result {
    let file = file(fd)?;
    check_direct(&file, buf)?;
    let mut sink = to_user(buf);
    read_all(&file, count, |_, len| file.read_to(len, &mut sink))
}

/// Writes the whole buffer unless the file takes less, one chunk at a
/// time. An error after some bytes went out reports those bytes. A write
/// to `/dev/null` takes every byte without reading one, as on Linux.
fn write_all(
    file: &OpenFile,
    buf: u64,
    count: u64,
    write: impl Fn(&OpenFile, &[u8]) -> Result<usize>,
) -> Result {
    if discards(file) {
        return Ok(count);
    }
    let mut done = 0u64;
    while done < count {
        let chunk = uaccess::read_vec(buf + done, ((count - done) as usize).min(IO_CHUNK))?;
        match write(file, &chunk) {
            Ok(written) => {
                done += written as u64;
                if written < chunk.len() || interrupted() {
                    break;
                }
            }
            Err(err) if done == 0 => return Err(err),
            Err(_) => break,
        }
    }
    Ok(done)
}

/// A source for [`OpenFile::write_from`] that copies from the user buffer
/// at `buf`, up to the first byte it cannot read.
fn from_user(buf: u64) -> impl FnMut(usize, &mut [u8]) -> vfs::Result<usize> {
    move |done, dst| Ok(uaccess::copy_from_user_partial(buf + done as u64, dst))
}

/// Writes like [`write_all`] into a file that takes its bytes straight
/// from the user buffer; `None`, having written nothing, for one that
/// takes a buffer.
fn write_all_from(file: &OpenFile, buf: u64, count: u64) -> Option<Result> {
    let mut done = 0u64;
    while done < count {
        let len = ((count - done) as usize).min(IO_CHUNK);
        match file.write_from(len, &mut from_user(buf + done))? {
            Ok(written) => {
                done += written as u64;
                if written < len || interrupted() {
                    break;
                }
            }
            Err(err) if done == 0 => return Some(Err(err)),
            Err(_) => break,
        }
    }
    Some(Ok(done))
}

/// Runs `write`, which changes the contents of `file`, and takes the
/// set-ID bits and the file capabilities away from a program on both sides
/// of it: before, so that nobody runs what it writes with them, and after,
/// for those set while it ran. `ENOMEM` if the contents would need memory
/// that the caller's control group may not have.
pub(super) fn writing<T>(file: &OpenFile, write: impl FnOnce() -> Result<T>) -> Result<T> {
    if is_regular(file) {
        memory::check()?;
    }
    shed_privileges(file)?;
    let result = write();
    shed_privileges(file)?;
    result
}

fn is_regular(file: &OpenFile) -> bool {
    file.path()
        .is_some_and(|path| path.file_type() == FileType::Regular)
}

fn shed_privileges(file: &OpenFile) -> Result<()> {
    match file.path() {
        Some(location) if file.writes_privileged() => location.shed_privileges(&process::cred()),
        _ => Ok(()),
    }
}

/// How many of `count` bytes may go to `file` at `offset`, or at its own
/// position: all, unless it is a regular file and they end past
/// `RLIMIT_FSIZE`.
pub(super) fn write_room(file: &OpenFile, offset: Option<i64>, count: u64) -> Result {
    if !process::limits_file_size() || !is_regular(file) {
        return Ok(count);
    }
    let offset = match offset {
        // The write itself refuses it.
        Some(offset) if offset < 0 => return Ok(count),
        Some(offset) => offset as u64,
        None => file.write_offset(),
    };
    process::file_size_room(offset, count)
}

pub fn write(fd: i32, buf: u64, count: u64) -> Result {
    let file = file(fd)?;
    check_direct(&file, buf)?;
    let count = write_room(&file, None, count)?.min(MAX_COUNT as u64);
    let write = || match write_all_from(&file, buf, count) {
        Some(written) => written,
        None => write_all(&file, buf, count, |file, data| file.write(data)),
    };
    if count == 0 {
        return match file.path() {
            Some(_) => write(),
            // It may take no writes, or an empty message.
            None => file.write(&[]).map(|written| written as u64),
        };
    }
    let written = writing(&file, write)?;
    file.modified(written as usize);
    Ok(written)
}

/// The vectors at `iov`, cut short where they go past [`MAX_COUNT`] bytes
/// in all.
pub(super) fn iovecs(iov: u64, count: u64) -> Result<Vec<Iovec>> {
    if count > IOV_MAX {
        return Err(Errno::EINVAL);
    }
    let mut bytes = vec![0u8; count as usize * size_of::<Iovec>()];
    uaccess::copy_from_user(iov, &mut bytes)?;
    let mut left = MAX_COUNT as u64;
    bytes
        .chunks_exact(size_of::<Iovec>())
        .map(|chunk| {
            let mut vector = Iovec::read_from(chunk).expect("whole iovec");
            if i64::try_from(vector.iov_len).is_err() {
                return Err(Errno::EINVAL);
            }
            vector.iov_len = vector.iov_len.min(left);
            left -= vector.iov_len;
            Ok(vector)
        })
        .collect()
}

/// A sink like [`to_user`]'s that fills one of `vectors` after the other.
fn to_vectors(vectors: Vec<Iovec>) -> impl FnMut(&[u8]) -> vfs::Result<usize> {
    let mut vectors = vectors.into_iter();
    let mut vector = Iovec {
        iov_base: 0,
        iov_len: 0,
    };
    move |bytes| {
        let mut done = 0;
        while done < bytes.len() {
            if vector.iov_len == 0 {
                match vectors.next() {
                    Some(next) => vector = next,
                    None => break,
                }
                continue;
            }
            let take = (vector.iov_len as usize).min(bytes.len() - done);
            let piece = &bytes[done..done + take];
            let copied = uaccess::copy_to_user_partial(vector.iov_base, piece);
            vector.iov_base += copied as u64;
            vector.iov_len -= copied as u64;
            done += copied;
            if copied < take {
                break;
            }
        }
        match done {
            0 if !bytes.is_empty() => Err(Errno::EFAULT),
            done => Ok(done),
        }
    }
}

pub fn readv(fd: i32, iov: u64, count: u64) -> Result {
    read_vectors(fd, iov, count, None)
}

pub fn preadv(fd: i32, iov: u64, count: u64, offset: i64) -> Result {
    if offset < 0 {
        return Err(Errno::EINVAL);
    }
    read_vectors(fd, iov, count, Some(offset))
}

/// Reads as if the vectors were one buffer, at the file's own position
/// without an `offset`.
fn read_vectors(fd: i32, iov: u64, count: u64, offset: Option<i64>) -> Result {
    let file = file(fd)?;
    let vectors = iovecs(iov, count)?;
    let total = vectors.iter().map(|vector| vector.iov_len).sum();
    let mut sink = to_vectors(vectors);
    read_all(&file, total, |done, len| match offset {
        Some(offset) => {
            let at = offset.checked_add(done as i64).ok_or(Errno::EINVAL)?;
            file.pread_to(len, at, &mut sink)
        }
        None => file.read_to(len, &mut sink),
    })
}

/// Takes the next bytes of `vectors`, up to `len`, into one buffer.
fn gather(vectors: &mut [Iovec], len: usize) -> Result<Vec<u8>> {
    let mut data = vec![0u8; len];
    let mut at = 0;
    for vector in vectors {
        let take = (vector.iov_len as usize).min(len - at);
        uaccess::copy_from_user(vector.iov_base, &mut data[at..at + take])?;
        vector.iov_base += take as u64;
        vector.iov_len -= take as u64;
        at += take;
    }
    Ok(data)
}

pub fn writev(fd: i32, iov: u64, count: u64) -> Result {
    write_vectors(fd, iov, count, None)
}

pub fn pwritev(fd: i32, iov: u64, count: u64, offset: i64) -> Result {
    if offset < 0 {
        return Err(Errno::EINVAL);
    }
    write_vectors(fd, iov, count, Some(offset))
}

/// Gathers the vectors and writes them as one buffer, so a terminal sees
/// them in one piece, or as several when they are long. Without an `offset`
/// they go to the file's own position.
fn write_vectors(fd: i32, iov: u64, count: u64, offset: Option<i64>) -> Result {
    let file = file(fd)?;
    let mut vectors = iovecs(iov, count)?;
    let total: u64 = vectors.iter().map(|vector| vector.iov_len).sum();
    if total == 0 || discards(&file) {
        return Ok(total);
    }
    let total = write_room(&file, offset, total)? as usize;
    let write = |data: &[u8], done: usize| match offset {
        Some(offset) => file.pwrite(data, offset.saturating_add(done as i64)),
        None => file.write(data),
    };
    let mut done = 0;
    writing(&file, || {
        while done < total {
            let len = (total - done).min(IO_CHUNK);
            let written = gather(&mut vectors, len).and_then(|data| write(&data, done));
            match written {
                Ok(written) => {
                    done += written;
                    if written < len {
                        break;
                    }
                }
                Err(err) if done == 0 => return Err(err),
                Err(_) => break,
            }
        }
        file.modified(done);
        Ok(done as u64)
    })
}

pub fn pread64(fd: i32, buf: u64, count: u64, offset: i64) -> Result {
    let file = file(fd)?;
    check_direct(&file, buf)?;
    let mut sink = to_user(buf);
    read_all(&file, count, |done, len| {
        let at = offset.checked_add(done as i64).ok_or(Errno::EINVAL)?;
        file.pread_to(len, at, &mut sink)
    })
}

pub fn pwrite64(fd: i32, buf: u64, count: u64, offset: i64) -> Result {
    let file = file(fd)?;
    check_direct(&file, buf)?;
    let count = write_room(&file, Some(offset), count)?.min(MAX_COUNT as u64);
    let piece = |done: u64, len: usize| {
        let at = offset.checked_add_unsigned(done).ok_or(Errno::EINVAL)?;
        match file.pwrite_from(len, at, &mut from_user(buf + done)) {
            Some(written) => written,
            None => file.pwrite(&uaccess::read_vec(buf + done, len)?, at),
        }
    };
    let write = || {
        let mut done = 0;
        loop {
            let len = (count - done).min(IO_CHUNK as u64);
            match piece(done, len as usize) {
                Ok(written) => {
                    done += written as u64;
                    if (written as u64) < len || done == count || interrupted() {
                        break;
                    }
                }
                Err(err) if done == 0 => return Err(err),
                Err(_) => break,
            }
        }
        Ok(done)
    };
    if count == 0 {
        return write();
    }
    let written = writing(&file, write)?;
    file.modified(written as usize);
    Ok(written)
}

/// Whether `file` is `/dev/null` open for writing, which takes any write
/// whole and never looks at its bytes.
fn discards(file: &OpenFile) -> bool {
    file.access().is_some_and(|access| access.writable())
        && file.ops_as::<crate::dev::mem::Null>().is_some()
}

pub fn openat(personality: Personality, dirfd: i32, path: u64, flags: u32, mode: u32) -> Result {
    let path = read_path(path)?;
    let flags = OpenFlags::decode(personality, flags);
    let fd = with_caller(|caller| vfs().openat(caller, dirfd, &path, flags, mode))?;
    if flags.contains(OpenFlags::O_TRUNC) {
        if let Some(location) = file(fd)?.path() {
            super::attr::unmap_truncated(location);
        }
    }
    Ok(fd as u64)
}

pub fn close(fd: i32) -> Result {
    current().thread().files().close(fd)?;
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
        current.thread().unshare_files();
    }
    current
        .thread()
        .files()
        .close_range(first, last, flags & CLOSE_RANGE_CLOEXEC != 0)?;
    Ok(0)
}

pub fn lseek(fd: i32, offset: i64, whence: u32) -> Result {
    file(fd)?.seek(offset, Whence::from_raw(whence)?)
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
        return write_stat(personality, buf, file.stat());
    }
    let location = with_caller(|caller| vfs().lookup(caller, dirfd, &path, flags))?;
    write_stat(personality, buf, location.stat())
}

pub fn fstat(personality: Personality, fd: i32, buf: u64) -> Result {
    write_stat(personality, buf, file(fd)?.stat())
}

/// The open file an `AT_EMPTY_PATH` call with an empty path names, which
/// may have no path to look up, such as a pipe.
fn descriptor_itself(dirfd: i32, path: &[u8], flags: AtFlags) -> Result<Option<Arc<OpenFile>>> {
    if path.is_empty() && flags.0 & AtFlags::AT_EMPTY_PATH.0 != 0 && dirfd != AT_FDCWD {
        Ok(Some(file(dirfd)?))
    } else {
        Ok(None)
    }
}

pub fn statx(dirfd: i32, path: u64, flags: u32, mask: u32, buf: u64) -> Result {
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
    let path = read_path(path)?;
    let mut statx = match descriptor_itself(dirfd, &path, flags)? {
        Some(file) => file.statx(),
        None => with_caller(|caller| vfs().lookup(caller, dirfd, &path, flags))?.statx(),
    };
    let names = process::user_ns();
    statx.stx_uid = names.shown_uid(statx.stx_uid);
    statx.stx_gid = names.shown_gid(statx.stx_gid);
    mount_ids::show_unique(&mut statx, mask);
    uaccess::write(buf, &statx)?;
    Ok(0)
}

pub fn getdents64(fd: i32, buf: u64, count: u64) -> Result {
    let file = file(fd)?;
    let mut data = vec![0u8; (count as usize).min(IO_CHUNK)];
    let written = file.getdents64(&mut data)?;
    file.listed();
    uaccess::copy_to_user(buf, &data[..written])?;
    Ok(written as u64)
}

pub fn readlinkat(dirfd: i32, path: u64, buf: u64, size: i64) -> Result {
    if size <= 0 {
        return Err(Errno::EINVAL);
    }
    let path = read_path(path)?;
    let location = with_caller(|caller| {
        vfs().lookup(
            caller,
            dirfd,
            &path,
            AtFlags::AT_SYMLINK_NOFOLLOW | AtFlags::AT_EMPTY_PATH,
        )
    })?;
    let target = location.readlink()?;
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
    with_caller(|caller| {
        let to = vfs().lookup(caller, AT_FDCWD, &path, AtFlags::empty())?;
        caller.fs.chdir(caller.cred, to)
    })?;
    Ok(0)
}

pub fn chroot(path: u64) -> Result {
    let path = read_path(path)?;
    with_caller(|caller| {
        let to = vfs().lookup(caller, AT_FDCWD, &path, AtFlags::empty())?;
        caller.fs.chroot(caller.cred, to)
    })?;
    Ok(0)
}

pub fn fchdir(fd: i32) -> Result {
    let to = file(fd)?.path().cloned().ok_or(Errno::ENOTDIR)?;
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
    with_caller(|caller| {
        let location = vfs().lookup(caller, dirfd, &path, flags & !AtFlags::AT_EACCESS)?;
        if flags.contains(AtFlags::AT_EACCESS) {
            location.access(caller.cred, access)
        } else {
            location.access(&caller.cred.for_access(), access)
        }
    })?;
    Ok(0)
}

pub fn fcntl(personality: Personality, fd: i32, cmd: u32, arg: u64) -> Result {
    let files = current().thread().files();
    match FcntlCmd(cmd) {
        FcntlCmd::F_DUPFD => files.dup_min(fd, arg as i32, false).map(|fd| fd as u64),
        FcntlCmd::F_DUPFD_CLOEXEC => files.dup_min(fd, arg as i32, true).map(|fd| fd as u64),
        FcntlCmd::F_GETFD => Ok(u64::from(files.cloexec(fd)?)),
        FcntlCmd::F_SETFD => {
            files.set_cloexec(fd, arg & u64::from(FcntlCmd::FD_CLOEXEC.0) != 0)?;
            Ok(0)
        }
        FcntlCmd::F_GETFL => Ok(files.get(fd)?.flags().encode(personality).into()),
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
            crate::pipe::set_size(&file, arg, privileged).map(|size| size as u64)
        }
        FcntlCmd::F_SETFL => {
            let file = files.get(fd)?;
            let flags = OpenFlags::decode(personality, arg as u32);
            let hides = flags.contains(OpenFlags::O_NOATIME)
                && !file.flags().contains(OpenFlags::O_NOATIME);
            if let (true, Some(location)) = (hides, file.path()) {
                if !location.metadata().owned_by(&process::cred()) {
                    return Err(Errno::EPERM);
                }
            }
            match sigio::set_async(&file, flags.contains(OpenFlags::FASYNC)) {
                // The flag shows, and nothing signals.
                Ok(()) | Err(Errno::ENOTTY) => {}
                Err(err) => return Err(err),
            }
            file.set_status_flags(flags);
            Ok(0)
        }
        command @ (FcntlCmd::F_GETLK
        | FcntlCmd::F_SETLK
        | FcntlCmd::F_SETLKW
        | FcntlCmd::F_OFD_GETLK
        | FcntlCmd::F_OFD_SETLK
        | FcntlCmd::F_OFD_SETLKW) => {
            let flock: Flock = uaccess::read(arg)?;
            if let Some(answer) = locks::fcntl(&files, fd, command, &flock)? {
                uaccess::write(arg, &answer)?;
            }
            Ok(0)
        }
        FcntlCmd::F_SETOWN => {
            let file = files.get(fd)?;
            let pid = arg as i32;
            let owner = match pid {
                0 => Owner::Nobody,
                1.. => owner_process(pid)?,
                _ => owner_group(pid.checked_neg().ok_or(Errno::EINVAL)?)?,
            };
            sigio::set_owner(&file, owner);
            Ok(0)
        }
        FcntlCmd::F_GETOWN => Ok(match sigio::owner(&*files.get(fd)?) {
            Owner::Nobody => 0,
            Owner::Process(pid, _) => process::shown(pid) as u64,
            Owner::Group(pgid) => i64::from(-process::shown(pgid)) as u64,
        }),
        FcntlCmd::F_SETOWN_EX => {
            let file = files.get(fd)?;
            let [kind, pid]: [i32; 2] = uaccess::read(arg)?;
            let owner = match kind {
                F_OWNER_PID | F_OWNER_PGRP if pid == 0 => Owner::Nobody,
                F_OWNER_PID => owner_process(pid)?,
                F_OWNER_PGRP => owner_group(pid)?,
                _ => return Err(Errno::EINVAL),
            };
            sigio::set_owner(&file, owner);
            Ok(0)
        }
        FcntlCmd::F_GETOWN_EX => {
            let owner = match sigio::owner(&*files.get(fd)?) {
                Owner::Nobody => [F_OWNER_PID, 0],
                Owner::Process(pid, _) => [F_OWNER_PID, process::shown(pid)],
                Owner::Group(pgid) => [F_OWNER_PGRP, process::shown(pgid)],
            };
            uaccess::write(arg, &owner)?;
            Ok(0)
        }
        _ => Err(Errno::EINVAL),
    }
}

pub fn flock(fd: i32, operation: u32) -> Result {
    locks::flock(&*file(fd)?, operation)
}

/// The kinds of owner `F_SETOWN_EX` takes, but for a single thread.
const F_OWNER_PID: i32 = 1;
const F_OWNER_PGRP: i32 = 2;

fn owner_process(pid: i32) -> Result<Owner> {
    let process = process::find_here(pid).ok_or(Errno::ESRCH)?;
    Ok(Owner::Process(process.pid(), Arc::downgrade(&process)))
}

fn owner_group(pgid: i32) -> Result<Owner> {
    let pgid = process::named(pgid).ok_or(Errno::ESRCH)?;
    let mut found = false;
    process::for_each(|process| found |= process.group().pgid == pgid);
    found.then_some(Owner::Group(pgid)).ok_or(Errno::ESRCH)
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

/// `memfd_create`: an anonymous regular file in memory, which can be
/// mapped shared and, with `MFD_ALLOW_SEALING`, sealed.
pub fn memfd_create(name: u64, flags: u32) -> Result {
    let known = MemfdFlags::MFD_CLOEXEC
        | MemfdFlags::MFD_ALLOW_SEALING
        | MemfdFlags::MFD_NOEXEC_SEAL
        | MemfdFlags::MFD_EXEC;
    let flags = MemfdFlags(flags);
    if flags.0 & !known.0 != 0 || flags.contains(MemfdFlags::MFD_EXEC | MemfdFlags::MFD_NOEXEC_SEAL)
    {
        return Err(Errno::EINVAL);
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
    Ok(current().thread().files().insert(file, cloexec)? as u64)
}

pub fn dup(fd: i32) -> Result {
    current().thread().files().dup(fd).map(|fd| fd as u64)
}

pub fn dup2(old: i32, new: i32) -> Result {
    current()
        .thread()
        .files()
        .dup2(old, new)
        .map(|fd| fd as u64)
}

pub fn dup3(personality: Personality, old: i32, new: i32, flags: u32) -> Result {
    let flags = OpenFlags::decode(personality, flags);
    current()
        .thread()
        .files()
        .dup3(old, new, flags)
        .map(|fd| fd as u64)
}

pub fn ioctl(fd: i32, cmd: u32, arg: u64) -> Result {
    let files = current().thread().files();
    let file = files.get(fd)?;
    match Ioctl(cmd) {
        Ioctl::FIOCLEX => files.set_cloexec(fd, true).map(|()| 0),
        Ioctl::FIONCLEX => files.set_cloexec(fd, false).map(|()| 0),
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
            sigio::set_async(&file, on != 0).map(|()| 0)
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
    let path = read_path(path)?;
    with_caller(|caller| vfs().mkdirat(caller, dirfd, &path, mode))?;
    Ok(0)
}

pub fn unlinkat(dirfd: i32, path: u64, flags: u32) -> Result {
    let path = read_path(path)?;
    with_caller(|caller| vfs().unlinkat(caller, dirfd, &path, AtFlags(flags)))?;
    Ok(0)
}

pub fn umask(mask: u32) -> Result {
    Ok(current().thread().fs().set_umask(mask).into())
}

/// `pipe2`: a pipe whose read end goes in `fds[0]` and write end in
/// `fds[1]`. `O_DIRECT` (packet mode) is accepted and behaves as a byte
/// stream.
pub fn pipe2(personality: Personality, fds: u64, raw_flags: u32) -> Result {
    let flags = OpenFlags::decode(personality, raw_flags);
    let allowed = OpenFlags::O_CLOEXEC | OpenFlags::O_NONBLOCK | OpenFlags::O_DIRECT;
    if flags.0 & !allowed.0 != 0 {
        return Err(Errno::EINVAL);
    }
    let status = OpenFlags(flags.0 & OpenFlags::O_NONBLOCK.0);
    let cloexec = flags.contains(OpenFlags::O_CLOEXEC);
    let (reader, writer) = crate::pipe::new();
    let reader = OpenFile::anonymous(reader, status | OpenFlags::O_RDONLY)?;
    let writer = OpenFile::anonymous(writer, status | OpenFlags::O_WRONLY)?;
    let files = current().thread().files();
    let read_fd = files.insert(reader, cloexec)?;
    let write_fd = match files.insert(writer, cloexec) {
        Ok(fd) => fd,
        Err(err) => {
            let _ = files.close(read_fd);
            return Err(err);
        }
    };
    if let Err(err) = uaccess::write(fds, &[read_fd, write_fd]) {
        let _ = files.close(read_fd);
        let _ = files.close(write_fd);
        return Err(err);
    }
    Ok(0)
}
