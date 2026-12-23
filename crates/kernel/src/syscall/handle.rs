//! `name_to_handle_at` and `open_by_handle_at`: files by what their
//! filesystem calls them rather than by a name.

use abi::{AtFlags, Errno, FileHandle, OpenFlags, Personality};
use cred::Capability;
use vfs::{Handle, Path};

use super::{mount_ids, read_path, with_caller, Result};
use crate::{fs::vfs, pidfd::PidFd, process, uaccess};

/// `MAX_HANDLE_SZ`.
const HANDLE_MAX: u32 = 128;
/// `FILEID_INO64_GEN`: an inode number and a generation, which the kernel
/// gives a file whose filesystem finds none by its handle.
const INO64_GENERATION: i32 = 0x81;
/// `FILEID_INVALID`, for a handle that does not fit.
const INVALID: i32 = 0xff;
/// `FD_PIDFS_ROOT`: where the files are that pidfds name.
const PIDFS_ROOT: i32 = -10002;

/// What a pidfd can be opened with.
const PIDFD_FLAGS: OpenFlags = OpenFlags(
    OpenFlags::O_ACCMODE.0
        | OpenFlags::O_NONBLOCK.0
        | OpenFlags::O_CLOEXEC.0
        | OpenFlags::O_EXCL.0
        | OpenFlags::O_LARGEFILE.0,
);

/// The bits of the type that belong to the filesystem.
const KIND: i32 = 0xffff;
/// `FILEID_IS_CONNECTABLE`: what it opens must be under the directory that
/// it is opened with.
const CONNECTABLE: i32 = 0x10000;
/// `FILEID_IS_DIR`, which only connectable handles say.
const DIRECTORY: i32 = 0x20000;

/// A handle that tells `location` from other files, whether or not its
/// filesystem finds files by theirs.
fn handle_of(location: &Path) -> Handle {
    let handle = location.inode().handle();
    handle.unwrap_or_else(|| numbered(location.metadata().ino))
}

fn numbered(inode: u64) -> Handle {
    let mut bytes = inode.to_ne_bytes().to_vec();
    bytes.extend_from_slice(&[0; 4]);
    Handle {
        kind: INO64_GENERATION,
        bytes,
    }
}

pub fn name_to_handle_at(
    dirfd: i32,
    path: u64,
    address: u64,
    mount_id: u64,
    flags: AtFlags,
) -> Result {
    let known = AtFlags::AT_SYMLINK_FOLLOW
        | AtFlags::AT_EMPTY_PATH
        | AtFlags::AT_HANDLE_FID
        | AtFlags::AT_HANDLE_MNT_ID_UNIQUE
        | AtFlags::AT_HANDLE_CONNECTABLE;
    let connectable = flags.contains(AtFlags::AT_HANDLE_CONNECTABLE);
    if flags & !known != AtFlags::empty()
        || connectable && flags.intersects(AtFlags::AT_HANDLE_FID | AtFlags::AT_EMPTY_PATH)
    {
        return Err(Errno::EINVAL);
    }
    let unique = flags.contains(AtFlags::AT_HANDLE_MNT_ID_UNIQUE);
    let only_tells = flags.contains(AtFlags::AT_HANDLE_FID);
    let path = read_path(path)?;
    if path.is_empty() && flags.contains(AtFlags::AT_EMPTY_PATH) && dirfd >= 0 {
        let file = process::file(dirfd)?;
        if file.path().is_none() {
            let handle = match file.ops_as::<PidFd>() {
                Some(pidfd) => pidfd.handle(),
                None if only_tells => numbered(file.stat().ino),
                None => return Err(Errno::EOPNOTSUPP),
            };
            return give(address, &handle, || write_mount_id(mount_id, 0, unique));
        }
    }
    let follow = match flags.contains(AtFlags::AT_SYMLINK_FOLLOW) {
        true => AtFlags::empty(),
        false => AtFlags::AT_SYMLINK_NOFOLLOW,
    };
    let lookup = flags & AtFlags::AT_EMPTY_PATH | follow;
    let location = with_caller(|caller| vfs().lookup(caller, dirfd, &path, lookup))?;
    if !only_tells && !location.filesystem().finds_by_handle(connectable) {
        return Err(Errno::EOPNOTSUPP);
    }
    let mut handle = match connectable {
        true => vfs().connectable_handle(&location).ok_or(Errno::ESTALE)?,
        false => handle_of(&location),
    };
    handle.kind |= match (connectable, location.is_dir()) {
        (false, _) => 0,
        (true, true) => CONNECTABLE | DIRECTORY,
        (true, false) => CONNECTABLE,
    };
    give(address, &handle, || {
        write_mount_id(mount_id, location.mount_id(), unique)
    })
}

fn write_mount_id(address: u64, id: u64, unique: bool) -> Result<()> {
    match unique {
        true => uaccess::write(address, &mount_ids::unique(id)),
        false => uaccess::write(address, &(id as i32)),
    }
}

/// Writes `handle` to the `struct file_handle` at `address`, or only how long
/// it is if there is no room for it.
fn give(address: u64, handle: &Handle, write_mount_id: impl FnOnce() -> Result<()>) -> Result {
    let mut head: FileHandle = uaccess::read(address)?;
    if head.handle_bytes > HANDLE_MAX {
        return Err(Errno::EINVAL);
    }
    write_mount_id()?;
    let fits = handle.bytes.len() <= head.handle_bytes as usize;
    head.handle_bytes = handle.bytes.len() as u32;
    head.handle_type = if fits { handle.kind } else { INVALID };
    if fits {
        uaccess::copy_to_user(address + size_of::<FileHandle>() as u64, &handle.bytes)?;
    }
    uaccess::write(address, &head)?;
    match fits {
        true => Ok(0),
        false => Err(Errno::EOVERFLOW),
    }
}

pub fn open_by_handle_at(
    personality: Personality,
    mount_fd: i32,
    address: u64,
    flags: u32,
) -> Result {
    let head: FileHandle = uaccess::read(address)?;
    if !(1..=HANDLE_MAX).contains(&head.handle_bytes)
        || head.handle_type & !(KIND | CONNECTABLE | DIRECTORY) != 0
    {
        return Err(Errno::EINVAL);
    }
    let read_handle = || -> Result<Handle> {
        let bytes = address + size_of::<FileHandle>() as u64;
        Ok(Handle {
            kind: head.handle_type & KIND,
            bytes: uaccess::read_vec(bytes, head.handle_bytes as usize)?,
        })
    };
    let flags = OpenFlags::decode(personality, flags);
    let names_pidfds =
        mount_fd == PIDFS_ROOT || mount_fd >= 0 && process::file(mount_fd)?.is_ops::<PidFd>();
    if names_pidfds {
        if flags.intersects(!PIDFD_FLAGS) {
            return Err(Errno::EINVAL);
        }
        // Whoever can see the process may have a pidfd of it.
        let pidfd = PidFd::by_handle(&read_handle()?).ok_or(Errno::ESTALE)?;
        let close_on_exec = flags.contains(OpenFlags::O_CLOEXEC);
        let file = pidfd.open(flags & (OpenFlags::O_NONBLOCK | OpenFlags::O_EXCL))?;
        return Ok(process::install(file, close_on_exec)? as u64);
    }
    let start = with_caller(|caller| vfs().lookup(caller, mount_fd, b"", AtFlags::AT_EMPTY_PATH));
    if matches!(start, Err(Errno::EBADF)) {
        return Err(Errno::EBADF);
    }
    process::require(Capability::DacReadSearch)?;
    // A descriptor without a location, such as a pipe, has no files to find.
    let start = start.map_err(|_| Errno::ESTALE)?;
    let handle = read_handle()?;
    let location = vfs().by_handle(&start, &handle).map_err(|err| match err {
        Errno::ENOMEM => Errno::ENOMEM,
        _ => Errno::ESTALE,
    })?;
    if head.handle_type & DIRECTORY != 0 && !location.is_dir()
        || head.handle_type & CONNECTABLE != 0 && !location.is_under(&start)
    {
        return Err(Errno::ESTALE);
    }
    let fd = process::install_with(flags.contains(OpenFlags::O_CLOEXEC), || {
        with_caller(|caller| vfs().open_at(caller, location, flags))
    })?;
    Ok(fd as u64)
}
