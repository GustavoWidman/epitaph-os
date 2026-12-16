//! `name_to_handle_at` and `open_by_handle_at`: files by what their
//! filesystem calls them rather than by a name.

use abi::{AtFlags, Errno, FileHandle, OpenFlags, Personality};
use cred::Capability;
use vfs::{Handle, Path};

use super::{read_path, with_caller, Result};
use crate::{
    fs::vfs,
    process::{self, current},
    uaccess,
};

/// `MAX_HANDLE_SZ`.
const HANDLE_MAX: u32 = 128;
/// `FILEID_INO64_GEN`: an inode number and a generation, which the kernel
/// gives a file whose filesystem finds none by its handle.
const INO64_GENERATION: i32 = 0x81;
/// `FILEID_INVALID`, for a handle that does not fit.
const INVALID: i32 = 0xff;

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
    if let Some(handle) = location.inode().handle() {
        return handle;
    }
    let mut bytes = location.metadata().ino.to_ne_bytes().to_vec();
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
    let path = read_path(path)?;
    let follow = match flags.contains(AtFlags::AT_SYMLINK_FOLLOW) {
        true => AtFlags::empty(),
        false => AtFlags::AT_SYMLINK_NOFOLLOW,
    };
    let lookup = flags & AtFlags::AT_EMPTY_PATH | follow;
    let location = with_caller(|caller| vfs().lookup(caller, dirfd, &path, lookup))?;
    if !flags.contains(AtFlags::AT_HANDLE_FID)
        && !location.filesystem().finds_by_handle(connectable)
    {
        return Err(Errno::EOPNOTSUPP);
    }
    let mut head: FileHandle = uaccess::read(address)?;
    if head.handle_bytes > HANDLE_MAX {
        return Err(Errno::EINVAL);
    }
    let handle = match connectable {
        true => vfs().connectable_handle(&location).ok_or(Errno::ESTALE)?,
        false => handle_of(&location),
    };
    match flags.contains(AtFlags::AT_HANDLE_MNT_ID_UNIQUE) {
        true => uaccess::write(mount_id, &location.mount_id())?,
        false => uaccess::write(mount_id, &(location.mount_id() as i32))?,
    }
    let fits = handle.bytes.len() <= head.handle_bytes as usize;
    head.handle_bytes = handle.bytes.len() as u32;
    head.handle_type = match (fits, connectable) {
        (false, _) => INVALID,
        (true, false) => handle.kind,
        (true, true) if location.is_dir() => handle.kind | CONNECTABLE | DIRECTORY,
        (true, true) => handle.kind | CONNECTABLE,
    };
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
    let start = with_caller(|caller| vfs().lookup(caller, mount_fd, b"", AtFlags::AT_EMPTY_PATH));
    if matches!(start, Err(Errno::EBADF)) {
        return Err(Errno::EBADF);
    }
    process::require(Capability::DacReadSearch)?;
    // A descriptor without a location, such as a pipe, has no files to find.
    let start = start.map_err(|_| Errno::ESTALE)?;
    let handle = Handle {
        kind: head.handle_type & KIND,
        bytes: uaccess::read_vec(
            address + size_of::<FileHandle>() as u64,
            head.handle_bytes as usize,
        )?,
    };
    let location = vfs().by_handle(&start, &handle).map_err(|err| match err {
        Errno::ENOMEM => Errno::ENOMEM,
        _ => Errno::ESTALE,
    })?;
    if head.handle_type & DIRECTORY != 0 && !location.is_dir()
        || head.handle_type & CONNECTABLE != 0 && !location.is_under(&start)
    {
        return Err(Errno::ESTALE);
    }
    let flags = OpenFlags::decode(personality, flags);
    let file = with_caller(|caller| vfs().open_at(caller, location, flags))?;
    let files = current().thread().files();
    Ok(files.insert(file, flags.contains(OpenFlags::O_CLOEXEC))? as u64)
}
