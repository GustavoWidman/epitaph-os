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

fn handle_of(location: &Path, only_identifies: bool) -> Result<Handle> {
    if !only_identifies && !location.filesystem().finds_by_handle() {
        return Err(Errno::EOPNOTSUPP);
    }
    if let Some(handle) = location.inode().handle() {
        return Ok(handle);
    }
    let mut bytes = location.metadata().ino.to_ne_bytes().to_vec();
    bytes.extend_from_slice(&[0; 4]);
    Ok(Handle {
        kind: INO64_GENERATION,
        bytes,
    })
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
        | AtFlags::AT_HANDLE_MNT_ID_UNIQUE;
    if flags & !known != AtFlags::empty() {
        return Err(Errno::EINVAL);
    }
    let path = read_path(path)?;
    let follow = match flags.contains(AtFlags::AT_SYMLINK_FOLLOW) {
        true => AtFlags::empty(),
        false => AtFlags::AT_SYMLINK_NOFOLLOW,
    };
    let lookup = flags & AtFlags::AT_EMPTY_PATH | follow;
    let location = with_caller(|caller| vfs().lookup(caller, dirfd, &path, lookup))?;
    let handle = handle_of(&location, flags.contains(AtFlags::AT_HANDLE_FID))?;
    let mut head: FileHandle = uaccess::read(address)?;
    if head.handle_bytes > HANDLE_MAX {
        return Err(Errno::EINVAL);
    }
    match flags.contains(AtFlags::AT_HANDLE_MNT_ID_UNIQUE) {
        true => uaccess::write(mount_id, &location.mount_id())?,
        false => uaccess::write(mount_id, &(location.mount_id() as i32))?,
    }
    let fits = handle.bytes.len() <= head.handle_bytes as usize;
    head.handle_bytes = handle.bytes.len() as u32;
    if fits {
        head.handle_type = handle.kind;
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
    if !(1..=HANDLE_MAX).contains(&head.handle_bytes) || head.handle_type < 0 {
        return Err(Errno::EINVAL);
    }
    let start = with_caller(|caller| vfs().lookup(caller, mount_fd, b"", AtFlags::AT_EMPTY_PATH))?;
    process::require(Capability::DacReadSearch)?;
    let handle = Handle {
        kind: head.handle_type,
        bytes: uaccess::read_vec(
            address + size_of::<FileHandle>() as u64,
            head.handle_bytes as usize,
        )?,
    };
    let location = vfs().by_handle(&start, &handle)?;
    let flags = OpenFlags::decode(personality, flags);
    let file = with_caller(|caller| vfs().open_at(caller, location, flags))?;
    let files = current().thread().files();
    Ok(files.insert(file, flags.contains(OpenFlags::O_CLOEXEC))? as u64)
}
