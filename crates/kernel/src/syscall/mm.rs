//! The program break and memory mappings.

use alloc::sync::Arc;

use abi::{Errno, MapFlags, ProtFlags};
use vfs::FileType;

use super::Result;
use crate::{
    mm::{
        user::{Backing, FileObject, Placement, Protection, Sharing, VmaName},
        VirtAddr, PAGE_SIZE,
    },
    process::current,
};

pub fn brk(address: u64) -> Result {
    let mm = current().thread().mm();
    Ok(mm
        .with(|space| space.set_brk(VirtAddr::new(address)))
        .as_u64())
}

/// Anonymous mappings, and mappings of a file's pages.
pub fn mmap(address: u64, len: u64, prot: u32, flags: u32, fd: i32, offset: u64) -> Result {
    let flags = MapFlags(flags);
    if len == 0 || !offset.is_multiple_of(PAGE_SIZE as u64) {
        return Err(Errno::EINVAL);
    }
    let sharing = match MapFlags(flags.0 & MapFlags::MAP_TYPE.0) {
        MapFlags::MAP_PRIVATE => Sharing::Private,
        MapFlags::MAP_SHARED | MapFlags::MAP_SHARED_VALIDATE => Sharing::Shared,
        _ => return Err(Errno::EINVAL),
    };
    let at = VirtAddr::new(address);
    let placement = if flags.contains(MapFlags::MAP_FIXED_NOREPLACE) {
        Placement::FixedNoReplace(at)
    } else if flags.contains(MapFlags::MAP_FIXED) {
        Placement::Fixed(at)
    } else if address != 0 {
        Placement::Hint(at)
    } else {
        Placement::Anywhere
    };
    let protection = Protection::from_prot(ProtFlags(prot));
    let len = usize::try_from(len).map_err(|_| Errno::ENOMEM)?;
    let thread = current();
    let mm = thread.thread().mm();
    if flags.contains(MapFlags::MAP_ANONYMOUS) {
        let start = mm.with(|space| {
            space.map(
                placement,
                len,
                protection,
                sharing,
                Backing::Anonymous,
                VmaName::Anonymous,
            )
        })?;
        return Ok(start.as_u64());
    }

    let file = thread.thread().files().get(fd)?;
    let access = file.access().ok_or(Errno::EBADF)?;
    if !access.readable()
        || (sharing == Sharing::Shared
            && protection.contains(Protection::WRITE)
            && !access.writable())
    {
        return Err(Errno::EACCES);
    }
    let location = file.path().ok_or(Errno::ENODEV)?;
    if location.file_type() != FileType::Regular {
        return Err(Errno::ENODEV);
    }
    let object = FileObject::new(location.clone()).ok_or(Errno::ENODEV)?;
    let name = location.name_from(&thread.thread().fs().root());
    let start = mm.with(|space| {
        space.map(
            placement,
            len,
            protection,
            sharing,
            Backing::Object {
                object: Arc::new(object),
                first_page: offset / PAGE_SIZE as u64,
            },
            VmaName::Path(name.into()),
        )
    })?;
    Ok(start.as_u64())
}

pub fn munmap(address: u64, len: u64) -> Result {
    let mm = current().thread().mm();
    mm.with(|space| space.unmap(VirtAddr::new(address), len as usize))?;
    Ok(0)
}

pub fn mprotect(address: u64, len: u64, prot: u32) -> Result {
    let protection = Protection::from_prot(ProtFlags(prot));
    let mm = current().thread().mm();
    mm.with(|space| space.protect(VirtAddr::new(address), len as usize, protection))?;
    Ok(0)
}

/// Advice changes nothing a program can observe here.
pub fn madvise() -> Result {
    Ok(0)
}
