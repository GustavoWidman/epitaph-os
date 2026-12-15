//! The program break and memory mappings.

use alloc::sync::Arc;

use abi::{Advice, Errno, MapFlags, ProtFlags};
use vfs::{FileType, MountFlags};

use super::Result;
use crate::{
    mm::{
        user::{AtFork, Backing, FileObject, Placement, Protection, Sharing, VmaName},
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

/// Anonymous mappings, and mappings of a file's pages. The kernel never
/// drops the pages of a `MAP_DROPPABLE` one, which it may do; only a fork
/// does, as that has to.
pub fn mmap(address: u64, len: u64, prot: u32, flags: u32, fd: i32, offset: u64) -> Result {
    let flags = MapFlags(flags);
    if len == 0 || !offset.is_multiple_of(PAGE_SIZE as u64) {
        return Err(Errno::EINVAL);
    }
    let mut at_fork = AtFork::Keep;
    let sharing = match MapFlags(flags.0 & MapFlags::MAP_TYPE.0) {
        MapFlags::MAP_PRIVATE => Sharing::Private,
        MapFlags::MAP_SHARED | MapFlags::MAP_SHARED_VALIDATE => Sharing::Shared,
        MapFlags::MAP_DROPPABLE if flags.contains(MapFlags::MAP_ANONYMOUS) => {
            let refused = MapFlags::MAP_LOCKED | MapFlags::MAP_HUGETLB | MapFlags::MAP_GROWSDOWN;
            if flags.0 & refused.0 != 0 {
                return Err(Errno::EINVAL);
            }
            at_fork = AtFork::AlwaysWipe;
            Sharing::Private
        }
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
            let start = space.map(
                placement,
                len,
                protection,
                sharing,
                Backing::Anonymous,
                VmaName::Anonymous,
            )?;
            if at_fork != AtFork::Keep {
                space.set_at_fork(start, len, at_fork)?;
            }
            Ok(start)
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
    if protection.contains(Protection::EXEC) && location.mount_flags().contains(MountFlags::NOEXEC)
    {
        return Err(Errno::EPERM);
    }
    let mut object = FileObject::new(file.clone()).ok_or(Errno::ENODEV)?;
    if sharing == Sharing::Shared {
        // A file sealed against writes maps shared only read-only, and
        // can never be made writable by mprotect.
        match object.hold_writes() {
            Ok(()) => {}
            Err(err) if protection.contains(Protection::WRITE) => return Err(err),
            Err(_) => object.read_only(),
        }
    }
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

const MREMAP_MAYMOVE: u32 = 1;
const MREMAP_FIXED: u32 = 2;

pub fn mremap(old: u64, old_len: u64, new_len: u64, flags: u32, new_address: u64) -> Result {
    if flags & !(MREMAP_MAYMOVE | MREMAP_FIXED) != 0
        || (flags & MREMAP_FIXED != 0 && flags & MREMAP_MAYMOVE == 0)
    {
        return Err(Errno::EINVAL);
    }
    let to = if flags & MREMAP_FIXED != 0 {
        Some(Placement::Fixed(VirtAddr::new(new_address)))
    } else if flags & MREMAP_MAYMOVE != 0 {
        Some(Placement::Anywhere)
    } else {
        None
    };
    let old_len = usize::try_from(old_len).map_err(|_| Errno::EINVAL)?;
    let new_len = usize::try_from(new_len).map_err(|_| Errno::ENOMEM)?;
    let mm = current().thread().mm();
    let start = mm.with(|space| space.remap(VirtAddr::new(old), old_len, new_len, to))?;
    Ok(start.as_u64())
}

const MS_ASYNC: u32 = 1;
const MS_INVALIDATE: u32 = 2;
const MS_SYNC: u32 = 4;

/// `msync`: a shared mapping of a tmpfs file is the file's own memory, so
/// there is nothing to write back once the range is known to be mapped.
pub fn msync(address: u64, len: u64, flags: u32) -> Result {
    if !address.is_multiple_of(PAGE_SIZE as u64)
        || flags & !(MS_ASYNC | MS_INVALIDATE | MS_SYNC) != 0
        || flags & (MS_ASYNC | MS_SYNC) == MS_ASYNC | MS_SYNC
    {
        return Err(Errno::EINVAL);
    }
    let end = address
        .checked_add(len.next_multiple_of(PAGE_SIZE as u64))
        .ok_or(Errno::ENOMEM)?;
    let mm = current().thread().mm();
    if !mm.with(|space| space.covers(address, end)) {
        return Err(Errno::ENOMEM);
    }
    Ok(0)
}

/// Only the advice about forks changes anything a program can observe here.
pub fn madvise(address: u64, len: u64, advice: u32) -> Result {
    let at_fork = match Advice(advice) {
        Advice::MADV_WIPEONFORK => AtFork::Wipe,
        Advice::MADV_KEEPONFORK => AtFork::Keep,
        _ => return Ok(0),
    };
    let len = usize::try_from(len).map_err(|_| Errno::EINVAL)?;
    let mm = current().thread().mm();
    mm.with(|space| space.set_at_fork(VirtAddr::new(address), len, at_fork))?;
    Ok(0)
}
