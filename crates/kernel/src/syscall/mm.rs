//! The program break and memory mappings.

use alloc::{sync::Arc, vec::Vec};

use abi::{Errno, MapFlags, ProtFlags};
use vfs::{FileType, MountFlags, OpenFile};

use super::{
    advice::{may_lock, populate_new},
    rw::is_append_only,
    Result,
};
use crate::{
    dev,
    mm::{
        promise,
        user::{
            Backing, FileObject, Placement, Protection, SharedAnonymous, Sharing, Traits, Vma,
            VmaName,
        },
        VirtAddr, PAGE_SIZE,
    },
    netdev::packet,
    perf,
    process::{self, current, may_lock_more, translation::within_reach, with_mm, Mm},
    uring,
};

pub fn brk(address: u64) -> Result {
    let current = current();
    with_mm(|mm| {
        let (old, new, traits) = mm.with_turns(|space| {
            let old = space.brk().as_u64();
            let traits = space.future_traits();
            let more = address.saturating_sub(old);
            let pages = more.div_ceil(PAGE_SIZE as u64);
            let may_grow =
                || promise::may_ask_for(pages) && current.process().may_map(space, pages, true);
            if pages > 0 && !may_grow()
                || traits.contains(Traits::LOCKED) && !may_lock_more(space.locked(), more)
            {
                return (old, old, traits);
            }
            let new = space.set_brk(VirtAddr::new(address)).as_u64();
            (old, new, traits)
        });
        if new > old && comes_at_once(traits) {
            let page = PAGE_SIZE as u64;
            populate_new(mm, old.next_multiple_of(page)..new.next_multiple_of(page));
        }
        Ok(new)
    })
}

/// Whether the pages of a mapping with `traits` are to be in memory before
/// anything touches them.
fn comes_at_once(traits: Traits) -> bool {
    traits.contains(Traits::LOCKED) && !traits.contains(Traits::ON_FAULT)
}

/// The flags that `MAP_SHARED_VALIDATE` knows of.
const KNOWN_FLAGS: MapFlags = MapFlags(
    MapFlags::MAP_TYPE.0
        | MapFlags::MAP_FIXED.0
        | MapFlags::MAP_ANONYMOUS.0
        | MapFlags::MAP_32BIT.0
        | MapFlags::MAP_GROWSDOWN.0
        | MapFlags::MAP_DENYWRITE.0
        | MapFlags::MAP_EXECUTABLE.0
        | MapFlags::MAP_LOCKED.0
        | MapFlags::MAP_NORESERVE.0
        | MapFlags::MAP_POPULATE.0
        | MapFlags::MAP_NONBLOCK.0
        | MapFlags::MAP_STACK.0
        | MapFlags::MAP_HUGETLB.0
        | MapFlags::MAP_FIXED_NOREPLACE.0
        | MapFlags::MAP_UNINITIALIZED.0,
);

/// Where memory goes that the caller names no place for.
pub(super) fn anywhere() -> Placement {
    match current().thread().is_translating() {
        true => Placement::ForTranslator,
        false => Placement::Anywhere,
    }
}

/// Anonymous mappings, and mappings of a file's pages.
pub fn mmap(address: u64, len: u64, prot: u32, flags: u32, fd: i32, offset: u64) -> Result {
    let flags = MapFlags(flags);
    if !offset.is_multiple_of(PAGE_SIZE as u64) {
        return Err(Errno::EINVAL);
    }
    let file = match flags.contains(MapFlags::MAP_ANONYMOUS) {
        true => None,
        false => Some(process::file_to_use(fd)?),
    };
    if len == 0 {
        return Err(Errno::EINVAL);
    }
    // What the mapping gets besides what every new one does.
    let mut asked = Traits::NONE;
    let sharing = match MapFlags(flags.0 & MapFlags::MAP_TYPE.0) {
        MapFlags::MAP_PRIVATE => Sharing::Private,
        MapFlags::MAP_SHARED | MapFlags::MAP_SHARED_VALIDATE => Sharing::Shared,
        MapFlags::MAP_DROPPABLE if flags.contains(MapFlags::MAP_ANONYMOUS) => {
            let refused = MapFlags::MAP_LOCKED | MapFlags::MAP_HUGETLB | MapFlags::MAP_GROWSDOWN;
            if flags.0 & refused.0 != 0 {
                return Err(Errno::EINVAL);
            }
            asked =
                Traits::DROPPABLE | Traits::WIPE_ON_FORK | Traits::DONT_DUMP | Traits::NO_RESERVE;
            Sharing::Private
        }
        _ => return Err(Errno::EINVAL),
    };
    if flags.contains(MapFlags::MAP_GROWSDOWN) {
        if sharing == Sharing::Shared || !flags.contains(MapFlags::MAP_ANONYMOUS) {
            return Err(Errno::EINVAL);
        }
        asked = asked | Traits::GROWS_DOWN;
    }
    if flags.contains(MapFlags::MAP_NORESERVE) {
        asked = asked | Traits::NO_RESERVE;
    }
    let validate = flags & MapFlags::MAP_TYPE == MapFlags::MAP_SHARED_VALIDATE;
    if validate && flags.intersects(!KNOWN_FLAGS) {
        return Err(Errno::EOPNOTSUPP);
    }
    if flags.contains(MapFlags::MAP_HUGETLB) {
        // No page of a larger size was set aside.
        return Err(Errno::ENOMEM);
    }
    let at = VirtAddr::new(address);
    let low = cfg!(target_arch = "x86_64") && flags.contains(MapFlags::MAP_32BIT);
    let placement = if flags.contains(MapFlags::MAP_FIXED_NOREPLACE) {
        within_reach(address, len)?;
        Placement::FixedNoReplace(at)
    } else if flags.contains(MapFlags::MAP_FIXED) {
        within_reach(address, len)?;
        Placement::Fixed(at)
    } else if low {
        Placement::Low(at)
    } else if address != 0 && within_reach(address, len).is_ok() {
        Placement::Hint(at)
    } else {
        anywhere()
    };
    let protection = Protection::from_prot(ProtFlags(prot));
    let len = usize::try_from(len).map_err(|_| Errno::ENOMEM)?;
    let pages = (len as u64).div_ceil(PAGE_SIZE as u64);
    let data = sharing == Sharing::Private && protection.contains(Protection::WRITE);
    // Memory that is shared is asked for whatever may be done with it.
    let is_new = sharing == Sharing::Shared && flags.contains(MapFlags::MAP_ANONYMOUS);
    if (data || is_new) && !asked.contains(Traits::NO_RESERVE) && !promise::may_ask_for(pages) {
        return Err(Errno::ENOMEM);
    }
    let thread = current();
    if flags.contains(MapFlags::MAP_LOCKED) {
        may_lock()?;
        asked = asked | Traits::LOCKED;
    }
    let refused = match asked.contains(Traits::DROPPABLE) {
        true => Traits::LOCK,
        false => Traits::NONE,
    };
    let populate =
        flags.contains(MapFlags::MAP_POPULATE) && !flags.contains(MapFlags::MAP_NONBLOCK);
    let map_in = |mm: &Arc<Mm>, backing, name| {
        mm.may_gain(protection, protection)?;
        let (pages, traits) = mm.with_turns(|space| {
            let traits = space.future_traits().changed(asked, refused);
            if traits.contains(Traits::LOCKED) && !may_lock_more(space.locked(), len as u64) {
                return Err(Errno::EAGAIN);
            }
            let process = thread.process();
            if !process.may_map(space, pages, data) {
                let replaced = match placement {
                    Placement::Fixed(at) => {
                        let end = at.as_u64().saturating_add(len as u64);
                        space.pages_within(at.as_u64()..end, |_| true)
                    }
                    _ => 0,
                };
                if replaced == 0 || !process.may_map(space, pages - replaced, data) {
                    return Err(Errno::ENOMEM);
                }
            }
            let start = space.map(placement, len, protection, sharing, backing, name)?;
            let start = start.as_u64();
            let pages = start..start + (len as u64).next_multiple_of(PAGE_SIZE as u64);
            if asked != Traits::NONE {
                space.give_traits(pages.clone(), asked, refused);
            }
            Ok((pages, traits))
        })?;
        if populate || comes_at_once(traits) {
            populate_new(mm, pages.clone());
        }
        perf::mapped(thread.thread(), mm, pages.clone());
        Ok(pages.start)
    };
    let map = |backing, name| with_mm(|mm| map_in(mm, backing, name));
    let Some(file) = file else {
        return map(Backing::Anonymous, VmaName::Anonymous);
    };
    let access = file.access().ok_or(Errno::EBADF)?;
    if !access.readable()
        || (sharing == Sharing::Shared
            && match access.writable() {
                // Whatever may be done with the mapping now.
                true => is_append_only(&file),
                false => protection.contains(Protection::WRITE),
            })
    {
        return Err(Errno::EACCES);
    }
    let object = match uring::map(&file, offset)? {
        None => packet::map(&file, offset, len)?,
        object => object,
    };
    let object = match object {
        None => perf::map(&file, offset, len, protection.contains(Protection::WRITE))?,
        object => object,
    };
    #[cfg(all(feature = "kcov", target_arch = "x86_64"))]
    let object = match object {
        None => crate::kcov::map(&file, offset)?,
        object => object,
    };
    #[cfg(all(feature = "kvm", target_arch = "x86_64"))]
    let object = match object {
        None => crate::kvm::map(&file, offset)?,
        object => object,
    };
    if let Some(object) = object {
        if sharing != Sharing::Shared {
            return Err(Errno::EINVAL);
        }
        let name = VmaName::Path(file.anonymous_name().into());
        let first_page = 0;
        return map(Backing::Object { object, first_page }, name);
    }
    let location = file.path().ok_or(Errno::ENODEV)?;
    let is_zero = dev::is_zero(location);
    if location.file_type() != FileType::Regular && !is_zero {
        return Err(Errno::ENODEV);
    }
    if protection.contains(Protection::EXEC) && location.mount_flags().contains(MountFlags::NOEXEC)
    {
        return Err(Errno::EPERM);
    }
    // hugetlbfs cannot reserve even one page from an empty pool.
    if location.filesystem_name() == "hugetlbfs" {
        if !offset.is_multiple_of(vfs::tmpfs::HUGE_PAGE_SIZE) {
            return Err(Errno::EINVAL);
        }
        return Err(Errno::ENOMEM);
    }
    let name = location.name_from(&thread.thread().fs().root());
    let name = VmaName::Path(name.into());
    if is_zero {
        // New memory, which only has the name of the device.
        let backing = match sharing == Sharing::Shared && !access.writable() {
            true => Backing::Object {
                object: Arc::new(SharedAnonymous::read_only(pages)),
                first_page: 0,
            },
            false => Backing::Anonymous,
        };
        return map(backing, name);
    }
    let mut object = FileObject::new(file.clone(), sharing == Sharing::Shared)?;
    if sharing == Sharing::Shared {
        if protection.contains(Protection::WRITE) {
            location.check_swap()?;
        }
        // A file sealed against writes maps shared only read-only, and
        // can never be made writable by mprotect.
        match object.hold_writes() {
            Ok(()) => {}
            Err(err) if protection.contains(Protection::WRITE) => return Err(err),
            Err(_) => object.read_only(),
        }
    }
    map(
        Backing::Object {
            object: Arc::new(object),
            first_page: offset / PAGE_SIZE as u64,
        },
        name,
    )
}

pub fn munmap(address: u64, len: u64) -> Result {
    with_mm(|mm| mm.with_turns(|space| space.unmap(VirtAddr::new(address), len as usize)))?;
    Ok(0)
}

/// The bits that `mprotect` takes. No mapping here grows up. `PROT_BTI` and
/// `PROT_MTE` are not among them, for no program finds either feature in
/// `AT_HWCAP2`.
const PROTECTIONS: u32 = ProtFlags::PROT_READ.0
    | ProtFlags::PROT_WRITE.0
    | ProtFlags::PROT_EXEC.0
    | ProtFlags::PROT_SEM.0
    | ProtFlags::PROT_GROWSDOWN.0;

pub fn mprotect(mut address: u64, mut len: u64, prot: u32) -> Result {
    let protection = Protection::from_prot(ProtFlags(prot));
    let down = ProtFlags(prot).contains(ProtFlags::PROT_GROWSDOWN);
    if prot & !PROTECTIONS != 0 && len != 0 {
        return Err(Errno::EINVAL);
    }
    let current = current();
    let mm = current.thread().mm();
    mm.with(|space| {
        if down {
            // Everything from the start of the stack that the address is in.
            let end = address.saturating_add(len);
            let stack = space.vma_at(VirtAddr::new(address));
            let stack = stack.ok_or(Errno::ENOMEM)?;
            if !stack.traits.contains(Traits::GROWS_DOWN) {
                return Err(Errno::EINVAL);
            }
            address = stack.start.as_u64();
            len = end - address;
        }
        if protection.contains(Protection::WRITE) {
            let range = address..address.saturating_add(len);
            let becomes_data = |vma: &Vma| {
                let is_stack = vma.traits.contains(Traits::GROWS_DOWN);
                vma.sharing == Sharing::Private && !is_stack && !vma.is_data()
            };
            let more = space.pages_within(range.clone(), becomes_data);
            if more > 0 && !current.process().may_change(space, more) {
                return Err(Errno::ENOMEM);
            }
            let may_become = |(vma, pages): (&Vma, u64)| {
                !becomes_data(vma)
                    || vma.traits.contains(Traits::NO_RESERVE)
                    || promise::may_ask_for(pages)
            };
            if !space.pieces(range).all(may_become) {
                return Err(Errno::ENOMEM);
            }
        }
        let at = VirtAddr::new(address);
        if mm.exec_gain.bits() != 0 {
            // Up to the first mapping that would gain execution.
            let range = address..address.saturating_add(len);
            let may = |vma: &Vma| mm.may_gain(vma.protection, protection);
            let (end, outcome) = space.reach(range, may);
            if outcome == Err(Errno::EACCES) {
                space.protect(at, (end - address) as usize, protection)?;
                return outcome;
            }
        }
        space.protect(at, len as usize, protection)
    })?;
    if protection.contains(Protection::EXEC) {
        let range = address..address.saturating_add(len);
        perf::mapped(current.thread(), &mm, range);
    }
    Ok(0)
}

/// `mprotect` with a protection key. The hardware has none to give out, so
/// only the key that every page has is there.
pub fn pkey_mprotect(address: u64, len: u64, prot: u32, key: i32) -> Result {
    match key {
        -1 | 0 => mprotect(address, len, prot),
        _ => Err(Errno::EINVAL),
    }
}

const PKEY_ACCESS_MASK: u64 = 3;

pub fn pkey_alloc(flags: u64, rights: u64) -> Result {
    match flags != 0 || rights & !PKEY_ACCESS_MASK != 0 {
        true => Err(Errno::EINVAL),
        false => Err(Errno::ENOSPC),
    }
}

/// `mseal`: nobody changes the mappings of the range any more.
pub fn mseal(address: u64, len: u64, flags: u64) -> Result {
    let page = PAGE_SIZE as u64;
    if flags != 0 || !address.is_multiple_of(page) {
        return Err(Errno::EINVAL);
    }
    let len = len.checked_next_multiple_of(page).ok_or(Errno::EINVAL)?;
    let end = address.checked_add(len).ok_or(Errno::EINVAL)?;
    let mm = current().thread().mm();
    mm.with(|space| {
        if !space.covers(address, end) {
            return Err(Errno::ENOMEM);
        }
        space.change_traits(address..end, Traits::SEALED, Traits::NONE)?;
        Ok(0)
    })
}

const MREMAP_MAYMOVE: u32 = 1;
const MREMAP_FIXED: u32 = 2;
const MREMAP_DONTUNMAP: u32 = 4;

pub fn mremap(old: u64, old_len: u64, new_len: u64, flags: u32, new_address: u64) -> Result {
    let leaves_old = flags & MREMAP_DONTUNMAP != 0;
    let has_address = leaves_old || flags & MREMAP_FIXED != 0;
    if flags & !(MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP) != 0
        || has_address
            && (flags & MREMAP_MAYMOVE == 0 || !new_address.is_multiple_of(PAGE_SIZE as u64))
    {
        return Err(Errno::EINVAL);
    }
    let to = if flags & MREMAP_FIXED != 0 {
        within_reach(new_address, new_len).map_err(|_| Errno::EINVAL)?;
        Some(Placement::Fixed(VirtAddr::new(new_address)))
    } else if leaves_old && new_address != 0 && within_reach(new_address, new_len).is_ok() {
        Some(Placement::Hint(VirtAddr::new(new_address)))
    } else if flags & MREMAP_MAYMOVE != 0 {
        Some(anywhere())
    } else {
        None
    };
    let old_len = usize::try_from(old_len).map_err(|_| Errno::EINVAL)?;
    let new_len = usize::try_from(new_len).map_err(|_| Errno::ENOMEM)?;
    let current = current();
    let mm = current.thread().mm();
    let more = match leaves_old {
        true => new_len as u64,
        false => (new_len as u64).saturating_sub(old_len as u64),
    };
    let (start, locked) = mm.with_turns(|space| {
        let old = VirtAddr::new(old);
        let vma = space.vma_at(old);
        let is = |what: fn(&Vma) -> bool| vma.is_some_and(what);
        let traits = vma.map_or(Traits::NONE, |vma| vma.traits);
        let pages = more.div_ceil(PAGE_SIZE as u64);
        if is(Vma::is_asked_for) && !promise::may_ask_for(pages)
            || pages > 0 && !current.process().may_map(space, pages, is(Vma::is_data))
        {
            return Err(Errno::ENOMEM);
        }
        if traits.contains(Traits::LOCKED) && !may_lock_more(space.locked(), more) {
            return Err(Errno::EAGAIN);
        }
        let start = space.remap(old, old_len, new_len, to, leaves_old)?;
        if start != old && !leaves_old {
            mm.aio.moved(old.as_u64(), start.as_u64());
        }
        Ok((start.as_u64(), comes_at_once(traits)))
    })?;
    if locked && new_len > old_len {
        let end_of = |len: usize| start + (len as u64).next_multiple_of(PAGE_SIZE as u64);
        populate_new(&mm, end_of(old_len)..end_of(new_len));
    }
    Ok(start)
}

/// `remap_file_pages`: the same as mapping another part of the file over a
/// part of a shared mapping of it.
pub fn remap_file_pages(address: u64, len: u64, prot: u64, page: u64) -> Result {
    let start = address & !(PAGE_SIZE as u64 - 1);
    let len = len & !(PAGE_SIZE as u64 - 1);
    let end_page = page.checked_add(len / PAGE_SIZE as u64);
    if prot != 0 || len == 0 || start.checked_add(len).is_none() || end_page.is_none() {
        return Err(Errno::EINVAL);
    }
    with_mm(|mm| mm.with(|space| space.show(VirtAddr::new(start), len as usize, page)))?;
    Ok(0)
}

const MS_ASYNC: u32 = 1;
const MS_INVALIDATE: u32 = 2;
const MS_SYNC: u32 = 4;

/// `msync`: what a shared mapping stores is in the file at once, so all
/// that is left is to make the file's data durable when `MS_SYNC` asks for
/// it. `ENOMEM` for a range that has no end in whole pages.
pub fn msync(address: u64, len: u64, flags: u32) -> Result {
    if !address.is_multiple_of(PAGE_SIZE as u64)
        || flags & !(MS_ASYNC | MS_INVALIDATE | MS_SYNC) != 0
        || flags & (MS_ASYNC | MS_SYNC) == MS_ASYNC | MS_SYNC
    {
        return Err(Errno::EINVAL);
    }
    let end = len
        .checked_next_multiple_of(PAGE_SIZE as u64)
        .and_then(|len| address.checked_add(len))
        .ok_or(Errno::ENOMEM)?;
    let mm = current().thread().mm();
    let mut files: Vec<Arc<OpenFile>> = Vec::new();
    let result = mm.with(|space| {
        space.for_mappings(address..end, |space, piece| {
            let vma = space.vma_at(VirtAddr::new(piece.start)).expect("a mapping");
            if flags & MS_INVALIDATE != 0 && vma.traits.contains(Traits::LOCKED) {
                return Err(Errno::EBUSY);
            }
            let Backing::Object { object, .. } = &vma.backing else {
                return Ok(());
            };
            let shared = vma.sharing == Sharing::Shared;
            let Some(file) = object.open_file().filter(|_| shared) else {
                return Ok(());
            };
            if flags & MS_SYNC != 0 && !files.iter().any(|known| Arc::ptr_eq(known, file)) {
                files.push(file.clone());
            }
            Ok(())
        })
    });
    for file in files {
        file.fsync(true)?;
    }
    result.map(|()| 0)
}
