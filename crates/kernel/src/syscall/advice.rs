//! Advice about memory, memory that must stay, and what of it is there.

use alloc::{sync::Arc, vec::Vec};
use core::ops::Range;

use abi::{Errno, Madvise};
use cred::Capability;
use vfs::Access as FileAccess;

use super::{between_steps, Result};
use crate::{
    mm::{
        user::{Access, AddressSpace, Advice, Backing, Fault, MemoryObject, Sharing, Traits, Vma},
        VirtAddr, PAGE_SIZE, USER_END,
    },
    process::{self, capable, cred, current, may_lock_more, with_mm, Mm, RLIMIT_MEMLOCK},
    uaccess,
};

const PAGE: u64 = PAGE_SIZE as u64;
/// How many bytes one hold of an address space's lock brings into memory.
const STEP: u64 = 32 * PAGE;
/// How many bytes one hold of an address space's lock guards.
const GUARDED_STEP: u64 = 512 * PAGE;

/// What a call to `madvise` asks for.
enum Request {
    Advise(Advice),
    /// Bring every page in, ready for the access.
    Populate(Access),
    WillNeed,
    /// Take the pages out of the file or the shared memory.
    Remove,
}

impl Request {
    /// `EINVAL` for what Linux does not know, and for what takes pages of
    /// more than one size or has pages that are alike merged.
    fn decode(advice: u32) -> Result<Request> {
        let keep = |add, remove| Request::Advise(Advice::Keep { add, remove });
        Ok(match Madvise(advice) {
            Madvise::MADV_NORMAL => keep(Traits::NONE, Traits::RANDOM | Traits::SEQUENTIAL),
            Madvise::MADV_RANDOM => keep(Traits::RANDOM, Traits::SEQUENTIAL),
            Madvise::MADV_SEQUENTIAL => keep(Traits::SEQUENTIAL, Traits::RANDOM),
            Madvise::MADV_DONTFORK => keep(Traits::DONT_FORK, Traits::NONE),
            Madvise::MADV_DOFORK => keep(Traits::NONE, Traits::DONT_FORK),
            Madvise::MADV_HUGEPAGE => keep(Traits::HUGE, Traits::NO_HUGE),
            Madvise::MADV_NOHUGEPAGE => keep(Traits::NO_HUGE, Traits::HUGE),
            Madvise::MADV_DONTDUMP => keep(Traits::DONT_DUMP, Traits::NONE),
            Madvise::MADV_DODUMP => keep(Traits::NONE, Traits::DONT_DUMP),
            Madvise::MADV_WIPEONFORK => keep(Traits::WIPE_ON_FORK, Traits::NONE),
            Madvise::MADV_KEEPONFORK => keep(Traits::NONE, Traits::WIPE_ON_FORK),
            Madvise::MADV_DONTNEED => Request::Advise(Advice::Discard { locked: false }),
            Madvise::MADV_DONTNEED_LOCKED => Request::Advise(Advice::Discard { locked: true }),
            Madvise::MADV_FREE => Request::Advise(Advice::Free),
            Madvise::MADV_COLD => Request::Advise(Advice::Cold),
            Madvise::MADV_PAGEOUT => Request::Advise(Advice::PageOut),
            Madvise::MADV_GUARD_INSTALL => Request::Advise(Advice::Guard),
            Madvise::MADV_GUARD_REMOVE => Request::Advise(Advice::Unguard),
            Madvise::MADV_POPULATE_READ => Request::Populate(Access::Read),
            Madvise::MADV_POPULATE_WRITE => Request::Populate(Access::Write),
            Madvise::MADV_WILLNEED => Request::WillNeed,
            Madvise::MADV_REMOVE => Request::Remove,
            _ => return Err(Errno::EINVAL),
        })
    }
}

pub fn madvise(address: u64, len: u64, advice: u32) -> Result {
    with_mm(|mm| advise(mm, address, len, advice)).map(|()| 0)
}

/// Whether `advice` changes nothing that a program can tell by reading its
/// memory.
pub(super) fn is_harmless(advice: u32) -> bool {
    matches!(
        Madvise(advice),
        Madvise::MADV_COLD | Madvise::MADV_PAGEOUT | Madvise::MADV_WILLNEED
    )
}

pub(super) fn advise(mm: &Mm, address: u64, len: u64, advice: u32) -> Result<()> {
    let request = Request::decode(advice)?;
    if !address.is_multiple_of(PAGE) {
        return Err(Errno::EINVAL);
    }
    let range = whole_pages(address, len)?;
    if range.is_empty() {
        return Ok(());
    }
    match request {
        Request::Advise(Advice::Guard) => guard(mm, range)?,
        Request::Advise(advice) => mm.advise(range, advice)?,
        Request::Populate(access) => {
            populate(mm, range, |space, page| space.handle_fault(page, access))?.map_err(
                |fault| match fault {
                    Fault::Unmapped | Fault::OutOfMemory => Errno::ENOMEM,
                    Fault::Forbidden => Errno::EINVAL,
                    Fault::Bus | Fault::Missing => Errno::EFAULT,
                },
            )?
        }
        Request::WillNeed => {
            let (parts, result) = objects(mm, range, |_, _| Ok(()));
            for (object, pages) in parts {
                object.will_need(pages);
            }
            result?;
        }
        Request::Remove => {
            let (parts, result) = objects(mm, range, may_remove);
            for (object, pages) in parts {
                object.punch(pages.clone())?;
                process::for_each_mm(|mm| {
                    mm.with(|space| space.punched(&object, pages.clone()));
                });
            }
            result?;
        }
    }
    Ok(())
}

/// `PR_SET_VMA_ANON_NAME`: `maps` shows the anonymous memory of a range with
/// the string at `name`, or without a name again if that is 0.
pub(super) fn name(address: u64, len: u64, name: u64) -> Result {
    /// The most bytes of a name, with the NUL at its end.
    const MOST: usize = 80;
    let name = match name {
        0 => None,
        name => Some(match uaccess::read_c_string(name, MOST) {
            Err(Errno::ENAMETOOLONG) => return Err(Errno::EINVAL),
            read => read?,
        }),
    };
    let is_shown = |byte: &u8| matches!(byte, b' '..=b'~') && !br"\`$[]".contains(byte);
    if !name.iter().flatten().all(is_shown) || !address.is_multiple_of(PAGE) {
        return Err(Errno::EINVAL);
    }
    let range = whole_pages(address, len)?;
    if !range.is_empty() {
        with_mm(|mm| mm.with(|space| space.rename(range, name.as_deref())))?;
    }
    Ok(0)
}

/// The pages that `len` bytes from `start`, which begins one, touch.
fn whole_pages(start: u64, len: u64) -> Result<Range<u64>> {
    let len = len.checked_next_multiple_of(PAGE).ok_or(Errno::EINVAL)?;
    let end = start.checked_add(len).ok_or(Errno::EINVAL)?;
    Ok(start..end)
}

/// The pages of objects behind `range`, up to the first mapping that
/// `check` fails for, and how that went.
type Parts = Vec<(Arc<dyn MemoryObject>, Range<u64>)>;

fn objects(
    mm: &Mm,
    range: Range<u64>,
    check: impl Fn(&AddressSpace, &Range<u64>) -> Result<()>,
) -> (Parts, Result<()>) {
    let mut parts = Vec::new();
    let result = mm.with(|space| {
        space.for_mappings(range, |space, piece| {
            check(space, &piece)?;
            parts.extend(space.object_pages(&piece));
            Ok(())
        })
    });
    (parts, result)
}

/// Whether `MADV_REMOVE` may take the pages of `piece`, a part of one
/// mapping: those of a file or of shared memory that the mapping may
/// write.
fn may_remove(space: &AddressSpace, piece: &Range<u64>) -> Result<()> {
    let vma = space.vma_at(VirtAddr::new(piece.start)).expect("a mapping");
    if vma.is_anonymous() || vma.traits.contains(Traits::LOCKED) {
        return Err(Errno::EINVAL);
    }
    if vma.sharing != Sharing::Shared || !vma.writable() {
        return Err(Errno::EACCES);
    }
    Ok(())
}

/// Guards the pages of `range`, as far as it is mapped. Every one takes an
/// entry, also where the program never had a page, so this lets go of the
/// address space at times, and ends early for a process that does.
fn guard(mm: &Mm, range: Range<u64>) -> Result<()> {
    let mut at = range.start;
    let mut hole = false;
    while at < range.end {
        between_steps()?;
        at = mm.with(|space| {
            let vma = space.mapping_from(VirtAddr::new(at));
            let vma = vma.ok_or(Errno::ENOMEM)?;
            let start = vma.start.as_u64().max(at);
            let end = vma.end.as_u64().min(range.end);
            hole |= start > at;
            if start >= end {
                return Ok(range.end);
            }
            let end = end.min(start.saturating_add(GUARDED_STEP));
            space.advise(start..end, Advice::Guard)?;
            Ok(end)
        })?;
    }
    match hole {
        true => Err(Errno::ENOMEM),
        false => Ok(()),
    }
}

/// Calls `bring_in` for every page of `range`, until one fails. Lets go of
/// the address space every few pages. The outer error is what keeps the
/// calling thread from going on.
fn populate(
    mm: &Mm,
    range: Range<u64>,
    bring_in: impl Fn(&mut AddressSpace, VirtAddr) -> core::result::Result<(), Fault>,
) -> Result<core::result::Result<(), Fault>> {
    let mut at = range.start;
    while at < range.end {
        between_steps()?;
        let end = range.end.min(at + STEP);
        let result = mm.with_faults(|space| {
            while at < end {
                bring_in(space, VirtAddr::new(at))?;
                at += PAGE;
            }
            Ok(())
        });
        if result.is_err() {
            return Ok(result);
        }
    }
    Ok(Ok(()))
}

/// Brings the pages of a new mapping in, as far as that works.
pub(super) fn populate_new(mm: &Mm, range: Range<u64>) {
    let _ = populate(mm, range, AddressSpace::bring_in);
}

/// `EPERM` for a caller that may lock no memory at all.
pub(super) fn may_lock() -> Result<()> {
    let limit = current().process().soft_limit(RLIMIT_MEMLOCK);
    match limit != 0 || capable(Capability::IpcLock) {
        true => Ok(()),
        false => Err(Errno::EPERM),
    }
}

const MLOCK_ONFAULT: u32 = 1;

/// The pages that the `len` bytes at `address` are in.
fn pages_around(address: u64, len: u64) -> Result<Range<u64>> {
    let start = address & !(PAGE - 1);
    let len = len.checked_add(address - start).ok_or(Errno::EINVAL)?;
    whole_pages(start, len)
}

pub fn mlock(address: u64, len: u64, flags: u32) -> Result {
    if flags & !MLOCK_ONFAULT != 0 {
        return Err(Errno::EINVAL);
    }
    may_lock()?;
    let range = pages_around(address, len)?;
    let traits = match flags & MLOCK_ONFAULT != 0 {
        true => Traits::LOCK,
        false => Traits::LOCKED,
    };
    let mm = current().thread().mm();
    mm.with(|space| {
        let is_locked = |vma: &Vma| vma.traits.contains(Traits::LOCKED);
        let others = space.locked() - space.pages_within(range.clone(), is_locked) * PAGE;
        if !may_lock_more(others, range.end - range.start) {
            return Err(Errno::ENOMEM);
        }
        change_lock(space, range.clone(), traits)
    })?;
    populate(&mm, range, AddressSpace::bring_in)?.map_err(|fault| match fault {
        Fault::OutOfMemory => Errno::EAGAIN,
        _ => Errno::ENOMEM,
    })?;
    Ok(0)
}

pub fn munlock(address: u64, len: u64) -> Result {
    let range = pages_around(address, len)?;
    let mm = current().thread().mm();
    mm.with(|space| change_lock(space, range, Traits::NONE))?;
    Ok(0)
}

/// Has the mappings in `range` locked as `traits` says, up to the first hole,
/// which is an error.
fn change_lock(space: &mut AddressSpace, range: Range<u64>, traits: Traits) -> Result<()> {
    let (end, outcome) = space.reach(range.clone(), |_| Ok(()));
    space.change_traits(range.start..end, traits, Traits::LOCK)?;
    outcome
}

const MCL_CURRENT: u32 = 1;
const MCL_FUTURE: u32 = 2;
const MCL_ONFAULT: u32 = 4;

pub fn mlockall(flags: u32) -> Result {
    let known = MCL_CURRENT | MCL_FUTURE | MCL_ONFAULT;
    if flags & !known != 0 || flags & (MCL_CURRENT | MCL_FUTURE) == 0 {
        return Err(Errno::EINVAL);
    }
    may_lock()?;
    let traits = match flags & MCL_ONFAULT != 0 {
        true => Traits::LOCK,
        false => Traits::LOCKED,
    };
    let mm = current().thread().mm();
    let mapped: Vec<Range<u64>> = mm.with(|space| {
        let mapped: Vec<Range<u64>> = space
            .vmas()
            .map(|vma| vma.start.as_u64()..vma.end.as_u64())
            .collect();
        let size = mapped.iter().map(|range| range.end - range.start).sum();
        if flags & MCL_CURRENT != 0 && !may_lock_more(0, size) {
            return Err(Errno::ENOMEM);
        }
        space.set_future_traits(match flags & MCL_FUTURE != 0 {
            true => traits,
            false => Traits::NONE,
        });
        if flags & MCL_CURRENT == 0 {
            return Ok(Vec::new());
        }
        space.change_traits(0..USER_END, traits, Traits::LOCK)?;
        Ok(mapped)
    })?;
    for range in mapped {
        // As on Linux, what cannot come in does not fail the call.
        let _ = populate(&mm, range, AddressSpace::bring_in)?;
    }
    Ok(0)
}

pub fn munlockall() -> Result {
    let mm = current().thread().mm();
    mm.with(|space| {
        space.set_future_traits(Traits::NONE);
        space.change_traits(0..USER_END, Traits::NONE, Traits::LOCK)
    })?;
    Ok(0)
}

/// Whether the caller may learn which pages of `vma` are in memory. Those of
/// a file tell what others read of it, so it takes an owner or a writer of
/// the file.
fn may_see_cached(vma: &Vma) -> bool {
    let Backing::Object { object, .. } = &vma.backing else {
        return true;
    };
    object.file().is_none_or(|file| {
        let cred = cred();
        file.metadata().uid == cred.fsuid
            || cred.capable(Capability::Fowner)
            || file.access(&cred, FileAccess::WRITE).is_ok()
    })
}

/// How many pages `mincore` looks at before it writes what it found.
const LOOK: u64 = 4096;

/// `mincore`: a byte for each page, whose lowest bit says whether the page
/// is in memory. `ENOMEM` at a hole, with the bytes of the pages before it.
pub fn mincore(address: u64, len: u64, vector: u64) -> Result {
    if !address.is_multiple_of(PAGE) {
        return Err(Errno::EINVAL);
    }
    let end = address
        .checked_add(len)
        .filter(|&end| end <= USER_END)
        .ok_or(Errno::ENOMEM)?
        .next_multiple_of(PAGE);
    let mm = current().thread().mm();
    let mut pages = Vec::new();
    let mut at = address;
    while at < end {
        between_steps()?;
        let part = at..end.min(at + LOOK * PAGE);
        pages.clear();
        let outcome = mm.with(|space| {
            let (end, outcome) = space.reach(part.clone(), |_| Ok(()));
            space.for_mappings(part.start..end, |space, piece| {
                let vma = space.vma_at(VirtAddr::new(piece.start)).expect("a mapping");
                match may_see_cached(vma) {
                    true => space.in_memory(piece, &mut pages),
                    false => {
                        let count = (piece.end - piece.start) / PAGE;
                        pages.resize(pages.len() + count as usize, 1);
                    }
                }
                Ok(())
            })?;
            outcome
        });
        uaccess::copy_to_user(vector + (at - address) / PAGE, &pages)?;
        outcome?;
        at = part.end;
    }
    Ok(0)
}
