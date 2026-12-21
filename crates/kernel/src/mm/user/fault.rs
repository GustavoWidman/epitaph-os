use alloc::sync::Arc;
use core::{ops::Range, ptr};

use ::swap::Entry as SwapEntry;
use cgroup::memory::Kind;

use super::{
    layout::STACK_GUARD,
    object::{copy_frame, is_guard, shared_ref, zero_page},
    page_flags, page_floor, AddressSpace, Backing, From, MemoryObject, Missing, Need, Protection,
    Resident, Sharing, Traits, Vma, MMAP_MIN,
};
use crate::{
    cgroup::memory,
    mm::{
        frame::{self, Purpose},
        paging::{self, LeafTable, Mapping, PageFlags},
        swap::{self, Claim, Found},
        tlb::{self, Scope},
        PhysAddr, VirtAddr, PAGE_SIZE,
    },
    process::may_grow_stack,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
    Execute,
}

/// Why a fault could not be resolved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// No mapping covers the address: `SIGSEGV` with `SEGV_MAPERR`.
    Unmapped,
    /// The mapping forbids the access: `SIGSEGV` with `SEGV_ACCERR`.
    Forbidden,
    /// The backing object has no page there: `SIGBUS`.
    Bus,
    OutOfMemory,
    /// The backing object's page is not in memory, and reading it may
    /// sleep, which a fault under the address space's lock must not. The
    /// [`Outcome`] says which one, or [`AddressSpace::take_missing`]; the
    /// caller loads it with the lock dropped and tries again.
    Missing,
}

/// What a fault brought and took, and what it could not do.
#[derive(Default)]
pub struct Outcome {
    pub(super) come: Resident,
    pub(super) gone: Resident,
    /// For [`Fault::Missing`], or for after a fault that was resolved.
    pub missing: Option<Missing>,
}

impl AddressSpace {
    /// Resolves a page fault at `addr`: maps the zero page or a new zeroed
    /// page, a page of the backing object, or a private copy of a
    /// copy-on-write page. A fault some earlier call already resolved
    /// succeeds without a change.
    pub fn handle_fault(&mut self, addr: VirtAddr, access: Access) -> Result<(), Fault> {
        self.resolve_alone(addr, access, true).map(|_| ())
    }

    /// What everyone who maps the byte at `addr` knows it by if its mapping
    /// is shared, faulting it in: an object and a place in it. `None` if it is
    /// private, and `EFAULT` if nobody may read there.
    pub fn shared_place(&mut self, addr: VirtAddr) -> Result<Option<(usize, u64)>, abi::Errno> {
        let frame = self.resolve_alone(addr, Access::Read, true);
        let frame = frame.map_err(|_| abi::Errno::EFAULT)?;
        let offset = addr.as_u64() % PAGE_SIZE as u64;
        let is_shared = |vma: &&Vma| vma.sharing == Sharing::Shared;
        Ok(self.vma_at(addr).filter(is_shared).map(|vma| {
            // The frames of what is not on a disk stay the same.
            let in_memory = (0, frame.as_u64() + offset);
            let Backing::Object { object, first_page } = &vma.backing else {
                return in_memory;
            };
            match object.inode().filter(|_| object.tracks_writes()) {
                Some(inode) => {
                    let start = addr.as_u64() - vma.start.as_u64();
                    let inode = Arc::as_ptr(inode).cast::<()>() as usize;
                    (inode, first_page * PAGE_SIZE as u64 + start)
                }
                None => in_memory,
            }
        }))
    }

    /// Makes the stack above `addr` reach down to it, unless that is more
    /// than the calling process may have or too close to what is below.
    #[cold]
    fn grow_stack(&mut self, addr: VirtAddr) -> Result<(), Fault> {
        let page = page_floor(addr.as_u64());
        let (&start, stack) = self.vmas.range(page..).next().ok_or(Fault::Unmapped)?;
        let traits = stack.traits;
        if !traits.contains(Traits::GROWS_DOWN) || page < MMAP_MIN {
            return Err(Fault::Unmapped);
        }
        if let Some((_, below)) = self.vmas.range(..page).next_back() {
            let guards = below.protection == Protection::NONE;
            let is_stack = below.traits.contains(Traits::GROWS_DOWN);
            if page - below.end.as_u64() < STACK_GUARD && !guards && !is_stack {
                return Err(Fault::Unmapped);
            }
        }
        let size = stack.end.as_u64() - page;
        let more = (start - page) / PAGE_SIZE as u64;
        if !may_grow_stack(self, size, more, traits.contains(Traits::LOCKED)) {
            return Err(Fault::Unmapped);
        }
        let mut stack = self.vmas.remove(&start).expect("it is there");
        stack.start = VirtAddr::new(page);
        self.note_needed(stack.needs_from());
        self.vmas.insert(page, stack);
        self.counts.grow(more);
        Ok(())
    }

    /// [`AddressSpace::resolve`] for who has the address space alone: makes a
    /// stack grow to `addr` if it has to, and counts what the fault did.
    pub(super) fn resolve_alone(
        &mut self,
        addr: VirtAddr,
        access: Access,
        check_protection: bool,
    ) -> Result<PhysAddr, Fault> {
        let mut outcome = Outcome::default();
        let mut resolved = self.resolve(addr, access, check_protection, &mut outcome);
        if resolved == Err(Fault::Unmapped) && self.vma_at(addr).is_none() {
            self.grow_stack(addr)?;
            resolved = self.resolve(addr, access, check_protection, &mut outcome);
        }
        // What came first: a page may come and go in one fault, as one that
        // swap gives back read-only and is copied for a store, here where
        // nothing else of its kind may be in memory.
        self.counts.bring(outcome.come);
        self.counts.take(outcome.gone);
        if outcome.missing.is_some() {
            self.missing = outcome.missing;
        }
        resolved
    }

    /// Like `handle_fault`, and returns the frame now at `addr`. Without
    /// `check_protection`, a write leaves a private page this address space
    /// owns alone but keeps the mapping's protection, which is how `exec`
    /// fills read-only segments.
    ///
    /// Other faults may run at the same time. Each makes ready what it maps
    /// first and then holds the last-level table, where it finds the entry as
    /// it saw it or looks again. So the frame may be gone by the time this
    /// returns, unless the caller has the address space alone.
    pub fn resolve(
        &self,
        addr: VirtAddr,
        access: Access,
        check_protection: bool,
        outcome: &mut Outcome,
    ) -> Result<PhysAddr, Fault> {
        let vma = self.vma_at(addr).ok_or(Fault::Unmapped)?;
        if check_protection && !vma.protection.allows(access) {
            return Err(Fault::Forbidden);
        }
        let write = access == Access::Write;
        if write && vma.sharing == Sharing::Shared && !vma.protection.contains(Protection::WRITE) {
            return Err(Fault::Forbidden);
        }
        let page = VirtAddr::new(page_floor(addr.as_u64()));
        loop {
            let resolved = match paging::lookup(self.root.table(), page) {
                Some(Mapping::Page(frame, _)) if is_guard(frame) => return Err(Fault::Unmapped),
                Some(Mapping::Page(frame, flags)) if !write || flags.contains(PageFlags::WRITE) => {
                    if write {
                        tlb::flush_grant(&self.root, page);
                    }
                    // A CPU that does not note uses itself faults for it.
                    paging::make_young(self.root.table(), page);
                    return Ok(frame);
                }
                Some(Mapping::Page(frame, flags)) => {
                    self.make_writable(vma, page, (frame, flags), outcome)?
                }
                Some(Mapping::Swapped(entry)) => self.swap_in(vma, page, entry, write, outcome)?,
                None => self.bring(vma, page, write, outcome)?,
            };
            if let Some(frame) = resolved {
                return Ok(frame);
            }
        }
    }

    /// Has the page at `page`, which is mapped read-only as `mapped`, take
    /// stores: as it is if it is this address space's alone or shared, or
    /// else a copy of it. `None` if another fault changed the entry first.
    fn make_writable(
        &self,
        vma: &Vma,
        page: VirtAddr,
        mapped: (PhysAddr, PageFlags),
        outcome: &mut Outcome,
    ) -> Result<Option<PhysAddr>, Fault> {
        let shared = vma.sharing == Sharing::Shared;
        if let (Backing::Object { object, first_page }, true) = (&vma.backing, shared) {
            let index = first_page + (page.as_u64() - vma.start.as_u64()) / PAGE_SIZE as u64;
            if object.tracks_writes() && !object.page_writable(index) {
                return outcome.misses(object, index, Need::Store);
            }
        }
        let table = self.root.table();
        let flags = page_flags(vma.protection, vma.protection.contains(Protection::WRITE));
        let (frame, _) = mapped;
        let is_ours = |held: u32| shared || frame::page_info(frame).refcount() == held;
        // The mapping is the fault's only hold on the frame, and stays only
        // while its entry is held.
        let Some(leaves) = LeafTable::find(table, page).map(LeafTable::hold) else {
            return Ok(None);
        };
        if !leaves.still_maps(page, mapped) {
            return Ok(None);
        }
        if !shared && frame::page_info(frame).swap_note().is_some() {
            match swap::claim(frame) {
                Claim::Alone | Claim::Shared => {}
                Claim::Busy => {
                    let entry = swap::entry_of(frame).ok_or(Fault::Bus)?;
                    drop(leaves);
                    return outcome.misses_swap(entry, Need::Idle);
                }
            }
        }
        if is_ours(1) {
            let _ = paging::protect(table, page, flags);
            tlb::flush_grant(&self.root, page);
            return Ok(Some(frame));
        }
        // The copy is made with no lock held, from the frame as a reference
        // of the fault's own keeps it. Nobody writes to it for as long as it
        // is mapped here like this, so the copy is good if it still is then.
        frame::page_info(frame).get();
        drop(leaves);
        let Some(copy) = copy_frame(frame) else {
            frame::put_frames(frame);
            return Err(Fault::OutOfMemory);
        };
        let leaves = LeafTable::find(table, page).map(LeafTable::hold);
        let still_maps = leaves.as_ref().map(|table| table.still_maps(page, mapped));
        let (now, spare) = match (still_maps == Some(true), is_ours(2)) {
            (true, true) => {
                let _ = paging::protect(table, page, flags);
                tlb::flush_grant(&self.root, page);
                (Some(frame), None)
            }
            (true, false) => {
                let _ = paging::remap(Scope::User(&self.root), page, copy, flags);
                outcome.gone.count(frame);
                outcome.come.count(copy);
                (Some(copy), Some(frame))
            }
            (false, _) => (None, None),
        };
        drop(leaves);
        if now != Some(copy) {
            frame::put_frames(copy);
        }
        if let Some(frame) = spare {
            frame::put_frames(frame);
        }
        frame::put_frames(frame);
        Ok(now)
    }

    /// Maps the page at `page` again, which is in swap at `entry`: the
    /// frame that the swap cache has, read-only unless the page is this
    /// mapping's alone and `write` asks for a store. `None` if another
    /// fault was faster, or the page has to be copied for the store.
    fn swap_in(
        &self,
        vma: &Vma,
        page: VirtAddr,
        entry: SwapEntry,
        write: bool,
        outcome: &mut Outcome,
    ) -> Result<Option<PhysAddr>, Fault> {
        let Some(leaves) = LeafTable::find(self.root.table(), page) else {
            return Ok(None);
        };
        let mut leaves = leaves.hold();
        if !leaves.still_swapped(page, entry) {
            return Ok(None);
        }
        match swap::take(entry, write) {
            Found::Page(frame, alone) => {
                let writable = alone && vma.protection.contains(Protection::WRITE);
                leaves.fill(page, frame, page_flags(vma.protection, writable));
                outcome.come.count(frame);
                Ok((writable || !write).then_some(frame))
            }
            Found::Absent => outcome.misses_swap(entry, Need::Read(vma.traits.nearby())),
            Found::Busy => outcome.misses_swap(entry, Need::Idle),
            Found::Lost => Err(Fault::Bus),
        }
    }

    /// Maps the page at `page`, where nothing is mapped, and perhaps others
    /// near it. `None` if another fault was faster.
    fn bring(
        &self,
        vma: &Vma,
        page: VirtAddr,
        write: bool,
        outcome: &mut Outcome,
    ) -> Result<Option<PhysAddr>, Fault> {
        let table = self.root.table();
        let protection = vma.protection;
        let may_write = protection.contains(Protection::WRITE);
        let (frame, writable) = match &vma.backing {
            Backing::Anonymous if write => {
                let flags = page_flags(protection, may_write);
                if let Some(frame) = map_next_group(table, vma, page, flags, &mut outcome.come) {
                    return Ok(Some(frame));
                }
                let frame = frame::alloc_zeroed_frame(Purpose::Program);
                let frame = frame.ok_or(Fault::OutOfMemory)?;
                memory::charge(frame, Kind::Private);
                (frame, may_write)
            }
            Backing::Anonymous => (shared_ref(zero_page()), false),
            Backing::Object { object, first_page } => {
                let index = first_page + (page.as_u64() - vma.start.as_u64()) / PAGE_SIZE as u64;
                let shared = vma.sharing == Sharing::Shared;
                // A shared mapping must map the object's own page, never
                // the zero page in its place.
                let frame = match object.frame(index, shared) {
                    Err(Fault::Missing) => {
                        return outcome.misses(object, index, Need::Read(vma.traits.nearby()));
                    }
                    other => other?,
                };
                if shared {
                    // A page whose stores the object tracks is mapped
                    // read-only until it is readied for them.
                    let ready = !object.tracks_writes() || object.page_writable(index);
                    if write && may_write && !ready {
                        frame::put_frames(frame);
                        return outcome.misses(object, index, Need::Store);
                    }
                    (frame, may_write && ready)
                } else if write {
                    let copy = copy_frame(frame);
                    frame::put_frames(frame);
                    (copy.ok_or(Fault::OutOfMemory)?, may_write)
                } else {
                    (frame, false)
                }
            }
        };
        let Ok(leaves) = LeafTable::make(table, page) else {
            frame::put_frames(frame);
            return Err(Fault::OutOfMemory);
        };
        let mut leaves = leaves.hold();
        if !leaves.map(page, frame, page_flags(protection, writable)) {
            drop(leaves);
            frame::put_frames(frame);
            return Ok(None);
        }
        outcome.come.count(frame);
        if let (Backing::Object { object, first_page }, false) = (&vma.backing, write) {
            if protection != Protection::NONE {
                let come = &mut outcome.come;
                let mapped = map_around(&mut leaves, vma, object, *first_page, page, come);
                if object.reads_on(&mapped) {
                    outcome.missing = Some(Missing {
                        from: From::Object(object.clone(), mapped.start),
                        need: Need::Next(mapped.end),
                    });
                }
            }
        }
        Ok(Some(frame))
    }
}

impl Outcome {
    /// Notes what page `index` of `object` needs before the fault can go on.
    fn misses<T>(
        &mut self,
        object: &Arc<dyn MemoryObject>,
        index: u64,
        need: Need,
    ) -> Result<T, Fault> {
        self.missing = Some(Missing {
            from: From::Object(object.clone(), index),
            need,
        });
        Err(Fault::Missing)
    }

    /// Notes what the page in swap at `entry` needs before the fault can go
    /// on.
    fn misses_swap<T>(&mut self, entry: SwapEntry, need: Need) -> Result<T, Fault> {
        self.missing = Some(Missing {
            from: From::Swap(entry),
            need,
        });
        Err(Fault::Missing)
    }
}

/// How many pages a fault may map at once, as a power of two: the aligned
/// group around the faulting page.
const GROUP_ORDER: usize = 4;
const FAULT_AROUND: u64 = 1 << GROUP_ORDER;

/// Maps new zeroed pages for the whole group that `page` is the first of, if
/// the program seems to go through `vma` from one page to the next: all of
/// the group before is mapped, and nothing of this one. Counts them in
/// `mapped` and returns the frame of `page`. A program that stops there, or
/// uses one page of each group, has a group's memory more than it needs for
/// each that it filled. `None` as well if its memory cgroup may not have the
/// whole group, or if another fault in it was faster.
fn map_next_group(
    table: PhysAddr,
    vma: &Vma,
    page: VirtAddr,
    flags: PageFlags,
    mapped: &mut Resident,
) -> Option<PhysAddr> {
    const SPAN: u64 = FAULT_AROUND * PAGE_SIZE as u64;
    let start = page.as_u64();
    if !start.is_multiple_of(SPAN)
        || vma.end.as_u64() - start < SPAN
        || start - vma.start.as_u64() < SPAN
        || vma.traits.contains(Traits::NO_HUGE)
        || vma.traits.contains(Traits::RANDOM)
        || !LeafTable::find(table, VirtAddr::new(start - SPAN))?.holds(start - SPAN..start)
    {
        return None;
    }
    let leaves = LeafTable::make(table, page).ok()?;
    if !leaves.is_free(start..start + SPAN) {
        return None;
    }
    let row = frame::alloc_row(GROUP_ORDER, Purpose::Program)?;
    let frames = || (0..FAULT_AROUND).map(|at| (at, PhysAddr::from_pfn(row.pfn() + at as usize)));
    let give_back = || frames().for_each(|(_, frame)| frame::put_frames(frame));
    if !memory::charge_row(row, FAULT_AROUND as u32, Kind::Private) {
        give_back();
        return None;
    }
    // SAFETY: the frames are new, so nobody else has them.
    unsafe { ptr::write_bytes(row.to_virt().as_ptr::<u8>(), 0, SPAN as usize) };
    let mut leaves = leaves.hold();
    if !leaves.is_free(start..start + SPAN) {
        drop(leaves);
        give_back();
        return None;
    }
    for (at, frame) in frames() {
        leaves.map(VirtAddr::new(start + at * PAGE_SIZE as u64), frame, flags);
        mapped.count(frame);
    }
    Some(row)
}

/// Maps the pages `object` already holds in the aligned group around
/// `page`, within `vma`, where nothing is mapped yet. One table, `table`,
/// covers the whole group. A private mapping gets them read-only, to copy on
/// write. Counts them in `mapped`. Returns the indexes of the group.
fn map_around(
    table: &mut LeafTable,
    vma: &Vma,
    object: &Arc<dyn MemoryObject>,
    first_page: u64,
    page: VirtAddr,
    mapped: &mut Resident,
) -> Range<u64> {
    let group = FAULT_AROUND * PAGE_SIZE as u64;
    let start = (page.as_u64() & !(group - 1)).max(vma.start.as_u64());
    let end = (page.as_u64() & !(group - 1))
        .saturating_add(group)
        .min(vma.end.as_u64());
    let index_of = |addr: u64| first_page + (addr - vma.start.as_u64()) / PAGE_SIZE as u64;
    let writable = vma.sharing == Sharing::Shared && vma.protection.contains(Protection::WRITE);
    let tracked = object.tracks_writes();
    let group = index_of(start)..index_of(end);
    object.frames_in(group.clone(), &mut |index, frame| {
        let virt = VirtAddr::new(vma.start.as_u64() + (index - first_page) * PAGE_SIZE as u64);
        let writable = writable && (!tracked || object.page_writable(index));
        let flags = page_flags(vma.protection, writable);
        if table.map(virt, frame, flags) {
            shared_ref(frame);
            mapped.count(frame);
        }
    });
    group
}
