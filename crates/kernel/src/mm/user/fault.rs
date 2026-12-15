use alloc::sync::Arc;
use core::{ops::Range, ptr};

use cgroup::memory::Kind;

use super::{
    layout::STACK_GUARD,
    object::{copy_frame, is_guard, shared_ref, zero_page},
    page_flags, page_floor, AddressSpace, Backing, MemoryObject, Missing, Need, Protection,
    Resident, Sharing, Traits, Vma, MMAP_MIN,
};
use crate::{
    cgroup::memory,
    mm::{
        frame::{self, Purpose},
        paging::{self, LeafTable, PageFlags},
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
    /// address space keeps the page for [`AddressSpace::take_missing`]; the
    /// caller loads it with the lock dropped and tries again.
    Missing,
}

impl AddressSpace {
    /// Resolves a page fault at `addr`: maps the zero page or a new zeroed
    /// page, a page of the backing object, or a private copy of a
    /// copy-on-write page. A fault some earlier call already resolved
    /// succeeds without a change.
    pub fn handle_fault(&mut self, addr: VirtAddr, access: Access) -> Result<(), Fault> {
        self.resolve(addr, access, true).map(|_| ())
    }

    /// The frame that backs `addr` if its mapping is shared, faulting it in;
    /// `None` for a private mapping. `EFAULT` if nothing maps `addr`.
    pub fn shared_frame(&mut self, addr: VirtAddr) -> Result<Option<PhysAddr>, abi::Errno> {
        let vma = self.vma_at(addr).ok_or(abi::Errno::EFAULT)?;
        if vma.sharing != Sharing::Shared {
            return Ok(None);
        }
        self.resolve(addr, Access::Read, true)
            .map(Some)
            .map_err(|_| abi::Errno::EFAULT)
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

    /// Like `handle_fault`, and returns the frame now at `addr`. Without
    /// `check_protection`, a write leaves a private page this address space
    /// owns alone but keeps the mapping's protection, which is how `exec`
    /// fills read-only segments.
    pub(super) fn resolve(
        &mut self,
        addr: VirtAddr,
        access: Access,
        check_protection: bool,
    ) -> Result<PhysAddr, Fault> {
        let vma = match self.vma_at(addr) {
            Some(vma) => vma,
            None => {
                self.grow_stack(addr)?;
                self.vma_at(addr).ok_or(Fault::Unmapped)?
            }
        };
        if check_protection && !vma.protection.allows(access) {
            return Err(Fault::Forbidden);
        }
        let page = VirtAddr::new(page_floor(addr.as_u64()));
        let protection = vma.protection;
        let may_write = protection.contains(Protection::WRITE);
        let shared = vma.sharing == Sharing::Shared;
        let write = access == Access::Write;
        if write && shared && !may_write {
            return Err(Fault::Forbidden);
        }
        let table = self.root.table();

        if let Some((frame, flags)) = paging::query(table, page) {
            if is_guard(frame) {
                return Err(Fault::Unmapped);
            }
            if !write || flags.contains(PageFlags::WRITE) {
                if write {
                    tlb::flush_grant(&self.root, page);
                }
                return Ok(frame);
            }
            if shared {
                if let Backing::Object { object, first_page } = &vma.backing {
                    let index =
                        first_page + (page.as_u64() - vma.start.as_u64()) / PAGE_SIZE as u64;
                    if object.tracks_writes() && !object.page_writable(index) {
                        self.missing = Some(Missing {
                            object: object.clone(),
                            index,
                            need: Need::Store,
                        });
                        return Err(Fault::Missing);
                    }
                }
            }
            if shared || frame::page_info(frame).refcount() == 1 {
                let _ = paging::protect(table, page, page_flags(protection, may_write));
                tlb::flush_grant(&self.root, page);
                return Ok(frame);
            }
            let copy = copy_frame(frame).ok_or(Fault::OutOfMemory)?;
            let flags = page_flags(protection, may_write);
            let _ = paging::remap(Scope::User(&self.root), page, copy, flags);
            let (mut gone, mut come) = (Resident::default(), Resident::default());
            gone.count(frame);
            come.count(copy);
            self.counts.take(gone);
            self.counts.bring(come);
            frame::put_frames(frame);
            return Ok(copy);
        }

        let (frame, writable) = match &vma.backing {
            Backing::Anonymous if write => {
                let mut come = Resident::default();
                let flags = page_flags(protection, may_write);
                if let Some(frame) = map_next_group(table, vma, page, flags, &mut come) {
                    self.counts.bring(come);
                    return Ok(frame);
                }
                let frame = frame::alloc_zeroed_frame(Purpose::Program);
                let frame = frame.ok_or(Fault::OutOfMemory)?;
                memory::charge(frame, Kind::Private);
                (frame, may_write)
            }
            Backing::Anonymous => (shared_ref(zero_page()), false),
            Backing::Object { object, first_page } => {
                let index = first_page + (page.as_u64() - vma.start.as_u64()) / PAGE_SIZE as u64;
                // A shared mapping must map the object's own page, never
                // the zero page in its place.
                let frame = match object.frame(index, shared) {
                    Err(Fault::Missing) => {
                        self.missing = Some(Missing {
                            object: object.clone(),
                            index,
                            need: Need::Read(vma.traits.nearby()),
                        });
                        return Err(Fault::Missing);
                    }
                    other => other?,
                };
                if shared {
                    // A page whose stores the object tracks is mapped
                    // read-only until it is readied for them.
                    let ready = !object.tracks_writes() || object.page_writable(index);
                    if write && may_write && !ready {
                        frame::put_frames(frame);
                        self.missing = Some(Missing {
                            object: object.clone(),
                            index,
                            need: Need::Store,
                        });
                        return Err(Fault::Missing);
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
        if paging::map(table, page, frame, page_flags(protection, writable)).is_err() {
            frame::put_frames(frame);
            return Err(Fault::OutOfMemory);
        }
        let mut come = Resident::default();
        come.count(frame);
        if let (Backing::Object { object, first_page }, false) = (&vma.backing, write) {
            if protection != Protection::NONE {
                // The page is mapped, so its table is there.
                if let Ok(leaves) = LeafTable::make(table, page) {
                    let mapped = map_around(leaves, vma, object, *first_page, page, &mut come);
                    if object.reads_on(&mapped) {
                        self.missing = Some(Missing {
                            object: object.clone(),
                            index: mapped.start,
                            need: Need::Next(mapped.end),
                        });
                    }
                }
            }
        }
        self.counts.bring(come);
        Ok(frame)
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
/// whole group.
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
    let mut leaves = LeafTable::make(table, page).ok()?;
    if !leaves.is_free(start..start + SPAN) {
        return None;
    }
    let row = frame::alloc_row(GROUP_ORDER, Purpose::Program)?;
    let frames = (0..FAULT_AROUND).map(|at| (at, PhysAddr::from_pfn(row.pfn() + at as usize)));
    if !memory::charge_row(row, FAULT_AROUND as u32, Kind::Private) {
        frames.for_each(|(_, frame)| frame::put_frames(frame));
        return None;
    }
    // SAFETY: the frames are new, so nobody else has them.
    unsafe { ptr::write_bytes(row.to_virt().as_ptr::<u8>(), 0, SPAN as usize) };
    for (at, frame) in frames {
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
    mut table: LeafTable,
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
