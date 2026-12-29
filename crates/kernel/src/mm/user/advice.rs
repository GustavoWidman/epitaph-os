//! What `madvise`, `mlock` and `mincore` ask of a range of an address
//! space, as far as it needs no sleep.

use alloc::{sync::Arc, vec::Vec};
use core::{borrow::Borrow, ops::Range};

use abi::Errno;

use super::{
    object::{guard_page, is_guard, shared_ref, zero_page},
    page_floor, take_out, Access, AddressSpace, Backing, Fault, MemoryObject, Outcome, Protection,
    Sharing, Traits, Vma,
};
use crate::mm::{
    paging::{self, Entry as Place, LeafTable, PageFlags, TABLE_SPAN},
    swap,
    tlb::{Batch, Scope},
    VirtAddr, PAGE_SIZE,
};

/// What a program says it will do with a range, or wants done with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Advice {
    /// Only the mappings change: they get `add` and lose `remove`.
    Keep {
        add: Traits,
        remove: Traits,
    },
    /// The contents may go at once. `locked` allows it for locked memory.
    Discard {
        locked: bool,
    },
    /// The contents may go at any time until the next store.
    Free,
    /// The pages will not be needed soon: they go to swap before others.
    Cold,
    /// The pages go to swap now.
    PageOut,
    /// No access is allowed until [`Advice::Unguard`], which costs no
    /// mapping of its own, unlike a change of protection.
    Guard,
    Unguard,
}

impl Advice {
    /// Whether [`AddressSpace::advise_beside`] takes it: what programs ask
    /// for all the time, to drop contents.
    pub fn is_shared(self) -> bool {
        matches!(self, Advice::Discard { .. } | Advice::Free)
    }
}

impl Vma {
    /// Whether the contents of some of its pages may go as `advice` says.
    fn may_lose_contents(&self, advice: Advice) -> Result<(), Errno> {
        // A seal keeps what nobody could write back.
        let frozen = self.traits.contains(Traits::SEALED)
            && self.sharing == Sharing::Private
            && !self.protection.contains(Protection::WRITE);
        if frozen {
            return Err(Errno::EPERM);
        }
        let locked = self.traits.contains(Traits::LOCKED);
        if locked && advice != (Advice::Discard { locked: true }) {
            return Err(Errno::EINVAL);
        }
        match advice {
            Advice::Free if !self.is_anonymous() => Err(Errno::EINVAL),
            _ => Ok(()),
        }
    }
}

/// [`AddressSpace::for_mappings`], for who has `space` alone or shares it.
fn for_mappings<S: Borrow<AddressSpace>>(
    mut space: S,
    range: Range<u64>,
    mut f: impl FnMut(&mut S, Range<u64>) -> Result<(), Errno>,
) -> Result<(), Errno> {
    let mut at = range.start;
    let mut hole = false;
    while at < range.end {
        let Some(vma) = space.borrow().mapping_from(VirtAddr::new(at)) else {
            return Err(Errno::ENOMEM);
        };
        let piece = vma.start.as_u64().max(at)..vma.end.as_u64().min(range.end);
        hole |= piece.start > at;
        if piece.is_empty() {
            break;
        }
        at = piece.end;
        f(&mut space, piece)?;
    }
    match hole {
        true => Err(Errno::ENOMEM),
        false => Ok(()),
    }
}

impl AddressSpace {
    /// Takes `advice` for `range`. What lies between mappings is skipped,
    /// and then the result is `ENOMEM`.
    pub fn advise(&mut self, range: Range<u64>, advice: Advice) -> Result<(), Errno> {
        self.for_mappings(range, |space, piece| space.advise_one(piece, advice))
    }

    /// Takes `advice` for `range`, which lies in one mapping.
    fn advise_one(&mut self, range: Range<u64>, advice: Advice) -> Result<(), Errno> {
        let vma = self.vma_at(VirtAddr::new(range.start)).expect("a mapping");
        let locked = vma.traits.contains(Traits::LOCKED);
        match advice {
            Advice::Keep { add, remove } => {
                let private = vma.is_anonymous() && vma.sharing == Sharing::Private;
                if add.contains(Traits::WIPE_ON_FORK) && !private {
                    return Err(Errno::EINVAL);
                }
                let fixed = [Traits::WIPE_ON_FORK, Traits::DONT_DUMP];
                if vma.traits.contains(Traits::DROPPABLE)
                    && fixed.iter().any(|&fixed| remove.contains(fixed))
                {
                    return Err(Errno::EINVAL);
                }
                let changed = self.change_traits(range, add, remove);
                changed.map_err(|_| Errno::EAGAIN)?;
            }
            Advice::Unguard => self.unguard(range),
            Advice::Cold | Advice::PageOut if locked => return Err(Errno::EINVAL),
            Advice::Cold => self.push(range, false),
            Advice::PageOut => self.push(range, true),
            Advice::Discard { .. } | Advice::Free => {
                vma.may_lose_contents(advice)?;
                self.discard(range);
            }
            Advice::Guard => {
                vma.may_lose_contents(advice)?;
                return self.guard(range);
            }
        }
        Ok(())
    }

    /// [`AddressSpace::advise`] at the same time as the faults of other
    /// threads, for the advice that [`Advice::is_shared`] picks. Notes what
    /// went in `outcome`.
    pub fn advise_beside(
        &self,
        range: Range<u64>,
        advice: Advice,
        outcome: &mut Outcome,
    ) -> Result<(), Errno> {
        debug_assert!(advice.is_shared());
        for_mappings(self, range, |space, piece| {
            let (start, end) = (VirtAddr::new(piece.start), VirtAddr::new(piece.end));
            let vma = space.vma_at(start).expect("a mapping");
            vma.may_lose_contents(advice)?;
            // A fault may bring a page to an address that another CPU still
            // gets to the old one by. That ends before this returns, and the
            // old one is nobody else's until then.
            let mut batch = Batch::new(Scope::User(&space.root));
            paging::entries_beside(space.root.table(), start, end, |place| match place {
                Place::Page(leaf) if !is_guard(leaf.frame()) => {
                    take_out(leaf, &mut batch, &mut outcome.gone);
                }
                Place::Page(_) => {}
                Place::Swapped(swapped) => swap::free(swapped.clear()),
            });
            Ok(())
        })
    }

    /// The part of `range` to go through in one hold of the lock: what its
    /// first mapping has of it, up to where the pages of a few tables end.
    /// `None` if nothing is mapped there.
    pub fn first_step(&self, range: Range<u64>) -> Option<Range<u64>> {
        const TABLES: u64 = 8;
        let vma = self.mapping_from(VirtAddr::new(range.start))?;
        let start = vma.start.as_u64().max(range.start);
        let end = vma.end.as_u64().min(range.end);
        if start >= end {
            return None;
        }
        let first = paging::first_table(self.root.table(), start..end);
        let most = first.map_or(end, |first| {
            (first.as_u64() / TABLE_SPAN + TABLES) * TABLE_SPAN
        });
        Some(start..end.min(most))
    }

    /// Calls `f` with the part of `range` that each mapping covers, in
    /// order. Ends with the first error, and with `ENOMEM` if the mappings
    /// left a hole.
    pub fn for_mappings(
        &mut self,
        range: Range<u64>,
        mut f: impl FnMut(&mut Self, Range<u64>) -> Result<(), Errno>,
    ) -> Result<(), Errno> {
        for_mappings(self, range, |space, piece| f(space, piece))
    }

    /// The mapping at `addr`, or else the first one after it.
    pub fn mapping_from(&self, addr: VirtAddr) -> Option<&Vma> {
        self.vma_at(addr)
            .or_else(|| self.vmas.range(addr.as_u64()..).next().map(|(_, vma)| vma))
    }

    /// Gives the mappings in `range` the traits `add` and takes `remove`
    /// from them. If there may be no more mappings, nothing changes.
    pub fn change_traits(
        &mut self,
        range: Range<u64>,
        add: Traits,
        remove: Traits,
    ) -> Result<(), Errno> {
        self.check_cuts(range.clone(), |vma| {
            vma.traits_with(add, remove) != vma.traits
        })?;
        self.give_traits(range, add, remove);
        Ok(())
    }

    /// The same for a mapping that was just made, for which there was room.
    pub fn give_traits(&mut self, range: Range<u64>, add: Traits, remove: Traits) {
        self.split_at(range.start);
        self.split_at(range.end);
        let mut asked = 0;
        for (_, vma) in self.vmas.range_mut(range.clone()) {
            asked -= vma.asked() as i64;
            vma.traits = vma.traits_with(add, remove);
            asked += vma.asked() as i64;
        }
        self.counts.ask(asked);
        self.join(range.start, range.end);
    }

    /// Calls the anonymous memory in `range` `name`, or nothing. What lies
    /// between mappings is skipped, and then the result is `ENOMEM`.
    pub fn rename(&mut self, range: Range<u64>, name: Option<&[u8]>) -> Result<(), Errno> {
        self.for_mappings(range, |space, piece| {
            let vma = space.vma_at(VirtAddr::new(piece.start));
            let vma = vma.expect("a mapping");
            let name = vma.renamed(name)?;
            if name == vma.name {
                return Ok(());
            }
            let has_room = space.check_cuts(piece.clone(), |_| true);
            has_room.map_err(|_| Errno::EAGAIN)?;
            space.split_at(piece.start);
            space.split_at(piece.end);
            let vma = space.vmas.get_mut(&piece.start);
            vma.expect("split at the start").name = name;
            space.join(piece.start, piece.end);
            Ok(())
        })
    }

    /// Unmaps the pages of `range`, but not what guards an address. Memory
    /// that nobody else has goes, and is zeroes or the file's contents at
    /// the next access.
    fn discard(&mut self, range: Range<u64>) {
        let (start, end) = (VirtAddr::new(range.start), VirtAddr::new(range.end));
        self.unmap_where(start, end, |frame| !is_guard(frame));
        self.forget_swapped(start, end);
    }

    fn unguard(&mut self, range: Range<u64>) {
        let (start, end) = (VirtAddr::new(range.start), VirtAddr::new(range.end));
        self.unmap_where(start, end, is_guard);
    }

    /// Lets no access through to the pages of `range`, whose contents go.
    fn guard(&mut self, range: Range<u64>) -> Result<(), Errno> {
        self.discard(range.clone());
        let flags = PageFlags::READ | PageFlags::NO_ACCESS;
        let mut table: Option<LeafTable> = None;
        for addr in range.step_by(PAGE_SIZE) {
            let virt = VirtAddr::new(addr);
            if !table.as_ref().is_some_and(|table| table.covers(virt)) {
                let made = LeafTable::make(&self.root, virt);
                table = Some(made.map_err(|_| Errno::ENOMEM)?);
            }
            let table = table.as_mut().expect("made above");
            let guard = shared_ref(guard_page());
            if !table.map(virt, guard, flags) {
                // A guard is there.
                crate::mm::frame::put_frames(guard);
            }
        }
        Ok(())
    }

    /// `EFAULT` if no page can be at `addr`, and `ENOENT` if none is there
    /// yet.
    pub fn check_page(&self, addr: VirtAddr) -> Result<(), Errno> {
        self.vma_at(addr).ok_or(Errno::EFAULT)?;
        match paging::query(self.root.table(), VirtAddr::new(page_floor(addr.as_u64()))) {
            Some((frame, _)) if frame == zero_page() || is_guard(frame) => Err(Errno::EFAULT),
            Some(_) => Ok(()),
            None => Err(Errno::ENOENT),
        }
    }

    /// Brings the page at `addr` into memory as its mapping would use it:
    /// for a store where a store would make a copy, and for a read
    /// elsewhere. Does nothing where pages are to come with their first use.
    pub fn bring_in(&mut self, addr: VirtAddr) -> Result<(), Fault> {
        let vma = self.vma_at(addr).ok_or(Fault::Unmapped)?;
        if vma.traits.contains(Traits::ON_FAULT) {
            return Ok(());
        }
        let copies = vma.sharing == Sharing::Private && vma.protection.contains(Protection::WRITE);
        self.handle_fault(
            addr,
            match copies {
                true => Access::Write,
                false => Access::Read,
            },
        )
    }

    /// Where files are mapped that `mlock` keeps in memory from the start, but
    /// for those that a server has, who may not answer.
    pub fn locked_files(&self) -> Vec<Range<u64>> {
        let is_one = |vma: &&Vma| {
            let is_locked = vma.traits.contains(Traits::LOCKED);
            let waits = vma.traits.contains(Traits::ON_FAULT);
            let shows_file = match &vma.backing {
                Backing::Anonymous => false,
                Backing::Object { object, .. } => {
                    object.open_file().is_some_and(|file| file.view().is_none())
                }
            };
            is_locked && !waits && shows_file
        };
        let locked = self.vmas().filter(is_one);
        locked
            .map(|vma| vma.start.as_u64()..vma.end.as_u64())
            .collect()
    }

    /// The bytes that `mlock` keeps in memory.
    pub fn locked(&self) -> u64 {
        self.vmas()
            .filter(|vma| vma.traits.contains(Traits::LOCKED))
            .map(|vma| vma.pages() * PAGE_SIZE as u64)
            .sum()
    }

    /// The pages of `range` that mappings `wanted` picks cover.
    pub fn pages_within(&self, range: Range<u64>, wanted: impl Fn(&Vma) -> bool) -> u64 {
        self.pieces(range)
            .filter(|(vma, _)| wanted(vma))
            .map(|(_, pages)| pages)
            .sum()
    }

    /// The mappings in `range`, each with how many of its pages are in it.
    pub fn pieces(&self, range: Range<u64>) -> impl Iterator<Item = (&Vma, u64)> {
        self.overlapping(range.start, range.end).map(move |vma| {
            let end = vma.end.as_u64().min(range.end);
            let len = end - vma.start.as_u64().max(range.start);
            (vma, len / PAGE_SIZE as u64)
        })
    }

    /// Has every mapping made from here on start out with `traits`.
    pub fn set_future_traits(&mut self, traits: Traits) {
        self.future = traits;
    }

    pub fn future_traits(&self) -> Traits {
        self.future
    }

    /// For each page of `range`, which lies in one mapping, whether it is
    /// in memory: mapped, or held by the mapped object.
    pub fn in_memory(&self, range: Range<u64>, pages: &mut Vec<u8>) {
        let first = pages.len();
        let page_of = |addr: u64| ((addr - range.start) / PAGE_SIZE as u64) as usize;
        pages.resize(first + page_of(range.end), 0);
        let (start, end) = (VirtAddr::new(range.start), VirtAddr::new(range.end));
        paging::leaves(self.root.table(), start, end, |leaf| {
            if !is_guard(leaf.frame()) {
                pages[first + page_of(leaf.virt.as_u64())] = 1;
            }
        });
        let Some((object, objects)) = self.object_pages(&range) else {
            return;
        };
        object.frames_in(objects.clone(), &mut |index, _| {
            pages[first + (index - objects.start) as usize] = 1;
        });
    }

    /// For each page of `range`, which lies in one mapping, whether a core
    /// dump has something to read there: what is in memory, and all of a
    /// file.
    pub fn dumpable_pages(&self, range: Range<u64>, pages: &mut Vec<u8>) {
        let first = pages.len();
        self.in_memory(range.clone(), pages);
        let (start, end) = (VirtAddr::new(range.start), VirtAddr::new(range.end));
        paging::entries(self.root.table(), start, end, |place| {
            if let Place::Swapped(swapped) = place {
                let page = (swapped.virt.as_u64() - range.start) / PAGE_SIZE as u64;
                pages[first + page as usize] = 1;
            }
        });
        let object = self.object_pages(&range);
        if object.is_some_and(|(object, _)| object.file().is_some()) {
            pages[first..].fill(1);
        }
    }

    /// Where in `range`, which lies in one mapping, a core dump has to look
    /// first: before that nobody ever touched the memory. The end of `range`
    /// if that holds for all of it.
    pub fn first_dumpable(&self, range: Range<u64>) -> u64 {
        if self.object_pages(&range).is_some() {
            return range.start;
        }
        let first = paging::first_leaf(self.root.table(), range.clone());
        first.map_or(range.end, |page| page.as_u64().max(range.start))
    }

    /// The object behind `range`, which lies in one mapping, and which of
    /// its pages are there.
    pub fn object_pages(&self, range: &Range<u64>) -> Option<(Arc<dyn MemoryObject>, Range<u64>)> {
        let vma = self.vma_at(VirtAddr::new(range.start))?;
        let Backing::Object { object, first_page } = &vma.backing else {
            return None;
        };
        let index = |addr: u64| first_page + (addr - vma.start.as_u64()) / PAGE_SIZE as u64;
        Some((object.clone(), index(range.start)..index(range.end)))
    }
}
