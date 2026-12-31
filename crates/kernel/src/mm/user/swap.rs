//! What swap does in an address space: pages of private memory age, go
//! out, and come back for `swapoff`.

use alloc::vec::Vec;
use core::ops::Range;

use cgroup::memory::Kind;

use super::{page_flags, take_out, usage::is_memory, AddressSpace, Resident, Sharing, Traits, Vma};
use crate::{
    cgroup::memory::{self, Choice, Looks},
    mm::{
        frame,
        paging::{self, Entry as Place, Leaf, TABLE_SPAN},
        swap::{self, Pushed},
        tlb::{Batch, Root, Scope},
        VirtAddr, PAGE_SIZE,
    },
};

/// What [`AddressSpace::scan`] did.
#[derive(Clone, Copy, Debug, Default)]
pub struct Scanned {
    /// The entries of tables it went through, and one for each stretch
    /// without any that it skipped.
    pub looked: u64,
    /// Whether it came to the end of the address space.
    pub is_over: bool,
    /// Whether a page could not go for want of room in swap.
    pub full: bool,
}

impl Vma {
    /// Whether its pages may go to swap: those of private memory that is
    /// not locked.
    fn swaps(&self) -> bool {
        self.sharing == Sharing::Private && !self.traits.contains(Traits::LOCKED)
    }
}

/// What happens to one page that a scan finds.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Push {
    /// It goes out unless it was used since the last look.
    Old,
    /// It goes out now.
    Now,
    /// It only ages: `MADV_COLD`.
    Age,
}

impl AddressSpace {
    /// Looks at pages of private memory from the address `from` on, which it
    /// moves to where the next look goes on, until it
    /// [looked at](Scanned::looked) `budget` or came to the end: addresses
    /// that no table is there for cost next to nothing, however many a
    /// program reserves. A page that was used since the last look is noted
    /// as not, and one that was not goes to swap, or is dropped if its
    /// mapping is droppable. Only pages of `choice` do. Adds the
    /// pages that went to `out`, which the caller writes once it has dropped
    /// the lock.
    pub fn scan(
        &mut self,
        from: &mut u64,
        budget: u64,
        choice: &Choice,
        out: &mut Vec<Pushed>,
    ) -> Scanned {
        let before = out.len();
        let mut scanned = Scanned::default();
        let mut at = *from;
        let mut gone = Resident::default();
        let mut batch = Batch::new(Scope::User(&self.root));
        while scanned.looked < budget {
            let next = self.mapping_from(VirtAddr::new(at));
            let Some(vma) = next else {
                scanned.is_over = true;
                break;
            };
            let whole = at.max(vma.start.as_u64())..vma.end.as_u64();
            at = whole.end;
            scanned.looked += 1;
            let table = vma.swaps().then(|| {
                let first = paging::first_table(self.root.table(), whole.clone());
                first.map(VirtAddr::as_u64)
            });
            if let Some(start) = table.flatten() {
                let left = (budget + 1 - scanned.looked) * PAGE_SIZE as u64;
                let of_table = (start / TABLE_SPAN + 1) * TABLE_SPAN;
                let end = whole.end.min(of_table).min(start + left);
                let pieces = PushPieces {
                    vma,
                    choice,
                    how: Push::Old,
                };
                pieces.walk(
                    &self.root,
                    start..end,
                    &mut batch,
                    &mut gone,
                    out,
                    &mut scanned,
                );
                scanned.looked += (end - start) / PAGE_SIZE as u64;
                at = end;
            }
        }
        *from = at;
        drop(batch);
        swap::settle(&out[before..]);
        self.counts.take(gone);
        scanned
    }

    /// `MADV_PAGEOUT` and `MADV_COLD` for `range`, which lies in one
    /// mapping: its pages of private memory go to swap at once, or are
    /// noted as unused. The entries of those that went are for the caller
    /// to write, from [`AddressSpace::take_pushed`].
    pub(super) fn push(&mut self, range: Range<u64>, now: bool) {
        let mut pushed = core::mem::take(&mut self.pushed);
        let before = pushed.len();
        let vma = self.vma_at(VirtAddr::new(range.start)).expect("a mapping");
        if !vma.swaps() {
            self.pushed = pushed;
            return;
        }
        let mut gone = Resident::default();
        let mut batch = Batch::new(Scope::User(&self.root));
        let pieces = PushPieces {
            vma,
            choice: &Choice::all(),
            how: if now { Push::Now } else { Push::Age },
        };
        let mut scanned = Scanned::default();
        pieces.walk(
            &self.root,
            range,
            &mut batch,
            &mut gone,
            &mut pushed,
            &mut scanned,
        );
        drop(batch);
        swap::settle(&pushed[before..]);
        self.pushed = pushed;
        self.counts.take(gone);
    }

    /// The pages that `MADV_PAGEOUT` sent to swap, to write.
    pub fn take_pushed(&mut self) -> Vec<Pushed> {
        core::mem::take(&mut self.pushed)
    }

    /// Maps the pages of area `area` that the swap cache holds again, for
    /// `swapoff`, and returns how many.
    pub fn unuse(&mut self, area: usize) -> u64 {
        let mut mapped = 0;
        let mut come = Resident::default();
        let root = self.root.table();
        for vma in self.vmas.values() {
            paging::entries(root, vma.start, vma.end, |place| {
                let Place::Swapped(swapped) = place else {
                    return;
                };
                if swapped.entry.area() != area {
                    return;
                }
                if let swap::Found::Page(frame, _) = swap::take(swapped.entry, false) {
                    swapped.fill(frame, page_flags(vma.protection, false));
                    come.count(frame);
                    mapped += 1;
                }
            });
        }
        self.counts.bring(come);
        mapped
    }

    /// How many of the pages are in swap.
    pub fn swapped(&self) -> u64 {
        self.vmas().map(|vma| self.swapped_in(vma).0).sum()
    }

    /// How many pages of `vma`, one of the mappings here, are in swap, and
    /// what they come to in bytes when each is divided among the entries
    /// that name it.
    pub fn swapped_in(&self, vma: &Vma) -> (u64, u64) {
        let (mut pages, mut share) = (0, 0);
        paging::entries(self.root().table(), vma.start, vma.end, |place| {
            if let Place::Swapped(swapped) = place {
                pages += 1;
                share += PAGE_SIZE as u64 / u64::from(swap::count(swapped.entry).max(1));
            }
        });
        (pages, share)
    }
}

/// A walk that sends pages of one mapping to swap.
struct PushPieces<'a> {
    vma: &'a Vma,
    choice: &'a Choice<'a>,
    how: Push,
}

impl PushPieces<'_> {
    fn walk(
        &self,
        root: &Root,
        range: Range<u64>,
        batch: &mut Batch,
        gone: &mut Resident,
        out: &mut Vec<Pushed>,
        scanned: &mut Scanned,
    ) {
        let (start, end) = (VirtAddr::new(range.start), VirtAddr::new(range.end));
        let droppable = self.vma.traits.contains(Traits::DROPPABLE);
        paging::leaves(root.table(), start, end, |mut leaf| {
            if !self.wanted(&leaf) {
                return;
            }
            let frame = leaf.frame();
            // The note of a guest goes as well, whatever the program did.
            if self.how != Push::Now && (root.guest_used(leaf.virt) | leaf.is_young()) {
                self.choice.count(frame, Looks::AGED);
                leaf.make_old();
                return;
            }
            if self.how == Push::Age {
                return;
            }
            if droppable {
                self.choice.count(frame, Looks::SCANNED.and(Looks::TAKEN));
                take_out(leaf, batch, gone);
                return;
            }
            // With every slot taken, pages that have one still go.
            if scanned.full && swap::entry_of(frame).is_none() {
                return;
            }
            self.choice.count(frame, Looks::SCANNED);
            if out.try_reserve(1).is_err() {
                scanned.full = true;
                return;
            }
            let Some(pushed) = swap::push_out(frame) else {
                // A page that has a slot only stays for now; one that needs
                // one finds every slot taken.
                scanned.full |= swap::entry_of(frame).is_none();
                return;
            };
            self.choice.take(frame);
            let virt = leaf.virt;
            gone.count(frame);
            batch.page(virt);
            batch.release(leaf.swap_out(pushed.entry));
            out.push(pushed);
        });
    }

    /// Whether the page of `leaf` is one of a program's own that may go, which
    /// those are not that are lent.
    fn wanted(&self, leaf: &Leaf) -> bool {
        let frame = leaf.frame();
        is_memory(frame)
            && memory::kind_of(frame) == Some(Kind::Private)
            && self.choice.has(frame)
            && !frame::page_info(frame).is_lent()
    }
}
