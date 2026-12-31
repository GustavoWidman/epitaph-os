//! The memory of a virtual machine, as its CPUs reach it: tables that lead
//! from a guest's addresses to the frames of the program that owns the guest.
//!
//! They are to the owner's page tables what a TLB is. They hold no reference
//! to a frame, nobody asks them whose a page is, and any entry may go at any
//! time: the guest then faults, and gets it again. So whoever takes a page or
//! a right away from the owner takes it from here as well, before the frame
//! is somebody else's. All of them come through [`tlb::Batch`], which tells
//! the machines of a root once the owner's entries changed and before it asks
//! any CPU.
//!
//! A fault of the guest looks at the owner's entry and writes one here, with
//! no lock that keeps the owner's as it is in between. So the machine counts
//! the [changes](Memory::changes), and an entry is only written if none came
//! since before the fault looked. Whoever takes a page away changes the
//! owner's entry first and counts second: a fault that saw the old entry and
//! the old count writes its entry before the count, and what comes with the
//! count takes it away again.
//!
//! The count also tells a CPU whether its TLB is still right. One that enters
//! the guest while entries go may find some that are about to, so once they
//! are gone there is another count, and only then is each CPU asked to leave.

use alloc::{sync::Arc, vec::Vec};
use core::{
    mem,
    ops::Range,
    sync::atomic::{fence, AtomicU32, AtomicU64, AtomicUsize, Ordering},
};

use abi::Errno;
use kvm::slots::{Change, Slot, Slots};

use super::{
    asked,
    paging::{self, LeafTable, PageFlags, TABLE_SPAN},
    tlb::{self, Also, Root, Scope},
    user::{Access, Fault},
    PhysAddr, VirtAddr, PAGE_SIZE, USER_END,
};
use crate::{
    process::{signal, Mm},
    sched,
    sync::{IrqSpinLock, Mutex},
};

const PAGE: u64 = PAGE_SIZE as u64;
/// How many pages a fault maps at once, of those that the owner has.
const AROUND: u64 = 16;
/// The same for a guest that goes through its memory in order.
const IN_ORDER: u64 = 64;

/// The memory of one machine. The root of its owner knows it for as long as
/// it exists.
pub struct Memory {
    owner: Arc<Root>,
    tables: Arc<Tables>,
    /// Held while a slot changes, until the guest has nothing of what is gone.
    moves: Mutex<()>,
}

/// What an access of a guest comes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Filled {
    /// The guest tries again. Mostly it finds the page then, and otherwise it
    /// comes back.
    Page,
    /// There is no memory, or none that takes stores. The owner knows what
    /// device is there.
    Device,
}

struct Tables {
    /// The first of them.
    top: PhysAddr,
    /// Held while entries change, but not while tables come. Those stay until
    /// the machine goes.
    slots: IrqSpinLock<Slots>,
    changes: AtomicU64,
}

impl Memory {
    /// The memory, without any so far, of a machine that the program with
    /// `owner` makes.
    pub fn new(owner: &Arc<Root>) -> Result<Memory, Errno> {
        let slots = Slots::new()?;
        let tables = Arc::new(Tables {
            top: paging::new_nested_root().ok_or(Errno::ENOMEM)?,
            slots: IrqSpinLock::new(slots),
            changes: AtomicU64::new(0),
        });
        // From here on it is told of what goes.
        owner.nested.add(&tables)?;
        Ok(Memory {
            owner: owner.clone(),
            tables,
            moves: Mutex::new(()),
        })
    }

    /// The table that a CPU starts at for the guest.
    pub fn top(&self) -> PhysAddr {
        self.tables.top
    }

    /// How often something went. What a CPU has in its TLB is right for as long
    /// as it reads the same as before it entered the guest.
    pub fn changes(&self) -> u64 {
        self.tables.changes.load(Ordering::Acquire)
    }

    /// The [`changes`](Self::changes) for an entry of the guest on this CPU,
    /// whose interrupts are masked. Whoever takes something away from here on
    /// interrupts the CPU, as it does each that has the owner's root. `mm` is
    /// the owner's.
    #[cfg(target_arch = "x86_64")]
    pub fn about_to_enter(&self, mm: &Mm) -> u64 {
        assert!(mm.has_root(&self.owner), "a guest of another program");
        self.owner.activate();
        // The other side counts first and looks at the CPUs second.
        fence(Ordering::SeqCst);
        self.changes()
    }

    /// Makes, changes or removes a slot. When this returns, no CPU of the
    /// guest gets to what is gone.
    pub fn set_slot(&self, slot: Slot) -> Result<(), Errno> {
        let _moves = self.moves.lock();
        let change = {
            let mut slots = self.tables.slots.lock();
            let change = slots.set(slot, USER_END)?;
            if change != Change::None {
                self.tables.changes.fetch_add(1, Ordering::Release);
            }
            change
        };
        if let Change::Gone(old) | Change::Logged(old) = change {
            self.tables.clear(old.guest..old.guest + old.size);
            // Until here whoever takes a page from the owner takes it from the
            // guest as well.
            self.tables.slots.lock().has_left();
            self.tables.changes.fetch_add(1, Ordering::Release);
            // Has them leave the guest, and look at the count before they go
            // back.
            tlb::barrier(Scope::User(&self.owner), Also::Nothing);
        }
        Ok(())
    }

    /// Has the guest get to its page at `guest`, which it could not read, or
    /// store to with `is_store`. The owner is `mm`, and `fault` resolves a
    /// fault of it as if one of its threads came to an address. The caller
    /// holds nothing.
    pub fn fill(
        &self,
        mm: &Mm,
        guest: u64,
        is_store: bool,
        fault: impl FnOnce(VirtAddr, Access) -> Result<(), Fault>,
    ) -> Result<Filled, Errno> {
        let guest = guest & !(PAGE - 1);
        let seen = self.changes();
        let slot = self.tables.slots.lock().at(guest).copied();
        let slot = slot.filter(|slot| !(is_store && slot.is_read_only));
        let Some(slot) = slot else {
            return Ok(Filled::Device);
        };
        let access = if is_store {
            Access::Write
        } else {
            Access::Read
        };
        let at = VirtAddr::new(slot.owner_of(guest));
        fault(at, access).map_err(|why| match why {
            Fault::OutOfMemory => Errno::ENOMEM,
            _ => Errno::EFAULT,
        })?;
        let mut table = LeafTable::make_nested(self.tables.top, VirtAddr::new(guest))
            .map_err(|_| Errno::ENOMEM)?;
        let around = self.tables.around(&slot, guest);
        let mut found = [Backed::Nothing; IN_ORDER as usize];
        let places = || (around.start..around.end).step_by(PAGE_SIZE);
        mm.look(|space| {
            for (place, found) in places().zip(&mut found) {
                *found = space.backing_for_guest(VirtAddr::new(slot.owner_of(place)));
            }
        });
        let slots = self.tables.slots.lock();
        if self.tables.changes.load(Ordering::Relaxed) != seen {
            return Ok(Filled::Page);
        }
        for (place, found) in places().zip(found) {
            let is_wanted = place == guest;
            let (frame, takes_stores) = match found {
                Backed::Page(frame, takes_stores) => (frame, takes_stores),
                // Not memory, such as a device that the owner has mapped.
                Backed::Other if is_wanted => return Err(Errno::EFAULT),
                Backed::Other | Backed::Nothing => continue,
            };
            let mut flags = PageFlags::USER | PageFlags::EXECUTE;
            if takes_stores && !slot.is_read_only {
                flags = flags | PageFlags::WRITE;
            }
            let place = VirtAddr::new(place);
            if is_wanted {
                table.replace(place, frame, flags);
            } else {
                table.map(place, frame, flags | PageFlags::UNUSED);
            }
        }
        drop(slots);
        Ok(Filled::Page)
    }

    /// Whether `mm` is the owner's.
    pub fn is_of(&self, mm: &Mm) -> bool {
        mm.has_root(&self.owner)
    }

    /// The slot that has `guest`, if any.
    pub fn slot_at(&self, guest: u64) -> Option<Slot> {
        self.tables.slots.lock().at(guest).copied()
    }

    /// The entry of the guest's own page tables at `guest`, of eight bytes if
    /// `is_wide` and otherwise of four, read as the CPU does, or `None` where
    /// the guest has no memory. `mm` is the owner's, and the caller holds
    /// nothing.
    pub fn read_entry(&self, mm: &Mm, guest: u64, is_wide: bool) -> Result<Option<u64>, Errno> {
        self.with_word(mm, guest, false, |word| match is_wide {
            // SAFETY: the word is aligned and in memory, which stays the
            // guest's meanwhile. All others that store there are programs, or
            // the guest.
            true => unsafe { AtomicU64::from_ptr(word.cast()) }.load(Ordering::Acquire),
            // SAFETY: as above.
            false => unsafe { AtomicU32::from_ptr(word.cast()) }
                .load(Ordering::Acquire)
                .into(),
        })
    }

    /// Makes such an entry `new` if it is `old`, and says whether it was.
    pub fn replace_entry(
        &self,
        mm: &Mm,
        guest: u64,
        is_wide: bool,
        [old, new]: [u64; 2],
    ) -> Result<Option<bool>, Errno> {
        let (done, not) = (Ordering::AcqRel, Ordering::Relaxed);
        self.with_word(mm, guest, true, |word| match is_wide {
            // SAFETY: as in `read_entry`, and the guest may store there.
            true => unsafe { AtomicU64::from_ptr(word.cast()) }
                .compare_exchange(old, new, done, not)
                .is_ok(),
            // SAFETY: as above.
            false => unsafe { AtomicU32::from_ptr(word.cast()) }
                .compare_exchange(old as u32, new as u32, done, not)
                .is_ok(),
        })
    }

    /// Calls `f` with where the kernel has the word at `guest`, once the guest
    /// has it.
    fn with_word<R>(
        &self,
        mm: &Mm,
        guest: u64,
        is_store: bool,
        f: impl Fn(*mut u8) -> R,
    ) -> Result<Option<R>, Errno> {
        // Entries are where their size has them.
        let guest = guest & !3;
        loop {
            {
                // Nobody has the frame before the entry for it is gone, for
                // which it takes the lock.
                let _slots = self.tables.slots.lock();
                match paging::query(self.tables.top, VirtAddr::new(guest)) {
                    Some((frame, flags)) if !is_store || flags.contains(PageFlags::WRITE) => {
                        let word = PhysAddr::new(frame.as_u64() + guest % PAGE);
                        return Ok(Some(f(word.to_virt().as_ptr())));
                    }
                    _ => {}
                }
            }
            let filled = self.fill(mm, guest, is_store, |at, access| {
                mm.with_faults(|space| space.handle_fault(at, access))
            })?;
            if filled == Filled::Device {
                return Ok(None);
            }
            if signal::pending() {
                return Err(Errno::EINTR);
            }
            sched::reschedule_if_needed();
        }
    }

    /// The frame that the guest has at `guest`, and whether it takes stores.
    #[cfg(feature = "ktest")]
    pub fn frame_at(&self, guest: u64) -> Option<(PhysAddr, bool)> {
        let page = paging::query(self.tables.top, VirtAddr::new(guest));
        page.map(|(frame, flags)| (frame, flags.contains(PageFlags::WRITE)))
    }

    /// Whether each page that the guest has is the owner's, with no more
    /// rights. That holds whenever nobody is about to change the owner's.
    #[cfg(feature = "ktest")]
    pub fn is_true(&self, mm: &Mm) -> bool {
        mm.with(|space| {
            let slots = self.tables.slots.lock();
            let mut is_true = true;
            let all = VirtAddr::new(0)..VirtAddr::new(kvm::slots::GUEST_END);
            paging::leaves(self.tables.top, all.start, all.end, |leaf| {
                let guest = leaf.virt.as_u64();
                let is_stored = leaf.flags().contains(PageFlags::WRITE);
                is_true &= slots.at(guest).is_some_and(|slot| {
                    let own = space.backing_for_guest(VirtAddr::new(slot.owner_of(guest)));
                    match own {
                        Backed::Page(frame, takes_stores) => {
                            frame == leaf.frame()
                                && (!is_stored || takes_stores && !slot.is_read_only)
                        }
                        Backed::Other | Backed::Nothing => false,
                    }
                });
            });
            is_true
        })
    }
}

impl Drop for Memory {
    fn drop(&mut self) {
        // The tables go with the last that uses them, which may be a CPU that
        // tells them of a change.
        self.owner.nested.remove(&self.tables);
    }
}

/// What the owner of a guest has at one of its addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backed {
    Nothing,
    /// A frame of memory, and whether it takes stores.
    Page(PhysAddr, bool),
    /// Something that a guest may not have.
    Other,
}

impl Tables {
    /// The pages to map with the one at `guest`: the group that it is in,
    /// which is a larger one if the guest has all of the group before.
    fn around(&self, slot: &Slot, guest: u64) -> Range<u64> {
        let group = |pages: u64| {
            let start = guest & !(pages * PAGE - 1);
            start..start + pages * PAGE
        };
        let large = group(IN_ORDER);
        let size = large.end - large.start;
        let goes_in_order = large.start == guest
            && large.start.checked_sub(size).is_some_and(|before| {
                let table = LeafTable::find(self.top, VirtAddr::new(before));
                table.is_some_and(|table| table.holds(before..large.start))
            });
        let group = if goes_in_order { large } else { group(AROUND) };
        group.start.max(slot.guest)..group.end.min(slot.guest + slot.size)
    }

    /// Takes all entries for `guest` away. The caller counted a change.
    fn clear(&self, guest: Range<u64>) {
        let mut at = guest.start;
        while at < guest.end {
            let Some(first) = paging::first_table(self.top, at..guest.end) else {
                return;
            };
            at = guest
                .end
                .min((first.as_u64() / TABLE_SPAN + 1) * TABLE_SPAN);
            // One table at a time, as interrupts wait meanwhile.
            let _slots = self.slots.lock();
            paging::leaves(self.top, first, VirtAddr::new(at), |leaf| {
                leaf.unmap();
            });
        }
    }

    /// The owner has something else, or fewer rights, at `owner` from here on.
    fn forget(&self, owner: &Range<u64>) {
        {
            let _slots = self.slots.lock();
            self.changes.fetch_add(1, Ordering::Release);
        }
        // What a fault writes from here on is what the owner has now, in any
        // slot.
        let mut from = 0;
        let next = |from| {
            let slots = self.slots.lock();
            let guests = slots.guests_of(owner.start, owner.end - owner.start);
            let guests = guests.map(|(guest, size)| (guest.max(from), guest + size));
            guests.filter(|(start, end)| start < end).min()
        };
        while let Some((start, end)) = next(from) {
            self.clear(start..end);
            from = end;
        }
        self.changes.fetch_add(1, Ordering::Release);
    }

    /// Whether the guest used the page at `owner` since the last call.
    fn take_young(&self, owner: VirtAddr) -> bool {
        let slots = self.slots.lock();
        let guests = slots.guests_of(owner.as_u64(), PAGE);
        guests.fold(false, |is_young, (guest, _)| {
            paging::take_young(self.top, VirtAddr::new(guest)) | is_young
        })
    }
}

impl Drop for Tables {
    fn drop(&mut self) {
        paging::free_user_tables(self.top);
        paging::free_user_root(self.top);
    }
}

/// The machines whose memory is a program's.
pub(super) struct Machines {
    /// How many there are, which is all that costs a program without any.
    count: AtomicUsize,
    /// A place stays its machine's until that goes, and is free after that.
    list: IrqSpinLock<Vec<Option<Arc<Tables>>>>,
}

impl Machines {
    pub(super) const fn new() -> Machines {
        Machines {
            count: AtomicUsize::new(0),
            list: IrqSpinLock::new(Vec::new()),
        }
    }

    fn add(&self, tables: &Arc<Tables>) -> Result<(), Errno> {
        // The memory for a longer list is asked for without the lock.
        let mut longer = Vec::new();
        loop {
            let mut list = self.list.lock();
            if longer.capacity() > list.capacity() {
                longer.append(&mut list);
                mem::swap(&mut *list, &mut longer);
            }
            let has_room = list.len() < list.capacity();
            if let Some(place) = list.iter_mut().find(|place| place.is_none()) {
                *place = Some(tables.clone());
                break;
            } else if has_room {
                list.push(Some(tables.clone()));
                break;
            }
            let most = list.len();
            drop(list);
            longer = asked::room(2 * most + 1)?;
        }
        self.count.fetch_add(1, Ordering::Relaxed);
        // Whoever does not see it yet changed the owner's entries before, and
        // the first fault of the guest sees them.
        fence(Ordering::SeqCst);
        Ok(())
    }

    fn remove(&self, tables: &Arc<Tables>) {
        let mut list = self.list.lock();
        let is_it = |place: &Option<Arc<Tables>>| {
            let found = place.as_ref();
            found.is_some_and(|found| Arc::ptr_eq(found, tables))
        };
        let place = list.iter_mut().find(|place| is_it(place));
        let place = place.and_then(Option::take);
        drop(list);
        debug_assert!(place.is_some(), "a machine that nobody added");
        self.count.fetch_sub(1, Ordering::Relaxed);
    }

    /// Calls `f` for each, with nothing held.
    fn each(&self, mut f: impl FnMut(&Tables)) {
        if !self.is_any() {
            return;
        }
        for place in 0.. {
            let tables = match self.list.lock().get(place) {
                Some(tables) => tables.clone(),
                None => return,
            };
            if let Some(tables) = tables {
                f(&tables);
            }
        }
    }

    pub(super) fn is_any(&self) -> bool {
        self.count.load(Ordering::Relaxed) != 0
    }

    /// What the owner had at `owner` is gone, or takes no stores any more. The
    /// caller goes on to ask the CPUs, which see that when they come back to
    /// a guest.
    pub(super) fn forget(&self, owner: &Range<u64>) {
        if self.is_any() {
            self.each(|tables| tables.forget(owner));
            fence(Ordering::SeqCst);
        }
    }

    /// Whether a guest used the owner's page at `owner` since the last call.
    pub(super) fn take_young(&self, owner: VirtAddr) -> bool {
        let mut is_young = false;
        self.each(|tables| is_young |= tables.take_young(owner));
        is_young
    }
}
