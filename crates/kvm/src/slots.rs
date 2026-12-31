//! Where the memory of a guest is in its owner. Each slot maps a run of the
//! guest's addresses to as many of the owner's.

use alloc::vec::Vec;

use abi::Errno;

/// The slots a machine can have. QEMU ends if it needs more, for shadowed
/// firmware, devices that a guest has for itself and memory that comes later.
pub const MOST: usize = 512;
/// What is above has no memory: four levels of tables lead to twice as much.
pub const GUEST_END: u64 = 1 << 47;

const PAGE: u64 = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slot {
    pub number: u32,
    pub guest: u64,
    pub owner: u64,
    pub size: u64,
    /// A store goes to the owner, as one to a device does.
    pub is_read_only: bool,
    /// Notes which pages the guest stores to.
    pub is_logged: bool,
}

impl Slot {
    fn guest_end(&self) -> u64 {
        self.guest + self.size
    }

    /// Where the owner has the byte at `guest`, which is in the slot.
    pub fn owner_of(&self, guest: u64) -> u64 {
        self.owner + (guest - self.guest)
    }

    fn overlaps(&self, other: &Slot) -> bool {
        self.guest < other.guest_end() && other.guest < self.guest_end()
    }
}

/// What a change means for the pages that the guest has already.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// Nothing.
    None,
    /// Those of this slot as it was are no longer there.
    Gone(Slot),
    /// Stores to this one have to be seen from here on.
    Logged(Slot),
}

pub struct Slots {
    /// In the order of the guest's addresses.
    all: Vec<Slot>,
    /// One that is gone, but the guest may still have pages of it.
    leaving: Option<Slot>,
}

impl Slots {
    pub fn new() -> Result<Slots, Errno> {
        Ok(Slots {
            all: asked::room(MOST)?,
            leaving: None,
        })
    }

    /// Makes, changes or, with the size 0, removes a slot. `owner_end` is the
    /// first address that no program has. After [`Change::Gone`] the caller has
    /// to take the pages from the guest and call [`Slots::has_left`] before it
    /// sets another.
    pub fn set(&mut self, slot: Slot, owner_end: u64) -> Result<Change, Errno> {
        let ends_by = |start: u64, end: u64| {
            start
                .checked_add(slot.size)
                .is_some_and(|found| found <= end)
        };
        if slot.number as usize >= MOST
            || !(slot.guest | slot.owner | slot.size).is_multiple_of(PAGE)
            || !ends_by(slot.guest, GUEST_END)
            || !ends_by(slot.owner, owner_end)
        {
            return Err(Errno::EINVAL);
        }
        let at = self.all.iter().position(|old| old.number == slot.number);
        let old = at.map(|at| self.all[at]);
        if slot.size == 0 {
            let at = at.ok_or(Errno::EINVAL)?;
            let old = self.all.remove(at);
            self.leaving = Some(old);
            return Ok(Change::Gone(old));
        }
        if let Some(old) = old {
            let same = |slot: &Slot| (slot.size, slot.owner, slot.is_read_only);
            if same(&old) != same(&slot) {
                return Err(Errno::EINVAL);
            }
        }
        let mut others = self.all.iter().filter(|other| other.number != slot.number);
        if others.any(|other| other.overlaps(&slot)) {
            return Err(Errno::EEXIST);
        }
        if let Some(at) = at {
            self.all.remove(at);
        }
        let at = self.all.partition_point(|other| other.guest < slot.guest);
        // There is room, as each number is there once.
        self.all.insert(at, slot);
        Ok(match old {
            Some(old) if old.guest != slot.guest => {
                self.leaving = Some(old);
                Change::Gone(old)
            }
            Some(old) if slot.is_logged && !old.is_logged => Change::Logged(slot),
            _ => Change::None,
        })
    }

    /// The guest has nothing any more of what was gone.
    pub fn has_left(&mut self) {
        self.leaving = None;
    }

    pub fn numbered(&self, number: u32) -> Option<&Slot> {
        self.all.iter().find(|slot| slot.number == number)
    }

    /// The slot that has `guest`. Where there is none, there is a device.
    pub fn at(&self, guest: u64) -> Option<&Slot> {
        let after = self.all.partition_point(|slot| slot.guest <= guest);
        let slot = self.all[..after].last()?;
        (guest < slot.guest_end()).then_some(slot)
    }

    /// Each run of the guest's addresses, as start and size, that is mapped to
    /// some of the `size` bytes at `owner`, in no order. There may be several,
    /// as slots may have the same memory, and one that is about to leave counts.
    pub fn guests_of(&self, owner: u64, size: u64) -> impl Iterator<Item = (u64, u64)> + '_ {
        let end = owner.saturating_add(size);
        self.all
            .iter()
            .chain(&self.leaving)
            .filter_map(move |slot| {
                let first = owner.max(slot.owner);
                let last = end.min(slot.owner + slot.size);
                (first < last).then(|| (slot.guest + (first - slot.owner), last - first))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    const END: u64 = 1 << 46;

    fn slot(number: u32, guest: u64, owner: u64, pages: u64) -> Slot {
        Slot {
            number,
            guest: guest * PAGE,
            owner: owner * PAGE,
            size: pages * PAGE,
            is_read_only: false,
            is_logged: false,
        }
    }

    /// Low memory, a hole, and high memory. The first slot is there twice.
    fn some() -> Slots {
        let mut slots = Slots::new().unwrap();
        for one in [
            slot(1, 0x100, 0x1010, 16),
            slot(0, 0, 0x1000, 16),
            slot(2, 0x200, 0x1008, 4),
        ] {
            assert_eq!(slots.set(one, END), Ok(Change::None));
        }
        slots
    }

    #[test]
    fn an_address_leads_to_its_slot() {
        let slots = some();
        let owner = |page: u64| Some(slots.at(page * PAGE + 7)?.owner_of(page * PAGE + 7));
        for (page, wanted) in [
            (0, Some(0x1000)),
            (15, Some(0x100f)),
            (16, None),
            (0xff, None),
            (0x100, Some(0x1010)),
            (0x10f, Some(0x101f)),
            (0x110, None),
            (0x203, Some(0x100b)),
        ] {
            let wanted = wanted.map(|page| page * PAGE + 7);
            assert_eq!(owner(page), wanted, "page {page:#x}");
        }
    }

    #[test]
    fn a_page_of_the_owner_leads_to_all_guests() {
        let slots = some();
        let guests = |owner: u64, pages: u64| -> Vec<(u64, u64)> {
            let pages = slots.guests_of(owner * PAGE, pages * PAGE);
            pages.map(|(at, size)| (at / PAGE, size / PAGE)).collect()
        };
        assert_eq!(guests(0x1000, 1), [(0, 1)]);
        assert_eq!(guests(0x1009, 1), [(9, 1), (0x201, 1)]);
        assert_eq!(guests(0x100a, 8), [(10, 6), (0x100, 2), (0x202, 2)]);
        assert_eq!(guests(0x1020, 100), []);
        let everything = slots.guests_of(0, u64::MAX).count();
        assert_eq!(everything, 3);
    }

    #[test]
    fn a_slot_moves_goes_and_is_logged() {
        let mut slots = some();
        let old = slot(1, 0x100, 0x1010, 16);
        let moved = slot(1, 0x300, 0x1010, 16);
        assert_eq!(slots.set(moved, END), Ok(Change::Gone(old)));
        // The guest may still have the pages.
        let guests = |slots: &Slots| -> Vec<_> {
            let guests = slots.guests_of(old.owner, PAGE);
            guests.map(|(guest, _)| guest / PAGE).collect()
        };
        assert_eq!(guests(&slots), [0x300, 0x100]);
        slots.has_left();
        assert_eq!(guests(&slots), [0x300]);
        assert!(slots.at(0x100 * PAGE).is_none());
        assert_eq!(slots.at(0x30f * PAGE), Some(&moved));
        let logged = Slot {
            is_logged: true,
            ..moved
        };
        assert_eq!(slots.set(logged, END), Ok(Change::Logged(logged)));
        assert_eq!(slots.set(logged, END), Ok(Change::None));
        assert_eq!(slots.set(moved, END), Ok(Change::None));
        let none = slot(1, 0, 0, 0);
        assert_eq!(slots.set(none, END), Ok(Change::Gone(moved)));
        assert_eq!(slots.set(none, END), Err(Errno::EINVAL));
        assert!(slots.numbered(1).is_none());
    }

    #[test]
    fn what_makes_no_sense_is_refused() {
        let mut slots = some();
        let odd = Slot {
            guest: 0x400 * PAGE + 1,
            ..slot(3, 0, 0x2000, 1)
        };
        let read_only = Slot {
            is_read_only: true,
            ..slot(1, 0x100, 0x1010, 16)
        };
        let end = END / PAGE;
        for (one, wanted) in [
            (odd, Errno::EINVAL),
            (read_only, Errno::EINVAL),
            // Another size and another place in the owner.
            (slot(1, 0x100, 0x1010, 15), Errno::EINVAL),
            (slot(1, 0x100, 0x1011, 16), Errno::EINVAL),
            (slot(MOST as u32, 0x400, 0x2000, 1), Errno::EINVAL),
            // One more than there is, and around the end.
            (slot(3, 0x400, end - 1, 2), Errno::EINVAL),
            (slot(3, GUEST_END / PAGE - 1, 0x2000, 2), Errno::EINVAL),
            (slot(3, 0x400, 0x2000, u64::MAX / PAGE), Errno::EINVAL),
            (slot(3, 15, 0x2000, 1), Errno::EEXIST),
            (slot(3, 0xf0, 0x2000, 0x200), Errno::EEXIST),
            // Onto another.
            (slot(1, 1, 0x1010, 16), Errno::EEXIST),
        ] {
            assert_eq!(slots.set(one, END), Err(wanted), "{one:x?}");
        }
        assert_eq!(slots.all.len(), 3);
        assert_eq!(slots.set(slot(3, 16, end - 1, 1), END), Ok(Change::None));
    }
}
