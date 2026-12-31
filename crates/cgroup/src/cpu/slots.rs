//! Small numbers for groups, by which each CPU finds what it has of one.
//!
//! What goes by them grows only when a group is made, by [`Room`] that whoever
//! makes it brings along. So nobody needs memory who has a scheduler locked, or
//! lets go of a group.

use alloc::{boxed::Box, vec::Vec};
use core::{mem, num::NonZeroU32};

/// The number of a group, which no other has for as long as the group is there.
pub type Slot = NonZeroU32;

/// For how many more slots there is room at a time.
const AT_ONCE: usize = 8;

/// One `X` for each slot.
pub struct Table<X> {
    blocks: Vec<Box<[X]>>,
}

/// Room in a [`Table`] for more slots.
pub struct Room<X> {
    /// With a capacity for all blocks, if the table has not enough.
    blocks: Vec<Box<[X]>>,
    more: Box<[X]>,
}

impl<X: Default> Room<X> {
    /// Room for a table that has `blocks`, see [`Slots::blocks`].
    pub fn new(blocks: usize) -> Room<X> {
        let is_full = blocks == 0 || blocks.is_power_of_two();
        Room {
            blocks: Vec::with_capacity(if is_full { 2 * blocks.max(1) } else { 0 }),
            more: (0..AT_ONCE).map(|_| X::default()).collect(),
        }
    }
}

impl<X> Table<X> {
    pub const fn new() -> Table<X> {
        Table { blocks: Vec::new() }
    }

    /// Takes `room` in, which was made for this table as it is. What the table
    /// has no use for any more stays there, to be freed without its lock.
    pub fn grow(&mut self, room: &mut Room<X>) {
        if room.blocks.capacity() > self.blocks.len() {
            room.blocks.append(&mut self.blocks);
            mem::swap(&mut room.blocks, &mut self.blocks);
        }
        assert!(
            self.blocks.len() < self.blocks.capacity(),
            "too little room"
        );
        self.blocks.push(mem::take(&mut room.more));
    }

    pub(super) fn blocks(&self) -> usize {
        self.blocks.len()
    }

    fn place(slot: Slot) -> (usize, usize) {
        let at = slot.get() as usize - 1;
        (at / AT_ONCE, at % AT_ONCE)
    }

    #[inline]
    pub fn get(&self, slot: Slot) -> Option<&X> {
        let (block, at) = Self::place(slot);
        self.blocks.get(block)?.get(at)
    }

    #[inline]
    pub fn get_mut(&mut self, slot: Slot) -> Option<&mut X> {
        let (block, at) = Self::place(slot);
        self.blocks.get_mut(block)?.get_mut(at)
    }
}

impl<X> Default for Table<X> {
    fn default() -> Table<X> {
        Table::new()
    }
}

/// The slots that no group has.
#[derive(Default)]
pub struct Slots {
    /// The next free one behind each that is free.
    next: Table<Option<Slot>>,
    first: Option<Slot>,
}

impl Slots {
    pub const fn new() -> Slots {
        Slots {
            next: Table::new(),
            first: None,
        }
    }

    pub fn take(&mut self) -> Option<Slot> {
        let slot = self.first?;
        self.first = self.next.get_mut(slot)?.take();
        Some(slot)
    }

    /// Takes back `slot`, which [`Slots::take`] gave out.
    pub fn give(&mut self, slot: Slot) {
        let next = self.next.get_mut(slot).expect("a slot from here");
        *next = self.first.replace(slot);
    }

    /// How many blocks each table has that goes by these slots.
    pub fn blocks(&self) -> usize {
        self.next.blocks()
    }

    /// Has more slots, once all tables that go by them have room for those.
    pub fn grow(&mut self, room: &mut Room<Option<Slot>>) {
        let count = self.blocks() * AT_ONCE;
        self.next.grow(room);
        let new = (count + 1..=count + AT_ONCE).rev();
        new.filter_map(|slot| Slot::new(slot as u32))
            .for_each(|slot| self.give(slot));
    }
}
