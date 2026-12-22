//! The units, each in a slot that another takes once the unit is gone.

use std::ops::{Index, IndexMut};

use super::{Entry, State};
use crate::config::{Body, Load, Unit};
use crate::name::Name;

/// Names a unit for as long as the manager knows it: the number of its slot,
/// and in the upper half how many units had the slot before. An ID that
/// outlives its unit names nothing, whichever unit has the slot by then.
pub type UnitId = usize;

const HALF: u32 = usize::BITS / 2;

fn id(slot: u32, generation: u32) -> UnitId {
    slot as usize | (generation as usize) << HALF
}

fn slot(id: UnitId) -> u32 {
    id as u32
}

fn generation(id: UnitId) -> u32 {
    (id >> HALF) as u32
}

const _: () = assert!(usize::BITS == 64, "an ID holds two numbers of 32 bits");

struct Slot {
    generation: u32,
    entry: Option<Box<Entry>>,
}

pub(super) struct Table {
    slots: Vec<Slot>,
    vacant: Vec<u32>,
    /// The slots with a unit, in order. The manager goes through all units at
    /// every event, and there may have been many more once.
    taken: Vec<u32>,
    /// What an ID without a unit leads to.
    gone: Entry,
}

impl Table {
    pub fn new() -> Table {
        let mut unit = Unit::failed(Name::new("gone.target"), Load::NotFound);
        unit.body = Body::Plain;
        Table {
            slots: Vec::new(),
            vacant: Vec::new(),
            taken: Vec::new(),
            gone: Entry::new(unit),
        }
    }

    pub fn insert(&mut self, entry: Entry) -> UnitId {
        let slot = self.vacant.pop().unwrap_or_else(|| {
            self.slots.push(Slot {
                generation: 0,
                entry: None,
            });
            (self.slots.len() - 1) as u32
        });
        let place = &mut self.slots[slot as usize];
        place.entry = Some(Box::new(entry));
        if let Err(at) = self.taken.binary_search(&slot) {
            self.taken.insert(at, slot);
        }
        id(slot, place.generation)
    }

    pub fn remove(&mut self, id: UnitId) {
        let Some(held) = self.slots.get_mut(slot(id) as usize) else {
            return;
        };
        if held.generation != generation(id) || held.entry.take().is_none() {
            return;
        }
        if let Ok(at) = self.taken.binary_search(&slot(id)) {
            self.taken.remove(at);
        }
        // A slot without another generation to give stays empty.
        if let Some(next) = held.generation.checked_add(1) {
            held.generation = next;
            self.vacant.push(slot(id));
        }
    }

    pub fn get(&self, id: UnitId) -> Option<&Entry> {
        let held = self.slots.get(slot(id) as usize)?;
        held.entry
            .as_deref()
            .filter(|_| held.generation == generation(id))
    }

    pub fn iter(&self) -> impl Iterator<Item = (UnitId, &Entry)> {
        self.taken.iter().filter_map(|&slot| {
            let held = &self.slots[slot as usize];
            Some((id(slot, held.generation), held.entry.as_deref()?))
        })
    }

    pub fn values(&self) -> impl Iterator<Item = &Entry> {
        self.iter().map(|(_, entry)| entry)
    }

    /// The units there are, for a loop that changes them.
    pub fn ids(&self) -> Vec<UnitId> {
        self.iter().map(|(id, _)| id).collect()
    }
}

impl Index<UnitId> for Table {
    type Output = Entry;

    fn index(&self, id: UnitId) -> &Entry {
        self.get(id).unwrap_or(&self.gone)
    }
}

impl IndexMut<UnitId> for Table {
    fn index_mut(&mut self, id: UnitId) -> &mut Entry {
        match self.slots.get_mut(slot(id) as usize) {
            Some(Slot {
                generation: held,
                entry: Some(entry),
            }) if *held == generation(id) => entry,
            _ => {
                debug_assert!(false, "{id:#x} is gone");
                // Nothing that happened to another unit without a slot counts.
                self.gone.state = State::Plain { up: false };
                &mut self.gone
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str) -> Entry {
        Entry::new(Unit::failed(Name::new(name), Load::NotFound))
    }

    #[test]
    fn an_id_never_leads_to_the_next_unit_in_its_slot() {
        let mut table = Table::new();
        let kept = table.insert(entry("kept.service"));
        let old = table.insert(entry("old.service"));
        table.remove(old);
        assert!(table.get(old).is_none());
        let new = table.insert(entry("new.service"));
        assert_eq!(table.slots.len(), 2);
        assert!(table.get(old).is_none());
        // Removing the old unit again leaves the new one alone.
        table.remove(old);
        assert_eq!(table[new].unit.name.as_str(), "new.service");
        assert_eq!(table[kept].unit.name.as_str(), "kept.service");
        assert_eq!(table.ids(), [kept, new]);
    }

    #[test]
    fn units_that_went_cost_nothing_to_go_past() {
        let mut table = Table::new();
        let ids: Vec<_> = (0..1000)
            .map(|_| table.insert(entry("a.service")))
            .collect();
        for &id in &ids[..999] {
            table.remove(id);
        }
        assert_eq!(table.taken.len(), 1);
        assert_eq!(table.ids(), ids[999..]);
        // An empty slot is all that is left of each.
        assert!(size_of::<Slot>() <= 16);
    }

    #[test]
    fn a_slot_that_ran_out_of_generations_is_not_used_again() {
        let mut table = Table::new();
        table.insert(entry("a.service"));
        table.slots[0].generation = u32::MAX;
        table.remove(id(0, u32::MAX));
        assert_eq!(table.insert(entry("b.service")), id(1, 0));
    }
}
