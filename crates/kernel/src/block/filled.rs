//! Which files of a filesystem have something in memory that can go without
//! them: pages, or names of a directory. Reclaim finds them here, however many
//! inodes are in memory beside them.
//!
//! A file goes in with the first of that ([`Pages::note_filled`]) and comes out
//! when a look finds that nothing is left ([`Pages::leave_if_empty`]), so one
//! whose pages come and go pays for it once between two looks. Both happen
//! under the lock of its pages, and the lock of a part here comes after that.
//!
//! [`Pages::note_filled`]: super::pages::Pages::note_filled
//! [`Pages::leave_if_empty`]: super::pages::Pages::leave_if_empty

use vfs::PageSet;

use crate::sync::IrqSpinLock;

/// How many parts there are, each with a lock of its own.
const PARTS: usize = 64;
/// How many neighbours are in one part: their inodes were often made one after
/// the other, and are in the same slabs.
const TOGETHER: u64 = 1024;

/// Where the file with the number `number` is among all: first by its part,
/// then by its number. Every number has a place of its own.
pub const fn place_of(number: u64) -> u64 {
    let part = number / TOGETHER % PARTS as u64;
    let row = number / (TOGETHER * PARTS as u64);
    (part << 58) + row * TOGETHER + number % TOGETHER
}

/// The number of the file at `place`.
pub const fn number_at(place: u64) -> u64 {
    let part = place >> 58;
    let row = (place << 6 >> 6) / TOGETHER;
    (row * PARTS as u64 + part) * TOGETHER + place % TOGETHER
}

pub struct Filled {
    parts: [IrqSpinLock<PageSet>; PARTS],
}

impl Default for Filled {
    fn default() -> Filled {
        Filled {
            parts: [const { IrqSpinLock::new(PageSet::new()) }; PARTS],
        }
    }
}

impl Filled {
    fn part(&self, place: u64) -> &IrqSpinLock<PageSet> {
        &self.parts[(place >> 58) as usize]
    }

    /// Puts in the file `number`.
    pub fn add(&self, number: u64) {
        let place = place_of(number);
        self.part(place).lock().insert(place..place + 1);
    }

    /// Takes the file `number` out, unless somebody has the lock.
    pub fn try_remove(&self, number: u64) -> bool {
        let place = place_of(number);
        let part = self.part(place).try_lock();
        part.map(|mut part| part.remove(place..place + 1)).is_some()
    }

    /// The place of the first file from `from` on. Only with `waits` does it
    /// look at a part whose lock somebody has.
    pub fn next(&self, from: u64, waits: bool) -> Option<u64> {
        self.parts[(from >> 58) as usize..]
            .iter()
            .filter_map(|part| match waits {
                true => Some(part.lock()),
                false => part.try_lock(),
            })
            .find_map(|part| part.first(from))
    }

    #[cfg(feature = "ktest")]
    pub fn has(&self, number: u64) -> bool {
        let place = place_of(number);
        self.part(place).lock().contains(place)
    }
}
