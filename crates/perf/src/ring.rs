//! Where the records of a ring go that a program reads while they are written.
//!
//! The program maps the ring and says how far it has read. Records are never
//! written over what it has not read: one that has no room is lost, and the next
//! one that has room comes after a record of how many were. In a ring that
//! `overwrites` the newest records stay instead, whatever was read.

use crate::record;

/// The positions of a ring of `size` bytes, a power of two. They only grow: a
/// record is at its position modulo `size`.
#[derive(Clone, Copy, Debug)]
pub struct Ring {
    size: u64,
    overwrites: bool,
    /// Where the next record goes.
    head: u64,
    /// How many records found no room since the last one that did.
    lost: u64,
    /// How many bytes are to come before whoever waits is told.
    watermark: u64,
    told_at: u64,
}

/// Room for a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Room {
    /// Where the record of lost ones goes, and how many those are.
    pub lost: Option<(u64, u64)>,
    /// Where the record itself goes.
    pub at: u64,
    /// Whether enough came for the program to look.
    pub is_due: bool,
}

impl Ring {
    /// A ring that tells of every `watermark` bytes, or of each half of it if
    /// that is 0.
    pub fn new(size: u64, overwrites: bool, watermark: u64) -> Ring {
        assert!(size.is_power_of_two(), "a ring of {size} bytes");
        let most = (size / 2).max(1);
        Ring {
            size,
            overwrites,
            head: 0,
            lost: 0,
            watermark: match watermark {
                0 => most,
                bytes => bytes.min(size),
            },
            told_at: 0,
        }
    }

    /// How far the records go. The program may read up to there once they are
    /// written.
    pub fn head(&self) -> u64 {
        self.head
    }

    /// Takes `len` bytes, a multiple of 8, for a record. The program has read up
    /// to `tail`, or says so. `trailer` is how much a record of lost ones has
    /// after its own fields. `None` if there is no room: the record is lost.
    pub fn take(&mut self, len: usize, tail: u64, trailer: usize) -> Option<Room> {
        debug_assert!(len.is_multiple_of(8) && trailer.is_multiple_of(8));
        let before = match self.lost {
            0 => 0,
            _ => (record::LOST + trailer) as u64,
        };
        let len = before + len as u64;
        // A tail past the head, or far behind it, is no place that the program
        // can have read to. The ring counts as full.
        let used = self.head.wrapping_sub(tail);
        let has_room = match self.overwrites {
            true => len <= self.size,
            false => used <= self.size && len <= self.size - used,
        };
        if !has_room {
            self.lost += 1;
            return None;
        }
        let lost = (self.lost != 0).then_some((self.head, self.lost));
        let at = self.head.wrapping_add(before);
        self.lost = 0;
        self.head = self.head.wrapping_add(len);
        let is_due = self.head.wrapping_sub(self.told_at) >= self.watermark;
        if is_due {
            self.told_at = self.head;
        }
        Some(Room { lost, at, is_due })
    }

    /// A record is lost before it asks for room.
    pub fn lose(&mut self) {
        self.lost += 1;
    }

    /// The program is told of all that there is.
    pub fn tell(&mut self) {
        self.told_at = self.head;
    }

    /// Whether the program was told of records that it has yet to read, if it
    /// has read up to `tail`.
    pub fn is_ready(&self, tail: u64) -> bool {
        (self.told_at.wrapping_sub(tail) as i64) > 0
    }

    /// Where in the ring the `len` bytes at the position `at` are: in one piece,
    /// or in two, the second at its start.
    pub fn pieces(&self, at: u64, len: usize) -> [(usize, usize); 2] {
        let start = at & (self.size - 1);
        let first = (self.size - start).min(len as u64) as usize;
        [(start as usize, first), (0, len - first)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(room: Option<Room>) -> Option<u64> {
        room.map(|room| room.at)
    }

    #[test]
    fn records_follow_each_other_until_the_ring_is_full() {
        let mut ring = Ring::new(64, false, 0);
        assert_eq!(at(ring.take(24, 0, 0)), Some(0));
        assert_eq!(at(ring.take(40, 0, 0)), Some(24));
        assert_eq!(ring.head(), 64);
        assert_eq!(ring.take(8, 0, 0), None);
        assert_eq!(ring.head(), 64);
    }

    #[test]
    fn what_was_lost_comes_before_the_next_record() {
        let mut ring = Ring::new(64, false, 0);
        ring.take(64, 0, 0);
        assert_eq!(ring.take(16, 0, 8), None);
        // There is room for the record, but not for that of the lost one too.
        assert_eq!(ring.take(16, 16, 8), None);
        let room = ring.take(16, 48, 8).unwrap();
        assert_eq!(room.lost, Some((64, 2)));
        assert_eq!(room.at, 64 + record::LOST as u64 + 8);
        assert_eq!(ring.take(8, 112, 8).unwrap().lost, None);
    }

    #[test]
    fn a_tail_that_cannot_be_is_a_full_ring() {
        // The last one is a byte more than the ring has before its head.
        for tail in [25, 64, 1 << 63, 24u64.wrapping_sub(65)] {
            let mut ring = Ring::new(64, false, 0);
            ring.take(24, 0, 0);
            assert_eq!(ring.take(8, tail, 0), None, "{tail}");
            assert_eq!(at(ring.take(8, 24, 0)), Some(24 + record::LOST as u64));
        }
    }

    #[test]
    fn one_that_overwrites_goes_on() {
        let mut ring = Ring::new(64, true, 0);
        for turn in 0..10 {
            assert_eq!(at(ring.take(48, 0, 0)), Some(48 * turn));
        }
        assert_eq!(ring.take(72, 0, 0), None);
    }

    #[test]
    fn it_tells_of_each_watermark() {
        let due = |ring: &mut Ring, len| {
            let tail = ring.head();
            ring.take(len, tail, 0).unwrap().is_due
        };
        let mut ring = Ring::new(64, false, 0);
        assert_eq!(
            [8, 16, 8, 24, 8].map(|len| due(&mut ring, len)),
            [false, false, true, false, true]
        );
        let mut ring = Ring::new(64, false, 1);
        assert!(due(&mut ring, 8) && due(&mut ring, 8));
        // More than the ring holds never comes together.
        let mut ring = Ring::new(64, false, 1 << 20);
        assert!(!due(&mut ring, 56) && due(&mut ring, 8));
    }

    #[test]
    fn it_is_ready_until_the_program_read_what_it_was_told_of() {
        let mut ring = Ring::new(64, false, 0);
        ring.take(8, 0, 0);
        assert!(!ring.is_ready(0));
        ring.tell();
        ring.take(8, 0, 0);
        assert!(ring.is_ready(0));
        assert!(!ring.is_ready(8) && !ring.is_ready(16));
    }

    #[test]
    fn a_record_may_go_on_at_the_start() {
        let ring = Ring::new(64, false, 0);
        assert_eq!(ring.pieces(64 + 8, 16), [(8, 16), (0, 0)]);
        assert_eq!(ring.pieces(56, 16), [(56, 8), (0, 8)]);
        assert_eq!(ring.pieces(u64::MAX - 7, 16), [(56, 8), (0, 8)]);
    }
}
