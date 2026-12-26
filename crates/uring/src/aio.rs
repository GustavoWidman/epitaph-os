//! The ring of completion events that an AIO context maps into the address
//! space of its program. The kernel writes events at the tail, and a program
//! takes them from the head, either with `io_getevents` or by itself.

use abi::{
    aio::{AioRing, IoEvent},
    Errno,
};

const PAGE: u64 = 4096;
const HEADER: u64 = size_of::<AioRing>() as u64;
const EVENT: u64 = size_of::<IoEvent>() as u64;
/// The most events a program may ask a ring for.
const MOST: u64 = 0x1000_0000 / EVENT;

/// Where a ring's events go. One slot stays empty, so that a full ring does
/// not look like an empty one.
#[derive(Debug)]
pub struct Events {
    slots: u32,
    tail: u32,
}

impl Events {
    /// For a program that asks for `wanted` requests at once, on a machine
    /// with `cpus` CPUs.
    pub fn sized(wanted: u32, cpus: u32) -> Result<Events, Errno> {
        let slots = u64::from(wanted.max(4 * cpus)) * 2;
        if slots > MOST {
            return Err(Errno::EINVAL);
        }
        let pages = (HEADER + (slots + 2) * EVENT).div_ceil(PAGE);
        Ok(Events {
            slots: ((pages * PAGE - HEADER) / EVENT) as u32,
            tail: 0,
        })
    }

    /// A ring of `pages` pages whose next event goes to the slot `tail`. `None`
    /// if there is no such ring.
    pub fn arrived(pages: usize, tail: u32) -> Option<Events> {
        let room = (pages as u64 * PAGE).checked_sub(HEADER)?;
        let slots = u32::try_from(room / EVENT).ok()?;
        (tail < slots).then_some(Events { slots, tail })
    }

    pub fn slots(&self) -> u32 {
        self.slots
    }

    pub fn tail(&self) -> u32 {
        self.tail
    }

    pub fn pages(&self) -> usize {
        (HEADER + u64::from(self.slots) * EVENT).div_ceil(PAGE) as usize
    }

    /// The page of slot `at`, and where in it the event goes: one never
    /// crosses pages.
    pub fn place(&self, at: u32) -> (usize, usize) {
        let offset = HEADER + u64::from(at % self.slots) * EVENT;
        ((offset / PAGE) as usize, (offset % PAGE) as usize)
    }

    /// How many events nobody has taken, by the `head` that the ring holds.
    pub fn unread(&self, head: u32) -> u32 {
        let head = head % self.slots;
        match self.tail >= head {
            true => self.tail - head,
            false => self.tail + self.slots - head,
        }
    }

    /// Whether there is a slot for the event of one more request, with
    /// `under_way` of them already to come.
    pub fn has_room(&self, head: u32, under_way: u32) -> bool {
        self.unread(head).saturating_add(under_way) < self.slots - 1
    }

    /// Takes the slot for the next event, which counts from when the ring
    /// holds the new tail.
    pub fn push(&mut self) -> u32 {
        let at = self.tail;
        self.tail = self.after(at, 1);
        at
    }

    /// The slot `count` after `at`.
    pub fn after(&self, at: u32, count: u32) -> u32 {
        ((u64::from(at % self.slots) + u64::from(count)) % u64::from(self.slots)) as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_fills_its_pages() {
        let events = Events::sized(1, 1).unwrap();
        assert_eq!((events.slots(), events.pages()), (127, 1));
        let events = Events::sized(128, 4).unwrap();
        assert_eq!((events.slots(), events.pages()), (383, 3));
        assert_eq!(Events::sized(u32::MAX, 1).unwrap_err(), Errno::EINVAL);
    }

    #[test]
    fn a_ring_goes_on() {
        for (wanted, cpus) in [(1, 1), (128, 4), (4096, 64)] {
            let mut events = Events::sized(wanted, cpus).unwrap();
            events.push();
            let mut again = Events::arrived(events.pages(), events.tail()).unwrap();
            assert_eq!(again.slots(), events.slots());
            assert_eq!(again.push(), events.push());
        }
        assert!(Events::arrived(0, 0).is_none());
        assert!(Events::arrived(1, 126).is_some());
        assert!(Events::arrived(1, 127).is_none());
    }

    #[test]
    fn events_lie_in_whole_pages() {
        let events = Events::sized(1000, 1).unwrap();
        for at in 0..events.slots() {
            let (page, offset) = events.place(at);
            assert!(page < events.pages());
            assert!(offset + size_of::<IoEvent>() <= PAGE as usize);
        }
        assert_eq!(events.place(0), (0, size_of::<AioRing>()));
        assert_eq!(events.place(events.slots()), events.place(0));
    }

    #[test]
    fn one_slot_stays_empty() {
        let mut events = Events::sized(1, 1).unwrap();
        for done in 0..events.slots() - 1 {
            assert!(events.has_room(0, 0));
            assert_eq!(events.push(), done);
            assert_eq!(events.unread(0), done + 1);
        }
        assert!(!events.has_room(0, 0));
        assert!(events.has_room(1, 0));
        assert!(!events.has_room(1, 1));
    }

    #[test]
    fn indexes_wrap() {
        let mut events = Events::sized(1, 1).unwrap();
        for _ in 0..events.slots() + 3 {
            events.push();
        }
        assert_eq!(events.tail(), 3);
        assert_eq!(events.unread(events.slots() - 2), 5);
        assert_eq!(events.after(events.slots() - 2, 5), 3);
    }

    /// The head is the program's to write.
    #[test]
    fn any_head_is_taken() {
        let mut events = Events::sized(1, 1).unwrap();
        events.push();
        for head in [0, 1, 126, 127, 128, u32::MAX] {
            assert!(events.unread(head) < events.slots());
            assert!(events.after(head, u32::MAX) < events.slots());
            events.has_room(head, u32::MAX);
        }
    }
}
