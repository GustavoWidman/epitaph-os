//! POSIX message queues.

use alloc::{
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};

use abi::Errno;

use super::Result;

/// `MQ_PRIO_MAX`: what the priority of a message is below.
pub const PRIORITIES: u32 = 32768;
/// What a queue never has room for, whoever makes it.
pub const MOST_MESSAGES: u64 = 65536;
pub const LONGEST_MESSAGE: u64 = 16 << 20;
/// What a message and a priority in use take up besides the
/// data, as Linux counts them.
const MESSAGE_OVERHEAD: u64 = 48;
const PRIORITY_OVERHEAD: u64 = 48;

/// What a queue has room for: so many messages, each of so many bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Room {
    pub messages: u64,
    pub size: u64,
}

impl Room {
    pub const MOST: Room = Room {
        messages: MOST_MESSAGES,
        size: LONGEST_MESSAGE,
    };

    /// The room the `mq_maxmsg` and `mq_msgsize` of `mq_open` ask for.
    /// `EINVAL` for none, or more than `most`.
    pub fn new(messages: i64, size: i64, most: Room) -> Result<Room> {
        let within = |asked: i64, most: u64| {
            let asked = u64::try_from(asked).ok();
            asked.filter(|asked| (1..=most).contains(asked))
        };
        match (within(messages, most.messages), within(size, most.size)) {
            (Some(messages), Some(size)) => Ok(Room { messages, size }),
            _ => Err(Errno::EINVAL),
        }
    }

    /// The bytes the queue counts for in `RLIMIT_MSGQUEUE`, full or not.
    pub fn cost(&self) -> u64 {
        let priorities = self.messages.min(PRIORITIES.into());
        self.messages * (self.size + MESSAGE_OVERHEAD) + priorities * PRIORITY_OVERHEAD
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Letter {
    pub priority: u32,
    pub data: Vec<u8>,
}

/// The messages of a queue: those of the highest priority go first, and of
/// those the oldest.
pub struct Queue {
    room: Room,
    letters: BTreeMap<u32, VecDeque<Vec<u8>>>,
    len: u64,
    bytes: u64,
    /// How many wait for a message.
    receivers: u32,
}

impl Queue {
    pub const fn new(room: Room) -> Queue {
        Queue {
            room,
            letters: BTreeMap::new(),
            len: 0,
            bytes: 0,
            receivers: 0,
        }
    }

    pub fn room(&self) -> Room {
        self.room
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn is_full(&self) -> bool {
        self.len == self.room.messages
    }

    /// How many bytes the messages hold together.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Adds `letter` to a queue that is not full. True if that is news to
    /// whoever asked to be told: the queue was empty, and nobody waits for
    /// the message.
    pub fn send(&mut self, letter: Letter) -> bool {
        debug_assert!(!self.is_full());
        let news = self.is_empty() && self.receivers == 0;
        self.len += 1;
        self.bytes += letter.data.len() as u64;
        let same = self.letters.entry(letter.priority).or_default();
        same.push_back(letter.data);
        news
    }

    pub fn receive(&mut self) -> Option<Letter> {
        let mut highest = self.letters.last_entry()?;
        let priority = *highest.key();
        let data = highest.get_mut().pop_front()?;
        if highest.get().is_empty() {
            highest.remove();
        }
        self.len -= 1;
        self.bytes -= data.len() as u64;
        Some(Letter { priority, data })
    }

    /// The message that follows the one in the place `last`, or the first one, in
    /// the order of [`Self::receive`], with its own place: its priority, and how
    /// many of that are older.
    pub fn following(&self, last: Option<(u32, usize)>) -> Option<((u32, usize), &[u8])> {
        let (priority, at) = last.map_or((u32::MAX, 0), |(priority, at)| (priority, at + 1));
        let mut rest = self.letters.range(..=priority).rev();
        let (&highest, same) = rest.next()?;
        if highest == priority && at >= same.len() {
            let (&lower, same) = rest.next()?;
            return Some(((lower, 0), same.front()?));
        }
        let at = if highest == priority { at } else { 0 };
        Some(((highest, at), same.get(at)?))
    }

    /// Counts one more who waits for a message, until it calls
    /// [`Self::stop_waiting`].
    pub fn start_waiting(&mut self) {
        self.receivers += 1;
    }

    /// The end of a wait. Its message may have come in the last moment, and
    /// nobody was told of it because of the wait, so whoever waited has to
    /// take it.
    pub fn stop_waiting(&mut self) -> Option<Letter> {
        self.receivers -= 1;
        self.receive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOM: Room = Room {
        messages: 4,
        size: 8,
    };

    fn letter(priority: u32, data: &[u8]) -> Letter {
        let data = data.to_vec();
        Letter { priority, data }
    }

    #[test]
    fn each_follows_the_one_that_is_received_before() {
        let mut queue = Queue::new(Room {
            messages: 100,
            size: 8,
        });
        assert_eq!(queue.following(None), None);
        for at in 0..60u8 {
            queue.send(Letter {
                priority: [7, 0, PRIORITIES - 1, 7][usize::from(at % 4)],
                data: alloc::vec![at; usize::from(at % 3)],
            });
        }
        let (mut last, mut all) = (None, Vec::new());
        while let Some((place, data)) = queue.following(last) {
            all.push(Letter {
                priority: place.0,
                data: data.to_vec(),
            });
            last = Some(place);
        }
        assert_eq!(all.len(), 60);
        let received: Vec<_> = core::iter::from_fn(|| queue.receive()).collect();
        assert_eq!(all, received);
    }

    #[test]
    fn the_highest_priority_goes_first_and_then_the_oldest() {
        let mut queue = Queue::new(ROOM);
        for (priority, data) in [(1, "a"), (7, "bb"), (0, "c"), (7, "d")] {
            assert!(!queue.is_full());
            queue.send(letter(priority, data.as_bytes()));
        }
        assert!(queue.is_full());
        assert_eq!((queue.len(), queue.bytes()), (4, 5));
        for (priority, data) in [(7, "bb"), (7, "d"), (1, "a"), (0, "c")] {
            assert_eq!(queue.receive(), Some(letter(priority, data.as_bytes())));
        }
        assert_eq!(queue.receive(), None);
        assert_eq!((queue.len(), queue.bytes()), (0, 0));
    }

    #[test]
    fn only_a_message_in_an_empty_queue_is_news() {
        let mut queue = Queue::new(ROOM);
        assert!(queue.send(letter(0, b"")));
        assert!(!queue.send(letter(0, b"")));
        queue.receive();
        assert!(!queue.send(letter(0, b"")));
    }

    #[test]
    fn a_message_somebody_waits_for_is_no_news() {
        let mut queue = Queue::new(ROOM);
        queue.start_waiting();
        queue.start_waiting();
        assert!(!queue.send(letter(3, b"x")));
        assert_eq!(queue.stop_waiting(), Some(letter(3, b"x")));
        assert_eq!(queue.stop_waiting(), None);
        assert!(queue.send(letter(0, b"")));
    }

    #[test]
    fn a_queue_asks_for_room_within_the_limits() {
        let most = Room {
            messages: 10,
            size: 8192,
        };
        assert_eq!(Room::new(10, 8192, most), Ok(most));
        for (messages, size) in [(0, 1), (1, 0), (-1, 1), (11, 1), (1, 8193), (1, -1)] {
            assert_eq!(Room::new(messages, size, most), Err(Errno::EINVAL));
        }
        // The default limits and the default RLIMIT_MSGQUEUE of 800 KiB.
        assert_eq!(most.cost(), 82_880);
        assert!(Room::MOST.cost() > 1 << 40);
    }
}
