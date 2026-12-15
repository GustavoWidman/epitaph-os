//! Message queues.

use alloc::{collections::VecDeque, vec::Vec};

use abi::Errno;

use super::Result;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// Above zero.
    pub kind: i64,
    pub data: Vec<u8>,
}

/// Which message a receiver takes: the first that fits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Want {
    Any,
    Kind(i64),
    /// `MSG_EXCEPT`: any but this.
    Except(i64),
    /// The lowest kind there is, if it is no higher than this.
    Lowest(i64),
}

impl Want {
    /// What the `msgtyp` of `msgrcv` asks for.
    pub fn new(kind: i64, except: bool) -> Want {
        match kind {
            0 => Want::Any,
            kind if kind < 0 => Want::Lowest(kind.checked_neg().unwrap_or(i64::MAX)),
            kind if except => Want::Except(kind),
            kind => Want::Kind(kind),
        }
    }
}

/// The messages of a queue, the oldest first.
#[derive(Default)]
pub struct Queue {
    messages: VecDeque<Message>,
    bytes: usize,
}

impl Queue {
    pub fn len(&self) -> usize {
        self.messages.len()
    }

    pub fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }

    /// How many bytes the messages hold together.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Whether a message of `len` bytes fits in a queue for `limit` bytes,
    /// which also takes no more messages than that, so that empty ones do
    /// not go on forever.
    pub fn fits(&self, len: usize, limit: usize) -> bool {
        self.bytes + len <= limit && self.messages.len() < limit
    }

    pub fn push(&mut self, message: Message) {
        self.bytes += message.data.len();
        self.messages.push_back(message);
    }

    /// Takes the message `want` asks for, if there is one. `E2BIG` if it is
    /// longer than `max`, unless it may be `cut` to that.
    pub fn take(&mut self, want: Want, max: usize, cut: bool) -> Result<Option<Message>> {
        let Some(at) = self.find(want) else {
            return Ok(None);
        };
        if self.messages[at].data.len() > max && !cut {
            return Err(Errno::E2BIG);
        }
        let mut message = self.messages.remove(at).expect("it was found");
        self.bytes -= message.data.len();
        message.data.truncate(max);
        Ok(Some(message))
    }

    fn find(&self, want: Want) -> Option<usize> {
        let mut kinds = self.messages.iter().map(|message| message.kind);
        match want {
            Want::Any => kinds.next().map(|_| 0),
            Want::Kind(kind) => kinds.position(|it| it == kind),
            Want::Except(kind) => kinds.position(|it| it != kind),
            Want::Lowest(most) => {
                let fits = kinds.enumerate().filter(|(_, kind)| *kind <= most);
                fits.min_by_key(|(_, kind)| *kind).map(|(at, _)| at)
            }
        }
    }

    /// The message `MSG_COPY` asks for: number `at`, of at most `max` bytes.
    pub fn copy(&self, at: usize, max: usize) -> Result<Message> {
        let message = self.messages.get(at).ok_or(Errno::ENOMSG)?;
        match message.data.len() <= max {
            true => Ok(message.clone()),
            false => Err(Errno::E2BIG),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn queue(kinds: &[i64]) -> Queue {
        let mut queue = Queue::default();
        for (at, &kind) in kinds.iter().enumerate() {
            let data = alloc::vec![at as u8; at + 1];
            queue.push(Message { kind, data });
        }
        queue
    }

    fn take(queue: &mut Queue, want: Want) -> Option<u8> {
        queue.take(want, 100, false).unwrap().map(|it| it.data[0])
    }

    #[test]
    fn messages_come_out_by_kind() {
        let mut queue = queue(&[5, 3, 9, 3, 1]);
        assert_eq!(take(&mut queue, Want::Kind(9)), Some(2));
        assert_eq!(take(&mut queue, Want::Kind(9)), None);
        assert_eq!(take(&mut queue, Want::Except(5)), Some(1));
        assert_eq!(take(&mut queue, Want::Lowest(4)), Some(4));
        assert_eq!(take(&mut queue, Want::Lowest(4)), Some(3));
        assert_eq!(take(&mut queue, Want::Lowest(4)), None);
        assert_eq!(take(&mut queue, Want::Any), Some(0));
        assert_eq!(take(&mut queue, Want::Any), None);
        assert_eq!((queue.len(), queue.bytes()), (0, 0));
    }

    #[test]
    fn the_first_of_the_lowest_goes_first() {
        let mut queue = queue(&[2, 1, 1]);
        assert_eq!(take(&mut queue, Want::Lowest(i64::MAX)), Some(1));
        assert_eq!(take(&mut queue, Want::Lowest(i64::MAX)), Some(2));
        assert_eq!(take(&mut queue, Want::Lowest(i64::MAX)), Some(0));
    }

    #[test]
    fn msgtyp_says_what_is_wanted() {
        assert_eq!(Want::new(0, true), Want::Any);
        assert_eq!(Want::new(4, false), Want::Kind(4));
        assert_eq!(Want::new(4, true), Want::Except(4));
        assert_eq!(Want::new(-4, true), Want::Lowest(4));
        assert_eq!(Want::new(i64::MIN, false), Want::Lowest(i64::MAX));
    }

    #[test]
    fn long_messages_stay_unless_they_may_be_cut() {
        let mut queue = queue(&[1, 1, 1]);
        take(&mut queue, Want::Any);
        assert_eq!(queue.take(Want::Any, 1, false), Err(Errno::E2BIG));
        assert_eq!((queue.len(), queue.bytes()), (2, 5));
        let cut = queue.take(Want::Any, 1, true).unwrap().unwrap();
        assert_eq!(cut.data, [1]);
        assert_eq!((queue.len(), queue.bytes()), (1, 3));
        assert_eq!(queue.copy(0, 2), Err(Errno::E2BIG));
        assert_eq!(queue.copy(0, 3).unwrap().data, [2, 2, 2]);
        assert_eq!(queue.copy(1, 3), Err(Errno::ENOMSG));
        assert_eq!(queue.len(), 1);
    }

    #[test]
    fn a_queue_has_room_for_its_bytes_and_as_many_messages() {
        let mut queue = Queue::default();
        assert!(queue.fits(3, 3) && !queue.fits(4, 3));
        for _ in 0..3 {
            assert!(queue.fits(0, 3));
            let data = Vec::new();
            queue.push(Message { kind: 1, data });
        }
        assert!(!queue.fits(0, 3));
    }
}
