//! The arithmetic of a ring of provided buffers: the program adds buffers at
//! the tail, and the kernel takes them from the head.

use abi::{uring::Buf, Errno};

/// Where the tail lies in the memory of the ring, in the place of a field of
/// its first entry that means nothing.
pub const TAIL: u64 = 14;
/// The most entries of a ring of buffers.
const MOST: u32 = 32768;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Queue {
    entries: u16,
    pub head: u16,
}

impl Queue {
    pub fn new(entries: u32) -> Result<Queue, Errno> {
        match entries.is_power_of_two() && entries <= MOST {
            true => Ok(Queue {
                entries: entries as u16,
                head: 0,
            }),
            false => Err(Errno::EINVAL),
        }
    }

    pub fn bytes(&self) -> u64 {
        u64::from(self.entries) * size_of::<Buf>() as u64
    }

    /// How many buffers there are, by the `tail` that the program wrote.
    pub fn filled(&self, tail: u16) -> u16 {
        tail.wrapping_sub(self.head).min(self.entries)
    }

    /// Where the buffer `ahead` of the head lies.
    pub fn place(&self, ahead: u16) -> u64 {
        let at = self.head.wrapping_add(ahead) & (self.entries - 1);
        u64::from(at) * size_of::<Buf>() as u64
    }

    pub fn advance(&mut self, count: u16) {
        self.head = self.head.wrapping_add(count);
    }
}

/// What the flags of a completion say about the buffer it used.
pub const fn completion_flags(id: u16) -> u32 {
    abi::uring::IORING_CQE_F_BUFFER | (id as u32) << abi::uring::IORING_CQE_BUFFER_SHIFT
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        for entries in [0, 3, 65536, u32::MAX] {
            assert_eq!(Queue::new(entries), Err(Errno::EINVAL));
        }
        assert_eq!(Queue::new(32768).unwrap().bytes(), 32768 * 16);
    }

    #[test]
    fn buffers_go_round() {
        let mut queue = Queue::new(4).unwrap();
        assert_eq!(queue.filled(0), 0);
        assert_eq!(queue.filled(3), 3);
        // The tail is the program's to write.
        assert_eq!(queue.filled(1000), 4);
        queue.advance(3);
        assert_eq!((queue.place(0), queue.place(1)), (48, 0));
        assert_eq!(queue.filled(5), 2);
        queue.head = u16::MAX;
        assert_eq!(
            (queue.filled(1), queue.place(0), queue.place(1)),
            (2, 48, 0)
        );
        queue.advance(2);
        assert_eq!(queue.head, 1);
    }

    #[test]
    fn flags_carry_the_id() {
        assert_eq!(completion_flags(0x1234), 0x1234_0001);
    }
}
