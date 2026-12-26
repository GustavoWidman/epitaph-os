//! The send queue: the bytes from the oldest unacknowledged one on, in the
//! buffers the program's writes filled.

use alloc::{collections::VecDeque, vec::Vec};

use super::{
    parts::{check, Wrong},
    recv::{kept, kept_by},
    room::Room,
};
use crate::bytes::{Bytes, Payload};

/// The room a buffer for a small write gets, so later small writes fill
/// it instead of each taking a buffer of its own.
const SMALL_BUFFER: usize = 4096;

#[derive(Default)]
pub struct SendQueue {
    buffers: VecDeque<Bytes>,
    len: usize,
    /// The memory that the buffers keep.
    kept: usize,
}

impl SendQueue {
    pub fn from_vec(buffers: Vec<Bytes>) -> Result<SendQueue, Wrong> {
        let is_right = !buffers.iter().any(Bytes::is_empty);
        check(is_right, "queue of bytes to send")?;
        Ok(SendQueue {
            len: buffers.iter().map(Bytes::len).sum(),
            kept: kept_by(buffers.iter()),
            buffers: buffers.into(),
        })
    }

    pub fn fits(&self, room: &mut Room) -> bool {
        room.send.fits(self.buffers.len())
    }

    /// Its buffers, which [fit](SendQueue::fits).
    pub fn to_vec(&self, room: &mut Room) -> Vec<Bytes> {
        room.send.take(self.buffers.iter().cloned())
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The memory that the queue keeps.
    pub fn kept(&self) -> usize {
        self.kept
    }

    fn add(&mut self, bytes: Bytes) {
        self.kept += kept(self.buffers.back(), &bytes, None);
        self.buffers.push_back(bytes);
    }

    /// Copies `data` to the end of the queue, into the last buffer while it
    /// has room and nothing shares it.
    pub fn write(&mut self, data: &[u8]) {
        let mut rest = data;
        if let Some(last) = self.buffers.back_mut() {
            let taken = last.append(rest);
            rest = &rest[taken..];
        }
        if !rest.is_empty() {
            let mut buffer = Vec::with_capacity(rest.len().max(SMALL_BUFFER));
            buffer.extend_from_slice(rest);
            self.add(Bytes::from_vec(buffer));
        }
        self.len += data.len();
    }

    /// Queues a whole buffer as it is.
    pub fn push(&mut self, bytes: Bytes) {
        if bytes.is_empty() {
            return;
        }
        self.len += bytes.len();
        self.add(bytes);
    }

    /// Drops the first `count` bytes, which the peer acknowledged.
    pub fn consume(&mut self, mut count: usize) {
        count = count.min(self.len);
        self.len -= count;
        while count > 0 {
            let front = self
                .buffers
                .front_mut()
                .expect("the queue holds count bytes");
            if front.len() <= count {
                count -= front.len();
                let gone = self.buffers.pop_front().expect("it is there");
                self.kept -= kept(None, &gone, self.buffers.front());
            } else {
                front.advance(count);
                count = 0;
            }
        }
    }

    /// Up to `length` bytes from `offset` on, in as many slices as a
    /// payload holds; shorter when they span more.
    pub fn payload(&self, offset: usize, length: usize) -> Payload {
        let mut payload = Payload::new();
        let mut skip = offset;
        let mut left = length.min(self.len.saturating_sub(offset));
        for buffer in &self.buffers {
            if left == 0 || payload.is_full() {
                break;
            }
            if skip >= buffer.len() {
                skip -= buffer.len();
                continue;
            }
            let take = (buffer.len() - skip).min(left);
            payload.push(buffer.slice(skip..skip + take));
            left -= take;
            skip = 0;
        }
        payload
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn small_writes_share_a_buffer() {
        let mut queue = SendQueue::default();
        for _ in 0..100 {
            queue.write(b"0123456789");
        }
        assert_eq!(queue.len(), 1000);
        assert_eq!(queue.buffers.len(), 1);
        let sent = queue.payload(0, 10);
        queue.write(b"abc");
        // A buffer a segment refers to is not written again.
        assert_eq!(queue.buffers.len(), 2);
        assert_eq!(sent.to_vec(), b"0123456789");
        assert_eq!(queue.payload(995, 100).to_vec(), b"56789abc");
        queue.consume(998);
        assert_eq!(queue.payload(0, 100).to_vec(), b"89abc");
    }

    #[test]
    fn a_buffer_counts_once_and_until_its_last_byte_is_gone() {
        let mut queue = SendQueue::default();
        queue.write(&[1; 10]);
        let small = queue.kept();
        assert!((SMALL_BUFFER..2 * SMALL_BUFFER).contains(&small), "{small}");
        queue.write(&[1; 90]);
        assert_eq!(queue.kept(), small);

        // Two parts of a buffer that is much larger than they are.
        let large = Bytes::from_vec(vec![2; 1 << 20]);
        queue.push(large.slice(0..100));
        queue.push(large.slice(200..300));
        let both = queue.kept();
        assert!((1 << 20..3 << 19).contains(&(both - small)), "{both}");

        queue.consume(99);
        assert_eq!(queue.kept(), both);
        queue.consume(1);
        let rest = queue.kept();
        assert_eq!(rest, both - small);
        queue.consume(150);
        assert!((1 << 20..rest).contains(&queue.kept()), "{}", queue.kept());
        queue.consume(50);
        assert_eq!(queue.kept(), 0);
    }
}
