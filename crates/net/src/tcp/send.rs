//! The send queue: the bytes from the oldest unacknowledged one on, in the
//! buffers the program's writes filled.

use alloc::{collections::VecDeque, vec::Vec};

use crate::bytes::{Bytes, Payload};

/// The room a buffer for a small write gets, so later small writes fill
/// it instead of each taking a buffer of its own.
const SMALL_BUFFER: usize = 4096;

#[derive(Default)]
pub struct SendQueue {
    buffers: VecDeque<Bytes>,
    len: usize,
}

impl SendQueue {
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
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
            self.buffers.push_back(Bytes::from_vec(buffer));
        }
        self.len += data.len();
    }

    /// Queues a whole buffer as it is.
    pub fn push(&mut self, bytes: Bytes) {
        if bytes.is_empty() {
            return;
        }
        self.len += bytes.len();
        self.buffers.push_back(bytes);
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
                self.buffers.pop_front();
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
}
