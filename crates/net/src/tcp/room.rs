//! Room for the lists of a connection's [`Parts`](super::parts::Parts).

use alloc::{collections::TryReserveError, vec::Vec};
use core::mem;

use super::{flight::Repeat, records::Record, seq::Seq};
use crate::bytes::Bytes;

/// Where [`Connection::parts`](super::Connection::parts) puts its lists. It asks
/// for no memory itself, as others may wait for the connection meanwhile.
#[derive(Default)]
pub struct Room {
    pub(super) send: List<Bytes>,
    pub(super) ready: List<Bytes>,
    pub(super) ahead: List<(Seq, Bytes)>,
    pub(super) records: List<Record>,
    pub(super) sacked: List<(Seq, Seq)>,
    pub(super) lost: List<(Seq, Seq)>,
    pub(super) repeats: List<Repeat>,
}

impl Room {
    /// Makes room for as much as the last connection had that did not fit.
    pub fn grow(&mut self) -> Result<(), TryReserveError> {
        let Self {
            send,
            ready,
            ahead,
            records,
            sacked,
            lost,
            repeats,
        } = self;
        send.grow()?;
        ready.grow()?;
        ahead.grow()?;
        records.grow()?;
        sacked.grow()?;
        lost.grow()?;
        repeats.grow()
    }
}

pub(super) struct List<T> {
    /// It is empty.
    room: Vec<T>,
    wanted: usize,
}

impl<T> Default for List<T> {
    fn default() -> Self {
        Self {
            room: Vec::new(),
            wanted: 0,
        }
    }
}

impl<T> List<T> {
    /// Whether `count` fit, which are those that it grows for if not.
    pub fn fits(&mut self, count: usize) -> bool {
        self.wanted = count;
        count <= self.room.capacity()
    }

    fn grow(&mut self) -> Result<(), TryReserveError> {
        self.room.try_reserve_exact(self.wanted)
    }

    /// A list of `items`, which [fit](List::fits).
    pub fn take(&mut self, items: impl Iterator<Item = T>) -> Vec<T> {
        let mut list = mem::take(&mut self.room);
        list.extend(items);
        list
    }
}
