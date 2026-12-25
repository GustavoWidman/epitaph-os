//! Bytes that wait between programs: in a pipe, or in the queues of a socket.
//! They can be many, so they have sections of their own, of one length each. No
//! kernel needs a large piece of memory for them, and the sum of a record is over
//! all of them.

use alloc::vec::Vec;

use crate::{
    order::sort_by_key,
    parts::{Holder, Pipe, UnixSocket, Waiting},
    section::Section,
    Bytes, Error, Record, Why,
};

/// How long each part is, but for the last of a holder.
pub const PART: usize = 64 << 10;

/// Adds the bytes of one holder to the parts of a record.
pub struct Writer<'a> {
    parts: &'a mut Vec<Waiting>,
    holder: Holder,
    /// Where the parts of the holder begin.
    first: usize,
}

impl<'a> Writer<'a> {
    /// The holder has no part among `parts` yet.
    pub fn new(parts: &'a mut Vec<Waiting>, holder: Holder) -> Self {
        let first = parts.len();
        Self {
            parts,
            holder,
            first,
        }
    }

    /// Adds the next bytes, of any length. If there is no memory, some of them
    /// may be there.
    pub fn add(&mut self, mut piece: &[u8]) -> Result<(), Why> {
        while !piece.is_empty() {
            let has_room = |part: &Waiting| part.data.0.len() < PART;
            if !self.parts[self.first..].last().is_some_and(has_room) {
                self.parts.try_reserve(1).map_err(|_| Why::NoMemory)?;
                self.parts.push(Waiting {
                    holder: self.holder.clone(),
                    part: (self.parts.len() - self.first) as u32,
                    data: Bytes::default(),
                });
            }
            let last = self.parts.len() - 1;
            let data = &mut self.parts[last].data.0;
            let (next, rest) = piece.split_at(piece.len().min(PART - data.len()));
            // Twice as much each time, but no more than the part may need.
            let wanted = (2 * data.len()).max(data.len() + next.len()).min(PART);
            let more = wanted - data.len();
            data.try_reserve_exact(more).map_err(|_| Why::NoMemory)?;
            data.extend_from_slice(next);
            piece = rest;
        }
        Ok(())
    }

    /// How many bytes the holder has.
    pub fn len(&self) -> u64 {
        let own = &self.parts[self.first..];
        own.iter().map(|part| part.data.0.len() as u64).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The bytes of one holder, from the first on.
pub struct Reader<'a> {
    parts: &'a [Waiting],
    /// How much of the first of them is taken.
    taken: usize,
}

impl Reader<'_> {
    /// Fills `out` with the next bytes.
    pub fn take(&mut self, mut out: &mut [u8]) -> Result<(), Why> {
        while !out.is_empty() {
            let (first, rest) = (self.parts.split_first())
                .ok_or(Why::Value("fewer bytes than their holder has"))?;
            let left = &first.data.0[self.taken..];
            let count = left.len().min(out.len());
            let (next, later) = out.split_at_mut(count);
            next.copy_from_slice(&left[..count]);
            out = later;
            self.taken += count;
            if self.taken == first.data.0.len() {
                (self.parts, self.taken) = (rest, 0);
            }
        }
        Ok(())
    }

    /// How many bytes nobody took yet.
    pub fn left(&self) -> u64 {
        let all = self.parts.iter().map(|part| part.data.0.len() as u64);
        all.sum::<u64>() - self.taken as u64
    }
}

impl Holder {
    pub fn pipe(number: u32) -> Self {
        Self {
            kind: Pipe::KIND,
            number,
        }
    }

    pub fn unix(number: u32) -> Self {
        Self {
            kind: UnixSocket::KIND,
            number,
        }
    }

    fn key(&self) -> (u32, u32) {
        (self.kind, self.number)
    }
}

impl Record {
    /// The bytes of `holder`, none if it has no part. The parts have to be in
    /// order, as [`Record::check`] sees to.
    pub fn waiting_in(&self, holder: &Holder) -> Reader<'_> {
        let key = holder.key();
        let first = (self.waiting).partition_point(|part| part.holder.key() < key);
        let count = self.waiting[first..].partition_point(|part| part.holder.key() == key);
        Reader {
            parts: &self.waiting[first..first + count],
            taken: 0,
        }
    }

    /// Everybody who may have bytes that wait, with how many.
    fn holders(&self) -> impl Iterator<Item = (Holder, u64)> + '_ {
        let of_pipe = |pipe: &Pipe| (Holder::pipe(pipe.number), pipe.waiting);
        let of_socket = |socket: &UnixSocket| (Holder::unix(socket.number), socket.waiting);
        let of_sockets = self.unix_sockets.iter().map(of_socket);
        self.pipes.iter().map(of_pipe).chain(of_sockets)
    }

    /// Each holder has the bytes that it says, in parts of which none is missing
    /// or there twice, and nobody else has any.
    pub(crate) fn check_waiting(&self) -> Result<(), Error> {
        let mut holders = Vec::new();
        for holder in self.holders() {
            let room = holders.try_reserve(1);
            room.map_err(|_| Why::NoMemory.of(Waiting::NAME))?;
            holders.push(holder);
        }
        sort_by_key(&mut holders, |(holder, _)| holder.key());
        let mut parts = self.waiting.iter().peekable();
        for (holder, mut left) in holders {
            let mut number = 0;
            while let Some(part) = parts.next_if(|part| part.holder == holder) {
                let len = part.data.0.len() as u64;
                if part.part != number || len != left.min(PART as u64) || len == 0 {
                    return Err(Why::Value("a part out of place").of(Waiting::NAME));
                }
                number += 1;
                left -= len;
            }
            if left != 0 {
                return Err(Why::Value("a part is missing").of(Waiting::NAME));
            }
        }
        match parts.next() {
            Some(_) => Err(Why::Value("bytes that nobody has").of(Waiting::NAME)),
            None => Ok(()),
        }
    }
}
