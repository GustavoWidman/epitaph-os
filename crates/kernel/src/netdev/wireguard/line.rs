//! Packets that many workers seal or open at a time and that still leave in
//! the order they came.
//!
//! A peer has a [`Line`] for each direction. A packet gets a [`Slot`] at its
//! end, and whichever worker is free does the work of the next one that
//! nobody has begun with. What is done goes on from the front of the line
//! only, so a packet waits for those before it. Whoever finishes a slot goes
//! on with what is done at the front, unless somebody does already.

use alloc::{collections::VecDeque, sync::Arc};
use core::mem;

use crate::sync::IrqSpinLock;

/// The most slots of a line, Linux's `MAX_QUEUED_PACKETS`.
const MOST: usize = 1024;
/// The most memory that the packets of a line keep.
const MOST_BYTES: usize = 4 << 20;

enum Stage<I, O> {
    Waiting(I),
    /// A worker has it.
    Taken,
    /// `None` if nothing came of it.
    Done(Option<O>),
}

pub struct Slot<I, O> {
    stage: IrqSpinLock<Stage<I, O>>,
    bytes: usize,
}

impl<I, O> Slot<I, O> {
    fn begin(&self) -> Option<I> {
        match mem::replace(&mut *self.stage.lock(), Stage::Taken) {
            Stage::Waiting(input) => Some(input),
            _ => None,
        }
    }

    pub fn finish(&self, output: Option<O>) {
        *self.stage.lock() = Stage::Done(output);
    }

    fn done(&self) -> Option<Option<O>> {
        match &mut *self.stage.lock() {
            Stage::Done(output) => Some(output.take()),
            _ => None,
        }
    }
}

pub struct Line<I, O> {
    slots: VecDeque<Arc<Slot<I, O>>>,
    /// How many of them, from the front, a worker began with.
    begun: usize,
    bytes: usize,
    /// Somebody goes on with what is done at the front, or a worker is about
    /// to.
    drained: bool,
}

impl<I, O> Default for Line<I, O> {
    fn default() -> Self {
        Line {
            slots: VecDeque::new(),
            begun: 0,
            bytes: 0,
            drained: false,
        }
    }
}

impl<I, O> Line<I, O> {
    /// Whether one more packet may join.
    pub fn has_room(&self) -> bool {
        self.slots.len() < MOST && self.bytes < MOST_BYTES
    }

    /// Puts `input`, which keeps `bytes`, at the end.
    pub fn push(&mut self, input: I, bytes: usize) {
        self.bytes += bytes;
        self.slots.push_back(Arc::new(Slot {
            stage: IrqSpinLock::new(Stage::Waiting(input)),
            bytes,
        }));
    }

    /// How many packets are in it, and one more while somebody goes on with
    /// the one that was in front.
    pub fn under_way(&self) -> usize {
        self.slots.len() + usize::from(self.drained)
    }

    /// Whether there is a packet that nobody has begun with.
    pub fn waits(&self) -> bool {
        self.begun < self.slots.len()
    }

    /// Takes the next one of those, and the slot to put it into when it is
    /// done.
    pub fn begin(&mut self) -> Option<(Arc<Slot<I, O>>, I)> {
        let slot = self.slots.get(self.begun)?.clone();
        self.begun += 1;
        let input = slot.begin()?;
        Some((slot, input))
    }

    /// Whether the caller is the one to go on with the front, until
    /// [`Line::pop`] finds nothing.
    pub fn start(&mut self) -> bool {
        !mem::replace(&mut self.drained, true)
    }

    /// Takes the front if it is done.
    pub fn pop(&mut self) -> Option<Option<O>> {
        let done = self.slots.front().and_then(|slot| slot.done());
        match done {
            Some(_) => {
                let slot = self.slots.pop_front();
                self.begun -= 1;
                self.bytes -= slot.map_or(0, |slot| slot.bytes);
            }
            None => self.drained = false,
        }
        done
    }

    /// Empties the line. The caller drops what was in it when it has let go of
    /// the peer.
    pub fn clear(&mut self) -> VecDeque<Arc<Slot<I, O>>> {
        self.begun = 0;
        self.bytes = 0;
        mem::take(&mut self.slots)
    }
}
