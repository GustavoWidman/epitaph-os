//! Packets that many workers seal or open at a time and that still leave in
//! the order they came.
//!
//! A peer has a [`Line`] for each direction. A packet gets a [`Slot`] at its
//! end, and whichever worker is free does the work of a slot. What is done
//! goes on from the front of the line only, so a packet waits for those
//! before it. Whoever finishes a slot goes on with what is done at the front,
//! unless somebody does already.

use alloc::{collections::VecDeque, sync::Arc};
use core::{
    mem,
    sync::atomic::{AtomicUsize, Ordering},
};

use spin::Once;

use crate::{mm, sync::IrqSpinLock};

/// The most slots of a line, Linux's `MAX_QUEUED_PACKETS`.
const MOST: usize = 1024;
/// The most memory that the packets of a line keep, and those of all lines,
/// which are also held to a part of the machine's memory.
const MOST_BYTES: usize = 4 << 20;
const MOST_BYTES_OF_ALL: usize = 64 << 20;
const SHARE_OF_ALL: usize = 16;

/// What the packets of all lines keep.
static BYTES: AtomicUsize = AtomicUsize::new(0);

/// The most that the packets of all lines may keep on this machine.
fn most_bytes_of_all() -> usize {
    static MOST: Once<usize> = Once::new();
    *MOST.call_once(|| {
        let memory = mm::stats().total_bytes as usize;
        MOST_BYTES_OF_ALL.min(memory / SHARE_OF_ALL)
    })
}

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
    /// What there is to do, for the first to ask. The peer may be gone, and
    /// then there is nothing.
    pub fn take(&self) -> Option<I> {
        let mut stage = self.stage.lock();
        if !matches!(*stage, Stage::Waiting(_)) {
            return None;
        }
        match mem::replace(&mut *stage, Stage::Taken) {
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

impl<I, O> Drop for Slot<I, O> {
    fn drop(&mut self) {
        BYTES.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

pub struct Line<I, O> {
    slots: VecDeque<Arc<Slot<I, O>>>,
    bytes: usize,
    /// Somebody goes on with what is done at the front, or a worker is about
    /// to.
    drained: bool,
}

impl<I, O> Default for Line<I, O> {
    fn default() -> Self {
        Line {
            slots: VecDeque::new(),
            bytes: 0,
            drained: false,
        }
    }
}

impl<I, O> Line<I, O> {
    /// Whether one more packet may join. The first always may, so that no
    /// line waits for another to move.
    pub fn has_room(&self) -> bool {
        self.slots.is_empty()
            || self.slots.len() < MOST
                && self.bytes < MOST_BYTES
                && BYTES.load(Ordering::Relaxed) < most_bytes_of_all()
    }

    /// Puts `input`, which keeps `bytes`, at the end.
    pub fn push(&mut self, input: I, bytes: usize) -> Arc<Slot<I, O>> {
        BYTES.fetch_add(bytes, Ordering::Relaxed);
        self.bytes += bytes;
        let slot = Arc::new(Slot {
            stage: IrqSpinLock::new(Stage::Waiting(input)),
            bytes,
        });
        self.slots.push_back(slot.clone());
        slot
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
                self.bytes -= slot.map_or(0, |slot| slot.bytes);
            }
            None => self.drained = false,
        }
        done
    }

    /// Empties the line. The caller takes from the slots what no worker has
    /// begun with, when it has let go of the peer.
    pub fn clear(&mut self) -> VecDeque<Arc<Slot<I, O>>> {
        self.bytes = 0;
        mem::take(&mut self.slots)
    }
}
