//! The doorbells of network cards, which tell a card of new frames on its
//! ring. In a virtual machine each ring leaves the machine, which costs more
//! than the frame itself, and the card finds all frames that are there by
//! then. So who has several to send holds the doorbells of its CPU until it
//! sent them all.
//!
//! The frames are on the card's ring meanwhile, and a card that is still busy
//! with earlier ones takes them from there. A task that stops running lets go,
//! so that no frame waits for longer than its sender works.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};

use spin::Once;

use super::Device;
use crate::percpu;

/// The cards that can wait. Others are told at once.
const CARDS: usize = u32::BITS as usize;

static BELLS: [Once<Arc<dyn Device>>; CARDS] = [const { Once::new() }; CARDS];
static TAKEN: AtomicU32 = AtomicU32::new(0);

/// The doorbells that one CPU holds, which alone touches this.
pub(crate) struct Doorbells {
    held: AtomicBool,
    /// Those that are to be rung, a bit for each card.
    waiting: AtomicU32,
    /// The queue of each card that waits, from one on.
    queues: [AtomicU16; CARDS],
}

/// Which doorbell is a card's.
#[derive(Clone, Copy)]
pub struct Bell(u32);

/// The doorbells of this CPU, held until this is dropped or the task stops
/// running.
pub struct Held {
    /// An outer one goes on.
    is_inner: bool,
}

impl Doorbells {
    pub(crate) const fn new() -> Doorbells {
        Doorbells {
            held: AtomicBool::new(false),
            waiting: AtomicU32::new(0),
            queues: [const { AtomicU16::new(0) }; CARDS],
        }
    }

    /// Lets go of the doorbells and rings those that wait.
    #[inline]
    pub(crate) fn release(&self) {
        if self.held.load(Ordering::Relaxed) {
            self.held.store(false, Ordering::Relaxed);
            self.ring();
        }
    }

    fn ring(&self) {
        // An interrupt that sends from here on rings itself, or adds its card
        // to those that are still to come.
        let mut waiting = self.waiting.swap(0, Ordering::Relaxed);
        while waiting != 0 {
            let bell = waiting.trailing_zeros();
            waiting &= waiting - 1;
            let queue = self.queues[bell as usize].swap(0, Ordering::Relaxed);
            if let (Some(card), Some(queue)) = (BELLS[bell as usize].get(), queue.checked_sub(1)) {
                card.ring(queue.into());
            }
        }
    }
}

/// Has the calling CPU hold the doorbells of cards.
#[inline]
pub fn hold() -> Held {
    let held = &percpu::this().doorbells.held;
    let is_inner = held.load(Ordering::Relaxed);
    held.store(true, Ordering::Relaxed);
    Held { is_inner }
}

impl Drop for Held {
    #[inline]
    fn drop(&mut self) {
        if !self.is_inner {
            percpu::this().doorbells.release();
        }
    }
}

impl Bell {
    /// The doorbell of `card`, whose [`Device::ring`] rings it.
    pub fn of(card: Arc<dyn Device>) -> Option<Bell> {
        let bell = TAKEN.fetch_add(1, Ordering::Relaxed);
        BELLS.get(bell as usize)?.call_once(|| card);
        Some(Bell(bell))
    }

    /// Has the doorbell of a queue rung later if the calling CPU holds it. Says
    /// whether it does. One queue of each card can wait.
    #[inline]
    pub fn waits(self, queue: usize) -> bool {
        let doorbells = &percpu::this().doorbells;
        if !doorbells.held.load(Ordering::Relaxed) {
            return false;
        }
        let (own, waiting) = (queue as u16 + 1, &doorbells.queues[self.0 as usize]);
        // An interrupt may come in between, and send as well.
        let took = waiting.compare_exchange(0, own, Ordering::Relaxed, Ordering::Relaxed);
        let waits = took.map_or_else(|other| other == own, |_| true);
        if waits {
            doorbells.waiting.fetch_or(1 << self.0, Ordering::Relaxed);
        }
        waits
    }
}
