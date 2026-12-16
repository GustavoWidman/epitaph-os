//! Frames on their way from one interface of this machine to the next: over
//! the wire of a `veth`, up to who stands on an interface, and down to what
//! one stands on.
//!
//! They go the way on the CPU's interrupt stack, where most frames come from:
//! what a frame sets off at its socket, an answer among it, is more than a
//! task deep in a system call has room for. An interface calls the next one
//! while there is plenty of that stack left. From there on it queues the
//! frame on its CPU, and who began to send empties the queue, a hop at a
//! time, so any number of interfaces may stand on each other.

use alloc::{collections::VecDeque, sync::Arc};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use super::{above, ethernet, Count, Frame, Port};
use crate::{irq, percpu, sync::IrqSpinLock};

/// The most frames a CPU has on the way, Linux's `netdev_max_backlog`.
const ON_THE_WAY: usize = 1000;

/// The part of the interrupt stack that a frame has to find free to go on at
/// once: twice what the last hop and the socket after it take.
const ROOM: usize = 20 << 10;

#[derive(Clone, Copy)]
enum Way {
    /// The interface receives the frame, which is for this machine, whatever
    /// its address, if `ours` says so.
    In { ours: bool },
    /// The interface sends it.
    Out,
}

struct Hop {
    port: Arc<Port>,
    frame: Frame,
    way: Way,
}

/// The frames on their way on one CPU, which alone touches them. The flags
/// spare a frame that finds room the lock.
pub(crate) struct Backlog {
    processed: AtomicU32,
    dropped: AtomicU32,
    squeezed: AtomicU32,
    hops: IrqSpinLock<VecDeque<Hop>>,
    /// There are some in `hops`. It changes under the lock.
    waiting: AtomicBool,
    /// A hop is under way, and who began it empties `hops` after it. It is
    /// cleared with interrupts masked, when none wait.
    emptied: AtomicBool,
}

impl Backlog {
    pub(crate) const fn new() -> Backlog {
        Backlog {
            processed: AtomicU32::new(0),
            dropped: AtomicU32::new(0),
            squeezed: AtomicU32::new(0),
            hops: IrqSpinLock::new(VecDeque::new()),
            waiting: AtomicBool::new(false),
            emptied: AtomicBool::new(false),
        }
    }

    /// Frames handed up to a protocol, including virtual links.
    pub fn processed(&self, frames: usize) {
        self.processed.fetch_add(frames as u32, Ordering::Relaxed);
    }

    /// The poll used its entire receive budget.
    pub fn squeezed(&self) {
        self.squeezed.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn counts(&self) -> [u32; 4] {
        let queued = self
            .hops
            .lock()
            .iter()
            .filter(|hop| matches!(hop.way, Way::In { .. }))
            .count();
        [
            self.processed.load(Ordering::Relaxed),
            self.dropped.load(Ordering::Relaxed),
            self.squeezed.load(Ordering::Relaxed),
            queued as u32,
        ]
    }

    fn push(&self, port: &Arc<Port>, frame: Frame, way: Way) {
        let mut hops = self.hops.lock();
        if hops.len() == ON_THE_WAY {
            if matches!(way, Way::In { .. }) {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
            port.count(match way {
                Way::In { .. } => Count::ReceiveDropped,
                Way::Out => Count::SendDropped,
            });
            return;
        }
        let port = port.clone();
        hops.push_back(Hop { port, frame, way });
        self.waiting.store(true, Ordering::Relaxed);
    }

    fn pop(&self) -> Option<Hop> {
        let mut hops = self.hops.lock();
        let hop = hops.pop_front();
        self.waiting.store(!hops.is_empty(), Ordering::Relaxed);
        hop
    }

    /// Does one hop, for who set `emptied`, and says whether others wait.
    /// `emptied` is clear again if none do.
    fn step(&self, hop: impl FnOnce()) -> bool {
        let mut waiting = false;
        irq::with_room(|| {
            hop();
            waiting = self.waiting.load(Ordering::Relaxed);
            self.emptied.store(waiting, Ordering::Relaxed);
        });
        waiting
    }
}

/// Has `port` receive `frame`.
pub fn receive(port: &Arc<Port>, frame: Frame) {
    receive_as(port, frame, false);
}

/// [`receive`] for a frame that is known to be for this machine if `ours`
/// says so, whatever address it has.
pub fn receive_as(port: &Arc<Port>, frame: Frame, ours: bool) {
    take(port, frame, Way::In { ours });
}

/// Has `port` send `frame`, for an interface that stands on it.
pub fn send(port: &Arc<Port>, frame: Frame) {
    take(port, frame, Way::Out);
}

fn take(port: &Arc<Port>, frame: Frame, way: Way) {
    let backlog = &percpu::this().backlog;
    if backlog.emptied.load(Ordering::Relaxed) {
        if backlog.waiting.load(Ordering::Relaxed) || !irq::has_room(ROOM) {
            backlog.push(port, frame, way);
        } else {
            go(port, frame, way);
        }
        return;
    }
    backlog.emptied.store(true, Ordering::Relaxed);
    let mut waiting = backlog.step(|| go(port, frame, way));
    while waiting {
        waiting = backlog.step(|| {
            if let Some(Hop { port, frame, way }) = backlog.pop() {
                go(&port, frame, way);
            }
        });
    }
}

fn go(port: &Port, frame: Frame, way: Way) {
    match way {
        Way::In { ours } => ethernet::arrive(port, frame, ours),
        Way::Out => above::send_by(port, frame),
    }
}
