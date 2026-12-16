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

use super::{above, ethernet, Count, Frame, Port};
use crate::{
    irq,
    percpu::{self, MAX_CPUS},
    sync::IrqSpinLock,
};

/// The most frames a CPU has on the way, Linux's `netdev_max_backlog`.
const ON_THE_WAY: usize = 1000;

/// The part of the interrupt stack that a frame has to find free to go on at
/// once: twice what the last hop and the socket after it take.
const ROOM: usize = 20 << 10;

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

struct Backlog {
    hops: VecDeque<Hop>,
    /// Someone empties it, or is about to.
    emptied: bool,
}

static BACKLOG: [IrqSpinLock<Backlog>; MAX_CPUS] = [const {
    IrqSpinLock::new(Backlog {
        hops: VecDeque::new(),
        emptied: false,
    })
}; MAX_CPUS];

/// Has `port` receive `frame`.
pub fn receive(port: Arc<Port>, frame: Frame) {
    receive_as(port, frame, false);
}

/// [`receive`] for a frame that is known to be for this machine if `ours`
/// says so, whatever address it has.
pub fn receive_as(port: Arc<Port>, frame: Frame, ours: bool) {
    let way = Way::In { ours };
    take(Hop { port, frame, way });
}

/// Has `port` send `frame`, for an interface that stands on it.
pub fn send(port: Arc<Port>, frame: Frame) {
    let way = Way::Out;
    take(Hop { port, frame, way });
}

#[inline(never)]
fn take(hop: Hop) {
    let backlog = &BACKLOG[percpu::this().id];
    let nested = {
        let mut backlog = backlog.lock();
        let waits = !backlog.hops.is_empty() || !irq::has_room(ROOM);
        if backlog.emptied && waits {
            if backlog.hops.len() == ON_THE_WAY {
                hop.port.count(match hop.way {
                    Way::In { .. } => Count::ReceiveDropped,
                    Way::Out => Count::SendDropped,
                });
                return;
            }
            backlog.hops.push_back(hop);
            return;
        }
        core::mem::replace(&mut backlog.emptied, true)
    };
    irq::with_room(|| hop.go());
    if !nested {
        empty(backlog);
    }
}

/// Does what is queued, and what comes of it, for the one that set `emptied`.
fn empty(backlog: &IrqSpinLock<Backlog>) {
    loop {
        let next = {
            let mut backlog = backlog.lock();
            let next = backlog.hops.pop_front();
            backlog.emptied = next.is_some();
            next
        };
        let Some(hop) = next else {
            return;
        };
        irq::with_room(|| hop.go());
    }
}

impl Hop {
    fn go(self) {
        match self.way {
            Way::In { ours } => ethernet::arrive(&self.port, self.frame, ours),
            Way::Out => above::send_by(&self.port, self.frame),
        }
    }
}
