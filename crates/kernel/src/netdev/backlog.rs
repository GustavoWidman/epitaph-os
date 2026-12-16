//! Frames on their way from one interface of this machine to the next: over
//! the wire of a `veth`, up to who stands on an interface, and down to what
//! one stands on.
//!
//! An interface does not call the next one, which would call another, and the
//! far end of it all an answer back. It queues the frame on its CPU, and who
//! began to send empties the queue, a hop at a time. So the stack holds the
//! work of one interface, however many stand on each other. That is the CPU's
//! interrupt stack, where most frames come from: what a frame sets off at its
//! socket, an answer among it, is more than a task deep in a system call has
//! room for.

use alloc::{collections::VecDeque, sync::Arc};

use super::{above, ethernet, Count, Frame, Port};
use crate::{
    irq,
    percpu::{self, MAX_CPUS},
    sync::IrqSpinLock,
};

/// The most frames a CPU has on the way, Linux's `netdev_max_backlog`.
const ON_THE_WAY: usize = 1000;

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

/// Runs `first`, which sends something, before the hops that come of it.
pub fn around(first: impl FnOnce()) {
    let backlog = &BACKLOG[percpu::this().id];
    let nested = core::mem::replace(&mut backlog.lock().emptied, true);
    first();
    if !nested {
        empty(backlog);
    }
}

#[inline(never)]
fn take(hop: Hop) {
    let backlog = &BACKLOG[percpu::this().id];
    {
        let mut backlog = backlog.lock();
        if backlog.hops.len() == ON_THE_WAY {
            hop.port.count(match hop.way {
                Way::In { .. } => Count::ReceiveDropped,
                Way::Out => Count::SendDropped,
            });
            return;
        }
        backlog.hops.push_back(hop);
        if core::mem::replace(&mut backlog.emptied, true) {
            return;
        }
    }
    empty(backlog);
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
        let Some(Hop { port, frame, way }) = next else {
            return;
        };
        irq::with_room(|| match way {
            Way::In { ours } => ethernet::arrive(&port, frame, ours),
            Way::Out => above::send_by(&port, frame),
        });
    }
}
