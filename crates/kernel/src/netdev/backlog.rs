//! Frames on their way from one interface of this machine to the next: over
//! the wire of a `veth`, up to who stands on an interface, down to what one
//! stands on, and across a bridge.
//!
//! They go the way on the CPU's interrupt stack, where most frames come from:
//! what a frame sets off at its socket, an answer among it, is more than a
//! task deep in a system call has room for, and so are the rules of a bridge.
//! An interface calls the next one while there is plenty of that stack left.
//! From there on it queues the frame on its CPU, and who began to send
//! empties the queue, a hop at a time, so any number of interfaces may stand
//! on each other.
//!
//! Interfaces may also form a loop, a bridge with both ends of a `veth` for
//! one, in which a frame goes round for ever. After [`BUDGET`] hops a thread
//! of the CPU goes on with the queue, and shares the CPU with others. Frames
//! that leave the queueing discipline of an interface count as hops too.

use alloc::{collections::VecDeque, sync::Arc};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use super::{above, ethernet, qdisc, Count, Frame, Port, What};
use crate::{
    irq, log,
    percpu::{self, CpuSet},
    sched::{self, WaitQueue},
    sync::IrqSpinLock,
};

/// The part of the interrupt stack that a frame has to find free to go on at
/// once: twice what the last hop and the socket after it take.
const ROOM: usize = 20 << 10;

/// How many hops in a row one makes that began to send, or the thread before
/// it lets others run. Linux's `netdev_budget`.
const BUDGET: usize = 300;

/// How many frames of a queueing discipline leave it in one go.
const DRAIN: usize = 8;

enum Work {
    /// The interface receives the frame, which is for this machine, whatever
    /// its address, if `ours` says so.
    In { frame: Frame, ours: bool },
    /// The interface sends the frame.
    Out(Frame),
    /// The interface is a bridge, which sends the frame by its ports.
    Across(Frame),
    /// The interface sends what waits in its queueing discipline, for who set
    /// its `running`.
    Drain,
}

struct Hop {
    port: Arc<Port>,
    work: Work,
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
    /// The CPU's thread runs, and waits in `work` until it is to empty `hops`
    /// in place of who began.
    has_thread: AtomicBool,
    is_handed_over: AtomicBool,
    work: WaitQueue,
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
            has_thread: AtomicBool::new(false),
            is_handed_over: AtomicBool::new(false),
            work: WaitQueue::new(),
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
            .filter(|hop| matches!(hop.work, Work::In { .. }))
            .count();
        [
            self.processed.load(Ordering::Relaxed),
            self.dropped.load(Ordering::Relaxed),
            self.squeezed.load(Ordering::Relaxed),
            queued as u32,
        ]
    }

    fn push(&self, port: &Arc<Port>, work: Work) {
        let mut hops = self.hops.lock();
        let full = hops.len() >= qdisc::BACKLOG.load(Ordering::Relaxed) as usize;
        match work {
            Work::In { .. } if full => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                return port.count(Count::ReceiveDropped);
            }
            Work::Out(_) | Work::Across(_) if full => return port.count(Count::SendDropped),
            // There is one at most for each interface, which waits for it.
            _ => {}
        }
        let port = port.clone();
        hops.push_back(Hop { port, work });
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

    /// Does about [`BUDGET`] of the hops that wait, for who set `emptied`, and
    /// says whether others still do.
    fn go_on(&self) -> bool {
        let mut done = 0;
        while done < BUDGET {
            let waiting = self.step(|| {
                if let Some(Hop { port, work }) = self.pop() {
                    done += self.go(&port, work);
                }
            });
            if !waiting {
                return false;
            }
        }
        true
    }

    /// Does `work` at `port`, and says how many hops that were.
    fn go(&self, port: &Arc<Port>, work: Work) -> usize {
        match work {
            Work::In { frame, ours } => ethernet::arrive(port, frame, ours),
            Work::Out(frame) => above::send_by(port, frame),
            Work::Across(frame) => {
                if let What::Bridge(bridge) = port.what() {
                    bridge.send_own(frame);
                }
            }
            Work::Drain => {
                let (sent, more) = qdisc::drain(port, DRAIN);
                if more {
                    self.push(port, Work::Drain);
                }
                return sent.max(1);
            }
        }
        1
    }

    /// The thread of the CPU, which is the only one it runs on.
    fn run(&self) {
        self.has_thread.store(true, Ordering::Release);
        sched::current().count_as_deferred();
        let is_mine = || self.is_handed_over.swap(false, Ordering::Acquire);
        sched::serve(
            || self.work.wait_until(|| is_mine().then_some(Some(()))),
            |()| {
                while self.go_on() {
                    sched::yield_now();
                }
            },
        );
    }
}

/// Starts the thread of each CPU.
pub fn start() {
    for cpu in percpu::online().iter() {
        let run = || percpu::this().backlog.run();
        if let Err(err) = sched::spawn_on("backlog", CpuSet(1 << cpu), run) {
            log!(Error, "Epitaph cannot start a network thread: {err:?}");
        }
    }
}

/// Has `port` receive `frame`.
pub fn receive(port: &Arc<Port>, frame: Frame) {
    receive_as(port, frame, false);
}

/// [`receive`] for a frame that is known to be for this machine if `ours`
/// says so, whatever address it has.
pub fn receive_as(port: &Arc<Port>, frame: Frame, ours: bool) {
    take(port, Work::In { frame, ours });
}

/// Has `port` send `frame`, for an interface that stands on it.
pub fn send(port: &Arc<Port>, frame: Frame) {
    take(port, Work::Out(frame));
}

/// Has the bridge whose interface `port` is send `frame` by its ports.
pub(super) fn across(port: &Arc<Port>, frame: Frame) {
    take(port, Work::Across(frame));
}

/// Has `port` send what waits in its queueing discipline, for who set its
/// `running`.
pub(super) fn drain(port: &Arc<Port>) {
    take(port, Work::Drain);
}

fn take(port: &Arc<Port>, work: Work) {
    let backlog = &percpu::this().backlog;
    if backlog.emptied.load(Ordering::Relaxed) {
        if backlog.waiting.load(Ordering::Relaxed) || !irq::has_room(ROOM) {
            backlog.push(port, work);
        } else {
            backlog.go(port, work);
        }
        return;
    }
    backlog.emptied.store(true, Ordering::Relaxed);
    let mut waiting = backlog.step(|| {
        backlog.go(port, work);
    });
    while waiting {
        waiting = backlog.go_on();
        if waiting && backlog.has_thread.load(Ordering::Acquire) {
            backlog.is_handed_over.store(true, Ordering::Release);
            backlog.work.wake_one();
            return;
        }
    }
}
