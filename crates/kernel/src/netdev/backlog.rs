//! Frames on their way from one interface of this machine to the next: over
//! the wire of a `veth`, up to who stands on an interface, down to what one
//! stands on, across a bridge, and into a tunnel and out of it.
//!
//! They go the way on the CPU's interrupt stack, where most frames come from:
//! what a frame sets off at its socket, an answer among it, is more than a
//! task deep in a system call has room for, and so are the rules of a bridge.
//! An interface calls the next one while there is plenty of that stack left.
//! From there on it queues the frame on its CPU, and who began to send
//! empties the queue, a hop at a time, so any number of interfaces may stand
//! on each other. Who begins with less than that free leaves the frame to a
//! thread of the CPU. A frame goes on at once only while none waits, so none
//! overtakes another on its CPU.
//!
//! A tunnel makes many packets of one super-segment. So frames wait to enter
//! one in queues of their own, while there are enough others to go on with:
//! what is on its way arrives before more sets out, and the packets of a few
//! streams do not fill the queue that all share.
//!
//! Interfaces may also form a loop, a bridge with both ends of a `veth` for
//! one, in which a frame goes round for ever. After [`BUDGET`] hops a thread
//! of the CPU goes on with the queue. It looks after as many hops each time
//! whether its slice is over, so it shares the CPU with others by weight: a
//! loop does not keep them from it, nor do they leave the frames with one
//! budget for each slice of a program that never rests. A broadcast reaches the
//! many stations of an interface some at a hop. Frames that leave the
//! queueing discipline of an interface count as hops too, and so do packets
//! that wait for the turn of their connection.

use alloc::{boxed::Box, collections::VecDeque, sync::Arc};
use core::{
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
    time::Duration,
};

use spin::Once;

use super::{above, ethernet, macvlan, qdisc, tunnel, Count, Frame, Port, What};
use crate::{
    arch::{Arch, Cpu, CurrentArch},
    inet::tcp,
    irq, log,
    mm::{stack::INTERRUPT_STACK_PAGES, PAGE_SIZE},
    percpu::{self, CpuSet},
    sched::{self, Task, WaitQueue},
    sync::IrqSpinLock,
    time,
};

/// The part of the interrupt stack that a frame has to find free to go on at
/// once. The longest way that the calls of a hop can take, down to a socket
/// and out again with its answer until the next hop, has 42 KiB of frames.
const ROOM: usize = 48 << 10;
const _: () = assert!(ROOM < INTERRUPT_STACK_PAGES * PAGE_SIZE);

/// How many hops in a row one makes that began to send before the thread goes
/// on, and the thread before it looks whether it is others' turn to run.
/// Linux's `netdev_budget`.
const BUDGET: usize = 300;

/// How long it goes on at most, as a hop past many rules or stations takes far
/// longer than others. Linux's `netdev_budget_usecs`.
const LONGEST: Duration = Duration::from_millis(2);

/// How many frames of a queueing discipline leave it in one go.
const DRAIN: usize = 8;

/// With fewer frames than this on their way, the next one enters a tunnel.
const FEW: usize = 64;

/// The most bytes of frames that wait to enter tunnels and are charged to
/// nobody, as they only pass this machine: a super-segment for each of
/// [`FEW`]. What a socket here sent is bounded by its send buffer. A frame that
/// has been in a tunnel gets twice the room, as work was done for it already.
const MOST_BYTES: usize = FEW << 16;

enum Work {
    /// The interface receives the frame, which is for this machine, whatever
    /// its address, if `ours` says so.
    In { frame: Frame, ours: bool },
    /// Those of a broadcast that are not reached yet receive the frame.
    Spread(Box<macvlan::Spread>),
    /// The interface sends the frame.
    Out(Frame),
    /// The interface is a bridge, which sends the frame by its ports.
    Across(Frame),
    /// The interface is a tunnel, and sends the frame in a packet.
    Wrap(Frame),
    /// The interface sends what waits in its queueing discipline, for who set
    /// its `running`.
    Drain,
}

// A box would cost each frame an allocation.
#[allow(clippy::large_enum_variant)]
enum Hop {
    At(Arc<Port>, Work),
    /// Delivers what waits at a connection for who had its turn.
    Turn(tcp::Turn),
}

/// The hops that wait on a CPU, those of a connection in the order they came.
struct Hops {
    ready: VecDeque<Hop>,
    /// Frames for tunnels, by how many they were in: the packets that one
    /// tunnel made of a super-segment enter the next before it gets another.
    wraps: [VecDeque<Hop>; tunnel::MOST_NESTED as usize],
    /// The bytes of those that are charged to nobody.
    bytes: usize,
    /// How many of `ready` went before the first of `wraps`.
    passed: usize,
}

/// What `work` takes of [`MOST_BYTES`].
fn weight(work: &Work) -> usize {
    match work {
        Work::Wrap(frame) if frame.packet.charge.is_none() => frame.len(),
        _ => 0,
    }
}

impl Hops {
    /// The queue for `work`.
    fn queue(&mut self, work: &Work) -> &mut VecDeque<Hop> {
        match work {
            Work::Wrap(frame) => {
                let most = self.wraps.len() - 1;
                &mut self.wraps[usize::from(frame.packet.nested).min(most)]
            }
            _ => &mut self.ready,
        }
    }

    /// Whether there is no room for `work` besides the `limit` hops that each
    /// queue takes.
    fn is_full(&mut self, work: &Work, limit: usize) -> bool {
        let is_heavy = match work {
            Work::Wrap(frame) if frame.packet.charge.is_some() => false,
            Work::Wrap(frame) if frame.packet.nested == 0 => self.bytes >= MOST_BYTES,
            Work::Wrap(_) => self.bytes >= 2 * MOST_BYTES,
            _ => false,
        };
        is_heavy || self.queue(work).len() >= limit
    }

    fn push(&mut self, port: Arc<Port>, work: Work) {
        self.bytes += weight(&work);
        self.queue(&work).push_back(Hop::At(port, work));
    }

    /// The next hop. A frame that goes round for ever does not keep others
    /// out of their tunnels: they wait for `limit` hops at most.
    fn pop(&mut self, limit: usize) -> Option<Hop> {
        if self.ready.len() < FEW || self.passed >= limit {
            let mut wraps = self.wraps.iter_mut().rev();
            if let Some(wrap) = wraps.find_map(VecDeque::pop_front) {
                self.passed = 0;
                if let Hop::At(_, work) = &wrap {
                    self.bytes -= weight(work);
                }
                return Some(wrap);
            }
        }
        self.passed += 1;
        self.ready.pop_front()
    }

    fn is_empty(&self) -> bool {
        self.ready.is_empty() && self.wraps.iter().all(VecDeque::is_empty)
    }

    fn len(&self) -> usize {
        self.ready.len() + self.wraps.iter().map(VecDeque::len).sum::<usize>()
    }
}

/// The frames on their way on one CPU, which alone touches them. The flags
/// spare a frame that finds room the lock.
pub(crate) struct Backlog {
    processed: AtomicU32,
    dropped: AtomicU32,
    squeezed: AtomicU32,
    hops: IrqSpinLock<Hops>,
    /// There are some in `hops`. It changes under the lock.
    waiting: AtomicBool,
    /// A hop is under way, and who began it empties `hops` after it. It is
    /// cleared with interrupts masked, when none wait. Only an interrupt finds
    /// it set while none wait.
    emptied: AtomicBool,
    /// The CPU's thread once it runs. It waits in `work` until it is to empty
    /// `hops` in place of who began.
    thread: Once<Arc<Task>>,
    is_handed_over: AtomicBool,
    work: WaitQueue,
}

impl Backlog {
    pub(crate) const fn new() -> Backlog {
        Backlog {
            processed: AtomicU32::new(0),
            dropped: AtomicU32::new(0),
            squeezed: AtomicU32::new(0),
            hops: IrqSpinLock::new(Hops {
                ready: VecDeque::new(),
                wraps: [const { VecDeque::new() }; tunnel::MOST_NESTED as usize],
                bytes: 0,
                passed: 0,
            }),
            waiting: AtomicBool::new(false),
            emptied: AtomicBool::new(false),
            thread: Once::new(),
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
            .ready
            .iter()
            .filter(|hop| matches!(hop, Hop::At(_, Work::In { .. })))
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
        let full = hops.is_full(&work, qdisc::BACKLOG.load(Ordering::Relaxed) as usize);
        match work {
            Work::In { .. } if full => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                return port.count(Count::ReceiveDropped);
            }
            Work::Out(_) | Work::Across(_) | Work::Wrap(_) if full => {
                return port.count(Count::SendDropped)
            }
            Work::Spread(_) if full => return port.count(Count::ReceiveDropped),
            // There is one at most for each interface, which waits for it.
            _ => {}
        }
        hops.push(port.clone(), work);
        self.waiting.store(true, Ordering::Relaxed);
    }

    /// There is one at most for each connection.
    fn push_turn(&self, turn: tcp::Turn) {
        let mut hops = self.hops.lock();
        hops.ready.push_back(Hop::Turn(turn));
        self.waiting.store(true, Ordering::Relaxed);
    }

    fn pop(&self) -> Option<Hop> {
        let mut hops = self.hops.lock();
        let hop = hops.pop(qdisc::BACKLOG.load(Ordering::Relaxed) as usize);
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
        let end = time::now() + LONGEST;
        while done < BUDGET && time::now() < end {
            let waiting = self.step(|| match self.pop() {
                Some(Hop::At(port, work)) => done += self.go(&port, work),
                Some(Hop::Turn(turn)) => {
                    let (sent, more) = turn.hop();
                    if let Some(turn) = more {
                        self.push_turn(turn);
                    }
                    done += sent.max(1);
                }
                None => {}
            });
            if !waiting {
                return false;
            }
        }
        true
    }

    /// Does `work` at `port`, and says how many hops that were. The caller is
    /// on the interrupt stack, with interrupts masked.
    fn go(&self, port: &Arc<Port>, work: Work) -> usize {
        debug_assert!(irq::on_stack(), "a hop on the stack of a task");
        debug_assert!(
            !CurrentArch::cpu().disable_interrupts(),
            "a hop with interrupts let in"
        );
        match work {
            Work::In { frame, ours } => ethernet::arrive(port, frame, ours),
            Work::Spread(spread) => return spread.go_on(port),
            Work::Out(frame) => above::send_by(port, frame),
            Work::Across(frame) => {
                if let What::Bridge(bridge) = port.what() {
                    bridge.send_own(frame);
                }
            }
            Work::Wrap(frame) => tunnel::send(port, frame),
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

    /// How many hops wait, and one more if one is under way. Any CPU may ask.
    pub(super) fn under_way(&self) -> usize {
        let hops = self.hops.lock();
        hops.len() + usize::from(self.emptied.load(Ordering::Relaxed))
    }

    /// Has the CPU's thread go on, for who set `emptied`. If it does not run
    /// yet, it does so once it starts.
    fn hand_over(&self) {
        self.is_handed_over.store(true, Ordering::Release);
        self.work.wake_one();
    }

    /// The thread of the CPU, which is the only one it runs on.
    fn run(&self) {
        self.thread.call_once(sched::current).count_as_deferred();
        let is_mine = || self.is_handed_over.swap(false, Ordering::Acquire);
        sched::serve(
            || self.work.wait_until(|| is_mine().then_some(Some(()))),
            |()| loop {
                let waiting = self.go_on();
                #[cfg(feature = "ktest")]
                let waiting = crate::test::sched::flood(waiting);
                if !waiting {
                    break;
                }
                sched::reschedule_if_needed();
            },
        );
    }
}

/// While hops never end, the thread that makes them shares its CPU with a
/// thread that never rests, and neither has it for itself.
#[cfg(feature = "ktest")]
pub(crate) fn flood_beside_a_program() -> crate::test::TestResult {
    let cpu = percpu::this();
    let thread = cpu.backlog.thread.get().ok_or("no network thread")?;
    crate::test::sched::shares_cpu_in_flood(thread, cpu.id, || cpu.backlog.hand_over())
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

/// Has `spread` go on from `port` after what waits on the CPU by now.
pub(super) fn spread(port: &Arc<Port>, spread: Box<macvlan::Spread>) {
    let backlog = &percpu::this().backlog;
    match backlog.emptied.load(Ordering::Relaxed) {
        true => backlog.push(port, Work::Spread(spread)),
        false => take(port, Work::Spread(spread)),
    }
}

/// Has the tunnel of `port` send `frame`.
pub fn wrap(port: &Arc<Port>, frame: Frame) {
    take(port, Work::Wrap(frame));
}

/// Has `port` send what waits in its queueing discipline, for who set its
/// `running`.
pub(super) fn drain(port: &Arc<Port>) {
    take(port, Work::Drain);
}

/// Has the CPU's thread deliver what waits at a connection, or who empties the
/// CPU's backlog.
#[cold]
pub fn go_on_with(turn: tcp::Turn) {
    let backlog = &percpu::this().backlog;
    // The flag is first: an interrupt that finds it leaves the turn in the
    // queue, so the flag does not outlast what waits.
    let is_under_way = backlog.emptied.swap(true, Ordering::Relaxed);
    backlog.push_turn(turn);
    if !is_under_way {
        backlog.hand_over();
    }
}

fn take(port: &Arc<Port>, work: Work) {
    let backlog = &percpu::this().backlog;
    if backlog.emptied.load(Ordering::Relaxed) {
        if backlog.waiting.load(Ordering::Relaxed) || !irq::has_room(ROOM) {
            backlog.push(port, work);
        } else {
            irq::with_room(|| {
                backlog.go(port, work);
            });
        }
        return;
    }
    if !irq::has_room(ROOM) {
        // On the interrupt stack, so nothing comes in between.
        backlog.push(port, work);
        if backlog.waiting.load(Ordering::Relaxed) {
            backlog.emptied.store(true, Ordering::Relaxed);
            backlog.hand_over();
        }
        return;
    }
    backlog.emptied.store(true, Ordering::Relaxed);
    let mut waiting = backlog.step(|| {
        backlog.go(port, work);
    });
    while waiting {
        waiting = backlog.go_on();
        if waiting && backlog.thread.is_completed() {
            return backlog.hand_over();
        }
    }
}
