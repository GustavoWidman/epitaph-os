//! The spanning tree of a bridge that speaks its protocol: the messages that
//! come and go, the timer, and the states of the ports that follow from them.
//!
//! What the protocol says is in [`net::spanning_tree`]. A bridge has a
//! [`Speaker`] while it speaks, and until its ports have opened after that;
//! no other bridge has one or a timer for it, and a frame that passes looks
//! at nothing but the layout.
//!
//! A message changes no more than the tree, which takes no memory and a step
//! for each port at most. What follows from it, and from the timer, is done
//! by one thread for all bridges: a bridge may have a thousand ports that
//! open at once, each of which is announced, and any user can make one.

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{sync::atomic::Ordering, time::Duration};

use net::{
    bridge::State,
    netlink::ifla_br,
    spanning_tree::{Heard, Id, Message, Room, Setup, Times, Tree, Wanted},
    wire::ethernet::{ethertype, Header},
    Bytes, Instant, Packet, View,
};

use super::{stp, Alarms, Bridge, Layout, GROUP_ADDRESS};
use crate::{
    inet, log,
    netdev::{Frame, Port},
    sched::{
        self,
        timer::{self, TimerKey},
        WaitQueue,
    },
    sync::{Copies, IrqSpinLock},
};

/// The bridges that the thread is to look at, each once.
struct Calls {
    bridges: IrqSpinLock<Queue>,
    come: WaitQueue,
}

/// The queue goes through the bridges, as interrupts call.
struct Queue {
    waiting: ::sched::tree::Tree<Bridge, u64>,
    /// How many have come so far.
    came: u64,
}

static CALLS: Calls = Calls {
    bridges: IrqSpinLock::new(Queue {
        waiting: ::sched::tree::Tree::anonymous(),
        came: 0,
    }),
    come: WaitQueue::new(),
};

/// Starts the thread that has bridges follow their trees.
pub fn start() {
    let next = || {
        let first = CALLS.bridges.lock().waiting.pop_if(|_| true);
        first.map(|(_, bridge)| bridge)
    };
    let run = move || {
        let next = || Some(CALLS.come.wait_until(next));
        sched::serve(next, |bridge| bridge.follow_tree());
    };
    if let Err(err) = sched::spawn("bridge-tree", run) {
        log!(Error, "Epitaph cannot start a network thread: {err:?}");
    }
}

/// The bytes of a frame that a message takes at most.
const MESSAGE: usize = 64;

/// The spanning tree of a bridge and the timer for it.
pub(super) struct Speaker {
    pub tree: Tree,
    timer: Option<TimerKey>,
    alarms: Arc<Alarms>,
}

/// What is left to do when the ports of a bridge have followed something, and
/// nothing is locked any more.
pub(super) struct Outcome {
    /// The ports with another state.
    pub changed: Vec<Arc<Port>>,
    /// The numbers of those that are closed.
    pub closed: Vec<u16>,
    /// The bridge found its carrier or lost it.
    pub turned: bool,
    /// The messages to send, by the number of their port.
    pub messages: Vec<(u16, Message)>,
}

/// The next layout of a bridge, to be published.
pub(super) struct Next {
    copies: Copies<Layout>,
    /// Whether the bridge has a link then.
    carrier: bool,
}

impl From<Layout> for Next {
    fn from(layout: Layout) -> Next {
        Next {
            carrier: layout.carrier(),
            copies: Copies::new(layout),
        }
    }
}

impl Outcome {
    /// With room for what `ports` ports leave.
    pub fn of(ports: usize) -> Outcome {
        Outcome {
            changed: Vec::with_capacity(ports),
            closed: Vec::with_capacity(ports),
            turned: false,
            messages: Vec::with_capacity(ports + 1),
        }
    }

    /// Puts the port at `at` of `layout` in `state`.
    pub(super) fn put(&mut self, layout: &mut Layout, at: usize, state: State) {
        let port = &mut layout.switch.ports[at];
        if port.state == state {
            return;
        }
        port.state = state;
        self.changed.push(layout.members[at].port.clone());
        if state == State::Disabled {
            self.closed.push(port.number);
        }
    }
}

fn setup(layout: &Layout, up: bool) -> Setup {
    let time = |kind| Duration::from_millis(layout.get(kind) * 10);
    Setup {
        id: Id(layout.id()),
        times: Times {
            max_age: time(ifla_br::MAX_AGE),
            hello: time(ifla_br::HELLO_TIME),
            forward_delay: time(ifla_br::FORWARD_DELAY),
        },
        up,
        speaks: layout.get(ifla_br::STP_STATE) == stp::KERNEL,
    }
}

impl Speaker {
    /// The speaker for a bridge, if it needs one.
    pub fn new(layout: &Layout, alarms: &Arc<Alarms>) -> Option<Box<Speaker>> {
        let setup = setup(layout, false);
        if !setup.speaks {
            return None;
        }
        Some(Box::new(Speaker {
            tree: Tree::new(setup),
            timer: None,
            alarms: alarms.clone(),
        }))
    }

    /// Does what is due.
    fn expire(&mut self) {
        let now = crate::time::now();
        self.timer.take_if(|key| key.deadline() <= now);
        self.tree.expire(inet::now());
    }

    /// Makes the tree as `layout` says, for a bridge whose interface is `up`
    /// and its ports, which work or not as `wanted` says. There is `room` for
    /// all of them.
    pub fn align(&mut self, layout: &Layout, up: bool, wanted: &[Wanted], room: &mut Room) {
        self.tree
            .align(setup(layout, up), wanted, room, inet::now());
    }

    fn follows(&self, layout: &Layout) -> bool {
        let state = |number| self.tree.port(number).map(|port| port.state);
        let mut ports = layout.switch.ports.iter();
        layout.hurried == self.tree.ageing()
            && ports.all(|port| state(port.number).is_none_or(|state| state == port.state))
    }

    /// Has the ports of `layout` follow the tree.
    pub fn lead(&self, layout: &mut Layout, outcome: &mut Outcome) {
        layout.hurried = self.tree.ageing();
        for at in 0..layout.switch.ports.len() {
            if let Some(port) = self.tree.port(layout.switch.ports[at].number) {
                outcome.put(layout, at, port.state);
            }
        }
    }

    /// Arms the timer for what the tree does next. One that comes too early
    /// is left: it arms the next.
    pub fn arm(&mut self) {
        let Some(due) = self.tree.deadline().map(inet::kernel_instant) else {
            return;
        };
        if self.timer.is_some_and(|key| key.deadline() <= due) {
            return;
        }
        let armed = timer::arm_as(due, &self.alarms, Alarms::TREE, |alarms| &alarms.tree);
        self.timer = Some(armed);
    }
}

impl Bridge {
    /// Has the thread look at the tree.
    pub(super) fn call(self: Arc<Self>) {
        if !self.called.swap(true, Ordering::AcqRel) {
            let mut calls = CALLS.bridges.lock();
            calls.came += 1;
            let turn = calls.came;
            // SAFETY: only who sets `called` adds it, and that is reset once
            // the bridge is out of the queue.
            unsafe { calls.waiting.add(self, |bridge| &bridge.turn, turn, false) };
            drop(calls);
            CALLS.come.wake_one();
        }
    }

    /// Does what is due in the tree, if there is one, and has the bridge
    /// follow it. The next layout is made without a lock, so that nobody
    /// waits for that and it can wait for memory.
    fn follow_tree(self: Arc<Self>) {
        self.called.swap(false, Ordering::AcqRel);
        let (Some(own), Some(seen)) = (self.own(), self.layout.last()) else {
            return;
        };
        let mut outcome = Outcome::of(seen.members.len());
        let follows = {
            let mut speaker = self.speaker.lock();
            let Some(speaker) = speaker.as_deref_mut() else {
                return;
            };
            speaker.expire();
            speaker.follows(&seen)
        };
        let next = (!follows).then(|| {
            let mut layout = Layout::clone(&seen);
            if let Some(speaker) = self.speaker.lock().as_deref() {
                speaker.lead(&mut layout, &mut outcome);
            }
            Next::from(layout)
        });
        match self.take_step(&own, &seen, next, &mut outcome) {
            true => self.finish(&own, outcome, sched::reschedule_if_needed),
            false => self.call(),
        }
    }

    /// Publishes what the ports `next` are like, made from the layout `seen`, if
    /// they changed, and takes what the tree has to say along for `outcome`.
    /// Does nothing if somebody else changed the ports or settings since then;
    /// returns whether nobody did.
    pub(super) fn take_step(
        &self,
        own: &Port,
        seen: &Arc<Layout>,
        mut next: Option<Next>,
        outcome: &mut Outcome,
    ) -> bool {
        let mut held = self.speaker.lock();
        if let Some(next) = &mut next {
            if !self.layout.replace(seen, &mut next.copies) {
                return false;
            }
            outcome.turned = own.note_carrier(next.carrier);
        }
        let mut silent = None;
        if let Some(speaker) = held.as_deref_mut() {
            outcome.messages.extend(speaker.tree.take_messages());
            speaker.arm();
            if speaker.tree.is_idle() {
                silent = self.silence(&mut held);
            }
        }
        drop(held);
        drop(silent);
        true
    }

    /// Ends the tree of a bridge, whose speaker the caller holds and drops
    /// what this returns without.
    pub(super) fn silence(&self, held: &mut Option<Box<Speaker>>) -> Option<Box<Speaker>> {
        self.alarms.tree.cancel();
        held.take()
    }

    /// A frame for the group address of bridges came by port `number`.
    #[cold]
    pub(super) fn hear_tree(&self, number: u16, frame: &Frame) {
        let length = usize::from(frame.header.ethertype);
        if length > frame.packet.len() || length >= ethertype::MIN.into() {
            return;
        }
        let bytes = View::new(&[], &frame.packet).copy(length.min(MESSAGE));
        let Some(message) = Message::parse(&bytes) else {
            return;
        };
        let heard = match self.speaker.lock().as_deref_mut() {
            Some(speaker) => speaker.tree.receive(number, &message, inet::now()),
            None => return,
        };
        if heard == Heard::Ignored {
            return;
        }
        if let Some(bridge) = self.me.upgrade() {
            bridge.call();
        }
        if heard != Heard::Guarded {
            return;
        }
        if let Some(interface) = self.own().and_then(|own| own.interface()) {
            let name = interface.name;
            log!(
                Warning,
                "Epitaph {name}: port {number} is guarded, heard a bridge and is closed"
            );
        }
    }

    /// Sends the messages of the tree.
    pub(super) fn speak(&self, messages: Vec<(u16, Message)>, mut rest: impl FnMut()) {
        if messages.is_empty() {
            return;
        }
        let layout = self.layout();
        for (number, message) in messages {
            let Some(to) = layout.switch.place(number) else {
                continue;
            };
            let payload = message.emit();
            let header = Header::new(GROUP_ADDRESS, layout.members[to].mac, payload.len() as u16);
            let packet = Packet::from_wire(Bytes::from_vec(payload));
            self.send(&layout, None, to, Frame::new(header, packet));
            rest();
        }
    }

    /// Reads what the bridge knows of the tree.
    pub fn with_tree<R>(&self, read: impl FnOnce(Option<&Tree>) -> R) -> R {
        read(self.speaker.lock().as_deref().map(|speaker| &speaker.tree))
    }
}

/// Hundredths of a second, as programs read times.
fn hundredths(time: Duration) -> u64 {
    (time.as_millis() / 10) as u64
}

fn left(timer: Option<Instant>) -> u64 {
    timer.map_or(0, |at| hundredths(at.since(inet::now())))
}

/// What a bridge says of the tree. One without a tree is the root of its own.
pub struct Report {
    pub root: [u8; 8],
    pub root_port: u16,
    pub cost: u32,
    pub change: bool,
    pub detected: bool,
    /// What is left of its timers.
    pub hello: u64,
    pub notice: u64,
    pub settled: u64,
}

impl Bridge {
    pub fn report(&self, layout: &Layout) -> Report {
        self.with_tree(|tree| match tree {
            Some(tree) => Report {
                root: tree.root.0,
                root_port: tree.root_port,
                cost: tree.cost,
                change: tree.change,
                detected: tree.detected,
                hello: left(tree.hello),
                notice: left(tree.notice),
                settled: left(tree.settled),
            },
            None => Report {
                root: layout.id(),
                root_port: 0,
                cost: 0,
                change: false,
                detected: false,
                hello: 0,
                notice: 0,
                settled: 0,
            },
        })
    }

    /// The setting `kind` as programs read it: the times of a tree are those
    /// of its root.
    pub fn shown(&self, layout: &Layout, kind: u16) -> u64 {
        let times = self.with_tree(|tree| tree.map(|tree| tree.times));
        match (kind, times) {
            (ifla_br::FORWARD_DELAY, Some(times)) => hundredths(times.forward_delay),
            (ifla_br::HELLO_TIME, Some(times)) => hundredths(times.hello),
            (ifla_br::MAX_AGE, Some(times)) => hundredths(times.max_age),
            _ => layout.get(kind),
        }
    }

    /// What the bridge says of its port at `at` of `layout`.
    pub fn port_report(&self, layout: &Layout, at: usize) -> PortReport {
        let number = layout.switch.ports[at].number;
        self.with_tree(|tree| match tree.and_then(|tree| tree.port(number)) {
            Some(port) => PortReport {
                root: port.claim.root.0,
                bridge: port.claim.bridge.0,
                port: port.claim.port,
                cost: port.claim.cost,
                acknowledge: port.acknowledge,
                pending: port.pending,
                aged: left(port.aged),
                forward: left(port.forward),
                hold: left(port.hold),
            },
            None => PortReport {
                root: layout.id(),
                bridge: layout.id(),
                port: layout.members[at].id(number),
                cost: 0,
                acknowledge: false,
                pending: false,
                aged: 0,
                forward: 0,
                hold: 0,
            },
        })
    }
}

/// What is said of the tree on the link of a port.
pub struct PortReport {
    pub root: [u8; 8],
    pub bridge: [u8; 8],
    pub port: u16,
    pub cost: u32,
    pub acknowledge: bool,
    pub pending: bool,
    /// What is left of its timers.
    pub aged: u64,
    pub forward: u64,
    pub hold: u64,
}
