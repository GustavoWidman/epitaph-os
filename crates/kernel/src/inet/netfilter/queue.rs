//! Packets that wait for what a program says of them, `nfnetlink_queue`. What
//! the queues are is the `filter` crate's. Here is what comes behind the hook
//! that a packet waits in, so that it goes on there when the program lets it.
//!
//! What waits holds no interface and no namespace. It names the interfaces, and
//! goes on by those that have these numbers then: what one of them has to do
//! with is dropped when that goes down.

use alloc::boxed::Box;
use core::{
    fmt::Write,
    net::IpAddr,
    ops::Bound,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

use filter::{
    context::{Context, Hook},
    hooks::{Hooks, Outcome},
    queue::{Decision, Limits, Spot, Waiting},
};
use net::route::Kind as RouteKind;

use super::frame::Held;
use crate::{
    inet::{
        self,
        forward::{self, Onward},
        Entrance, Entry, Queue, Sender,
    },
    mm,
    namespace::Net,
    netdev::{config::Path, Config, Frame},
    procfs::Piece,
};

/// The most memory that what waits in all queues of a namespace takes.
static MOST: AtomicUsize = AtomicUsize::new(0);

/// Sets it by how much there is, before there is a queue.
pub(super) fn init() {
    const LARGE: usize = 512 << 20;
    let share = mm::stats().total_bytes as usize / 8;
    MOST.store(share.min(LARGE), Relaxed);
}

/// What waits in `net` may take so much. As for its rules, a namespace that
/// anybody may make has less.
fn limits(net: &Net) -> Limits {
    const SMALL: usize = 32 << 20;
    let most = MOST.load(Relaxed);
    let namespace = match net.origin.owner.is_initial() {
        true => most,
        false => most.min(SMALL),
    };
    Limits {
        queue: namespace / 2,
        namespace,
    }
}

/// What comes behind the hook that a packet waits in.
pub enum Next {
    /// It came here, in a frame for this station or for a group of them, and
    /// finds its route: one of the kind that it has already if it still goes to
    /// `dst`.
    Arrive {
        host: bool,
        kind: Option<RouteKind>,
        dst: IpAddr,
    },
    /// It is for this machine, itself or among a group.
    TakeIn { group: bool },
    /// It goes on to another machine.
    Forward(Onward),
    /// This machine sends it.
    Send(Box<(Sender, Path)>),
    /// It crosses a bridge.
    Bridge(Box<Held>),
}

/// How a packet goes on that a program let go.
#[derive(Clone, Copy)]
pub struct LetGo {
    pub spot: Spot,
    pub decision: Decision,
}

impl LetGo {
    pub(super) fn go_on(&self, hooks: &Hooks, context: &mut Context) -> Outcome {
        self.spot.go_on(hooks, context, self.decision)
    }
}

/// Whether a packet that goes through one hook after the other comes to `hook`
/// now: one that a program let go is in one of them already.
pub(in crate::inet) fn comes_to(hook: Hook, let_go: &Option<LetGo>) -> bool {
    let_go.is_none_or(|let_go| let_go.spot.hook == hook)
}

/// `/proc/net/netfilter/nfnetlink_queue`
pub fn proc_queues(net: &Net, piece: &mut Piece) {
    let queues = &net.netfilter.queues;
    let list = |(), from| {
        let first: u64 = match from {
            Bound::Unbounded => 0,
            Bound::Included(number) => number,
            Bound::Excluded(number) => number + 1,
        };
        let shown = u16::try_from(first).map(|first| queues.list(first, Piece::MOST));
        let shown = shown.into_iter().flatten();
        Ok(shown.map(|queue| (queue.number.into(), queue)).collect())
    };
    piece.by_key([(0, ())], list, |piece, (), _, queue| {
        let _ = write!(piece.lines, "{queue}");
    });
}

impl Queue<'_> {
    /// Goes on with a packet that a rule sends to a queue. Nothing is left to
    /// say of it if it waits there, or was to.
    #[cold]
    #[inline(never)]
    pub(super) fn settle(
        &mut self,
        hooks: &Hooks,
        context: &mut Context,
        outcome: Outcome,
        next: &dyn Fn() -> Next,
    ) -> Option<Outcome> {
        let Queue { net, entries, .. } = self;
        let mut open = |waiting| entries.push_back(Entry::GoOn(waiting, Decision::Accept));
        let queues = &net.netfilter.queues;
        let mut next = || next();
        queues.settle(hooks, context, outcome, limits(net), &mut next, &mut open)
    }

    /// Lets a packet go on that waited, once this is flushed.
    pub fn let_go(&mut self, (waiting, decision): (Box<Waiting<Next>>, Decision)) {
        if decision != Decision::Drop {
            self.entries.push_back(Entry::GoOn(waiting, decision));
        }
    }

    /// How many packets are to go on.
    pub fn waiting(&self) -> usize {
        self.entries.len()
    }
}

/// Takes a packet on from where it waited. It is never inlined, as who sends
/// other packets needs none of its stack.
#[inline(never)]
pub(in crate::inet) fn go_on(
    config: &Config,
    waiting: Box<Waiting<Next>>,
    decision: Decision,
    out: &mut Queue,
) {
    let Waiting {
        datagram,
        mut meta,
        spot,
        devices,
        ethernet,
        next,
    } = *waiting;
    let let_go = Some(LetGo { spot, decision });
    let link = config.link(devices[0]);
    let entrance = |host, kind| {
        link.map(|link| Entrance {
            link,
            ethernet: ethernet.as_ref(),
            host,
            kind,
        })
    };
    match next {
        Next::Arrive { host, kind, dst } => {
            if let Some(entrance) = entrance(host, kind) {
                inet::arrive(config, datagram, dst, entrance, &mut meta, let_go, out);
            }
        }
        Next::TakeIn { group } => {
            if let Some(entrance) = entrance(true, None) {
                inet::take_in(config, datagram, &entrance, group, &mut meta, let_go, out);
            }
        }
        Next::Forward(onward) => {
            if let Some(entrance) = entrance(true, None) {
                forward::go_on(config, &entrance, datagram, onward, &mut meta, let_go, out);
            }
        }
        Next::Send(sent) => {
            let (sender, path) = *sent;
            let mut datagram = datagram;
            inet::send_filtered(config, &mut datagram, &sender, path, &mut meta, let_go, out);
        }
        Next::Bridge(held) => {
            let Some(header) = ethernet else {
                return;
            };
            let frame = Frame {
                header,
                packet: datagram.packet,
                hooks: out.net.netfilter.active_hooks(),
                filter: Some(Box::new(meta)),
            };
            held.go_on(config, frame, LetGo { spot, decision });
        }
    }
}
