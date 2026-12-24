//! The threads that seal, open and shake hands, for every interface of the
//! machine: as many of each kind as there are CPUs. They start with the first
//! interface.
//!
//! None of it happens in an interrupt. What comes there waits with its peer
//! or its interface, which has one place in the [`Turns`] however much it
//! has. The threads go round the users and their interfaces, and do one thing
//! for each: a packet, a handshake, or a step of what has to be done for all
//! peers. In between they let others run whose turn it is.

use alloc::sync::Arc;
use core::{mem, time::Duration};

use abi::Errno;
use net::Instant;
use wireguard::{
    chain::Chain,
    limit::{Load, WAITING},
    turns::{self, Queue, Seat, Turns},
};

use super::{handshake::Message, peer::Peer, user::User, Wireguard};
use crate::{
    inet, log, percpu,
    sched::{self, WaitQueue},
    sync::{IrqSpinLock, Mutex},
    time,
};

/// How often the sources of handshakes are gone through, and how many in one
/// go, which takes some tens of microseconds.
const SWEEP: Duration = Duration::from_secs(1);
const SWEPT: usize = 1024;

/// What one kind of threads has to do. Every packet of every interface takes
/// the lock, with interrupts masked, so nothing under it allocates or takes
/// longer the more there are.
struct Shared<Q> {
    turns: IrqSpinLock<Turns<Q>>,
    come: WaitQueue,
}

impl<Q: Queue> Shared<Q> {
    const fn new() -> Shared<Q> {
        Shared {
            turns: IrqSpinLock::new(Turns::new()),
            come: WaitQueue::new(),
        }
    }

    /// Has `change` put something into the queue at `seat`, for a thread to
    /// do.
    fn ask<R>(&self, seat: &Arc<Seat<Q>>, change: impl FnOnce(&mut Q) -> R) -> R {
        let result = self.look(seat, change);
        self.come.wake_one();
        result
    }

    fn look<R>(&self, seat: &Arc<Seat<Q>>, change: impl FnOnce(&mut Q) -> R) -> R {
        self.turns.lock().with(seat, change)
    }

    /// Waits for something to do, until `deadline`.
    fn next(&self, deadline: Option<time::Instant>) -> Option<Q::Work> {
        self.come
            .wait_until_deadline(deadline, || self.turns.lock().next_work())
    }
}

/// The peers of an interface that have something to do, each at most once.
struct Peers(Chain<Peer>);

impl Queue for Peers {
    type Work = Arc<Peer>;

    fn take(&mut self) -> Option<Arc<Peer>> {
        self.0.take()
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// What there is to do for an interface besides packets, as it may sleep or
/// takes long.
struct Asked {
    /// Its peers are to follow what became of it.
    walk: Option<Arc<Wireguard>>,
    /// The peers that something is to be done for.
    peers: Peers,
    messages: Chain<Message>,
    load: Load,
    /// Whose turn it is of the three.
    turn: u8,
}

impl Default for Asked {
    fn default() -> Asked {
        Asked {
            walk: None,
            peers: Peers(Chain::new(|peer| &peer.shake)),
            messages: Chain::new(|message| &message.link),
            load: Load::new(),
            turn: 0,
        }
    }
}

enum Job {
    Walk(Arc<Wireguard>),
    Peer(Arc<Peer>),
    Message(Arc<Message>),
}

impl Queue for Asked {
    type Work = Job;

    /// Takes one kind after the other, so that no flood of messages keeps
    /// this side from what it wants itself.
    fn take(&mut self) -> Option<Job> {
        (0..3).find_map(|_| {
            self.turn = (self.turn + 1) % 3;
            match self.turn {
                0 => self.walk.take().map(Job::Walk),
                1 => self.peers.take().map(Job::Peer),
                _ => self.messages.take().map(Job::Message),
            }
        })
    }

    fn is_empty(&self) -> bool {
        self.walk.is_none() && self.peers.is_empty() && self.messages.is_empty()
    }
}

static CRYPT: Shared<Peers> = Shared::new();
static SHAKE: Shared<Asked> = Shared::new();

/// The turn of a user at both kinds of threads.
#[derive(Default)]
pub struct Turn {
    crypt: Arc<turns::User<Peers>>,
    shake: Arc<turns::User<Asked>>,
}

/// The places of an interface there.
pub struct Seats {
    crypt: Arc<Seat<Peers>>,
    shake: Arc<Seat<Asked>>,
}

impl Seats {
    /// Those of an interface of the user whose turn is `turn`.
    pub fn new(turn: &Turn) -> Seats {
        let peers = Peers(Chain::new(|peer| &peer.crypt));
        Seats {
            crypt: Seat::new(&turn.crypt, peers),
            shake: Seat::new(&turn.shake, Asked::default()),
        }
    }

    /// Has something done with the packets of `peer`.
    pub fn crypt(&self, peer: Arc<Peer>) {
        CRYPT.ask(&self.crypt, |peers| peers.0.push(peer));
    }

    /// Has done what `peer` asks for.
    pub fn shake(&self, peer: Arc<Peer>) {
        SHAKE.ask(&self.shake, |asked| asked.peers.0.push(peer));
    }

    /// Has the peers of `device`, whose seats these are, follow what became
    /// of it.
    pub fn walk(&self, device: Arc<Wireguard>) {
        let again = SHAKE.ask(&self.shake, |asked| asked.walk.replace(device));
        drop(again);
    }

    /// Has `message` looked at, unless there are too many.
    pub fn receive(&self, message: Arc<Message>) -> bool {
        let refused = SHAKE.ask(&self.shake, |asked| {
            let messages = &mut asked.messages;
            if messages.len() >= WAITING {
                return Some(message);
            }
            messages.push(message);
            None
        });
        refused.is_none()
    }

    /// Whether there are so many messages that who sends one has to prove its
    /// address.
    pub fn is_busy(&self, now: Instant) -> bool {
        SHAKE.look(&self.shake, |asked| {
            asked.load.is_high(asked.messages.len(), now)
        })
    }
}

/// When sources are to be forgotten.
struct Sweep {
    /// Not before there are any.
    due: Option<time::Instant>,
    /// The user that is next in this round, and whether one before has
    /// sources left.
    user: u64,
    left: bool,
}

static SOURCES: Mutex<Sweep> = Mutex::new(Sweep {
    due: None,
    user: 0,
    left: false,
});

/// Whether a message of `source` in the network namespace `network` may be
/// looked at, though there are many for the interfaces of `user`.
pub fn allow(user: &User, network: u64, source: core::net::IpAddr, now: Instant) -> bool {
    let allowed = user.allow(network, source, now);
    let mut sweep = SOURCES.lock();
    sweep.due.get_or_insert_with(|| time::now() + SWEEP);
    allowed
}

/// Forgets some sources that sent nothing for some time, if it is time to.
/// Returns when to go on.
fn sweep() -> Option<time::Instant> {
    let mut sweep = SOURCES.lock();
    let now = time::now();
    if sweep.due? > now {
        return sweep.due;
    }
    match User::from(sweep.user) {
        Some(user) => {
            if let Some(left) = user.forget_sources(inet::now(), SWEPT) {
                sweep.user = user.id + 1;
                sweep.left |= left;
            }
        }
        None => {
            sweep.user = 0;
            sweep.due = mem::take(&mut sweep.left).then(|| now + SWEEP);
        }
    }
    sweep.due
}

fn run_shake() -> ! {
    loop {
        match SHAKE.next(sweep()) {
            Some(Job::Walk(device)) => device.walk(),
            Some(Job::Peer(peer)) => peer.run_jobs(),
            Some(Job::Message(message)) => message.run(),
            None => {}
        }
        sched::reschedule_if_needed();
    }
}

fn run_crypt() -> ! {
    loop {
        if let Some(peer) = CRYPT.next(None) {
            peer.work();
        }
        sched::reschedule_if_needed();
    }
}

/// Starts the threads that are not there yet. With fewer than wanted things
/// take longer, but with none of a kind they would not happen: `ENOMEM`.
pub fn start() -> Result<(), Errno> {
    struct Running {
        crypt: usize,
        shake: usize,
        /// The log says that there are too few.
        told: bool,
    }
    static RUNNING: Mutex<Running> = Mutex::new(Running {
        crypt: 0,
        shake: 0,
        told: false,
    });
    let mut running = RUNNING.lock();
    let wanted = percpu::online().iter().count();
    while running.crypt < wanted && sched::spawn_large("wg-crypt", || run_crypt()).is_ok() {
        running.crypt += 1;
    }
    while running.shake < wanted && sched::spawn_large("wg-kex", || run_shake()).is_ok() {
        running.shake += 1;
    }
    let fewest = running.crypt.min(running.shake);
    if fewest < wanted && !mem::replace(&mut running.told, true) {
        log!(
            Error,
            "WireGuard has {fewest} threads of a kind for {wanted} CPUs"
        );
    }
    match fewest {
        0 => Err(Errno::ENOMEM),
        _ => Ok(()),
    }
}
