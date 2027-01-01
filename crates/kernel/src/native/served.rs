//! What a queue serves, and how it hears that there is something to do.

use alloc::sync::{Arc, Weak};
use core::{
    mem,
    pin::Pin,
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
};

use abi::Errno;
use line::{Line, Place};
use vfs::{OpenFile, PollEvents, PollHead, WatchPlace, Watcher};

use super::pool::Pool;
use crate::{
    inet::{
        tcp::TcpSocket,
        udp::{
            turns::{OwnEnd, Taken},
            UdpSocket,
        },
    },
    poll::Head,
    sched::timer::{Expiry, TimerKey},
    sync::IrqSpinLock,
};

pub const READABLE: PollEvents = PollEvents(PollEvents::IN.0 | PollEvents::RDNORM.0);

/// Where those that have something for the queue say so, from interrupts too.
pub struct Gate {
    called: IrqSpinLock<Line<Arc<Bell>>>,
    count: AtomicU32,
    /// The queue should look at what it put off.
    is_due: AtomicBool,
    /// Who sent the `WAKE`s that nobody took, or 0.
    waker: AtomicU64,
    /// Whoever waits for the queue watches it.
    pub head: Arc<Head>,
}

impl Gate {
    pub fn new() -> Arc<Gate> {
        Arc::new(Gate {
            called: IrqSpinLock::new(Line::new()),
            count: AtomicU32::new(0),
            is_due: AtomicBool::new(false),
            waker: AtomicU64::new(0),
            head: Arc::new(Head::new()),
        })
    }

    /// Whether a turn of `call` would find something to look at.
    pub fn has_some(&self, call: u64) -> bool {
        let waker = self.waker.load(Ordering::Relaxed);
        self.count.load(Ordering::Acquire) != 0
            || self.is_due.load(Ordering::Relaxed)
            || (waker != 0 && waker != call)
    }

    /// Takes out those that called.
    pub fn take(&self) -> Line<Arc<Bell>> {
        let mut called = self.called.lock();
        self.count.store(0, Ordering::Relaxed);
        mem::take(&mut called)
    }

    /// Has the queue look again even if nobody calls.
    pub fn remind(&self) {
        self.is_due.store(true, Ordering::Release);
        self.head.echo(READABLE);
    }

    pub fn was_reminded(&self) -> bool {
        self.is_due.load(Ordering::Relaxed) && self.is_due.swap(false, Ordering::Acquire)
    }

    /// `waker` is the only call whose `WAKE`s are left, which those are not
    /// for, or something that no call is.
    pub fn set_waker(&self, waker: u64) {
        self.waker.store(waker, Ordering::Release);
    }
}

impl Expiry for Gate {
    fn expire(self: Arc<Self>, _key: TimerKey) {
        self.remind();
    }
}

/// What a connection or a file rings when something happens to it.
pub struct Bell {
    pub index: u32,
    gate: Arc<Gate>,
    /// It is in the gate. Who takes it out clears this before looking at what
    /// it is of, and so sees what it did not ring for while this was set.
    is_called: AtomicBool,
    /// Among the watchers of what it is of.
    place: WatchPlace,
    /// Among those in the gate, which takes no memory then.
    place_in_gate: Place<Arc<Bell>>,
}

impl Bell {
    pub fn new(index: u32, gate: &Arc<Gate>) -> Arc<Bell> {
        Arc::new(Bell {
            index,
            gate: gate.clone(),
            is_called: AtomicBool::new(false),
            place: WatchPlace::new(),
            place_in_gate: Place::new(),
        })
    }

    fn place(&self) -> Pin<&WatchPlace> {
        // SAFETY: `new` makes each in an `Arc`, which none leaves.
        unsafe { Pin::new_unchecked(&self.place) }
    }

    fn place_in_gate(&self) -> Pin<&Place<Arc<Bell>>> {
        // SAFETY: as above.
        unsafe { Pin::new_unchecked(&self.place_in_gate) }
    }

    pub fn ring(self: Arc<Self>) {
        if self.is_called.swap(true, Ordering::AcqRel) {
            return;
        }
        let gate = self.gate.clone();
        let is_first = {
            let mut called = gate.called.lock();
            called.push(self.place_in_gate(), self.clone());
            gate.count.store(called.len() as u32, Ordering::Release);
            called.len() == 1
        };
        if is_first && gate.head.is_watched() {
            gate.head.echo(READABLE);
        }
    }

    pub fn was_heard(&self) {
        self.is_called.swap(false, Ordering::AcqRel);
    }
}

impl Watcher for Bell {
    fn wake(self: Arc<Self>, _events: PollEvents) {
        self.ring();
    }
}

/// What a handle of a queue names.
pub struct Served {
    pub bell: Arc<Bell>,
    /// It is on the list of those to look at.
    pub is_ready: bool,
    /// It is on the list of those for which there was no memory.
    pub is_starved: bool,
    pub what: What,
}

pub enum What {
    Connection(Connection),
    Listener {
        socket: Arc<TcpSocket>,
        /// Keeps it open.
        _file: Arc<OpenFile>,
    },
    Datagrams(Datagrams),
    /// A file that the program wants to hear of.
    Watched {
        file: Weak<OpenFile>,
        head: Arc<dyn PollHead>,
    },
}

pub struct Connection {
    pub socket: Arc<TcpSocket>,
    /// Keeps it open, if it has been a file.
    pub file: Option<Arc<OpenFile>>,
    /// How many of its bytes the program has.
    pub held: usize,
    /// The program was told to wait before it sends more.
    pub is_behind: bool,
    /// The program knows that no more arrives.
    pub has_ended: bool,
    /// What a `SEND` met, until the program has all that arrived before.
    pub unsaid: Option<Errno>,
    /// The program knows what the connection failed with.
    pub has_failed: bool,
}

/// A UDP socket.
pub struct Datagrams {
    pub socket: Arc<UdpSocket>,
    /// Keeps it open.
    pub file: Arc<OpenFile>,
    /// How many of its bytes the program has, with the labels.
    pub held: usize,
    /// The program was told to wait before it sends more.
    pub is_behind: bool,
    /// How many datagrams the socket had dropped before the last that the
    /// program knows of, if it knows of any.
    pub drops: Option<u32>,
    /// How many were dropped beside those, which the program does not know of.
    pub lost: u32,
    /// The address here that the last label had.
    pub own: Option<OwnEnd>,
    /// Empty, for what a look at the socket takes. Both exchange their room, so
    /// each handle has its own: what one of them once needed is not for all.
    pub taken: Taken,
}

impl Datagrams {
    pub fn new(socket: Arc<UdpSocket>, file: Arc<OpenFile>) -> Datagrams {
        Datagrams {
            socket,
            file,
            held: 0,
            is_behind: false,
            drops: None,
            lost: 0,
            own: None,
            taken: Taken::default(),
        }
    }
}

impl Connection {
    pub fn new(socket: Arc<TcpSocket>, file: Option<Arc<OpenFile>>) -> Connection {
        Connection {
            socket,
            file,
            held: 0,
            is_behind: false,
            has_ended: false,
            unsaid: None,
            has_failed: false,
        }
    }

    /// What it failed with, once the program knows of all that arrived.
    pub fn failure(&mut self) -> Option<Errno> {
        let error = self.unsaid.take().or_else(|| self.socket.take_failure())?;
        self.has_failed = true;
        Some(error)
    }
}

impl Served {
    /// Starts to serve `what`, as number `index` of the queue that has `gate`
    /// and `pool`. Fails with `EBUSY` for a connection or a socket of datagrams
    /// that a queue serves already.
    pub fn new(
        index: u32,
        gate: &Arc<Gate>,
        pool: &Arc<Pool>,
        what: What,
    ) -> Result<Served, Errno> {
        match &what {
            What::Connection(Connection { socket, .. }) => {
                if socket.is_served_from_now(true) {
                    return Err(Errno::EBUSY);
                }
                socket.receive_in(Some(pool));
            }
            What::Datagrams(Datagrams { socket, .. }) => {
                if socket.is_served_from_now(true) {
                    return Err(Errno::EBUSY);
                }
            }
            What::Listener { .. } | What::Watched { .. } => {}
        }
        let served = Served {
            bell: Bell::new(index, gate),
            is_ready: false,
            is_starved: false,
            what,
        };
        served.watch();
        // Something may have happened before.
        served.bell.clone().ring();
        Ok(served)
    }

    fn watch(&self) {
        let (place, bell) = (self.bell.place(), self.bell.clone());
        match &self.what {
            What::Connection(Connection { socket, .. }) | What::Listener { socket, .. } => {
                socket.head().watch(place, bell, TcpSocket::NEWS)
            }
            What::Datagrams(Datagrams { socket, .. }) => {
                socket.head().watch(place, bell, UdpSocket::NEWS)
            }
            What::Watched { head, .. } => {
                // Others that watch the file have to hear as well.
                let all = PollEvents(!PollEvents::SHARED.0);
                head.watch(place, bell, all)
            }
        }
    }

    /// Lets go of it. What it has to send still goes out.
    pub fn end(self) {
        let place = self.bell.place();
        match self.what {
            What::Connection(connection) => {
                connection.socket.head().unwatch(place);
                connection.socket.receive_in(None);
                connection.socket.is_served_from_now(false);
                if connection.file.is_none() {
                    connection.socket.release();
                }
            }
            What::Listener { socket, .. } => socket.head().unwatch(place),
            What::Datagrams(Datagrams { socket, .. }) => {
                socket.head().unwatch(place);
                socket.is_served_from_now(false);
            }
            What::Watched { head, .. } => head.unwatch(place),
        }
    }
}
