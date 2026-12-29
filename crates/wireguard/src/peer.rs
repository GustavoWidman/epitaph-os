//! What a peer's packets depend on: the keys in use, the packets that wait
//! for one, and the timers.

use alloc::{boxed::Box, collections::VecDeque, sync::Arc, vec::Vec};

use net::Instant;

use crate::{
    timers::{Due, Timers},
    transport::{Keypair, LeftKey, Window},
    Secret,
};

/// While more messages than this wait for a key, the oldest are dropped for
/// a new packet.
pub const STAGED: u64 = 128;

/// A packet, or several that go as one.
pub trait Outgoing {
    /// How many messages it makes.
    fn messages(&self) -> u64;
}

/// A key, and which of the peer's packets came with it. The window is large
/// for a peer to have that nothing comes from.
struct Session {
    key: Arc<Keypair>,
    window: Box<Window>,
}

/// The keys in use. A side seals with `current`. It takes what still comes
/// with the one before, and with one that the peer may not have yet.
#[derive(Default)]
struct Sessions {
    previous: Option<Session>,
    current: Option<Session>,
    next: Option<Session>,
}

/// What another kernel needs of a session. `S` is a secret.
pub struct LeftSession<S> {
    pub key: LeftKey<S>,
    /// The end of the window of what came.
    pub end: u64,
}

/// What another kernel needs of the sessions of a peer.
pub struct LeftSessions<S> {
    pub previous: Option<LeftSession<S>>,
    pub current: Option<LeftSession<S>>,
    pub next: Option<LeftSession<S>>,
}

impl<S> LeftSessions<S> {
    /// The same with what `make` makes of each secret.
    pub fn map<T>(self, mut make: impl FnMut(S) -> T) -> LeftSessions<T> {
        let [previous, current, next] = [self.previous, self.current, self.next].map(|left| {
            left.map(|left| LeftSession {
                key: left.key.map(&mut make),
                end: left.end,
            })
        });
        LeftSessions {
            previous,
            current,
            next,
        }
    }
}

/// Keys that are no longer in use. Their indexes are free.
pub type Gone = [Option<Arc<Keypair>>; 2];

fn retire(session: Option<Session>) -> Option<Arc<Keypair>> {
    session.map(|session| session.key)
}

impl Session {
    fn leave(&self, seals: bool) -> LeftSession<&Secret<32>> {
        LeftSession {
            key: self.key.leave(seals),
            end: self.window.end(),
        }
    }

    fn again(left: LeftSession<Secret<32>>) -> Session {
        Session {
            key: Arc::new(Keypair::again(left.key)),
            window: Box::new(Window::again(left.end)),
        }
    }
}

impl Sessions {
    fn add(&mut self, key: Arc<Keypair>) -> Gone {
        let initiator = key.is_initiator();
        let new = Some(Session {
            key,
            window: Box::default(),
        });
        if !initiator {
            // The peer has this key only when the response arrived, which
            // its first packet will show.
            let next = core::mem::replace(&mut self.next, new);
            return [retire(self.previous.take()), retire(next)];
        }
        let current = core::mem::replace(&mut self.current, new);
        match self.next.take() {
            Some(next) => {
                let previous = self.previous.replace(next);
                [retire(previous), retire(current)]
            }
            None => {
                let previous = core::mem::replace(&mut self.previous, current);
                [retire(previous), None]
            }
        }
    }

    /// The peer showed that it has the next key.
    fn advance(&mut self) -> Option<Arc<Keypair>> {
        let current = core::mem::replace(&mut self.current, self.next.take());
        retire(core::mem::replace(&mut self.previous, current))
    }

    fn of(&mut self, wanted: &Arc<Keypair>) -> Option<&mut Session> {
        [&mut self.current, &mut self.next, &mut self.previous]
            .into_iter()
            .flatten()
            .find(|session| Arc::ptr_eq(&session.key, wanted))
    }
}

/// A packet to seal, with its key and the counter of its first message.
pub struct Ready<P> {
    pub key: Arc<Keypair>,
    pub first: u64,
    pub packet: P,
}

/// What to do for the packets that wait.
pub enum Next<P> {
    Send(Ready<P>),
    /// There are none.
    Nothing,
    /// There is no key for them. If `initiate`, start a handshake.
    Wait {
        initiate: bool,
    },
}

/// What a packet that came changed.
#[derive(Default)]
pub struct Received {
    /// It is the first with its key. Both sides have the key, so what waits
    /// can go.
    pub agreed: bool,
    /// Start a handshake.
    pub initiate: bool,
    /// A key that is no longer in use.
    pub gone: Option<Arc<Keypair>>,
}

/// The state of a peer.
pub struct Peer<P> {
    sessions: Sessions,
    staged: VecDeque<P>,
    /// How many messages those make.
    messages: u64,
    pub timers: Timers,
}

impl<P> Default for Peer<P> {
    fn default() -> Peer<P> {
        Peer {
            sessions: Sessions::default(),
            staged: VecDeque::new(),
            messages: 0,
            timers: Timers::default(),
        }
    }
}

impl<P: Outgoing> Peer<P> {
    /// The peer that another kernel left, without packets.
    pub fn again(left: LeftSessions<Secret<32>>, timers: Timers) -> Peer<P> {
        let LeftSessions {
            previous,
            current,
            next,
        } = left;
        Peer {
            sessions: Sessions {
                previous: previous.map(Session::again),
                current: current.map(Session::again),
                next: next.map(Session::again),
            },
            timers,
            ..Peer::default()
        }
    }

    /// Leaves the keys to another kernel. Until [`Peer::stay`] none of them
    /// seals here. The one before the current one never will again, so that
    /// the other kernel gets it only to open with.
    pub fn leave(&self) -> LeftSessions<&Secret<32>> {
        let Sessions {
            previous,
            current,
            next,
        } = &self.sessions;
        LeftSessions {
            previous: previous.as_ref().map(|session| session.leave(false)),
            current: current.as_ref().map(|session| session.leave(true)),
            next: next.as_ref().map(|session| session.leave(true)),
        }
    }

    /// Goes on with keys that were left, as no other kernel ever will.
    pub fn stay(&self) {
        self.keys().for_each(|key| key.stay());
    }

    /// The keys in use.
    pub fn keys(&self) -> impl Iterator<Item = &Arc<Keypair>> {
        let Sessions {
            previous,
            current,
            next,
        } = &self.sessions;
        let all = [previous, current, next].into_iter().flatten();
        all.map(|session| &session.key)
    }

    /// Puts `packet` behind those that wait. Returns the oldest of them if
    /// there were too many.
    #[must_use]
    pub fn stage(&mut self, packet: P) -> Vec<P> {
        let mut old = Vec::new();
        while self.messages > STAGED {
            old.extend(self.pop());
        }
        self.messages += packet.messages();
        self.staged.push_back(packet);
        old
    }

    fn pop(&mut self) -> Option<P> {
        let packet = self.staged.pop_front()?;
        self.messages -= packet.messages();
        Some(packet)
    }

    /// How many packets wait for a key.
    pub fn staged(&self) -> usize {
        self.staged.len()
    }

    /// The packets that wait, the oldest first.
    pub fn waiting(&mut self) -> impl Iterator<Item = &mut P> {
        self.staged.iter_mut()
    }

    /// Takes the packets that wait, to drop them.
    pub fn unstage(&mut self) -> VecDeque<P> {
        self.messages = 0;
        core::mem::take(&mut self.staged)
    }

    /// The packet to send next, of those that wait. Counters go out in the
    /// order of the calls.
    pub fn next(&mut self, now: Instant) -> Next<P> {
        let Some(front) = self.staged.front() else {
            return Next::Nothing;
        };
        let count = front.messages();
        let ready = self.sessions.current.as_ref().and_then(|session| {
            let first = session.key.take(count, now)?;
            Some((session.key.clone(), first))
        });
        match ready.and_then(|ready| Some((ready, self.pop()?))) {
            Some(((key, first), packet)) => Next::Send(Ready { key, first, packet }),
            None => Next::Wait {
                initiate: self.timers.initiate(now),
            },
        }
    }

    /// A message left that `key` sealed, which was `empty` or not. Returns
    /// whether to start a handshake. `random` is a random number.
    #[must_use]
    pub fn sent(&mut self, empty: bool, now: Instant, random: u32) -> bool {
        self.timers.sent(now);
        if !empty {
            self.timers.sent_data(now, random);
        }
        let current = self.sessions.current.as_ref();
        current.is_some_and(|session| session.key.is_stale(now)) && self.timers.initiate(now)
    }

    /// A packet came that `key` opened, `empty` or not. `None` if it came
    /// before, or if the key was replaced meanwhile.
    pub fn received(
        &mut self,
        key: &Arc<Keypair>,
        counter: u64,
        empty: bool,
        now: Instant,
    ) -> Option<Received> {
        if !self.sessions.of(key)?.window.take(counter) {
            return None;
        }
        let mut received = Received::default();
        let next = self.sessions.next.as_ref();
        if next.is_some_and(|next| Arc::ptr_eq(&next.key, key)) {
            received.gone = self.sessions.advance();
            received.agreed = true;
            self.timers.agreed();
        }
        let current = self.sessions.current.as_ref();
        if current.is_some_and(|session| session.key.is_ending(now)) {
            received.initiate = self.timers.ask_late(now);
        }
        self.timers.received(now);
        if !empty {
            self.timers.received_data(now);
        }
        Some(received)
    }

    /// Takes a key that a handshake gave. What waits can go when this side
    /// started it.
    #[must_use]
    pub fn add(&mut self, key: Arc<Keypair>, now: Instant) -> Gone {
        self.timers.keyed(now);
        if key.is_initiator() {
            self.timers.agreed();
        }
        self.sessions.add(key)
    }

    /// What is due at `now`.
    pub fn expire(&mut self, now: Instant) -> Due {
        self.timers.expire(now)
    }

    /// Lets no key seal any more, because this side is someone else, and the
    /// next handshake start at once.
    pub fn stop_sealing(&mut self) {
        self.timers.forget_handshake();
        let sessions = [&self.sessions.current, &self.sessions.next];
        for session in sessions.into_iter().flatten() {
            session.key.stop_sealing();
        }
    }

    /// Takes all keys out of use.
    #[must_use]
    pub fn clear(&mut self) -> [Option<Arc<Keypair>>; 3] {
        let sessions = core::mem::take(&mut self.sessions);
        [sessions.previous, sessions.current, sessions.next].map(retire)
    }
}
