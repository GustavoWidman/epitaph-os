//! Connections that the queue of a native program serves: what is sent and
//! received goes in and out in shared pieces, and none of it waits.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};

use abi::Errno;
use buffer::Buffer;
use net::{tcp::State as TcpState, Bytes};

use super::{errno, Phase, Source, State, TcpSocket, READABLE, WRITABLE};
use crate::{inet::Queue, native::pool::Pool, poll::Head, sync::IrqSpinLock};

/// The most pieces one receive takes under the lock at a time.
pub const PIECES: usize = 16;
/// How much more than it should have a connection takes, so that a program
/// hears that it is behind rather than that some of its bytes were left.
const EXCESS: usize = 512 << 10;

/// What one receive step got.
pub enum Take {
    Data(usize),
    /// The end of the stream.
    End,
    /// Nothing yet.
    Empty,
}

/// Memory that the other end of a connection reads from, for what is written
/// on this one. Most have none, which whoever writes sees without a lock.
#[derive(Default)]
pub(super) struct Destination {
    is_set: AtomicBool,
    pool: IrqSpinLock<Option<Arc<Pool>>>,
}

impl Destination {
    fn set(&self, pool: Option<Arc<Pool>>) {
        self.is_set.store(pool.is_some(), Ordering::Relaxed);
        let old = core::mem::replace(&mut *self.pool.lock(), pool);
        drop(old);
    }

    #[inline]
    pub(super) fn is_set(&self) -> bool {
        self.is_set.load(Ordering::Relaxed)
    }

    /// Room for up to `len` bytes there.
    fn buffer(&self, len: usize) -> Option<Buffer> {
        let pool = self.pool.lock().clone()?;
        pool.buffer(len)
    }
}

impl State {
    /// Whether the next receive would get something.
    fn has_news(&self) -> bool {
        let Phase::Connected(connection) = &self.phase else {
            return true;
        };
        connection.readable() > 0
            || connection.fin_received()
            || connection.error().is_some()
            || connection.state() == TcpState::Closed
            || self.read_shut
    }
}

impl TcpSocket {
    /// Whether it listens, or has a connection that can be served.
    pub fn can_be_served(&self) -> bool {
        match &self.state.lock().phase {
            Phase::Idle => false,
            Phase::Listening(_) => true,
            Phase::Connected(connection) => {
                let state = connection.state();
                !matches!(state, TcpState::SynSent | TcpState::SynReceived)
            }
        }
    }

    /// Has the other end, if it is a socket of this machine, put what it sends
    /// in `pool`.
    pub fn receive_in(&self, pool: Option<&Arc<Pool>>) {
        let pair = self.state.lock().pair.clone();
        if let Some(other) = pair.and_then(|pair| pair.other()) {
            other.destination.set(pool.cloned());
        }
    }

    /// Room for up to `len` bytes that are sent next, where the other end
    /// reads them if it says where.
    #[inline]
    pub fn room(&self, len: usize) -> Option<Buffer> {
        let there = match self.destination.is_set() {
            true => self.room_there(len),
            false => None,
        };
        there.or_else(|| Buffer::try_new(len))
    }

    /// Not if something still has to let the bytes through, as the other end
    /// would see them before that.
    fn room_there(&self, len: usize) -> Option<Buffer> {
        let mut state = self.state.lock();
        self.renew_path(&mut state);
        let is_straight = self.goes_straight(&state)
            && !state.group.active()
            && state
                .pair
                .as_ref()
                .and_then(|pair| pair.peer_group())
                .is_some_and(|group| !group.active());
        drop(state);
        is_straight.then(|| self.destination.buffer(len)).flatten()
    }

    pub fn head(&self) -> &Arc<Head> {
        &self.head
    }

    /// Sends all of `pieces`, whether or not there is room for them. Returns
    /// whether there is room for more, which is announced if not. Fails with
    /// `ENOBUFS` for who goes on without.
    pub fn send_all(&self, pieces: &mut Vec<Bytes>) -> Result<bool, Errno> {
        let mut out = Queue::new(&self.net);
        let mut given = None;
        let result = {
            let mut state = self.state.lock();
            state.look_for_memory();
            self.may_send(&mut state).map(|()| {
                let mut left = pieces.len();
                for piece in pieces.drain(..) {
                    left -= 1;
                    self.renew_path(&mut state);
                    let refused = match self.goes_straight(&state) {
                        true => self.hand_over(&mut state, piece, &mut given).err(),
                        false => Some(piece),
                    };
                    if let Some(piece) = refused {
                        self.queue(&mut state, Source::Shared(piece), left > 0, false, &mut out);
                    }
                }
                self.has_room(&mut state)
            })
        };
        pieces.clear();
        out.flush();
        if let Some(given) = given {
            given.tell();
        }
        result
    }

    fn may_send(&self, state: &mut State) -> Result<(), Errno> {
        let backlog = self.backlog(state);
        let Phase::Connected(connection) = &mut state.phase else {
            return Err(Errno::EPIPE);
        };
        if let Some(error) = connection.take_error() {
            return Err(errno(error));
        }
        if !connection.can_send() {
            return Err(Errno::EPIPE);
        }
        if backlog > connection.config.send_buffer + EXCESS {
            return Err(Errno::ENOBUFS);
        }
        Ok(())
    }

    /// How much the connection holds that the other end has no room for yet.
    fn backlog(&self, state: &State) -> usize {
        let Phase::Connected(connection) = &state.phase else {
            return 0;
        };
        match &state.pair {
            Some(pair) if self.goes_straight(state) => {
                let unread = pair.unread(connection.written_to());
                unread.saturating_sub(pair.room())
            }
            _ => connection.queued(),
        }
    }

    /// Whether the program should send more now. If not, it is announced when
    /// it should.
    pub(super) fn has_room(&self, state: &mut State) -> bool {
        let has_space = self.has_space(state);
        state.no_space |= !has_space;
        has_space
    }

    /// [`Self::has_room`] for who does not send, which waits until there is
    /// some more room than none.
    pub fn is_caught_up(&self) -> bool {
        let mut state = self.look();
        let is_caught_up = match &state.phase {
            Phase::Connected(connection) => {
                !connection.can_send() || self.is_writable(&state, connection)
            }
            _ => true,
        };
        state.no_space |= !is_caught_up;
        is_caught_up
    }

    /// Takes up to `length` bytes that arrived, in up to [`PIECES`] pieces, and
    /// says whether there is something after them already, be it only the end.
    /// Nothing announces that again.
    pub fn take_pieces(
        &self,
        length: usize,
        pieces: &mut [Bytes; PIECES],
    ) -> Result<(Take, bool), Errno> {
        let mut out = Queue::new(&self.net);
        let mut waiting = None;
        let taken = {
            let mut state = self.look();
            self.take(&mut state, length, false, pieces, &mut waiting, &mut out)
                .map(|taken| (taken, state.has_news()))
        };
        out.flush();
        if let Some(head) = waiting.as_ref().and_then(|pair| pair.other_head()) {
            head.notify(WRITABLE);
        }
        taken
    }

    /// Puts back the last of the pieces that [`Self::take_pieces`] took, which
    /// are in order.
    pub fn put_back(&self, pieces: impl DoubleEndedIterator<Item = Bytes>) {
        let mut state = self.look();
        let state = &mut *state;
        let Phase::Connected(connection) = &mut state.phase else {
            return;
        };
        pieces.rev().for_each(|piece| connection.put_back(piece));
        if let Some(pair) = &state.pair {
            pair.back_to(connection.read_to());
        }
    }

    /// Whether everything up to an end of the stream was taken.
    pub fn has_end(&self) -> bool {
        let state = self.state.lock();
        match &state.phase {
            Phase::Connected(connection) => connection.read_closed() || state.read_shut,
            _ => false,
        }
    }

    /// What the connection failed with, once.
    pub fn take_failure(&self) -> Option<Errno> {
        match &mut self.state.lock().phase {
            Phase::Connected(connection) => connection.take_error().map(errno),
            _ => None,
        }
    }

    /// A connection has one queue at most, which says with this that it is the
    /// one, or `false` that it no longer is. Returns what was said before.
    pub fn is_served_from_now(&self, is_served: bool) -> bool {
        self.is_served.swap(is_served, Ordering::AcqRel)
    }

    /// The events of [`Self::head`] that a queue wants to hear of.
    pub const NEWS: vfs::PollEvents =
        vfs::PollEvents(READABLE.0 | WRITABLE.0 | vfs::PollEvents::RDHUP.0);
}
