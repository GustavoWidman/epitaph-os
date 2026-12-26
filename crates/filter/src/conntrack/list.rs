//! The connections that a rule counts.

use alloc::{collections::BTreeMap, sync::Arc};
use core::time::Duration;

use net::Instant;

use super::{status, tcp, Conn};
use crate::recent::Key;

/// Connections by their numbers. Whoever has one keeps it under a lock.
///
/// Those that end stay until somebody looks. A packet has a short list looked
/// at as a whole. A longer one is looked at from its start to its end by one
/// packet in [`List::PAUSE`], a piece at a time so that the lock is free in
/// between, and others take the count as it stands.
#[derive(Default)]
pub struct List {
    conns: BTreeMap<u32, Arc<Conn>>,
    /// When somebody last began to look at all of them.
    looked: Option<Instant>,
}

impl List {
    /// How many connections are looked at in one go.
    const PIECE: usize = 64;
    /// Linux looks at a list once in a tick of its timer.
    const PAUSE: Duration = Duration::from_millis(4);
    /// How long a connection counts whose first packet is not through.
    const ON_ITS_WAY: Duration = Duration::from_millis(8);

    pub fn len(&self) -> usize {
        self.conns.len()
    }

    pub fn is_empty(&self) -> bool {
        self.conns.is_empty()
    }

    /// Forgets connections that ended, for a packet that wants to know how
    /// many there are. The packet begins with nothing, and goes on with what
    /// this returns until that is nothing again.
    pub fn review(&mut self, from: Option<u32>, now: Instant) -> Option<u32> {
        if from.is_none() {
            if self.len() > Self::PIECE
                && self
                    .looked
                    .is_some_and(|last| now.since(last) < Self::PAUSE)
            {
                return None;
            }
            self.looked = Some(now);
        }
        self.forget(from.unwrap_or(0), Self::PIECE, now)
    }

    /// Forgets those that ended among the next `most`, at most a piece, from
    /// the number `from` on, and says where the rest begins.
    pub fn forget(&mut self, from: u32, most: usize, now: Instant) -> Option<u32> {
        let (mut ended, mut count) = ([0; Self::PIECE], 0);
        let mut last = None;
        for (&id, conn) in self.conns.range(from..).take(most.min(Self::PIECE)) {
            last = Some(id);
            if !is_open(conn, now) {
                ended[count] = id;
                count += 1;
            }
        }
        for id in &ended[..count] {
            self.conns.remove(id);
        }
        let rest = last?.checked_add(1)?;
        self.conns.range(rest..).next().map(|(&id, _)| id)
    }

    /// Whether the connection of a packet is still to be added. One that is
    /// under way and was not counted when it began counts only where there
    /// is no other.
    pub fn lacks(&self, own: &Conn) -> bool {
        !self.conns.contains_key(&own.id) && (self.is_empty() || !own.has(status::ASSURED))
    }

    pub fn add(&mut self, conn: Arc<Conn>) {
        self.conns.insert(conn.id, conn);
    }

    /// Those with the number `from` or a higher one, in their order.
    pub(crate) fn since(&self, from: u32) -> impl Iterator<Item = &Arc<Conn>> {
        self.conns.range(from..).map(|(_, conn)| conn)
    }
}

/// Whom a connection counts for: an address, or `None` for everybody, and the
/// number of a zone.
pub type Whose = (Option<Key>, u16);

/// A connection in a list, for a [record](super::record).
#[derive(Clone, Copy)]
pub struct Counted {
    pub whose: Whose,
    pub id: u32,
    /// Whether it is in the table. One that is not does not count for whoever
    /// looks next.
    pub is_there: bool,
}

impl Counted {
    pub const NONE: Counted = Counted {
        whose: (None, 0),
        id: 0,
        is_there: false,
    };

    pub fn of(whose: Whose, conn: &Conn) -> Counted {
        Counted {
            whose,
            id: conn.id,
            is_there: conn.has(status::CONFIRMED) && !conn.has(status::DYING),
        }
    }
}

/// An expression that counts connections.
pub trait Counts {
    /// Fills `some` with those that come after `last`, in an order that does not
    /// change, and says how many there were.
    fn some(&self, last: Option<Counted>, some: &mut [Counted]) -> usize;

    /// Counts a connection as the kernel before did, however many there are.
    fn count_again(&self, whose: Whose, conn: Arc<Conn>);
}

/// Whether a connection still counts.
fn is_open(conn: &Arc<Conn>, now: Instant) -> bool {
    let ended = match conn.has(status::CONFIRMED) {
        true => conn.has(status::DYING) || conn.is_expired(now),
        // Its first packet went nowhere, or takes long. Other lists may have it
        // as well.
        false => Arc::strong_count(conn) == 1 || now.since(conn.start) > List::ON_ITS_WAY,
    };
    let closed = || {
        let state = conn.tcp.lock().state;
        matches!(state, tcp::State::TimeWait | tcp::State::Close)
    };
    !ended && !closed()
}
