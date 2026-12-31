//! Which connections the server keeps. Anybody can open one, so those of
//! clients that it does not know are few, and make room for each other.

use alloc::vec::Vec;

use crate::{
    address::{pick, Address, Candidate},
    table::Table,
    Outcome, Status,
};

/// Connections without a client that has a session. They are half of all at
/// most.
pub const STRANGERS: usize = 64;
/// Of those, the ones that come from one place.
pub const STRANGERS_BESIDE: usize = 16;
/// How long nothing may come in the middle of a request, in nanoseconds.
pub const PAUSE: u64 = 30_000_000_000;
/// How long a request may take to arrive.
pub const ARRIVAL: u64 = 90_000_000_000;
/// How long nothing may come between two. Clients renew what they have long
/// before.
pub const IDLE: u64 = 360_000_000_000;

/// A number that no other connection has or had.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnectionId {
    place: u32,
    serial: u32,
}

impl ConnectionId {
    /// Less than any other number of a place, and no other connection that is
    /// there has it.
    pub fn place(&self) -> usize {
        usize::try_from(self.place).unwrap_or(usize::MAX)
    }
}

#[derive(Debug)]
struct Connection {
    serial: u32,
    from: Address,
    since: u64,
    /// When something came last.
    heard: u64,
    /// When the request began of which only a part is there.
    began: Option<u64>,
    /// Requests that are being carried out.
    busy: u32,
    has_client: bool,
}

/// What becomes of a new connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    /// It may stay, and the other one has to go.
    Admitted(ConnectionId, Option<ConnectionId>),
    Refused,
}

#[derive(Debug)]
pub struct Connections {
    table: Table<Connection>,
    serial: u32,
    most: usize,
}

impl Connections {
    /// No more than `most` at a time.
    pub const fn new(most: usize) -> Connections {
        Connections {
            table: Table::new(),
            serial: 0,
            most,
        }
    }

    pub fn len(&self) -> usize {
        self.table.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Those without a client.
    fn strangers(&self) -> impl Iterator<Item = (u32, &Connection)> {
        self.table.iter().filter(|(_, one)| !one.has_client)
    }

    /// Takes in a connection. The limit of its place counts before that of all,
    /// so a place that has many makes room by its own. One of a client never
    /// goes for another.
    pub fn admit(&mut self, from: Address, now: u64) -> Admission {
        let place = from.place();
        let beside = |one: &Connection| one.from.place() == place;
        let count = self.strangers().filter(|(_, one)| beside(one)).count();
        let gone = if count >= STRANGERS_BESIDE {
            self.oldest(beside)
        } else if self.strangers().count() >= STRANGERS.min(self.most >> 1)
            || self.len() >= self.most
        {
            self.oldest(|_| true)
        } else {
            return self.add(from, now, None);
        };
        match gone {
            Some(gone) => self.add(from, now, Some(gone)),
            None => Admission::Refused,
        }
    }

    /// The one that goes first of those that have no client and nothing under
    /// way.
    fn oldest(&self, may: impl Fn(&Connection) -> bool) -> Option<u32> {
        let mut candidates = Vec::new();
        for (id, one) in self.strangers() {
            if one.busy > 0 || !may(one) {
                continue;
            }
            candidates.try_reserve(1).ok()?;
            candidates.push(Candidate {
                place: one.from.place(),
                since: one.since,
                id,
            });
        }
        pick(&mut candidates)
    }

    fn add(&mut self, from: Address, now: u64, gone: Option<u32>) -> Admission {
        let gone = gone.and_then(|place| {
            let serial = self.table.remove(place)?.serial;
            Some(ConnectionId { place, serial })
        });
        self.serial = self.serial.wrapping_add(1);
        let serial = self.serial;
        let added = self.table.insert(Connection {
            serial,
            from,
            since: now,
            heard: now,
            began: None,
            busy: 0,
            has_client: false,
        });
        match added {
            Ok(place) => Admission::Admitted(ConnectionId { place, serial }, gone),
            // Only without one that went, whose place there would be.
            Err(_) => Admission::Refused,
        }
    }

    /// Takes in one that a server before this one had with a client. There may be
    /// more of them than this one would take in.
    pub fn go_on(&mut self, from: Address, now: u64) -> Outcome<ConnectionId> {
        let Admission::Admitted(id, _) = self.add(from, now, None) else {
            return Err(Status::DELAY);
        };
        if let Some(one) = self.get_mut(id) {
            one.has_client = true;
        }
        Ok(id)
    }

    fn get_mut(&mut self, id: ConnectionId) -> Option<&mut Connection> {
        let one = self.table.get_mut(id.place)?;
        (one.serial == id.serial).then_some(one)
    }

    /// Something came, and with it all of a request or, if it `is_amid` one,
    /// only a part.
    pub fn heard(&mut self, id: ConnectionId, now: u64, is_amid: bool) {
        if let Some(one) = self.get_mut(id) {
            one.heard = now;
            one.began = is_amid.then(|| one.began.unwrap_or(now));
        }
    }

    /// A request is being carried out. Up to its [`end`](Self::end) the
    /// connection does not go.
    pub fn begin(&mut self, id: ConnectionId) {
        if let Some(one) = self.get_mut(id) {
            one.busy = one.busy.saturating_add(1);
        }
    }

    /// The request is over, which was one of a client with a session or not.
    pub fn end(&mut self, id: ConnectionId, now: u64, has_client: bool) {
        if let Some(one) = self.get_mut(id) {
            one.busy = one.busy.saturating_sub(1);
            one.heard = one.heard.max(now);
            one.has_client = has_client;
        }
    }

    /// The other side closed it, or the caller did.
    pub fn remove(&mut self, id: ConnectionId) {
        if self.get_mut(id).is_some() {
            self.table.remove(id.place);
        }
    }

    /// Takes out one that has said nothing for too long.
    pub fn expire(&mut self, now: u64) -> Option<ConnectionId> {
        let (place, one) = self.table.iter().find(|(_, one)| one.ends() <= now)?;
        let id = ConnectionId {
            place,
            serial: one.serial,
        };
        self.table.remove(place);
        Some(id)
    }

    /// When to look again for such.
    pub fn next_time(&self) -> Option<u64> {
        let ends = self.table.iter().map(|(_, one)| one.ends()).min();
        ends.filter(|&end| end != u64::MAX)
    }
}

impl Connection {
    /// When it goes if nothing more comes.
    fn ends(&self) -> u64 {
        match self.began {
            _ if self.busy > 0 => u64::MAX,
            None => self.heard.saturating_add(IDLE),
            Some(began) => {
                let arrived = began.saturating_add(ARRIVAL);
                arrived.min(self.heard.saturating_add(PAUSE))
            }
        }
    }
}
