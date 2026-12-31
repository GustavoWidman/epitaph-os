//! What the server knows of its clients: who they are, their sessions, and the
//! files that they have open.
//!
//! A client has a lease on all of it, which every request renews. After its end
//! the client keeps what it has until somebody else wants it, or the memory
//! that it takes: a client whose network was away finds everything as it was.
//!
//! All of it together takes no more memory than it may. If there is no more,
//! clients whose lease is over go first, then those that have nothing open, of
//! which the place with the most clients loses one. What a client was promised
//! is never taken from it before.

mod clients;
mod grace;
mod locks;
mod onward;
mod opens;
mod revoked;
mod sessions;
mod shared;

use alloc::vec::Vec;
use core::mem::size_of;

use self::{
    clients::Client,
    grace::Grace,
    locks::{Holding, Locker},
    opens::Open,
    revoked::Revoked,
    sessions::Session,
    shared::Shared,
};
pub use self::{
    clients::{About, ClientKey, NewClient, Peer, Who, EXPIRED},
    grace::News,
    locks::{AboutLocker, Asker, Blocked, Held, Holder},
    onward::{
        Arrival, Known, KnownBinding, KnownClient, KnownGrace, KnownLocker, KnownOpen,
        KnownRevoked, KnownSession, KnownSlot,
    },
    opens::{is_special, AboutOpen, CLOSED},
    sessions::{OpenedSession, Shape, Standing, Started, Ticket},
};
use crate::{
    limits::Limits,
    table::{Index, Secret, Table},
    Outcome, Status,
};

/// `F` is what the caller has of a file that is open.
#[derive(Debug)]
pub struct State<F> {
    limits: Limits,
    secret: Secret,
    /// Another one for each start of the server. Neither all zeros nor all
    /// ones, as such states mean something else.
    instance: u32,
    /// Goes into the names of things, so that none is the same as one before.
    serial: u32,
    clients: Table<Client>,
    /// Clients by their names.
    names: Index,
    confirmed: usize,
    sessions: Table<Session>,
    opens: Table<Open<F>>,
    /// Opens by client, owner and file.
    owners: Index,
    shared: Table<Shared>,
    /// Those by handle.
    handles: Index,
    lockers: Table<Locker>,
    /// Those by client, name and file.
    lockers_by_name: Index,
    lockers_by_number: Index,
    /// What they have locked.
    holdings: Table<Holding>,
    revoked: Table<Revoked>,
    revoked_by_serial: Index,
    /// The last one that an owner of locks got.
    number: u64,
    /// The first of the opens that are gone and whose files the caller has not
    /// taken yet.
    gone: Option<u32>,
    /// Who may have something back from before the server started.
    grace: Grace,
    /// Clients that went and are still on the list of those who may next time.
    leaving: Vec<Vec<u8>>,
    /// Bytes that all of this takes.
    used: usize,
}

/// What the caller is to let go of when nobody waits for the state.
#[derive(Clone, Debug)]
pub enum Gone<F> {
    /// All locks on a file of the owner with this number.
    Locks(F, u64),
    Files([Option<F>; 2]),
}

/// Numbers that nobody can guess.
#[derive(Clone, Copy, Debug)]
pub struct Random(pub [u64; 2]);

impl<F: Clone> State<F> {
    pub fn new(limits: Limits, instance: u32, random: Random) -> State<F> {
        State {
            limits,
            secret: Secret(random.0),
            instance: instance.clamp(1, u32::MAX.wrapping_sub(1)),
            serial: 0,
            clients: Table::new(),
            names: Index::new(),
            confirmed: 0,
            sessions: Table::new(),
            opens: Table::new(),
            owners: Index::new(),
            shared: Table::new(),
            handles: Index::new(),
            lockers: Table::new(),
            lockers_by_name: Index::new(),
            lockers_by_number: Index::new(),
            holdings: Table::new(),
            revoked: Table::new(),
            revoked_by_serial: Index::new(),
            number: 0,
            gone: None,
            grace: Grace::Over,
            leaving: Vec::new(),
            used: 0,
        }
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Bytes that it takes, of what [`Limits::memory`] allows.
    pub fn used(&self) -> usize {
        self.used
    }

    fn next_serial(&mut self) -> u32 {
        self.serial = self.serial.wrapping_add(1);
        self.serial
    }

    /// Counts `bytes` for a client, if it and all together may have them. Who
    /// takes nothing may do that also where there is too much already.
    fn take(&mut self, client: u32, bytes: usize) -> Outcome<()> {
        if bytes == 0 {
            return Ok(());
        }
        let used = self.used.saturating_add(bytes);
        let share = self.limits.memory.checked_div(8).unwrap_or(0);
        let one = self.clients.get_mut(client).ok_or(Status::SERVERFAULT)?;
        let own = one.used.saturating_add(bytes);
        if used > self.limits.memory || own > share {
            return Err(Status::DELAY);
        }
        one.used = own;
        self.used = used;
        Ok(())
    }

    /// The same, and has clients go whose lease is over if there is no more.
    fn take_or_clear(&mut self, now: u64, client: u32, bytes: usize) -> Outcome<()> {
        loop {
            match self.take(client, bytes) {
                Ok(()) => return Ok(()),
                // Its own share is all taken, which nobody else can help.
                Err(_) if self.used.saturating_add(bytes) <= self.limits.memory => {
                    return Err(Status::DELAY)
                }
                Err(_) if self.drop_lapsed(now, client) => {}
                Err(status) => return Err(status),
            }
        }
    }

    /// Counts `bytes` that are there already.
    fn charge(&mut self, client: u32, bytes: usize) {
        self.used = self.used.saturating_add(bytes);
        if let Some(one) = self.clients.get_mut(client) {
            one.used = one.used.saturating_add(bytes);
        }
    }

    fn give(&mut self, client: u32, bytes: usize) {
        self.used = self.used.saturating_sub(bytes);
        if let Some(one) = self.clients.get_mut(client) {
            one.used = one.used.saturating_sub(bytes);
        }
    }

    /// Takes something of what is gone, of an open its locks first. To let go of
    /// it may take a while, so the caller does that when nobody waits for this.
    pub fn take_gone(&mut self) -> Option<Gone<F>> {
        let place = self.gone?;
        while let Some(number) = self.take_locker(place) {
            let open = self.opens.get(place)?;
            let file = open.files.iter().flatten().next();
            if let Some((number, file)) = number.zip(file) {
                return Some(Gone::Locks(file.clone(), number));
            }
        }
        let open = self.opens.remove(place)?;
        self.gone = open.next_gone;
        Some(Gone::Files(open.files))
    }
}

/// The bytes that the largest thing with a place takes in its table, without
/// what it leads to.
pub const fn place_bytes<F>() -> usize {
    let all = [
        Table::<Client>::PLACE,
        Table::<Session>::PLACE,
        Table::<Open<F>>::PLACE,
        Table::<Locker>::PLACE,
    ];
    let [mut largest, others @ ..] = all;
    let mut others = others.as_slice();
    while let [next, rest @ ..] = others {
        if *next > largest {
            largest = *next;
        }
        others = rest;
    }
    largest
}

/// What a vector of `count` takes.
fn bytes_of<T>(count: usize) -> usize {
    size_of::<T>().saturating_mul(count)
}

/// An empty vector with room for `count`.
fn with_room<T>(count: usize) -> Outcome<Vec<T>> {
    let mut out = Vec::new();
    out.try_reserve_exact(count).map_err(|_| Status::DELAY)?;
    Ok(out)
}
