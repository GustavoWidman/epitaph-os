//! Sessions, in which a client sends its requests (RFC 8881, section 2.10). A
//! session has slots, each for one request at a time. The answer to the last
//! request of a slot is kept if the client asks for that, so that one that is
//! sent twice is carried out once.

use alloc::vec::Vec;

use nfs::ops::{session, Channel, SessionId, Turn};

use super::{
    bytes_of,
    clients::{ClientKey, Peer, Who},
    with_room, Random, State,
};
use crate::{
    connections::ConnectionId,
    limits::{self, KEPT},
    request::{Directions, NewSession},
    table::Secret,
    Outcome, Status,
};

/// All that a client may say of a session: that answers persist, that the
/// server calls back over its connection, and that it would like RDMA.
const ASKED: u32 = 7;
/// Calls back that may be under way.
const BACK_SLOTS: u32 = 16;

#[derive(Debug)]
pub(super) struct Session {
    pub(super) id: SessionId,
    pub(super) client: ClientKey,
    pub(super) fore: Channel,
    pub(super) slots: Vec<Slot>,
    /// One answer has room in memory that counts for the session from its
    /// start, so there is always one request that goes on.
    pub(super) spare_is_used: bool,
    pub(super) connections: Vec<Bound>,
    /// The program that calls back are for.
    pub(super) program: u32,
    /// When it was used last.
    pub(super) used: u64,
    /// Bytes that count for it without the answers.
    pub(super) bytes: usize,
}

/// A connection that belongs to a session.
#[derive(Clone, Copy, Debug)]
pub(super) struct Bound {
    pub(super) id: ConnectionId,
    /// The server may call back over it.
    pub(super) calls_back: bool,
}

#[derive(Debug, Default)]
pub(super) struct Slot {
    /// Of the last request.
    pub(super) sequence: u32,
    pub(super) is_busy: bool,
    /// Whether there was any.
    pub(super) was_used: bool,
    /// Tells the last request from others.
    pub(super) request: u64,
    pub(super) kept: Option<Vec<u8>>,
    /// Bytes that count for the kept answer.
    pub(super) bytes: usize,
    /// They are those that count for the session.
    pub(super) has_spare: bool,
}

/// What a client is told of its new session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenedSession {
    pub id: SessionId,
    pub sequence: u32,
    /// See [`session`].
    pub flags: u32,
    pub fore: Channel,
    pub back: Channel,
}

/// What a request is like.
#[derive(Clone, Copy, Debug)]
pub struct Shape<'a> {
    pub operations: u32,
    /// Bytes of the whole call.
    pub len: usize,
    pub who: Who,
    /// The first bytes of what follows, and how many there are.
    pub start: &'a [u8],
    pub rest: usize,
}

impl Shape<'_> {
    /// Tells the request from others.
    ///
    /// A server that goes on in the place of another one compares this with what
    /// that one made. So the bytes that go into it, their order and how many of
    /// a request are its [`start`](Self::start) may not change, or a request that
    /// is sent again is refused after a change of kernel.
    fn hash(&self, secret: &Secret) -> u64 {
        let (is_somebody, user, group) = match self.who {
            Some((user, group)) => (1, user, group),
            None => (0, 0, 0),
        };
        let number = |count: usize| u64::try_from(count).unwrap_or(u64::MAX).to_le_bytes();
        secret.hash_bytes(&[
            &[is_somebody],
            &user.to_le_bytes(),
            &group.to_le_bytes(),
            &number(self.start.len()),
            self.start,
            &number(self.rest),
        ])
    }
}

/// A request that is being carried out in its slot. It has to come back with
/// [`finish`](State::finish).
#[derive(Clone, Copy, Debug)]
pub struct Ticket {
    pub client: ClientKey,
    session: u32,
    id: SessionId,
    slot: u32,
    /// The client may ask for the answer again.
    pub is_kept: bool,
    /// How long the answer may be.
    pub most_reply: u32,
    /// The same if it is kept.
    pub most_kept: u32,
    pub standing: Standing,
}

/// What a client hears with each request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Standing {
    /// How many slots it may use.
    pub slots: u32,
    /// What it lost: see [`lost`](nfs::answer::lost).
    pub lost: u32,
}

/// What becomes of a request.
#[derive(Clone, Debug)]
pub enum Started {
    New(Ticket),
    /// It has been carried out before, with this answer. `None` if the client
    /// did not say that it might want it.
    Again(Option<Vec<u8>>, Standing),
}

impl<F: Clone> State<F> {
    fn find_session(&self, id: &SessionId) -> Outcome<u32> {
        let place = id.first_chunk::<4>().copied().unwrap_or_default();
        let place = u32::from_be_bytes(place);
        match self.sessions.get(place) {
            Some(session) if session.id == *id => Ok(place),
            _ => Err(Status::BADSESSION),
        }
    }

    /// Opens a session for a client that introduced itself (CREATE_SESSION).
    /// `random` makes its name one that nobody guesses.
    pub fn create_session(
        &mut self,
        now: u64,
        peer: &Peer,
        connection: ConnectionId,
        new: &NewSession,
        random: Random,
    ) -> Outcome<OpenedSession> {
        let fore = check_channels(new)?;
        let key = self.client_with(new.client)?;
        let client = self.client(key).ok_or(Status::STALE_CLIENTID)?;
        if new.sequence == client.creation {
            return client.created.unwrap_or(Err(Status::SEQ_MISORDERED));
        }
        if new.sequence != client.creation.wrapping_add(1) {
            return Err(Status::SEQ_MISORDERED);
        }
        let created = match client.is_confirmed || client.peer == *peer {
            true => self.open_session(now, key, connection, new, fore, random),
            false => Err(Status::CLID_INUSE),
        };
        // After a "not now" the same request comes again.
        if created != Err(Status::DELAY) {
            let client = self.client_mut(key).ok_or(Status::STALE_CLIENTID)?;
            client.creation = new.sequence;
            client.created = Some(created);
        }
        created
    }

    fn open_session(
        &mut self,
        now: u64,
        key: ClientKey,
        connection: ConnectionId,
        new: &NewSession,
        mut fore: Channel,
        random: Random,
    ) -> Outcome<OpenedSession> {
        self.confirm(now, key)?;
        let client = self.client_mut(key).ok_or(Status::STALE_CLIENTID)?;
        client.renewed = now;
        if client.sessions.len() >= limits::SESSIONS {
            self.drop_idlest_session(key)?;
        }
        fore.slots = self.take_slots(now, key, &fore)?;
        let made = self.make_session(now, key, connection, new, fore, random);
        if made.is_err() {
            self.give(key.place, session_bytes(&fore));
        }
        made
    }

    /// Counts the memory of a session, with fewer slots if there is not enough
    /// for all. Returns how many.
    fn take_slots(&mut self, now: u64, key: ClientKey, fore: &Channel) -> Outcome<u32> {
        let mut fore = *fore;
        loop {
            match self.take_or_clear(now, key.place, session_bytes(&fore)) {
                Ok(()) => return Ok(fore.slots),
                Err(status) if fore.slots <= 1 => return Err(status),
                Err(_) => fore.slots >>= 1,
            }
        }
    }

    fn make_session(
        &mut self,
        now: u64,
        key: ClientKey,
        connection: ConnectionId,
        new: &NewSession,
        fore: Channel,
        random: Random,
    ) -> Outcome<OpenedSession> {
        let count = usize::try_from(fore.slots).unwrap_or(0);
        let mut slots = with_room(count)?;
        slots.resize_with(count, Slot::default);
        let mut connections = with_room(limits::CONNECTIONS)?;
        let flags = new.flags & session::CALLS_BACK;
        connections.push(Bound {
            id: connection,
            calls_back: flags != 0,
        });
        let place = self.sessions.insert(Session {
            id: SessionId::default(),
            client: key,
            fore,
            slots,
            spare_is_used: false,
            connections,
            program: new.program,
            used: now,
            bytes: session_bytes(&fore),
        })?;
        let id = session_id(place, self.next_serial(), random);
        if let Some(session) = self.sessions.get_mut(place) {
            session.id = id;
        }
        if let Some(client) = self.client_mut(key) {
            client.sessions.push(place);
        }
        let mut back = new.back;
        back.slots = back.slots.min(BACK_SLOTS);
        Ok(OpenedSession {
            id,
            sequence: new.sequence,
            flags,
            fore,
            back,
        })
    }

    /// Has the session go that a client has not used for the longest time.
    fn drop_idlest_session(&mut self, key: ClientKey) -> Outcome<()> {
        let client = self.client(key).ok_or(Status::STALE_CLIENTID)?;
        let places = client.sessions.iter();
        let sessions = places.filter_map(|&place| Some((place, self.sessions.get(place)?)));
        let idle = sessions.filter(|(_, one)| !one.slots.iter().any(|slot| slot.is_busy));
        let idlest = idle.min_by_key(|(_, one)| one.used);
        let place = idlest.map(|(place, _)| place).ok_or(Status::DELAY)?;
        self.drop_session(place);
        Ok(())
    }

    fn drop_session(&mut self, place: u32) {
        let Some(session) = self.sessions.remove(place) else {
            return;
        };
        let kept = session.slots.iter().map(|slot| slot.bytes);
        let bytes = kept.fold(session.bytes, usize::saturating_add);
        self.give(session.client.place, bytes);
        if let Some(client) = self.client_mut(session.client) {
            client.sessions.retain(|&one| one != place);
        }
    }

    pub(super) fn drop_sessions_of(&mut self, key: ClientKey) {
        while let Some(&place) = self.client(key).and_then(|client| client.sessions.last()) {
            self.drop_session(place);
        }
    }

    /// A client ends a session (DESTROY_SESSION), maybe that in which it says
    /// so. Then nothing may follow.
    pub fn destroy_session(
        &mut self,
        id: &SessionId,
        here: Option<&Ticket>,
        is_last: bool,
    ) -> Outcome<()> {
        let is_here = here.is_some_and(|ticket| ticket.id == *id);
        if is_here && !is_last {
            return Err(Status::NOT_ONLY_OP);
        }
        let place = self.find_session(id)?;
        let session = self.sessions.get(place).ok_or(Status::BADSESSION)?;
        let busy = session.slots.iter().filter(|slot| slot.is_busy).count();
        if busy > usize::from(is_here) {
            return Err(Status::DELAY);
        }
        self.drop_session(place);
        Ok(())
    }

    /// Begins a request in its slot (SEQUENCE), and renews the client's lease.
    pub fn start(
        &mut self,
        now: u64,
        connection: ConnectionId,
        turn: &Turn,
        is_kept: bool,
        shape: &Shape<'_>,
    ) -> Outcome<Started> {
        self.look_at_grace(now);
        let request = shape.hash(&self.secret);
        let place = self.find_session(&turn.session)?;
        let session = self.sessions.get_mut(place).ok_or(Status::BADSESSION)?;
        session.check(shape)?;
        let key = session.client;
        let slots = session.fore.slots;
        let lost = self.lost_by(key);
        let standing = Standing { slots, lost };
        let session = self.sessions.get_mut(place).ok_or(Status::BADSESSION)?;
        let slot = session.slot_mut(turn.slot).ok_or(Status::BADSLOT)?;
        if slot.is_again(turn.sequence)? {
            if slot.request != request {
                return Err(Status::SEQ_FALSE_RETRY);
            }
            let kept = slot.kept.as_deref().map(crate::table::copied);
            self.renew(key, now);
            return Ok(Started::Again(kept.transpose()?, standing));
        }
        // The answer to a request of nothing else takes no room worth a word.
        let is_kept = is_kept || shape.operations == 1;
        let most_kept = session.fore.most_kept;
        let most_reply = session.fore.most_reply;
        self.make_room_for_answer(now, place, turn.slot, is_kept)?;
        let session = self.sessions.get_mut(place).ok_or(Status::BADSESSION)?;
        session.used = now;
        session.bind(connection, false);
        let slot = session.slot_mut(turn.slot).ok_or(Status::BADSLOT)?;
        slot.sequence = turn.sequence;
        slot.request = request;
        slot.is_busy = true;
        slot.was_used = true;
        self.renew(key, now);
        if let Some(client) = self.client_mut(key) {
            client.busy = client.busy.saturating_add(1);
        }
        Ok(Started::New(Ticket {
            client: key,
            session: place,
            id: turn.session,
            slot: turn.slot,
            is_kept,
            most_reply,
            most_kept,
            standing,
        }))
    }

    fn renew(&mut self, key: ClientKey, now: u64) {
        if let Some(client) = self.client_mut(key) {
            client.renewed = client.renewed.max(now);
        }
    }

    /// Forgets the answer that a slot keeps, and counts the memory of the next
    /// one if there will be one.
    fn make_room_for_answer(
        &mut self,
        now: u64,
        place: u32,
        slot: u32,
        is_kept: bool,
    ) -> Outcome<()> {
        let session = self.sessions.get_mut(place).ok_or(Status::BADSESSION)?;
        let client = session.client.place;
        let wanted = match is_kept {
            true => usize::try_from(session.fore.most_kept).unwrap_or(usize::MAX),
            false => 0,
        };
        let one = session.slot_mut(slot).ok_or(Status::BADSLOT)?;
        let (held, had_spare) = (one.bytes, one.has_spare);
        let more = wanted.saturating_sub(held);
        let has_more = self.take_or_clear(now, client, more).is_ok();
        let session = self.sessions.get_mut(place).ok_or(Status::BADSESSION)?;
        let uses_spare = !has_more && (had_spare || !session.spare_is_used);
        if !has_more && !uses_spare {
            return Err(Status::DELAY);
        }
        session.spare_is_used = uses_spare || (session.spare_is_used && !had_spare);
        let one = session.slot_mut(slot).ok_or(Status::BADSLOT)?;
        one.kept = None;
        one.has_spare = uses_spare;
        one.bytes = if uses_spare { 0 } else { wanted };
        let too_many = if uses_spare {
            held
        } else {
            held.saturating_sub(wanted)
        };
        self.give(client, too_many);
        Ok(())
    }

    /// Ends a request. `answer` is what the client gets if it asks again.
    pub fn finish(&mut self, now: u64, ticket: &Ticket, answer: Option<Vec<u8>>) {
        self.renew(ticket.client, now);
        if let Some(client) = self.client_mut(ticket.client) {
            client.busy = client.busy.saturating_sub(1);
        }
        let session = self.sessions.get_mut(ticket.session);
        let Some(session) = session.filter(|session| session.id == ticket.id) else {
            return;
        };
        let client = session.client.place;
        let mut unused = 0;
        if let Some(slot) = session.slot_mut(ticket.slot) {
            slot.is_busy = false;
            let len = answer.as_ref().map_or(0, Vec::len);
            unused = slot.bytes.saturating_sub(len);
            slot.bytes = slot.bytes.saturating_sub(unused);
            slot.kept = answer.filter(|_| ticket.is_kept);
        }
        self.give(client, unused);
    }

    /// Has a connection belong to a session (BIND_CONN_TO_SESSION). Returns
    /// whether it is for requests, and whether for calls back.
    pub fn bind(
        &mut self,
        connection: ConnectionId,
        id: &SessionId,
        directions: Directions,
    ) -> Outcome<(bool, bool)> {
        let place = self.find_session(id)?;
        let session = self.sessions.get_mut(place).ok_or(Status::BADSESSION)?;
        session.bind(connection, directions.back);
        Ok((directions.fore, directions.back))
    }

    /// Calls back in the session of a request go to this program from here on.
    pub fn call_back_by(&mut self, ticket: &Ticket, program: u32) {
        let session = self.sessions.get_mut(ticket.session);
        if let Some(session) = session.filter(|session| session.id == ticket.id) {
            session.program = program;
        }
    }

    /// The program and the connections for calls back of a session.
    pub fn callback(
        &self,
        id: &SessionId,
    ) -> Option<(u32, impl Iterator<Item = ConnectionId> + '_)> {
        let session = self.sessions.get(self.find_session(id).ok()?)?;
        let bound = session.connections.iter().filter(|bound| bound.calls_back);
        Some((session.program, bound.map(|bound| bound.id)))
    }

    /// A connection is gone that belonged to a session.
    pub fn disconnected(&mut self, connection: ConnectionId) {
        for (_, session) in self.sessions.iter_mut() {
            session.connections.retain(|bound| bound.id != connection);
        }
    }
}

impl Session {
    fn slot_mut(&mut self, slot: u32) -> Option<&mut Slot> {
        self.slots.get_mut(usize::try_from(slot).ok()?)
    }

    fn check(&self, shape: &Shape<'_>) -> Outcome<()> {
        let most = usize::try_from(self.fore.most_request).unwrap_or(usize::MAX);
        if shape.operations > self.fore.most_operations {
            return Err(Status::TOO_MANY_OPS);
        }
        match shape.len > most {
            true => Err(Status::REQ_TOO_BIG),
            false => Ok(()),
        }
    }

    /// Adds a connection, in the place of the oldest one if there are too many.
    pub(super) fn bind(&mut self, connection: ConnectionId, calls_back: bool) {
        let mut known = self.connections.iter_mut();
        if let Some(bound) = known.find(|bound| bound.id == connection) {
            bound.calls_back |= calls_back;
            return;
        }
        if self.connections.len() >= limits::CONNECTIONS {
            let forward = self.connections.iter().position(|one| !one.calls_back);
            self.connections.remove(forward.unwrap_or(0));
        }
        // There has been room for all of them from the start.
        self.connections.push(Bound {
            id: connection,
            calls_back,
        });
    }
}

impl Slot {
    /// Whether the request with this number is the last one again. An error if
    /// it is neither that nor the next one.
    fn is_again(&self, sequence: u32) -> Outcome<bool> {
        let is_last = sequence == self.sequence;
        match (self.is_busy, is_last) {
            (true, true) => Err(Status::DELAY),
            (false, true) if self.was_used => Ok(true),
            (false, false) if sequence == self.sequence.wrapping_add(1) => Ok(false),
            _ => Err(Status::SEQ_MISORDERED),
        }
    }
}

fn session_id(place: u32, serial: u32, random: Random) -> SessionId {
    let [first, _] = random.0;
    let mut id = SessionId::default();
    let parts = [place.to_be_bytes(), serial.to_be_bytes()];
    let bytes = parts.into_iter().flatten().chain(first.to_be_bytes());
    id.iter_mut().zip(bytes).for_each(|(to, from)| *to = from);
    id
}

/// What a session takes without the answers that it keeps, but with room for
/// one of them.
pub(super) fn session_bytes(fore: &Channel) -> usize {
    let slots = usize::try_from(fore.slots).unwrap_or(usize::MAX);
    let kept = usize::try_from(fore.most_kept).unwrap_or(usize::MAX);
    bytes_of::<Session>(1)
        .saturating_add(bytes_of::<Slot>(slots))
        .saturating_add(bytes_of::<Bound>(limits::CONNECTIONS))
        .saturating_add(kept)
}

/// Checks what a client wants of a session, and returns what it gets.
fn check_channels(new: &NewSession) -> Outcome<Channel> {
    if new.flags & !ASKED != 0 {
        return Err(Status::INVAL);
    }
    let is_small = |channel: &Channel| {
        channel.most_request < limits::LEAST_MESSAGE
            || channel.most_reply < limits::LEAST_MESSAGE
            || channel.most_operations == 0
            || channel.slots == 0
    };
    let calls_back = new.flags & session::CALLS_BACK != 0;
    if is_small(&new.fore) || (calls_back && is_small(&new.back)) {
        return Err(Status::TOOSMALL);
    }
    Ok(Channel {
        most_kept: new.fore.most_kept.clamp(limits::LEAST_MESSAGE, KEPT),
        most_operations: new.fore.most_operations.min(limits::OPERATIONS),
        slots: new.fore.slots.min(limits::SLOTS),
        ..new.fore
    })
}
