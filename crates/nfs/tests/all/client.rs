use crate::common;

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use buffer::Bytes;
use common::Noise;
use nfs::{
    answer::Answers,
    attr::{Attribute, Bitmap},
    client::{
        lock_name, owner_name, Ask, Begun, Client, Do, Errand, Introduction, Opening, Received,
        Standing,
    },
    handle::{Handle, StateId},
    locks::{self, KnownLocks, LockId, LockRoom, Locking, Span, Word},
    opens::{OpenId, Room},
    ops::{
        share, Channel, Claim, ClientOwner, Compound, Open, Operation, Range, Request, SessionId,
        Stable, Taking,
    },
    options::Options,
    record::Records,
    rpc::{self, Credential, Message},
    status::Status,
    xdr::{Reader, Writer},
};

const SECOND: u64 = 1_000_000_000;
/// After how long TCP gives up a connection on which nothing is acknowledged,
/// data or a probe, if a test says nothing else.
const PATIENCE: u64 = 92 * SECOND;
const LEASE: u64 = 90;
/// How many cases the random test has.
const CASES: u64 = 200_000;

const CHANNEL: Channel = Channel {
    most_request: 1 << 20,
    most_reply: 1 << 20,
    most_kept: 4096,
    most_operations: 16,
    slots: 8,
};

/// What is locked of a file, whose bytes from the last one of these on are
/// locked together: 0 for nothing, 1 to read, 2 to write.
type Locked = [u8; 8];

/// A lock of these bytes, with the last of them for all that follow.
fn range(start: usize, end: usize) -> Range {
    let start = start as u64;
    let len = match end {
        8 => Range::TO_END,
        end => end as u64 - start,
    };
    Range { start, len }
}

/// The bytes of a range.
fn places(range: Range) -> std::ops::Range<usize> {
    let end = range.start.saturating_add(range.len);
    range.start.min(8) as usize..end.min(8) as usize
}

/// Whether locks of two owners exclude each other.
fn exclude(one: &Locked, other: &Locked) -> bool {
    let mut both = one.iter().zip(other);
    both.any(|(&one, &other)| one > 0 && other > 0 && one + other > 2)
}

/// What a server knows of the locks of an owner on a file.
#[derive(Clone, Copy, Debug)]
struct ServerLocks {
    state: StateId,
    /// The open that they belong to.
    open: [u8; 12],
    locked: Locked,
}

/// What a server knows of an open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Held {
    state: StateId,
    /// Each access that it was opened for since it was last reduced, as a bit.
    modes: u32,
}

impl Held {
    fn access(&self) -> u32 {
        (1..4).fold(0, |all, access| match self.modes & 1 << access {
            0 => all,
            _ => all | access,
        })
    }

    fn check(&self, state: &StateId) -> Status {
        check(&self.state, state)
    }
}

/// Whether `state`, which is of the same open as `own`, is the one that it has
/// now. Zero stands for that.
fn check(own: &StateId, state: &StateId) -> Status {
    if state.sequence == 0 || own == state {
        Status::OK
    } else if state.is_after(own) {
        Status::BAD_STATEID
    } else {
        Status::OLD_STATEID
    }
}

/// The last request in a slot, and what came of it.
#[derive(Clone, Debug, Default)]
struct Slot {
    number: u32,
    /// All that came after SEQUENCE.
    request: Vec<u8>,
    is_kept: bool,
    /// How many operations were done, the one that failed included.
    done: u32,
    has_failed: bool,
    reply: Option<Vec<u8>>,
}

impl Slot {
    /// Whether a request with the number of the last one passes for the same.
    fn matches(&self, count: u32, is_kept: bool) -> bool {
        let is_whole = self.done == count || self.has_failed;
        self.is_kept == is_kept && self.done <= count && is_whole
    }
}

#[derive(Debug, Default)]
struct Session {
    /// The number of the last request in each slot, and the reply to it.
    slots: Vec<Slot>,
}

/// Files are their names here: the handle of `a` in the root is `a`.
#[derive(Debug)]
struct Server {
    /// Another one after each restart.
    boot: u64,
    next: u64,
    slots: u32,
    /// The one client and its next session, once it has one.
    client: Option<(u64, u32, bool)>,
    sessions: BTreeMap<SessionId, Session>,
    /// The last one, for a client that did not hear of it.
    created: SessionId,
    /// To which session the connection belongs.
    bound: BTreeSet<SessionId>,
    opens: BTreeMap<(Vec<u8>, Vec<u8>), Held>,
    locks: BTreeMap<(Vec<u8>, Vec<u8>), ServerLocks>,
    /// What another client has locked of each file.
    elsewhere: BTreeMap<Vec<u8>, Locked>,
    /// Opens that were taken away, until the client has heard of it.
    revoked: BTreeSet<[u8; 12]>,
    calls_back: bool,
    /// Says that it cannot call back, in every session.
    is_broken: bool,
    /// Opens may be had back, and no others made.
    in_grace: bool,
    refuses_reclaims: bool,
    /// The same for locks alone.
    refuses_locks: bool,
    reduces_nothing: bool,
    /// Why it does not open a file again that the client names by its handle.
    refuses_handles: Option<Status>,
    has_reclaimed: bool,
    /// Every request of this connection, by session, slot and number.
    seen: BTreeSet<(SessionId, u32, u32)>,
    /// How many writes were carried out, and with what offset.
    writes: Vec<u64>,
    /// The names that were taken away.
    removed: Vec<Vec<u8>>,
    /// How many opens were asked for.
    openings: usize,
    renewals: usize,
    /// How many states were asked after.
    tests: usize,
    /// What is said with every SEQUENCE while opens are gone.
    flags: u32,
    /// Fails the next SEQUENCE with this.
    refuses: Option<Status>,
    /// Is not ready for the next few operations.
    postpones: usize,
    /// How many states were asked after or freed by a sequence that they had
    /// before, which tells the client nothing.
    outdated: u32,
}

impl Server {
    fn new(slots: u32) -> Server {
        Server {
            boot: 1,
            next: 1,
            slots,
            client: None,
            sessions: BTreeMap::new(),
            created: SessionId::default(),
            bound: BTreeSet::new(),
            opens: BTreeMap::new(),
            locks: BTreeMap::new(),
            elsewhere: BTreeMap::new(),
            revoked: BTreeSet::new(),
            calls_back: true,
            is_broken: false,
            in_grace: false,
            refuses_reclaims: false,
            refuses_locks: false,
            reduces_nothing: false,
            refuses_handles: None,
            has_reclaimed: false,
            seen: BTreeSet::new(),
            writes: Vec::new(),
            removed: Vec::new(),
            openings: 0,
            renewals: 0,
            tests: 0,
            flags: nfs::answer::lost::SOME,
            refuses: None,
            postpones: 0,
            outdated: 0,
        }
    }

    fn restart(&mut self) {
        self.boot += 1;
        self.client = None;
        self.sessions.clear();
        self.opens.clear();
        self.locks.clear();
        self.revoked.clear();
        self.in_grace = true;
        self.has_reclaimed = false;
        self.disconnect();
    }

    /// The lease ended while nothing was heard of the client, and all that it
    /// had is gone.
    fn forget(&mut self) {
        self.client = None;
        self.sessions.clear();
        self.opens.clear();
        self.locks.clear();
        self.revoked.clear();
        self.has_reclaimed = false;
        self.disconnect();
    }

    /// Takes the first open away, for no fault of the client's.
    fn revoke(&mut self) {
        if let Some((_, held)) = self.opens.pop_first() {
            self.revoked.insert(held.state.other);
            let gone = |_: &_, locks: &mut ServerLocks| locks.open == held.state.other;
            let gone = self.locks.extract_if(.., gone);
            self.revoked
                .extend(gone.map(|(_, locks)| locks.state.other));
        }
    }

    /// The same for locks alone.
    fn revoke_locks(&mut self) {
        if let Some((_, locks)) = self.locks.pop_first() {
            self.revoked.insert(locks.state.other);
        }
    }

    /// Whether anybody but `owner` has one in the way of `wanted`.
    fn is_locked(&self, file: &[u8], owner: &[u8], wanted: &Locked) -> bool {
        let mut own = self.locks.iter();
        let elsewhere = self.elsewhere.get(file);
        elsewhere.is_some_and(|other| exclude(other, wanted))
            || own.any(|((name, of), locks)| {
                of == file && name != owner && exclude(&locks.locked, wanted)
            })
    }

    /// Another client takes a lock, if it is free. Returns whether it has it.
    fn lock_elsewhere(&mut self, file: u8, wanted: Locked) -> bool {
        let is_free = !self.in_grace && !self.is_locked(&[file], &[], &wanted);
        if is_free {
            self.elsewhere.insert(vec![file], wanted);
        }
        is_free
    }

    /// What an owner has locked of a file, for one whose locks are known.
    fn locked(&self, name: u64, file: u8) -> Option<Locked> {
        let locks = self.locks.get(&(lock_name(name).to_vec(), vec![file]));
        locks.map(|locks| locks.locked)
    }

    /// Whether there is an open or a lock that `state` names.
    fn check(&self, state: &StateId) -> Status {
        let opens = self.opens.values().map(|held| held.state);
        let locks = self.locks.values().map(|locks| locks.state);
        let known = opens.chain(locks).find(|own| own.other == state.other);
        known.map_or(self.unknown(state), |own| check(&own, state))
    }

    fn disconnect(&mut self) {
        self.bound.clear();
        self.seen.clear();
    }

    fn has_removed(&self, name: u32) -> bool {
        self.removed
            .iter()
            .any(|removed| *removed == name.to_be_bytes())
    }

    /// Why it does not have an open.
    fn unknown(&self, state: &StateId) -> Status {
        match self.revoked.contains(&state.other) {
            true => Status::ADMIN_REVOKED,
            false => Status::BAD_STATEID,
        }
    }

    fn number(&mut self) -> u64 {
        self.next += 1;
        self.boot << 32 | self.next
    }

    /// Carries out a request and returns the reply, both without the length of
    /// their record.
    fn call(&mut self, message: &[u8]) -> Vec<u8> {
        let pieces = [Bytes::copy_from(message)];
        let Ok(Message::Call(call)) = Message::read(Reader::new(&pieces)) else {
            panic!("no call");
        };
        assert_eq!(call.target.program, 100_003);
        let mut reader = call.arguments;
        assert!(reader.opaque(0).unwrap().is_empty());
        assert_eq!(reader.u32(), Ok(2));
        let count = reader.u32().unwrap();
        let mut writer = Writer::new();
        let first = if count == 0 {
            0
        } else {
            reader.clone().u32().unwrap()
        };
        if first == Operation::SEQUENCE.0 {
            self.sequence(&mut reader, count, &mut writer);
        } else {
            let mut results = Results::default();
            self.operations(&mut reader, count, &mut results);
            results.finish(&mut writer);
        }
        let mut reply = Writer::new();
        rpc::reply(&mut reply, call.xid, None);
        reply.raw(&writer.finish().unwrap().bytes);
        reply.finish().unwrap().bytes
    }

    fn sequence(&mut self, reader: &mut Reader, count: u32, writer: &mut Writer) {
        reader.u32().unwrap();
        let id: SessionId = reader.fixed().unwrap();
        let sequence = reader.u32().unwrap();
        let slot = reader.u32().unwrap();
        let highest = reader.u32().unwrap();
        let is_kept = reader.bool().unwrap();
        assert!(highest >= slot);
        assert!(count <= CHANNEL.most_operations);
        let request = reader.clone().raw(reader.left()).unwrap();
        let request = request.to_vec().unwrap();
        let mut results = Results::default();
        let last = self
            .sessions
            .get(&id)
            .map(|session| session.slots.get(slot as usize));
        let status = match last {
            _ if self.refuses.is_some() => {
                let status = self.refuses.take().unwrap();
                if status == Status::BADSESSION {
                    self.sessions.remove(&id);
                }
                status
            }
            None => Status::BADSESSION,
            Some(None) => Status::BADSLOT,
            Some(_) if !self.bound.contains(&id) => Status::CONN_NOT_BOUND_TO_SESSION,
            Some(Some(last)) => {
                let is_new = self.seen.insert((id, slot, sequence));
                assert!(is_new, "slot {slot} has {sequence} twice on one connection");
                if last.number.wrapping_add(1) == sequence {
                    Status::OK
                } else if last.number != sequence {
                    Status::SEQ_MISORDERED
                } else if !last.matches(count, is_kept) {
                    // Only one that asks for the fate of another differs.
                    assert_eq!(count, 1);
                    Status::SEQ_FALSE_RETRY
                } else {
                    assert_eq!(last.request, request);
                    if let Some(reply) = &last.reply {
                        return writer.raw(reply);
                    }
                    Status::OK
                }
            }
        };
        results.begin(Operation::SEQUENCE.0, status);
        if status != Status::OK {
            return results.finish(writer);
        }
        let limit = self.slots - 1;
        results.writer.fixed(&id);
        let mut flags = 0;
        if !self.revoked.is_empty() {
            flags |= self.flags;
        }
        if !self.calls_back {
            flags |= nfs::answer::lost::NO_CALLS_BACK_IN_SESSION;
        }
        if self.is_broken {
            flags |= nfs::answer::lost::CALLS_BACK_FAIL;
        }
        for number in [sequence, slot, limit, limit, flags] {
            results.writer.u32(number);
        }
        let is_retry = self.sessions[&id].slots[slot as usize].number == sequence;
        if count == 1 {
            self.renewals += 1;
        } else if is_retry {
            results.begin(reader.u32().unwrap(), Status::RETRY_UNCACHED_REP);
            return results.finish(writer);
        } else {
            self.operations(reader, count - 1, &mut results);
        }
        let (done, has_failed) = (results.count, results.status != Some(Status::OK));
        let mut reply = Writer::new();
        results.finish(&mut reply);
        let reply = reply.finish().unwrap().bytes;
        writer.raw(&reply);
        let keeps = is_kept || count == 1;
        // The session may have gone with the request.
        if let Some(session) = self.sessions.get_mut(&id) {
            session.slots[slot as usize] = Slot {
                number: sequence,
                request,
                is_kept,
                done,
                has_failed,
                reply: keeps.then_some(reply),
            };
        }
    }

    fn operations(&mut self, reader: &mut Reader, count: u32, results: &mut Results) {
        let mut current = Vec::new();
        for _ in 0..count {
            let number = reader.u32().unwrap();
            if !self.operation(Operation(number), reader, results, &mut current) {
                break;
            }
        }
    }

    /// Returns whether it went well.
    fn operation(
        &mut self,
        operation: Operation,
        reader: &mut Reader,
        results: &mut Results,
        current: &mut Vec<u8>,
    ) -> bool {
        let mut end = |status: Status| {
            results.begin(operation.0, status);
            status == Status::OK
        };
        let state = |reader: &mut Reader| StateId {
            sequence: reader.u32().unwrap(),
            other: reader.fixed().unwrap(),
        };
        if self.postpones > 0 && !matches!(operation, Operation::PUTFH | Operation::PUTROOTFH) {
            self.postpones -= 1;
            return end(Status::DELAY);
        }
        match operation {
            Operation::EXCHANGE_ID => {
                reader.fixed::<8>().unwrap();
                reader.opaque(1024).unwrap();
                for _ in 0..3 {
                    reader.u32().unwrap();
                }
                // One that has no session yet is another one each time.
                let new = (self.number(), 1, false);
                let known = self.client.filter(|(_, _, is_confirmed)| *is_confirmed);
                let client = *self.client.insert(known.unwrap_or(new));
                end(Status::OK);
                results.writer.u64(client.0);
                results.writer.u32(client.1);
                results.writer.u32(if client.2 { 0x8000_0000 } else { 0 });
                results.writer.u32(0);
                results.writer.u64(0);
                results.writer.opaque(b"server");
                results.writer.opaque(b"scope");
                results.writer.u32(0);
            }
            Operation::CREATE_SESSION => {
                let client = reader.u64().unwrap();
                let sequence = reader.u32().unwrap();
                let flags = reader.u32().unwrap();
                reader.raw(2 * 28 + 12).unwrap();
                let mut id = SessionId::default();
                id[..8].copy_from_slice(&self.number().to_be_bytes());
                match &mut self.client {
                    Some((known, next, is_confirmed)) if *known == client => {
                        if *is_confirmed && *next == sequence + 1 {
                            id = self.created;
                        } else if *next != sequence {
                            return end(Status::SEQ_MISORDERED);
                        }
                        *next = sequence + 1;
                        *is_confirmed = true;
                    }
                    _ => return end(Status::STALE_CLIENTID),
                }
                let slots = vec![Slot::default(); self.slots as usize];
                self.sessions.entry(id).or_insert(Session { slots });
                self.created = id;
                self.bound.insert(id);
                end(Status::OK);
                results.writer.fixed(&id);
                results.writer.u32(sequence);
                results.writer.u32(if self.calls_back { flags } else { 0 });
                for slots in [self.slots, self.calls_back.into()] {
                    for number in [0, 1 << 20, 1 << 20, 4096, 16, slots, 0] {
                        results.writer.u32(number);
                    }
                }
            }
            Operation::BIND_CONN_TO_SESSION => {
                let id: SessionId = reader.fixed().unwrap();
                reader.raw(8).unwrap();
                if !self.sessions.contains_key(&id) {
                    return end(Status::BADSESSION);
                }
                self.bound.insert(id);
                end(Status::OK);
                results.writer.fixed(&id);
                results.writer.u32(3);
                results.writer.bool(false);
            }
            Operation::DESTROY_SESSION => {
                let id: SessionId = reader.fixed().unwrap();
                return match self.sessions.remove(&id) {
                    Some(_) => end(Status::OK),
                    None => end(Status::BADSESSION),
                };
            }
            Operation::DESTROY_CLIENTID => {
                let client = reader.u64().unwrap();
                assert_eq!(self.client.map(|known| known.0), Some(client));
                if !self.sessions.is_empty() || !self.opens.is_empty() {
                    return end(Status::CLIENTID_BUSY);
                }
                self.client = None;
                return end(Status::OK);
            }
            Operation::RECLAIM_COMPLETE => {
                assert!(!reader.bool().unwrap());
                if self.has_reclaimed && !self.refuses_reclaims {
                    return end(Status::COMPLETE_ALREADY);
                }
                self.has_reclaimed = true;
                self.in_grace &= self.refuses_reclaims;
                return end(Status::OK);
            }
            Operation::PUTROOTFH => {
                current.clear();
                return end(Status::OK);
            }
            Operation::PUTFH => {
                *current = reader.opaque(128).unwrap().to_vec().unwrap();
                return end(Status::OK);
            }
            Operation::GETFH => {
                end(Status::OK);
                results.writer.opaque(current);
            }
            Operation::GETATTR => {
                // Nobody asks for anything but the lease.
                assert_eq!((reader.u32(), reader.u32()), (Ok(1), Ok(1 << 10)));
                end(Status::OK);
                for number in [1, 1 << 10, 4, LEASE as u32] {
                    results.writer.u32(number);
                }
            }
            Operation::WRITE => {
                let state = state(reader);
                let offset = reader.u64().unwrap();
                reader.u32().unwrap();
                let len = reader.u32().unwrap();
                assert_eq!(len, 0);
                let mut opens = self.opens.values();
                let held = opens.find(|held| held.state.other == state.other);
                let status = held.map_or(self.unknown(&state), |held| held.check(&state));
                if status != Status::OK {
                    return end(status);
                }
                self.writes.push(offset);
                end(Status::OK);
                results.writer.u32(0);
                results.writer.u32(2);
                results.writer.u64(self.boot);
            }
            Operation::REMOVE => {
                let name = reader.opaque(255).unwrap().to_vec().unwrap();
                self.removed.push(name);
                end(Status::OK);
                results.writer.raw(&[0; 4 + 8 + 8]);
            }
            Operation::OPEN => {
                self.openings += 1;
                reader.u32().unwrap();
                let access = reader.u32().unwrap() & share::BOTH;
                reader.raw(12).unwrap();
                let owner = reader.opaque(1024).unwrap().to_vec().unwrap();
                assert_eq!(reader.u32(), Ok(0));
                let claim = reader.u32().unwrap();
                match claim {
                    0 => *current = reader.opaque(255).unwrap().to_vec().unwrap(),
                    1 => assert_eq!(reader.u32(), Ok(0)),
                    _ => assert_eq!(claim, 4),
                }
                match (claim == 1, self.in_grace) {
                    (true, true) if self.refuses_reclaims => return end(Status::RECLAIM_BAD),
                    (true, false) => return end(Status::NO_GRACE),
                    (false, true) => return end(Status::GRACE),
                    _ => {}
                }
                assert!(claim == 1 || self.has_reclaimed);
                if let Some(status) = self.refuses_handles.filter(|_| claim == 4) {
                    return end(status);
                }
                let mut other = [0; 12];
                other[..8].copy_from_slice(&self.number().to_be_bytes());
                let new = Held {
                    state: StateId { sequence: 0, other },
                    modes: 0,
                };
                let held = self.opens.entry((owner, current.clone())).or_insert(new);
                held.state.sequence += 1;
                held.modes |= 1 << access;
                let held = *held;
                end(Status::OK);
                results.state(held.state);
                results.writer.raw(&[0; 4 + 16 + 4 + 4 + 4]);
            }
            Operation::LOCK => {
                let kind = reader.u32().unwrap();
                let is_reclaim = reader.bool().unwrap();
                let (start, len) = (reader.u64().unwrap(), reader.u64().unwrap());
                let of = places(Range { start, len });
                let (open, owner) = match reader.bool().unwrap() {
                    true => {
                        reader.u32().unwrap();
                        let open = state(reader);
                        reader.raw(12).unwrap();
                        (open, reader.opaque(1024).unwrap().to_vec().unwrap())
                    }
                    false => {
                        let own = state(reader);
                        reader.u32().unwrap();
                        let mut locks = self.locks.iter();
                        let known = locks.find(|(_, locks)| locks.state.other == own.other);
                        let Some(((owner, _), locks)) = known else {
                            return end(self.unknown(&own));
                        };
                        let other = locks.open;
                        (StateId { sequence: 0, other }, owner.clone())
                    }
                };
                let status = self.check(&open);
                match (is_reclaim, self.in_grace) {
                    _ if status != Status::OK => return end(status),
                    (true, true) if self.refuses_locks => return end(Status::RECLAIM_CONFLICT),
                    (true, false) => return end(Status::NO_GRACE),
                    (false, true) => return end(Status::GRACE),
                    _ => {}
                }
                assert_eq!(is_reclaim, !self.has_reclaimed);
                let mut wanted = Locked::default();
                wanted[of.clone()].fill(2 - kind as u8 % 2);
                if self.is_locked(current, &owner, &wanted) {
                    end(Status::DENIED);
                    results.writer.raw(&[0; 8 + 8]);
                    results.writer.u32(2);
                    results.writer.raw(&[0; 8 + 4]);
                    return false;
                }
                let mut other = [0; 12];
                other[..8].copy_from_slice(&self.number().to_be_bytes());
                let new = ServerLocks {
                    state: StateId { sequence: 0, other },
                    open: open.other,
                    locked: Locked::default(),
                };
                let locks = self.locks.entry((owner, current.clone())).or_insert(new);
                locks.state.sequence += 1;
                locks.locked[of.clone()].copy_from_slice(&wanted[of]);
                let state = locks.state;
                end(Status::OK);
                results.state(state);
            }
            Operation::LOCKU => {
                reader.raw(8).unwrap();
                let own = state(reader);
                let (start, len) = (reader.u64().unwrap(), reader.u64().unwrap());
                let mut locks = self.locks.values_mut();
                let Some(locks) = locks.find(|locks| locks.state.other == own.other) else {
                    return end(self.unknown(&own));
                };
                locks.locked[places(Range { start, len })].fill(0);
                locks.state.sequence += 1;
                let state = locks.state;
                end(Status::OK);
                results.state(state);
            }
            Operation::OPEN_DOWNGRADE => {
                let state = state(reader);
                reader.u32().unwrap();
                let access = reader.u32().unwrap();
                reader.u32().unwrap();
                let held = self
                    .opens
                    .values_mut()
                    .find(|held| held.state.other == state.other);
                let Some(held) = held else {
                    return end(self.unknown(&state));
                };
                let status = held.check(&state);
                if status != Status::OK {
                    return end(status);
                }
                assert_eq!(held.access() & access, access);
                if held.modes & 1 << access == 0 || self.reduces_nothing {
                    return end(Status::INVAL);
                }
                // What was opened for no more than that stays.
                held.modes &= (1..=access).fold(0, |all, mode| match mode & !access {
                    0 => all | 1 << mode,
                    _ => all,
                });
                held.state.sequence += 1;
                let state = held.state;
                end(Status::OK);
                results.state(state);
            }
            Operation::CLOSE => {
                reader.u32().unwrap();
                let state = state(reader);
                let mut opens = self.opens.iter();
                let Some((key, held)) = opens.find(|(_, held)| held.state.other == state.other)
                else {
                    return end(self.unknown(&state));
                };
                assert_eq!(key.1, *current);
                let status = held.check(&state);
                if status != Status::OK {
                    return end(status);
                }
                let key = key.clone();
                self.opens.remove(&key);
                let gone = |_: &_, locks: &mut ServerLocks| locks.open == state.other;
                for (whose, locks) in self.locks.extract_if(.., gone) {
                    assert_eq!(locks.locked, Locked::default(), "closed for {whose:?}");
                }
                end(Status::OK);
                results.state(state);
            }
            Operation::TEST_STATEID => {
                assert_eq!(reader.u32(), Ok(1));
                self.tests += 1;
                let state = state(reader);
                let status = self.check(&state);
                self.outdated += u32::from(status == Status::OLD_STATEID);
                end(Status::OK);
                results.writer.u32(1);
                results.writer.u32(status.0);
            }
            Operation::FREE_STATEID => {
                let state = state(reader);
                // One of no locks goes.
                let unused = |_: &_, locks: &mut ServerLocks| {
                    locks.state.other == state.other && locks.locked == Locked::default()
                };
                if self.locks.extract_if(.., unused).count() > 0 {
                    return end(Status::OK);
                }
                if !self.revoked.contains(&state.other) {
                    let status = self.check(&state);
                    self.outdated += u32::from(status == Status::OLD_STATEID);
                    return end(match status {
                        Status::OK => Status::LOCKS_HELD,
                        status => status,
                    });
                }
                self.revoked.remove(&state.other);
                return end(Status::OK);
            }
            other => panic!("{other:?}"),
        }
        true
    }
}

/// Puts a reply together.
#[derive(Default)]
struct Results {
    writer: Writer,
    count: u32,
    status: Option<Status>,
}

impl Results {
    fn begin(&mut self, operation: u32, status: Status) {
        self.writer.u32(operation);
        self.writer.u32(status.0);
        self.count += 1;
        self.status = Some(status);
    }

    fn state(&mut self, state: StateId) {
        self.writer.u32(state.sequence);
        self.writer.fixed(&state.other);
    }

    fn finish(self, writer: &mut Writer) {
        writer.u32(self.status.unwrap_or(Status::OK).0);
        writer.opaque(&[]);
        writer.u32(self.count);
        writer.raw(&self.writer.finish().unwrap().bytes);
    }
}

/// What a caller waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wish {
    Open { owner: u64, file: u8, access: u32 },
    Write { open: OpenId, offset: u64 },
    Remove { name: u32 },
    Look,
    Lock { name: u64, span: Span },
}

/// Who locks parts of an open file.
struct Owner {
    id: LockId,
    open: OpenId,
    file: u8,
    /// What it has locked as far as it knows.
    locked: Locked,
    is_lost: bool,
    is_left: bool,
    /// It may not have what it knows of, as another client took it.
    is_robbed: bool,
    /// Something was let go or given up that is not settled.
    is_unsettled: bool,
}

impl Owner {
    /// The server may have a lock that the owner does not want any more. If that
    /// is a shared one, others can have it too from there on.
    fn give_up(&mut self, span: Span) {
        self.is_unsettled = true;
        if !span.is_write {
            let locked = &mut self.locked[places(span.range)];
            locked.iter_mut().for_each(|kind| *kind = (*kind).min(1));
        }
    }
}

/// How a request of a caller ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Opened(OpenId),
    Status(Status),
    /// It has to be asked for once more.
    Again,
    /// The caller's time was over.
    Expired,
}

/// A client with its connection, its callers and the time.
struct Machine {
    client: Client,
    server: Server,
    now: u64,
    is_connected: bool,
    connections: usize,
    /// How often another client went on in the place of the one before.
    replaced: usize,
    /// Nothing gets through any more, and nobody was told.
    is_silent: bool,
    /// There is nothing to connect to.
    is_refused: bool,
    /// It takes connections and requests, and that is all.
    is_deaf: bool,
    /// When TCP gives the connection up.
    dies_at: Option<u64>,
    patience: u64,
    /// How long callers wait, if not for as long as it takes.
    limit: Option<u64>,
    /// How many requests went out, and how often the client was asked what to
    /// do.
    sent: usize,
    polls: usize,
    /// Requests and replies that are on their way.
    requests: VecDeque<Vec<u8>>,
    replies: VecDeque<Vec<u8>>,
    /// What is kept for each slot, and whether somebody waits for it.
    kept: BTreeMap<u32, (Request, Wish, bool)>,
    ends: Vec<(Wish, End)>,
    /// Files that callers wanted to remove when they died, over which
    /// connection, and whether that was done.
    dropped: Vec<(u32, usize, bool)>,
    opens: Vec<OpenId>,
    /// By their names.
    owners: BTreeMap<u64, Owner>,
    last_name: u64,
    /// Who was granted a lock says that it is too late.
    drops_grants: bool,
    /// All states that the client was ever told of.
    told: BTreeSet<[u8; 12]>,
    is_finished: bool,
}

impl Machine {
    fn new(slots: u32) -> Machine {
        Machine {
            client: Client::new(0).unwrap(),
            server: Server::new(slots),
            now: 0,
            is_connected: false,
            connections: 0,
            replaced: 0,
            is_silent: false,
            is_refused: false,
            is_deaf: false,
            dies_at: None,
            patience: PATIENCE,
            limit: None,
            sent: 0,
            polls: 0,
            requests: VecDeque::new(),
            replies: VecDeque::new(),
            kept: BTreeMap::new(),
            ends: Vec::new(),
            dropped: Vec::new(),
            opens: Vec::new(),
            owners: BTreeMap::new(),
            last_name: 0,
            drops_grants: false,
            told: BTreeSet::new(),
            is_finished: false,
        }
    }

    /// One whose client is ready.
    fn ready(slots: u32) -> Machine {
        let mut machine = Machine::new(slots);
        machine.settle();
        assert!(machine.client.is_ready());
        machine
    }

    fn send(&mut self, mut request: Request, xid: u32, turn: Option<nfs::ops::Turn>) {
        request.address(xid, turn);
        let mut records = Records::new();
        let mut bytes = Bytes::from_vec(request.into_message().bytes);
        let record = records.take(&mut bytes, 1 << 20).unwrap().unwrap();
        let whole = nfs::xdr::View::new(record.pieces()).to_vec().unwrap();
        assert!(self.is_connected);
        self.sent += 1;
        if !self.is_silent && !self.is_deaf {
            self.requests.push_back(whole);
        }
    }

    /// Does what the client wants done, without waiting for the server.
    fn poll(&mut self) {
        self.polls += 1;
        while let Some(what) = self.client.poll(self.now) {
            match what {
                Do::Connect => {
                    self.connections += 1;
                    self.is_connected = !self.is_refused;
                    match self.is_refused {
                        true => self.client.disconnected(self.now),
                        false => self.client.connected(self.now),
                    }
                }
                Do::Send(sending, errand) => {
                    let who = Introduction {
                        owner: ClientOwner {
                            verifier: *b"verifier",
                            id: b"client",
                        },
                        minor: 2,
                        channel: CHANNEL,
                    };
                    let is_about_open = matches!(errand, Errand::Open { .. } | Errand::Lock { .. });
                    assert_eq!(errand.owner().is_some(), is_about_open);
                    let request = errand.request(Credential::None, &who).unwrap();
                    self.send(request, sending.xid, sending.turn);
                }
                Do::Resend(sending) => {
                    let request = self.kept[&sending.slot].0.clone();
                    self.send(request, sending.xid, sending.turn);
                }
                Do::Return { slot } => self.end(slot, End::Again),
                Do::Expire { slot } => {
                    let (_, wish, is_wanted) = self.kept.get_mut(&slot).unwrap();
                    assert!(std::mem::take(is_wanted));
                    self.ends.push((*wish, End::Expired));
                    let wish = *wish;
                    self.is_left_alone(&wish);
                }
                Do::Locks { id, name, word } => self.told_of_locks(id, name, word),
                Do::Finished => {
                    self.is_finished = true;
                    return;
                }
            }
        }
        // Else whoever waits until then would not wait at all.
        let next = self.client.next_time();
        assert!(next.is_none_or(|next| next > self.now), "{next:?}");
    }

    /// Nobody waits for a request any more, which goes on.
    fn is_left_alone(&mut self, wish: &Wish) {
        if let Wish::Lock { name, span } = wish {
            self.owners.get_mut(name).unwrap().give_up(*span);
        }
    }

    fn told_of_locks(&mut self, id: LockId, name: u64, word: Word) {
        let owner = self.owners.get_mut(&name).unwrap();
        assert_eq!(owner.id, id);
        match word {
            Word::Find { from } => {
                let locked = &owner.locked;
                let start = (from.min(8) as usize..8).find(|&at| locked[at] > 0);
                let span = start.map(|start| {
                    let is_same = |at: &usize| locked[*at] == locked[start];
                    let end = start + (start..8).take_while(is_same).count();
                    Span {
                        range: range(start, end),
                        is_write: locked[start] == 2,
                    }
                });
                self.client.found_lock(id, span);
            }
            Word::Lost if owner.locked == Locked::default() => self.client.renew_locks(id),
            Word::Lost => {
                (owner.is_lost, owner.locked) = (true, Locked::default());
            }
            Word::Settled => assert!(std::mem::take(&mut owner.is_unsettled)),
            Word::Gone => {
                assert!(owner.is_left);
                self.owners.remove(&name);
            }
            Word::MayBeFree => {}
        }
    }

    /// Another owner for locks on an open file.
    fn add_owner(&mut self, open: OpenId, file: u8) -> u64 {
        // No other has had the name of one that is gone.
        self.last_name += 1;
        let name = self.last_name;
        let id = self.client.add_locks(open, name).unwrap_or_else(|| {
            let room = LockRoom::new(self.client.lock_room_wanted()).unwrap();
            self.client.grow_locks(room);
            self.client.add_locks(open, name).unwrap()
        });
        let owner = Owner {
            id,
            open,
            file,
            locked: Locked::default(),
            is_lost: false,
            is_left: false,
            is_robbed: false,
            is_unsettled: false,
        };
        assert!(self.owners.insert(name, owner).is_none());
        name
    }

    fn leave_owner(&mut self, name: u64) {
        let owner = self.owners.get_mut(&name).unwrap();
        (owner.is_left, owner.locked) = (true, Locked::default());
        self.client.leave_locks(owner.id);
    }

    /// Whether something about the locks of a file is under way.
    fn is_locking(&self, file: u8) -> bool {
        let mut owners = self.owners.iter().filter(|(_, owner)| owner.file == file);
        owners.any(|(name, owner)| {
            let mut wishes = self.kept.values().map(|(_, wish, _)| wish);
            let is_asked =
                wishes.any(|wish| matches!(wish, Wish::Lock { name: other, .. } if other == name));
            owner.is_unsettled || owner.is_left || is_asked
        })
    }

    /// Asks for a lock and waits for the answer.
    fn lock(&mut self, name: u64, start: usize, end: usize, is_write: bool) -> Option<End> {
        let range = range(start, end);
        let span = Span { range, is_write };
        self.ask(Wish::Lock { name, span }).unwrap();
        self.settle();
        self.ends.pop().map(|(_, end)| end)
    }

    fn unlock(&mut self, name: u64, start: usize, end: usize) {
        let owner = self.owners.get_mut(&name).unwrap();
        owner.locked[start..end].fill(0);
        owner.is_robbed &= owner.locked != Locked::default();
        owner.is_unsettled = true;
        self.client.unlock(owner.id, range(start, end));
    }

    /// Takes the ends of requests, and returns the opens that somebody has.
    fn take_ends(&mut self) -> Vec<(OpenId, u32, u8)> {
        let ends = std::mem::take(&mut self.ends).into_iter();
        ends.filter_map(|(wish, end)| match (wish, end) {
            (Wish::Open { access, file, .. }, End::Opened(id)) => Some((id, access, file)),
            _ => None,
        })
        .collect()
    }

    /// The server has locked what the owners know of, and nothing else, and
    /// nobody believes to have what others could take in between.
    fn check_locks(&self) {
        for (name, owner) in &self.owners {
            assert!(
                !owner.is_left && !owner.is_unsettled,
                "{name} is not settled"
            );
            assert!(!owner.is_robbed || owner.is_lost, "{name} was not told");
            let there = self.server.locked(*name, owner.file).unwrap_or_default();
            // One that was asked for and not wanted may have made another one
            // stronger.
            let is_same = |(&there, &own): (&u8, &u8)| there == own || there > own && own > 0;
            let are_same = there.iter().zip(&owner.locked).all(is_same);
            assert!(are_same, "{there:?} for {:?} of {name}", owner.locked);
        }
        assert!(self.server.locks.len() <= self.owners.len());
    }

    /// Something random about locks on one of the files that are `open`.
    fn play_with_locks(&mut self, noise: &mut Noise, open: &[(OpenId, u32, u8)]) {
        let start = noise.below(8);
        let end = start + 1 + noise.below(8 - start);
        let is_write = noise.below(2) == 0;
        let names: Vec<u64> = self.owners.keys().copied().collect();
        let any = names.get(noise.below(names.len().max(1))).copied();
        let idle = any.filter(|name| !self.is_locking(self.owners[name].file));
        match (noise.below(12), any, idle) {
            (0 | 1, ..) if !open.is_empty() && names.len() < 6 => {
                let (id, _, file) = open[noise.below(open.len())];
                self.add_owner(id, file);
            }
            (2..=5, _, Some(name)) => {
                let range = range(start, end);
                let span = Span { range, is_write };
                let _ = self.ask(Wish::Lock { name, span });
            }
            (6 | 7, _, Some(name)) => self.unlock(name, start, end),
            (8, Some(name), _) if !self.owners[&name].is_left => self.leave_owner(name),
            (9, ..) => {
                let mut wanted = Locked::default();
                wanted[start..end].fill(1 + u8::from(is_write));
                self.rob(noise.below(4) as u8, wanted);
            }
            (10, ..) => self.server.elsewhere.clear(),
            (11, ..) if noise.below(4) == 0 => self.server.revoke_locks(),
            (11, ..) => self.drops_grants = noise.below(4) == 0,
            _ => {}
        }
    }

    /// One of its users is done with an open, and all who had locks on it.
    fn close(&mut self, (id, access, _): (OpenId, u32, u8)) {
        let on_it = self.owners.iter().filter(|(_, owner)| owner.open == id);
        let names: Vec<u64> = on_it
            .filter(|(_, owner)| !owner.is_left)
            .map(|(name, _)| *name)
            .collect();
        names.into_iter().for_each(|name| self.leave_owner(name));
        self.client.close(id, access);
    }

    /// The server took a lock for a caller that waits for it.
    fn was_granted(&mut self, name: u64, span: Span) {
        let owner = self.owners.get_mut(&name).unwrap();
        let is_kept = !self.drops_grants && !owner.is_left && !owner.is_lost;
        if is_kept {
            owner.locked[places(span.range)].fill(1 + u8::from(span.is_write));
        } else {
            owner.give_up(span);
        }
        self.client.finish_lock(owner.id, is_kept);
    }

    /// Another client takes a lock if the server lets it. Whoever thought to
    /// have it here cannot have it back.
    fn rob(&mut self, file: u8, wanted: Locked) -> bool {
        let is_free = self.server.lock_elsewhere(file, wanted);
        for owner in self.owners.values_mut().filter(|owner| owner.file == file) {
            owner.is_robbed |= is_free && exclude(&owner.locked, &wanted);
        }
        is_free
    }

    /// Has another client go on in the place of this one, if that can be.
    /// `open` has all that somebody has open.
    fn replace(&mut self, open: &mut [(OpenId, u32, u8)]) -> bool {
        if self.client.standing() != Standing::Settled {
            return false;
        }
        assert!(self.kept.values().all(|(_, _, is_wanted)| !is_wanted));
        self.kept.clear();
        // The next connection comes at once.
        self.check_dropped();
        let old = &self.client;
        let mut next = Client::go_on(self.now, &old.known().unwrap()).unwrap();
        let count =
            std::iter::successors(old.next_open(0), |(id, _)| old.next_open(id.place() + 1));
        next.grow(Room::new(count.clone().count()).unwrap());
        next.grow_locks(LockRoom::new(old.lock_room_wanted()).unwrap());
        let mut ids = BTreeMap::new();
        for (id, known) in count {
            let new = next.go_on_with(&known).unwrap();
            assert!(next.go_on_with(&known).is_none());
            ids.insert(id.place(), new);
        }
        for (id, access, _) in open {
            *id = ids[&id.place()];
            next.join(*id, *access);
        }
        let mut from = 0;
        while let Some((id, known)) = old.next_locks(from) {
            from = id.place() + 1;
            let open = ids[&known.open.place()];
            let new = next.go_on_with_locks(&KnownLocks { open, ..known });
            let owner = self.owners.get_mut(&known.name).unwrap();
            assert_eq!(owner.id, id);
            (owner.id, owner.open) = (new.unwrap(), open);
        }
        let mut places = self.opens.iter().filter_map(|id| ids.get(&id.place()));
        self.opens = places.by_ref().copied().collect();
        assert!(self
            .owners
            .values()
            .all(|owner| self.opens.contains(&owner.open)));
        self.client = next;
        self.lose_connection();
        self.replaced += 1;
        true
    }

    fn lose_connection(&mut self) {
        self.is_connected = false;
        self.is_silent = false;
        self.dies_at = None;
        self.requests.clear();
        self.replies.clear();
        self.server.disconnect();
    }

    fn fall_silent(&mut self) {
        self.is_silent = true;
        self.dies_at.get_or_insert(self.now + self.patience);
        self.requests.clear();
        self.replies.clear();
    }

    /// The connection breaks by itself.
    fn cut(&mut self) {
        if self.is_connected {
            self.lose_connection();
            self.client.disconnected(self.now);
        }
    }

    fn end(&mut self, slot: u32, end: End) {
        let (_, wish, is_wanted) = self.kept.remove(&slot).expect("a request in the slot");
        if is_wanted {
            self.ends.push((wish, end));
        }
    }

    /// The server takes one request.
    fn serve(&mut self) -> bool {
        self.serve_at(0)
    }

    fn serve_at(&mut self, place: usize) -> bool {
        let Some(request) = self.requests.remove(place) else {
            return false;
        };
        let reply = self.server.call(&request);
        self.replies.push_back(reply);
        true
    }

    /// The client takes one reply.
    fn hear(&mut self) -> bool {
        self.hear_at(0)
    }

    fn hear_at(&mut self, place: usize) -> bool {
        let Some(reply) = self.replies.remove(place) else {
            return false;
        };
        let pieces = [Bytes::from_vec(reply)];
        let received = self.client.received(self.now, Reader::new(&pieces));
        match received.expect("an answer that makes sense") {
            Received::Nothing => {}
            Received::Call => panic!("a call"),
            Received::Again { slot } => self.end(slot, End::Again),
            Received::Refused { slot, status } => self.end(slot, End::Status(status)),
            Received::Answer { slot, open } => {
                let Ok(Message::Reply(reply)) = Message::read(Reader::new(&pieces)) else {
                    panic!("no reply");
                };
                let status = Answers::read(reply.outcome.unwrap()).unwrap().status();
                let (_, wish, is_wanted) = self.kept[&slot];
                match wish {
                    Wish::Lock { name, span } if is_wanted && status == Status::OK => {
                        self.was_granted(name, span);
                    }
                    Wish::Lock { name, .. } if status.has_lost_state() => {
                        self.doubt_owner(name);
                    }
                    _ => {}
                }
                self.end(slot, open.map_or(End::Status(status), End::Opened));
                self.opens
                    .extend(open.filter(|open| !self.opens.contains(open)));
            }
        }
        let (client, told) = (&self.client, &mut self.told);
        self.opens.retain(|open| {
            let state = client.state(*open);
            told.extend(state.map(|state| state.other));
            state != Err(Status::BAD_STATEID)
        });
        for owner in self.owners.values() {
            let state = client.lock_state(owner.id).and_then(|(_, _, state)| state);
            told.extend(state.map(|state| state.other));
        }
        true
    }

    fn doubt_owner(&mut self, name: u64) {
        let owner = &self.owners[&name];
        if let Some((open, _, state)) = self.client.lock_state(owner.id) {
            self.client.doubt(owner.open, open);
            if let Some(state) = state {
                self.client.doubt_locks(owner.id, state);
            }
        }
    }

    /// What a caller wanted who died may be done yet, but only over the same
    /// connection.
    fn check_dropped(&mut self) {
        for (name, connection, is_removed) in &mut self.dropped {
            let is_done = self.server.has_removed(*name);
            assert!(is_done == *is_removed || *connection == self.connections);
            *is_removed = is_done;
        }
    }

    /// Goes on until nothing more happens without time.
    fn settle(&mut self) {
        loop {
            self.poll();
            if !self.serve() && !self.hear() {
                break;
            }
        }
    }

    /// Lets time pass up to `until`, with all that happens in between.
    fn pass(&mut self, until: u64) {
        loop {
            self.settle();
            let next = self.client.next_time().into_iter().chain(self.dies_at);
            match next.min() {
                Some(time) if time <= until => {
                    assert!(time > self.now, "it is asked again at the same time");
                    self.now = time;
                }
                _ => break,
            }
            if self.dies_at == Some(self.now) {
                // Whoever looks at the same time still sees it.
                self.poll();
                self.cut();
            }
        }
        self.now = until;
        self.settle();
    }

    /// Goes on until nothing more happens, for less than a tenth of the time
    /// until the lease has to be renewed.
    fn drain(&mut self) {
        const STEP: u64 = SECOND / 1000;
        let end = self.now + LEASE * SECOND / 20;
        while self.now < end {
            // With nothing under way, only time has the client do something.
            let is_quiet = self.requests.is_empty() && self.replies.is_empty();
            let next = match is_quiet {
                true => self.client.next_time().unwrap_or(end).min(end),
                false => 0,
            };
            self.now = next.max(self.now + STEP);
            self.poll();
            let _ = self.serve() || self.hear();
            // Only then does the client say when it wants to go on.
            self.poll();
        }
        assert!(self.requests.is_empty() && self.replies.is_empty());
    }

    /// Opens a file to read it, and leaves the reply where it is.
    fn open_unheard(&mut self, owner: u64, file: u8) {
        let access = share::READ;
        let wish = Wish::Open {
            owner,
            file,
            access,
        };
        self.ask(wish).unwrap();
        assert!(self.serve());
    }

    /// With the reply to anything the server says whether something is lost.
    fn make_it_say(&mut self) {
        let last = Wish::Open {
            owner: 9,
            file: 9,
            access: share::READ,
        };
        self.ask(last).unwrap();
        self.drain();
    }

    /// The server has taken nothing away that the client does not know of, and
    /// has open what the client has.
    fn check_opens(&self) {
        assert!(self.client.is_ready());
        assert!(self.server.revoked.is_disjoint(&self.told));
        for (_, end) in &self.ends {
            if let End::Opened(open) = end {
                let state = self.client.state(*open).unwrap();
                let mut held = self.server.opens.values();
                assert!(held.any(|held| held.state.latest() == state));
            }
        }
    }

    fn ask(&mut self, wish: Wish) -> Result<u32, Begun> {
        let mut compound = Compound::new(Credential::None, 2);
        let (mut opening, mut locking) = (None, None);
        match wish {
            Wish::Open {
                owner,
                file,
                access,
            } => {
                opening = Some(Opening { owner, access });
                compound.put(&Handle::new(b"root").unwrap());
                compound.open(&Open {
                    access,
                    owner: &owner_name(owner),
                    making: None,
                    claim: Claim::Name(&[file]),
                });
                compound.handle();
            }
            Wish::Write { open, offset } => {
                let state = self.client.state(open).map_err(Begun::Failed)?;
                compound.put(&Handle::new(b"file").unwrap());
                compound.write(state, offset, Stable::File, 0);
            }
            Wish::Remove { name } => {
                compound.put(&Handle::new(b"root").unwrap());
                compound.remove(&name.to_be_bytes());
            }
            Wish::Look => {
                compound.put(&Handle::new(b"root").unwrap());
                compound.attributes(Bitmap::of(&[Attribute::LEASE_TIME]));
            }
            Wish::Lock { name, span } => {
                let owner = &self.owners[&name];
                let state = self.client.lock_state(owner.id);
                let (open, _, state) = state.ok_or(Begun::Failed(Status::IO))?;
                locking = Some(Locking {
                    id: owner.id,
                    range: span.range,
                });
                compound.put(&Handle::new(&[owner.file]).unwrap());
                let name = lock_name(name);
                compound.lock(span, Taking::Now, locks::locker(open, &name, state));
            }
        }
        let request = compound.finish().unwrap();
        let ask = Ask {
            changes_state: request.changes_state(),
            only_reads: request.only_reads(),
            limit: self.limit,
            opening,
            locking,
        };
        let begun = match self.client.begin(self.now, &ask) {
            Begun::NeedsRoom => {
                let room = Room::new(self.client.room_wanted()).unwrap();
                self.client.grow(room);
                self.client.begin(self.now, &ask)
            }
            begun => begun,
        };
        let Begun::Go(sending) = begun else {
            return Err(begun);
        };
        let old = self
            .kept
            .insert(sending.slot, (request.clone(), wish, true));
        assert!(old.is_none(), "slot {} has two requests", sending.slot);
        self.send(request, sending.xid, sending.turn);
        Ok(sending.slot)
    }

    fn give_up(&mut self, slot: u32) {
        if let Some((_, wish, is_wanted)) = self.kept.get_mut(&slot) {
            if std::mem::take(is_wanted) {
                self.client.give_up(slot);
                let wish = *wish;
                self.is_left_alone(&wish);
            }
        }
    }

    fn open(&mut self, owner: u64, file: u8, access: u32) -> OpenId {
        let wish = Wish::Open {
            owner,
            file,
            access,
        };
        self.ask(wish).unwrap();
        self.settle();
        match self.ends.pop() {
            Some((_, End::Opened(open))) => open,
            end => panic!("{end:?}"),
        }
    }

    /// All who got a file open are done with it.
    fn close_all(&mut self, access: u32) {
        for (_, end) in std::mem::take(&mut self.ends) {
            let End::Opened(open) = end else {
                panic!("{end:?}");
            };
            self.client.close(open, access);
        }
    }

    fn held(&self, owner: u64, file: u8) -> Option<u32> {
        let key = (owner_name(owner).to_vec(), vec![file]);
        self.server.opens.get(&key).map(|held| held.access())
    }
}

#[test]
fn a_client_gets_ready_and_leaves_nothing_behind() {
    let mut machine = Machine::ready(4);
    assert!(machine.server.has_reclaimed);
    let open = machine.open(1, b'a', share::READ);
    machine.client.leave();
    machine.settle();
    assert!(!machine.is_finished);
    machine.client.close(open, share::READ);
    machine.settle();
    assert!(machine.is_finished);
    assert!(machine.server.client.is_none() && machine.server.sessions.is_empty());
}

#[test]
fn an_open_is_shared_and_shrinks() {
    let mut machine = Machine::ready(4);
    let one = machine.open(1, b'a', share::READ);
    let other = machine.open(1, b'a', share::WRITE);
    assert_eq!(one, other);
    machine.open(2, b'a', share::READ);
    assert_eq!(machine.held(1, b'a'), Some(share::BOTH));
    machine.client.close(one, share::WRITE);
    machine.settle();
    assert_eq!(machine.held(1, b'a'), Some(share::READ));
    machine.client.close(one, share::READ);
    machine.settle();
    assert_eq!(machine.held(1, b'a'), None);
    assert_eq!(machine.held(2, b'a'), Some(share::READ));
    assert!(machine.client.state(one).is_err());
}

/// The server gives both back as one open. It reduces an open only to what
/// that was once opened for by itself, so the client opens it for that first.
#[test]
fn an_open_that_was_had_back_shrinks() {
    let ways = [(false, None), (true, None), (false, Some(Status::ACCESS))];
    for (reduces_nothing, refuses_handles) in ways {
        let mut machine = Machine::ready(4);
        let open = machine.open(1, b'a', share::READ);
        assert_eq!(machine.open(1, b'a', share::WRITE), open);
        machine.server.restart();
        machine.cut();
        machine.pass(SECOND);
        machine.server.reduces_nothing = reduces_nothing;
        machine.server.refuses_handles = refuses_handles;
        let openings = machine.server.openings;
        machine.client.close(open, share::WRITE);
        machine.settle();
        let left = match (reduces_nothing, refuses_handles) {
            (false, None) => share::READ,
            _ => share::BOTH,
        };
        assert_eq!(machine.held(1, b'a'), Some(left));
        assert_eq!(machine.server.openings, openings + 1);
        assert!(machine.client.state(open).is_ok());
        // It is not asked for without end.
        let sent = machine.sent;
        machine.pass(machine.now + SECOND);
        assert_eq!(machine.sent, sent);
        machine.client.close(open, share::READ);
        machine.settle();
        assert_eq!(machine.held(1, b'a'), None);
    }
}

/// The server carried it out, but the reply went down with the connection.
#[test]
fn a_lost_reply_comes_over_the_next_connection() {
    let mut machine = Machine::ready(4);
    let wish = Wish::Open {
        owner: 1,
        file: b'a',
        access: share::BOTH,
    };
    machine.ask(wish).unwrap();
    machine.serve();
    machine.cut();
    machine.pass(SECOND);
    assert!(matches!(machine.ends[..], [(_, End::Opened(_))]));
    let held = machine.server.opens.values().next().unwrap();
    assert_eq!(held.state.sequence, 1);
}

/// The server does not keep the reply to an open that only reads. What it
/// opened is open once all the same, and closed by whoever has it, or by the
/// client if nobody waits any more.
#[test]
fn an_open_whose_reply_nobody_kept_is_open_once() {
    for (is_wanted, of_the_call) in [(true, false), (true, true), (false, false), (false, true)] {
        let mut machine = Machine::ready(4);
        let wish = Wish::Open {
            owner: 1,
            file: b'a',
            access: share::READ,
        };
        let slot = machine.ask(wish).unwrap();
        machine.serve();
        if !is_wanted {
            machine.give_up(slot);
        }
        machine.cut();
        machine.now += SECOND;
        // The connection has to be the session's first.
        while machine.server.bound.is_empty() {
            machine.poll();
            machine.serve();
            machine.hear();
        }
        if of_the_call {
            machine.server.refuses = Some(Status::RETRY_UNCACHED_REP);
        }
        machine.settle();
        assert!(machine.kept.is_empty());
        assert_eq!(machine.server.openings, 2);
        if is_wanted {
            let held: Vec<_> = machine.server.opens.values().collect();
            assert!(matches!(held[..], [held] if held.access() == share::READ));
            assert_eq!(machine.ends.len(), 1);
            machine.close_all(share::READ);
            machine.settle();
        }
        assert!(machine.server.opens.is_empty() && machine.ends.is_empty());
        // The number of the slot still fits.
        machine.open(1, b'b', share::READ);
    }
}

/// It was a write, whose reply the server does not keep.
#[test]
fn a_reply_that_nobody_kept_is_asked_for_anew() {
    let mut machine = Machine::ready(4);
    let open = machine.open(1, b'a', share::WRITE);
    let write = Wish::Write { open, offset: 7 };
    machine.ask(write).unwrap();
    machine.serve();
    machine.cut();
    machine.pass(SECOND);
    assert_eq!(machine.ends, [(write, End::Again)]);
    // The one that did not get through is sent as it is.
    machine.ask(write).unwrap();
    machine.cut();
    machine.pass(machine.now + SECOND);
    assert_eq!(machine.ends[1], (write, End::Status(Status::OK)));
    assert_eq!(machine.server.writes, [7, 7]);
}

/// Another client may have made a new file with the same name meanwhile.
#[test]
fn a_file_is_not_removed_after_the_caller_died() {
    for is_seen in [false, true] {
        let mut machine = Machine::ready(2);
        let slot = machine.ask(Wish::Remove { name: 1 }).unwrap();
        if is_seen {
            machine.serve();
        }
        machine.give_up(slot);
        machine.cut();
        machine.pass(SECOND);
        assert!(machine.kept.is_empty());
        assert_eq!(machine.server.removed.len(), usize::from(is_seen));
        // The number of the slot still fits.
        assert_eq!(machine.ask(Wish::Remove { name: 2 }), Ok(slot));
        machine.settle();
        assert_eq!(machine.server.removed.last().unwrap()[..], [0, 0, 0, 2]);
        assert!(machine.client.is_ready());
    }
}

/// Some servers say so of the call as a whole instead of the operation.
#[test]
fn a_reply_that_nobody_kept_uses_its_number_up() {
    for is_wanted in [false, true] {
        let mut machine = Machine::ready(2);
        let open = machine.open(1, b'a', share::WRITE);
        let before: Vec<_> = machine.server.sessions.keys().copied().collect();
        let write = Wish::Write { open, offset: 7 };
        let slot = machine.ask(write).unwrap();
        machine.serve();
        if !is_wanted {
            machine.give_up(slot);
        }
        machine.cut();
        machine.now += SECOND;
        // The connection has to be the session's first.
        while machine.server.bound.is_empty() {
            machine.poll();
            machine.serve();
            machine.hear();
        }
        machine.server.refuses = Some(Status::RETRY_UNCACHED_REP);
        machine.settle();
        assert_eq!(machine.ends.len(), usize::from(is_wanted));
        assert!(machine.kept.is_empty());
        assert_eq!(machine.ask(write), Ok(slot));
        machine.settle();
        assert_eq!(machine.server.writes, [7, 7]);
        let after: Vec<_> = machine.server.sessions.keys().copied().collect();
        assert_eq!(before, after);
    }
}

/// The server remembers what it took away, and says so with every reply, until
/// the client frees it.
#[test]
fn what_was_taken_away_is_freed_though_nobody_wants_it() {
    for is_told in [false, true] {
        let mut machine = Machine::ready(4);
        let open = machine.open(1, b'a', share::READ);
        machine.server.revoke();
        if is_told {
            // The client tests the open, and hears of it before the close.
            machine.now = LEASE * SECOND;
            machine.poll();
            while machine.client.is_ready() {
                assert!(machine.serve() && machine.hear());
                machine.poll();
            }
            assert!(machine.serve() && machine.hear());
        }
        machine.client.close(open, share::READ);
        machine.settle();
        assert!(machine.server.revoked.is_empty());
        assert!(machine.server.opens.is_empty() && machine.client.is_ready());
    }
}

/// The server takes opens away again right after the client has set things
/// right, and the next reply to anything tells.
#[test]
fn what_is_taken_away_again_is_noticed_at_once() {
    let mut machine = Machine::ready(4);
    let open = machine.open(1, b'a', share::READ);
    for _ in 0..3 {
        machine.now += SECOND / 1000;
        machine.server.revoke();
        let renewals = machine.server.renewals;
        let other = Wish::Open {
            owner: 2,
            file: b'b',
            access: share::READ,
        };
        machine.ask(other).unwrap();
        while machine.serve() || machine.hear() {
            machine.now += SECOND / 1000;
            machine.poll();
        }
        assert_eq!(machine.held(1, b'a'), Some(share::READ));
        assert!(machine.client.state(open).is_ok());
        assert!(machine.server.revoked.is_empty());
        assert_eq!(machine.server.renewals, renewals);
    }
}

/// The server takes away what the client opens just then. The client hears of
/// the loss before it knows of the open, which is lost as well.
#[test]
fn what_is_taken_away_while_it_is_opened_is_noticed_at_once() {
    let mut machine = Machine::ready(4);
    machine.open(1, b'a', share::READ);
    let wish = |owner, file| Wish::Open {
        owner,
        file,
        access: share::READ,
    };
    machine.ask(wish(2, b'b')).unwrap();
    machine.serve();
    machine.server.revoke();
    machine.server.revoke();
    assert!(machine.server.opens.is_empty());
    machine.now += SECOND / 1000;
    machine.ask(wish(3, b'c')).unwrap();
    machine.serve();
    assert!(machine.hear_at(1) && machine.hear());
    machine.drain();
    machine.check_opens();
}

/// The server takes something away again before the client has heard that it
/// has all of it back.
#[test]
fn what_is_taken_away_while_it_is_had_back_is_noticed_at_once() {
    let mut machine = Machine::ready(4);
    machine.open(1, b'a', share::READ);
    machine.open(2, b'b', share::READ);
    machine.server.revoke();
    machine.now += SECOND / 1000;
    let other = Wish::Open {
        owner: 3,
        file: b'c',
        access: share::READ,
    };
    machine.ask(other).unwrap();
    // Everything is asked about, freed and opened again.
    for _ in 0..200 {
        machine.poll();
        machine.now += SECOND / 1000;
        if machine.server.revoked.is_empty() && machine.server.opens.len() == 3 {
            break;
        }
        assert!(machine.serve() || machine.hear());
    }
    assert!(!machine.client.is_ready());
    machine.server.revoke();
    machine.drain();
    machine.make_it_say();
    machine.check_opens();
}

/// The server closes a file before it frees what it took away, which it was
/// asked for first. The reply to that comes last and still says that something
/// is lost, which must not keep the client from noticing the next loss.
#[test]
fn a_late_reply_about_an_old_loss_hides_no_new_one() {
    let mut machine = Machine::ready(8);
    let lost = machine.open(1, b'a', share::READ);
    let other = machine.open(2, b'b', share::READ);
    machine.open(3, b'c', share::READ);
    machine.server.revoke();
    let later = |machine: &mut Machine| machine.now += SECOND / 1000;
    later(&mut machine);
    machine.open_unheard(4, b'd');
    machine.open_unheard(5, b'e');
    assert!(machine.hear());
    machine.client.close(lost, share::READ);
    later(&mut machine);
    // Closes the first and asks about the others. The answer about the third is
    // left for later.
    machine.poll();
    assert_eq!(machine.requests.len(), 4);
    for request in [0, 0, 1] {
        assert!(machine.serve_at(request) && machine.hear_at(1));
    }
    later(&mut machine);
    // Frees the first.
    machine.poll();
    later(&mut machine);
    // Asks about the last, which it did not know of before.
    assert!(machine.hear());
    machine.poll();
    later(&mut machine);
    machine.client.close(other, share::READ);
    machine.poll();
    // In the order in which they were sent: about the third, to free, about the
    // last, and to close.
    assert_eq!(machine.requests.len(), 4);
    for request in [0, 2, 0, 0] {
        assert!(machine.serve_at(request));
    }
    assert!(machine.server.revoked.is_empty());
    for reply in [0, 1, 1, 0] {
        later(&mut machine);
        assert!(machine.hear_at(reply));
    }
    // What it asks for now it sends in the moment in which it heard the last.
    machine.poll();
    machine.drain();
    machine.server.revoke();
    machine.make_it_say();
    machine.check_opens();
}

/// A file is had back for nobody, as who had it open is done with it, and
/// somebody opens it meanwhile. The server takes it away and says so before the
/// client hears of either.
#[test]
fn what_is_had_back_for_nobody_is_not_trusted_after_a_loss() {
    let mut machine = Machine::ready(8);
    let lost = machine.open(1, b'a', share::READ);
    machine.server.revoke();
    let wish = |owner, file| Wish::Open {
        owner,
        file,
        access: share::READ,
    };
    let later = |machine: &mut Machine| machine.now += SECOND / 1000;
    later(&mut machine);
    machine.open_unheard(2, b'b');
    assert!(machine.hear());
    while !machine.server.revoked.is_empty() {
        later(&mut machine);
        machine.poll();
        assert!(machine.serve() && machine.hear());
    }
    later(&mut machine);
    // Opens it again.
    machine.poll();
    assert_eq!(machine.requests.len(), 1);
    machine.client.close(lost, share::READ);
    machine.ask(wish(2, b'c')).unwrap();
    assert!(machine.serve_at(1) && machine.hear());
    later(&mut machine);
    machine.ask(wish(1, b'a')).unwrap();
    assert!(machine.serve() && machine.serve());
    machine.server.revoke();
    assert_eq!(machine.server.revoked.len(), 1);
    later(&mut machine);
    machine.open_unheard(3, b'd');
    // The loss, then the last to open it, then the first.
    for reply in [2, 1, 0] {
        assert!(machine.hear_at(reply));
        later(&mut machine);
    }
    machine.drain();
    machine.make_it_say();
    machine.check_opens();
}

/// The server goes on to say that something is lost of which the client does
/// not know. It is looked for once in a while.
#[test]
fn what_the_client_does_not_know_is_not_looked_for_all_the_time() {
    let mut machine = Machine::ready(4);
    let open = machine.open(1, b'a', share::READ);
    machine.server.revoked.insert([0xff; 12]);
    let tests = machine.server.tests;
    for _ in 0..100 {
        machine.now += LEASE * SECOND / 50;
        machine.ask(Wish::Write { open, offset: 0 }).unwrap();
        machine.settle();
    }
    assert!((2..=3).contains(&(machine.server.tests - tests)));
}

/// The server cannot give anything back, and opens nothing for as long as
/// others may still want theirs.
#[test]
fn a_server_in_grace_is_not_flooded() {
    let mut machine = Machine::ready(64);
    let opens: Vec<OpenId> = (0..250)
        .flat_map(|file| (0..4).map(move |owner| (owner, file)))
        .map(|(owner, file)| machine.open(owner, file, share::READ))
        .collect();
    machine.server.restart();
    machine.server.has_reclaimed = true;
    machine.server.refuses_reclaims = true;
    machine.cut();
    machine.pass(machine.now + 2 * SECOND);
    let before = machine.server.openings;
    machine.pass(machine.now + 90 * SECOND);
    let asked = machine.server.openings - before;
    assert!((20..100).contains(&asked), "{asked}");
    assert!(!machine.client.is_ready());
    machine.server.in_grace = false;
    machine.pass(machine.now + 5 * SECOND);
    assert!(machine.client.is_ready());
    assert_eq!(machine.server.opens.len(), 1000);
    assert!(opens.iter().all(|&open| machine.client.state(open).is_ok()));
}

/// It cannot call back in any session, which is worth a new one now and then,
/// but nobody has to wait for that.
#[test]
fn a_server_that_cannot_call_back_holds_nobody_up() {
    let mut machine = Machine::ready(4);
    let open = machine.open(1, b'a', share::WRITE);
    machine.server.is_broken = true;
    let sessions = machine.server.next;
    for offset in 0..600 {
        machine.pass(machine.now + SECOND);
        machine.ask(Wish::Write { open, offset }).unwrap();
        // While it is on its way another can go.
        machine.ask(Wish::Write { open, offset }).unwrap();
    }
    machine.settle();
    assert_eq!(machine.server.writes.len(), 1200);
    let sessions = machine.server.next - sessions;
    assert!((1..=7).contains(&sessions), "{sessions}");
}

/// It can lie on the stack of whoever makes one.
#[test]
fn a_client_is_small() {
    let size = std::mem::size_of::<Client>();
    assert!(size <= 1024, "{size}");
}

/// An old write that arrives late would undo a newer one.
#[test]
fn a_write_that_nobody_waits_for_is_not_sent_again() {
    for is_seen in [false, true] {
        let mut machine = Machine::ready(4);
        let open = machine.open(1, b'a', share::WRITE);
        let slot = machine.ask(Wish::Write { open, offset: 7 }).unwrap();
        machine.give_up(slot);
        // Nobody else gets its slot before its fate is known.
        let other = machine.ask(Wish::Write { open, offset: 8 }).unwrap();
        assert_ne!(slot, other);
        if is_seen {
            machine.serve();
        }
        machine.cut();
        machine.pass(SECOND);
        assert!(machine.kept.is_empty());
        let writes: &[u64] = if is_seen { &[7, 8] } else { &[8] };
        assert_eq!(machine.server.writes, writes);
        // The numbers of the slot still fit.
        for offset in 9..15 {
            machine.ask(Wish::Write { open, offset }).unwrap();
            machine.settle();
        }
        assert_eq!(machine.server.writes.len(), writes.len() + 6);
    }
}

#[test]
fn an_open_whose_caller_died_is_closed() {
    for breaks in [false, true] {
        let mut machine = Machine::ready(4);
        let wish = Wish::Open {
            owner: 1,
            file: b'a',
            access: share::READ,
        };
        let slot = machine.ask(wish).unwrap();
        machine.give_up(slot);
        machine.serve();
        assert_eq!(machine.held(1, b'a'), Some(share::READ));
        if breaks {
            machine.cut();
        }
        machine.pass(SECOND);
        assert_eq!(machine.held(1, b'a'), None);
        assert!(machine.ends.is_empty() && machine.kept.is_empty());
    }
}

#[test]
fn a_server_that_restarts_gives_everything_back() {
    let mut machine = Machine::ready(4);
    let opens: Vec<OpenId> = (0..20)
        .map(|file| machine.open(1, file, share::READ))
        .collect();
    let old = machine.client.state(opens[3]).unwrap();
    machine.client.close(opens[0], share::READ);
    machine.settle();
    machine.server.restart();
    machine.cut();
    // Nobody gets through before all is back.
    let write = Wish::Write {
        open: opens[3],
        offset: 1,
    };
    assert_eq!(machine.ask(write), Err(Begun::Wait));
    machine.pass(SECOND);
    assert!(machine.client.is_ready());
    assert_eq!(machine.server.opens.len(), 19);
    assert_ne!(machine.client.state(opens[3]), Ok(old));
    machine.ask(write).unwrap();
    machine.settle();
    assert_eq!(machine.ends, [(write, End::Status(Status::OK))]);
}

/// The client finds out too late, and has no right to anything any more.
#[test]
fn what_cannot_be_had_back_is_opened_again() {
    let mut machine = Machine::ready(4);
    let open = machine.open(1, b'a', share::READ);
    machine.server.restart();
    machine.server.in_grace = false;
    machine.cut();
    machine.pass(SECOND);
    assert!(machine.client.is_ready());
    assert_eq!(machine.held(1, b'a'), Some(share::READ));
    assert!(machine.client.state(open).is_ok());
}

#[test]
fn a_lease_that_ended_is_noticed() {
    let mut machine = Machine::ready(4);
    let open = machine.open(1, b'a', share::READ);
    machine.server.revoke();
    machine.server.flags = nfs::answer::lost::ALL;
    machine.pass(LEASE * SECOND);
    assert!(machine.client.is_ready());
    assert_eq!(machine.held(1, b'a'), Some(share::READ));
    assert!(machine.client.state(open).is_ok());
}

/// The lease counts from when the request was sent.
#[test]
fn a_lease_is_kept() {
    let mut machine = Machine::ready(4);
    assert_eq!(machine.server.renewals, 0);
    let half = LEASE / 2 * SECOND;
    machine.pass(half);
    assert_eq!(machine.server.renewals, 0);
    machine.pass(LEASE * SECOND);
    assert_eq!(machine.server.renewals, 1);
    machine.pass(10 * LEASE * SECOND);
    assert!((13..=16).contains(&machine.server.renewals));
    // A request that takes long to answer.
    let open = machine.open(1, b'a', share::WRITE);
    let sent = machine.now;
    machine.ask(Wish::Write { open, offset: 0 }).unwrap();
    machine.now += half;
    machine.serve();
    machine.hear();
    assert!(machine.client.has_lease(sent + LEASE * SECOND - 1));
    assert!(!machine.client.has_lease(sent + LEASE * SECOND));
}

#[test]
fn a_silent_server_costs_the_connection_and_not_the_request() {
    let mut machine = Machine::ready(4);
    let open = machine.open(1, b'a', share::WRITE);
    let write = Wish::Write { open, offset: 7 };
    machine.ask(write).unwrap();
    machine.fall_silent();
    machine.pass(PATIENCE - 1);
    assert_eq!(machine.connections, 1);
    machine.pass(PATIENCE + SECOND);
    assert_eq!(machine.connections, 2);
    assert_eq!(machine.ends, [(write, End::Status(Status::OK))]);
    assert_eq!(machine.server.writes, [7]);
}

#[test]
fn a_session_that_ends_is_replaced() {
    for status in [
        Status::BADSESSION,
        Status::DEADSESSION,
        Status::EXPIRED,
        Status::SEQ_MISORDERED,
    ] {
        let mut machine = Machine::ready(4);
        let open = machine.open(1, b'a', share::WRITE);
        machine.server.refuses = Some(status);
        let write = Wish::Write { open, offset: 7 };
        machine.ask(write).unwrap();
        machine.pass(SECOND);
        assert_eq!(machine.ends, [(write, End::Again)]);
        assert!(machine.client.is_ready());
        machine.ask(write).unwrap();
        machine.settle();
        assert_eq!(machine.ends[1], (write, End::Status(Status::OK)));
    }
}

#[test]
fn a_server_that_says_later_is_asked_later() {
    let mut machine = Machine::ready(4);
    let open = machine.open(1, b'a', share::WRITE);
    let write = Wish::Write { open, offset: 7 };
    machine.ask(write).unwrap();
    machine.server.refuses = Some(Status::DELAY);
    machine.serve();
    machine.hear();
    // The answer said that it was not taken, so this is no second time.
    machine.server.seen.clear();
    machine.settle();
    assert!(machine.ends.is_empty());
    machine.pass(SECOND);
    assert_eq!(machine.ends, [(write, End::Status(Status::OK))]);
}

/// In a session with a single slot all share it.
#[test]
fn one_slot_is_enough() {
    let mut machine = Machine::ready(1);
    let open = machine.open(1, b'a', share::WRITE);
    assert_eq!(machine.ask(Wish::Write { open, offset: 1 }), Ok(0));
    let more = machine.ask(Wish::Write { open, offset: 2 });
    assert_eq!(more, Err(Begun::Wait));
    machine.server.restart();
    machine.cut();
    machine.pass(SECOND);
    assert!(machine.client.is_ready());
    assert_eq!(machine.held(1, b'a'), Some(share::WRITE));
}

/// How the server goes away.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Gone {
    /// It ends its connections and takes no new ones.
    Refused,
    /// Nothing comes back from it.
    Silent,
}

/// The seconds of a server that refuses are those after which programs on Linux
/// had their errors, up to its timers, which ring up to half a second late. One
/// that is silent costs the connection after as long, and a last try.
#[test]
fn a_soft_mount_fails_after_the_time_that_it_was_given() {
    for (options, refused, silent) in [
        ("soft,timeo=60,retrans=3", 24, 26),
        ("softerr,timeo=60,retrans=3", 24, 26),
        ("soft,timeo=50,retrans=1", 10, 12),
        ("soft,timeo=100,retrans=0", 10, 12),
        ("soft,timeo=20,retrans=5", 12, 14),
        ("soft", 180, 182),
    ] {
        for (gone, seconds) in [(Gone::Refused, refused), (Gone::Silent, silent)] {
            let mut machine = Machine::ready(2);
            let open = machine.open(1, b'a', share::WRITE);
            machine.pass(machine.now + 7 * SECOND);
            let options = Options::parse(options.as_bytes()).unwrap();
            machine.limit = options.limit();
            machine.patience = u64::from(options.silence().whole()) * SECOND / 1000;
            let (write, asked) = (Wish::Write { open, offset: 7 }, machine.now);
            let slot = machine.ask(write).unwrap();
            machine.fall_silent();
            machine.is_refused = true;
            if gone == Gone::Refused {
                machine.cut();
            }
            machine.pass(asked + seconds * SECOND - 1);
            assert_eq!(machine.ends, [], "{gone:?}");
            machine.pass(asked + seconds * SECOND);
            assert_eq!(machine.ends, [(write, End::Expired)], "{gone:?}");
            // Its request goes on, and nobody else gets the slot.
            assert_eq!(machine.ask(write), Err(Begun::Wait));
            machine.is_refused = false;
            machine.pass(machine.now + 2 * PATIENCE);
            assert_eq!((machine.ends.len(), machine.server.writes.len()), (1, 0));
            assert_eq!(machine.ask(write), Ok(slot));
            machine.settle();
            assert_eq!(machine.ends[1], (write, End::Status(Status::OK)));
            assert_eq!(machine.server.writes, [7]);
        }
    }
}

/// Its caller has looked a few times and found a connection, so it does not wait
/// for the next time once that is gone.
#[test]
fn a_connection_that_ends_late_leaves_a_soft_mount_one_more_try() {
    let mut machine = Machine::ready(4);
    let open = machine.open(1, b'a', share::WRITE);
    machine.limit = Some(24 * SECOND);
    let (write, asked) = (Wish::Write { open, offset: 7 }, machine.now);
    machine.ask(write).unwrap();
    machine.requests.clear();
    machine.is_deaf = true;
    machine.pass(asked + 73 * SECOND);
    machine.is_refused = true;
    machine.cut();
    machine.pass(asked + 75 * SECOND - 1);
    assert_eq!(machine.ends, []);
    machine.pass(asked + 75 * SECOND);
    assert_eq!(machine.ends, [(write, End::Expired)]);
}

/// It is back before the caller looks, and says that it needs more time.
#[test]
fn a_soft_mount_waits_for_a_server_that_is_back() {
    let mut machine = Machine::ready(4);
    let open = machine.open(1, b'a', share::WRITE);
    machine.limit = Some(24 * SECOND);
    let write = Wish::Write { open, offset: 7 };
    machine.ask(write).unwrap();
    machine.is_refused = true;
    machine.cut();
    machine.pass(20 * SECOND);
    machine.is_refused = false;
    machine.server.postpones = usize::MAX;
    machine.pass(600 * SECOND);
    assert_eq!(machine.ends, []);
    machine.server.postpones = 0;
    machine.pass(605 * SECOND);
    assert_eq!(machine.ends, [(write, End::Status(Status::OK))]);
}

/// The server acknowledges at the level of TCP, so it is there.
#[test]
fn an_answer_may_take_ten_minutes_over_a_connection_that_lives() {
    for limit in [None, Some(24 * SECOND)] {
        let mut machine = Machine::ready(4);
        let open = machine.open(1, b'a', share::WRITE);
        machine.limit = limit;
        let write = Wish::Write { open, offset: 7 };
        machine.ask(write).unwrap();
        let request = machine.requests.pop_front().unwrap();
        machine.is_deaf = true;
        let sent = machine.sent;
        machine.pass(machine.now + 600 * SECOND);
        assert_eq!((machine.ends.len(), machine.connections), (0, 1));
        // It asked for its lease once, and that may take as long.
        assert_eq!(machine.sent, sent + 1);
        machine.requests.push_back(request);
        machine.settle();
        assert_eq!(machine.ends, [(write, End::Status(Status::OK))]);
        assert_eq!(machine.server.writes, [7]);
    }
}

/// The client tries again and again, but not often.
#[test]
fn a_caller_without_a_limit_waits_in_peace() {
    const HOUR: u64 = 3600 * SECOND;
    for is_refused in [false, true] {
        let mut machine = Machine::ready(4);
        let open = machine.open(1, b'a', share::WRITE);
        let write = Wish::Write { open, offset: 7 };
        machine.ask(write).unwrap();
        machine.is_deaf = !is_refused;
        machine.is_refused = is_refused;
        machine.cut();
        let before = (machine.connections, machine.polls, machine.sent);
        machine.pass(machine.now + HOUR);
        let connections = machine.connections - before.0;
        let (polls, sent) = (machine.polls - before.1, machine.sent - before.2);
        match is_refused {
            true => assert!((600..=1000).contains(&connections) && sent == 0),
            false => assert_eq!((connections, sent), (1, 1)),
        }
        assert!(polls <= 2 * connections + 2, "{polls}");
        assert_eq!(machine.ends, []);
        // The server is back, with nothing that it had.
        machine.server.restart();
        (machine.is_deaf, machine.is_refused) = (false, false);
        machine.cut();
        machine.pass(machine.now + PATIENCE);
        assert!(machine.client.is_ready());
        assert_eq!(machine.held(1, b'a'), Some(share::WRITE));
        assert_eq!(machine.ends, [(write, End::Again)]);
    }
}

/// A reply that got lost comes over another connection, and what was asked for
/// is not carried out twice.
#[test]
fn a_reply_that_the_server_forgot_is_asked_for_again() {
    let mut machine = Machine::ready(4);
    let open = machine.open(1, b'a', share::WRITE);
    let write = Wish::Write { open, offset: 7 };
    machine.ask(write).unwrap();
    machine.serve();
    machine.replies.clear();
    machine.pass(PATIENCE);
    assert_eq!((machine.connections, machine.server.renewals), (1, 1));
    machine.cut();
    machine.pass(2 * PATIENCE);
    assert_eq!(machine.connections, 2);
    assert_eq!(machine.ends.len(), 1);
    assert!(machine.server.writes.len() <= 1);
}

/// The second one is nobody's, also when its slot has another request by then.
#[test]
fn a_reply_that_comes_twice_counts_once() {
    let mut machine = Machine::ready(2);
    let open = machine.open(1, b'a', share::WRITE);
    let (first, second) = (
        Wish::Write { open, offset: 1 },
        Wish::Write { open, offset: 2 },
    );
    let slot = machine.ask(first).unwrap();
    machine.serve();
    machine.replies.extend(machine.replies.front().cloned());
    machine.hear();
    assert_eq!(machine.ends, [(first, End::Status(Status::OK))]);
    assert_eq!(machine.ask(second), Ok(slot));
    machine.hear();
    assert_eq!(machine.ends.len(), 1);
    machine.settle();
    assert_eq!(machine.ends[1], (second, End::Status(Status::OK)));
}

/// The reply to the first open comes after that to the second, and the server
/// has neither by then.
#[test]
fn an_old_reply_does_not_make_an_open_that_is_gone_good() {
    for access in [share::READ, share::BOTH] {
        let mut machine = Machine::ready(4);
        let wish = Wish::Open {
            owner: 1,
            file: b'a',
            access,
        };
        machine.ask(wish).unwrap();
        machine.serve();
        let late = machine.replies.pop_front().unwrap();
        let lose = |machine: &mut Machine| {
            machine.server.revoke();
            machine.server.revoked.clear();
        };
        lose(&mut machine);
        let open = machine.open(1, b'a', access);
        lose(&mut machine);
        machine.replies.push_back(late);
        machine.settle();
        assert!(matches!(machine.ends[..], [(_, End::Opened(other))] if other == open));
        assert_eq!(machine.held(1, b'a'), Some(access));
        let held = machine.server.opens.values().next().unwrap();
        assert_eq!(machine.client.state(open), Ok(held.state.latest()));
    }
}

/// The client asks after a state whose sequence has moved on at the server,
/// which it hears of later.
#[test]
fn an_open_is_known_though_a_reply_to_it_is_on_its_way() {
    let mut machine = Machine::ready(4);
    let wish = Wish::Open {
        owner: 1,
        file: b'a',
        access: share::BOTH,
    };
    machine.ask(wish).unwrap();
    machine.ask(wish).unwrap();
    machine.serve();
    machine.serve();
    let late = machine.replies.pop_back().unwrap();
    machine.hear();
    let Some((_, End::Opened(open))) = machine.ends.last().copied() else {
        panic!("it is not open");
    };
    let state = machine.client.state(open).unwrap();
    machine.client.doubt(open, state);
    machine.settle();
    assert_eq!(machine.client.state(open), Ok(state));
    machine.replies.push_back(late);
    machine.settle();
    assert_eq!(machine.client.state(open), Ok(state));
    assert_eq!(machine.server.openings, 2);
}

/// Four requests for one file, of which the server takes the file away after
/// some. The replies come in any order, with something else after each.
#[test]
fn nothing_is_left_of_what_was_taken_away_while_replies_were_on_their_way() {
    let requests = [0, 1, 2, 3];
    let orders = requests.map(|a| requests.map(|b| requests.map(|c| [a, b % 3, c % 2, 0])));
    let mut orders: Vec<[usize; 4]> = orders.into_iter().flatten().flatten().collect();
    orders.sort();
    orders.dedup();
    let wish = Wish::Open {
        owner: 1,
        file: b'a',
        access: share::BOTH,
    };
    for (order, taken) in orders
        .iter()
        .flat_map(|order| (0..16).map(move |taken| (order, taken)))
    {
        // What happens after each reply, as a digit of four.
        for then in 0..4u32.pow(4) {
            let mut machine = Machine::ready(6);
            for _ in requests {
                machine.ask(wish).unwrap();
            }
            for request in requests {
                machine.serve();
                if taken & 1 << request != 0 {
                    machine.server.revoke();
                }
            }
            let mut late = std::mem::take(&mut machine.replies);
            for (turn, &place) in order.iter().enumerate() {
                machine.replies.extend(late.remove(place));
                match then / 4u32.pow(turn as u32) % 4 {
                    0 => assert!(machine.hear()),
                    1 => machine.settle(),
                    2 => {
                        machine.settle();
                        machine.server.revoke();
                    }
                    _ => {
                        machine.settle();
                        machine.close_all(share::BOTH);
                        machine.settle();
                    }
                }
            }
            machine.pass(machine.now + 2 * LEASE * SECOND);
            let what = format!("{order:?} {taken:#b} {then}");
            assert_eq!(machine.server.outdated, 0, "{what}");
            assert!(machine.server.revoked.is_empty(), "{what}");
            let held = machine.server.opens.values().next();
            let held = held.map(|held| held.state.latest());
            for (_, end) in &machine.ends {
                let End::Opened(open) = end else {
                    panic!("{end:?}");
                };
                assert_eq!(machine.client.state(*open).ok(), held, "{what}");
            }
            assert_eq!(held.is_none(), machine.ends.is_empty(), "{what}");
            machine.close_all(share::BOTH);
            machine.pass(machine.now + SECOND);
            assert!(machine.server.opens.is_empty(), "{what}");
            assert!(machine.server.revoked.is_empty(), "{what}");
        }
    }
}

/// The client frees a state that it may have, and before the server answers
/// that it is in use, somebody opens the file for less. The number of the state
/// says that there was something before.
#[test]
fn an_open_that_was_there_before_shrinks() {
    let mut machine = Machine::ready(4);
    let both = Wish::Open {
        owner: 1,
        file: b'a',
        access: share::BOTH,
    };
    // The replies to two opens come in the other order, and the first state
    // was taken away.
    machine.ask(both).unwrap();
    machine.ask(both).unwrap();
    machine.serve();
    machine.server.revoke();
    machine.serve();
    machine.hear_at(1);
    machine.hear_at(0);
    machine.server.postpones = 1;
    machine.settle();
    machine.close_all(share::BOTH);
    machine.settle();
    assert_eq!(machine.held(1, b'a'), Some(share::BOTH));

    let open = machine.open(1, b'a', share::WRITE);
    machine.pass(SECOND);
    assert_eq!(machine.held(1, b'a'), Some(share::WRITE));
    machine.client.close(open, share::WRITE);
    machine.settle();
    assert!(machine.server.opens.is_empty() && machine.server.revoked.is_empty());
}

/// The last reply names a state that is gone. The client closes that one and
/// forgets it before the server says that it still has the other, which it then
/// closes, but not if somebody opened it again.
#[test]
fn what_an_earlier_reply_named_is_closed_though_the_last_one_is_forgotten() {
    // Which of the client's own requests reaches the server last.
    for last in 0..2 {
        let mut machine = Machine::ready(6);
        let wish = Wish::Open {
            owner: 1,
            file: b'a',
            access: share::BOTH,
        };
        machine.ask(wish).unwrap();
        machine.ask(wish).unwrap();
        machine.serve();
        machine.server.revoke();
        machine.serve();
        machine.hear_at(1);
        machine.hear_at(0);
        machine.close_all(share::BOTH);
        machine.poll();
        assert_eq!(machine.requests.len(), 2);
        let request = machine.requests.remove(last).unwrap();
        machine.settle();
        machine.requests.push_back(request);
        assert!(machine.serve() && machine.hear());
        machine.poll();
        // Somebody opens it again before the client's next request arrives.
        machine.ask(wish).unwrap();
        machine.serve_at(machine.requests.len() - 1);
        machine.pass(machine.now + SECOND);
        let held = machine.server.opens.values().next();
        let held = held.map(|held| held.state.latest()).ok_or(Status::NOENT);
        let Some((_, End::Opened(open))) = machine.ends.last() else {
            panic!("it is not open");
        };
        assert_eq!(machine.client.state(*open), held);
        machine.close_all(share::BOTH);
        machine.pass(machine.now + SECOND);
        assert!(machine.server.opens.is_empty());
        assert!(machine.server.revoked.is_empty());
    }
}

/// Two have a file open, which the server takes away. One of them closes it
/// before the other hears that it has it.
#[test]
fn an_open_is_not_forgotten_while_a_reply_may_name_it() {
    for is_reopened in [false, true] {
        let mut machine = Machine::ready(4);
        let wish = Wish::Open {
            owner: 1,
            file: b'a',
            access: share::BOTH,
        };
        machine.ask(wish).unwrap();
        machine.ask(wish).unwrap();
        machine.serve();
        machine.serve();
        let late = machine.replies.pop_back().unwrap();
        machine.settle();
        let Some((_, End::Opened(open))) = machine.ends.pop() else {
            panic!("it is not open");
        };
        machine.server.revoke();
        if is_reopened {
            let state = machine.client.state(open).unwrap();
            machine.client.doubt(open, state);
            machine.settle();
            assert_ne!(machine.client.state(open), Ok(state));
        }
        machine.client.close(open, share::BOTH);
        machine.settle();
        machine.replies.push_back(late);
        machine.settle();
        let Some((_, End::Opened(open))) = machine.ends.pop() else {
            panic!("it is not open");
        };
        let held = machine.server.opens.values().next().unwrap().state.latest();
        assert_eq!(machine.client.state(open), Ok(held));
        assert!(machine.server.revoked.is_empty());
    }
}

/// The client opens a file again itself, for which the server makes a state of
/// its own as it took the last one away. The reply is lost with the session, and
/// meanwhile nobody wants the file any more.
#[test]
fn what_the_client_opened_itself_is_closed_though_the_reply_was_lost() {
    let mut machine = Machine::ready(6);
    let wish = Wish::Open {
        owner: 1,
        file: b'a',
        access: share::BOTH,
    };
    machine.ask(wish).unwrap();
    machine.ask(wish).unwrap();
    machine.serve();
    machine.server.revoke();
    machine.serve();
    // The replies come in the other order, so the client asks which is right,
    // and then opens the file for all that it is wanted for.
    machine.hear_at(1);
    machine.hear_at(0);
    let openings = machine.server.openings;
    while machine.server.openings == openings {
        machine.poll();
        if machine.replies.is_empty() && machine.requests.len() > 1 {
            machine.server.revoke();
        }
        while machine.serve() {}
        if machine.server.openings == openings {
            assert!(machine.hear());
        }
    }
    machine.server.sessions.clear();
    machine.cut();
    machine.close_all(share::BOTH);
    machine.pass(machine.now + 2 * LEASE * SECOND);
    assert!(machine.server.opens.is_empty() && machine.server.revoked.is_empty());
}

/// The client was away for longer than its lease, and the server gave up on it.
/// It cannot have back what it had, but it can open it again.
#[test]
fn a_client_that_was_away_for_too_long_begins_anew() {
    let mut machine = Machine::ready(4);
    let open = machine.open(1, b'a', share::READ);
    machine.is_refused = true;
    machine.cut();
    machine.pass(machine.now + 2 * LEASE * SECOND);
    assert!(!machine.client.has_lease(machine.now));
    machine.server.forget();
    machine.is_refused = false;
    machine.pass(machine.now + 20 * SECOND);
    assert!(machine.client.is_ready() && machine.client.has_lease(machine.now));
    assert_eq!(machine.held(1, b'a'), Some(share::READ));
    assert!(machine.client.state(open).is_ok());
}

/// An owner who has an open file to itself.
fn with_owner(machine: &mut Machine) -> (OpenId, u64) {
    let open = machine.open(1, b'a', share::BOTH);
    (open, machine.add_owner(open, b'a'))
}

const GRANTED: Option<End> = Some(End::Status(Status::OK));

#[test]
fn locks_go_before_the_file_is_closed() {
    let mut machine = Machine::ready(4);
    let (open, name) = with_owner(&mut machine);
    let other = machine.add_owner(open, b'a');
    assert_eq!(machine.lock(name, 0, 4, true), GRANTED);
    let denied = Some(End::Status(Status::DENIED));
    assert_eq!(machine.lock(other, 3, 8, false), denied);
    machine.unlock(name, 2, 4);
    machine.settle();
    assert_eq!(
        machine.server.locked(name, b'a'),
        Some([2, 2, 0, 0, 0, 0, 0, 0])
    );
    assert_eq!(machine.lock(other, 3, 8, false), GRANTED);
    machine.check_locks();
    // The server of the test takes no close of a file with locks.
    machine.close((open, share::BOTH, b'a'));
    machine.settle();
    assert!(machine.owners.is_empty());
    assert_eq!(machine.held(1, b'a'), None);
    machine.client.leave();
    machine.settle();
    assert!(machine.is_finished);
}

#[test]
fn locks_are_had_back_after_a_restart() {
    let mut machine = Machine::ready(4);
    let (_, name) = with_owner(&mut machine);
    for (start, is_write) in [(0, true), (1, false), (4, true)] {
        assert_eq!(machine.lock(name, start, start + 1, is_write), GRANTED);
    }
    machine.server.restart();
    // Nobody else gets one before the client had the time to come back.
    assert!(!machine.rob(b'a', [2; 8]));
    machine.cut();
    machine.pass(SECOND);
    assert!(!machine.owners[&name].is_lost);
    assert_eq!(
        machine.server.locked(name, b'a'),
        Some([2, 1, 0, 0, 2, 0, 0, 0])
    );
    assert_eq!(machine.lock(name, 7, 8, true), GRANTED);
    machine.check_locks();
}

/// An owner lets go of one while the client has yet to have them back, which
/// takes nothing from the others.
#[test]
fn locks_before_one_that_was_let_go_are_had_back() {
    // How many requests get to the server before that.
    for served in 0..8 {
        let mut machine = Machine::ready(4);
        let open = machine.open(1, b'a', share::BOTH);
        let name = machine.add_owner(open, b'a');
        for start in [0, 2, 4, 6] {
            assert_eq!(machine.lock(name, start, start + 1, true), GRANTED);
        }
        machine.server.restart();
        machine.cut();
        machine.poll();
        for _ in 0..served {
            if machine.requests.is_empty() {
                // It waits for a moment before it connects.
                machine.now = machine.client.next_time().unwrap();
                machine.poll();
            }
            machine.serve();
            machine.hear();
            machine.poll();
        }
        machine.unlock(name, 4, 5);
        machine.pass(machine.now + 10 * SECOND);
        assert_eq!(
            machine.server.locked(name, b'a'),
            Some([2, 0, 2, 0, 0, 0, 2, 0]),
            "after {served} requests"
        );
        machine.check_locks();
    }
}

/// Others may have changed the file since.
#[test]
fn a_lock_that_was_lost_is_not_taken_again() {
    let restart = |server: &mut Server| {
        server.refuses_locks = true;
        server.restart();
    };
    let refuse_all = |server: &mut Server| {
        server.refuses_reclaims = true;
        server.restart();
        server.in_grace = false;
    };
    let ways: [fn(&mut Server); 5] = [
        restart,
        refuse_all,
        Server::forget,
        Server::revoke,
        Server::revoke_locks,
    ];
    for (way, lose) in ways.into_iter().enumerate() {
        let mut machine = Machine::ready(4);
        let (open, name) = with_owner(&mut machine);
        let unused = machine.add_owner(open, b'a');
        assert_eq!(machine.lock(name, 0, 8, true), GRANTED);
        lose(&mut machine.server);
        if !machine.server.bound.is_empty() {
            machine.make_it_say();
        } else {
            machine.cut();
        }
        machine.pass(machine.now + 20 * SECOND);
        assert!(machine.client.is_ready(), "{way}");
        assert!(machine.owners[&name].is_lost, "{way}");
        assert!(machine
            .client
            .lock_state(machine.owners[&name].id)
            .is_none());
        assert_eq!(
            machine.server.locked(name, b'a').unwrap_or_default(),
            [0; 8]
        );
        // Who had nothing lost nothing.
        assert!(!machine.owners[&unused].is_lost, "{way}");
        assert_eq!(machine.lock(unused, 0, 8, true), GRANTED, "{way}");
        assert!(machine.server.revoked.is_empty());
        machine.close((open, share::BOTH, b'a'));
        machine.settle();
        assert_eq!(machine.held(1, b'a'), None);
    }
}

/// The reply that grants one more comes after the owner heard that all are lost.
/// The server took it away with the others, or gave it after that.
#[test]
fn a_lock_that_comes_after_the_loss_is_not_kept() {
    for is_after in [false, true] {
        let mut machine = Machine::ready(4);
        let (open, name) = with_owner(&mut machine);
        assert_eq!(machine.lock(name, 0, 2, true), GRANTED);
        let (range, is_write) = (range(4, 8), true);
        let span = Span { range, is_write };
        machine.ask(Wish::Lock { name, span }).unwrap();
        let request = machine.requests.pop_back();
        machine
            .requests
            .extend(request.clone().filter(|_| !is_after));
        machine.serve();
        let mut late = std::mem::take(&mut machine.replies);
        machine.server.revoke_locks();
        machine.make_it_say();
        machine.settle();
        assert!(machine.owners[&name].is_lost);
        assert!(machine.server.revoked.is_empty());
        if is_after {
            machine.requests.extend(request);
            machine.serve();
            late = std::mem::take(&mut machine.replies);
        }
        assert_eq!(late.len(), 1);
        machine.replies.extend(late);
        machine.settle();
        let owner = &machine.owners[&name];
        assert!(owner.is_lost && !owner.is_unsettled);
        assert_eq!(owner.locked, [0; 8]);
        assert!(machine.client.lock_state(owner.id).is_none());
        let there = machine.server.locked(name, b'a');
        assert_eq!(there.unwrap_or_default(), [0; 8]);
        // Once he has let go, others and the same caller get it.
        machine.leave_owner(name);
        machine.settle();
        let next = machine.add_owner(open, b'a');
        assert_eq!(machine.lock(next, 0, 8, true), GRANTED);
        machine.check_locks();
    }
}

/// The server may have taken the lock before the caller died or after, and the
/// reply may be lost with its connection.
#[test]
fn a_lock_of_a_caller_that_died_goes() {
    for (is_served, is_cut) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut machine = Machine::ready(4);
        let (open, name) = with_owner(&mut machine);
        assert_eq!(machine.lock(name, 2, 4, false), GRANTED);
        let range = range(1, 6);
        let is_write = true;
        let span = Span { range, is_write };
        let slot = machine.ask(Wish::Lock { name, span }).unwrap();
        if is_served {
            machine.serve();
        }
        machine.give_up(slot);
        if is_cut {
            machine.cut();
        }
        machine.pass(machine.now + 10 * SECOND);
        machine.check_locks();
        // What was locked before stays.
        let there = machine.server.locked(name, b'a').unwrap();
        let is_there = there.map(|kind| kind > 0);
        let wanted = [0, 0, 1, 1, 0, 0, 0, 0].map(|kind| kind > 0);
        assert_eq!(is_there, wanted);
        let other = machine.add_owner(open, b'a');
        assert_eq!(machine.lock(other, 4, 8, true), GRANTED);
    }
}

/// The server lets others in as soon as it made an exclusive lock a shared one,
/// whether the caller who asked for that is still there or not.
#[test]
fn a_weaker_lock_that_nobody_waited_for_is_there() {
    for is_known in [false, true] {
        let mut machine = Machine::ready(4);
        let (_, name) = with_owner(&mut machine);
        assert_eq!(machine.lock(name, 0, 6, true), GRANTED);
        let range = range(2, 8);
        let is_write = false;
        let span = Span { range, is_write };
        let slot = machine.ask(Wish::Lock { name, span }).unwrap();
        machine.serve();
        machine.drops_grants = is_known;
        if !is_known {
            machine.give_up(slot);
        }
        machine.settle();
        assert_eq!(machine.owners[&name].locked, [2, 2, 1, 1, 1, 1, 0, 0]);
        assert!(!machine.owners[&name].is_unsettled);
        assert!(machine.rob(b'a', [0, 0, 1, 1, 1, 1, 2, 2]));
        machine.check_locks();
    }
}

/// The server says that it is not now.
#[test]
fn an_unlock_is_asked_for_until_it_is_carried_out() {
    let mut machine = Machine::ready(4);
    let (_, name) = with_owner(&mut machine);
    assert_eq!(machine.lock(name, 0, 8, true), GRANTED);
    machine.server.postpones = 2;
    machine.unlock(name, 0, 3);
    machine.unlock(name, 5, 8);
    machine.pass(machine.now + 10 * SECOND);
    let left = [0, 0, 0, 2, 2, 0, 0, 0];
    assert_eq!(machine.server.locked(name, b'a'), Some(left));
    machine.check_locks();
}

/// What the next client has of a file that two have open, with locks.
#[test]
fn another_client_goes_on_in_the_place_of_one() {
    let mut machine = Machine::ready(4);
    let (open, name) = with_owner(&mut machine);
    let unused = machine.add_owner(open, b'a');
    assert_eq!(machine.lock(name, 0, 4, true), GRANTED);
    let reader = machine.open(2, b'b', share::READ);
    let mut all = [
        (open, share::BOTH, b'a'),
        (open, share::READ, b'a'),
        (reader, share::READ, b'b'),
    ];
    machine.client.join(open, share::READ);
    let (client, sessions) = (machine.server.client, machine.server.sessions.len());
    let (openings, state) = (machine.server.openings, machine.client.state(open));
    assert!(machine.replace(&mut all));
    machine.settle();
    machine.check_opens();
    machine.check_locks();
    let server = &machine.server;
    assert_eq!((server.client, server.sessions.len()), (client, sessions));
    assert_eq!((server.openings, server.tests), (openings, 0));
    assert_eq!(machine.client.state(all[0].0), state);
    // One of the two is done with it, and the other still has it open to read.
    assert_eq!(machine.lock(unused, 4, 8, true), GRANTED);
    machine.leave_owner(name);
    machine.leave_owner(unused);
    machine.client.close(all[0].0, share::BOTH);
    machine.settle();
    assert_eq!(machine.held(1, b'a'), Some(share::READ));
    machine.client.close(all[1].0, share::READ);
    machine.close(all[2]);
    machine.client.leave();
    machine.settle();
    assert!(machine.is_finished && machine.server.opens.is_empty());
}

/// Nobody knows whether the server took the number of the request that keeps
/// the lease. Another session has all that was open in the last one.
#[test]
fn a_session_with_a_request_on_its_way_is_not_used_again() {
    for is_served in [false, true] {
        let mut machine = Machine::ready(4);
        let (open, name) = with_owner(&mut machine);
        assert_eq!(machine.lock(name, 0, 4, true), GRANTED);
        machine.now += LEASE * SECOND / 3 * 2;
        machine.poll();
        assert_eq!(machine.requests.len(), 1);
        if is_served {
            machine.serve();
        }
        let (client, session) = (machine.server.client.unwrap(), machine.server.created);
        let known = machine.client.known().unwrap();
        assert_eq!((known.session, known.old_session), (None, Some(session)));
        let mut all = [(open, share::BOTH, b'a')];
        assert!(machine.replace(&mut all));
        machine.settle();
        machine.check_locks();
        assert_eq!(machine.held(1, b'a'), Some(share::BOTH));
        let server = &machine.server;
        assert_eq!(server.client, Some((client.0, client.1 + 1, true)));
        assert!(server.created != session && server.sessions.len() == 1);
        assert_eq!(machine.lock(name, 4, 8, true), GRANTED);
    }
}

/// A client whose server is away goes on if nothing of it is on its way. What
/// was asked for and has no answer keeps it.
#[test]
fn what_is_on_its_way_keeps_a_client() {
    let mut machine = Machine::ready(4);
    let (open, name) = with_owner(&mut machine);
    assert_eq!(machine.lock(name, 0, 4, true), GRANTED);
    machine.is_refused = true;
    machine.cut();
    machine.pass(machine.now + 30 * SECOND);
    assert_eq!(machine.client.standing(), Standing::Settled);
    machine.unlock(name, 0, 2);
    machine.poll();
    assert_eq!(machine.client.standing(), Standing::Owes);
    machine.is_refused = false;
    machine.pass(machine.now + 10 * SECOND);
    assert_eq!(machine.client.standing(), Standing::Settled);
    let wish = Wish::Open {
        owner: 3,
        file: b'c',
        access: share::READ,
    };
    machine.ask(wish).unwrap();
    assert_eq!(machine.client.standing(), Standing::Owes);
    machine.settle();
    assert_eq!(machine.client.standing(), Standing::Settled);
    machine.close_all(share::READ);
    assert_eq!(machine.client.standing(), Standing::Owes);
    machine.settle();
    assert_eq!(machine.client.standing(), Standing::Settled);
    // The owner has not let go of what the server does not have any more.
    machine.server.revoke_locks();
    machine.make_it_say();
    machine.close_all(share::READ);
    machine.settle();
    assert_eq!(machine.client.standing(), Standing::Lost);
    machine.close((open, share::BOTH, b'a'));
    machine.settle();
    assert_eq!(machine.client.standing(), Standing::Settled);
}

/// Whoever asks only to know something can ask the next client. The session is
/// of no use to that as long as there is no answer.
#[test]
fn a_question_keeps_no_client() {
    for (wish, standing) in [
        (Wish::Look, Standing::Settled),
        (Wish::Remove { name: 1 }, Standing::Owes),
    ] {
        for is_wanted in [true, false] {
            let mut machine = Machine::ready(4);
            let slot = machine.ask(wish).unwrap();
            if !is_wanted {
                machine.give_up(slot);
            }
            let is_kept = is_wanted && standing == Standing::Owes;
            assert_eq!(machine.client.standing() == Standing::Owes, is_kept);
            assert_eq!(machine.client.known().unwrap().session, None);
            machine.settle();
            assert_eq!(machine.client.standing(), Standing::Settled);
            assert!(machine.client.known().unwrap().session.is_some());
        }
    }
}

/// Says which one it was if the test fails.
struct Seed(u64);

impl Drop for Seed {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("with EPITAPH_NFS_SEED={}", self.0);
        }
    }
}

/// Callers come, go and die while connections break and the server restarts.
/// In the end the server has open what the callers have open, and nothing else.
fn live_through(seed: u64) {
    let _seed = Seed(seed);
    let mut noise = Noise::new(seed + 1);
    let mut machine = Machine::new(1 + noise.below(6) as u32);
    machine.server.calls_back = noise.below(4) > 0;
    machine.settle();
    let mut open: Vec<(OpenId, u32, u8)> = Vec::new();
    let mut has_lost = false;
    let mut names = 0;
    for _ in 0..300 {
        match noise.below(20) {
            0..=3 => {
                let wish = Wish::Open {
                    owner: noise.below(2) as u64,
                    file: noise.below(4) as u8,
                    access: 1 + noise.below(3) as u32,
                };
                let _ = machine.ask(wish);
            }
            4 | 5 if !open.is_empty() => {
                machine.close(open.swap_remove(noise.below(open.len())));
            }
            6 | 7 if !open.is_empty() => {
                let open = open[noise.below(open.len())].0;
                let _ = machine.ask(Wish::Write { open, offset: 0 });
            }
            8 if noise.below(3) == 0 => {
                let _ = machine.ask(Wish::Remove { name: names });
                names += 1;
            }
            8 if !machine.kept.is_empty() => {
                let slots: Vec<u32> = machine.kept.keys().copied().collect();
                let slot = slots[noise.below(slots.len())];
                if let (_, Wish::Remove { name }, true) = machine.kept[&slot] {
                    let is_removed = machine.server.has_removed(name);
                    let connection = machine.connections;
                    machine.dropped.push((name, connection, is_removed));
                }
                machine.give_up(slot);
            }
            9 if noise.below(4) == 0 => machine.cut(),
            9 if noise.below(20) == 0 => machine.fall_silent(),
            9 if noise.below(20) == 0 => {
                machine.is_refused = true;
                machine.cut();
            }
            9 if noise.below(4) == 0 => machine.is_refused = false,
            // A reply gets lost while the connection stays, or comes twice.
            9 if noise.below(20) == 0 => {
                has_lost |= machine.replies.pop_front().is_some();
            }
            9 if noise.below(4) == 0 => {
                machine.replies.extend(machine.replies.front().cloned());
            }
            10 if noise.below(20) == 0 => {
                machine.server.forget();
                machine.cut();
            }
            10 if noise.below(20) == 0 => {
                machine.limit = [None, Some(SECOND / 4), Some(SECOND)][noise.below(3)];
            }
            10 if noise.below(10) == 0 => {
                // It remembers that another client had a lock in between.
                let mut owners = machine.owners.values();
                machine.server.refuses_locks = owners.any(|owner| owner.is_robbed);
                machine.server.restart();
                machine.cut();
            }
            11 => machine.pass(machine.now + SECOND / 10),
            // A server works at several requests at once, and is done with
            // them in any order.
            12 | 13 => {
                machine.serve_at(noise.below(machine.requests.len()));
            }
            14 if noise.below(10) == 0 => {
                let all = [
                    Status::DELAY,
                    Status::BADSESSION,
                    Status::EXPIRED,
                    Status::SEQ_MISORDERED,
                ];
                machine.server.refuses = Some(all[noise.below(all.len())]);
            }
            14 if noise.below(10) == 0 => machine.server.postpones = noise.below(4),
            14 if noise.below(10) == 0 => {
                machine.server.revoke();
            }
            // Another kernel begins, sooner or later after somebody did
            // something.
            15 if noise.below(8) == 0 => {
                if noise.below(2) == 0 {
                    machine.settle();
                    open.extend(machine.take_ends());
                }
                machine.replace(&mut open);
            }
            16 | 17 => machine.play_with_locks(&mut noise, &open),
            _ => {
                machine.hear_at(noise.below(machine.replies.len()));
            }
        }
        machine.poll();
        machine.check_dropped();
        open.extend(machine.take_ends());
    }
    // Long enough to notice a connection that fell silent. One that lost a
    // reply has to end for that to come.
    machine.is_refused = false;
    if has_lost {
        machine.cut();
    }
    machine.settle();
    machine.check_dropped();
    machine.pass(machine.now + 6 * PATIENCE);
    open.extend(machine.take_ends());
    machine.pass(machine.now + 10 * SECOND);
    machine.check_locks();
    assert!(machine.client.is_ready());
    assert!(machine.kept.is_empty());
    // One whose name was lost with the reply cannot be freed.
    assert!(machine.server.revoked.is_disjoint(&machine.told));
    for (name, _, is_removed) in &machine.dropped {
        assert_eq!(machine.server.has_removed(*name), *is_removed);
    }
    let mut removed = machine.server.removed.clone();
    removed.sort();
    removed.dedup();
    assert_eq!(removed.len(), machine.server.removed.len());
    let mut wanted = BTreeMap::new();
    for (id, access, _) in &open {
        let state = machine.client.state(*id).unwrap();
        *wanted.entry(state).or_insert(0) |= access;
    }
    let held = machine.server.opens.values();
    let held: BTreeMap<StateId, u32> = held
        .map(|held| (held.state.latest(), held.access()))
        .collect();
    assert_eq!(held, wanted);
    assert_eq!(machine.server.outdated, 0);
    for open in open {
        machine.close(open);
    }
    machine.client.leave();
    machine.pass(machine.now + 60 * SECOND);
    assert!(machine.is_finished);
    // A session from before the last one ends with the lease if the request to
    // destroy it was lost.
    let server = &machine.server;
    assert!(!server.sessions.contains_key(&server.created));
    assert!(server.client.is_none() || !server.sessions.is_empty());
}

/// The server takes away what is open at any time, and with the next request
/// the client notices. It does not have to wait until it renews its lease.
fn lose_and_notice(seed: u64) {
    let _seed = Seed(seed);
    let mut noise = Noise::new(seed + 1);
    let mut machine = Machine::ready(2 + noise.below(5) as u32);
    let mut open: Vec<(OpenId, u32, u8)> = Vec::new();
    for _ in 0..60 {
        machine.now += SECOND / 100_000;
        match noise.below(18) {
            0..=3 => {
                let wish = Wish::Open {
                    owner: noise.below(2) as u64,
                    file: noise.below(3) as u8,
                    access: 1 + noise.below(3) as u32,
                };
                let _ = machine.ask(wish);
            }
            4 | 5 if !open.is_empty() => {
                machine.close(open.swap_remove(noise.below(open.len())));
            }
            6 => machine.server.revoke(),
            16 | 17 => machine.play_with_locks(&mut noise, &open),
            7..=10 => {
                machine.serve_at(noise.below(machine.requests.len()));
            }
            _ => {
                machine.hear_at(noise.below(machine.replies.len()));
            }
        }
        machine.poll();
        open.extend(machine.take_ends());
    }
    machine.drain();
    machine.make_it_say();
    machine.check_opens();
    machine.check_locks();
}

#[test]
fn a_loss_is_noticed_at_once() {
    // An owner of locks is gone right before the end, and only then the open.
    lose_and_notice(1_798_535_354_113);
    try_all(lose_and_notice);
}

/// Other cases with each run. `EPITAPH_NFS_SEED` and `EPITAPH_NFS_CASES` say
/// which.
#[test]
fn whatever_happens_both_sides_agree_in_the_end() {
    // A lock is let go after the server restarted twice, before the client has
    // its locks back.
    live_through(1_798_714_499_613);
    try_all(live_through);
}

fn try_all(try_one: fn(u64)) {
    let number = |name| Some(std::env::var(name).ok()?.parse::<u64>().expect(name));
    let time = std::time::SystemTime::UNIX_EPOCH.elapsed().unwrap();
    let first = number("EPITAPH_NFS_SEED").unwrap_or(time.as_millis() as u64);
    let cases = number("EPITAPH_NFS_CASES").unwrap_or(CASES);
    let threads = std::thread::available_parallelism().map_or(1, |count| count.get() as u64);
    std::thread::scope(|scope| {
        for thread in 0..threads.min(cases) {
            let seeds = (first + thread..first + cases).step_by(threads as usize);
            scope.spawn(move || seeds.for_each(try_one));
        }
    });
}
