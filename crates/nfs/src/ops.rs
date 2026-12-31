//! Requests of NFS 4.1 and 4.2 (`COMPOUND4args`). A request is a row of
//! operations that the server carries out up to the first that fails. Most work
//! on its current file, which earlier ones choose.

use crate::{
    attr::{Bitmap, Changes},
    handle::{Handle, StateId},
    locks::Span,
    record,
    rpc::{self, Credential, Target},
    xdr::{Place, Writer, Written, UNIT},
    Result,
};

pub const PROGRAM: u32 = 100_003;
pub const VERSION: u32 = 4;
/// Its only procedure besides 0, which does nothing.
pub const COMPOUND: u32 = 1;

/// Bytes of a verifier: a number that is another one when what it stands for
/// is.
pub type Verifier = [u8; 8];
pub type SessionId = [u8; 16];

/// The number of an operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Operation(pub u32);

macro_rules! operations {
    ($($name:ident = $number:literal,)*) => {
        impl Operation {
            $(pub const $name: Operation = Operation($number);)*
        }
    };
}

operations! {
    ACCESS = 3,
    CLOSE = 4,
    COMMIT = 5,
    CREATE = 6,
    DELEGRETURN = 8,
    GETATTR = 9,
    GETFH = 10,
    LINK = 11,
    LOCK = 12,
    LOCKT = 13,
    LOCKU = 14,
    LOOKUP = 15,
    LOOKUPP = 16,
    NVERIFY = 17,
    OPEN = 18,
    OPEN_DOWNGRADE = 21,
    PUTFH = 22,
    PUTPUBFH = 23,
    PUTROOTFH = 24,
    READ = 25,
    READDIR = 26,
    READLINK = 27,
    REMOVE = 28,
    RENAME = 29,
    RESTOREFH = 31,
    SAVEFH = 32,
    SECINFO = 33,
    SETATTR = 34,
    VERIFY = 37,
    WRITE = 38,
    BACKCHANNEL_CTL = 40,
    BIND_CONN_TO_SESSION = 41,
    EXCHANGE_ID = 42,
    CREATE_SESSION = 43,
    DESTROY_SESSION = 44,
    FREE_STATEID = 45,
    SECINFO_NO_NAME = 52,
    SEQUENCE = 53,
    SET_SSV = 54,
    TEST_STATEID = 55,
    DESTROY_CLIENTID = 57,
    RECLAIM_COMPLETE = 58,
    ILLEGAL = 10044,
}

impl Operation {
    /// Whether it makes, changes or ends something that the server keeps for
    /// the client.
    fn changes_state(self) -> bool {
        matches!(
            self,
            Operation::CLOSE
                | Operation::DELEGRETURN
                | Operation::LOCK
                | Operation::LOCKU
                | Operation::OPEN
                | Operation::OPEN_DOWNGRADE
        )
    }

    /// Whether carrying it out twice is not the same as once. The server has to
    /// keep the reply to such a one for a client that lost it. For an OPEN see
    /// [`Open::is_once`].
    fn is_once(self) -> bool {
        matches!(
            self,
            Operation::CLOSE
                | Operation::CREATE
                | Operation::DELEGRETURN
                | Operation::LINK
                | Operation::LOCK
                | Operation::LOCKU
                | Operation::OPEN_DOWNGRADE
                | Operation::REMOVE
                | Operation::RENAME
                | Operation::SETATTR
                | Operation::FREE_STATEID
                | Operation::RECLAIM_COMPLETE
        )
    }

    /// Whether the server is the same afterwards, so that nothing is lost if
    /// nobody hears the answer.
    fn only_reads(self) -> bool {
        matches!(
            self,
            Operation::ACCESS
                | Operation::GETATTR
                | Operation::GETFH
                | Operation::LOOKUP
                | Operation::LOOKUPP
                | Operation::PUTFH
                | Operation::PUTROOTFH
                | Operation::READ
                | Operation::READDIR
                | Operation::READLINK
                | Operation::RESTOREFH
                | Operation::SAVEFH
                | Operation::SEQUENCE
        )
    }
}

/// What ACCESS asks for and what it grants.
pub mod access {
    pub const READ: u32 = 0x01;
    pub const LOOKUP: u32 = 0x02;
    pub const MODIFY: u32 = 0x04;
    pub const EXTEND: u32 = 0x08;
    pub const DELETE: u32 = 0x10;
    pub const EXECUTE: u32 = 0x20;
}

/// For what a file is opened.
pub mod share {
    pub const READ: u32 = 1;
    pub const WRITE: u32 = 2;
    pub const BOTH: u32 = 3;
    /// With one of the above: the client has no use for a delegation.
    pub const NO_DELEGATION: u32 = 0x400;
}

/// What the client says it can do, and the server what it is, in EXCHANGE_ID.
pub mod exchange {
    pub const SUPPORTS_REFERRALS: u32 = 0x0000_0001;
    pub const NO_PNFS: u32 = 0x0001_0000;
    /// It is about a client that has a session, not a new one.
    pub const UPDATES: u32 = 0x4000_0000;
    /// All that a client may say.
    pub const ASKED: u32 = 0x4007_0103;
    /// The server knows this client from before.
    pub const CONFIRMED: u32 = 0x8000_0000;
}

/// What a session is asked to have, and has.
pub mod session {
    /// Replies are kept across a restart of the server.
    pub const PERSISTS: u32 = 1;
    /// The server calls back over this connection.
    pub const CALLS_BACK: u32 = 2;
}

/// How safe data has to be when the reply to a WRITE comes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stable {
    /// It may be lost up to a COMMIT.
    No = 0,
    /// The data is safe, and what it takes to read it again.
    Data = 1,
    /// All that belongs to the file is safe.
    File = 2,
}

/// What a file is opened for.
#[derive(Clone, Copy, Debug)]
pub struct Open<'a> {
    /// See [`share`].
    pub access: u32,
    /// Tells the openers of a client apart.
    pub owner: &'a [u8],
    /// Makes the file if it is not there.
    pub making: Option<Making<'a>>,
    pub claim: Claim<'a>,
}

impl Open<'_> {
    /// As [`Operation::is_once`]. A file that is opened twice to be read is open
    /// once, and what the second reply names closes it.
    fn is_once(&self) -> bool {
        let only_reads = self.access & share::BOTH == share::READ && self.making.is_none();
        !only_reads || matches!(self.claim, Claim::Previous(_))
    }
}

/// How a file is made.
#[derive(Clone, Copy, Debug)]
pub enum Making<'a> {
    /// One that is there is opened. Of the changes it gets a size of 0 alone.
    IfMissing(&'a Changes),
    /// Fails if it is there. For sessions whose replies persist.
    New(&'a Changes),
    /// Fails if it is there, unless it was made with this verifier: then the
    /// reply was lost and this is the same request.
    Exclusive(Verifier, &'a Changes),
}

/// Which file is opened, and by what right.
#[derive(Clone, Copy, Debug)]
pub enum Claim<'a> {
    /// The one with this name in the current directory.
    Name(&'a [u8]),
    /// The current file.
    Current,
    /// The current file, which was open when the server restarted, with the
    /// delegation that there was.
    Previous(Option<Delegated>),
    /// The current file, by a delegation.
    Delegation(StateId),
}

/// What a delegation lets a client do without asking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delegated {
    Read = 1,
    Write = 2,
}

/// A file that CREATE makes. Regular ones are made by OPEN.
#[derive(Clone, Copy, Debug)]
pub enum New<'a> {
    Directory,
    Link(&'a [u8]),
    /// Major and minor number.
    BlockDevice(u32, u32),
    CharacterDevice(u32, u32),
    Socket,
    Fifo,
}

/// Bytes of a file that are locked. [`Range::TO_END`] as length means all from
/// the start on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    pub start: u64,
    pub len: u64,
}

impl Range {
    pub const TO_END: u64 = u64::MAX;
}

/// How a lock is taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Taking {
    /// Now or not at all.
    Now,
    /// The client will ask again, so the server may call when it is free.
    Waits,
    /// The client had it before the server restarted.
    Back,
}

/// Who takes a lock.
#[derive(Clone, Copy, Debug)]
pub enum Locker<'a> {
    /// One without locks on the file so far, by its open.
    New { open: StateId, owner: &'a [u8] },
    /// One with the state of its locks.
    Known(StateId),
}

/// What the pages of a directory are asked for with.
#[derive(Clone, Copy, Debug)]
pub struct Listing {
    /// Where the last one ended. 0 for the start.
    pub cookie: u64,
    /// As the reply before had it. Zeros at the start.
    pub verifier: Verifier,
    /// How many bytes of names and cookies are wanted.
    pub names: u32,
    /// How long the whole reply may be.
    pub most: u32,
    pub attributes: Bitmap,
}

/// The limits of one direction of a session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Channel {
    pub most_request: u32,
    pub most_reply: u32,
    /// The longest reply that is kept for a client that lost it.
    pub most_kept: u32,
    pub most_operations: u32,
    /// How many requests may be under way.
    pub slots: u32,
}

/// Who the client is.
#[derive(Clone, Copy, Debug)]
pub struct ClientOwner<'a> {
    /// Another one after the client restarted.
    pub verifier: Verifier,
    /// The same after it restarted.
    pub id: &'a [u8],
}

/// The place of a request in a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Turn {
    pub session: SessionId,
    /// One more than that of the request before in the same slot.
    pub sequence: u32,
    pub slot: u32,
    /// The highest slot that has a request.
    pub highest: u32,
}

/// Where SEQUENCE has its arguments: behind them comes whether the server
/// keeps the reply.
const TURN: usize = 16 + 3 * UNIT;

/// Puts a request together.
#[derive(Debug)]
pub struct Compound {
    writer: Writer,
    record: Place,
    count: Place,
    operations: u32,
    turn: Option<usize>,
    is_once: bool,
    changes_state: bool,
    only_reads: bool,
}

/// A request that lacks only its number and its place in a session.
#[derive(Clone, Debug)]
pub struct Request {
    message: Written,
    /// Where the arguments of SEQUENCE are.
    turn: Option<usize>,
    is_once: bool,
    changes_state: bool,
    only_reads: bool,
}

impl Request {
    /// Gives it its number and, if it goes in a session, its place there.
    pub fn address(&mut self, xid: u32, turn: Option<Turn>) {
        // Behind the length of the record.
        self.message.bytes[UNIT..2 * UNIT].copy_from_slice(&xid.to_be_bytes());
        assert_eq!(self.turn.is_some(), turn.is_some());
        let (Some(at), Some(turn)) = (self.turn, turn) else {
            return;
        };
        let bytes = &mut self.message.bytes[at..at + TURN];
        let (session, numbers) = bytes.split_at_mut(turn.session.len());
        session.copy_from_slice(&turn.session);
        let values = [turn.sequence, turn.slot, turn.highest];
        for (place, value) in numbers.as_chunks_mut::<UNIT>().0.iter_mut().zip(values) {
            *place = value.to_be_bytes();
        }
    }

    pub fn message(&self) -> &Written {
        &self.message
    }

    pub fn into_message(self) -> Written {
        self.message
    }

    /// Whether carrying it out twice is not the same as once.
    pub fn is_once(&self) -> bool {
        self.is_once
    }

    /// Whether it makes, changes or ends something that the server keeps for
    /// the client. Such a request has to come to its end without its caller.
    pub fn changes_state(&self) -> bool {
        self.changes_state
    }

    /// Whether nothing is lost if nobody hears the answer.
    pub fn only_reads(&self) -> bool {
        self.only_reads
    }
}

impl Compound {
    /// A request outside any session: one that is about sessions.
    pub fn alone(credential: Credential<'_>, minor: u32) -> Compound {
        Compound::begin(Writer::new(), credential, minor)
    }

    /// A request in a session.
    pub fn new(credential: Credential<'_>, minor: u32) -> Compound {
        Compound::reusing(Writer::new(), credential, minor)
    }

    /// The same in the memory of `writer`, which is empty.
    pub fn reusing(writer: Writer, credential: Credential<'_>, minor: u32) -> Compound {
        let mut compound = Compound::begin(writer, credential, minor);
        compound.operation(Operation::SEQUENCE);
        compound.turn = Some(compound.writer.len());
        compound.writer.raw(&[0; TURN + UNIT]);
        compound
    }

    fn begin(mut writer: Writer, credential: Credential<'_>, minor: u32) -> Compound {
        let record = record::begin(&mut writer);
        let target = Target {
            program: PROGRAM,
            version: VERSION,
            procedure: COMPOUND,
        };
        rpc::call(&mut writer, 0, target, credential);
        // A name of the request, which the server returns and nobody reads.
        writer.opaque(&[]);
        writer.u32(minor);
        let count = writer.later();
        Compound {
            writer,
            record,
            count,
            operations: 0,
            turn: None,
            is_once: false,
            changes_state: false,
            only_reads: true,
        }
    }

    pub fn finish(mut self) -> Result<Request> {
        self.writer.fill(self.count, self.operations);
        let mut message = record::end(self.writer, self.record)?;
        if let Some(at) = self.turn {
            let keeps = u32::from(self.is_once).to_be_bytes();
            message.bytes[at + TURN..][..UNIT].copy_from_slice(&keeps);
        }
        Ok(Request {
            message,
            turn: self.turn,
            is_once: self.is_once,
            changes_state: self.changes_state,
            only_reads: self.only_reads,
        })
    }

    fn operation(&mut self, operation: Operation) -> &mut Writer {
        self.operations += 1;
        self.is_once |= operation.is_once();
        self.changes_state |= operation.changes_state();
        self.only_reads &= operation.only_reads();
        self.writer.u32(operation.0);
        &mut self.writer
    }

    /// Makes the root of the server's files the current one.
    pub fn put_root(&mut self) {
        self.operation(Operation::PUTROOTFH);
    }

    pub fn put(&mut self, handle: &Handle) {
        handle.write(self.operation(Operation::PUTFH));
    }

    /// Keeps the current file as the saved one.
    pub fn save(&mut self) {
        self.operation(Operation::SAVEFH);
    }

    /// Makes the saved file the current one.
    pub fn restore(&mut self) {
        self.operation(Operation::RESTOREFH);
    }

    /// Goes from the current directory to what has this name in it.
    pub fn look_up(&mut self, name: &[u8]) {
        self.operation(Operation::LOOKUP).opaque(name);
    }

    pub fn look_up_parent(&mut self) {
        self.operation(Operation::LOOKUPP);
    }

    pub fn handle(&mut self) {
        self.operation(Operation::GETFH);
    }

    pub fn attributes(&mut self, wanted: Bitmap) {
        wanted.write(self.operation(Operation::GETATTR));
    }

    /// What the one in whose name the request is may do. See [`access`].
    pub fn access(&mut self, wanted: u32) {
        self.operation(Operation::ACCESS).u32(wanted);
    }

    pub fn set_attributes(&mut self, state: StateId, changes: &Changes) {
        let writer = self.operation(Operation::SETATTR);
        state.write(writer);
        changes.write(writer);
    }

    pub fn read_link(&mut self) {
        self.operation(Operation::READLINK);
    }

    pub fn open(&mut self, open: &Open<'_>) {
        self.is_once |= open.is_once();
        let writer = self.operation(Operation::OPEN);
        writer.u32(0);
        writer.u32(open.access);
        // Denies others nothing.
        writer.u32(0);
        write_owner(writer, open.owner);
        writer.bool(open.making.is_some());
        match open.making {
            None => {}
            Some(Making::IfMissing(changes)) => {
                writer.u32(0);
                changes.write(writer);
            }
            Some(Making::New(changes)) => {
                writer.u32(1);
                changes.write(writer);
            }
            Some(Making::Exclusive(verifier, changes)) => {
                writer.u32(3);
                writer.fixed(&verifier);
                changes.write(writer);
            }
        }
        match open.claim {
            Claim::Name(name) => {
                writer.u32(0);
                writer.opaque(name);
            }
            Claim::Previous(delegated) => {
                writer.u32(1);
                writer.u32(delegated.map_or(0, |delegated| delegated as u32));
            }
            Claim::Current => writer.u32(4),
            Claim::Delegation(state) => {
                writer.u32(5);
                state.write(writer);
            }
        }
    }

    /// Leaves an open with less than it had.
    pub fn downgrade(&mut self, open: StateId, access: u32) {
        let writer = self.operation(Operation::OPEN_DOWNGRADE);
        open.write(writer);
        writer.u32(0);
        writer.u32(access);
        writer.u32(0);
    }

    pub fn close(&mut self, open: StateId) {
        let writer = self.operation(Operation::CLOSE);
        writer.u32(0);
        open.write(writer);
    }

    pub fn read(&mut self, state: StateId, offset: u64, count: u32) {
        let writer = self.operation(Operation::READ);
        state.write(writer);
        writer.u64(offset);
        writer.u32(count);
    }

    /// A write of `len` bytes, which whoever sends the request puts in.
    pub fn write(&mut self, state: StateId, offset: u64, stable: Stable, len: usize) {
        let writer = self.operation(Operation::WRITE);
        state.write(writer);
        writer.u64(offset);
        writer.u32(stable as u32);
        writer.data(len);
    }

    /// Has the server make safe what it wrote. A `count` of 0 is all from the
    /// offset on.
    pub fn commit(&mut self, offset: u64, count: u32) {
        let writer = self.operation(Operation::COMMIT);
        writer.u64(offset);
        writer.u32(count);
    }

    /// Makes a file in the current directory, which becomes the current one.
    pub fn create(&mut self, new: New<'_>, name: &[u8], changes: &Changes) {
        let writer = self.operation(Operation::CREATE);
        match new {
            New::Directory => writer.u32(2),
            New::BlockDevice(major, minor) => {
                writer.u32(3);
                writer.u32(major);
                writer.u32(minor);
            }
            New::CharacterDevice(major, minor) => {
                writer.u32(4);
                writer.u32(major);
                writer.u32(minor);
            }
            New::Link(target) => {
                writer.u32(5);
                writer.opaque(target);
            }
            New::Socket => writer.u32(6),
            New::Fifo => writer.u32(7),
        }
        writer.opaque(name);
        changes.write(writer);
    }

    /// Gives the saved file a name in the current directory.
    pub fn link(&mut self, name: &[u8]) {
        self.operation(Operation::LINK).opaque(name);
    }

    pub fn remove(&mut self, name: &[u8]) {
        self.operation(Operation::REMOVE).opaque(name);
    }

    /// From the saved directory to the current one.
    pub fn rename(&mut self, from: &[u8], to: &[u8]) {
        let writer = self.operation(Operation::RENAME);
        writer.opaque(from);
        writer.opaque(to);
    }

    /// Has to be the last operation of its request.
    pub fn list(&mut self, listing: &Listing) {
        let writer = self.operation(Operation::READDIR);
        writer.u64(listing.cookie);
        writer.fixed(&listing.verifier);
        writer.u32(listing.names);
        writer.u32(listing.most);
        listing.attributes.write(writer);
    }

    /// Takes a lock, or fails if another has one in the way.
    pub fn lock(&mut self, span: Span, taking: Taking, locker: Locker<'_>) {
        let writer = self.operation(Operation::LOCK);
        let waits = if taking == Taking::Waits { 2 } else { 0 };
        writer.u32(lock_type(span.is_write) + waits);
        writer.bool(taking == Taking::Back);
        span.range.write(writer);
        match locker {
            Locker::New { open, owner } => {
                writer.bool(true);
                writer.u32(0);
                open.write(writer);
                writer.u32(0);
                write_owner(writer, owner);
            }
            Locker::Known(state) => {
                writer.bool(false);
                state.write(writer);
                writer.u32(0);
            }
        }
    }

    pub fn test_lock(&mut self, range: Range, is_write: bool, owner: &[u8]) {
        let writer = self.operation(Operation::LOCKT);
        writer.u32(lock_type(is_write));
        range.write(writer);
        write_owner(writer, owner);
    }

    pub fn unlock(&mut self, range: Range, state: StateId) {
        let writer = self.operation(Operation::LOCKU);
        // The kind means nothing here, but it has to be one.
        writer.u32(lock_type(false));
        writer.u32(0);
        state.write(writer);
        range.write(writer);
    }

    pub fn return_delegation(&mut self, state: StateId) {
        state.write(self.operation(Operation::DELEGRETURN));
    }

    /// Asks which of these states the server still has.
    pub fn test_states(&mut self, states: &[StateId]) {
        let writer = self.operation(Operation::TEST_STATEID);
        writer.length(states.len());
        states.iter().for_each(|state| state.write(writer));
    }

    /// Tells the server that the client knows that a state is gone.
    pub fn free_state(&mut self, state: StateId) {
        state.write(self.operation(Operation::FREE_STATEID));
    }

    /// Says that the client has taken back all that it had before the server
    /// restarted, or had nothing.
    pub fn reclaim_complete(&mut self) {
        self.operation(Operation::RECLAIM_COMPLETE).bool(false);
    }

    /// Introduces the client. See [`exchange`] for the flags.
    pub fn exchange_id(&mut self, owner: &ClientOwner<'_>, flags: u32) {
        let writer = self.operation(Operation::EXCHANGE_ID);
        writer.fixed(&owner.verifier);
        writer.opaque(owner.id);
        writer.u32(flags);
        // Protects its state by nothing but its number.
        writer.u32(0);
        // Says nothing of which program it is.
        writer.length(0);
    }

    /// Opens a session, or the first one and with it the client itself. See
    /// [`session`] for the flags. Calls back come for `program`.
    pub fn create_session(
        &mut self,
        client: u64,
        sequence: u32,
        flags: u32,
        [fore, back]: [&Channel; 2],
        program: u32,
    ) {
        let writer = self.operation(Operation::CREATE_SESSION);
        writer.u64(client);
        writer.u32(sequence);
        writer.u32(flags);
        fore.write(writer);
        back.write(writer);
        writer.u32(program);
        // The server calls in nobody's name.
        writer.length(1);
        writer.u32(rpc::AUTH_NONE);
    }

    pub fn destroy_session(&mut self, session: &SessionId) {
        self.operation(Operation::DESTROY_SESSION).fixed(session);
    }

    pub fn destroy_client(&mut self, client: u64) {
        self.operation(Operation::DESTROY_CLIENTID).u64(client);
    }

    /// Has a new connection belong to a session, for requests and, if the
    /// server likes, for calls back.
    pub fn bind_connection(&mut self, session: &SessionId, calls_back: bool) {
        let writer = self.operation(Operation::BIND_CONN_TO_SESSION);
        writer.fixed(session);
        writer.u32(if calls_back { 3 } else { 1 });
        // Not over RDMA.
        writer.bool(false);
    }
}

/// The number in front is that of the client. In a session the server knows it.
fn write_owner(writer: &mut Writer, owner: &[u8]) {
    writer.u64(0);
    writer.opaque(owner);
}

/// The two that follow are for a client that will ask again if it does not get
/// the lock.
fn lock_type(is_write: bool) -> u32 {
    if is_write {
        2
    } else {
        1
    }
}

impl Range {
    fn write(&self, writer: &mut Writer) {
        writer.u64(self.start);
        writer.u64(self.len);
    }
}

impl Channel {
    pub fn write(&self, writer: &mut Writer) {
        // No padding in front of data, which is for RDMA as is the last one.
        writer.u32(0);
        writer.u32(self.most_request);
        writer.u32(self.most_reply);
        writer.u32(self.most_kept);
        writer.u32(self.most_operations);
        writer.u32(self.slots);
        writer.length(0);
    }
}
