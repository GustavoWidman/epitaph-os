//! What a server answers to a request (`COMPOUND4res`). The operations are
//! read in the order in which the request has them.

use crate::{
    attr::{Attributes, Bitmap, Filesystem},
    handle::{Handle, StateId},
    ops::{session, Channel, Delegated, Operation, Range, SessionId, Stable, Verifier},
    status::{Failure, Status},
    xdr::{Reader, View},
    Error, Result,
};

/// The longest name of a request that a server sends back. Those of this
/// client have none.
pub(crate) const MOST_TAG: usize = 1024;
/// The longest name of a file.
pub const MOST_NAME: usize = 255;
/// The longest target of a link.
pub const MOST_TARGET: usize = 4096;
/// The longest name of an owner, a server or a scope (`NFS4_OPAQUE_LIMIT`).
pub(crate) const MOST_OPAQUE: usize = 1024;

pub type Answer<T> = core::result::Result<T, Failure>;

/// The results of the operations that the server carried out, the last of
/// which may have failed.
#[derive(Clone, Debug)]
pub struct Answers<'a> {
    reader: Reader<'a>,
    /// That of the last one.
    status: Status,
    left: usize,
}

impl<'a> Answers<'a> {
    pub fn read(mut reader: Reader<'a>) -> Result<Answers<'a>> {
        let status = Status::read(&mut reader)?;
        reader.opaque(MOST_TAG)?;
        // Each has its number and its status.
        let left = reader.count(8)?;
        Ok(Answers {
            reader,
            status,
            left,
        })
    }

    /// How the request ended.
    pub fn status(&self) -> Status {
        self.status
    }

    /// Goes to the result of the next operation, which has to be this one, and
    /// returns its status.
    fn begin(&mut self, operation: Operation) -> Answer<Status> {
        if self.left == 0 {
            // The server stopped before it.
            return Err(match self.status {
                Status::OK => Error::Garbled.into(),
                status => status.into(),
            });
        }
        self.left -= 1;
        let number = Operation(self.reader.u32()?);
        let status = Status::read(&mut self.reader)?;
        if status != Status::OK {
            // Nothing comes after one that failed.
            if self.left != 0 || status != self.status {
                return Err(Error::Garbled.into());
            }
        }
        match number {
            _ if number == operation => Ok(status),
            Operation::ILLEGAL if status != Status::OK => Err(status.into()),
            _ => Err(Error::Garbled.into()),
        }
    }

    /// The same for one that has no result if it failed.
    fn next(&mut self, operation: Operation) -> Answer<&mut Reader<'a>> {
        match self.begin(operation)? {
            Status::OK => Ok(&mut self.reader),
            status => Err(status.into()),
        }
    }

    /// The result of an operation that has nothing to say but that it went
    /// well.
    pub fn done(&mut self, operation: Operation) -> Answer<()> {
        self.next(operation).map(drop)
    }

    pub fn sequence(&mut self) -> Answer<Sequenced> {
        let reader = self.next(Operation::SEQUENCE)?;
        Ok(Sequenced {
            session: reader.fixed()?,
            sequence: reader.u32()?,
            slot: reader.u32()?,
            highest: reader.u32()?,
            target: reader.u32()?,
            flags: reader.u32()?,
        })
    }

    pub fn handle(&mut self) -> Answer<Handle> {
        let handle = Handle::read(self.next(Operation::GETFH)?)?;
        match handle == Handle::NONE {
            true => Err(Error::Garbled.into()),
            false => Ok(handle),
        }
    }

    pub fn attributes(&mut self) -> Answer<Attributes> {
        Ok(Attributes::read(self.next(Operation::GETATTR)?)?)
    }

    pub fn filesystem(&mut self) -> Answer<Filesystem> {
        Ok(Filesystem::read(self.next(Operation::GETATTR)?)?)
    }

    pub fn access(&mut self) -> Answer<Access> {
        let reader = self.next(Operation::ACCESS)?;
        Ok(Access {
            known: reader.u32()?,
            granted: reader.u32()?,
        })
    }

    /// Returns which attributes were set.
    pub fn set_attributes(&mut self) -> Answer<Bitmap> {
        let status = self.begin(Operation::SETATTR)?;
        let set = Bitmap::read(&mut self.reader)?;
        match status {
            Status::OK => Ok(set),
            _ => Err(status.into()),
        }
    }

    pub fn read_link(&mut self) -> Answer<View<'a>> {
        let target = self.next(Operation::READLINK)?.opaque(MOST_TARGET)?;
        match target.is_empty() || target.slices().any(|slice| slice.contains(&0)) {
            true => Err(Error::Garbled.into()),
            false => Ok(target),
        }
    }

    pub fn open(&mut self) -> Answer<Opened> {
        let reader = self.next(Operation::OPEN)?;
        Ok(Opened {
            state: StateId::read(reader)?,
            directory: Change::read(reader)?,
            flags: reader.u32()?,
            set: Bitmap::read(reader)?,
            delegation: Delegation::read(reader)?,
        })
    }

    pub fn downgrade(&mut self) -> Answer<StateId> {
        Ok(StateId::read(self.next(Operation::OPEN_DOWNGRADE)?)?)
    }

    /// The state that is left of an open is one that nothing may use.
    pub fn close(&mut self) -> Answer<()> {
        StateId::read(self.next(Operation::CLOSE)?)?;
        Ok(())
    }

    /// The answer to a read of `count` bytes.
    pub fn data(&mut self, count: u32) -> Answer<Data<'a>> {
        let reader = self.next(Operation::READ)?;
        Ok(Data {
            is_end: reader.bool()?,
            bytes: reader.opaque(count as usize)?,
        })
    }

    /// The answer to a write of `count` bytes.
    pub fn written(&mut self, count: u32) -> Answer<Stored> {
        let reader = self.next(Operation::WRITE)?;
        let stored = Stored {
            count: reader.u32()?,
            stable: Stable::read(reader)?,
            verifier: reader.fixed()?,
        };
        match stored.count <= count {
            true => Ok(stored),
            false => Err(Error::Garbled.into()),
        }
    }

    pub fn commit(&mut self) -> Answer<Verifier> {
        Ok(self.next(Operation::COMMIT)?.fixed()?)
    }

    /// Returns the change of the directory, and which attributes were set.
    pub fn create(&mut self) -> Answer<(Change, Bitmap)> {
        let reader = self.next(Operation::CREATE)?;
        Ok((Change::read(reader)?, Bitmap::read(reader)?))
    }

    pub fn link(&mut self) -> Answer<Change> {
        Ok(Change::read(self.next(Operation::LINK)?)?)
    }

    pub fn remove(&mut self) -> Answer<Change> {
        Ok(Change::read(self.next(Operation::REMOVE)?)?)
    }

    /// Returns the change of the old directory and that of the new one.
    pub fn rename(&mut self) -> Answer<(Change, Change)> {
        let reader = self.next(Operation::RENAME)?;
        Ok((Change::read(reader)?, Change::read(reader)?))
    }

    /// The entries of a directory, which come last.
    pub fn list(mut self) -> Answer<Entries<'a>> {
        let verifier = self.next(Operation::READDIR)?.fixed()?;
        if self.left != 0 {
            return Err(Error::Garbled.into());
        }
        Ok(Entries {
            verifier,
            reader: self.reader,
            has_any: false,
            end: None,
        })
    }

    pub fn lock(&mut self) -> Answer<Locked<'a>> {
        match self.begin(Operation::LOCK)? {
            Status::OK => Ok(Locked::Granted(StateId::read(&mut self.reader)?)),
            Status::DENIED => Ok(Locked::Denied(Holder::read(&mut self.reader)?)),
            status => Err(status.into()),
        }
    }

    /// Returns who has a lock in the way.
    pub fn test_lock(&mut self) -> Answer<Option<Holder<'a>>> {
        match self.begin(Operation::LOCKT)? {
            Status::OK => Ok(None),
            Status::DENIED => Ok(Some(Holder::read(&mut self.reader)?)),
            status => Err(status.into()),
        }
    }

    pub fn unlock(&mut self) -> Answer<StateId> {
        Ok(StateId::read(self.next(Operation::LOCKU)?)?)
    }

    /// What the server says of `count` states, in the order of the request.
    pub fn test_states(&mut self, count: usize) -> Answer<impl Iterator<Item = Status> + 'a> {
        let reader = self.next(Operation::TEST_STATEID)?;
        if reader.count(4)? != count {
            return Err(Error::Garbled.into());
        }
        let mut states = Reader::from(reader.raw(count * 4)?);
        Ok((0..count).map_while(move |_| Status::read(&mut states).ok()))
    }

    pub fn exchange_id(&mut self) -> Answer<Server<'a>> {
        let reader = self.next(Operation::EXCHANGE_ID)?;
        let client = reader.u64()?;
        let sequence = reader.u32()?;
        let flags = reader.u32()?;
        // The client asked for no protection of its state.
        if reader.u32()? != 0 {
            return Err(Error::Garbled.into());
        }
        let server = Server {
            client,
            sequence,
            flags,
            minor_id: reader.u64()?,
            major_id: reader.opaque(MOST_OPAQUE)?,
            scope: reader.opaque(MOST_OPAQUE)?,
        };
        // Which program it is, and of when.
        match reader.u32()? {
            0 => {}
            1 => {
                reader.opaque(MOST_OPAQUE)?;
                reader.opaque(MOST_OPAQUE)?;
                reader.raw(12)?;
            }
            _ => return Err(Error::Garbled.into()),
        }
        Ok(server)
    }

    pub fn create_session(&mut self) -> Answer<Session> {
        let reader = self.next(Operation::CREATE_SESSION)?;
        let created = Session {
            id: reader.fixed()?,
            sequence: reader.u32()?,
            flags: reader.u32()?,
            fore: Channel::read(reader)?,
            back: Channel::read(reader)?,
        };
        let calls_back = created.flags & session::CALLS_BACK != 0;
        match created.fore.is_usable() && (created.back.is_usable() || !calls_back) {
            true => Ok(created),
            false => Err(Error::Garbled.into()),
        }
    }

    /// Returns whether the server calls back over the connection.
    pub fn bind_connection(&mut self, session: &SessionId) -> Answer<bool> {
        let reader = self.next(Operation::BIND_CONN_TO_SESSION)?;
        let bound: SessionId = reader.fixed()?;
        let direction = reader.u32()?;
        let is_rdma = reader.bool()?;
        // One that is for calls back alone was not asked for.
        match (bound == *session && !is_rdma, direction) {
            (true, 1) => Ok(false),
            (true, 3) => Ok(true),
            _ => Err(Error::Garbled.into()),
        }
    }
}

/// How a request found its session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sequenced {
    pub session: SessionId,
    pub sequence: u32,
    pub slot: u32,
    /// The highest slot that the server takes.
    pub highest: u32,
    /// The highest one that it would like the client to use.
    pub target: u32,
    /// See [`lost`].
    pub flags: u32,
}

/// What a server says with each request of the client's state.
pub mod lost {
    pub const NO_CALLS_BACK: u32 = 0x001;
    /// The lease ended, and with it all state.
    pub const ALL: u32 = 0x008;
    /// The lease ended, and with it some of the state.
    pub const SOME: u32 = 0x010;
    pub const BY_ADMINISTRATOR: u32 = 0x020;
    /// Delegations that the client did not return when it was asked to.
    pub const DELEGATIONS: u32 = 0x040;
    pub const MOVED: u32 = 0x080;
    /// The server restarted, and the client may take back what it had.
    pub const RESTARTED: u32 = 0x100;
    pub const NO_CALLS_BACK_IN_SESSION: u32 = 0x200;
    pub const CALLS_BACK_FAIL: u32 = 0x400;
}

/// Of what was asked for, what the server knows about and what it grants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Access {
    pub known: u32,
    pub granted: u32,
}

/// What an operation made of a directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Change {
    /// Nothing else changed it between the two numbers.
    pub is_atomic: bool,
    pub before: u64,
    pub after: u64,
}

impl Change {
    fn read(reader: &mut Reader<'_>) -> Result<Change> {
        Ok(Change {
            is_atomic: reader.bool()?,
            before: reader.u64()?,
            after: reader.u64()?,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Opened {
    pub state: StateId,
    /// Means something only where the file was opened by its name.
    pub directory: Change,
    /// See [`opened`].
    pub flags: u32,
    /// Which attributes a new file got.
    pub set: Bitmap,
    pub delegation: Option<Delegation>,
}

/// What a server says of an open.
pub mod opened {
    /// Its locks are those of POSIX.
    pub const POSIX_LOCKS: u32 = 0x04;
    /// The file stays while it is open, even without a name.
    pub const KEEPS_UNLINKED: u32 = 0x08;
    /// It may call back when a lock is free.
    pub const MAY_NOTIFY_LOCK: u32 = 0x20;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delegation {
    pub state: StateId,
    pub kind: Delegated,
    /// The server wants it back already.
    pub is_recalled: bool,
}

impl Delegation {
    fn read(reader: &mut Reader<'_>) -> Result<Option<Delegation>> {
        let kind = match reader.u32()? {
            0 => return Ok(None),
            1 => Delegated::Read,
            2 => Delegated::Write,
            3 => {
                // Why there is none. For two of the reasons it says whether
                // one may come later.
                if matches!(reader.u32()?, 1 | 2) {
                    reader.bool()?;
                }
                return Ok(None);
            }
            _ => return Err(Error::Garbled),
        };
        let state = StateId::read(reader)?;
        let is_recalled = reader.bool()?;
        if kind == Delegated::Write {
            // How much may be written before the client has to ask for room: a
            // size, or a number of blocks and the size of one.
            if !matches!(reader.u32()?, 1 | 2) {
                return Err(Error::Garbled);
            }
            reader.u64()?;
        }
        // Who needs no ACCESS: type, flags, mask and name.
        reader.raw(12)?;
        reader.opaque(MOST_OPAQUE)?;
        Ok(Some(Delegation {
            state,
            kind,
            is_recalled,
        }))
    }
}

/// Bytes of a file.
#[derive(Clone, Copy, Debug)]
pub struct Data<'a> {
    /// The file ends behind them.
    pub is_end: bool,
    pub bytes: View<'a>,
}

/// What a write came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stored {
    pub count: u32,
    pub stable: Stable,
    /// Another one than before means that the server restarted, and what it had
    /// not made safe is gone.
    pub verifier: Verifier,
}

impl Stable {
    pub fn read(reader: &mut Reader<'_>) -> Result<Stable> {
        match reader.u32()? {
            0 => Ok(Stable::No),
            1 => Ok(Stable::Data),
            2 => Ok(Stable::File),
            _ => Err(Error::Garbled),
        }
    }
}

/// Reads the entries of a directory.
#[derive(Clone, Debug)]
pub struct Entries<'a> {
    pub verifier: Verifier,
    reader: Reader<'a>,
    has_any: bool,
    /// Whether the directory ends behind them, once they have been read.
    end: Option<bool>,
}

/// A reader of a directory counts `.` and `..` before the names of the server,
/// so the cookies have to leave room for two more.
pub const MOST_COOKIE: u64 = u64::MAX - 2;

#[derive(Clone, Copy, Debug)]
pub struct Entry<'a> {
    /// Where the next listing goes on. No more than [`MOST_COOKIE`].
    pub cookie: u64,
    /// One that a file can have.
    pub name: View<'a>,
    pub attributes: Attributes,
}

impl<'a> Entries<'a> {
    /// The next one, or `None` behind the last.
    pub fn read(&mut self) -> Result<Option<Entry<'a>>> {
        if self.end.is_some() {
            return Ok(None);
        }
        if !self.reader.bool()? {
            let is_end = self.reader.bool()?;
            // Whoever asks again after nothing gets nothing again.
            if !self.has_any && !is_end {
                return Err(Error::Garbled);
            }
            self.end = Some(is_end);
            return Ok(None);
        }
        self.has_any = true;
        let cookie = self.reader.u64()?;
        let name = self.reader.opaque(MOST_NAME)?;
        if !is_name(name) || cookie > MOST_COOKIE {
            return Err(Error::Garbled);
        }
        Ok(Some(Entry {
            cookie,
            name,
            attributes: Attributes::read(&mut self.reader)?,
        }))
    }

    /// Whether the directory ends here. `false` until all have been read.
    pub fn is_end(&self) -> bool {
        self.end == Some(true)
    }
}

/// Whether a file can have this name.
fn is_name(name: View<'_>) -> bool {
    let is_dots = name.len() <= 2 && name.slices().flatten().all(|&byte| byte == b'.');
    let mut bytes = name.slices().flatten();
    !is_dots && !bytes.any(|&byte| byte == 0 || byte == b'/')
}

/// What came of asking for a lock.
#[derive(Clone, Copy, Debug)]
pub enum Locked<'a> {
    Granted(StateId),
    Denied(Holder<'a>),
}

/// Who has a lock in the way of another.
#[derive(Clone, Copy, Debug)]
pub struct Holder<'a> {
    pub range: Range,
    pub is_write: bool,
    pub client: u64,
    pub owner: View<'a>,
}

impl<'a> Holder<'a> {
    fn read(reader: &mut Reader<'a>) -> Result<Holder<'a>> {
        Ok(Holder {
            range: Range {
                start: reader.u64()?,
                len: reader.u64()?,
            },
            is_write: match reader.u32()? {
                1 | 3 => false,
                2 | 4 => true,
                _ => return Err(Error::Garbled),
            },
            client: reader.u64()?,
            owner: reader.opaque(MOST_OPAQUE)?,
        })
    }
}

/// Who the server is, and what it calls the client.
#[derive(Clone, Copy, Debug)]
pub struct Server<'a> {
    pub client: u64,
    /// For the first session.
    pub sequence: u32,
    /// See [`exchange`](crate::ops::exchange).
    pub flags: u32,
    /// Two addresses with the same names belong to one server.
    pub minor_id: u64,
    pub major_id: View<'a>,
    /// State that one server gave means something to all in its scope.
    pub scope: View<'a>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Session {
    pub id: SessionId,
    pub sequence: u32,
    /// See [`session`](crate::ops::session).
    pub flags: u32,
    pub fore: Channel,
    /// Says nothing if the server does not call back.
    pub back: Channel,
}

impl Channel {
    pub fn read(reader: &mut Reader<'_>) -> Result<Channel> {
        reader.u32()?;
        let channel = Channel {
            most_request: reader.u32()?,
            most_reply: reader.u32()?,
            most_kept: reader.u32()?,
            most_operations: reader.u32()?,
            slots: reader.u32()?,
        };
        // Something for RDMA.
        match reader.u32()? {
            0 => {}
            1 => drop(reader.u32()?),
            _ => return Err(Error::Garbled),
        }
        Ok(channel)
    }

    /// Whether anything can be sent over it.
    fn is_usable(&self) -> bool {
        self.slots > 0 && self.most_operations > 0
    }
}
