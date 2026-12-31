//! What a client asks for (`COMPOUND4args`): a row of operations, read one at a
//! time. How long the row is and what is in it is up to the client, so nothing
//! is taken for true before it is there.

use nfs::{
    attr::{Attribute, Bitmap, Changes},
    handle::{Handle, StateId},
    locks::Span,
    ops::{share, Channel, Listing, Operation, Range, SessionId, Stable, Turn, Verifier},
    rpc::{AUTH_NONE, AUTH_SYS},
    xdr::{Reader, View},
    Error,
};

use crate::{limits, Outcome, Status};

/// The newest minor version. The oldest is 1.
pub const NEWEST_MINOR: u32 = 2;

/// Bytes of the longest name of a file.
pub const NAME_MAX: usize = 255;
/// Bytes of the longest path that a link leads to.
pub const TARGET_MAX: usize = 4095;

/// Operations that a version has are up to this one.
const LAST_IN_1: u32 = 58;
/// With the extended attributes of RFC 8276.
const LAST_IN_2: u32 = 75;
const FIRST: u32 = 3;

/// The most of a credential that the server is to call back with.
const MOST_CALLBACK_CREDENTIALS: usize = 8;
const RPCSEC_GSS: u32 = 6;

/// A request without what its operations are.
#[derive(Clone, Debug)]
pub struct Request<'a> {
    /// The client's name for it, which goes back with the answer.
    pub tag: View<'a>,
    pub minor: u32,
    /// How many operations it says it has.
    pub count: u32,
    operations: Reader<'a>,
}

impl<'a> Request<'a> {
    /// An error if not even this much is there.
    pub fn read(mut reader: Reader<'a>) -> Result<Request<'a>, Error> {
        Ok(Request {
            tag: reader.opaque(limits::TAG)?,
            minor: reader.u32()?,
            count: reader.u32()?,
            operations: reader,
        })
    }

    /// The next operation. It is illegal if there is none left, and an error if
    /// what it needs is not there or makes no sense. After either there is no
    /// way to go on.
    pub fn operation(&mut self) -> (Operation, Outcome<Arguments<'a>>) {
        let last = if self.minor < NEWEST_MINOR {
            LAST_IN_1
        } else {
            LAST_IN_2
        };
        match self.operations.u32() {
            Err(_) => (Operation::ILLEGAL, Err(Status::BADXDR)),
            Ok(number) if (FIRST..=last).contains(&number) => {
                let operation = Operation(number);
                let arguments = Arguments::read(operation, &mut self.operations);
                (operation, arguments)
            }
            Ok(_) => (Operation::ILLEGAL, Err(Status::OP_ILLEGAL)),
        }
    }

    /// The bytes that no operation has taken.
    pub fn left(&self) -> usize {
        self.operations.left()
    }

    /// Tells it from others of the same client: the bytes of its operations up
    /// to `most` of them.
    pub fn start(&self, most: usize) -> View<'a> {
        let mut reader = self.operations.clone();
        let count = reader.left().min(most);
        // There are as many.
        reader.raw(count).unwrap_or(View::new(&[]))
    }
}

/// The name of a file as it arrived.
#[derive(Clone, Copy, Debug)]
pub struct Name<'a>(View<'a>);

impl<'a> Name<'a> {
    /// Its bytes in one piece, which `place` is for.
    pub fn copy_to<'b>(&self, place: &'b mut [u8; NAME_MAX]) -> &'b [u8] {
        let Some(place) = place.get_mut(..self.0.len()) else {
            return &[];
        };
        self.0.copy_to(place);
        place
    }

    /// One that a file can have. Whether it is UTF-8 is not asked.
    fn read(view: View<'a>) -> Outcome<Name<'a>> {
        if view.is_empty() {
            return Err(Status::INVAL);
        }
        if view.len() > NAME_MAX {
            return Err(Status::NAMETOOLONG);
        }
        let name = Name(view);
        let mut place = [0; NAME_MAX];
        let bytes = name.copy_to(&mut place);
        let is_bad =
            matches!(bytes, b"." | b"..") || bytes.iter().any(|byte| matches!(byte, 0 | b'/'));
        match is_bad {
            true => Err(Status::BADNAME),
            false => Ok(name),
        }
    }
}

/// How a client says who it is.
#[derive(Clone, Copy, Debug)]
pub struct Introduction<'a> {
    /// Another one after it restarted.
    pub verifier: Verifier,
    /// The same after it restarted.
    pub name: View<'a>,
    /// See [`exchange`](nfs::ops::exchange).
    pub flags: u32,
    /// Whether its state is to be protected by more than its number.
    pub protection: Protection,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protection {
    None,
    /// By the credential of its machine.
    Machine,
    /// By a secret that both sides know.
    Secret,
}

/// The session that a client wants.
#[derive(Clone, Copy, Debug)]
pub struct NewSession {
    pub client: u64,
    pub sequence: u32,
    /// See [`session`](nfs::ops::session).
    pub flags: u32,
    pub fore: Channel,
    pub back: Channel,
    /// The program that calls back are for.
    pub program: u32,
}

/// The directions that a connection is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Directions {
    pub fore: bool,
    pub back: bool,
    /// Whether one of two is enough.
    pub or_less: bool,
}

/// A file that is to be opened.
#[derive(Clone, Copy, Debug)]
pub struct Opening<'a> {
    /// See [`share`].
    pub access: u32,
    /// What others may not do.
    pub deny: u32,
    pub owner: View<'a>,
    /// Makes the file. The claim is a name then.
    pub making: Option<Making>,
    pub claim: Claim<'a>,
}

/// How a file is made.
#[derive(Clone, Copy, Debug)]
pub enum Making {
    /// One that is there is opened. Of the changes it gets a size of 0 alone.
    IfMissing(Changes),
    /// Fails if it is there.
    New(Changes),
    /// Fails if it is there, unless it was made with this verifier. The changes
    /// have no times.
    Exclusive(Verifier, Changes),
}

/// Which file is opened, and by what right.
#[derive(Clone, Copy, Debug)]
pub enum Claim<'a> {
    /// The one with this name in the current directory.
    Name(Name<'a>),
    /// The current file.
    Current,
    /// The current file, which was open when the server restarted.
    Previous,
    /// By a delegation.
    Delegation(StateId),
}

/// A file that CREATE makes. Regular ones are made by OPEN.
#[derive(Clone, Copy, Debug)]
pub enum NewFile<'a> {
    Directory,
    /// One that leads to this path, which is not empty.
    Link(View<'a>),
    /// Major and minor number.
    BlockDevice(u32, u32),
    CharacterDevice(u32, u32),
    Socket,
    Fifo,
}

/// Who asks for a lock.
#[derive(Clone, Copy, Debug)]
pub enum Asking<'a> {
    /// One that has none on the file yet, by this open.
    New {
        open: StateId,
        owner: View<'a>,
    },
    Known(StateId),
}

/// The states that a client asks about.
#[derive(Clone, Debug)]
pub struct States<'a> {
    reader: Reader<'a>,
    pub count: usize,
}

impl Iterator for States<'_> {
    type Item = StateId;

    fn next(&mut self) -> Option<StateId> {
        StateId::read(&mut self.reader).ok()
    }
}

/// An operation with its arguments.
#[derive(Clone, Debug)]
pub enum Arguments<'a> {
    Access(u32),
    Close(StateId),
    Create {
        new: NewFile<'a>,
        name: Name<'a>,
        changes: Changes,
    },
    GetAttributes(Bitmap),
    GetHandle,
    /// Gives the saved file this name in the current directory.
    Link(Name<'a>),
    Lock {
        asking: Asking<'a>,
        span: Span,
        /// The client had it before the server restarted.
        is_reclaim: bool,
    },
    TestLock {
        span: Span,
        owner: View<'a>,
    },
    Unlock {
        state: StateId,
        range: Range,
    },
    LookUp(Name<'a>),
    LookUpParent,
    /// Goes on if the file has these, or if it has not all of them.
    Compare {
        wants_same: bool,
        attributes: Bitmap,
        /// Has attributes that mean nothing here.
        has_more: bool,
        values: View<'a>,
    },
    Open(Opening<'a>),
    PutHandle(Handle),
    PutRoot,
    Read {
        state: StateId,
        offset: u64,
        count: u32,
    },
    List(Listing),
    ReadLink,
    Remove(Name<'a>),
    /// From the saved directory to the current one.
    Rename {
        from: Name<'a>,
        to: Name<'a>,
    },
    Restore,
    Save,
    /// How to come to a file with this name.
    Security(Name<'a>),
    /// How to come to the current file, or to the directory that it is in.
    SecurityHere {
        of_parent: bool,
    },
    SetAttributes {
        state: StateId,
        changes: Changes,
    },
    /// Has what was written be safe. A count of 0 is all from the offset on.
    Commit {
        offset: u64,
        count: u32,
    },
    /// Leaves an open with less than it had.
    Downgrade {
        state: StateId,
        access: u32,
        deny: u32,
    },
    Write {
        state: StateId,
        offset: u64,
        stable: Stable,
        data: View<'a>,
    },
    CallBackBy(u32),
    BindConnection(SessionId, Directions),
    Introduce(Introduction<'a>),
    CreateSession(NewSession),
    DestroySession(SessionId),
    FreeState(StateId),
    Sequence(Turn, bool),
    TestStates(States<'a>),
    DestroyClient(u64),
    ReclaimComplete {
        one_filesystem: bool,
    },
    /// One that ends here with this, whatever it says.
    Refused(Status),
}

impl<'a> Arguments<'a> {
    fn read(operation: Operation, reader: &mut Reader<'a>) -> Outcome<Arguments<'a>> {
        match read(operation, reader) {
            Ok(arguments) => arguments,
            Err(Error::Garbled) => Err(Status::BADXDR),
            Err(Error::NoMemory) => Err(Status::DELAY),
        }
    }
}

/// The outer error is one of the form, the inner one of the meaning.
type Read<T> = Result<Outcome<T>, Error>;

fn read<'a>(operation: Operation, reader: &mut Reader<'a>) -> Read<Arguments<'a>> {
    Ok(Ok(match operation {
        Operation::ACCESS => Arguments::Access(reader.u32()?),
        Operation::CLOSE => {
            // A number that sessions have taken the place of.
            reader.u32()?;
            Arguments::Close(StateId::read(reader)?)
        }
        Operation::COMMIT => Arguments::Commit {
            offset: reader.u64()?,
            count: reader.u32()?,
        },
        Operation::CREATE => return read_creation(reader),
        Operation::GETATTR => Arguments::GetAttributes(Bitmap::read(reader)?),
        Operation::GETFH => Arguments::GetHandle,
        Operation::LINK => return read_name(reader).map(|name| name.map(Arguments::Link)),
        Operation::LOCK => return read_lock(reader),
        Operation::LOCKT => {
            let is_write = read_lock_type(reader)?;
            let range = read_range(reader)?;
            // The client's own number, which its session says already.
            reader.u64()?;
            let owner = reader.opaque(limits::NAME)?;
            return Ok(range.map(|range| Arguments::TestLock {
                span: Span { range, is_write },
                owner,
            }));
        }
        Operation::LOCKU => {
            // Of what kind it was, and a number that sessions have taken the place
            // of.
            read_lock_type(reader)?;
            reader.u32()?;
            let state = StateId::read(reader)?;
            return Ok(read_range(reader)?.map(|range| Arguments::Unlock { state, range }));
        }
        Operation::LOOKUP => return read_name(reader).map(|name| name.map(Arguments::LookUp)),
        Operation::LOOKUPP => Arguments::LookUpParent,
        Operation::VERIFY => read_comparison(reader, true)?,
        Operation::NVERIFY => read_comparison(reader, false)?,
        Operation::OPEN => return read_opening(reader),
        Operation::OPEN_DOWNGRADE => {
            let state = StateId::read(reader)?;
            // A number that sessions have taken the place of.
            reader.u32()?;
            let (access, deny) = (reader.u32()?, reader.u32()?);
            if access == 0 || access > share::BOTH || deny > share::BOTH {
                return Ok(Err(Status::INVAL));
            }
            Arguments::Downgrade {
                state,
                access,
                deny,
            }
        }
        Operation::PUTFH => Arguments::PutHandle(Handle::read(reader)?),
        // There is no public file but the root.
        Operation::PUTPUBFH | Operation::PUTROOTFH => Arguments::PutRoot,
        Operation::READ => Arguments::Read {
            state: StateId::read(reader)?,
            offset: reader.u64()?,
            count: reader.u32()?,
        },
        Operation::READDIR => Arguments::List(Listing {
            cookie: reader.u64()?,
            verifier: reader.fixed()?,
            names: reader.u32()?,
            most: reader.u32()?,
            attributes: Bitmap::read(reader)?,
        }),
        Operation::READLINK => Arguments::ReadLink,
        Operation::REMOVE => return read_name(reader).map(|name| name.map(Arguments::Remove)),
        Operation::RENAME => {
            let (from, to) = (read_name(reader)?, read_name(reader)?);
            return Ok(from.and_then(|from| to.map(|to| Arguments::Rename { from, to })));
        }
        Operation::RESTOREFH => Arguments::Restore,
        Operation::SAVEFH => Arguments::Save,
        Operation::SECINFO => return read_name(reader).map(|name| name.map(Arguments::Security)),
        Operation::SECINFO_NO_NAME => match reader.u32()? {
            0 => Arguments::SecurityHere { of_parent: false },
            1 => Arguments::SecurityHere { of_parent: true },
            _ => return Err(Error::Garbled),
        },
        Operation::SETATTR => {
            let state = StateId::read(reader)?;
            let changes = Changes::read(reader)?;
            return Ok(changes.and_then(|changes| match changes.mode_and_umask {
                // Only a new file has a mode that somebody takes bits out of.
                Some(_) => Err(Status::INVAL),
                None => Ok(Arguments::SetAttributes { state, changes }),
            }));
        }
        Operation::BACKCHANNEL_CTL => {
            let program = reader.u32()?;
            return Ok(read_callback_credentials(reader)?.map(|()| Arguments::CallBackBy(program)));
        }
        Operation::BIND_CONN_TO_SESSION => read_binding(reader)?,
        Operation::EXCHANGE_ID => Arguments::Introduce(read_introduction(reader)?),
        Operation::CREATE_SESSION => return read_new_session(reader),
        Operation::DESTROY_SESSION => Arguments::DestroySession(reader.fixed()?),
        Operation::FREE_STATEID => Arguments::FreeState(StateId::read(reader)?),
        Operation::SEQUENCE => {
            let turn = Turn {
                session: reader.fixed()?,
                sequence: reader.u32()?,
                slot: reader.u32()?,
                highest: reader.u32()?,
            };
            Arguments::Sequence(turn, reader.bool()?)
        }
        // Nobody has asked for a secret and got it.
        Operation::SET_SSV => Arguments::Refused(Status::INVAL),
        Operation::TEST_STATEID => {
            const STATE: usize = 16;
            let count = reader.count(STATE)?;
            let bytes = count.checked_mul(STATE).ok_or(Error::Garbled)?;
            Arguments::TestStates(States {
                reader: reader.raw(bytes)?.into(),
                count,
            })
        }
        Operation::DESTROY_CLIENTID => Arguments::DestroyClient(reader.u64()?),
        Operation::RECLAIM_COMPLETE => Arguments::ReclaimComplete {
            one_filesystem: reader.bool()?,
        },
        Operation::WRITE => Arguments::Write {
            state: StateId::read(reader)?,
            offset: reader.u64()?,
            stable: Stable::read(reader)?,
            data: reader.opaque(usize::MAX)?,
        },
        _ => Arguments::Refused(Status::NOTSUPP),
    }))
}

fn read_name<'a>(reader: &mut Reader<'a>) -> Read<Name<'a>> {
    let name = reader.opaque(usize::MAX)?;
    Ok(Name::read(name))
}

/// Whether nobody else may have such a lock. Those that a client would like to
/// wait for are as any other: it is refused, and asks again.
fn read_lock_type(reader: &mut Reader<'_>) -> Result<bool, Error> {
    match reader.u32()? {
        1 | 3 => Ok(false),
        2 | 4 => Ok(true),
        _ => Err(Error::Garbled),
    }
}

/// Bytes that a file can have. No file has any behind the last that fits in 63
/// bits.
fn read_range(reader: &mut Reader<'_>) -> Read<Range> {
    let range = Range {
        start: reader.u64()?,
        len: reader.u64()?,
    };
    let is_endless = range.len == Range::TO_END;
    if range.len == 0 || !is_endless && range.start.checked_add(range.len).is_none() {
        return Ok(Err(Status::INVAL));
    }
    match i64::try_from(range.start) {
        Ok(_) => Ok(Ok(range)),
        Err(_) => Ok(Err(Status::BAD_RANGE)),
    }
}

fn read_lock<'a>(reader: &mut Reader<'a>) -> Read<Arguments<'a>> {
    let is_write = read_lock_type(reader)?;
    let is_reclaim = reader.bool()?;
    let range = read_range(reader)?;
    let asking = match reader.bool()? {
        true => {
            // Numbers of the open and of the lock that sessions have taken the
            // place of, and the client's own.
            reader.u32()?;
            let open = StateId::read(reader)?;
            reader.u32()?;
            reader.u64()?;
            let owner = reader.opaque(limits::NAME)?;
            Asking::New { open, owner }
        }
        false => {
            let state = StateId::read(reader)?;
            reader.u32()?;
            Asking::Known(state)
        }
    };
    Ok(range.map(|range| Arguments::Lock {
        asking,
        span: Span { range, is_write },
        is_reclaim,
    }))
}

fn read_creation<'a>(reader: &mut Reader<'a>) -> Read<Arguments<'a>> {
    let new = match reader.u32()? {
        2 => NewFile::Directory,
        3 => NewFile::BlockDevice(reader.u32()?, reader.u32()?),
        4 => NewFile::CharacterDevice(reader.u32()?, reader.u32()?),
        5 => {
            let target = reader.opaque(usize::MAX)?;
            if target.len() > TARGET_MAX {
                return Ok(Err(Status::NAMETOOLONG));
            }
            if target.is_empty() || target.slices().any(|slice| slice.contains(&0)) {
                return Ok(Err(Status::INVAL));
            }
            NewFile::Link(target)
        }
        6 => NewFile::Socket,
        7 => NewFile::Fifo,
        _ => return Ok(Err(Status::BADTYPE)),
    };
    let (name, changes) = (read_name(reader)?, Changes::read(reader)?);
    Ok(name.and_then(|name| {
        let changes = changes?;
        Ok(Arguments::Create { new, name, changes })
    }))
}

fn read_comparison<'a>(reader: &mut Reader<'a>, wants_same: bool) -> Result<Arguments<'a>, Error> {
    let (attributes, has_more) = Bitmap::read_all(reader)?;
    Ok(Arguments::Compare {
        wants_same,
        attributes,
        has_more,
        values: reader.opaque(usize::MAX)?,
    })
}

fn read_opening<'a>(reader: &mut Reader<'a>) -> Read<Arguments<'a>> {
    // Again a number without a meaning.
    reader.u32()?;
    let (access, deny) = (reader.u32()?, reader.u32()?);
    // The client's own number, which its session says already.
    reader.u64()?;
    let owner = reader.opaque(limits::NAME)?;
    // What delegation the client would like, and when it would be told of one
    // that comes later.
    const WISHES: u32 = 0x3_ff00;
    if access & !(share::BOTH | WISHES) != 0 || access & share::BOTH == 0 || deny > share::BOTH {
        return Ok(Err(Status::INVAL));
    }
    let making = match reader.u32()? {
        0 => None,
        1 => match read_making(reader)? {
            Ok(making) => Some(making),
            Err(status) => return Ok(Err(status)),
        },
        _ => return Err(Error::Garbled),
    };
    let claim = match reader.u32()? {
        0 => match read_name(reader)? {
            Ok(name) => Claim::Name(name),
            Err(status) => return Ok(Err(status)),
        },
        1 => {
            // The kind of the delegation that there was.
            reader.u32()?;
            Claim::Previous
        }
        2 => {
            let state = StateId::read(reader)?;
            if let Err(status) = read_name(reader)? {
                return Ok(Err(status));
            }
            Claim::Delegation(state)
        }
        4 => Claim::Current,
        5 => Claim::Delegation(StateId::read(reader)?),
        // Delegations that a client had before it restarted itself.
        3 | 6 => return Ok(Ok(Arguments::Refused(Status::NOTSUPP))),
        _ => return Err(Error::Garbled),
    };
    if making.is_some() && !matches!(claim, Claim::Name(_)) {
        return Ok(Err(Status::INVAL));
    }
    Ok(Ok(Arguments::Open(Opening {
        access,
        deny,
        owner,
        making,
        claim,
    })))
}

fn read_making(reader: &mut Reader<'_>) -> Read<Making> {
    Ok(match reader.u32()? {
        0 => Changes::read(reader)?.map(Making::IfMissing),
        1 => Changes::read(reader)?.map(Making::New),
        2 => Ok(Making::Exclusive(reader.fixed()?, Changes::default())),
        3 => {
            let verifier = reader.fixed()?;
            let changes = Changes::read(reader)?;
            // The times are where the verifier is kept.
            changes.and_then(|changes| match (changes.accessed, changes.modified) {
                (None, None) => Ok(Making::Exclusive(verifier, changes)),
                _ => Err(Status::INVAL),
            })
        }
        _ => return Err(Error::Garbled),
    })
}

fn read_binding<'a>(reader: &mut Reader<'a>) -> Result<Arguments<'a>, Error> {
    let session = reader.fixed()?;
    let (fore, back, or_less) = match reader.u32()? {
        1 => (true, false, false),
        2 => (false, true, false),
        3 | 7 => (true, true, true),
        _ => return Err(Error::Garbled),
    };
    // Whether it would like RDMA, which it does not get.
    reader.bool()?;
    let directions = Directions {
        fore,
        back,
        or_less,
    };
    Ok(Arguments::BindConnection(session, directions))
}

fn read_introduction<'a>(reader: &mut Reader<'a>) -> Result<Introduction<'a>, Error> {
    let verifier = reader.fixed()?;
    let name = reader.opaque(limits::NAME)?;
    let flags = reader.u32()?;
    let skip_operations = |reader: &mut Reader<'a>| {
        Bitmap::read(reader)?;
        Bitmap::read(reader).map(drop)
    };
    let protection = match reader.u32()? {
        0 => Protection::None,
        1 => {
            skip_operations(reader)?;
            Protection::Machine
        }
        2 => {
            skip_operations(reader)?;
            // The algorithms of a hash and of a cipher.
            for _ in 0..2 {
                for _ in 0..reader.count(4)? {
                    reader.opaque(usize::MAX)?;
                }
            }
            reader.u64()?;
            Protection::Secret
        }
        _ => return Err(Error::Garbled),
    };
    // Which program the client is, and of when.
    match reader.u32()? {
        0 => {}
        1 => {
            reader.opaque(limits::NAME)?;
            reader.opaque(limits::NAME)?;
            reader.raw(12)?;
        }
        _ => return Err(Error::Garbled),
    }
    Ok(Introduction {
        verifier,
        name,
        flags,
        protection,
    })
}

fn read_new_session<'a>(reader: &mut Reader<'a>) -> Read<Arguments<'a>> {
    let mut new = NewSession {
        client: reader.u64()?,
        sequence: reader.u32()?,
        flags: reader.u32()?,
        fore: Channel::read(reader)?,
        back: Channel::read(reader)?,
        program: 0,
    };
    new.program = reader.u32()?;
    Ok(read_callback_credentials(reader)?.map(|()| Arguments::CreateSession(new)))
}

/// Reads what the server is to call back with, one of which has to be
/// something that it can do.
fn read_callback_credentials(reader: &mut Reader<'_>) -> Read<()> {
    let count = reader.count(4)?;
    if count > MOST_CALLBACK_CREDENTIALS {
        return Err(Error::Garbled);
    }
    let mut has_any = count == 0;
    for _ in 0..count {
        match reader.u32()? {
            AUTH_NONE => has_any = true,
            AUTH_SYS => {
                nfs::rpc::Caller::read(reader)?;
                has_any = true;
            }
            RPCSEC_GSS => {
                reader.u32()?;
                reader.opaque(usize::MAX)?;
                reader.opaque(usize::MAX)?;
            }
            _ => return Err(Error::Garbled),
        }
    }
    Ok(match has_any {
        true => Ok(()),
        false => Err(Status::ENCR_ALG_UNSUPP),
    })
}

/// Whether these may be compared with those of a file.
pub fn check_comparison(attributes: Bitmap, has_more: bool, supported: Bitmap) -> Outcome<()> {
    let writes = Bitmap::of(&[Attribute::TIME_ACCESS_SET, Attribute::TIME_MODIFY_SET]);
    if attributes.has(Attribute::RDATTR_ERROR) || !attributes.and(writes).is_empty() {
        return Err(Status::INVAL);
    }
    match has_more || !attributes.without(supported).is_empty() {
        true => Err(Status::ATTRNOTSUPP),
        false => Ok(()),
    }
}
