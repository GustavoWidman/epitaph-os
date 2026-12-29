//! What a server asks of its client (RFC 8881, section 20). It calls over the
//! connection that the client made, in slots of its own.

use crate::{
    answer::{MOST_OPAQUE, MOST_TAG},
    handle::{Handle, StateId},
    ops::{Channel, SessionId},
    record,
    rpc::{self, Call, Refusal},
    status::Status,
    xdr::{Reader, Writer, Written},
    Error, Result,
};

/// The number that a client gives to CREATE_SESSION, by which it is called. It
/// is one of those that are free for anybody.
pub const PROGRAM: u32 = 0x4000_0000;
/// The version of the calls back, whatever that of the calls is.
const VERSION: u32 = 1;
const NULL: u32 = 0;
const COMPOUND: u32 = 1;

/// How many operations a call has at most, besides the one with its slot.
pub const MOST_OPERATIONS: usize = 3;
pub const MOST_SLOTS: usize = 4;
/// The longest name of an owner of locks that this client gives out.
pub const MOST_OWNER: usize = 32;
/// More lists of requests than a server that means well has in a call.
const MOST_REFERRING: usize = 64;

/// What a client asks for as the direction of a session in which it is called.
pub const CHANNEL: Channel = Channel {
    most_request: 4096,
    most_reply: 4096,
    most_kept: 1024,
    most_operations: 1 + MOST_OPERATIONS as u32,
    slots: MOST_SLOTS as u32,
};

const GETATTR: u32 = 3;
const RECALL: u32 = 4;
const RECALL_ANY: u32 = 8;
const RECALL_SLOT: u32 = 10;
const SEQUENCE: u32 = 11;
const NOTIFY_LOCK: u32 = 13;
/// The last one that exists.
const OFFLOAD: u32 = 15;
const ILLEGAL: u32 = 10044;

/// One thing that a server asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Demand {
    /// To have a delegation back.
    Return { state: StateId, handle: Handle },
    /// To have back all but so many of what it can ask for.
    ReturnSome { keep: u32 },
    /// That no slot above this one is used.
    Slots { highest: u32 },
    /// Nothing: a lock that this owner asked for may be free.
    LockIsFree { handle: Handle, owner: Owner },
    /// What this client does not do.
    Other(Status),
}

/// The name of an owner of locks. Longer ones than this client gives out have
/// no bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Owner {
    bytes: [u8; MOST_OWNER],
    len: u8,
}

impl Owner {
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len.into()]
    }
}

/// The number and the arguments of an operation.
type Operation = (u32, Demand);

/// A call from a server.
#[derive(Clone, Debug)]
pub struct Callback {
    pub session: SessionId,
    pub slot: u32,
    sequence: u32,
    operations: [Option<Operation>; MOST_OPERATIONS],
}

/// What a call is before anything is done. An error is all that there is to
/// answer.
pub type Called = core::result::Result<Callback, Refused>;

/// The answer to a call that is about nothing, or that makes no sense.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// It has no arguments and no results.
    Null,
    Call(Refusal),
    /// The first operation or the whole is wrong. It is the one with the
    /// number, if any.
    Compound(Status, Option<u32>),
}

/// Reads a call of a client that speaks this minor version.
pub fn read(call: &Call<'_>, minor: u32) -> Called {
    let refuse = |refusal| Err(Refused::Call(refusal));
    match (
        call.target.program,
        call.target.version,
        call.target.procedure,
    ) {
        (PROGRAM, VERSION, NULL) => Err(Refused::Null),
        (PROGRAM, VERSION, COMPOUND) => {
            let mut reader = call.arguments.clone();
            compound(&mut reader, minor).unwrap_or(refuse(Refusal::GarbledArguments))
        }
        (PROGRAM, VERSION, _) => refuse(Refusal::ProcedureMissing),
        (PROGRAM, ..) => refuse(Refusal::ProgramMismatch {
            low: VERSION,
            high: VERSION,
        }),
        _ => refuse(Refusal::ProgramMissing),
    }
}

fn compound(reader: &mut Reader<'_>, minor: u32) -> Result<Called> {
    let refuse = |status, operation| Ok(Err(Refused::Compound(status, operation)));
    reader.opaque(MOST_TAG)?;
    if reader.u32()? != minor {
        return refuse(Status::MINOR_VERS_MISMATCH, None);
    }
    // Which client it is for, in version 4.0.
    reader.u32()?;
    let count = reader.count(4)?;
    if count == 0 {
        return refuse(Status::OK, None);
    }
    let first = reader.u32()?;
    if first != SEQUENCE {
        return refuse(Status::OP_NOT_IN_SESSION, Some(first));
    }
    let mut callback = Callback {
        session: reader.fixed()?,
        sequence: reader.u32()?,
        slot: reader.u32()?,
        operations: [None; MOST_OPERATIONS],
    };
    // The highest slot in use, and whether the reply is kept: all are.
    reader.u32()?;
    reader.bool()?;
    skip_referring(reader)?;
    if count - 1 > MOST_OPERATIONS {
        return refuse(Status::TOO_MANY_OPS, Some(SEQUENCE));
    }
    for place in &mut callback.operations[..count - 1] {
        let number = reader.u32()?;
        let demand = Demand::read(number, reader)?;
        *place = Some((number, demand));
        // Where the arguments of an unknown one end nobody knows, and nothing
        // is done after it.
        if matches!(demand, Demand::Other(_)) {
            break;
        }
    }
    Ok(Ok(callback))
}

/// Which requests of the client the call is about. One of them may be an open
/// whose reply is on its way.
fn skip_referring(reader: &mut Reader<'_>) -> Result<()> {
    let count = reader.count(20)?;
    if count > MOST_REFERRING {
        return Err(Error::Garbled);
    }
    for _ in 0..count {
        reader.raw(16)?;
        let calls = reader.count(8)?;
        reader.raw(calls * 8)?;
    }
    Ok(())
}

impl Demand {
    fn read(number: u32, reader: &mut Reader<'_>) -> Result<Demand> {
        Ok(match number {
            RECALL => {
                let state = StateId::read(reader)?;
                // Whether the file is about to be cut to nothing.
                reader.bool()?;
                let handle = Handle::read(reader)?;
                Demand::Return { state, handle }
            }
            RECALL_ANY => {
                let keep = reader.u32()?;
                // Of which kinds.
                let words = reader.count(4)?;
                reader.raw(words * 4)?;
                Demand::ReturnSome { keep }
            }
            RECALL_SLOT => Demand::Slots {
                highest: reader.u32()?,
            },
            NOTIFY_LOCK => {
                let handle = Handle::read(reader)?;
                reader.u64()?;
                let name = reader.opaque(MOST_OPAQUE)?;
                let mut owner = Owner::default();
                if let Some(bytes) = owner.bytes.get_mut(..name.len()) {
                    name.copy_to(bytes);
                    owner.len = name.len() as u8;
                }
                Demand::LockIsFree { handle, owner }
            }
            other => Demand::Other(match other {
                // Only one who has a file to write alone is asked for its size.
                GETATTR => Status::BADHANDLE,
                SEQUENCE => Status::SEQUENCE_POS,
                number if (GETATTR..=OFFLOAD).contains(&number) => Status::NOTSUPP,
                _ => Status::OP_ILLEGAL,
            }),
        })
    }
}

/// What became of the operations of a call, up to the first that failed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Outcome {
    statuses: [Option<Status>; MOST_OPERATIONS],
}

#[derive(Clone, Copy, Debug, Default)]
struct Slot {
    /// That of the last call. The first has a 1.
    sequence: u32,
    outcome: Outcome,
}

/// The slots in which a server calls.
#[derive(Debug, Default)]
pub struct BackChannel {
    slots: [Slot; MOST_SLOTS],
    count: u32,
}

/// The answer to a call.
#[derive(Clone, Debug)]
pub struct Answer {
    callback: Callback,
    /// How many slots there are, or why nothing was done.
    slots: core::result::Result<u32, Status>,
    outcome: Outcome,
}

/// The slots of a [`BackChannel`], as another client can go on with them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KnownCalls {
    pub slots: [KnownCall; MOST_SLOTS],
    pub count: u32,
}

/// The last call in a slot. The server may not have the reply yet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KnownCall {
    pub sequence: u32,
    /// What became of its operations, up to the first that failed.
    pub statuses: [Option<Status>; MOST_OPERATIONS],
}

impl BackChannel {
    pub fn known(&self) -> KnownCalls {
        KnownCalls {
            slots: self.slots.map(|slot| KnownCall {
                sequence: slot.sequence,
                statuses: slot.outcome.statuses,
            }),
            count: self.count,
        }
    }

    pub fn go_on(&mut self, known: &KnownCalls) {
        self.open(known.count);
        self.slots = known.slots.map(|call| Slot {
            sequence: call.sequence,
            outcome: Outcome {
                statuses: call.statuses,
            },
        });
    }

    /// Begins a new session, in which the server has as many slots as it said,
    /// but no more than it was offered.
    pub fn open(&mut self, count: u32) {
        *self = BackChannel {
            count: count.min(MOST_SLOTS as u32),
            ..BackChannel::default()
        };
    }

    /// Does what a call asks for, each thing with `obey`, unless it has been
    /// done already. `session` is the one that the client has.
    pub fn carry_out(
        &mut self,
        callback: Callback,
        session: Option<SessionId>,
        mut obey: impl FnMut(&Demand) -> Status,
    ) -> Answer {
        let count = self.count as usize;
        let slot = self.slots[..count].get_mut(callback.slot as usize);
        let slots = match slot {
            _ if session != Some(callback.session) => Err(Status::BADSESSION),
            None => Err(Status::BADSLOT),
            Some(slot) if callback.sequence == slot.sequence => {
                // The server did not get the reply. A slot without a call yet
                // has none.
                match slot.sequence {
                    0 => Err(Status::SEQ_MISORDERED),
                    _ => Ok(slot.outcome),
                }
            }
            Some(slot) if callback.sequence == slot.sequence.wrapping_add(1) => {
                let mut outcome = Outcome::default();
                let operations = callback.operations.iter().flatten();
                for (place, (_, demand)) in outcome.statuses.iter_mut().zip(operations) {
                    let status = match demand {
                        Demand::Other(status) => *status,
                        demand => obey(demand),
                    };
                    *place = Some(status);
                    if status != Status::OK {
                        break;
                    }
                }
                *slot = Slot {
                    sequence: callback.sequence,
                    outcome,
                };
                Ok(outcome)
            }
            Some(_) => Err(Status::SEQ_MISORDERED),
        };
        Answer {
            callback,
            outcome: slots.unwrap_or_default(),
            slots: slots.map(|_| self.count),
        }
    }
}

impl Refused {
    /// The reply to the call `xid`.
    pub fn write(&self, xid: u32) -> Result<Written> {
        let mut writer = Writer::new();
        let place = record::begin(&mut writer);
        match *self {
            Refused::Null => rpc::reply(&mut writer, xid, None),
            Refused::Call(refusal) => rpc::reply(&mut writer, xid, Some(refusal)),
            Refused::Compound(status, operation) => {
                begin(&mut writer, xid, status, operation.map_or(0, |_| 1));
                if let Some(number) = operation {
                    write_status(&mut writer, number, status);
                }
            }
        }
        record::end(writer, place)
    }
}

impl Answer {
    /// The reply to the call `xid`.
    pub fn write(&self, xid: u32) -> Result<Written> {
        let count = match self.slots {
            Ok(count) => count,
            Err(status) => return Refused::Compound(status, Some(SEQUENCE)).write(xid),
        };
        let mut writer = Writer::new();
        let place = record::begin(&mut writer);
        let statuses = self.outcome.statuses.iter().flatten();
        let last = statuses.clone().last().copied().unwrap_or(Status::OK);
        begin(&mut writer, xid, last, 1 + statuses.clone().count());
        write_status(&mut writer, SEQUENCE, Status::OK);
        writer.fixed(&self.callback.session);
        writer.u32(self.callback.sequence);
        writer.u32(self.callback.slot);
        // The highest slot that the client takes, and that it would like.
        writer.u32(count - 1);
        writer.u32(count - 1);
        let operations = self.callback.operations.iter().flatten();
        for (&(number, _), &status) in operations.zip(statuses) {
            write_status(&mut writer, number, status);
        }
        record::end(writer, place)
    }
}

fn begin(writer: &mut Writer, xid: u32, status: Status, count: usize) {
    rpc::reply(writer, xid, None);
    writer.u32(status.0);
    writer.opaque(&[]);
    writer.length(count);
}

fn write_status(writer: &mut Writer, number: u32, status: Status) {
    writer.u32(match status {
        Status::OP_ILLEGAL => ILLEGAL,
        _ => number,
    });
    writer.u32(status.0);
}
