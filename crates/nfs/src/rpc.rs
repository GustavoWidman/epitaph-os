//! Calls and their replies (ONC RPC version 2, RFC 5531). Over one connection
//! both ends may call: a server of NFS 4.1 calls its client back that way.

use crate::{
    xdr::{Reader, View, Writer, UNIT},
    Error, Result,
};

const VERSION: u32 = 2;

const CALL: u32 = 0;
const REPLY: u32 = 1;

const ACCEPTED: u32 = 0;
const DENIED: u32 = 1;

const SUCCESS: u32 = 0;
const PROGRAM_MISSING: u32 = 1;
const PROGRAM_MISMATCH: u32 = 2;
const PROCEDURE_MISSING: u32 = 3;
const GARBLED_ARGUMENTS: u32 = 4;
const SYSTEM_ERROR: u32 = 5;

const RPC_MISMATCH: u32 = 0;
const AUTH_ERROR: u32 = 1;

pub const AUTH_NONE: u32 = 0;
pub const AUTH_SYS: u32 = 1;

/// The longest body of a credential or a verifier.
const MOST_AUTH: usize = 400;
/// The longest name of a machine in a credential.
pub const MOST_MACHINE_NAME: usize = 255;
/// How many groups a credential has room for besides the first. The server
/// does not hear of the others.
pub const MOST_GROUPS: usize = 16;

/// What is wrong with the credential or the verifier of a call.
pub mod denied {
    pub const BAD_CREDENTIAL: u32 = 1;
    pub const BAD_VERIFIER: u32 = 3;
}

/// Which procedure of which program a call is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    pub program: u32,
    pub version: u32,
    pub procedure: u32,
}

/// In whose name a call is made.
#[derive(Clone, Copy, Debug)]
pub enum Credential<'a> {
    None,
    Sys(Identity<'a>),
}

/// The numbers of a user, which the server believes.
#[derive(Clone, Copy, Debug)]
pub struct Identity<'a> {
    pub stamp: u32,
    pub machine: &'a [u8],
    pub uid: u32,
    pub gid: u32,
    pub groups: &'a [u32],
}

/// The numbers of a user as a client claims them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caller {
    pub uid: u32,
    pub gid: u32,
    /// Zeros behind the first `count`.
    groups: [u32; MOST_GROUPS],
    count: usize,
}

impl Caller {
    /// `None` if there are more groups than a credential has room for.
    pub fn new(uid: u32, gid: u32, groups: &[u32]) -> Option<Caller> {
        let mut caller = Caller {
            uid,
            gid,
            groups: [0; MOST_GROUPS],
            count: groups.len(),
        };
        let places = caller.groups.get_mut(..groups.len())?;
        places.copy_from_slice(groups);
        Some(caller)
    }

    /// The groups besides the first.
    pub fn groups(&self) -> &[u32] {
        &self.groups[..self.count]
    }

    /// Reads the numbers as a credential has them.
    pub fn read(reader: &mut Reader<'_>) -> Result<Caller> {
        // A number of the client's choice, and the name of its machine.
        reader.u32()?;
        reader.opaque(MOST_MACHINE_NAME)?;
        let (uid, gid) = (reader.u32()?, reader.u32()?);
        let count = reader.count(UNIT)?;
        let mut groups = [0; MOST_GROUPS];
        let places = groups.get_mut(..count).ok_or(Error::Garbled)?;
        for place in places {
            *place = reader.u32()?;
        }
        Ok(Caller {
            uid,
            gid,
            groups,
            count,
        })
    }
}

/// Writes all of a call that comes before its arguments.
pub fn call(writer: &mut Writer, xid: u32, target: Target, credential: Credential<'_>) {
    writer.u32(xid);
    writer.u32(CALL);
    writer.u32(VERSION);
    writer.u32(target.program);
    writer.u32(target.version);
    writer.u32(target.procedure);
    match credential {
        Credential::None => nobody(writer),
        Credential::Sys(identity) => identity.write(writer),
    }
    nobody(writer);
}

/// A credential or verifier that says nothing.
fn nobody(writer: &mut Writer) {
    writer.u32(AUTH_NONE);
    writer.opaque(&[]);
}

impl Identity<'_> {
    fn write(&self, writer: &mut Writer) {
        let machine = &self.machine[..self.machine.len().min(MOST_MACHINE_NAME)];
        let groups = &self.groups[..self.groups.len().min(MOST_GROUPS)];
        writer.u32(AUTH_SYS);
        let size = writer.later();
        let start = writer.len();
        writer.u32(self.stamp);
        writer.opaque(machine);
        writer.u32(self.uid);
        writer.u32(self.gid);
        writer.length(groups.len());
        groups.iter().for_each(|&group| writer.u32(group));
        writer.fill(size, (writer.len() - start) as u32);
    }
}

/// What a record says.
#[derive(Clone, Debug)]
pub enum Message<'a> {
    Call(Call<'a>),
    Reply(Reply<'a>),
}

/// A call from the other end.
#[derive(Clone, Debug)]
pub struct Call<'a> {
    pub xid: u32,
    pub target: Target,
    pub credential: Auth<'a>,
    pub arguments: Reader<'a>,
}

/// A credential or a verifier as it arrived.
#[derive(Clone, Copy, Debug)]
pub struct Auth<'a> {
    pub flavor: u32,
    pub body: View<'a>,
}

#[derive(Clone, Debug)]
pub struct Reply<'a> {
    pub xid: u32,
    /// The results, if the call was carried out.
    pub outcome: core::result::Result<Reader<'a>, Refusal>,
}

/// Why a call was not carried out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    ProgramMissing,
    /// The versions of the program that there are.
    ProgramMismatch {
        low: u32,
        high: u32,
    },
    ProcedureMissing,
    GarbledArguments,
    SystemError,
    /// The versions of RPC that there are.
    RpcMismatch {
        low: u32,
        high: u32,
    },
    /// The number says what is wrong with the credential or the verifier.
    Auth(u32),
}

impl<'a> Auth<'a> {
    fn read(reader: &mut Reader<'a>) -> Result<Auth<'a>> {
        Ok(Auth {
            flavor: reader.u32()?,
            body: reader.opaque(MOST_AUTH)?,
        })
    }
}

impl Auth<'_> {
    /// Who it says makes the call. `None` if it says nobody.
    pub fn caller(&self) -> Result<Option<Caller>> {
        match self.flavor {
            AUTH_NONE => Ok(None),
            AUTH_SYS => {
                let mut body = Reader::from(self.body);
                let caller = Caller::read(&mut body)?;
                body.finish()?;
                Ok(Some(caller))
            }
            _ => Err(Error::Garbled),
        }
    }
}

/// What a record says to a server.
#[derive(Clone, Debug)]
pub enum Heard<'a> {
    Call(Call<'a>),
    /// A call with this number, to which only this can be said.
    Refused(u32, Refusal),
    /// A reply to a call back.
    Reply(Reply<'a>),
}

impl<'a> Heard<'a> {
    /// An error if it is too short to be answered, or neither of the two.
    pub fn read(mut reader: Reader<'a>) -> Result<Heard<'a>> {
        let xid = reader.u32()?;
        match reader.u32()? {
            CALL => Heard::read_call(xid, reader),
            REPLY => Reply::read(xid, reader).map(Heard::Reply),
            _ => Err(Error::Garbled),
        }
    }

    fn read_call(xid: u32, mut reader: Reader<'a>) -> Result<Heard<'a>> {
        let refused = |why| Ok(Heard::Refused(xid, why));
        if reader.u32()? != VERSION {
            return refused(Refusal::RpcMismatch {
                low: VERSION,
                high: VERSION,
            });
        }
        let target = Target::read(&mut reader)?;
        let Ok(credential) = Auth::read(&mut reader) else {
            return refused(Refusal::Auth(denied::BAD_CREDENTIAL));
        };
        // Neither kind of credential that is known comes with a verifier.
        match Auth::read(&mut reader) {
            Ok(verifier) if verifier.flavor == AUTH_NONE && verifier.body.is_empty() => {}
            _ => return refused(Refusal::Auth(denied::BAD_VERIFIER)),
        }
        Ok(Heard::Call(Call {
            xid,
            target,
            credential,
            arguments: reader,
        }))
    }
}

impl Target {
    fn read(reader: &mut Reader<'_>) -> Result<Target> {
        Ok(Target {
            program: reader.u32()?,
            version: reader.u32()?,
            procedure: reader.u32()?,
        })
    }
}

impl<'a> Message<'a> {
    pub fn read(mut reader: Reader<'a>) -> Result<Message<'a>> {
        let xid = reader.u32()?;
        match reader.u32()? {
            CALL => Call::read(xid, reader).map(Message::Call),
            REPLY => Reply::read(xid, reader).map(Message::Reply),
            _ => Err(Error::Garbled),
        }
    }
}

impl<'a> Call<'a> {
    fn read(xid: u32, mut reader: Reader<'a>) -> Result<Call<'a>> {
        if reader.u32()? != VERSION {
            return Err(Error::Garbled);
        }
        let target = Target::read(&mut reader)?;
        let credential = Auth::read(&mut reader)?;
        Auth::read(&mut reader)?;
        Ok(Call {
            xid,
            target,
            credential,
            arguments: reader,
        })
    }
}

impl<'a> Reply<'a> {
    fn read(xid: u32, mut reader: Reader<'a>) -> Result<Reply<'a>> {
        let refusal = match reader.u32()? {
            ACCEPTED => {
                Auth::read(&mut reader)?;
                match reader.u32()? {
                    SUCCESS => None,
                    PROGRAM_MISSING => Some(Refusal::ProgramMissing),
                    PROGRAM_MISMATCH => Some(Refusal::ProgramMismatch {
                        low: reader.u32()?,
                        high: reader.u32()?,
                    }),
                    PROCEDURE_MISSING => Some(Refusal::ProcedureMissing),
                    GARBLED_ARGUMENTS => Some(Refusal::GarbledArguments),
                    SYSTEM_ERROR => Some(Refusal::SystemError),
                    _ => return Err(Error::Garbled),
                }
            }
            DENIED => match reader.u32()? {
                RPC_MISMATCH => Some(Refusal::RpcMismatch {
                    low: reader.u32()?,
                    high: reader.u32()?,
                }),
                AUTH_ERROR => Some(Refusal::Auth(reader.u32()?)),
                _ => return Err(Error::Garbled),
            },
            _ => return Err(Error::Garbled),
        };
        Ok(Reply {
            xid,
            outcome: refusal.map_or(Ok(reader), Err),
        })
    }
}

/// Writes all of a reply that comes before its results, or all of one that
/// refuses the call.
pub fn reply(writer: &mut Writer, xid: u32, refusal: Option<Refusal>) {
    writer.u32(xid);
    writer.u32(REPLY);
    let mut accepted = |status| {
        writer.u32(ACCEPTED);
        nobody(writer);
        writer.u32(status);
    };
    match refusal {
        None => accepted(SUCCESS),
        Some(Refusal::ProgramMissing) => accepted(PROGRAM_MISSING),
        Some(Refusal::ProcedureMissing) => accepted(PROCEDURE_MISSING),
        Some(Refusal::GarbledArguments) => accepted(GARBLED_ARGUMENTS),
        Some(Refusal::SystemError) => accepted(SYSTEM_ERROR),
        Some(Refusal::ProgramMismatch { low, high }) => {
            accepted(PROGRAM_MISMATCH);
            writer.u32(low);
            writer.u32(high);
        }
        Some(Refusal::RpcMismatch { low, high }) => {
            writer.u32(DENIED);
            writer.u32(RPC_MISMATCH);
            writer.u32(low);
            writer.u32(high);
        }
        Some(Refusal::Auth(why)) => {
            writer.u32(DENIED);
            writer.u32(AUTH_ERROR);
            writer.u32(why);
        }
    }
}
