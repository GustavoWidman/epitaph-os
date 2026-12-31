//! What a record of a client is: a call to this program, or something to which
//! there is a short answer or none.

use alloc::vec::Vec;

use buffer::Bytes;
use nfs::{
    ops::{COMPOUND, PROGRAM, VERSION},
    rpc::{self, denied, Caller, Heard, Refusal, Target},
    xdr::Reader,
    Error,
};

use crate::{answer, request::Request, Outcome};

/// A request of NFS.
#[derive(Clone, Debug)]
pub struct Call<'a> {
    pub xid: u32,
    /// In whose name it is made. `None` for nobody.
    pub caller: Option<Caller>,
    pub request: Request<'a>,
    /// Bytes of the record.
    pub len: usize,
}

#[derive(Clone, Debug)]
pub enum Record<'a> {
    Call(Call<'a>),
    /// One that asks for nothing, and the answer.
    Ping(Outcome<Vec<Bytes>>),
    /// One that is not carried out, and what to say to it.
    Refused(Outcome<Vec<Bytes>>),
    /// An answer to a call of this server.
    Reply(rpc::Reply<'a>),
}

/// Finds out what a record is. After an error the connection has to end: who
/// sends such a thing does not speak this protocol.
pub fn read(record: Reader<'_>) -> Result<Record<'_>, Error> {
    let len = record.left();
    let call = match Heard::read(record)? {
        Heard::Call(call) => call,
        Heard::Refused(xid, refusal) => return Ok(refused(xid, refusal)),
        Heard::Reply(reply) => return Ok(Record::Reply(reply)),
    };
    let xid = call.xid;
    if let Err(refusal) = check_program(&call.target) {
        return Ok(refused(xid, refusal));
    }
    let Ok(caller) = call.credential.caller() else {
        let refusal = Refusal::Auth(denied::BAD_CREDENTIAL);
        return Ok(refused(xid, refusal));
    };
    match call.target.procedure {
        // Asks whether there is anybody.
        0 => Ok(Record::Ping(answer::short(xid, None))),
        COMPOUND => Ok(match Request::read(call.arguments) {
            Ok(request) => Record::Call(Call {
                xid,
                caller,
                request,
                len,
            }),
            Err(_) => refused(xid, Refusal::GarbledArguments),
        }),
        _ => Ok(refused(xid, Refusal::ProcedureMissing)),
    }
}

fn refused<'a>(xid: u32, refusal: Refusal) -> Record<'a> {
    Record::Refused(answer::short(xid, Some(refusal)))
}

fn check_program(target: &Target) -> Result<(), Refusal> {
    match (target.program, target.version) {
        (PROGRAM, VERSION) => Ok(()),
        (PROGRAM, _) => Err(Refusal::ProgramMismatch {
            low: VERSION,
            high: VERSION,
        }),
        _ => Err(Refusal::ProgramMissing),
    }
}
