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
    /// All that there is to say.
    Answer(Outcome<Vec<Bytes>>),
    /// An answer to a call of this server.
    Reply(rpc::Reply<'a>),
}

/// Finds out what a record is. After an error the connection has to end: who
/// sends such a thing does not speak this protocol.
pub fn read(record: Reader<'_>) -> Result<Record<'_>, Error> {
    let len = record.left();
    let call = match Heard::read(record)? {
        Heard::Call(call) => call,
        Heard::Refused(xid, refusal) => return Ok(short(xid, Some(refusal))),
        Heard::Reply(reply) => return Ok(Record::Reply(reply)),
    };
    let xid = call.xid;
    if let Err(refusal) = check_program(&call.target) {
        return Ok(short(xid, Some(refusal)));
    }
    let Ok(caller) = call.credential.caller() else {
        let refusal = Refusal::Auth(denied::BAD_CREDENTIAL);
        return Ok(short(xid, Some(refusal)));
    };
    match call.target.procedure {
        // Asks whether there is anybody.
        0 => Ok(short(xid, None)),
        COMPOUND => Ok(match Request::read(call.arguments) {
            Ok(request) => Record::Call(Call {
                xid,
                caller,
                request,
                len,
            }),
            Err(_) => short(xid, Some(Refusal::GarbledArguments)),
        }),
        _ => Ok(short(xid, Some(Refusal::ProcedureMissing))),
    }
}

fn short<'a>(xid: u32, refusal: Option<Refusal>) -> Record<'a> {
    Record::Answer(answer::short(xid, refusal))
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
