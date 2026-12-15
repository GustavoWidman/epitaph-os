//! `NETLINK_GENERIC`: programs ask its controller for the number of a family
//! of messages by name. The controller is the only family there is, and who
//! asks for another hears that, as on a Linux without its module.

use abi::Errno;
use net::netlink::{flags as nlm, AttributeWriter, Attributes, Body, Header, Message, Writer};

use super::request::{refuse, Answer, Asker, Dump, Result};

/// The controller's own family, `GENL_ID_CTRL`, and the group in which it
/// would tell of new ones.
const CONTROLLER: u16 = 0x10;
const NAME: &[u8] = b"nlctrl";
const VERSION: u32 = 2;
pub(super) const NOTIFY: u32 = 0x10;

const NEW_FAMILY: u8 = 1;
const GET_FAMILY: u8 = 3;

/// `CTRL_ATTR_*`
const FAMILY_ID: u16 = 1;
const FAMILY_NAME: u16 = 2;
const FAMILY_VERSION: u16 = 3;
const HEADER_SIZE: u16 = 4;
const MOST_ATTRIBUTES: u16 = 5;
const OPERATIONS: u16 = 6;
const GROUPS: u16 = 7;
/// The last one there is, `CTRL_ATTR_OP`.
const LAST_ATTRIBUTE: u32 = 10;

const OPERATION_ID: u16 = 1;
const OPERATION_FLAGS: u16 = 2;
/// What can be done: ask for one and list all.
const CAN_DO_AND_DUMP: u32 = 0x2 | 0x4;

const GROUP_NAME: u16 = 1;
const GROUP_ID: u16 = 2;

/// `struct genlmsghdr`.
struct GenericBody {
    command: u8,
    version: u8,
}

impl Body for GenericBody {
    const LEN: usize = 4;

    fn parse(bytes: &[u8]) -> GenericBody {
        GenericBody {
            command: bytes[0],
            version: bytes[1],
        }
    }

    fn emit(&self, out: &mut alloc::vec::Vec<u8>) {
        out.extend([self.command, self.version, 0, 0]);
    }
}

/// Writes what the controller is.
fn family(writer: &mut Writer, header: Header) -> bool {
    let body = GenericBody {
        command: NEW_FAMILY,
        version: VERSION as u8,
    };
    writer.message(header, &body, |out: &mut AttributeWriter| {
        out.string(FAMILY_NAME, NAME);
        out.u16(FAMILY_ID, CONTROLLER);
        out.u32(FAMILY_VERSION, VERSION);
        out.u32(HEADER_SIZE, 0);
        out.u32(MOST_ATTRIBUTES, LAST_ATTRIBUTE);
        out.nested(OPERATIONS, |out| {
            out.nested(1, |out| {
                out.u32(OPERATION_ID, GET_FAMILY.into());
                out.u32(OPERATION_FLAGS, CAN_DO_AND_DUMP);
            });
        });
        out.nested(GROUPS, |out| {
            out.nested(1, |out| {
                out.string(GROUP_NAME, b"notify");
                out.u32(GROUP_ID, NOTIFY);
            });
        });
    })
}

pub(super) fn request(asker: &Asker, request: &Message) -> Result<Answer> {
    let header = request.header;
    if header.kind != CONTROLLER {
        return Err(Errno::ENOENT.into());
    }
    let (body, rest) = request.parse::<GenericBody>()?;
    if body.command != GET_FAMILY {
        return Err(Errno::EOPNOTSUPP.into());
    }
    let dump = header.flags & nlm::DUMP != 0;
    let reply = Header {
        kind: CONTROLLER,
        flags: if dump { nlm::MULTI } else { 0 },
        seq: header.seq,
        port: asker.port,
    };
    if dump {
        let write = |writer: &mut Writer, header: Header, _: &()| family(writer, header);
        return Ok(Answer::Dump(Dump::new(reply, alloc::vec![()], write)));
    }
    let attributes = Attributes::new(rest);
    let known = match (attributes.u16(FAMILY_ID)?, attributes.string(FAMILY_NAME)) {
        (None, None) => return refuse(Errno::EINVAL, "Missing family id or name"),
        (_, Some(name)) => name == NAME,
        (Some(id), None) => id == CONTROLLER,
    };
    if !known {
        return Err(Errno::ENOENT.into());
    }
    let mut writer = Writer::new(usize::MAX);
    family(&mut writer, reply);
    Ok(Answer::Reply(writer.into_bytes()))
}
