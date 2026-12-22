//! The generic netlink family of `ip fou`: the UDP ports that packets of other
//! protocols come to.

use abi::socket::{AF_INET, AF_INET6};
use net::{
    netlink::{AttributeWriter, Attributes},
    wire::protocol,
};

use super::{
    is_admin, nlm, refuse, Answer, Asker, Dump, Errno, GenericBody, Header, Message, Result,
    Writer, ADMIN_ONLY, CAN_DO, CAN_DUMP,
};
use crate::{
    inet::{
        fou::{self, Setting},
        udp::tunnel::Bound,
        Family,
    },
    namespace::Net,
};

pub const ID: u16 = 0x13;
const VERSION: u8 = 1;
const ADD: u8 = 1;
const DEL: u8 = 2;
const GET: u8 = 3;
const COMMANDS: [(u8, u32); 3] = [
    (ADD, CAN_DO | ADMIN_ONLY),
    (DEL, CAN_DO | ADMIN_ONLY),
    (GET, CAN_DO | CAN_DUMP),
];
pub const FAMILY: super::Family = super::Family {
    id: ID,
    name: b"fou",
    version: VERSION,
    attributes: INTERFACE as u32,
    operations: &COMMANDS,
};

/// `FOU_ATTR_*`
const PORT: u16 = 1;
const AF: u16 = 2;
const PROTOCOL: u16 = 3;
const TYPE: u16 = 4;
const NO_PARTIAL: u16 = 5;
const LOCAL_V4: u16 = 6;
const LOCAL_V6: u16 = 7;
const PEER_V4: u16 = 8;
const PEER_V6: u16 = 9;
const PEER_PORT: u16 = 10;
const INTERFACE: u16 = 11;

/// `FOU_ENCAP_*`: the packet itself behind the header, or one of GUE before it.
const DIRECT: u8 = 1;
const GUE: u8 = 2;

pub(super) fn request(net: &Net, asker: &Asker, request: &Message) -> Result<Answer> {
    let (body, rest) = request.parse::<GenericBody>()?;
    let header = request.header;
    let dump = header.flags & nlm::DUMP != 0;
    if !COMMANDS.iter().any(|&(command, _)| command == body.command) || dump && body.command != GET
    {
        return Err(Errno::EOPNOTSUPP.into());
    }
    if body.command != GET && !is_admin(asker) {
        return Err(Errno::EPERM.into());
    }
    let ports = &net.inet.fou;
    let reply = Header {
        kind: ID,
        flags: if dump { nlm::MULTI } else { 0 },
        seq: header.seq,
        port: asker.port,
    };
    if dump {
        return Ok(Answer::Dump(Dump::new(reply, ports.all(), describe)));
    }
    let attributes = Attributes::new(rest);
    let (family, bound) = ends(&attributes)?;
    match body.command {
        ADD => ports.add(net, setting(&attributes, family, bound)?)?,
        DEL => ports.remove(family, &bound)?,
        _ => {
            if bound.local.port() == 0 {
                return Err(Errno::EINVAL.into());
            }
            let setting = ports.get(family, &bound).ok_or(Errno::ESRCH)?;
            let mut writer = Writer::new(usize::MAX);
            describe(&mut writer, reply, &setting);
            return Ok(Answer::Reply(writer.into_bytes()));
        }
    }
    Ok(Answer::Done)
}

/// Which datagrams a request is about.
fn ends(attributes: &Attributes) -> Result<(Family, Bound)> {
    let family = match attributes.u8(AF)?.map(u32::from) {
        None => Family::V4,
        Some(family) if family == AF_INET => Family::V4,
        Some(family) if family == AF_INET6 => Family::V6,
        Some(_) => return Err(Errno::EAFNOSUPPORT.into()),
    };
    let v6 = family == Family::V6;
    let port = |kind| {
        attributes
            .array(kind)
            .map(|port| port.map(u16::from_be_bytes))
    };
    let local = attributes.ip(if v6 { LOCAL_V6 } else { LOCAL_V4 }, v6)?;
    let remote = match attributes.ip(if v6 { PEER_V6 } else { PEER_V4 }, v6)? {
        Some(peer) => {
            let port = port(PEER_PORT)?.ok_or(Errno::EINVAL)?;
            // Without a port there is no peer.
            (port != 0).then(|| fou::end(family, Some(peer), port))
        }
        None => None,
    };
    let device = attributes.u32(INTERFACE)?;
    if device.is_some_and(|device| local.is_none() || device > i32::MAX as u32) {
        return Err(Errno::EINVAL.into());
    }
    let bound = Bound {
        local: fou::end(family, local, port(PORT)?.unwrap_or(0)),
        remote,
        device: device.unwrap_or(0),
    };
    Ok((family, bound))
}

fn setting(attributes: &Attributes, family: Family, bound: Bound) -> Result<Setting> {
    let protocol = attributes.u8(PROTOCOL)?;
    if protocol == Some(0) {
        return Err(Errno::ERANGE.into());
    }
    match attributes.u8(TYPE)? {
        Some(DIRECT) => {}
        Some(GUE) => return refuse(Errno::EOPNOTSUPP, "GUE is not supported"),
        _ => return Err(Errno::EINVAL.into()),
    }
    let protocol = protocol.ok_or(Errno::EINVAL)?;
    if ![protocol::IPIP, protocol::IPV6, protocol::GRE].contains(&protocol) {
        let why = "Only IPv4, IPv6 and GRE are supported in UDP";
        return refuse(Errno::EOPNOTSUPP, why);
    }
    Ok(Setting {
        family,
        bound,
        protocol,
        no_partial: attributes.get(NO_PARTIAL).is_some(),
    })
}

fn describe(writer: &mut Writer, header: Header, setting: &Setting) -> bool {
    let body = GenericBody {
        command: GET,
        version: VERSION,
    };
    let Setting {
        family,
        bound,
        protocol,
        no_partial,
    } = *setting;
    let v6 = family == Family::V6;
    let peer = bound.remote.unwrap_or(fou::end(family, None, 0));
    writer.message(header, &body, |out: &mut AttributeWriter| {
        out.u8(AF, family.raw() as u8);
        out.bytes(PORT, &bound.local.port().to_be_bytes());
        out.bytes(PEER_PORT, &peer.port().to_be_bytes());
        out.u8(PROTOCOL, protocol);
        out.u8(TYPE, DIRECT);
        out.u32(INTERFACE, bound.device);
        if no_partial {
            out.bytes(NO_PARTIAL, &[]);
        }
        out.ip(if v6 { LOCAL_V6 } else { LOCAL_V4 }, bound.local.ip());
        out.ip(if v6 { PEER_V6 } else { PEER_V4 }, peer.ip());
    })
}
