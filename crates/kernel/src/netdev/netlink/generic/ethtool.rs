//! Link settings, features and strings of the ethtool generic netlink family.
use super::{
    Answer, Asker, AttributeWriter, Attributes, Errno, GenericBody, Header, Message, Result, Writer,
};
use crate::{
    namespace::Net,
    netdev::{
        config::Link,
        ethtool::{autoneg, features, pace, COUNTERS, FEATURES, NAMES, STATS},
        What,
    },
};

pub const ID: u16 = 0x12;
pub const NAME: &[u8] = b"ethtool";
pub const VERSION: u8 = 1;
const STRSET: u8 = 1;
const LINKINFO: u8 = 2;
const LINKMODES: u8 = 4;
pub(super) const LINKMODES_SET: u8 = 5;
const LINKSTATE: u8 = 6;
const FEATURES_GET: u8 = 11;
pub const COMMANDS: [u8; 6] = [
    STRSET,
    LINKINFO,
    LINKMODES,
    LINKMODES_SET,
    LINKSTATE,
    FEATURES_GET,
];
const HEADER: u16 = 1;
const INDEX: u16 = 1;
const DEVICE: u16 = 2;
const FLAGS: u16 = 3;
const COMPACT: u32 = 1;
const SETS: u16 = 2;
const COUNTS_ONLY: u16 = 3;
const SET: u16 = 1;
const SET_ID: u16 = 1;
const COUNT: u16 = 2;
const STRINGS: u16 = 3;
const STRING: u16 = 1;
const STRING_INDEX: u16 = 1;
const TEXT: u16 = 2;
const NO_MASK: u16 = 1;
const SIZE: u16 = 2;
const BITS: u16 = 3;
const BIT: u16 = 1;
const BIT_INDEX: u16 = 1;
const BIT_NAME: u16 = 2;
const VALUE: u16 = 4;
const HW: u16 = 2;
const WANTED: u16 = 3;
const ACTIVE: u16 = 4;
const FIXED: u16 = 5;
const PORT: u16 = 2;
const AUTONEG: u16 = 2;
const SPEED: u16 = 5;
const DUPLEX: u16 = 6;
const LINK: u16 = 2;

fn strings(out: &mut AttributeWriter, attrs: Attributes) {
    let counts = attrs.get(COUNTS_ONLY).is_some();
    out.nested(SETS, |out| {
        for (id, names) in [(FEATURES, &NAMES[..]), (STATS, &COUNTERS[..])] {
            if let Some(sets) = attrs.nested(SETS) {
                if !sets.iter().any(|(kind, bytes)| {
                    kind == SET && Attributes::new(bytes).u32(SET_ID) == Ok(Some(id))
                }) {
                    continue;
                }
            }
            out.nested(SET, |out| {
                out.u32(SET_ID, id);
                out.u32(COUNT, names.len() as u32);
                if !counts {
                    out.nested(STRINGS, |out| {
                        for (i, name) in names.iter().enumerate() {
                            out.nested(STRING, |out| {
                                out.u32(STRING_INDEX, i as u32);
                                out.string(TEXT, name.as_bytes());
                            });
                        }
                    });
                }
            });
        }
    });
}
fn bitset(out: &mut AttributeWriter, kind: u16, compact: bool, bits: u32) {
    out.nested(kind, |out| {
        out.bytes(NO_MASK, &[]);
        out.u32(SIZE, NAMES.len() as u32);
        if compact {
            out.u32(VALUE, bits);
        } else {
            out.nested(BITS, |out| {
                for (i, name) in NAMES.iter().enumerate() {
                    if bits & (1 << i) != 0 {
                        out.nested(BIT, |out| {
                            out.u32(BIT_INDEX, i as u32);
                            out.string(BIT_NAME, name.as_bytes());
                        });
                    }
                }
            });
        }
    });
}
fn settings(out: &mut AttributeWriter, link: &Link, cmd: u8, compact: bool) {
    match cmd {
        LINKINFO => out.u8(PORT, 0),
        LINKMODES => {
            let (speed, duplex) = pace(link);
            out.u8(AUTONEG, autoneg(link));
            out.u32(SPEED, speed);
            out.u8(DUPLEX, duplex);
        }
        LINKSTATE => out.u8(LINK, u8::from(link.is_up() && link.interface.carrier())),
        FEATURES_GET => {
            let active = features(link);
            for (kind, bits) in [(HW, 0), (WANTED, active), (ACTIVE, active), (FIXED, active)] {
                bitset(out, kind, compact, bits);
            }
        }
        _ => {}
    }
}
pub(super) fn request(net: &Net, asker: &Asker, msg: &Message) -> Result<Answer> {
    let (body, rest) = msg.parse::<GenericBody>()?;
    if !COMMANDS.contains(&body.command) {
        return Err(Errno::EOPNOTSUPP.into());
    }
    if body.command == LINKMODES_SET && !asker.rights.over(net) {
        return Err(Errno::EPERM.into());
    }
    let attrs = Attributes::new(rest);
    let config = net.config();
    let header = attrs.nested(HEADER).ok_or(Errno::EINVAL)?;
    let compact = header.u32(FLAGS)?.unwrap_or(0) & COMPACT != 0;
    let name = header.string(DEVICE);
    let link = match (header.u32(INDEX)?, name) {
        (Some(i), _) => Some(config.link(i).ok_or(Errno::ENODEV)?),
        (_, Some(n)) => Some(config.link_named(n).ok_or(Errno::ENODEV)?),
        _ if body.command == STRSET => None,
        _ => return Err(Errno::EINVAL.into()),
    };
    if link.is_some_and(|l| name.is_some_and(|n| l.interface.name.as_bytes() != n)) {
        return Err(Errno::ENODEV.into());
    }
    if body.command == LINKMODES_SET {
        let link = link.ok_or(Errno::EINVAL)?;
        let What::Tun(tun) = link.interface.what() else {
            return Err(Errno::EOPNOTSUPP.into());
        };
        if attrs
            .iter()
            .any(|(kind, _)| !matches!(kind, HEADER | SPEED))
        {
            return Err(Errno::EOPNOTSUPP.into());
        }
        if let Some(speed) = attrs.u32(SPEED)? {
            tun.set_speed(speed);
        }
        return Ok(Answer::Done);
    }
    let reply = Header {
        kind: ID,
        flags: 0,
        seq: msg.header.seq,
        port: asker.port,
    };
    let mut writer = Writer::new(usize::MAX);
    writer.message(
        reply,
        &GenericBody {
            command: body.command,
            version: VERSION,
        },
        |out| {
            if let Some(link) = link {
                out.nested(HEADER, |out| {
                    out.u32(INDEX, link.index());
                    out.string(DEVICE, link.interface.name.as_bytes());
                });
                settings(out, link, body.command, compact);
            }
            if body.command == STRSET {
                strings(out, attrs);
            }
        },
    );
    Ok(Answer::Reply(writer.into_bytes()))
}
