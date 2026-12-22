//! Link settings, features and strings of the ethtool generic netlink family.
use super::{
    Answer, Asker, AttributeWriter, Attributes, Errno, Family, GenericBody, Header, Message,
    Result, Writer, CAN_DO, UNS_ADMIN_PERM,
};
use crate::{
    namespace::Net,
    netdev::{
        config::Link,
        ethtool::{
            autoneg, changeable, features, pace, set_features, COUNTERS, FEATURES, NAMES, STATS,
        },
        What,
    },
};

pub const ID: u16 = 0x12;
const VERSION: u8 = 1;
const STRSET: u8 = 1;
const LINKINFO: u8 = 2;
const LINKMODES: u8 = 4;
const LINKMODES_SET: u8 = 5;
const LINKSTATE: u8 = 6;
const FEATURES_GET: u8 = 11;
const FEATURES_SET: u8 = 12;
const COMMANDS: [(u8, u32); 7] = [
    (STRSET, CAN_DO),
    (LINKINFO, CAN_DO),
    (LINKMODES, CAN_DO),
    (LINKMODES_SET, CAN_DO | UNS_ADMIN_PERM),
    (LINKSTATE, CAN_DO),
    (FEATURES_GET, CAN_DO),
    (FEATURES_SET, CAN_DO | UNS_ADMIN_PERM),
];
pub const FAMILY: Family = Family {
    id: ID,
    name: b"ethtool",
    version: VERSION,
    attributes: 0,
    operations: &COMMANDS,
};

/// Whether `command` changes something, which takes `CAP_NET_ADMIN`.
pub(super) fn changes(command: u8) -> bool {
    matches!(command, LINKMODES_SET | FEATURES_SET)
}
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
const BIT_VALUE: u16 = 3;
const VALUE: u16 = 4;
const MASK: u16 = 5;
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

/// The bits that a bitset of [`FEATURES`] is about, and those of them that are
/// set in it.
fn read_bitset(set: Attributes) -> Result<(u32, u32)> {
    const ALL: u32 = (1 << NAMES.len()) - 1;
    let is_whole = set.get(NO_MASK).is_some();
    let size = set.u32(SIZE)?;
    let (mut which, mut values) = (0, 0);
    if let Some(bits) = set.nested(BITS) {
        for (_, bit) in bits.iter().filter(|(kind, _)| *kind == BIT) {
            let bit = Attributes::new(bit);
            let name = bit.string(BIT_NAME);
            let index = match (bit.u32(BIT_INDEX)?, name) {
                (Some(index), _) => index as usize,
                (None, Some(name)) => NAMES
                    .iter()
                    .position(|own| own.as_bytes() == name)
                    .ok_or(Errno::EINVAL)?,
                (None, None) => return Err(Errno::EINVAL.into()),
            };
            let own = NAMES.get(index).ok_or(Errno::EINVAL)?;
            if name.is_some_and(|name| name != own.as_bytes()) {
                return Err(Errno::EINVAL.into());
            }
            which |= 1 << index;
            if is_whole || bit.get(BIT_VALUE).is_some() {
                values |= 1 << index;
            }
        }
    } else {
        size.ok_or(Errno::EINVAL)?;
        values = set.u32(VALUE)?.ok_or(Errno::EINVAL)?;
        if !is_whole {
            which = set.u32(MASK)?.ok_or(Errno::EINVAL)?;
        }
        if (which | values) & !ALL != 0 {
            return Err(Errno::EINVAL.into());
        }
    }
    Ok((if is_whole { ALL } else { which }, values))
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
            let changeable = changeable(link);
            for (kind, bits) in [
                (HW, changeable),
                (WANTED, active),
                (ACTIVE, active),
                (FIXED, active & !changeable),
            ] {
                bitset(out, kind, compact, bits);
            }
        }
        _ => {}
    }
}
pub(super) fn request(net: &Net, asker: &Asker, msg: &Message) -> Result<Answer> {
    let (body, rest) = msg.parse::<GenericBody>()?;
    if !COMMANDS.iter().any(|&(command, _)| command == body.command) {
        return Err(Errno::EOPNOTSUPP.into());
    }
    if changes(body.command) && !asker.rights.over(net) {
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
    if body.command == FEATURES_SET {
        let link = link.ok_or(Errno::EINVAL)?;
        let wanted = attrs.nested(WANTED).ok_or(Errno::EINVAL)?;
        let (which, values) = read_bitset(wanted)?;
        set_features(link, which, values);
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
