//! The matches and targets of iptables, which `iptables-nft` puts in rules
//! as they are: a name, a revision and a C struct.

use alloc::{boxed::Box, sync::Arc};

use abi::Errno;
use net::netlink::{flags, AttributeWriter, Header, Message, Writer};

use crate::{
    context::{family, Hook},
    expr::{Build, Expression, Kind, Place},
    ipset::flag,
    wire::{message_type, Answer, Asker, Attrs, Generic, Put, Result},
};

mod bridge;
mod connlimit;
mod matches;
mod mss;
mod recent;
mod set;
mod targets;

/// `NFNL_SUBSYS_NFT_COMPAT`
pub const SUBSYSTEM: u8 = 11;

const NAME: u16 = 1;
const REVISION: u16 = 2;
const INFO: u16 = 3;
/// `NFTA_COMPAT_TYPE`
const IS_TARGET: u16 = 3;

/// The longest name, `XT_EXTENSION_MAXNAMELEN`.
const LONGEST: usize = 29;
/// `XT_DSCP_MAX`
const MOST_DSCP: u8 = 63;
/// The most bytes of one struct. It never gets lower, for the sake of
/// [records](crate::record).
const MOST: usize = 1024;

/// What names an extension, and its struct to hand back.
pub struct Info {
    known: &'static Known,
    revision: u32,
    bytes: Box<[u8]>,
    /// The first bytes that are the kernel's own, which no program sees.
    shown: usize,
}

/// Bytes of a C struct in the machine's order; zero past its end.
#[derive(Clone, Copy)]
struct Fields<'a>(&'a [u8]);

impl Fields<'_> {
    fn array<const N: usize>(&self, at: usize) -> [u8; N] {
        let found = self.0.get(at..at + N);
        found
            .and_then(|bytes| bytes.try_into().ok())
            .unwrap_or([0; N])
    }

    fn u8(&self, at: usize) -> u8 {
        self.array::<1>(at)[0]
    }

    fn u16(&self, at: usize) -> u16 {
        u16::from_ne_bytes(self.array(at))
    }

    fn u32(&self, at: usize) -> u32 {
        u32::from_ne_bytes(self.array(at))
    }

    fn be16(&self, at: usize) -> u16 {
        u16::from_be_bytes(self.array(at))
    }

    /// An address of a family, as [`crate::conntrack::tuple::Address`].
    fn address(&self, at: usize, v6: bool) -> u128 {
        match v6 {
            true => u128::from_be_bytes(self.array(at)),
            false => u32::from_be_bytes(self.array(at)).into(),
        }
    }
}

/// The families of tables that Linux registers an extension for, a bit for
/// each `NFPROTO_*`.
mod families {
    use crate::context::family;

    pub const IPV4: u32 = 1 << family::IPV4;
    pub const IPV6: u32 = 1 << family::IPV6;
    pub const IP: u32 = IPV4 | IPV6;
    pub const ARP: u32 = 1 << family::ARP;
    /// `NFPROTO_UNSPEC`: every one.
    pub const ANY: u32 = u32::MAX;
}

/// An extension there is: its name, its revisions with the length of the
/// struct of each, how much of that programs see when not all, and what
/// Linux's `struct xt_match` or `struct xt_target` asks of its rules.
struct Known {
    name: &'static str,
    revisions: &'static [(u32, usize)],
    shown: Option<usize>,
    families: u32,
    /// The only table it may be in.
    table: Option<&'static str>,
    /// The hooks packets may come to it from, or none for any.
    hooks: u32,
    /// The protocol that its rule has to ask for.
    protocol: Option<u8>,
}

const fn known(name: &'static str, revisions: &'static [(u32, usize)]) -> Known {
    Known {
        name,
        revisions,
        shown: None,
        families: families::ANY,
        table: None,
        hooks: 0,
        protocol: None,
    }
}

impl Known {
    const fn of(mut self, families: u32) -> Known {
        self.families = families;
        self
    }

    const fn table(mut self, table: &'static str) -> Known {
        self.table = Some(table);
        self
    }

    const fn hooks(mut self, hooks: u32) -> Known {
        self.hooks = hooks;
        self
    }

    const fn protocol(mut self, protocol: u8) -> Known {
        self.protocol = Some(protocol);
        self
    }

    const fn shown(mut self, bytes: usize) -> Known {
        self.shown = Some(bytes);
        self
    }
}

const PREROUTING: u32 = Hook::Prerouting.bit();
const INPUT: u32 = Hook::Input.bit();
const FORWARD: u32 = Hook::Forward.bit();
const OUTPUT: u32 = Hook::Output.bit();
const POSTROUTING: u32 = Hook::Postrouting.bit();

/// The extensions that only bridges or ARP have, which come before those of the
/// same name for any family.
fn particular(family: u8, target: bool) -> &'static [Known] {
    match (family, target) {
        (family::BRIDGE, false) => bridge::MATCHES,
        (family::BRIDGE, true) => bridge::TARGETS,
        (family::ARP, true) => bridge::ARP,
        _ => &[],
    }
}

fn find(list: &'static [Known], attrs: &Attrs, family: u8) -> Result<(&'static Known, u32, usize)> {
    let name = attrs.string(NAME, LONGEST + 1)?.ok_or(Errno::EINVAL)?;
    let revision = attrs.need32(REVISION)? & 0xff;
    let family = 1_u32.checked_shl(family.into()).unwrap_or(0);
    list.iter()
        .filter(|known| known.name.as_bytes() == name && known.families & family != 0)
        .flat_map(|known| {
            known
                .revisions
                .iter()
                .map(move |&(r, size)| (known, r, size))
        })
        .find(|&(_, found, _)| found == revision)
        .ok_or(Errno::ENOENT.into())
}

impl Info {
    /// Reads one and makes the checks of Linux's `xt_check_match` and
    /// `xt_check_target`, which come before the extension's own.
    fn parse(list: &'static [Known], attrs: &Attrs, build: &Build) -> Result<Info> {
        let (known, revision, size) = find(list, attrs, build.family)?;
        let bytes = attrs.get(INFO).ok_or(Errno::EINVAL)?;
        if known.name == "among" {
            bridge::validate_among(bytes)?;
        } else if bytes.len() < size || bytes.len() > size.next_multiple_of(8) || size > MOST {
            return Err(Errno::EINVAL.into());
        }
        let info = Info {
            known,
            revision,
            bytes: bytes.into(),
            shown: known.shown.unwrap_or(bytes.len()),
        };
        let wrong_table = known
            .table
            .is_some_and(|table| build.table().name.as_ref() != table.as_bytes());
        let wrong_protocol = known
            .protocol
            .is_some_and(|protocol| build.compat != Some((protocol.into(), false)));
        // Only what is registered for ARP works there.
        let not_of_arp = build.family == family::ARP && known.families == families::ANY;
        if wrong_table || wrong_protocol || not_of_arp {
            return Err(Errno::EINVAL.into());
        }
        info.check_hooks(build.hooks)?;
        Ok(info)
    }

    /// Fails when packets come to it from hooks that it does not work in.
    fn check_hooks(&self, hooks: u32) -> Result<()> {
        if self.known.hooks != 0 && hooks & !self.known.hooks != 0 {
            return Err(Errno::EINVAL.into());
        }
        let fields = self.fields();
        let from = |mask: u32| hooks & mask != 0;
        let refused = match self.known.name {
            // Limits to the interface in or out, where there is none.
            "addrtype" if self.revision == 1 => {
                let flags = fields.u32(4);
                flags & 4 != 0 && from(OUTPUT | POSTROUTING)
                    || flags & 8 != 0 && from(PREROUTING | INPUT)
            }
            // Clamping to the path MTU before the route is known.
            "TCPMSS" => fields.u16(0) == mss::OF_PATH && from(!(FORWARD | OUTPUT | POSTROUTING)),
            // The port out of locally sent packets that are not bridged.
            "physdev" => {
                const OUT: u8 = 2;
                const BRIDGED: u8 = 4;
                const IS_OUT: u8 = 16;
                let (invert, flags) = (fields.u8(64), fields.u8(65));
                flags & (OUT | IS_OUT) != 0 && flags & !invert & BRIDGED == 0 && from(OUTPUT)
            }
            // The priority or queue of a packet from a set.
            "SET" if self.revision == 3 => {
                let mapped = fields.u16(8) != u16::MAX;
                let set = fields.u32(12) & (flag::MAP_SKBPRIO | flag::MAP_SKBQUEUE) != 0;
                mapped && set && from(!(FORWARD | OUTPUT | POSTROUTING))
            }
            _ => false,
        };
        match refused {
            true => Err(Errno::EINVAL.into()),
            false => Ok(()),
        }
    }

    /// What Linux asks of it for every base chain that packets come to it
    /// from, as `nft_match_validate` and `nft_target_validate` do.
    fn validate(&self, place: &Place) -> Result<()> {
        if place.family == family::NETDEV || place.hook > Hook::Postrouting {
            return Err(Errno::EOPNOTSUPP.into());
        }
        self.check_hooks(place.hook.bit())?;
        let fits = match self.known.table {
            // Chains of bridges translate as filters.
            Some("nat") if place.family == family::BRIDGE => place.kind == Kind::Filter,
            Some("nat") => place.kind == Kind::Nat,
            // The chains that `iptables -t raw` makes.
            Some("raw") => {
                const RAW: i32 = -300;
                matches!(place.family, family::IPV4 | family::IPV6)
                    && matches!(place.hook, Hook::Prerouting | Hook::Output)
                    && place.priority == RAW
            }
            _ => true,
        };
        match fits {
            true => Ok(()),
            false => Err(Errno::EINVAL.into()),
        }
    }

    fn fields(&self) -> Fields<'_> {
        Fields(&self.bytes)
    }

    fn write(&self, out: &mut AttributeWriter) {
        out.string(NAME, self.known.name.as_bytes());
        out.be32(REVISION, self.revision);
        let mut bytes = self.bytes.to_vec();
        let shown = self.shown.min(bytes.len());
        bytes[shown..].fill(0);
        out.bytes(INFO, &bytes);
    }
}

pub fn parse_match(attrs: &Attrs, build: &mut Build) -> Result<Arc<dyn Expression>> {
    let particular = particular(build.family, false);
    if find(particular, attrs, build.family).is_ok() {
        return bridge::parse(attrs, build, particular, false);
    }
    let info = Info::parse(matches::KNOWN, attrs, build)?;
    Ok(match info.known.name {
        "connlimit" => Arc::new(connlimit::Rule::parse(info, build)?),
        "recent" => Arc::new(recent::Rule::parse(info, build)?),
        "set" => Arc::new(set::Rule::parse(info, build)?),
        _ => Arc::new(matches::Match::parse(info, build)?),
    })
}

pub fn parse_target(attrs: &Attrs, build: &mut Build) -> Result<Arc<dyn Expression>> {
    let particular = particular(build.family, true);
    if find(particular, attrs, build.family).is_ok() {
        return bridge::parse(attrs, build, particular, true);
    }
    if attrs.string(NAME, LONGEST + 1)? == Some(b"SET") {
        return Ok(Arc::new(set::Rule::parse(
            Info::parse(targets::KNOWN, attrs, build)?,
            build,
        )?));
    }
    let target = targets::Target::parse(attrs, build)?;
    // The verdicts of a target for any family are not those of a bridge's.
    if build.family == family::BRIDGE {
        return Err(Errno::ENOENT.into());
    }
    Ok(Arc::new(target))
}

/// Reads a match or target as an entry of a legacy table has it. Says with it how
/// many bytes of its struct programs see.
pub(crate) fn entry(
    name: &[u8],
    revision: u8,
    info: &[u8],
    target: bool,
    build: &mut Build,
) -> Result<(Arc<dyn Expression>, usize)> {
    let mut bytes = asked::room(3 * net::netlink::ATTRIBUTE + LONGEST + 8 + info.len() + 8)?;
    let revision_bytes = u32::from(revision).to_be_bytes();
    for (kind, value) in [(NAME, name), (REVISION, &revision_bytes), (INFO, info)] {
        let length = (net::netlink::ATTRIBUTE + value.len()) as u16;
        bytes.extend(length.to_ne_bytes());
        bytes.extend(kind.to_ne_bytes());
        bytes.extend(value);
        bytes.resize(bytes.len().next_multiple_of(4), 0);
    }
    let attrs = Attrs::new(&bytes);
    let list = match target {
        true => targets::KNOWN,
        false => matches::KNOWN,
    };
    let known = find(list, &attrs, build.family).map_err(|refused| {
        // Another revision of it is there.
        let last = last_revision(name, revision.into(), build.family, target);
        match last.is_err_and(|refused| refused.errno == Errno::EPROTONOSUPPORT) {
            true => Errno::EPROTOTYPE.into(),
            false => refused,
        }
    })?;
    let shown = known.0.shown.unwrap_or(info.len());
    let made = match target {
        true => parse_target(&attrs, build)?,
        false => parse_match(&attrs, build)?,
    };
    Ok((made, shown))
}

/// The last revision there is of an extension, if there is the one asked for.
/// As in Linux, those for any family count only when the family itself has not
/// got that one.
pub(crate) fn last_revision(name: &[u8], revision: u32, family: u8, target: bool) -> Result<u32> {
    let list = match target {
        true => targets::KNOWN,
        false => matches::KNOWN,
    };
    let of_family =
        |known: &&Known| known.families != families::ANY && known.families & 1 << family != 0;
    let own = particular(family, target).iter();
    let mut own = own.chain(list.iter().filter(of_family));
    let mut any = list.iter().filter(|known| known.families == families::ANY);
    let mut last = None;
    let mut look = |found: &mut dyn Iterator<Item = &'static Known>| {
        let mut is_there = false;
        for known in found.filter(|known| known.name.as_bytes() == name) {
            for &(one, _) in known.revisions {
                last = last.max(Some(one));
                is_there |= one == revision;
            }
        }
        is_there
    };
    let is_there = look(&mut own) || look(&mut any);
    match last {
        Some(last) if is_there => Ok(last),
        Some(_) => Err(Errno::EPROTONOSUPPORT.into()),
        None => Err(Errno::ENOENT.into()),
    }
}

/// The names of all matches or targets of a family, each as often as it has
/// revisions. Those for any family come first.
pub(crate) fn names(family: u8, target: bool) -> impl Iterator<Item = &'static str> {
    let list = match target {
        true => targets::KNOWN,
        false => matches::KNOWN,
    };
    let of = move |any: bool| {
        let known = list.iter().filter(move |known| {
            known.families & 1 << family != 0 && (known.families == families::ANY) == any
        });
        known.flat_map(|known| known.revisions.iter().map(|_| known.name))
    };
    of(true).chain(of(false))
}

/// Answers whether there is an extension with a revision, and which is its
/// last.
pub fn request(asker: &Asker, message: &Message) -> Result<Answer> {
    const GET: u8 = 0;
    const FAMILIES: u32 = families::IP | families::ARP | 1 << family::BRIDGE;
    let (body, rest) = message.parse::<Generic>().map_err(|_| Errno::EINVAL)?;
    if message.header.kind as u8 != GET {
        return Err(Errno::EINVAL.into());
    }
    let attrs = Attrs::new(rest);
    let name = attrs.string(NAME, LONGEST + 1)?.ok_or(Errno::EINVAL)?;
    let revision = attrs.need32(REVISION)? & 0xff;
    let target = attrs.need32(IS_TARGET)?;
    if 1_u32.checked_shl(body.family.into()).unwrap_or(0) & FAMILIES == 0 {
        return Err(Errno::EINVAL.into());
    }
    let last = last_revision(name, revision, body.family, target == 1)?;
    let header = Header {
        kind: message_type(SUBSYSTEM, GET),
        flags: flags::MULTI,
        seq: message.header.seq,
        port: asker.port,
    };
    let mut writer = Writer::new(usize::MAX);
    writer.message(header, &body, |out| {
        out.string(NAME, name);
        out.be32(REVISION, last);
        out.be32(IS_TARGET, target);
    });
    Ok(Answer::Reply(writer.into_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::expr::{state::Bucket, Keeps};

    /// One with a struct of zeros.
    fn some(known: &'static Known, &(revision, size): &(u32, usize)) -> Info {
        Info {
            known,
            revision,
            bytes: alloc::vec![0; size].into(),
            shown: size,
        }
    }

    /// Whoever adds one decides what it keeps, as no record has it otherwise.
    #[test]
    fn a_record_knows_every_extension() {
        let bucket = Bucket::default;
        let of_ip = matches::KNOWN.iter().map(|known| (known, false));
        let of_ip = of_ip.chain(targets::KNOWN.iter().map(|known| (known, true)));
        let mut unknown = alloc::vec::Vec::new();
        for (known, target) in of_ip {
            for revision in known.revisions {
                let info = some(known, revision);
                let keeps = match (known.name, target) {
                    // They have types of their own.
                    ("connlimit" | "recent" | "set", false) | ("SET", true) => continue,
                    (_, true) => targets::Target { info, v6: false }.keeps(),
                    (_, false) => matches::Match::of(info).keeps(),
                };
                if keeps == Keeps::Unknown {
                    unknown.push(known.name);
                }
            }
        }
        let of_bridges = [bridge::MATCHES, bridge::TARGETS, bridge::ARP];
        for known in of_bridges.into_iter().flatten() {
            let info = some(known, &known.revisions[0]);
            let rule = bridge::Rule {
                info,
                target: false,
                bucket: bucket(),
            };
            if rule.keeps() == Keeps::Unknown {
                unknown.push(known.name);
            }
        }
        assert!(unknown.is_empty(), "{unknown:?}");
    }
}
