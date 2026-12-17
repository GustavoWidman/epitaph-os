//! The matches and targets of iptables, which `iptables-nft` puts in rules
//! as they are: a name, a revision and a C struct.

use alloc::{boxed::Box, sync::Arc};

use abi::Errno;
use net::netlink::{AttributeWriter, Header, Message, Writer};

use crate::{
    context::family,
    expr::{Build, Expression},
    wire::{message_type, Answer, Asker, Attrs, Generic, Put, Result},
};

mod bridge;
mod matches;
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
/// The most bytes of one struct.
const MOST: usize = 1024;

/// What names an extension, and its struct to hand back.
pub struct Info {
    name: &'static str,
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

/// An extension there is: its name, its revisions with the length of the
/// struct of each, and how much of that programs see when not all.
struct Known {
    name: &'static str,
    revisions: &'static [(u32, usize)],
    shown: Option<usize>,
}

const fn known(name: &'static str, revisions: &'static [(u32, usize)]) -> Known {
    Known {
        name,
        revisions,
        shown: None,
    }
}

fn find(list: &'static [Known], attrs: &Attrs) -> Result<(&'static Known, u32, usize)> {
    let name = attrs.string(NAME, LONGEST + 1)?.ok_or(Errno::EINVAL)?;
    let revision = attrs.need32(REVISION)? & 0xff;
    list.iter()
        .filter(|known| known.name.as_bytes() == name)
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
    fn parse(list: &'static [Known], attrs: &Attrs) -> Result<Info> {
        let (known, revision, size) = find(list, attrs)?;
        let bytes = attrs.get(INFO).ok_or(Errno::EINVAL)?;
        if known.name == "among" {
            bridge::validate_among(bytes)?;
        } else if bytes.len() < size || bytes.len() > size.next_multiple_of(8) || size > MOST {
            return Err(Errno::EINVAL.into());
        }
        Ok(Info {
            name: known.name,
            revision,
            bytes: bytes.into(),
            shown: known.shown.unwrap_or(bytes.len()),
        })
    }

    fn fields(&self) -> Fields<'_> {
        Fields(&self.bytes)
    }

    fn write(&self, out: &mut AttributeWriter) {
        out.string(NAME, self.name.as_bytes());
        out.be32(REVISION, self.revision);
        let mut bytes = self.bytes.to_vec();
        let shown = self.shown.min(bytes.len());
        bytes[shown..].fill(0);
        out.bytes(INFO, &bytes);
    }
}

pub fn parse_match(attrs: &Attrs, build: &mut Build) -> Result<Arc<dyn Expression>> {
    if build.family == family::BRIDGE {
        return bridge::parse(attrs, bridge::MATCHES, false);
    }
    if attrs.string(NAME, LONGEST + 1)? == Some(b"set") {
        return Ok(Arc::new(set::Rule::parse(
            Info::parse(matches::KNOWN, attrs)?,
            build,
        )?));
    }
    Ok(Arc::new(matches::Match::parse(attrs, build)?))
}

pub fn parse_target(attrs: &Attrs, build: &mut Build) -> Result<Arc<dyn Expression>> {
    if build.family == family::BRIDGE {
        return bridge::parse(attrs, bridge::TARGETS, true);
    }
    if build.family == family::ARP {
        return bridge::parse(attrs, bridge::ARP, true);
    }
    if attrs.string(NAME, LONGEST + 1)? == Some(b"SET") {
        return Ok(Arc::new(set::Rule::parse(
            Info::parse(targets::KNOWN, attrs)?,
            build,
        )?));
    }
    Ok(Arc::new(targets::Target::parse(attrs, build)?))
}

/// Answers whether there is an extension with a revision.
pub fn request(asker: &Asker, message: &Message) -> Result<Answer> {
    const GET: u8 = 0;
    let (body, rest) = message.parse::<Generic>().map_err(|_| Errno::EINVAL)?;
    if message.header.kind as u8 != GET {
        return Err(Errno::EINVAL.into());
    }
    let attrs = Attrs::new(rest);
    let target = attrs.need32(IS_TARGET)?;
    let list = match (body.family, target) {
        (family::BRIDGE, 0) => bridge::MATCHES,
        (family::BRIDGE, _) => bridge::TARGETS,
        (family::ARP, 1) => bridge::ARP,
        (_, 0) => matches::KNOWN,
        _ => targets::KNOWN,
    };
    let (known, revision, _) = find(list, &attrs)?;
    let header = Header {
        kind: message_type(SUBSYSTEM, GET),
        flags: 0,
        seq: message.header.seq,
        port: asker.port,
    };
    let mut writer = Writer::new(usize::MAX);
    writer.message(header, &body, |out| {
        out.string(NAME, known.name.as_bytes());
        out.be32(REVISION, revision);
        out.be32(IS_TARGET, target);
    });
    Ok(Answer::Reply(writer.into_bytes()))
}
