//! The requests of `NETLINK_ROUTE`, with the checks and errors of Linux's
//! `rtnetlink.c`, `devinet.c`, `addrconf.c`, `fib_rules.c` and the route
//! code, and the messages that announce changes.
//!
//! What Linux has and this kernel does not is refused with `EOPNOTSUPP`
//! rather than ignored.

use alloc::{boxed::Box, vec::Vec};
use core::net::IpAddr;

use abi::{
    socket::{AF_BRIDGE, AF_INET, AF_INET6},
    Errno,
};
use net::netlink::{flags as nlm, group, kind, Attributes, Body, Error, Header, Message, Writer};

use super::{address, bridge, link, namespace, neighbor, nexthop, route, rule, stats, Rights};
use crate::{
    namespace::Net,
    netdev::config::{Change, Config, Origin},
};

/// What answers a request.
pub enum Answer {
    /// Only an acknowledgment, if it was asked for.
    Done,
    /// One message, then that.
    Reply(Vec<u8>),
    /// A subsystem-specific NLMSG_ERROR, already an acknowledgment.
    Error(Vec<u8>),
    /// A dump, which ends with a message of its own.
    Dump(Dump),
}

/// Why a request fails: the error, and more of it for a person to read.
#[derive(Clone, Copy, Debug)]
pub struct Refused {
    pub errno: Errno,
    pub why: Option<&'static str>,
    /// Where in the request the attribute to blame starts.
    pub offset: Option<u32>,
}

impl From<Errno> for Refused {
    fn from(errno: Errno) -> Refused {
        Refused {
            errno,
            why: None,
            offset: None,
        }
    }
}

impl From<Error> for Refused {
    fn from(error: Error) -> Refused {
        let errno = match error {
            Error::Truncated | Error::Invalid => Errno::EINVAL,
            Error::Range => Errno::ERANGE,
        };
        errno.into()
    }
}

pub(super) type Result<T> = core::result::Result<T, Refused>;

/// Fails with `errno` and, for who reads it, `why`.
pub(super) fn refuse<T>(errno: Errno, why: &'static str) -> Result<T> {
    Err(Refused {
        errno,
        why: Some(why),
        offset: None,
    })
}

/// Who asks, and how.
#[derive(Clone, Copy)]
pub struct Asker<'a> {
    pub port: u32,
    pub rights: &'a Rights<'a>,
    /// Dumps list only what their requests name, and fail for one that
    /// names something they do not know: `NETLINK_GET_STRICT_CHK`.
    pub strict: bool,
    /// Failures come with words for a person: `NETLINK_EXT_ACK`.
    pub explained: bool,
}

/// Runs `request` on `net`, or fails as it is refused: only who has rights
/// over it changes anything.
#[inline(never)]
pub fn request(net: &Net, asker: &Asker, request: &Message) -> Result<Answer> {
    let header = request.header;
    if header.kind > kind::MAX {
        return Err(Errno::EOPNOTSUPP.into());
    }
    // Linux ignores a request without even a family.
    let Some(&family) = request.body().first() else {
        return Ok(Answer::Done);
    };
    // New, del, get and set, four types to each object.
    let get = header.kind % 4 == 2;
    if !get && !asker.rights.over(net) {
        return Err(Errno::EPERM.into());
    }
    let origin = Origin {
        port: asker.port,
        seq: header.seq,
        echo: header.flags & nlm::ECHO != 0,
    };
    let reply = Header {
        kind: 0,
        flags: 0,
        seq: header.seq,
        port: asker.port,
    };
    if get && header.flags & nlm::DUMP != 0 {
        let header = Header {
            flags: nlm::MULTI,
            ..reply
        };
        return dump(net, asker, family, request, header).map(Answer::Dump);
    }
    if get {
        return change_or_get(net, asker, request, origin, reply);
    }
    net.between_sweeps(|| change_or_get(net, asker, request, origin, reply))
}

fn change_or_get(
    net: &Net,
    asker: &Asker,
    request: &Message,
    origin: Origin,
    reply: Header,
) -> Result<Answer> {
    let header = request.header;
    let bridges = request.body().first().map(|&family| family.into()) == Some(AF_BRIDGE);
    match header.kind {
        kind::NEW_QDISC
        | kind::DEL_QDISC
        | kind::GET_QDISC
        | kind::NEW_CLASS
        | kind::GET_CLASS
        | kind::DEL_CLASS => return super::traffic::request(net, request, reply),
        kind::GET_NEIGHBOR if bridges => return bridge::get_station(net, request, reply),
        kind::GET_LINK => return link::get(net, request, reply),
        kind::GET_ADDRESS => return address::get(net, request, reply),
        kind::GET_ROUTE => return route::get(net, request, reply),
        kind::GET_NEIGHBOR => return neighbor::get(net, request, reply),
        kind::GET_STATS => return stats::get(net, asker.strict, request, reply),
        kind::GET_NAMESPACE => return namespace::get(net, asker, request, reply),
        kind::NEW_NAMESPACE => namespace::add(net, request)?,
        kind::GET_NEXTHOP => return nexthop::get(net, request, reply),
        kind::GET_NEXTHOP_BUCKET => nexthop::find_bucket(net, request)?,
        kind::NEW_NEXTHOP => nexthop::add(net, request, origin)?,
        kind::DEL_NEXTHOP => nexthop::delete(net, request, origin)?,
        kind::SET_LINK | kind::DEL_LINK if bridges => bridge::change_link(net, request)?,
        kind::NEW_NEIGHBOR | kind::DEL_NEIGHBOR if bridges => {
            bridge::change_station(net, request)?;
        }
        kind::NEW_LINK | kind::SET_LINK => link::set(net, asker.rights, request, origin)?,
        kind::DEL_LINK => link::delete(net, request, origin)?,
        kind::NEW_ADDRESS => address::add(net, request, origin)?,
        kind::DEL_ADDRESS => address::delete(net, request, origin)?,
        kind::NEW_ROUTE => route::add(net, request, origin)?,
        kind::DEL_ROUTE => route::delete(net, request, origin)?,
        kind::NEW_NEIGHBOR => neighbor::add(net, request, origin)?,
        kind::DEL_NEIGHBOR => neighbor::delete(net, request, origin)?,
        kind::NEW_RULE => rule::add(net, request, origin)?,
        kind::DEL_RULE => rule::delete(net, request, origin)?,
        _ => return Err(Errno::EOPNOTSUPP.into()),
    }
    Ok(Answer::Done)
}

/// The fixed body of `request` and its attributes.
pub(super) fn parse<'a, T: Body>(request: &Message<'a>) -> Result<(T, Attributes<'a>)> {
    let (body, rest) = request.parse()?;
    Ok((body, Attributes::new(rest)))
}

/// The body and attributes that say what a dump is to list. Old programs
/// send less than that, and get everything.
pub(super) fn parse_filter<'a, T: Body + Default>(
    request: &Message<'a>,
    strict: bool,
) -> Result<(T, Attributes<'a>)> {
    match parse(request) {
        Err(_) if !strict => Ok((T::default(), Attributes::new(&[]))),
        Err(error) => refuse(error.errno, "Invalid header for dump request"),
        parsed => parsed,
    }
}

/// Fails for an attribute a strict dump does not know.
pub(super) fn check_filter(attributes: &Attributes, known: &[u16], strict: bool) -> Result<()> {
    if strict && attributes.iter().any(|(kind, _)| !known.contains(&kind)) {
        return refuse(Errno::EINVAL, "Unsupported attribute in dump request");
    }
    Ok(())
}

/// Whether `family` is IPv6, or an error when it is no IP family.
pub(super) fn is_v6(family: u8) -> Result<bool> {
    match u32::from(family) {
        AF_INET => Ok(false),
        AF_INET6 => Ok(true),
        _ => Err(Errno::EOPNOTSUPP.into()),
    }
}

pub(super) fn family_of(addr: IpAddr) -> u8 {
    if addr.is_ipv6() {
        AF_INET6 as u8
    } else {
        AF_INET as u8
    }
}

/// Whether a dump of `family` lists things about `addr`: one of another
/// family than these lists those of every family.
pub(super) fn lists(family: u8, addr: IpAddr) -> bool {
    match u32::from(family) {
        AF_INET => addr.is_ipv4(),
        AF_INET6 => addr.is_ipv6(),
        _ => true,
    }
}

/// The bits of an address.
pub(super) fn width(v6: bool) -> u8 {
    if v6 {
        128
    } else {
        32
    }
}

/// Fails for attributes this kernel has no meaning for, where ignoring
/// them would do something else than asked.
pub(super) fn unsupported(attributes: &Attributes, kinds: &[u16]) -> Result<()> {
    if attributes.iter().any(|(kind, _)| kinds.contains(&kind)) {
        return Err(Errno::EOPNOTSUPP.into());
    }
    Ok(())
}

/// Writes the messages of a dump that fit; true when all are written. It
/// fails when what the dump is about is gone.
type Fill = Box<dyn FnMut(&Net, &mut Writer, Header) -> Result<bool> + Send>;

/// A dump under way, and how far it got.
pub struct Dump {
    header: Header,
    fill: Fill,
}

impl Dump {
    /// A multipart answer whose sender keeps a cursor into a large table.
    pub(super) fn streaming(
        header: Header,
        mut fill: impl FnMut(&Net, &mut Writer, Header) -> bool + Send + 'static,
    ) -> Dump {
        Dump::of_one(header, move |net, writer, header| {
            Ok(fill(net, writer, header))
        })
    }

    /// One of what is in a thing that may go while the dump is under way,
    /// whose end then has the error.
    pub(super) fn of_one(
        header: Header,
        mut fill: impl FnMut(&Net, &mut Writer, Header) -> core::result::Result<bool, Errno>
            + Send
            + 'static,
    ) -> Dump {
        Dump {
            header,
            fill: Box::new(move |net, writer, header| Ok(fill(net, writer, header)?)),
        }
    }

    /// The dump of a request that is wrong, whose end tells why, as Linux
    /// does: it looks at a request when it writes the first messages.
    fn refused(header: Header, refused: Refused) -> Dump {
        Dump {
            header,
            fill: Box::new(move |_, _, _| Err(refused)),
        }
    }

    /// One of what is in the configuration, whose changes `count` counts. If
    /// there were any since the last part, the messages say so, and so does
    /// the end.
    pub(super) fn of_config(
        header: Header,
        count: fn(&Config) -> u64,
        mut fill: impl FnMut(&Net, &Config, &mut Writer, Header) -> core::result::Result<bool, Errno>
            + Send
            + 'static,
    ) -> Dump {
        let mut last = None;
        Dump::of_one(header, move |net, writer, header| {
            let config = net.config();
            let count = count(&config);
            if last.replace(count).is_some_and(|before| before != count) {
                writer.mark(nlm::DUMP_INTR);
            }
            fill(net, &config, writer, header)
        })
    }

    /// A dump of `items`, with a message `write` makes of each. Its header
    /// has no type yet.
    pub fn new<T: Send + 'static>(
        header: Header,
        items: Vec<T>,
        mut write: impl FnMut(&mut Writer, Header, &T) -> bool + Send + 'static,
    ) -> Dump {
        let mut at = 0;
        Dump::streaming(header, move |_, writer, header| {
            while let Some(item) = items.get(at) {
                if !write(writer, header, item) {
                    return false;
                }
                at += 1;
            }
            true
        })
    }

    /// The next messages, which tell of what is in `net`, as many as fit in
    /// `room`, and whether they are the last. The end of the dump comes on
    /// its own, as it does from Linux: a program that has found what it
    /// looked for may skip the rest of what it received, and still read until
    /// the end comes.
    pub fn fill(&mut self, net: &Net, room: Vec<u8>) -> (Vec<u8>, bool) {
        let mut writer = Writer::within(room);
        let filled = (self.fill)(net, &mut writer, self.header);
        let (is_last, error, why, offset) = match filled {
            Ok(is_last) => (is_last, 0, None, None),
            Err(refused) => (true, refused.errno as i32, refused.why, refused.offset),
        };
        let (seq, port) = (self.header.seq, self.header.port);
        let ended = is_last && writer.is_empty() && writer.done(seq, port, error, why, offset);
        (writer.into_bytes(), ended)
    }
}

/// The dump that answers `request`: an error if nothing of its type can be
/// listed.
fn dump(net: &Net, asker: &Asker, family: u8, request: &Message, header: Header) -> Result<Dump> {
    let strict = asker.strict;
    let bridges = u32::from(family) == AF_BRIDGE;
    let dump = match request.header.kind {
        kind::GET_QDISC | kind::GET_CLASS => super::traffic::dump(request, header),
        kind::GET_LINK if bridges => bridge::dump_links(strict, request, header),
        kind::GET_NEIGHBOR if bridges => bridge::dump_stations(net, strict, request, header),
        kind::GET_LINK => link::dump(strict, request, header),
        kind::GET_ADDRESS => address::dump(net, strict, family, request, header),
        kind::GET_MULTICAST => address::multicast(net, strict, family, request, header),
        kind::GET_ROUTE => route::dump(net, strict, family, request, header),
        kind::GET_NEIGHBOR => neighbor::dump(strict, family, request, header),
        kind::GET_RULE => rule::dump(strict, family, request, header),
        kind::GET_STATS => stats::dump(strict, request, header),
        kind::GET_NAMESPACE => namespace::dump(net, asker, request, header),
        kind::GET_NEXTHOP => nexthop::dump(request, header),
        kind::GET_NEXTHOP_BUCKET => nexthop::dump_buckets(net, request, header),
        _ => return Err(Errno::EOPNOTSUPP.into()),
    };
    Ok(dump.unwrap_or_else(|mut refused| {
        if !asker.explained {
            (refused.why, refused.offset) = (None, None);
        }
        Dump::refused(header, refused)
    }))
}

pub(super) fn with(header: Header, kind: u16) -> Header {
    Header { kind, ..header }
}

/// The message that announces `change`, and the group it goes to. The
/// request that made it, if one did, gives it its port and number.
pub fn notification(config: &Config, change: &Change, origin: Option<Origin>) -> (Vec<u8>, u32) {
    let mut writer = Writer::new(usize::MAX);
    let out = &mut writer;
    let by = |new: bool, kind| Header {
        // A type that takes something away follows the one that adds it.
        kind: if new { kind } else { kind + 1 },
        flags: 0,
        seq: origin.map_or(0, |origin| origin.seq),
        port: origin.map_or(0, |origin| origin.port),
    };
    // Linux does not say who changed a link.
    let unasked = |kind| with(Header::default(), kind);
    let of = |v6: bool, groups: (u32, u32)| if v6 { groups.1 } else { groups.0 };
    let group = match change {
        Change::Link(index) => {
            if let Some(changed) = config.link(*index) {
                link::message(out, unasked(kind::NEW_LINK), changed, u32::MAX);
            }
            group::LINK
        }
        // Of what else there is to say of these, devices' events tell.
        Change::Appeared(_) | Change::Renamed(..) => group::LINK,
        Change::Closed(closed) => {
            link::message(out, unasked(kind::NEW_LINK), closed, u32::MAX);
            group::LINK
        }
        Change::DelLink(gone) => {
            link::message(out, unasked(kind::DEL_LINK), gone, u32::MAX);
            group::LINK
        }
        Change::NewAddress(a) | Change::DelAddress(a) => {
            let new = matches!(change, Change::NewAddress(_));
            address::message(out, by(new, kind::NEW_ADDRESS), a);
            of(a.addr.is_ipv6(), (group::IPV4_ADDRESS, group::IPV6_ADDRESS))
        }
        Change::NewRoute(r) | Change::DelRoute(r) => {
            let new = matches!(change, Change::NewRoute(_));
            route::message(out, by(new, kind::NEW_ROUTE), config, r);
            let v6 = r.dst.addr().is_ipv6();
            of(v6, (group::IPV4_ROUTE, group::IPV6_ROUTE))
        }
        Change::NewRule(v6, r) | Change::DelRule(v6, r) => {
            let new = matches!(change, Change::NewRule(..));
            rule::message(out, by(new, kind::NEW_RULE), config, *v6, r);
            of(*v6, (group::IPV4_RULE, group::IPV6_RULE))
        }
        Change::NewNexthop(nexthop) | Change::DelNexthop(nexthop) => {
            let new = matches!(change, Change::NewNexthop(_));
            nexthop::message(out, by(new, kind::NEW_NEXTHOP), nexthop);
            group::NEXTHOP
        }
    };
    (writer.into_bytes(), group)
}
