//! ICMP and ICMPv6: echo replies, the errors the stack sends for traffic
//! nothing takes, the errors it acts on, and raw sockets, which see every
//! datagram of their family and protocol: every ICMP message, as `ping`
//! needs, or any other protocol's. A ping socket, which takes no privilege,
//! sends echo requests and sees the replies to them. Neighbor Discovery goes
//! to `netdev`.

pub mod record;

use alloc::{
    collections::BTreeMap,
    format,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    ffi::CStr,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    ops::RangeInclusive,
    ptr,
    sync::atomic::{AtomicI32, AtomicU16, AtomicUsize, Ordering},
};

use abi::{Errno, Ioctl};
use net::{
    bytes::{Checksum, HEAD},
    charge,
    checksum::Sum,
    conf::V4,
    exception, gso,
    icmp::{Error, HeldBack, Quoted},
    ip::{self, Datagram, Route},
    route::{scope, Flow, Kind as RouteKind},
    wire::{
        icmp::{self, Header},
        ipv4, ipv6, ndp, Malformed,
    },
    Bytes, Packet, Payload,
};
use vfs::{FileOps, OpenFile, OwnedInode, PollEvents, PollHead};

use super::{
    diag::Shown,
    errors::{self, Ear, Errors, Report, Sent, Verdict},
    filter::Filter,
    ports::{Held, Hold, Holder, Range, Taker},
    settings,
    stats::Stat,
    udp::{copy_out, Inbox, Message, Received, RecvFlags},
    Arrival, Asked, Common, Family, Owner, Path, Queue, Seen, Sender, TooLong,
};
use crate::{
    cgroup::PacketFilters,
    fs::nameless::socket_inode,
    namespace::{Net, NetNs},
    netdev::{config::scope_of, ioctl, send_buffer::SendBuffer, socket::WRITABLE},
    poll::Head,
    process::signal::Restart,
    stamp::{self, Last},
    sync::IrqSpinLock,
    uaccess,
};

/// The first `max` bytes of the datagram, IP header included.
fn leading_bytes(datagram: &Datagram, max: usize) -> Vec<u8> {
    let max = max.min(datagram.end);
    let mut out = Vec::with_capacity(max);
    let packet = &datagram.packet;
    for piece in
        core::iter::once(packet.head()).chain(packet.payload.pieces().iter().map(Bytes::as_slice))
    {
        let take = piece.len().min(max - out.len());
        out.extend_from_slice(&piece[..take]);
        if out.len() == max {
            break;
        }
    }
    out
}

/// Tells the sender of `datagram`, which came by interface `index`, what
/// went wrong with it, within the rates the settings give. Nobody hears of
/// what went to a broadcast or multicast address.
#[cold]
pub fn error(datagram: &Datagram, error: Error, index: u32, out: &mut Queue) {
    if let Some((packet, sender)) = complaint(out.net, datagram, error, index) {
        out.send_from(packet, sender);
    }
}

/// Does what [`error`] does, in the name of `from` if there is one, who found
/// out.
#[cold]
pub fn relay(datagram: &Datagram, error: Error, index: u32, from: Option<IpAddr>, out: &mut Queue) {
    if let Some((packet, sender)) = complaint_of(out.net, datagram, error, index, from) {
        out.send_from(packet, sender);
    }
}

/// The packet that tells the sender of `datagram`, unless none is to go.
pub fn complaint(
    net: &Net,
    datagram: &Datagram,
    error: Error,
    index: u32,
) -> Option<(Packet, Sender)> {
    complaint_of(net, datagram, error, index, None)
}

fn complaint_of(
    net: &Net,
    datagram: &Datagram,
    error: Error,
    index: u32,
    finder: Option<IpAddr>,
) -> Option<(Packet, Sender)> {
    let config = net.config();
    let (src, dst) = (datagram.src, datagram.dst);
    let here = config.routes.local(dst, None);
    if !net::icmp::may_answer(datagram) || here == Some(RouteKind::Broadcast) {
        return None;
    }
    let link_local = scope_of(src) == scope::LINK;
    let flow = Flow {
        oif: if link_local {
            net.interface_reached(dst, index)
        } else {
            0
        },
        ..Flow::to(src)
    };
    let path = config.path(&flow).ok()?;
    let from = finder.or_else(|| match here {
        Some(RouteKind::Local) => Some(dst),
        _ => config.source_along(&path, src),
    });
    let (packet, kind) = net::icmp::message(datagram, error, from?)?;
    let rates = net.inet.settings.rates();
    if !path.is_local() && net::icmp::limited(&rates, src.is_ipv6(), kind, error) {
        let rate = if src.is_ipv6() { rates.v6 } else { rates.v4 };
        let mut limiter = net.inet.limiter.lock();
        let redirect = matches!(error, Error::Redirect(_));
        let peer = (!redirect).then(|| (super::peer_hash(src), settings::spacing(rate)));
        if let Err(held_back) = limiter.admit(super::now(), &rates, peer) {
            let stat = match held_back {
                HeldBack::ForAll => Stat::IcmpOutLimitedGlobally,
                HeldBack::ForPeer => Stat::IcmpOutLimitedByHost,
            };
            net.inet.stats.count(src.is_ipv6(), stat);
            return None;
        }
    }
    let sender = Sender {
        device: flow.oif,
        ..Sender::machine()
    };
    Some((packet, sender))
}

/// The ICMP message `report` says that the datagram of `quoted`, one of this
/// machine's, did not get there. A TCP connection that is being made fails,
/// and what other socket sent it hears.
fn returned(net: &Net, quoted: &Quoted, verdict: Verdict, report: &Report, out: &mut Queue) {
    let local = SocketAddr::new(quoted.src, quoted.source_port());
    let remote = SocketAddr::new(quoted.dst, quoted.destination_port());
    let family = family_of(quoted.dst);
    match quoted.protocol {
        ip::UDP => {
            let data = &report.quote[quoted.payload_at..];
            super::udp::returned(net, (local, remote), verdict, report, data);
            super::outer::returned(net, quoted, report);
        }
        ip::TCP if !verdict.too_big && verdict.error != Errno::EPROTO => {
            let key = (local, super::scoped(remote, report.arrival.index));
            let has_no_way = errors::has_no_way(&report.header, family == Family::V6);
            super::tcp::failed(key, quoted.sequence(), verdict.error, has_no_way, out)
        }
        ip::ICMP | ip::ICMPV6 => {
            if let Some(socket) = pinged(net, quoted) {
                socket.returned(quoted, verdict, report);
            }
        }
        _ => super::outer::returned(net, quoted, report),
    }
    net.inet.raw.each(family, quoted.protocol, |socket| {
        socket.returned(quoted, verdict, report);
    });
}

/// The ping socket that sent the echo request of `quoted`.
fn pinged(net: &Net, quoted: &Quoted) -> Option<Arc<RawSocket>> {
    let family = family_of(quoted.dst);
    if quoted.upper[0] != echo_request(family) {
        return None;
    }
    let ident = u16::from_be_bytes([quoted.upper[4], quoted.upper[5]]);
    ping(net, ident, quoted.src, None)
}

/// The path of the datagram of `quoted`, one of this machine's that starts
/// with `quote`, takes packets of `mtu` bytes at most. Believed of datagrams
/// some socket can have sent.
///
/// The one who says so was heard on interface `index`, or the path leaves by
/// it.
pub fn too_big(quoted: &Quoted, quote: &[u8], mtu: usize, index: u32, out: &mut Queue) {
    let net = out.net;
    let local = SocketAddr::new(quoted.src, quoted.source_port());
    let remote = SocketAddr::new(quoted.dst, quoted.destination_port());
    let least = if quoted.dst.is_ipv6() {
        ipv6::MIN_MTU
    } else {
        exception::MIN_V4_MTU
    };
    let mtu = mtu.max(least);
    let sent = match quoted.protocol {
        ip::TCP => {
            let key = (local, super::scoped(remote, index));
            super::tcp::too_big(key, quoted.sequence(), mtu, out)
        }
        ip::UDP => {
            let ports = &net.inet.udp;
            ports
                .lookup(local.port(), local.ip(), remote, None, |_| true)
                .is_some()
                || super::outer::sent(net, quoted, quote, index)
        }
        protocol => {
            net.inet.raw.has(family_of(quoted.dst), protocol)
                || pinged(net, quoted).is_some()
                || super::outer::sent(net, quoted, quote, index)
        }
    };
    if sent {
        net.inet.learned.learn(quoted.dst, |known| {
            known.mtu = if known.mtu == 0 {
                mtu
            } else {
                mtu.min(known.mtu)
            };
        });
    }
}

fn send(route: Route, header: Header, payload: Payload, sender: Sender, out: &mut Queue) {
    out.send_from(build(&route, header, payload), sender);
}

/// The packet of an ICMP message, whose checksum the stack fills in.
fn build(route: &Route, header: Header, payload: Payload) -> Packet {
    let protocol = if route.dst.is_ipv6() {
        ip::ICMPV6
    } else {
        ip::ICMP
    };
    let mut bytes = [0u8; icmp::HEADER];
    header.emit(&mut bytes);
    ip::build(route, protocol, &bytes, 2, payload)
}

/// An ICMP message arriving on interface `index`, for the filters of sockets
/// on `came_by`: raw sockets see it, Neighbor Discovery goes to the interface,
/// then the stack answers an echo request to one of its addresses and hands an
/// error to the protocol it is about.
pub fn input(datagram: &Datagram, index: u32, came_by: u32, out: &mut Queue) {
    let v6 = datagram.dst.is_ipv6();
    if (datagram.protocol == ip::ICMPV6) != v6 {
        return;
    }
    let stats = &out.net.inet.stats;
    let (header, payload) = match datagram.icmp() {
        Ok(parts) => parts,
        Err(error) => {
            stats.count(v6, Stat::IcmpIn);
            stats.count(v6, Stat::IcmpInErrors);
            if error == Malformed::Checksum {
                stats.count(v6, Stat::IcmpInChecksumErrors);
            }
            return;
        }
    };
    stats.icmp(v6, false, header.kind);
    deliver_icmp(out.net, datagram, header, index, came_by);
    if v6 && matches!(header.kind, 130 | 131) {
        super::multicast::input(out.net, index, datagram);
        return;
    }
    if v6
        && matches!(
            header.kind,
            ndp::ROUTER_SOLICITATION
                | ndp::ROUTER_ADVERTISEMENT
                | ndp::NEIGHBOR_SOLICITATION
                | ndp::NEIGHBOR_ADVERTISEMENT
        )
    {
        crate::netdev::ethernet::ndp_input(out.net, index, datagram);
        return;
    }
    let net = out.net;
    let settings = &net.inet.settings;
    let off = |setting: &AtomicI32| setting.load(Ordering::Relaxed) == 0;
    let place = net.config().routes.local(datagram.dst, None);
    let here = place == Some(RouteKind::Local);
    let family = family_of(datagram.dst);
    if header.kind == echo_request(family) {
        let answers = if v6 {
            off(&settings.ignore_echo6)
                && (!datagram.dst.is_multicast() || off(&settings.ignore_multicast_echo6))
                && (place != Some(RouteKind::Anycast) || off(&settings.ignore_anycast_echo6))
        } else {
            off(&settings.ignore_echo) && (here || off(&settings.ignore_broadcast_echo))
        };
        let from = if here {
            Some(datagram.dst)
        } else {
            net.config().select_source(index, datagram.src)
        };
        let Some(from) = from.filter(|_| answers) else {
            return;
        };
        let reply = Header {
            kind: echo_reply(family),
            code: 0,
            checksum: 0,
            rest: header.rest,
        };
        let route = Route {
            src: from,
            dst: datagram.src,
            ttl: if v6 {
                net.config().link(index).map_or(super::DEFAULT_TTL, |l| {
                    l.conf6.get(net::conf::V6::HopLimit) as u8
                })
            } else {
                settings.default_ttl()
            },
            tos: datagram.tos,
            dont_fragment: false,
            offload: false,
        };
        let sender = Sender {
            // A link-local address is one of the link it came by.
            device: if scope_of(datagram.src) == scope::LINK {
                net.interface_reached(datagram.dst, index)
            } else {
                0
            },
            ..Sender::machine()
        };
        return send(route, reply, payload, sender, out);
    }
    if !here || !header.is_error(v6) {
        return;
    }
    let mut quote = payload;
    // ICMP can return a prefix of the original UDP data as well as
    // the headers. Bound the copy by the IPv6 minimum MTU.
    quote.truncate(1280);
    let bytes = quote.to_vec();
    let Some(quoted) = Quoted::parse(&bytes).filter(|q| net.is_local(q.src)) else {
        return;
    };
    let report = Report {
        header,
        from: datagram.src,
        arrival: Arrival::of(datagram, net.interface_reached(datagram.dst, index)),
        quote: &bytes,
    };
    if let Some(verdict) = Verdict::of(&header, v6) {
        if verdict.too_big {
            let mtu = errors::detail(&header, v6) as usize;
            too_big(&quoted, &bytes, mtu, index, out);
        }
        returned(net, &quoted, verdict, &report, out);
    } else if !v6 && header.kind == icmp::v4::REDIRECT {
        let gateway = Ipv4Addr::from(header.rest);
        redirected(net, datagram.src, index, quoted.dst, gateway);
        // It got there nevertheless, but who pings wants to know.
        let verdict = Verdict {
            error: Errno::EREMOTEIO,
            hard: false,
            too_big: false,
        };
        if let Some(socket) = pinged(net, &quoted).filter(|_| quoted.protocol == ip::ICMP) {
            socket.returned(&quoted, verdict, &report);
        }
    }
}

/// The router `from` on interface `index` says that `gateway` is nearer to
/// `dst`. Believed from the router the route has, of a neighbor on the same
/// link.
fn redirected(net: &Net, from: IpAddr, index: u32, dst: IpAddr, gateway: Ipv4Addr) {
    let config = net.config();
    let Some(link) = config.link(index) else {
        return;
    };
    let gateway = IpAddr::V4(gateway);
    let on_link = config
        .addresses_of(index)
        .any(|a| a.prefix().contains(gateway) && a.addr != gateway);
    let path = config.path(&Flow::to(dst)).ok();
    let path = path.filter(|path| path.oif == index && path.gateway == Some(from));
    if on_link && path.is_some() && config.conf4.on(&link.conf4, V4::AcceptRedirects) {
        let learn = |known: &mut exception::Exception| known.gateway = Some(gateway);
        net.inet.learned.learn(dst, learn);
    }
}

/// The raw sockets of a network namespace, and how many there are, so that a
/// datagram looks only when one is open.
#[derive(Default)]
pub struct RawSockets {
    all: IrqSpinLock<BTreeMap<Key, Weak<RawSocket>>>,
    open: AtomicUsize,
    /// Those that see the datagrams of TCP or UDP too.
    taps: AtomicUsize,
}

/// Whether a raw socket is one of IPv6, its protocol, and its address in
/// memory: those that see the same datagrams are together.
type Key = (bool, u8, usize);

/// All keys of sockets for `protocol`.
fn keys_of(family: Family, protocol: u8) -> RangeInclusive<Key> {
    let v6 = family == Family::V6;
    (v6, protocol, 0)..=(v6, protocol, usize::MAX)
}

impl RawSockets {
    fn add(&self, socket: &Arc<RawSocket>) {
        let mut all = self.all.lock();
        all.insert(socket.key(), Arc::downgrade(socket));
        self.open.store(all.len(), Ordering::Relaxed);
        self.taps
            .fetch_add(socket.is_tap().into(), Ordering::Relaxed);
    }

    fn remove(&self, socket: &RawSocket) {
        let gone = {
            let mut all = self.all.lock();
            let gone = all.remove(&socket.key());
            self.open.store(all.len(), Ordering::Relaxed);
            gone
        };
        if gone.is_some() {
            self.taps
                .fetch_sub(socket.is_tap().into(), Ordering::Relaxed);
        }
    }

    /// Whether a socket sees the datagrams of TCP or UDP.
    pub fn has_taps(&self) -> bool {
        self.taps.load(Ordering::Relaxed) > 0
    }

    /// Whether there is a socket for `protocol`.
    fn has(&self, family: Family, protocol: u8) -> bool {
        self.open.load(Ordering::Relaxed) != 0 && {
            let all = self.all.lock();
            let mut some = all.range(keys_of(family, protocol));
            some.next().is_some()
        }
    }

    /// Has `visit` see each socket for `protocol`, some at a time, so that the
    /// lock is never held for long.
    fn each(&self, family: Family, protocol: u8, mut visit: impl FnMut(&RawSocket)) {
        const AT_ONCE: usize = 16;
        if self.open.load(Ordering::Relaxed) == 0 {
            return;
        }
        let (mut from, last) = keys_of(family, protocol).into_inner();
        loop {
            let some: Vec<(Key, Weak<RawSocket>)> = {
                let all = self.all.lock();
                let some = all.range(from..=last).take(AT_ONCE);
                some.map(|(key, socket)| (*key, socket.clone())).collect()
            };
            for (_, socket) in &some {
                if let Some(socket) = socket.upgrade() {
                    visit(&socket);
                }
            }
            match some.last() {
                Some(((v6, protocol, at), _)) if some.len() == AT_ONCE => {
                    from = (*v6, *protocol, at + 1);
                }
                _ => return,
            }
        }
    }

    /// The sockets from place `from` on, at most `most`.
    pub fn sockets_from(&self, from: usize, most: usize) -> Vec<Option<Arc<RawSocket>>> {
        let all = self.all.lock();
        let some = all.values().skip(from).take(most);
        some.map(Weak::upgrade).collect()
    }
}

/// The ping socket of `net` whose requests carry `ident`, for a message to `dst`
/// that came by interface `index`.
fn ping(net: &Net, ident: u16, dst: IpAddr, index: Option<u32>) -> Option<Arc<RawSocket>> {
    let takes = |socket: &RawSocket| {
        socket.family == family_of(dst) && {
            let state = socket.state.lock();
            let device = state.options.device;
            state.local.is_none_or(|local| local == dst)
                && index.is_none_or(|index| device == 0 || device == index)
        }
    };
    net.inet.ping.last_on(ident, takes)
}

/// `IPPROTO_RAW`: a socket that sends whole IPv4 datagrams and receives
/// nothing.
pub const RAW_PROTOCOL: u8 = 255;

/// Where the header of ICMP has its checksum.
const ICMP_CHECKSUM: u32 = 2;

fn protocol_name(family: Family, ping: bool) -> &'static CStr {
    match (family, ping) {
        (Family::V4, false) => c"RAW",
        (Family::V6, false) => c"RAWv6",
        (Family::V4, true) => c"PING",
        (Family::V6, true) => c"PINGv6",
    }
}

fn echo_request(family: Family) -> u8 {
    match family {
        Family::V4 => icmp::v4::ECHO_REQUEST,
        Family::V6 => icmp::v6::ECHO_REQUEST,
    }
}

fn echo_reply(family: Family) -> u8 {
    match family {
        Family::V4 => icmp::v4::ECHO_REPLY,
        Family::V6 => icmp::v6::ECHO_REPLY,
    }
}

fn family_of(address: IpAddr) -> Family {
    if address.is_ipv6() {
        Family::V6
    } else {
        Family::V4
    }
}

/// Hands a datagram of `protocol`, which is not ICMP, to the raw sockets of
/// that protocol in `net`; reports whether it was for one.
pub fn deliver_raw(net: &Net, datagram: &Datagram, protocol: u8, index: u32, came_by: u32) -> bool {
    let family = family_of(datagram.dst);
    if !net.inet.raw.has(family, protocol) {
        return false;
    }
    let mut wanted = false;
    if datagram.packet.inner() != 0 {
        for packet in gso::on_wire(&datagram.packet) {
            let deliver = |one| deliver_raw(net, &one, protocol, index, came_by);
            wanted |= ip::parse(packet).is_ok_and(deliver);
        }
        return wanted;
    }
    let data = raw_data(datagram, family);
    let reached = net.interface_reached(datagram.dst, index);
    net.inet.raw.each(family, protocol, |socket| {
        wanted |= socket.deliver(datagram, None, &data, came_by, reached);
    });
    wanted
}

/// What a raw socket reads of a datagram: an IPv4 one with its IP header,
/// an IPv6 one without.
fn raw_data(datagram: &Datagram, family: Family) -> Payload {
    match family {
        Family::V4 => {
            let whole = leading_bytes(datagram, datagram.end);
            Payload::from_bytes(Bytes::from_vec(whole))
        }
        Family::V6 => datagram.upper_payload(),
    }
}

fn deliver_icmp(net: &Net, datagram: &Datagram, header: Header, index: u32, came_by: u32) {
    let family = family_of(datagram.dst);
    let reached = net.interface_reached(datagram.dst, index);
    if header.kind == echo_reply(family) {
        let ident = u16::from_be_bytes([header.rest[0], header.rest[1]]);
        if let Some(socket) = ping(net, ident, datagram.dst, Some(reached)) {
            socket.deliver(datagram, None, &datagram.upper_payload(), came_by, reached);
        }
    }
    if !net.inet.raw.has(family, datagram.protocol) {
        return;
    }
    let data = raw_data(datagram, family);
    net.inet.raw.each(family, datagram.protocol, |socket| {
        socket.deliver(datagram, Some(header), &data, came_by, reached);
    });
}

struct State {
    local: Option<IpAddr>,
    /// The program chose `local`, which else is there while connected.
    bound: bool,
    remote: Option<IpAddr>,
    options: Common,
    inbox: Inbox,
    last: Last,
    /// `IP_HDRINCL` and `IPV6_HDRINCL`: sends bring their own IP header.
    hdrincl: bool,
    /// `IPV6_CHECKSUM`: where in what it sends the stack puts the checksum,
    /// which what it receives has to have too.
    checksum_at: Option<u32>,
    /// `ICMP_FILTER` or `ICMP6_FILTER`: a set bit blocks that type.
    icmp_filter: [u32; 8],
    filter: Filter,
    errors: Errors,
}

impl State {
    /// The error queue, and what of the socket matters to it.
    fn errors(&mut self, family: Family) -> (&mut Errors, Ear<'_>) {
        let limit = self.options.receive_space();
        let ear = Ear {
            family,
            options: &self.options,
            connected: self.remote.is_some(),
            room: limit.saturating_sub(self.inbox.held()),
        };
        (&mut self.errors, ear)
    }
}

/// A raw socket of one protocol: ICMP or ICMPv6, whose checksums the
/// stack fills in, `IPPROTO_RAW`, which sends whole IPv4 datagrams, or any
/// other, whose datagrams it sends and receives as they are. Or a ping
/// socket, a datagram socket of ICMP or ICMPv6.
pub struct RawSocket {
    me: Weak<RawSocket>,
    pub family: Family,
    pub protocol: u8,
    pub ping: bool,
    /// What the echo requests of a ping socket carry, in place of a port;
    /// zero until it has one.
    ident: AtomicU16,
    pub net: NetNs,
    group: Arc<PacketFilters>,
    groups: Option<Arc<[u32]>>,
    state: IrqSpinLock<State>,
    head: Arc<Head>,
    inode: OwnedInode,
    buffer: SendBuffer,
}

impl RawSocket {
    /// How much is in `queue`, which Linux does not say of one that only
    /// pings.
    pub fn queued(&self, queue: super::Held) -> Result<i32, Errno> {
        if self.ping {
            return Err(Errno::EOPNOTSUPP);
        }
        Ok(match queue {
            super::Held::Received => self.state.lock().inbox.next_len(true) as i32,
            super::Held::Sent => self.buffer.taken() as i32,
        })
    }

    pub fn new(
        family: Family,
        protocol: u8,
        owner: Owner,
        net: NetNs,
    ) -> Result<Arc<RawSocket>, Errno> {
        let (group, groups) = Self::of_program();
        RawSocket::opened(family, protocol, false, owner, net, group, groups)
    }

    /// A socket for echo requests and their replies.
    pub fn new_ping(family: Family, owner: Owner, net: NetNs) -> Result<Arc<RawSocket>, Errno> {
        let protocol = match family {
            Family::V4 => ip::ICMP,
            Family::V6 => ip::ICMPV6,
        };
        let (group, groups) = Self::of_program();
        RawSocket::opened(family, protocol, true, owner, net, group, groups)
    }

    /// The control group and the other groups of the program that opens one.
    fn of_program() -> (Arc<PacketFilters>, Option<Arc<[u32]>>) {
        (PacketFilters::current(), super::supplementary_groups())
    }

    /// One that a program in `group` and in these `groups` opens.
    pub fn opened(
        family: Family,
        protocol: u8,
        ping: bool,
        owner: Owner,
        net: NetNs,
        group: Arc<PacketFilters>,
        groups: Option<Arc<[u32]>>,
    ) -> Result<Arc<RawSocket>, Errno> {
        let head = Arc::new(Head::new());
        let socket = Arc::new_cyclic(|me| RawSocket {
            me: me.clone(),
            family,
            protocol,
            ping,
            ident: AtomicU16::new(0),
            net,
            group,
            groups,
            state: IrqSpinLock::new(State {
                local: None,
                bound: false,
                remote: None,
                options: Common {
                    // As Linux makes ICMP's datagram sockets.
                    reuseaddr: ping,
                    ..Common::with_buffers(family, owner)
                },
                inbox: Inbox::default(),
                last: Last::default(),
                hdrincl: protocol == RAW_PROTOCOL,
                checksum_at: (protocol == ip::ICMPV6).then_some(ICMP_CHECKSUM),
                icmp_filter: [0; 8],
                filter: Filter::default(),
                errors: Errors::default(),
            }),
            inode: socket_inode(protocol_name(family, ping)),
            buffer: SendBuffer::new(&head),
            head,
        });
        // A ping socket is found by its ident, once it has one.
        if !ping {
            socket.net.inet.raw.add(&socket);
        }
        Ok(socket)
    }

    fn key(&self) -> Key {
        let v6 = self.family == Family::V6;
        (v6, self.protocol, ptr::from_ref(self).addr())
    }

    fn flow(&self, options: &Common, local: Option<IpAddr>, dst: IpAddr) -> Flow {
        let port = |addr| SocketAddr::new(addr, 0);
        let src = local.unwrap_or(self.family.any());
        options.flow(self.protocol, port(src), port(dst))
    }

    /// What stands for a port of a ping socket, zero before it has one.
    pub fn ident(&self) -> u16 {
        self.ident.load(Ordering::Relaxed)
    }

    /// How a ping socket has its ident. As on Linux two share one only if both
    /// have `SO_REUSEADDR`, which they start with, whatever their families and
    /// addresses are.
    fn hold(options: &Common) -> Hold {
        Hold {
            addr: Family::V6.any(),
            device: 0,
            uid: Some(options.owner.uid),
            v6: true,
            v6only: false,
            reuseaddr: options.reuseaddr,
            reuseport: false,
            listening: false,
        }
    }

    /// Gives a ping socket the ident `wanted`, or for zero one that no other has.
    /// `EINVAL` if it has one.
    fn name(&self, wanted: u16) -> Result<(), Errno> {
        if self.ident() != 0 {
            return Err(Errno::EINVAL);
        }
        let holder = Holder {
            hold: Self::hold(&self.options()),
            remote: None,
            socket: self.me.clone(),
        };
        let all = &self.net.inet.ping;
        let ident = all.bind(wanted, holder, 0, &Range::whole(), Taker::Datagram)?;
        let taken = (self.ident).compare_exchange(0, ident, Ordering::Relaxed, Ordering::Relaxed);
        taken.map(drop).map_err(|_| {
            // Another thread was faster.
            self.give_back(ident);
            Errno::EINVAL
        })
    }

    fn give_back(&self, ident: u16) {
        let place = SocketAddr::new(Family::V6.any(), ident);
        self.net.inet.ping.remove(place, self, Held::Own);
    }

    /// Gives a ping socket without an ident one.
    fn autobind(&self) -> Result<(), Errno> {
        if self.ping && self.ident() == 0 {
            return match self.name(0) {
                Err(Errno::EINVAL) => Ok(()),
                named => named,
            };
        }
        Ok(())
    }

    /// The ICMP message `report` says that the datagram of `quoted`, which may
    /// be this socket's, did not get there.
    fn returned(&self, quoted: &Quoted, verdict: Verdict, report: &Report) {
        let v6 = self.family == Family::V6;
        let upper = quoted.payload_at - quoted.upper.len();
        let mut state = self.state.lock();
        let discover = state.options.discovery(v6);
        let device = state.options.device;
        if state.local.is_some_and(|local| local != quoted.src) {
            return;
        }
        let verdict = if self.ping {
            match errors::for_ping(verdict, discover, v6) {
                Some(verdict) => verdict,
                None => return,
            }
        } else {
            let peer = state.remote.is_none_or(|remote| remote == quoted.dst);
            if !peer || (device != 0 && device != report.arrival.index) {
                return;
            }
            // A socket that brings its own IP headers gets them back.
            errors::for_raw(verdict, discover, v6)
        };
        let from = if state.hdrincl { 0 } else { upper };
        let (errors, ear) = state.errors(self.family);
        let destination = SocketAddr::new(quoted.dst, 0);
        if errors.hear(&ear, destination, verdict, report, &report.quote[from..]) {
            let events = errors::events(&state.options);
            drop(state);
            self.head.notify(events);
        }
    }

    /// The error of a datagram for `dst` that is `too_long`, which goes on the
    /// error queue too.
    #[cold]
    fn too_long(&self, dst: IpAddr, too_long: TooLong) -> Errno {
        let mut state = self.state.lock();
        let (errors, ear) = state.errors(self.family);
        if errors.refuse(&ear, SocketAddr::new(dst, 0), too_long) {
            let events = errors::events(&state.options);
            drop(state);
            self.head.notify(events);
        }
        Errno::EMSGSIZE
    }

    /// Drops what the error queue has of errors.
    pub fn forget_errors(&self) {
        self.state.lock().errors.forget();
    }

    /// Takes the next entry of the error queue, `EAGAIN` without one.
    pub fn recv_error(&self) -> Result<Sent, Errno> {
        self.state.lock().errors.take()
    }

    fn is_icmp(&self) -> bool {
        self.protocol == ip::ICMP || self.protocol == ip::ICMPV6
    }

    /// Whether it is a raw socket for what goes to the ports of TCP or UDP.
    fn is_tap(&self) -> bool {
        [ip::TCP, ip::UDP].contains(&self.protocol)
    }

    /// A datagram of its protocol, which ran over interface `came_by` and came to
    /// `reached`; reports whether it is for this socket.
    fn deliver(
        &self,
        datagram: &Datagram,
        header: Option<Header>,
        data: &Payload,
        came_by: u32,
        reached: u32,
    ) -> bool {
        let queued = {
            let mut state = self.state.lock();
            let blocked = header.is_some_and(|header| {
                state.icmp_filter[usize::from(header.kind) / 32] & (1 << (header.kind % 32)) != 0
            });
            let device = state.options.device;
            let elsewhere = device != 0 && device != reached;
            // A ping socket takes the replies to its requests from anybody.
            let mismatch = state.local.is_some_and(|local| local != datagram.dst)
                || (!self.ping && state.remote.is_some_and(|remote| remote != datagram.src));
            if elsewhere
                || mismatch
                || (datagram.dst.is_multicast()
                    && !self.net.inet.groups.accepts(
                        self.inode.ino,
                        came_by,
                        datagram.dst,
                        datagram.src,
                        state.options.group_options(datagram.dst).all,
                    ))
            {
                return false;
            }
            // That of ICMP was looked at before.
            if state.checksum_at.is_some() && !self.is_icmp() {
                let mut sum = Sum::new();
                sum.add_pseudo(datagram.src, datagram.dst, self.protocol, data.len());
                sum.add_payload(data);
                if sum.finish() != 0 {
                    return true;
                }
            }
            let limit = state.options.receive_space();
            if blocked || !self.group.receive(datagram, came_by) {
                return true;
            }
            // The same bytes as `raw_data` gives.
            let start = match self.family {
                Family::V4 if !self.ping => 0,
                _ => datagram.upper,
            };
            let keep =
                state
                    .filter
                    .keep_datagram(&self.net, datagram, start..datagram.end, came_by);
            if keep == 0 {
                return true;
            }
            let mut message = Message {
                from: super::scoped(SocketAddr::new(datagram.src, 0), reached),
                arrival: Arrival::of(datagram, reached),
                data: data.clone(),
            };
            message.data.truncate(keep);
            message.arrival.at = state.options.stamps.now();
            state.inbox.push(message, limit)
        };
        if queued {
            self.head.notify(PollEvents::IN | PollEvents::RDNORM);
        }
        true
    }

    pub fn bind(&self, addr: SocketAddr) -> Result<(), Errno> {
        if self.ping {
            self.name(addr.port())?;
        }
        let mut state = self.state.lock();
        state.local = (!addr.ip().is_unspecified()).then_some(addr.ip());
        state.bound = state.local.is_some();
        Ok(())
    }

    pub fn connect(&self, remote: Option<SocketAddr>) -> Result<(), Errno> {
        let remote = remote.map(|remote| super::destination(remote).ip());
        if remote.is_some() {
            self.autobind()?;
        }
        let mut state = self.state.lock();
        let bound = state.local.filter(|_| state.bound);
        state.local = match remote {
            Some(remote) if remote.is_ipv6() != (self.family == Family::V6) => {
                return Err(Errno::EINVAL);
            }
            Some(remote) => {
                let path = state
                    .options
                    .path(&self.net, self.flow(&state.options, bound, remote))?;
                if path.broadcast && !state.options.broadcast {
                    return Err(Errno::EACCES);
                }
                Some(bound.map_or_else(|| path.source(), Ok)?)
            }
            None => bound,
        };
        state.remote = remote;
        Ok(())
    }

    /// Sends `data` to `to`, or to the connected peer: an ICMP message
    /// from its header on, whose checksum the stack fills in, a whole IPv4
    /// datagram for `IPPROTO_RAW`, or the payload of a datagram of the
    /// socket's protocol; as `asked`. A ping socket sends echo requests
    /// only, with its own ident. If it waits for room in the send buffer, it
    /// does so unless `nonblocking`.
    pub fn send(
        &self,
        data: &[u8],
        to: Option<SocketAddr>,
        asked: &Asked,
        nonblocking: bool,
    ) -> Result<usize, Errno> {
        let ready = || {
            let state = self.state.lock();
            state.errors.pending.is_some() || self.buffer.has_room(state.options.send_space())
        };
        let timeout = || self.options().send_timeout;
        let send = || self.try_send(data, to, asked);
        self.buffer.send(nonblocking, timeout, ready, send)?;
        Ok(data.len())
    }

    /// Hands `packet` to `sender`, unless the send buffer has no room for one
    /// more and it might wait on `path`. A raw socket that leaves the header of
    /// its packets to the kernel, which `is_plain` says, never waits: as on
    /// Linux it may have twice the buffer, and gets `ENOBUFS` after that.
    fn try_leave(
        &self,
        mut packet: Packet,
        path: &Path,
        sender: Sender,
        is_plain: bool,
    ) -> Result<bool, Errno> {
        // As on Linux, only a send that may wait hears of an error.
        let error = if is_plain { None } else { self.take_error() };
        if let Some(error) = error {
            return Err(error);
        }
        if self.net.may_wait(path) {
            let most = self.options().send_space();
            if is_plain && self.buffer.taken() > 2 * most {
                return Err(Errno::ENOBUFS);
            }
            if !is_plain && !self.buffer.has_room(most) {
                return Ok(false);
            }
            let cost = charge::size_of_pieces(packet.len(), path.mtu);
            packet.charge = Some(self.buffer.charge(cost));
        }
        let mut out = Queue::new(&self.net);
        out.send_from(packet, sender);
        out.send()?;
        Ok(true)
    }

    /// [`Self::send`] if there is room for it, or `false`.
    fn try_send(&self, data: &[u8], to: Option<SocketAddr>, asked: &Asked) -> Result<bool, Errno> {
        let (local, dst, options, hdrincl, checksum_at, seen) = {
            let state = self.state.lock();
            let dst = match to {
                Some(to) => super::destination(to).ip(),
                None => state.remote.ok_or(Errno::EDESTADDRREQ)?,
            };
            let source = asked.source.filter(|source| !source.is_unspecified());
            let mut options = asked.over(state.options);
            if !self.ping {
                options.sticky_if6 = 0;
            }
            let seen = state.options.seen(state.local);
            // What many machines have is no source.
            let local = source.or(state.local.filter(|local| !local.is_multicast()));
            let checksum_at = state.checksum_at;
            (local, dst, options, state.hdrincl, checksum_at, seen)
        };
        if dst.is_ipv6() != (self.family == Family::V6) {
            return Err(Errno::EINVAL);
        }
        if self.ping {
            let request = [echo_request(self.family), 0];
            if data.len() < icmp::HEADER || data[..2] != request {
                return Err(Errno::EINVAL);
            }
            self.autobind()?;
        }
        if let Some(source) = local.filter(|_| asked.source.is_some() || options.freebind) {
            options.check_source(&self.net, source)?;
        }
        if hdrincl {
            if self.family == Family::V6 {
                let header =
                    net::wire::ipv6::Header::parse(data, data.len()).map_err(|_| Errno::EINVAL)?;
                let flow = self.flow(&options, Some(header.src.into()), header.dst.into());
                let path = options.path(&self.net, flow)?;
                // Nobody cuts what brings its own header.
                let (mtu, whole) = (path.own_mtu, false);
                if data.len() > mtu {
                    return Err(self.too_long(dst, TooLong { mtu, whole }));
                }
                let sender = Sender {
                    cuts6: 0,
                    ..self.sender(&options, &path, seen)
                };
                let packet = Packet::from_wire(Bytes::copy_from(data));
                return self.try_leave(packet, &path, sender, false);
            }
            return self.send_whole(data, options, seen);
        }
        let flow = self.flow(&options, local, dst);
        let path = options.path(&self.net, flow)?;
        if path.broadcast && !options.broadcast {
            return Err(Errno::EACCES);
        }
        let is_of_all = |ip| path.source != Some(ip) && self.net.is_broadcast(ip);
        let src = match flow.src {
            Some(local) if asked.source.is_some() || !is_of_all(local) => local,
            _ => path.source()?,
        };
        let heeds = self.is_icmp() || self.protocol == RAW_PROTOCOL;
        // The length that IPv4 gives counts the header.
        let (header_len, most) = match dst.is_ipv6() {
            true => (40, usize::from(u16::MAX)),
            false => (20, usize::from(u16::MAX) - 20),
        };
        if data.len() > most {
            if self.ping && data.len() > usize::from(u16::MAX) {
                return Err(Errno::EMSGSIZE);
            }
            return Err(self.too_long(dst, options.no_packet(&path, heeds)));
        }
        let whole = options
            .forbids_cutting(&path, header_len + data.len(), heeds)
            .map_err(|too_long| self.too_long(dst, too_long))?;
        let route = Route {
            src,
            dst,
            ttl: options.ttl_to(dst, &path),
            tos: options.tos,
            dont_fragment: whole,
            offload: false,
        };
        let sender = self.sender(&options, &path, seen);
        let of_icmp = checksum_at == Some(ICMP_CHECKSUM) && self.is_icmp();
        let packet = if self.protocol == ip::ICMP || of_icmp {
            if data.len() < icmp::HEADER {
                // Too short to carry the checksum the stack fills in.
                return Err(Errno::EINVAL);
            }
            let mut header = Header::parse(data).expect("a whole header");
            header.checksum = 0;
            if self.ping {
                header.rest[..2].copy_from_slice(&self.ident().to_be_bytes());
            }
            let payload = Payload::from_bytes(Bytes::copy_from(&data[icmp::HEADER..]));
            build(&route, header, payload)
        } else {
            let mut data = data.to_vec();
            if let Some(at) = checksum_at {
                let at = at as usize;
                let field = data.get_mut(at..at + 2).ok_or(Errno::EINVAL)?;
                field.fill(0);
                let mut sum = Sum::new();
                sum.add_pseudo(route.src, route.dst, self.protocol, data.len());
                sum.add(&data);
                data[at..at + 2].copy_from_slice(&sum.finish().to_be_bytes());
            }
            plain(&route, self.protocol, Bytes::from_vec(data))
        };
        self.try_leave(packet, &path, sender, !self.ping)
    }

    /// What sends a packet with `options` for a socket that rules see as `seen`.
    fn sender(&self, options: &Common, path: &Path, seen: Seen) -> Sender {
        Sender {
            socket: Some(seen),
            ..options.sender(path, self.group.for_sending(), &self.groups)
        }
    }

    /// Sends `data`, an IPv4 datagram with its header, filling in the
    /// total length, the checksum, an id and a source the header leaves
    /// zero, as Linux's `IP_HDRINCL` does.
    fn send_whole(&self, data: &[u8], options: Common, seen: Seen) -> Result<bool, Errno> {
        let invalid = || Errno::EINVAL;
        if data.len() < ipv4::HEADER || data.len() > 65_535 {
            return Err(invalid());
        }
        let header_len = usize::from(data[0] & 0xf) * 4;
        if data[0] >> 4 != 4 || header_len < ipv4::HEADER || header_len > data.len() {
            return Err(invalid());
        }
        let mut head = data[..header_len.min(HEAD)].to_vec();
        let dst = Ipv4Addr::new(head[16], head[17], head[18], head[19]);
        let src = Ipv4Addr::new(head[12], head[13], head[14], head[15]);
        let mut flow = self.flow(&options, Some(src.into()), dst.into());
        flow.protocol = head[9];
        let path = options.path(&self.net, flow)?;
        if path.broadcast && !options.broadcast {
            return Err(Errno::EACCES);
        }
        let (mtu, whole) = (options.mtu(&path), false);
        if path.local.is_none() && data.len() > mtu {
            return Err(self.too_long(dst.into(), TooLong { mtu, whole }));
        }
        if head[12..16] == [0; 4] {
            let IpAddr::V4(src) = path.source()? else {
                return Err(invalid());
            };
            head[12..16].copy_from_slice(&src.octets());
        }
        head[2..4].copy_from_slice(&(data.len() as u16).to_be_bytes());
        head[10..12].fill(0);
        let sum = net::checksum::of(&head[..header_len]);
        head[10..12].copy_from_slice(&sum.to_be_bytes());
        let rest = Payload::from_bytes(Bytes::copy_from(&data[head.len()..]));
        let packet = Packet::new(&head, rest, Checksum::Unchecked);
        let packet = with_headers_in_front(packet, header_len);
        self.try_leave(packet, &path, self.sender(&options, &path, seen), false)
    }

    pub fn recv(
        &self,
        max: usize,
        flags: RecvFlags,
        nonblocking: bool,
        sink: &mut dyn FnMut(&[u8]) -> Result<usize, Errno>,
    ) -> Result<Received, Errno> {
        let mut path_mtu = None;
        let mut take = || -> Option<Result<Option<Message>, Errno>> {
            let mut state = self.state.lock();
            let tells = state.options.tells;
            path_mtu = match self.ping {
                true => None,
                false => state.errors.take_path(tells),
            };
            if path_mtu.is_some() {
                return Some(Ok(None));
            }
            if let Some(error) = state.errors.pending.take() {
                return Some(Err(error));
            }
            let message = state.inbox.take(flags.peek, 0, true)?;
            let state = &mut *state;
            state
                .options
                .stamps
                .read(&mut state.last, message.arrival.at);
            Some(Ok(Some(message)))
        };
        let message = match take() {
            Some(result) => result?,
            None if nonblocking || flags.dont_wait => return Err(Errno::EAGAIN),
            None => {
                let timeout = self.state.lock().options.receive_timeout;
                let deadline = timeout.map(|timeout| crate::time::now() + timeout);
                let events = PollEvents::IN | PollEvents::RDNORM;
                self.head
                    .wait(events, deadline, Restart::unless_timed(deadline), take)?
                    .ok_or(Errno::EAGAIN)??
            }
        };
        let Some(message) = message else {
            return Ok(Received::nothing(path_mtu));
        };
        let copied = copy_out(&message.data, max, sink)?;
        Ok(Received {
            from: Some(message.from),
            arrival: Some(message.arrival),
            copied,
            length: message.data.len(),
            path_mtu: None,
        })
    }

    pub fn local_address(&self) -> SocketAddr {
        let local = self.state.lock().local;
        SocketAddr::new(local.unwrap_or_else(|| self.family.any()), self.ident())
    }

    pub fn group(&self) -> &Arc<PacketFilters> {
        &self.group
    }

    /// What programs see of the socket.
    pub fn seen(&self) -> bpf::socket::Socket {
        let local = self.local_address();
        let state = self.state.lock();
        let remote = state.remote.map(|remote| SocketAddr::new(remote, 0));
        let seen = super::seen(self.family, self.protocol, &state.options, local, remote);
        match self.ping {
            true => seen,
            false => bpf::socket::Socket {
                kind: abi::socket::SOCK_RAW,
                ..seen
            },
        }
    }

    pub fn peer_address(&self) -> Result<SocketAddr, Errno> {
        let remote = self.state.lock().remote.ok_or(Errno::ENOTCONN)?;
        Ok(SocketAddr::new(remote, 0))
    }

    /// What `ss` shows of the socket.
    pub fn shown(&self) -> Shown {
        let line = self.proc_entry();
        let options = self.options();
        Shown {
            line,
            options,
            shutdown: 0,
            buffers: (options.receive_space(), options.send_space()),
            drops: 0,
            timer: None,
            info: None,
        }
    }

    /// A line of `/proc/net/raw` or `/proc/net/icmp`, where the protocol of a
    /// raw socket stands for its port.
    pub fn proc_entry(&self) -> super::proc::SocketLine {
        let state = self.state.lock();
        let port = if self.ping {
            self.ident()
        } else {
            self.protocol.into()
        };
        super::proc::SocketLine {
            local: SocketAddr::new(state.local.unwrap_or(self.family.any()), port),
            remote: SocketAddr::new(state.remote.unwrap_or(self.family.any()), 0),
            // `TCP_ESTABLISHED` for a connected socket, `TCP_CLOSE` else.
            state: if state.remote.is_some() { 1 } else { 7 },
            send_queue: self.buffer.taken() as u32,
            receive_queue: state.inbox.queued() as u32,
            uid: state.options.owner.uid,
            inode: self.inode.ino,
            v6: self.family == Family::V6,
        }
    }

    pub fn checksum_at(&self) -> Option<u32> {
        self.state.lock().checksum_at
    }

    pub fn set_checksum_at(&self, at: Option<u32>) {
        self.state.lock().checksum_at = at;
    }

    pub fn hdrincl(&self) -> bool {
        self.state.lock().hdrincl
    }

    pub fn set_hdrincl(&self, on: bool) {
        self.state.lock().hdrincl = on;
    }

    pub fn options(&self) -> Common {
        self.state.lock().options
    }

    pub fn set_options(&self, change: impl FnOnce(&mut Common)) {
        let (before, after) = {
            let options = &mut self.state.lock().options;
            let before = *options;
            change(options);
            (before, *options)
        };
        if after.send_buffer != before.send_buffer {
            self.head.notify(WRITABLE);
        }
        if after.reuseaddr != before.reuseaddr && self.ident() != 0 {
            let all = &self.net.inet.ping;
            let _ = all.update(self.ident(), self, |held| {
                held.hold.reuseaddr = after.reuseaddr;
            });
        }
    }

    /// Whether the socket is one of `family` that chooses among the types of
    /// ICMP messages.
    pub fn filters(&self, family: Family) -> bool {
        let icmp = match family {
            Family::V4 => ip::ICMP,
            Family::V6 => ip::ICMPV6,
        };
        self.family == family && self.protocol == icmp && !self.ping
    }

    pub fn icmp_filter(&self) -> [u32; 8] {
        self.state.lock().icmp_filter
    }

    pub fn set_icmp_filter(&self, filter: [u32; 8]) {
        self.state.lock().icmp_filter = filter;
    }

    pub fn filter(&self) -> Filter {
        self.state.lock().filter.clone()
    }

    pub fn change_filter(
        &self,
        change: &mut dyn FnMut(&mut Filter) -> Result<(), Errno>,
    ) -> Result<(), Errno> {
        change(&mut self.state.lock().filter)
    }

    pub fn take_error(&self) -> Option<Errno> {
        self.state.lock().errors.pending.take()
    }

    /// Has the next call tell of `error`, as the one that took it tells of
    /// what came before.
    pub fn put_back_error(&self, error: Errno) {
        self.state.lock().errors.pending.get_or_insert(error);
    }
}

impl FileOps for RawSocket {
    fn read(&self, file: &OpenFile, buf: &mut [u8]) -> vfs::Result<usize> {
        let mut at = 0;
        let received = self.recv(
            buf.len(),
            RecvFlags::default(),
            file.nonblocking(),
            &mut |bytes| {
                buf[at..at + bytes.len()].copy_from_slice(bytes);
                at += bytes.len();
                Ok(bytes.len())
            },
        )?;
        Ok(received.copied)
    }

    fn write(&self, file: &OpenFile, buf: &[u8]) -> vfs::Result<usize> {
        self.send(buf, None, &Asked::default(), file.nonblocking())
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        let state = self.state.lock();
        let mut ready = PollEvents(0);
        if self.buffer.is_half_free(state.options.send_space()) {
            ready = ready | WRITABLE;
        }
        if !state.inbox.is_empty() {
            ready = ready | PollEvents::IN | PollEvents::RDNORM;
        }
        if state.errors.any() {
            ready = ready | errors::events(&state.options);
        }
        ready
    }

    fn ioctl(&self, _file: &OpenFile, cmd: u32, arg: u64) -> vfs::Result<u64> {
        if stamp::is_ioctl(cmd) {
            let at = {
                let state = &mut *self.state.lock();
                state.options.stamps.last(&mut state.last)
            };
            return stamp::ioctl(cmd, arg, at);
        }
        match Ioctl(cmd) {
            Ioctl::TIOCOUTQ if !self.ping => {
                uaccess::write(arg, &(self.buffer.taken() as i32))?;
                Ok(0)
            }
            Ioctl::FIONREAD => {
                let next = self.state.lock().inbox.next_len(true);
                uaccess::write(arg, &(next as i32))?;
                Ok(0)
            }
            _ => ioctl::ioctl(&self.net, cmd, arg, ioctl::Scope::Inet),
        }
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(self.head.clone())
    }

    fn release(&self, _file: &OpenFile) {
        super::close_seen(&self.group, || self.seen());
        self.net.inet.groups.close(&self.net, self.inode.ino);
        match self.ping {
            true if self.ident() != 0 => self.give_back(self.ident()),
            true => {}
            false => self.net.inet.raw.remove(self),
        }
    }

    fn name(&self) -> Vec<u8> {
        format!("socket:[{}]", self.inode.ino).into_bytes()
    }

    fn owned(&self) -> Option<&OwnedInode> {
        Some(&self.inode)
    }
}

/// A datagram of `protocol` carrying `data` as it is, with no checksum of
/// its own.
fn plain(route: &Route, protocol: u8, data: Bytes) -> Packet {
    let mut head = [0u8; ipv6::HEADER];
    let length = match (route.src, route.dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            ipv4::Header {
                tos: route.tos,
                header_len: ipv4::HEADER,
                total_len: ipv4::HEADER + data.len(),
                id: 0,
                dont_fragment: route.dont_fragment,
                more_fragments: false,
                fragment_offset: 0,
                ttl: route.ttl,
                protocol,
                src,
                dst,
            }
            .emit(&mut head);
            ipv4::HEADER
        }
        (src, dst) => {
            ipv6::Header {
                traffic_class: route.tos,
                flow_label: 0,
                payload_len: data.len(),
                hop_limit: route.ttl,
                src: ip::map(src),
                dst: ip::map(dst),
                protocol,
                upper_offset: ipv6::HEADER,
                fragmented: false,
            }
            .emit(&mut head);
            ipv6::HEADER
        }
    };
    let payload = Payload::from_bytes(data);
    let packet = Packet::new(&head[..length], payload, Checksum::Unchecked);
    with_headers_in_front(packet, length)
}

/// `packet`, whose upper-layer header at `upper` came with the data of a
/// program, with that header in its front too: there the rules and whoever
/// receives it read the ports.
fn with_headers_in_front(mut packet: Packet, upper: usize) -> Packet {
    /// The longest header with ports, that of TCP with every option.
    const LONGEST: usize = 60;
    let front = (upper + LONGEST).min(packet.len()).min(HEAD);
    packet.front_mut(front);
    packet
}
