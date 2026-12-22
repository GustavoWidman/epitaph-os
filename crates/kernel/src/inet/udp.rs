//! UDP sockets, and the queue of received datagrams that UDP and raw
//! sockets share.
//!
//! A datagram is delivered under the lock of the one socket it is for,
//! found through the sharded port table; sending takes the sender's lock
//! only to read its addresses.

use alloc::{
    collections::VecDeque,
    format,
    sync::{Arc, Weak},
    vec,
    vec::Vec,
};
use core::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use abi::{
    socket::{AF_INET, AF_INET6},
    Errno, Ioctl,
};
use buffer::Buffer;
use net::{
    gso,
    ip::{self, Datagram, Route},
    wire::{ethernet::ethertype, udp, Malformed},
    Bytes, Payload,
};
use vfs::{FileOps, OpenFile, OwnedInode, PollEvents, PollHead};

use super::{
    destination,
    diag::Shown,
    filter::Filter,
    ports::{Entry, Taker},
    stats::Stat,
    Arrival, Asked, Common, Family, Owner, Queue, Seen,
};
use crate::{
    fs::nameless::socket_inode,
    namespace::{Net, NetNs},
    netdev::{ioctl, socket::Control},
    poll::Head,
    process::{signal::Restart, with_cred},
    stamp::{self, Last, Stamps},
    sync::{IrqSpinLock, IrqSpinLockGuard},
    time, uaccess,
};

/// Linux's `rmem_default` and `wmem_default`, the buffers a datagram
/// socket has until `SO_RCVBUF` or `SO_SNDBUF` changes them.
pub const DEFAULT_BUFFER: usize = 212_992;
/// What a queued datagram costs besides its bytes, so that a flood of
/// empty datagrams fills the queue too.
const OVERHEAD: usize = 256;

/// The messages of the error queue: `IP_RECVERR` and `IPV6_RECVERR` at the
/// level of their protocols.
const RECVERR: (u32, u32) = (0, 11);
const RECVERR6: (u32, u32) = (41, 25);

/// Where an entry of the error queue came from, `SO_EE_ORIGIN_*`.
const ORIGIN_ICMP: u8 = 2;
const ORIGIN_ICMP6: u8 = 3;
const ORIGIN_TIMESTAMPING: u8 = 4;

/// The largest payload of one datagram: what fits in an IPv4 datagram,
/// and in the 16-bit length of an IPv6 payload.
pub fn max_payload(dst: IpAddr) -> usize {
    match dst {
        IpAddr::V4(_) => 65_535 - 20 - udp::HEADER,
        IpAddr::V6(_) => 65_535 - udp::HEADER,
    }
}

fn error_events(options: &Common) -> PollEvents {
    if options.tells.has(super::Tells::SELECT_ERROR) {
        PollEvents::ERR | PollEvents::PRI
    } else {
        PollEvents::ERR
    }
}

const READABLE: PollEvents = PollEvents(PollEvents::IN.0 | PollEvents::RDNORM.0);
const WRITABLE: PollEvents = PollEvents(PollEvents::OUT.0 | PollEvents::WRNORM.0);

/// A received datagram.
pub struct Message {
    pub from: SocketAddr,
    pub arrival: Arrival,
    pub data: Payload,
}

/// Datagrams waiting to be read, within a byte limit.
#[derive(Default)]
pub struct Inbox {
    messages: VecDeque<Message>,
    bytes: usize,
}

impl Inbox {
    /// Queues `message` unless that passes `limit`; false when dropped.
    pub fn push(&mut self, message: Message, limit: usize) -> bool {
        let cost = message.data.len() + OVERHEAD;
        if self.bytes + cost > limit && !self.messages.is_empty() {
            return false;
        }
        self.bytes += cost;
        self.messages.push_back(message);
        true
    }

    /// The next datagram, or with `peek` a look at the one that the byte
    /// `offset` of the queue is in, from that byte on.
    pub fn take(&mut self, peek: bool, mut offset: usize) -> Option<Message> {
        if peek {
            for message in &self.messages {
                if offset == 0 || offset < message.data.len() {
                    let mut data = message.data.clone();
                    data.advance(offset);
                    return Some(Message { data, ..*message });
                }
                offset -= message.data.len();
            }
            return None;
        }
        let message = self.messages.pop_front()?;
        self.bytes -= message.data.len() + OVERHEAD;
        Some(message)
    }

    pub fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }

    /// The length of the next datagram, for `FIONREAD`.
    pub fn next_len(&self) -> usize {
        self.messages
            .front()
            .map_or(0, |message| message.data.len())
    }

    /// The bytes queued, as `/proc/net/udp` counts them.
    pub fn queued(&self) -> usize {
        self.messages.iter().map(|message| message.data.len()).sum()
    }
}

/// What a datagram receive got.
#[derive(Clone, Copy, Debug)]
pub struct Received {
    pub from: Option<SocketAddr>,
    pub arrival: Option<Arrival>,
    /// The bytes handed to the sink.
    pub copied: usize,
    /// The datagram's whole length.
    pub length: usize,
}

/// Hands up to `max` bytes of `data` to `sink`.
pub fn copy_out(
    data: &Payload,
    max: usize,
    sink: &mut dyn FnMut(&[u8]) -> Result<usize, Errno>,
) -> Result<usize, Errno> {
    let mut copied = 0;
    for piece in data.pieces() {
        if copied == max {
            break;
        }
        let take = piece.len().min(max - copied);
        let written = sink(&piece.as_slice()[..take])?;
        copied += written;
        if written < take {
            break;
        }
    }
    Ok(copied)
}

/// Flags a datagram receive acts on.
#[derive(Clone, Copy, Debug, Default)]
pub struct RecvFlags {
    pub peek: bool,
    pub dont_wait: bool,
}

/// The buffer a set `SO_RCVBUF` or the default gives.
fn limit(options: &Common) -> usize {
    options.receive_buffer.unwrap_or(DEFAULT_BUFFER)
}

/// A datagram that is being put together. Its first piece settles where it
/// goes and how, whatever becomes of the socket before the last one.
struct Outgoing {
    src: SocketAddr,
    dst: SocketAddr,
    options: Common,
    path: super::Path,
    segment: u16,
    data: Bytes,
}

/// What the host that returned an ICMP error said.
pub struct Complaint<'a> {
    pub offender: IpAddr,
    pub kind: u8,
    pub code: u8,
    pub data: &'a [u8],
}

/// What the error queue has of a datagram that was sent: an error it met, or
/// when it left.
pub struct Sent {
    /// The bytes of it that are known.
    pub data: Vec<u8>,
    pub control: Vec<Control>,
    /// Where it went, unless this tells of a time.
    pub destination: Option<SocketAddr>,
    error: Option<Errno>,
}

/// The `sock_extended_err` with what `origin` has to say of a datagram, and
/// the address behind it: that of `offender`, if there is one.
fn extended(
    v6: bool,
    error: Errno,
    [origin, kind, code]: [u8; 3],
    data: u32,
    offender: Option<IpAddr>,
) -> Control {
    let mut bytes = Vec::with_capacity(16 + 28);
    bytes.extend((error as u32).to_ne_bytes());
    bytes.extend([origin, kind, code, 0]);
    bytes.extend(0u32.to_ne_bytes());
    bytes.extend(data.to_ne_bytes());
    let (level, name) = if v6 { RECVERR6 } else { RECVERR };
    match offender {
        Some(IpAddr::V4(addr)) => {
            bytes.extend((AF_INET as u16).to_ne_bytes());
            bytes.extend([0; 2]);
            bytes.extend(addr.octets());
        }
        Some(IpAddr::V6(addr)) => {
            bytes.extend((AF_INET6 as u16).to_ne_bytes());
            bytes.extend([0; 6]);
            bytes.extend(addr.octets());
        }
        None => {}
    }
    bytes.resize(16 + if v6 { 28 } else { 16 }, 0);
    Control {
        level,
        kind: name,
        data: bytes,
    }
}

struct State {
    /// The bound address, in its own family: an IPv6 socket bound to an
    /// IPv4-mapped address holds the IPv4 one.
    local: Option<SocketAddr>,
    remote: Option<SocketAddr>,
    /// A connected unicast route that stays on this host. Any address,
    /// route or socket option change invalidates it.
    local_path: Option<super::Path>,
    ingress: crate::cgroup::DatagramCache,
    egress: crate::cgroup::DatagramCache,
    options: Common,
    inbox: Inbox,
    last: Last,
    error: Option<Errno>,
    read_shut: bool,
    write_shut: bool,
    drops: u64,
    filter: Filter,
    /// `UDP_SEGMENT`: what a send has is cut into datagrams of this length,
    /// zero to send it as one.
    segment: u16,
    /// `UDP_GRO`: a receive may give several datagrams of one length.
    batches: bool,
    /// `UDP_CORK`: sends add to one datagram until it is off.
    cork: bool,
    /// The datagram that the sends so far have left to be added to.
    pending: Option<Outgoing>,
    /// The error queue, and what it holds against the receive buffer.
    sent: VecDeque<Sent>,
    sent_bytes: usize,
    /// The number of the next send whose time is told.
    next_id: u32,
    /// `IP_RECVERR` and `IPV6_RECVERR`
    receive_errors: [bool; 2],
}

impl State {
    /// Puts `sent` on the error queue if there is room.
    fn keep(&mut self, sent: Sent) {
        let cost = sent.data.len() + OVERHEAD;
        if self.sent_bytes + self.inbox.bytes + cost <= limit(&self.options) {
            self.sent_bytes += cost;
            self.sent.push_back(sent);
        }
    }
}

pub struct UdpSocket {
    me: Weak<UdpSocket>,
    pub family: Family,
    pub net: NetNs,
    group: Arc<crate::cgroup::PacketFilters>,
    groups: Option<Arc<[u32]>>,
    state: IrqSpinLock<State>,
    head: Arc<Head>,
    inode: OwnedInode,
}

/// Puts `more` behind `data`, with room for as much again if it has to move.
fn join(data: &mut Bytes, more: &[u8]) {
    let taken = data.append(more);
    if taken == more.len() {
        return;
    }
    let mut whole = Buffer::new((data.len() + more.len()) * 2);
    whole.extend(data);
    whole.extend(&more[taken..]);
    *data = whole.freeze();
}

/// Whether the Landlock domain of the caller, if it has one, lets a socket
/// without a port take any: `EACCES` if it does not.
fn may_autobind() -> Result<(), Errno> {
    let right = landlock::Net::LANDLOCK_ACCESS_NET_BIND_UDP;
    with_cred(|cred| match &cred.domain {
        Some(domain) if !domain.allows_port(right, 0) => Err(Errno::EACCES),
        _ => Ok(()),
    })
}

impl UdpSocket {
    pub fn new(family: Family, owner: Owner, net: NetNs) -> Arc<UdpSocket> {
        Arc::new_cyclic(|me| UdpSocket {
            me: me.clone(),
            family,
            net,
            group: crate::cgroup::PacketFilters::current(),
            groups: super::supplementary_groups(),
            state: IrqSpinLock::new(State {
                local: None,
                remote: None,
                local_path: None,
                ingress: Default::default(),
                egress: Default::default(),
                options: Common::new(family, owner),
                inbox: Inbox::default(),
                last: Last::default(),
                error: None,
                read_shut: false,
                write_shut: false,
                drops: 0,
                filter: Filter::default(),
                segment: 0,
                batches: false,
                cork: false,
                pending: None,
                sent: VecDeque::new(),
                sent_bytes: 0,
                next_id: 0,
                receive_errors: [false; 2],
            }),
            head: Arc::new(Head::new()),
            inode: socket_inode(match family {
                Family::V4 => c"UDP",
                Family::V6 => c"UDPv6",
            }),
        })
    }

    fn entry(&self, state: &State, addr: SocketAddr) -> Entry<UdpSocket> {
        Entry {
            port_range: state.options.port_range,
            addr: addr.ip(),
            port: addr.port(),
            family: self.family,
            v6only: state.options.v6only,
            reuseaddr: state.options.reuseaddr,
            reuseport: state.options.reuseport,
            listening: false,
            uid: state.options.owner.uid,
            device: state.options.device,
            remote: state.remote,
            socket: self.me.clone(),
        }
    }

    /// Takes a port for `addr`, an ephemeral one for port 0.
    fn take_port(&self, state: &mut State, addr: SocketAddr) -> Result<(), Errno> {
        let tables = &self.net.inet;
        let entry = self.entry(state, addr);
        let port = tables.udp.bind(entry, &tables.range, Taker::Datagram)?;
        state.local = Some(SocketAddr::new(addr.ip(), port));
        Ok(())
    }

    pub fn bind(&self, addr: SocketAddr) -> Result<(), Errno> {
        let mut state = self.state.lock();
        if state.local.is_some() {
            return Err(Errno::EINVAL);
        }
        if state.options.no_port && addr.port() == 0 {
            state.local = Some(addr);
            return Ok(());
        }
        self.take_port(&mut state, addr)
    }

    /// `connect`: `None` dissolves the association, as `AF_UNSPEC` does.
    pub fn connect(&self, remote: Option<SocketAddr>) -> Result<(), Errno> {
        let mut state = self.state.lock();
        state.local_path = None;
        let Some(remote) = remote else {
            state.remote = None;
            if let Some(local) = state.local {
                let ports = &self.net.inet.udp;
                let _ = ports.update(local.port(), self, |entry| entry.remote = None);
            }
            return Ok(());
        };
        if state.local.is_none_or(|addr| addr.port() == 0) {
            may_autobind()?;
        }
        let remote = destination(remote);
        let bound = state.local.unwrap_or(SocketAddr::new(self.family.any(), 0));
        let flow = state.options.flow(ip::UDP, bound, remote);
        let source = state.options.path(&self.net, flow)?.source()?;
        if state.local.is_none_or(|addr| addr.port() == 0) {
            let any = state.local.unwrap_or(SocketAddr::new(self.family.any(), 0));
            self.take_port(&mut state, any)?;
        }
        let local = state.local.expect("bound");
        if local.ip().is_unspecified() || local.is_ipv4() != remote.is_ipv4() {
            // The address the connection sends from, as `getsockname`
            // then reports it; the port table keeps the bound one.
            state.local = Some(SocketAddr::new(source, local.port()));
        }
        state.remote = Some(remote);
        state.error = None;
        let ports = &self.net.inet.udp;
        ports.update(local.port(), self, |entry| entry.remote = Some(remote))
    }

    /// `SO_BINDTODEVICE`
    pub fn bind_device(&self, device: u32) -> Result<(), Errno> {
        let mut state = self.state.lock();
        state.local_path = None;
        state.options.device = device;
        let Some(local) = state.local.filter(|local| local.port() != 0) else {
            return Ok(());
        };
        let ports = &self.net.inet.udp;
        ports.update(local.port(), self, |entry| entry.device = device)
    }

    /// `UDP_SEGMENT`
    pub fn segment(&self) -> u16 {
        self.state.lock().segment
    }

    pub fn set_segment(&self, segment: u16) {
        self.state.lock().segment = segment;
    }

    /// `UDP_GRO`
    pub fn takes_batches(&self) -> bool {
        self.state.lock().batches
    }

    pub fn take_batches(&self, batches: bool) {
        self.state.lock().batches = batches;
    }

    pub fn cork(&self) -> bool {
        self.state.lock().cork
    }

    /// Turned off, it sends the datagram that waits for more. Nobody hears
    /// if that fails.
    pub fn set_cork(&self, on: bool) {
        let mut state = self.state.lock();
        state.cork = on;
        if !on {
            if let Some(outgoing) = state.pending.take() {
                let _ = self.transmit(outgoing, state);
            }
        }
    }

    /// Whether a datagram waits for more, so that what the next send says
    /// besides its data does not count.
    pub fn pending(&self) -> bool {
        self.state.lock().pending.is_some()
    }

    /// Drops the datagram that waits for more.
    pub fn discard(&self) {
        self.state.lock().pending = None;
    }

    /// Sends `data` to `to`, or to the connected peer, as `asked`: as one
    /// datagram, or as several in one packet that is cut as late as it can
    /// be. With `more` or under a cork it waits for the sends that follow,
    /// and after such a send `data` goes with what is there already.
    pub fn send(
        &self,
        data: Bytes,
        to: Option<SocketAddr>,
        asked: &Asked,
        more: bool,
    ) -> Result<usize, Errno> {
        let length = data.len();
        let mut state = self.state.lock();
        if state.local.is_none_or(|addr| addr.port() == 0) {
            may_autobind()?;
        }
        if let Some(error) = state.error.take() {
            return Err(error);
        }
        if state.write_shut {
            return Err(Errno::EPIPE);
        }
        // Only the connected destination without per-message routing
        // overrides can use a route saved by an earlier send.
        let connected = to.is_none()
            && asked.source.is_none()
            && asked.device.is_none()
            && asked.mark.is_none()
            && asked.tos.is_none()
            && !state.options.freebind;
        let outgoing = if let Some(mut first) = state.pending.take() {
            join(&mut first.data, &data);
            first
        } else if let Some(path) = state
            .local_path
            .filter(|p| connected && p.local == Some(self.net.generation()))
        {
            Outgoing {
                src: state.local.expect("connected"),
                dst: state.remote.expect("connected"),
                options: asked.over(state.options),
                path,
                segment: asked.segment.unwrap_or(state.segment),
                data,
            }
        } else {
            let dst = match to {
                Some(to) => destination(to),
                None => state.remote.ok_or(Errno::EDESTADDRREQ)?,
            };
            if dst.port() == 0 {
                return Err(Errno::EINVAL);
            }
            let options = asked.over(state.options);
            let mut bound = state.local.unwrap_or(SocketAddr::new(self.family.any(), 0));
            if let Some(source) = asked.source.filter(|ip| !ip.is_unspecified()) {
                bound.set_ip(source);
            }
            if asked.source.is_some() || options.freebind {
                options.check_source(&self.net, bound.ip())?;
            }
            let flow = options.flow(ip::UDP, bound, dst);
            let path = options.path(&self.net, flow)?;
            if path.broadcast && !options.broadcast {
                return Err(Errno::EACCES);
            }
            let source = path.source()?;
            if state.local.is_none_or(|addr| addr.port() == 0) {
                let any = state.local.unwrap_or(SocketAddr::new(self.family.any(), 0));
                self.take_port(&mut state, any)?;
            }
            let local = state.local.expect("bound");
            let src = match bound.ip() {
                _ if dst.ip().is_multicast() => flow.src.unwrap_or(source),
                ip if ip.is_multicast() => source,
                ip if !ip.is_unspecified() && ip.is_ipv4() == dst.is_ipv4() => ip,
                ip if !ip.is_unspecified() => return Err(Errno::ENETUNREACH),
                _ => source,
            };
            if connected && path.local.is_some() && src == local.ip() && !dst.ip().is_multicast() {
                state.local_path = Some(path);
            }
            Outgoing {
                src: SocketAddr::new(src, local.port()),
                dst,
                options,
                path,
                segment: asked.segment.unwrap_or(state.segment),
                data,
            }
        };
        if outgoing.data.len() > max_payload(outgoing.dst.ip()) {
            return Err(Errno::EMSGSIZE);
        }
        if more || state.cork {
            state.pending = Some(outgoing);
        } else {
            self.transmit(outgoing, state)?;
        }
        Ok(length)
    }

    /// Release the socket before building and delivering the datagram.
    fn transmit(
        &self,
        outgoing: Outgoing,
        mut state: IrqSpinLockGuard<'_, State>,
    ) -> Result<(), Errno> {
        let Outgoing {
            src,
            dst,
            options,
            path,
            segment,
            data,
        } = outgoing;
        let length = data.len();
        let ip_header = if dst.is_ipv4() { 20 } else { 40 };
        let size = usize::from(segment);
        let segment = (size != 0 && length > size).then_some(size);
        let largest = ip_header + udp::HEADER + segment.unwrap_or(length);
        if size != 0 && largest > options.mtu(&path) {
            return Err(Errno::EMSGSIZE);
        }
        if segment.is_some_and(|size| length.div_ceil(size) > gso::MOST_DATAGRAMS) {
            return Err(Errno::EINVAL);
        }
        let no_check = state.options.no_check && dst.is_ipv4();
        if no_check && size != 0 {
            return Err(Errno::EINVAL);
        }
        let dont_fragment = options.forbids_cutting(&path, dst.ip(), largest)?;
        let route = Route {
            src: src.ip(),
            dst: dst.ip(),
            ttl: options.ttl_to(dst.ip(), &path),
            tos: options.tos,
            dont_fragment,
            offload: true,
        };
        let mut out = Queue::new(&self.net);
        out.net.inet.stats.count(route.dst.is_ipv6(), Stat::UdpOut);
        // Take the output hook decision once. With no rewriting rules
        // the socket already knows the exact IP header and length.
        let verdict = if state.remote == Some(dst) && !out.is_filtered_leaving() {
            self.group.send_udp(
                &mut state.egress,
                &bpf::skb::Flow {
                    src: route.src,
                    dst: route.dst,
                    interface: path.oif,
                },
                ip_header + udp::HEADER + length,
            )
        } else {
            None
        };
        let seen = state.options.seen(state.local.map(|local| local.ip()));
        drop(state);
        if verdict == Some(false) {
            return Err(Errno::EPERM);
        }
        let mut sender = options.sender(
            &path,
            verdict.is_none().then(|| self.group.clone()),
            &self.groups,
        );
        sender.checked = verdict.is_some();
        sender.socket = Some(seen);
        let (src_port, dst_port) = (src.port(), dst.port());
        let mut header = [0u8; udp::HEADER];
        udp::Header {
            src_port,
            dst_port,
            length: udp::HEADER + length,
            checksum: 0,
        }
        .emit(&mut header);
        let mut packet = ip::build(&route, ip::UDP, &header, 6, Payload::from_bytes(data));
        if no_check {
            // No device is to fill it in: 0 says that there is none.
            packet.checksum = net::bytes::Checksum::Valid;
        }
        packet.gso = segment.map(|size| size as u16);
        let sent = options.stamps.transmit().then(|| {
            let data = if options.stamps.only_time() {
                Vec::new()
            } else {
                // `lo` gives its packets an Ethernet header.
                let mut ethernet = [0u8; 14];
                let kind = match dst.is_ipv4() {
                    true => ethertype::IPV4,
                    false => ethertype::IPV6,
                };
                ethernet[12..].copy_from_slice(&kind.to_be_bytes());
                let header = match path.local.is_some() {
                    true => &ethernet[..],
                    false => &[],
                };
                net::View::new(header, &packet).copy(usize::MAX)
            };
            (data, time::realtime())
        });
        out.send_from(packet, sender);
        out.send()?;
        if let Some((data, at)) = sent {
            self.sent(data, at, options.stamps);
        }
        Ok(())
    }

    /// Puts on the error queue that the packet with `data` left at `at`, as
    /// `stamps` asks.
    #[cold]
    fn sent(&self, data: Vec<u8>, at: Duration, stamps: Stamps) {
        let Some(stamp) = stamps.software(Some(at)) else {
            return;
        };
        let mut state = self.state.lock();
        let id = match stamps.id() {
            true => state.next_id,
            false => 0,
        };
        state.next_id = state.next_id.wrapping_add(stamps.id().into());
        let origin = [ORIGIN_TIMESTAMPING, 0, 0];
        let told = extended(self.family == Family::V6, Errno::ENOMSG, origin, id, None);
        state.keep(Sent {
            data,
            destination: None,
            error: None,
            control: vec![stamp, told],
        });
        let events = error_events(&state.options);
        drop(state);
        self.head.notify(events);
    }

    /// `IP_RECVERR`, or `IPV6_RECVERR` for `six`.
    pub fn receive_errors(&self, six: bool) -> bool {
        self.state.lock().receive_errors[usize::from(six)]
    }

    pub fn set_receive_errors(&self, six: bool, on: bool) {
        let mut state = self.state.lock();
        state.receive_errors[usize::from(six)] = on;
        if !on {
            state
                .sent
                .retain(|entry| entry.destination.is_none_or(|dst| dst.is_ipv6() != six));
            state.sent_bytes = state
                .sent
                .iter()
                .map(|entry| entry.data.len() + OVERHEAD)
                .sum();
        }
    }

    /// Takes the next entry of the error queue, `EAGAIN` without one.
    pub fn recv_error(&self) -> Result<Sent, Errno> {
        let mut state = self.state.lock();
        let sent = state.sent.pop_front().ok_or(Errno::EAGAIN)?;
        state.sent_bytes -= sent.data.len() + OVERHEAD;
        if sent.error.is_some() && state.error == sent.error {
            state.error = state.sent.iter().find_map(|entry| entry.error);
        }
        Ok(sent)
    }

    /// Receives one datagram, handing up to `max` bytes of it to `sink`.
    pub fn recv(
        &self,
        max: usize,
        flags: RecvFlags,
        nonblocking: bool,
        sink: &mut dyn FnMut(&[u8]) -> Result<usize, Errno>,
    ) -> Result<Received, Errno> {
        let take = || -> Option<Result<Option<Message>, Errno>> {
            let mut state = self.state.lock();
            if let Some(error) = state.error.take() {
                return Some(Err(error));
            }
            let offset = state.options.peek_start(flags.peek);
            if let Some(message) = state.inbox.take(flags.peek, offset) {
                let state = &mut *state;
                let length = message.data.len();
                let read = if flags.peek { length.min(max) } else { length };
                state.options.read_bytes(flags.peek, read);
                let stamps = state.options.stamps;
                stamps.read(&mut state.last, message.arrival.at);
                if !flags.peek {
                    let stats = &self.net.inet.stats;
                    stats.count(message.arrival.to.is_ipv6(), Stat::UdpIn);
                }
                return Some(Ok(Some(message)));
            }
            state.read_shut.then_some(Ok(None))
        };
        let message = match take() {
            Some(result) => result?,
            None if nonblocking || flags.dont_wait => return Err(Errno::EAGAIN),
            None => {
                let deadline = self.receive_deadline();
                self.head
                    .wait(READABLE, deadline, Restart::unless_timed(deadline), take)?
                    .ok_or(Errno::EAGAIN)??
            }
        };
        let Some(message) = message else {
            return Ok(Received {
                from: None,
                arrival: None,
                copied: 0,
                length: 0,
            });
        };
        let copied = copy_out(&message.data, max, sink)?;
        Ok(Received {
            from: Some(message.from),
            arrival: Some(message.arrival),
            copied,
            length: message.data.len(),
        })
    }

    fn receive_deadline(&self) -> Option<crate::time::Instant> {
        let timeout = self.state.lock().options.receive_timeout;
        timeout.map(|timeout| crate::time::now() + timeout)
    }

    /// A datagram for this socket, which arrived on interface `index`.
    fn deliver(&self, datagram: &Datagram, index: u32, mut message: Message) {
        let end = datagram.upper + udp::HEADER + message.data.len();
        let queued = {
            let mut state = self.state.lock();
            let allow = if state.remote.is_some() {
                self.group.receive_udp(&mut state.ingress, datagram, index)
            } else {
                self.group.receive(datagram, index)
            };
            if !allow {
                return;
            }
            let limit = limit(&state.options);
            let keep = state
                .filter
                .keep_datagram(&self.net, datagram, datagram.upper..end, index);
            message.data.truncate(keep.saturating_sub(udp::HEADER));
            message.arrival.at = state.options.stamps.now();
            message.arrival.drops = state.drops as u32;
            let wanted = keep != 0 && !state.read_shut;
            let queued = wanted && state.inbox.push(message, limit);
            if !queued {
                state.drops += 1;
                let stats = &self.net.inet.stats;
                let v6 = datagram.dst.is_ipv6();
                stats.count(v6, Stat::UdpInErrors);
                if wanted {
                    stats.count(v6, Stat::UdpReceiveBufferErrors);
                }
            }
            queued
        };
        if queued {
            self.head.notify(READABLE);
        }
    }

    /// An ICMP error about a datagram this socket sent: a connected
    /// socket reports it, as on Linux.
    fn error(&self, error: Errno) {
        let mut state = self.state.lock();
        state.error = Some(error);
        let events = error_events(&state.options);
        drop(state);
        self.head.notify(events);
    }

    pub fn shutdown(&self, how: u32) -> Result<(), Errno> {
        use abi::socket::{SHUT_RD, SHUT_RDWR, SHUT_WR};
        let mut state = self.state.lock();
        if how > SHUT_RDWR {
            return Err(Errno::EINVAL);
        }
        if state.remote.is_none() {
            return Err(Errno::ENOTCONN);
        }
        state.read_shut |= how != SHUT_WR;
        state.write_shut |= how != SHUT_RD;
        drop(state);
        self.head.notify(READABLE | WRITABLE | PollEvents::RDHUP);
        Ok(())
    }

    pub fn local_address(&self) -> SocketAddr {
        let state = self.state.lock();
        state
            .local
            .unwrap_or_else(|| SocketAddr::new(self.family.any(), 0))
    }

    pub fn group(&self) -> &Arc<crate::cgroup::PacketFilters> {
        &self.group
    }

    /// What programs see of the socket.
    pub fn seen(&self) -> bpf::socket::Socket {
        let state = self.state.lock();
        let local = state.local.unwrap_or(SocketAddr::new(self.family.any(), 0));
        super::seen(self.family, ip::UDP, &state.options, local, state.remote)
    }

    pub fn peer_address(&self) -> Result<SocketAddr, Errno> {
        self.state.lock().remote.ok_or(Errno::ENOTCONN)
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

    pub fn options(&self) -> Common {
        self.state.lock().options
    }

    pub fn set_options(&self, change: impl FnOnce(&mut Common)) {
        let mut state = self.state.lock();
        state.local_path = None;
        let id = state.options.stamps.id();
        let reuse = (state.options.reuseaddr, state.options.reuseport);
        change(&mut state.options);
        // A program can decide to share a port after binding it. Both
        // bind and receive look at the copy in the port table.
        let current = (state.options.reuseaddr, state.options.reuseport);
        if let Some(local) = state.local.filter(|_| current != reuse) {
            let _ = self.net.inet.udp.update(local.port(), self, |entry| {
                (entry.reuseaddr, entry.reuseport) = current;
            });
        }
        if !id && state.options.stamps.id() {
            state.next_id = 0;
        }
    }

    pub fn take_error(&self) -> Option<Errno> {
        self.state.lock().error.take()
    }

    fn poll_events(&self) -> PollEvents {
        let state = self.state.lock();
        let mut ready = PollEvents(0);
        if !state.inbox.is_empty() || state.read_shut {
            ready = ready | READABLE;
        }
        if state.read_shut {
            ready = ready | PollEvents::RDHUP;
        }
        if state.read_shut && state.write_shut {
            ready = ready | PollEvents::HUP;
        }
        if state.error.is_some() || !state.sent.is_empty() {
            ready = ready | error_events(&state.options);
        }
        ready | WRITABLE
    }

    fn release(&self) {
        self.net.inet.groups.close(&self.net, self.inode.ino);
        let state = self.state.lock();
        if let Some(local) = state.local {
            self.net.inet.udp.remove(local.port(), self);
        }
    }

    /// What `ss` shows of the socket.
    pub fn shown(&self) -> Shown {
        let line = self.proc_entry();
        let state = self.state.lock();
        Shown {
            line,
            options: state.options,
            shutdown: u8::from(state.read_shut) | u8::from(state.write_shut) << 1,
            buffers: (
                state.options.receive_buffer.unwrap_or(DEFAULT_BUFFER),
                state.options.send_buffer.unwrap_or(DEFAULT_BUFFER),
            ),
            drops: state.drops as u32,
            timer: None,
            info: None,
        }
    }

    /// Bytes charged to the receive buffer, including datagram overhead.
    pub(super) fn buffered(&self) -> usize {
        self.state.lock().inbox.bytes
    }

    /// A line of `/proc/net/udp`.
    pub fn proc_entry(&self) -> super::proc::SocketLine {
        let state = self.state.lock();
        super::proc::SocketLine {
            local: state
                .local
                .unwrap_or_else(|| SocketAddr::new(self.family.any(), 0)),
            remote: state
                .remote
                .unwrap_or_else(|| SocketAddr::new(self.family.any(), 0)),
            // `TCP_ESTABLISHED` for a connected socket, `TCP_CLOSE` else.
            state: if state.remote.is_some() { 1 } else { 7 },
            send_queue: 0,
            receive_queue: state.inbox.queued() as u32,
            uid: state.options.owner.uid,
            inode: self.inode.ino,
            v6: self.family == Family::V6,
        }
    }
}

/// The options and the own address of the socket that a datagram from
/// `remote` to `local` on interface `index` is for.
pub fn socket_for(net: &Net, local: SocketAddr, remote: SocketAddr, index: u32) -> Option<Seen> {
    let ports = &net.inet.udp;
    let socket = ports.lookup(local.port(), local.ip(), remote, Some(index), |_| true)?;
    let state = socket.state.lock();
    Some(state.options.seen(state.local.map(|local| local.ip())))
}

/// A datagram arriving for UDP.
pub fn input(datagram: &Datagram, index: u32, group: bool, meta: &super::Meta, out: &mut Queue) {
    let (stats, v6) = (&out.net.inet.stats, datagram.dst.is_ipv6());
    let (header, data) = match datagram.udp() {
        Ok(parts) => parts,
        Err(error) => {
            stats.count(v6, Stat::UdpInErrors);
            if error == Malformed::Checksum {
                stats.count(v6, Stat::UdpInChecksumErrors);
            }
            return;
        }
    };
    let from = SocketAddr::new(datagram.src, header.src_port);
    let ports = &out.net.inet.udp;
    let deliver = |socket: &UdpSocket, data| {
        let segment = datagram.packet.gso;
        let mut message = Message {
            from,
            arrival: Arrival {
                port: header.dst_port,
                mark: meta.mark,
                priority: meta.priority,
                ..Arrival::of(datagram, index)
            },
            data,
        };
        match segment {
            Some(size) if !socket.takes_batches() => {
                let segments = gso::segment(&datagram.packet, size.into());
                for packet in segments.unwrap_or_default() {
                    let Ok(one) = ip::parse(packet) else { return };
                    let Ok((_, data)) = one.udp() else { return };
                    socket.deliver(&one, index, Message { data, ..message });
                }
            }
            _ => {
                message.arrival.segment = segment;
                socket.deliver(datagram, index, message);
            }
        }
    };
    if group {
        let mut found = false;
        for socket in ports.recipients(header.dst_port, datagram.dst, from, index) {
            if datagram.dst.is_multicast()
                && !out.net.inet.groups.accepts(
                    socket.inode.ino,
                    index,
                    datagram.dst,
                    datagram.src,
                    socket.options().group_options(datagram.dst).all,
                )
            {
                continue;
            }
            found = true;
            deliver(&socket, data.clone());
        }
        if !found {
            stats.count(v6, Stat::UdpIgnoredMulti);
        }
    } else if let Some(socket) =
        ports.lookup(header.dst_port, datagram.dst, from, Some(index), |_| true)
    {
        deliver(&socket, data);
    } else {
        stats.count(v6, Stat::UdpNoPorts);
        super::icmp::error(datagram, net::icmp::Error::Port, index, out);
    }
}

/// The host that `report` names returned a datagram that went from `local` of
/// `net` to `remote`, for the reason `error`. A socket that asked for such
/// errors gets them all, any other that is connected those that are `hard`.
pub fn complaint(
    net: &Net,
    local: SocketAddr,
    remote: SocketAddr,
    error: Errno,
    hard: bool,
    report: Complaint,
) {
    let Some(socket) = net
        .inet
        .udp
        .lookup(local.port(), local.ip(), remote, None, |_| true)
    else {
        return;
    };
    let mut state = socket.state.lock();
    let six = remote.is_ipv6();
    if state.receive_errors[usize::from(six)] {
        let origin = match six {
            true => ORIGIN_ICMP6,
            false => ORIGIN_ICMP,
        };
        let origin = [origin, report.kind, report.code];
        state.keep(Sent {
            data: report.data.to_vec(),
            destination: Some(remote),
            error: Some(error),
            control: vec![extended(six, error, origin, 0, Some(report.offender))],
        });
    } else if !hard || state.remote.is_none() {
        return;
    }
    state.error = Some(error);
    let events = error_events(&state.options);
    drop(state);
    socket.head.notify(events);
}

/// An ICMP error says a datagram from `local` of `net` to `remote` did not
/// get there.
pub fn failed(net: &Net, local: SocketAddr, remote: SocketAddr, error: Errno) {
    let connected = |entry: &Entry<UdpSocket>| entry.remote.is_some();
    let ports = &net.inet.udp;
    let socket = ports.lookup(local.port(), local.ip(), remote, None, connected);
    if let Some(socket) = socket {
        socket.error(error);
    }
}

impl FileOps for UdpSocket {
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

    fn read_to(
        &self,
        file: &OpenFile,
        len: usize,
        sink: &mut dyn FnMut(&[u8]) -> vfs::Result<usize>,
    ) -> vfs::Result<usize> {
        Ok(self
            .recv(len, RecvFlags::default(), file.nonblocking(), sink)?
            .copied)
    }

    fn write(&self, file: &OpenFile, buf: &[u8]) -> vfs::Result<usize> {
        self.write_owned(file, Bytes::copy_from(buf))
    }

    fn write_owned(&self, _file: &OpenFile, buf: Bytes) -> vfs::Result<usize> {
        self.send(buf, None, &Asked::default(), false)
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        self.poll_events()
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
            Ioctl::TIOCOUTQ => {
                let pending = self
                    .state
                    .lock()
                    .pending
                    .as_ref()
                    .map_or(0, |packet| packet.data.len());
                uaccess::write(arg, &(pending as i32))?;
                Ok(0)
            }
            Ioctl::FIONREAD => {
                let next = self.state.lock().inbox.next_len();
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
        UdpSocket::release(self);
    }

    fn name(&self) -> Vec<u8> {
        format!("socket:[{}]", self.inode.ino).into_bytes()
    }

    fn owned(&self) -> Option<&OwnedInode> {
        Some(&self.inode)
    }
}
