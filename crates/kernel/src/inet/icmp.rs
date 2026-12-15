//! ICMP and ICMPv6: echo replies, the errors the stack sends for traffic
//! nothing takes, the errors it acts on, and raw sockets, which see every
//! datagram of their family and protocol: every ICMP message, as `ping`
//! needs, or any other protocol's. Neighbor Discovery goes to `netdev`.

use alloc::{
    format,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::atomic::{AtomicUsize, Ordering},
};

use abi::{Errno, Ioctl};
use net::{
    bytes::Checksum,
    ip::{self, Datagram, Route},
    wire::{
        icmp::{self, Header},
        ipv4, ipv6, ndp,
    },
    Bytes, Packet, Payload,
};
use vfs::{FileOps, OpenFile, OwnedInode, PollEvents, PollHead};

use super::{
    filter::Filter,
    udp::{copy_out, Inbox, Message, Received, RecvFlags, DEFAULT_BUFFER},
    Common, Family, Queue, Sender, DEFAULT_TTL,
};
use crate::{
    fs::nameless::socket_inode,
    namespace::{Net, NetNs},
    netdev::ioctl,
    poll::Head,
    process::signal::Restart,
    sync::IrqSpinLock,
    uaccess,
};

/// What an unreachable error says nothing took.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unreachable {
    Protocol,
    Port,
}

/// The most of the offending datagram an error quotes: what keeps an
/// ICMPv4 error within 576 bytes and an ICMPv6 one within 1280.
fn quote_limit(v6: bool) -> usize {
    if v6 {
        1280 - 40 - icmp::HEADER
    } else {
        576 - 20 - icmp::HEADER
    }
}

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

/// Sends the error that nothing takes `datagram`. No error answers an
/// ICMP error, as RFC 1122 and RFC 4443 have it, nor a datagram to a
/// broadcast or multicast address.
pub fn unreachable(datagram: &Datagram, what: Unreachable, out: &mut Queue) {
    let v6 = datagram.dst.is_ipv6();
    if !out.net.is_local(datagram.dst) {
        return;
    }
    if datagram.protocol == ip::ICMP || datagram.protocol == ip::ICMPV6 {
        if let Ok((header, _)) = datagram.icmp() {
            if header.is_error(v6) {
                return;
            }
        }
    }
    let (kind, code) = match (v6, what) {
        (false, Unreachable::Port) => (icmp::v4::DEST_UNREACHABLE, icmp::v4::PORT_UNREACHABLE),
        (false, Unreachable::Protocol) => {
            (icmp::v4::DEST_UNREACHABLE, icmp::v4::PROTOCOL_UNREACHABLE)
        }
        (true, Unreachable::Port) => (icmp::v6::DEST_UNREACHABLE, icmp::v6::PORT_UNREACHABLE),
        // ICMPv6 has a parameter problem at the next-header field instead;
        // it points at byte 6 of a header without extensions.
        (true, Unreachable::Protocol) => (icmp::v6::PARAMETER_PROBLEM, 1),
    };
    let mut rest = [0u8; 4];
    if v6 && what == Unreachable::Protocol {
        rest = 6u32.to_be_bytes();
    }
    let quote = leading_bytes(datagram, quote_limit(v6));
    send(
        Route {
            src: datagram.dst,
            dst: datagram.src,
            ttl: DEFAULT_TTL,
            tos: 0,
            offload: false,
        },
        Header {
            kind,
            code,
            checksum: 0,
            rest,
        },
        Payload::from_bytes(Bytes::from_vec(quote)),
        Sender::default(),
        out,
    );
}

fn send(route: Route, header: Header, payload: Payload, sender: Sender, out: &mut Queue) {
    let protocol = if route.dst.is_ipv6() {
        ip::ICMPV6
    } else {
        ip::ICMP
    };
    let mut bytes = [0u8; icmp::HEADER];
    header.emit(&mut bytes);
    out.send_from(ip::build(&route, protocol, &bytes, 2, payload), sender);
}

/// An ICMP message arriving on interface `index`: raw sockets see it,
/// Neighbor Discovery goes to the interface, then the stack answers an
/// echo request to one of its addresses and hands an error to the
/// protocol it is about.
pub fn input(datagram: &Datagram, index: u32, out: &mut Queue) {
    let v6 = datagram.dst.is_ipv6();
    if (datagram.protocol == ip::ICMPV6) != v6 {
        return;
    }
    let Ok((header, payload)) = datagram.icmp() else {
        return;
    };
    deliver_icmp(out.net, datagram, header, index);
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
    if !out.net.is_local(datagram.dst) {
        return;
    }
    let echo = if v6 {
        icmp::v6::ECHO_REQUEST
    } else {
        icmp::v4::ECHO_REQUEST
    };
    if header.kind == echo {
        let reply = Header {
            kind: if v6 {
                icmp::v6::ECHO_REPLY
            } else {
                icmp::v4::ECHO_REPLY
            },
            code: 0,
            checksum: 0,
            rest: header.rest,
        };
        let route = Route {
            src: datagram.dst,
            dst: datagram.src,
            ttl: DEFAULT_TTL,
            tos: datagram.tos,
            offload: false,
        };
        send(route, reply, payload, Sender::default(), out);
        return;
    }
    let refused = if v6 {
        header.kind == icmp::v6::DEST_UNREACHABLE && header.code == icmp::v6::PORT_UNREACHABLE
    } else {
        header.kind == icmp::v4::DEST_UNREACHABLE && header.code == icmp::v4::PORT_UNREACHABLE
    };
    if refused {
        let quoted = payload.to_vec();
        if let Some((local, remote)) = quoted_udp(&quoted, v6) {
            super::udp::refused(out.net, local, remote);
        }
    }
}

/// The addresses of the UDP datagram an error quotes, its sender first.
fn quoted_udp(quoted: &[u8], v6: bool) -> Option<(SocketAddr, SocketAddr)> {
    let (src, dst, protocol, upper): (IpAddr, IpAddr, u8, usize) = if v6 {
        if quoted.len() < 40 {
            return None;
        }
        let src: [u8; 16] = quoted[8..24].try_into().ok()?;
        let dst: [u8; 16] = quoted[24..40].try_into().ok()?;
        (
            Ipv6Addr::from(src).into(),
            Ipv6Addr::from(dst).into(),
            quoted[6],
            40,
        )
    } else {
        if quoted.len() < 20 || quoted[0] >> 4 != 4 {
            return None;
        }
        let header_len = usize::from(quoted[0] & 0xf) * 4;
        let src: [u8; 4] = quoted[12..16].try_into().ok()?;
        let dst: [u8; 4] = quoted[16..20].try_into().ok()?;
        (
            Ipv4Addr::from(src).into(),
            Ipv4Addr::from(dst).into(),
            quoted[9],
            header_len,
        )
    };
    if protocol != ip::UDP || quoted.len() < upper + 4 || upper < 20 {
        return None;
    }
    let src_port = u16::from_be_bytes([quoted[upper], quoted[upper + 1]]);
    let dst_port = u16::from_be_bytes([quoted[upper + 2], quoted[upper + 3]]);
    Some((
        SocketAddr::new(src, src_port),
        SocketAddr::new(dst, dst_port),
    ))
}

/// Every raw socket of a network namespace, few and off the TCP and UDP
/// paths, and how many there are, so that a datagram of another protocol
/// looks only when one is open.
#[derive(Default)]
pub struct RawSockets {
    all: IrqSpinLock<Vec<Weak<RawSocket>>>,
    open: AtomicUsize,
}

impl RawSockets {
    fn add(&self, socket: &Arc<RawSocket>) {
        let mut all = self.all.lock();
        all.retain(|socket| socket.strong_count() > 0);
        all.push(Arc::downgrade(socket));
        self.open.store(all.len(), Ordering::Relaxed);
    }

    fn remove(&self, socket: &RawSocket) {
        let mut all = self.all.lock();
        all.retain(|held| held.strong_count() > 0 && !core::ptr::eq(held.as_ptr(), socket));
        self.open.store(all.len(), Ordering::Relaxed);
    }

    fn of(&self, family: Family, protocol: u8) -> Vec<Arc<RawSocket>> {
        if self.open.load(Ordering::Relaxed) == 0 {
            return Vec::new();
        }
        self.all
            .lock()
            .iter()
            .filter_map(Weak::upgrade)
            .filter(|socket| socket.family == family && socket.protocol == protocol)
            .collect()
    }
}

/// `IPPROTO_RAW`: a socket that sends whole IPv4 datagrams and receives
/// nothing.
pub const RAW_PROTOCOL: u8 = 255;

fn family_of(address: IpAddr) -> Family {
    if address.is_ipv6() {
        Family::V6
    } else {
        Family::V4
    }
}

/// Hands a datagram of `protocol`, neither ICMP nor a transport the stack
/// has, to the raw sockets of that protocol in `net`; reports whether there
/// was one.
pub fn deliver_raw(net: &Net, datagram: &Datagram, protocol: u8, index: u32) -> bool {
    let family = family_of(datagram.dst);
    let sockets = net.inet.raw.of(family, protocol);
    if sockets.is_empty() {
        return false;
    }
    let data = raw_data(datagram, family);
    for socket in &sockets {
        socket.deliver(datagram, None, &data, index);
    }
    true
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

fn deliver_icmp(net: &Net, datagram: &Datagram, header: Header, index: u32) {
    let family = family_of(datagram.dst);
    let sockets = net.inet.raw.of(family, datagram.protocol);
    if sockets.is_empty() {
        return;
    }
    let data = raw_data(datagram, family);
    for socket in sockets {
        socket.deliver(datagram, Some(header), &data, index);
    }
}

struct State {
    local: Option<IpAddr>,
    remote: Option<IpAddr>,
    options: Common,
    inbox: Inbox,
    /// `ICMP_FILTER` or `ICMP6_FILTER`: a set bit blocks that type.
    icmp_filter: [u32; 8],
    filter: Filter,
    error: Option<Errno>,
}

/// A raw socket of one protocol: ICMP or ICMPv6, whose checksums the
/// stack fills in, `IPPROTO_RAW`, which sends whole IPv4 datagrams, or any
/// other, whose datagrams it sends and receives as they are.
pub struct RawSocket {
    pub family: Family,
    pub protocol: u8,
    pub net: NetNs,
    state: IrqSpinLock<State>,
    head: Arc<Head>,
    inode: OwnedInode,
}

impl RawSocket {
    pub fn new(family: Family, protocol: u8, uid: u32, net: NetNs) -> Arc<RawSocket> {
        let socket = Arc::new(RawSocket {
            family,
            protocol,
            net,
            state: IrqSpinLock::new(State {
                local: None,
                remote: None,
                options: Common {
                    uid,
                    ..Common::default()
                },
                inbox: Inbox::default(),
                icmp_filter: [0; 8],
                filter: Filter::default(),
                error: None,
            }),
            head: Arc::new(Head::new()),
            inode: socket_inode(),
        });
        socket.net.inet.raw.add(&socket);
        socket
    }

    fn is_icmp(&self) -> bool {
        self.protocol == ip::ICMP || self.protocol == ip::ICMPV6
    }

    fn deliver(&self, datagram: &Datagram, header: Option<Header>, data: &Payload, index: u32) {
        let queued = {
            let mut state = self.state.lock();
            let blocked = header.is_some_and(|header| {
                state.icmp_filter[usize::from(header.kind) / 32] & (1 << (header.kind % 32)) != 0
            });
            let mismatch = state.local.is_some_and(|local| local != datagram.dst)
                || state.remote.is_some_and(|remote| remote != datagram.src);
            if blocked || mismatch {
                return;
            }
            let limit = state.options.receive_buffer.unwrap_or(DEFAULT_BUFFER);
            // The same bytes as `raw_data` gives.
            let start = match self.family {
                Family::V4 => 0,
                Family::V6 => datagram.upper,
            };
            let keep = state
                .filter
                .keep_datagram(&self.net, datagram, start..datagram.end, index);
            if keep == 0 {
                return;
            }
            let mut message = Message {
                from: SocketAddr::new(datagram.src, 0),
                data: data.clone(),
            };
            message.data.truncate(keep);
            state.inbox.push(message, limit)
        };
        if queued {
            self.head.notify(PollEvents::IN | PollEvents::RDNORM);
        }
    }

    pub fn bind(&self, addr: SocketAddr) -> Result<(), Errno> {
        self.state.lock().local = (!addr.ip().is_unspecified()).then_some(addr.ip());
        Ok(())
    }

    pub fn connect(&self, remote: Option<SocketAddr>) -> Result<(), Errno> {
        let mut state = self.state.lock();
        let remote = remote.map(|remote| super::destination(remote).ip());
        if let Some(remote) = remote {
            super::path(&self.net, remote, state.options.device)?;
        }
        state.remote = remote;
        Ok(())
    }

    /// Sends `data` to `to`, or to the connected peer: an ICMP message
    /// from its header on, whose checksum the stack fills in, a whole IPv4
    /// datagram for `IPPROTO_RAW`, or the payload of a datagram of the
    /// socket's protocol.
    pub fn send(&self, data: &[u8], to: Option<SocketAddr>) -> Result<usize, Errno> {
        let (local, dst, options) = {
            let state = self.state.lock();
            let dst = match to {
                Some(to) => super::destination(to).ip(),
                None => state.remote.ok_or(Errno::EDESTADDRREQ)?,
            };
            (state.local, dst, state.options)
        };
        if dst.is_ipv6() != (self.family == Family::V6) {
            return Err(Errno::EINVAL);
        }
        if self.protocol == RAW_PROTOCOL && self.family == Family::V4 {
            return self.send_whole(data, options);
        }
        let path = super::path(&self.net, dst, options.device)?;
        if path.broadcast && !options.broadcast {
            return Err(Errno::EACCES);
        }
        let src = match local {
            Some(local) => local,
            None => path.source()?,
        };
        let header_len = if dst.is_ipv6() { 40 } else { 20 };
        if data.len() > 65_535 - 40 {
            return Err(Errno::EMSGSIZE);
        }
        if !path.local && header_len + data.len() > path.mtu {
            return Err(Errno::EMSGSIZE);
        }
        let route = Route {
            src,
            dst,
            ttl: options.ttl,
            tos: options.tos,
            offload: false,
        };
        let sender = options.sender(&path);
        let mut out = Queue::new(&self.net);
        if self.is_icmp() {
            if data.len() < icmp::HEADER {
                // Too short to carry the checksum the stack fills in.
                return Err(Errno::EINVAL);
            }
            let mut header = Header::parse(data).expect("a whole header");
            header.checksum = 0;
            let payload = Payload::from_bytes(Bytes::copy_from(&data[icmp::HEADER..]));
            send(route, header, payload, sender, &mut out);
        } else {
            let packet = plain(&route, self.protocol, Bytes::copy_from(data));
            out.send_from(packet, sender);
        }
        out.flush();
        Ok(data.len())
    }

    /// Sends `data`, an IPv4 datagram with its header, filling in the
    /// total length, the checksum, an id and a source the header leaves
    /// zero, as Linux's `IP_HDRINCL` does.
    fn send_whole(&self, data: &[u8], options: Common) -> Result<usize, Errno> {
        let invalid = || Errno::EINVAL;
        if data.len() < ipv4::HEADER || data.len() > 65_535 {
            return Err(invalid());
        }
        let header_len = usize::from(data[0] & 0xf) * 4;
        if data[0] >> 4 != 4 || header_len < ipv4::HEADER || header_len > data.len() {
            return Err(invalid());
        }
        let mut head = data[..header_len.min(net::bytes::HEAD)].to_vec();
        let dst = Ipv4Addr::new(head[16], head[17], head[18], head[19]);
        let path = super::path(&self.net, IpAddr::V4(dst), options.device)?;
        if path.broadcast && !options.broadcast {
            return Err(Errno::EACCES);
        }
        if !path.local && data.len() > path.mtu {
            return Err(Errno::EMSGSIZE);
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
        let mut out = Queue::new(&self.net);
        out.send_from(packet, options.sender(&path));
        out.flush();
        Ok(data.len())
    }

    pub fn recv(
        &self,
        max: usize,
        flags: RecvFlags,
        nonblocking: bool,
        sink: &mut dyn FnMut(&[u8]) -> Result<usize, Errno>,
    ) -> Result<Received, Errno> {
        let take = || -> Option<Result<Message, Errno>> {
            let mut state = self.state.lock();
            if let Some(error) = state.error.take() {
                return Some(Err(error));
            }
            state.inbox.take(flags.peek).map(Ok)
        };
        let message = match take() {
            Some(result) => result?,
            None if nonblocking || flags.dont_wait => return Err(Errno::EAGAIN),
            None => {
                let timeout = self.state.lock().options.receive_timeout;
                let deadline = timeout.map(|timeout| crate::time::now() + timeout);
                let events = PollEvents::IN | PollEvents::RDNORM;
                self.head
                    .wait(events, deadline, Restart::Sys, take)?
                    .ok_or(Errno::EAGAIN)??
            }
        };
        let copied = copy_out(&message.data, max, sink)?;
        Ok(Received {
            from: Some(message.from),
            copied,
            length: message.data.len(),
        })
    }

    pub fn local_address(&self) -> SocketAddr {
        let local = self.state.lock().local;
        SocketAddr::new(local.unwrap_or_else(|| self.family.any()), 0)
    }

    pub fn peer_address(&self) -> Result<SocketAddr, Errno> {
        let remote = self.state.lock().remote.ok_or(Errno::ENOTCONN)?;
        Ok(SocketAddr::new(remote, 0))
    }

    pub fn options(&self) -> Common {
        self.state.lock().options
    }

    pub fn set_options(&self, change: impl FnOnce(&mut Common)) {
        change(&mut self.state.lock().options);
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
        self.state.lock().error.take()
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

    fn write(&self, _file: &OpenFile, buf: &[u8]) -> vfs::Result<usize> {
        self.send(buf, None)
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        let state = self.state.lock();
        let mut ready = PollEvents::OUT | PollEvents::WRNORM;
        if !state.inbox.is_empty() {
            ready = ready | PollEvents::IN | PollEvents::RDNORM;
        }
        if state.error.is_some() {
            ready = ready | PollEvents::ERR;
        }
        ready
    }

    fn ioctl(&self, _file: &OpenFile, cmd: u32, arg: u64) -> vfs::Result<u64> {
        match Ioctl(cmd) {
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
        self.net.inet.raw.remove(self);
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
                dont_fragment: true,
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
    Packet::new(
        &head[..length],
        Payload::from_bytes(data),
        Checksum::Unchecked,
    )
}
