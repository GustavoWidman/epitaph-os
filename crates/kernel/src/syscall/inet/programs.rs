//! The programs of control groups at the calls that make, bind, connect and
//! send from a socket. They may refuse the call and rewrite its address.

use core::net::{IpAddr, Ipv6Addr, SocketAddr};

use abi::{socket::*, Errno};
use bpf::socket::{Address, Kind};

use super::{
    common, kind, local_address, protocol, Argument, Family, Result, Socket, SOCKADDR_IN,
    SOCKADDR_IN6_SHORT,
};
use crate::{
    cgroup::{watches_sockets, Bound, PacketFilters},
    inet::Asked,
};

/// The interface, the mark and the priority that programs give a socket
/// which is about to be made, if there are any programs.
pub(super) fn make(family: Family, kind: u32, protocol: u32) -> Result<Option<[u32; 3]>> {
    if !watches_sockets() {
        return Ok(None);
    }
    let group = PacketFilters::current();
    if !group.events.has(Kind::Create) {
        return Ok(None);
    }
    let socket = bpf::socket::Socket {
        device: 0,
        family: family.raw(),
        kind,
        protocol,
        mark: 0,
        priority: 0,
        source: None,
        destination: None,
        // `TCP_CLOSE`
        state: 7,
    };
    group.events.make(&socket).map(Some)
}

fn seen(socket: &Socket) -> bpf::socket::Socket {
    match socket {
        Socket::Tcp(socket) => socket.seen(),
        Socket::Udp(socket) => socket.seen(),
        Socket::Raw(socket) => socket.seen(),
    }
}

/// Runs the programs for `event` on `argument` and leaves in that what they
/// make of it.
fn use_argument(
    group: &PacketFilters,
    event: Kind,
    socket: &Socket,
    argument: &mut Argument,
) -> Result<Bound> {
    let is_v4 = matches!(event, Kind::Bind4 | Kind::Connect4);
    let place = if is_v4 { 4..8 } else { 8..24 };
    let bytes = &argument.bytes[place.clone()];
    let ip: IpAddr = match is_v4 {
        true => <[u8; 4]>::try_from(bytes).expect("4 bytes").into(),
        false => Ipv6Addr::from(<[u8; 16]>::try_from(bytes).expect("16 bytes")).into(),
    };
    let address = address(
        socket,
        argument.family(),
        SocketAddr::new(ip, argument.port()),
    );
    let bound = group.events.use_address(event, address, &seen(socket))?;
    let changed = bound.address.address;
    argument.bytes[2..4].copy_from_slice(&changed.port().to_be_bytes());
    match changed.ip() {
        IpAddr::V4(ip) => argument.bytes[place].copy_from_slice(&ip.octets()),
        IpAddr::V6(ip) => argument.bytes[place].copy_from_slice(&ip.octets()),
    }
    Ok(bound)
}

fn address(socket: &Socket, asked_family: u32, address: SocketAddr) -> Address {
    Address {
        address,
        asked_family,
        family: socket.family().raw(),
        kind: kind(socket),
        protocol: protocol(socket),
        source: None,
    }
}

/// Runs the programs that see `socket` bound to `argument`. Whether they let
/// it have a port that takes a capability otherwise.
pub(super) fn bind(socket: &Socket, argument: &mut Argument) -> Result<bool> {
    let (event, length) = match socket.family() {
        Family::V4 => (Kind::Bind4, SOCKADDR_IN),
        Family::V6 => (Kind::Bind6, SOCKADDR_IN6_SHORT),
    };
    if matches!(socket, Socket::Raw(_)) {
        return Ok(false);
    }
    let Some(group) = socket.programs(event) else {
        return Ok(false);
    };
    argument.holds(length)?;
    Ok(use_argument(&group, event, socket, argument)?.any_port)
}

/// Runs the programs that see `socket` connected to `argument`.
pub(super) fn connect(socket: &Socket, argument: &mut Argument) -> Result<()> {
    if !watches_sockets() || argument.family() == AF_UNSPEC {
        return Ok(());
    }
    let is_udp = matches!(socket, Socket::Udp(_));
    let (event, length) = match (socket.family(), argument.family()) {
        (Family::V4, _) => (Kind::Connect4, SOCKADDR_IN),
        (Family::V6, AF_INET) if is_udp => (Kind::Connect4, SOCKADDR_IN),
        (Family::V6, _) => (Kind::Connect6, SOCKADDR_IN6_SHORT),
    };
    if matches!(socket, Socket::Raw(raw) if !raw.ping) {
        return Ok(());
    }
    let Some(group) = socket.programs(event) else {
        return Ok(());
    };
    if let Socket::Tcp(socket) = socket {
        socket.may_connect()?;
    }
    if event == Kind::Connect4 && socket.family() == Family::V6 && common(socket).v6only {
        return Err(Errno::EAFNOSUPPORT);
    }
    argument.holds(length)?;
    use_argument(&group, event, socket, argument).map(drop)
}

/// Runs the programs that see `socket` send a message to `to`, whose source
/// `asked` may have.
pub(super) fn send(socket: &Socket, to: SocketAddr, asked: &mut Asked) -> Result<SocketAddr> {
    let (event, family) = match to {
        SocketAddr::V4(_) => (Kind::Send4, Family::V4),
        SocketAddr::V6(_) => (Kind::Send6, Family::V6),
    };
    if !matches!(socket, Socket::Udp(_)) {
        return Ok(to);
    }
    let Some(group) = socket.programs(event) else {
        return Ok(to);
    };
    let bound = Some(local_address(socket).ip());
    let source = asked.source.or(bound);
    let source = source.filter(|source| source.is_ipv4() == to.is_ipv4());
    let source = source.unwrap_or(family.any());
    let address = Address {
        source: Some(source),
        ..address(socket, family.raw(), to)
    };
    let changed = group.events.use_address(event, address, &seen(socket))?;
    let changed = changed.address;
    if changed.source != Some(source) {
        asked.source = changed.source;
    }
    let mut to = to;
    to.set_ip(changed.address.ip());
    to.set_port(changed.address.port());
    if net::ip::unmap(to.ip()).is_ipv4() && family == Family::V6 {
        // Linux has no way from one family to the other here. Its number for
        // that is none that programs know.
        return Err(Errno::EOPNOTSUPP);
    }
    Ok(to)
}
