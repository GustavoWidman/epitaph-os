//! The text of `/proc/net` and of `/proc/sys/net`, in Linux's formats.

use alloc::{string::String, sync::Arc, vec::Vec};
use core::{
    fmt::Write,
    net::{IpAddr, SocketAddr},
    ops::Bound,
    str::FromStr,
};

use abi::Errno;
use cred::UserNs;

use super::{
    ports::{LISTS, SHARDS},
    tcp::{Row, TcpSocket, PARTS},
};
use crate::{
    namespace::Net,
    process,
    procfs::{Lines, Piece},
    walk::MOST,
};

/// What one line of `/proc/net/tcp` or `/proc/net/udp` shows.
pub struct SocketLine {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    /// Linux's number of the TCP state.
    pub state: u8,
    pub send_queue: u32,
    pub receive_queue: u32,
    pub uid: u32,
    pub inode: u64,
    /// The socket is an IPv6 one, listed in the `6` files.
    pub v6: bool,
}

/// Linux pads every line but the last field to this width.
const LINE: usize = 149;

/// An address as `/proc/net` prints it: each 32-bit word in the
/// machine's byte order, IPv4 addresses mapped in the `6` files.
fn address(out: &mut Lines, address: SocketAddr, v6: bool) {
    let words: Vec<u32> = match (address.ip(), v6) {
        (IpAddr::V4(v4), false) => alloc::vec![u32::from_ne_bytes(v4.octets())],
        (ip, _) => net::ip::map(ip)
            .octets()
            .as_chunks()
            .0
            .iter()
            .map(|word| u32::from_ne_bytes(*word))
            .collect(),
    };
    for word in words {
        let _ = write!(out, "{word:08X}");
    }
    let _ = write!(out, ":{:04X}", address.port());
}

/// Writes the line above a table of sockets.
fn write_header(piece: &mut Piece, v6: bool, udp: bool) {
    let header = if v6 {
        "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
    } else if udp {
        "   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops"
    } else {
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
    };
    if piece.is_first() {
        let _ = writeln!(piece.lines, "{header:<LINE$}");
    }
}

/// Writes what `line` says, if it is one of the table's.
fn write_line(piece: &mut Piece, line: SocketLine, names: &UserNs, v6: bool, udp: bool) {
    if line.v6 == v6 {
        let index = piece.count() - 1;
        let out = &mut piece.lines;
        let start = out.len();
        let _ = write!(out, "{index:4}: ");
        address(out, line.local, v6);
        out.push(" ");
        address(out, line.remote, v6);
        let _ = write!(
            out,
            " {:02X} {:08X}:{:08X} 00:00000000 00000000 {:5} {:8} {} 1 0000000000000000",
            line.state,
            line.send_queue,
            line.receive_queue,
            names.shown_uid(line.uid),
            0,
            line.inode
        );
        if !udp {
            out.push(" 20 4 0 10 -1");
        } else {
            out.push(" 0");
        }
        let left = LINE.saturating_sub(out.len() - start);
        out.push_bytes(&[b' '; LINE][..left]);
        out.push("\n");
    }
}

/// The sections of [`tcp_sockets`].
pub(super) const TCP_SECTIONS: usize = SHARDS + PARTS;

/// Sockets with their keys in a section, for a [`ByKey`](crate::walk::ByKey):
/// a hash of a connection's ends, or a place in the port table. Nothing is in
/// the places of those that are not wanted.
type Keyed = Vec<(u64, Option<Row>)>;

/// The listeners of `net`, then the connections: those of one section from
/// `from` on.
pub(super) fn tcp_sockets(net: &Net, section: usize, from: Bound<u64>) -> Keyed {
    // A listener is in the port table alone; a connection, accepted ones
    // too, is in the connection table.
    if let Some(part) = section.checked_sub(SHARDS) {
        let rows = net.inet.connections.some(part, from, MOST);
        return rows
            .into_iter()
            .map(|(hash, row)| (hash, Some(row)))
            .collect();
    }
    in_ports(net, section, from, |socket| socket.listening())
}

/// The sockets of `net` in a section of the port table that neither listen nor
/// have a connection, as [`tcp_sockets`] gives the others. `/proc/net/tcp` has
/// none of them, as on Linux.
pub(super) fn bound_tcp_sockets(net: &Net, shard: usize, from: Bound<u64>) -> Keyed {
    in_ports(net, shard, from, |socket| socket.is_closed())
}

/// The sockets in a section of the port table that are `wanted`.
fn in_ports(
    net: &Net,
    shard: usize,
    from: Bound<u64>,
    wanted: impl Fn(&TcpSocket) -> bool,
) -> Keyed {
    let from = match from {
        Bound::Unbounded => 0,
        Bound::Included(place) => place,
        Bound::Excluded(place) => place + 1,
    };
    let sockets = net.inet.tcp.sockets_from(shard, from as usize, MOST);
    let row = |socket: Arc<TcpSocket>| wanted(&socket).then_some(Row::Open(socket));
    let rows = sockets.into_iter().map(|socket| socket.and_then(row));
    (from..).zip(rows).collect()
}

fn tcp(net: &Net, names: &UserNs, piece: &mut Piece, v6: bool) {
    write_header(piece, v6, false);
    let list = |section, from| Ok(tcp_sockets(net, section, from));
    let sections = (0..TCP_SECTIONS).enumerate();
    piece.by_key(sections, list, |piece, _, _, row| {
        if let Some(row) = row {
            write_line(piece, row.line(), names, v6, false);
        }
    });
}

fn udp(net: &Net, names: &UserNs, piece: &mut Piece, v6: bool) {
    write_header(piece, v6, true);
    let list = |shard, from| net.inet.udp.sockets_from(shard, from, MOST);
    piece.sections(LISTS, list, |piece, socket| {
        write_line(piece, socket.proc_entry(), names, v6, true);
    });
}

/// `/proc/net/tcp`.
pub fn tcp4(net: &Net, names: &UserNs, piece: &mut Piece) {
    tcp(net, names, piece, false)
}

/// `/proc/net/tcp6`.
pub fn tcp6(net: &Net, names: &UserNs, piece: &mut Piece) {
    tcp(net, names, piece, true)
}

/// `/proc/net/udp`.
pub fn udp4(net: &Net, names: &UserNs, piece: &mut Piece) {
    udp(net, names, piece, false)
}

/// `/proc/net/udp6`.
pub fn udp6(net: &Net, names: &UserNs, piece: &mut Piece) {
    udp(net, names, piece, true)
}

fn raw(net: &Net, names: &UserNs, piece: &mut Piece, v6: bool) {
    write_header(piece, v6, true);
    let list = |_, from| net.inet.raw.sockets_from(from, MOST);
    piece.sections(1, list, |piece, socket| {
        write_line(piece, socket.proc_entry(), names, v6, true);
    });
}

fn ping(net: &Net, names: &UserNs, piece: &mut Piece, v6: bool) {
    write_header(piece, v6, true);
    let list = |shard, from| net.inet.ping.sockets_from(shard, from, MOST);
    piece.sections(SHARDS, list, |piece, socket| {
        write_line(piece, socket.proc_entry(), names, v6, true);
    });
}

/// `/proc/net/raw`
pub fn raw4(net: &Net, names: &UserNs, piece: &mut Piece) {
    raw(net, names, piece, false)
}

/// `/proc/net/raw6`
pub fn raw6(net: &Net, names: &UserNs, piece: &mut Piece) {
    raw(net, names, piece, true)
}

/// `/proc/net/icmp`: the ping sockets with an ident.
pub fn icmp4(net: &Net, names: &UserNs, piece: &mut Piece) {
    ping(net, names, piece, false)
}

/// `/proc/net/icmp6`
pub fn icmp6(net: &Net, names: &UserNs, piece: &mut Piece) {
    ping(net, names, piece, true)
}

/// `/proc/sys/net/ipv4/ip_local_port_range`.
pub fn port_range(net: &Net) -> String {
    let (low, high) = net.inet.range.get();
    alloc::format!("{low}\t{high}\n")
}

pub fn step_width(net: &Net) -> String {
    alloc::format!("{}\n", net.inet.range.width())
}

pub fn set_step_width(net: &Net, text: &[u8]) -> Result<(), Errno> {
    let [width] = numbers(text)?;
    net.inet.range.set_width(width);
    Ok(())
}

/// Writing `/proc/sys/net/ipv4/ip_local_port_range`: two ports, the
/// lower first, and neither one that takes a privilege.
pub fn set_port_range(net: &Net, text: &[u8]) -> Result<(), Errno> {
    let [low, high] = numbers(text)?;
    match low < net.inet.unprivileged.start() {
        true => Err(Errno::EINVAL),
        false => net.inet.range.set(low, high),
    }
}

/// The `N` numbers that `text` consists of.
fn numbers<T: FromStr + Copy + Default, const N: usize>(text: &[u8]) -> Result<[T; N], Errno> {
    let text = core::str::from_utf8(text).map_err(|_| Errno::EINVAL)?;
    let mut fields = text.split_whitespace();
    let mut numbers = [T::default(); N];
    for number in &mut numbers {
        let field = fields.next().and_then(|field| field.parse().ok());
        *number = field.ok_or(Errno::EINVAL)?;
    }
    match fields.next() {
        None => Ok(numbers),
        Some(_) => Err(Errno::EINVAL),
    }
}

/// `/proc/sys/net/ipv4/ip_unprivileged_port_start`.
pub fn port_start(net: &Net) -> String {
    alloc::format!("{}\n", net.inet.unprivileged.start())
}

pub fn set_port_start(net: &Net, text: &[u8]) -> Result<(), Errno> {
    let [start] = numbers(text)?;
    if start > net.inet.range.get().0 {
        return Err(Errno::EINVAL);
    }
    net.inet.unprivileged.set_start(start);
    Ok(())
}

/// `/proc/sys/net/ipv4/ping_group_range`, in the caller's groups.
pub fn ping_range(net: &Net) -> String {
    let names = process::user_ns();
    let (first, last) = net.inet.settings.ping_range();
    alloc::format!("{}\t{}\n", names.shown_gid(first), names.shown_gid(last))
}

/// Writing it: the first group and the last, or a last one below the first
/// for nobody.
pub fn set_ping_range(net: &Net, text: &[u8]) -> Result<(), Errno> {
    let [first, last] = numbers(text)?;
    let names = process::user_ns();
    let group = |gid| names.global_gid(gid).ok_or(Errno::EINVAL);
    let groups = (group(first)?, group(last)?);
    match last < first || groups.1 < groups.0 {
        true => net.inet.settings.set_ping_range(1, 0),
        false => net.inet.settings.set_ping_range(groups.0, groups.1),
    }
    Ok(())
}
