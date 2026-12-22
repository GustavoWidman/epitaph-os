//! The text of `/proc/net` and of `/proc/sys/net`, in Linux's formats.

use alloc::{string::String, sync::Arc, vec::Vec};
use core::{
    fmt::Write,
    net::{IpAddr, SocketAddr},
    str::FromStr,
};

use abi::Errno;
use cred::UserNs;

use super::{icmp::RawSocket, tcp::TcpSocket};
use crate::{namespace::Net, process};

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
fn address(out: &mut String, address: SocketAddr, v6: bool) {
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

fn table(lines: impl Iterator<Item = SocketLine>, names: &UserNs, v6: bool, udp: bool) -> String {
    let mut out = String::new();
    let header = if v6 {
        "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
    } else if udp {
        "   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops"
    } else {
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
    };
    let _ = writeln!(out, "{header:<LINE$}");
    for (index, line) in lines.filter(|line| line.v6 == v6).enumerate() {
        let start = out.len();
        let _ = write!(out, "{index:4}: ");
        address(&mut out, line.local, v6);
        out.push(' ');
        address(&mut out, line.remote, v6);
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
            out.push_str(" 20 4 0 10 -1");
        } else {
            out.push_str(" 0");
        }
        let width = out.len() - start;
        if width < LINE {
            out.extend(core::iter::repeat_n(' ', LINE - width));
        }
        out.push('\n');
    }
    out
}

/// The listeners of `net`, then the connections.
pub(super) fn tcp_sockets(net: &Net) -> Vec<Arc<TcpSocket>> {
    let listeners = net
        .inet
        .tcp
        .sockets()
        .into_iter()
        .filter(|socket| socket.listening());
    // A listener is in the port table alone; a connection, accepted ones
    // too, is in the connection table.
    listeners.chain(net.inet.connections.all()).collect()
}

pub(super) fn tcp_lines(net: &Net) -> impl Iterator<Item = SocketLine> {
    let sockets = tcp_sockets(net);
    sockets.into_iter().map(|socket| socket.proc_entry())
}

fn udp_lines(net: &Net) -> impl Iterator<Item = SocketLine> {
    let sockets = net.inet.udp.sockets();
    sockets.into_iter().map(|socket| socket.proc_entry())
}

/// `/proc/net/tcp`.
pub fn tcp4(net: &Net, names: &UserNs) -> String {
    table(tcp_lines(net), names, false, false)
}

/// `/proc/net/tcp6`.
pub fn tcp6(net: &Net, names: &UserNs) -> String {
    table(tcp_lines(net), names, true, false)
}

/// `/proc/net/udp`.
pub fn udp4(net: &Net, names: &UserNs) -> String {
    table(udp_lines(net), names, false, true)
}

/// `/proc/net/udp6`.
pub fn udp6(net: &Net, names: &UserNs) -> String {
    table(udp_lines(net), names, true, true)
}

fn raw_lines(net: &Net, ping: bool) -> impl Iterator<Item = SocketLine> {
    let sockets = net.inet.raw.sockets();
    let wanted = move |socket: &Arc<RawSocket>| socket.ping == ping;
    let sockets = sockets.into_iter().filter(wanted);
    sockets.map(|socket| socket.proc_entry())
}

/// `/proc/net/raw`
pub fn raw4(net: &Net, names: &UserNs) -> String {
    table(raw_lines(net, false), names, false, true)
}

/// `/proc/net/raw6`
pub fn raw6(net: &Net, names: &UserNs) -> String {
    table(raw_lines(net, false), names, true, true)
}

/// `/proc/net/icmp`: the ping sockets.
pub fn icmp4(net: &Net, names: &UserNs) -> String {
    table(raw_lines(net, true), names, false, true)
}

/// `/proc/net/icmp6`
pub fn icmp6(net: &Net, names: &UserNs) -> String {
    table(raw_lines(net, true), names, true, true)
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
