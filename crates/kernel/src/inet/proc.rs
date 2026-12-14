//! The text of `/proc/net` and of `/proc/sys/net`, in Linux's formats.

use alloc::{string::String, vec::Vec};
use core::{
    fmt::Write,
    net::{IpAddr, SocketAddr},
};

use abi::Errno;

use super::{ports, tcp, udp};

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
            .chunks_exact(4)
            .map(|word| u32::from_ne_bytes(word.try_into().expect("4 bytes")))
            .collect(),
    };
    for word in words {
        let _ = write!(out, "{word:08X}");
    }
    let _ = write!(out, ":{:04X}", address.port());
}

fn table(lines: impl Iterator<Item = SocketLine>, v6: bool, udp: bool) -> String {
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
            line.state, line.send_queue, line.receive_queue, line.uid, 0, line.inode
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

fn tcp_lines() -> impl Iterator<Item = SocketLine> {
    let listeners = tcp::PORTS
        .sockets()
        .into_iter()
        .filter(|socket| socket.listening());
    // A listener is in the port table alone; a connection, accepted ones
    // too, is in the connection table.
    let sockets: Vec<_> = listeners.chain(tcp::connections()).collect();
    sockets.into_iter().map(|socket| socket.proc_entry())
}

fn udp_lines() -> impl Iterator<Item = SocketLine> {
    udp::PORTS
        .sockets()
        .into_iter()
        .map(|socket| socket.proc_entry())
}

/// `/proc/net/tcp`.
pub fn tcp4() -> String {
    table(tcp_lines(), false, false)
}

/// `/proc/net/tcp6`.
pub fn tcp6() -> String {
    table(tcp_lines(), true, false)
}

/// `/proc/net/udp`.
pub fn udp4() -> String {
    table(udp_lines(), false, true)
}

/// `/proc/net/udp6`.
pub fn udp6() -> String {
    table(udp_lines(), true, true)
}

/// `/proc/net/dev`: `lo`, whose every packet is both sent and received.
pub fn dev() -> String {
    let (packets, bytes, dropped) = super::loopback_counters();
    let mut out = String::from(
        "Inter-|   Receive                                                |  Transmit\n \
         face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n",
    );
    let _ = writeln!(
        out,
        "{:>6}:{bytes:8} {packets:7} {:4} {dropped:4} {:4} {:5} {:10} {:9} {bytes:8} {packets:7} {:4} {:4} {:4} {:5} {:7} {:10}",
        "lo", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    );
    out
}

/// `/proc/sys/net/ipv4/ip_local_port_range`.
pub fn port_range() -> String {
    let (low, high) = ports::range();
    alloc::format!("{low}\t{high}\n")
}

/// Writing `/proc/sys/net/ipv4/ip_local_port_range`: two ports, the
/// lower first.
pub fn set_port_range(text: &[u8]) -> Result<(), Errno> {
    let text = core::str::from_utf8(text).map_err(|_| Errno::EINVAL)?;
    let mut fields = text.split_whitespace().map(str::parse::<u16>);
    match (fields.next(), fields.next(), fields.next()) {
        (Some(Ok(low)), Some(Ok(high)), None) => ports::set_range(low, high),
        _ => Err(Errno::EINVAL),
    }
}
