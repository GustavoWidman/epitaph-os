//! What `NETLINK_SOCK_DIAG` tells of internet sockets.

use alloc::{sync::Arc, vec::Vec};

use net::tcp::{Info, Timer};

use super::{icmp::RawSocket, proc::SocketLine, Common};
use crate::namespace::Net;

/// The state of a socket without a connection.
pub const CLOSED: u8 = 7;

/// A socket as it was when it was listed.
pub struct Shown {
    pub line: SocketLine,
    pub options: Common,
    /// `SHUT_RD` and `SHUT_WR`, a bit each.
    pub shutdown: u8,
    /// What is sent and received at most before it waits.
    pub buffers: (usize, usize),
    /// Datagrams nobody had room for.
    pub drops: u32,
    /// Which timer runs, how often it did, and the milliseconds left.
    pub timer: Option<(Timer, u32, u32)>,
    /// What TCP knows of a connection.
    pub info: Option<Info>,
}

/// The sockets of `net` that speak TCP: the listeners, then the connections.
pub fn tcp(net: &Net) -> Vec<Shown> {
    let sockets = super::proc::tcp_sockets(net);
    let shown = sockets.iter().map(|socket| socket.shown());
    shown.filter(|shown| shown.line.state != CLOSED).collect()
}

/// Those that only have a port.
pub fn bound_tcp(net: &Net) -> Vec<Shown> {
    let sockets = super::proc::bound_tcp_sockets(net);
    let shown = sockets.map(|socket| socket.shown());
    shown.filter(|shown| shown.line.state == CLOSED).collect()
}

pub fn udp(net: &Net) -> Vec<Shown> {
    let sockets = net.inet.udp.sockets();
    sockets.iter().map(|socket| socket.shown()).collect()
}

/// The raw sockets. Ping sockets are in no such list, as on Linux.
pub fn raw(net: &Net) -> Vec<Shown> {
    let raw = |socket: &&Arc<RawSocket>| !socket.ping;
    let sockets = net.inet.raw.sockets();
    sockets.iter().filter(raw).map(|s| s.shown()).collect()
}
