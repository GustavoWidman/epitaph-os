//! What `NETLINK_SOCK_DIAG` tells of internet sockets.

use core::net::SocketAddr;

use net::{
    ip,
    tcp::{Info, Timer},
};

use super::{
    icmp::RAW_PROTOCOL,
    ports::{LISTS, SHARDS},
    proc::{bound_tcp_sockets, tcp_sockets, SocketLine, TCP_SECTIONS},
    scoped,
    tcp::{Line, Row},
    Common,
};
use crate::{
    namespace::Net,
    walk::{ByKey, Walk, MOST},
};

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

#[derive(Clone, Copy)]
enum Of {
    /// The listeners, then the connections. With `bound`, then those that
    /// only have a port.
    Tcp {
        bound: bool,
        walk: ByKey<u64>,
    },
    Udp(Walk),
    /// Ping sockets are in no such list, as on Linux.
    Raw(Walk),
}

/// A walk through the sockets that speak a protocol.
#[derive(Clone, Copy)]
pub struct Sockets(Of);

impl Sockets {
    /// From the first that speaks `protocol`, if there is a list of those.
    /// `bound` asks for TCP's sockets that only have a port as well.
    pub fn of(protocol: u8, bound: bool) -> Option<Sockets> {
        Some(Sockets(match protocol {
            ip::TCP => Of::Tcp {
                bound,
                walk: ByKey::default(),
            },
            ip::UDP => Of::Udp(Walk::default()),
            RAW_PROTOCOL => Of::Raw(Walk::default()),
            _ => return None,
        }))
    }

    /// Goes on through those of `net` until `visit` is false for one, before
    /// which it stays. True at the end.
    pub fn on(&mut self, net: &Net, mut visit: impl FnMut(Shown) -> bool) -> bool {
        let inet = &net.inet;
        match &mut self.0 {
            Of::Tcp { bound, walk } => {
                let count = TCP_SECTIONS + if *bound { SHARDS } else { 0 };
                let list = |section: usize, from| {
                    Ok(match section.checked_sub(TCP_SECTIONS) {
                        Some(shard) => bound_tcp_sockets(net, shard, from),
                        None => tcp_sockets(net, section, from),
                    })
                };
                let visit = |section, _, row: Option<Row>| {
                    let Some(shown) = row.map(shown) else {
                        return true;
                    };
                    // One may have closed or connected since it was listed.
                    let only_bound = section >= TCP_SECTIONS;
                    only_bound != (shown.line.state == CLOSED) || visit(shown)
                };
                walk.on((0..count).enumerate(), list, visit) == Ok(true)
            }
            Of::Udp(walk) => {
                let list = |shard, from| inet.udp.sockets_from(shard, from, MOST);
                walk.on(LISTS, list, |socket| visit(socket.shown()))
            }
            Of::Raw(walk) => {
                let list = |_, from| inet.raw.sockets_from(from, MOST);
                walk.on(1, list, |socket| socket.ping || visit(socket.shown()))
            }
        }
    }
}

/// The connection of `net` with these ends, on interface `index` if its peer is
/// one of a link.
pub fn connection(net: &Net, local: SocketAddr, remote: SocketAddr, index: u32) -> Option<Shown> {
    let key = (local, scoped(remote, index));
    net.inet.connections.row(key).map(shown)
}

fn shown(row: Row) -> Shown {
    match row {
        Row::Open(socket) => socket.shown(),
        Row::Closed(closed) => shown_closed(closed),
    }
}

/// A connection without a socket, of which there is little to tell.
fn shown_closed(closed: Line) -> Shown {
    Shown {
        options: Common {
            device: closed.device,
            mark: closed.mark,
            ..Common::default()
        },
        shutdown: 3,
        buffers: (0, 0),
        drops: 0,
        timer: Some((Timer::TimeWait, 0, closed.left.as_millis() as u32)),
        info: None,
        line: closed.line,
    }
}
