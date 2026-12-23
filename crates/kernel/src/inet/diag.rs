//! What `NETLINK_SOCK_DIAG` tells of internet sockets.

use net::{
    ip,
    tcp::{Info, Timer},
};

use super::{
    icmp::RAW_PROTOCOL,
    ports::SHARDS,
    proc::{bound_tcp_sockets, tcp_sockets, SocketLine, TCP_SECTIONS},
    Common,
};
use crate::{
    namespace::Net,
    walk::{Walk, MOST},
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
    },
    Udp,
    /// Ping sockets are in no such list, as on Linux.
    Raw,
}

/// A walk through the sockets that speak a protocol.
#[derive(Clone, Copy)]
pub struct Sockets {
    of: Of,
    walk: Walk,
}

impl Sockets {
    /// From the first that speaks `protocol`, if there is a list of those.
    /// `bound` asks for TCP's sockets that only have a port as well.
    pub fn of(protocol: u8, bound: bool) -> Option<Sockets> {
        let of = match protocol {
            ip::TCP => Of::Tcp { bound },
            ip::UDP => Of::Udp,
            RAW_PROTOCOL => Of::Raw,
            _ => return None,
        };
        let walk = Walk::default();
        Some(Sockets { of, walk })
    }

    /// Goes on through those of `net` until `visit` is false for one, before
    /// which it stays. True at the end.
    pub fn on(&mut self, net: &Net, mut visit: impl FnMut(Shown) -> bool) -> bool {
        let (walk, inet) = (&mut self.walk, &net.inet);
        match self.of {
            Of::Tcp { bound } => {
                let count = TCP_SECTIONS + if bound { SHARDS } else { 0 };
                let list = |section: usize, from| {
                    let shard = section.checked_sub(TCP_SECTIONS);
                    let sockets = match shard {
                        Some(shard) => bound_tcp_sockets(net, shard, from),
                        None => tcp_sockets(net, section, from),
                    };
                    let with_kind = |socket| Some((shard.is_some(), socket?));
                    sockets.into_iter().map(with_kind).collect()
                };
                // One may have closed or connected since it was listed.
                walk.on(count, list, |(only_bound, socket)| {
                    let shown = socket.shown();
                    only_bound != (shown.line.state == CLOSED) || visit(shown)
                })
            }
            Of::Udp => {
                let list = |shard, from| inet.udp.sockets_from(shard, from, MOST);
                walk.on(SHARDS, list, |socket| visit(socket.shown()))
            }
            Of::Raw => {
                let list = |_, from| inet.raw.sockets_from(from, MOST);
                walk.on(1, list, |socket| socket.ping || visit(socket.shown()))
            }
        }
    }
}
