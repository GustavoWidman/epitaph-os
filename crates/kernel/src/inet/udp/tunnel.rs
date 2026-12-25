//! UDP sockets that the kernel has for itself: what comes for one goes to a
//! [`Tunnel`] at once, on the CPU's interrupt stack, and nothing waits in
//! the socket.

use alloc::sync::Arc;
use core::net::{IpAddr, SocketAddr};

use abi::Errno;
use net::{
    charge::Charge,
    gso,
    ip::{self, Datagram, Route},
    wire::udp,
    Bytes, Payload,
};

use super::{
    super::{ports::Held, Path},
    protocol_name, Message, Owner, UdpSocket,
};
use crate::{
    fs::nameless::socket_inode,
    inet::{path, Common, Family, Queue, Sender},
    namespace::Net,
};

/// Who takes the datagrams of a socket.
pub trait Tunnel: Send + Sync {
    /// Takes a datagram, or several of one sender whose length
    /// `arrival.segment` says.
    fn receive(&self, message: Message);

    /// Takes `message`, which `datagram` brought, whole although something is
    /// left to do for the packet inside. If not, it comes again as that is
    /// done.
    fn receive_whole(&self, _message: &Message, _datagram: &Datagram) -> bool {
        false
    }

    /// Whether datagrams of IPv6 may come without a checksum.
    fn takes_unsummed(&self) -> bool {
        false
    }
}

/// The datagrams that a socket takes: those to `local`, and only those from
/// `remote` and by the interface `device` if it has them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bound {
    pub local: SocketAddr,
    pub remote: Option<SocketAddr>,
    pub device: u32,
}

/// A socket bound to every address of `net`, which it does not keep going.
/// It is closed when this is dropped, if it was not before.
pub struct Socket {
    socket: Arc<UdpSocket>,
    port: u16,
}

/// How datagrams get to their destination.
pub struct Way {
    route: Route,
    path: Path,
    ports: (u16, u16),
    mark: u32,
}

impl Way {
    pub fn source(&self) -> IpAddr {
        self.route.src
    }

    /// The interface they leave by.
    pub fn interface(&self) -> u32 {
        self.path.oif
    }
}

impl Socket {
    /// Binds a socket to `port`, or to any that is free for zero:
    /// `EADDRINUSE` if there is none. One of IPv6 takes no IPv4 datagrams.
    pub fn open(
        net: &Net,
        family: Family,
        port: u16,
        tunnel: Arc<dyn Tunnel>,
    ) -> Result<Socket, Errno> {
        let every = Bound {
            local: SocketAddr::new(family.any(), port),
            remote: None,
            device: 0,
        };
        Socket::bind(net, family, every, tunnel)
    }

    /// The same for a part of what comes to the port: `EADDRNOTAVAIL` if the
    /// address is none of the machine's, and what a route gives if there is
    /// none to the peer.
    pub fn bind(
        net: &Net,
        family: Family,
        bound: Bound,
        tunnel: Arc<dyn Tunnel>,
    ) -> Result<Socket, Errno> {
        let socket = Arc::new_cyclic(|me| UdpSocket {
            tunnel: Some(tunnel),
            ..UdpSocket::bare(
                me,
                family,
                Owner::default(),
                (net.clone(), None),
                Arc::default(),
                socket_inode(protocol_name(family)),
            )
        });
        let own = bound.local.ip();
        if !own.is_unspecified() && !net.is_local(own) {
            return Err(Errno::EADDRNOTAVAIL);
        }
        {
            let mut state = socket.state.lock();
            state.options.v6only = family == Family::V6;
            state.options.device = bound.device;
        }
        socket.bind(bound.local)?;
        let local = socket.state.lock().local;
        let port = local.map_or(bound.local.port(), |local| local.port());
        let socket = Socket { socket, port };
        if bound.remote.is_some() {
            socket.socket.connect(bound.remote)?;
        }
        Ok(socket)
    }

    /// The address it takes datagrams for: of one with a peer, that of the
    /// way there.
    pub fn local(&self) -> IpAddr {
        let local = self.socket.state.lock().local;
        local.map_or(self.socket.family.any(), |local| local.ip())
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Gives up the port, though others may still be sending from here.
    pub fn close(&self) {
        let local = SocketAddr::new(self.socket.family.any(), self.port);
        (self.socket.net.inet.udp).remove(local, &*self.socket, Held::Own);
    }

    /// The way to `to`, from `source` if it is given, for packets with
    /// `mark` and the traffic class `class`.
    pub fn way(
        &self,
        to: SocketAddr,
        source: Option<IpAddr>,
        mark: u32,
        class: u8,
    ) -> Result<Way, Errno> {
        let options = Common {
            mark,
            tos: class,
            device: match to {
                SocketAddr::V6(to) => to.scope_id(),
                SocketAddr::V4(_) => 0,
            },
            ..Common::default()
        };
        let from = source.unwrap_or(self.socket.family.any());
        let flow = options.flow(ip::UDP, SocketAddr::new(from, self.port), to);
        let path = path(&self.socket.net, flow)?;
        let route = Route {
            src: source.map_or_else(|| path.source(), Ok)?,
            dst: to.ip(),
            ttl: options.ttl_to(to.ip(), &path),
            tos: class,
            dont_fragment: false,
            offload: true,
        };
        Ok(Way {
            route,
            path,
            ports: (self.port, to.port()),
            mark,
        })
    }

    /// Whether `address` is one of the machine's, to send from.
    pub fn is_local(&self, address: IpAddr) -> bool {
        self.socket.net.is_local(address)
    }

    /// Sends each of `batches`, which are datagrams of `segment` bytes in a
    /// row, the last maybe shorter: as many as fit in one packet, that is
    /// cut as late as it can be. The last one has `charge`, which is for all.
    pub fn send(
        &self,
        way: &Way,
        segment: usize,
        batches: impl IntoIterator<Item = Bytes>,
        mut charge: Option<Charge>,
    ) {
        let mut out = Queue::new(&self.socket.net);
        let mut batches = batches.into_iter().peekable();
        while let Some(data) = batches.next() {
            debug_assert!(data.len().div_ceil(segment) <= gso::MOST_DATAGRAMS);
            let mut header = [0; udp::HEADER];
            udp::Header {
                src_port: way.ports.0,
                dst_port: way.ports.1,
                length: udp::HEADER + data.len(),
                checksum: 0,
            }
            .emit(&mut header);
            let several = data.len() > segment;
            let data = Payload::from_bytes(data);
            let mut packet = ip::build(&way.route, ip::UDP, &header, 6, data);
            packet.gso = several.then_some(segment as u16);
            if batches.peek().is_none() {
                packet.charge = charge.take();
            }
            out.send_from(packet, self.sender(way));
        }
        out.flush();
    }

    fn sender(&self, way: &Way) -> Sender {
        let options = Common {
            mark: way.mark,
            ..Common::default()
        };
        Sender {
            device: way.path.device,
            mark: way.mark,
            local: way.path.local,
            socket: Some(options.seen(None)),
            ..Sender::default()
        }
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        self.close();
    }
}
