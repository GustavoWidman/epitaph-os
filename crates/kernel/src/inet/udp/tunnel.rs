//! UDP sockets that the kernel has for itself: what comes for one goes to a
//! [`Tunnel`] at once, on the CPU's interrupt stack, and nothing waits in
//! the socket.

use alloc::sync::Arc;
use core::net::{IpAddr, SocketAddr};

use abi::Errno;
use net::{
    gso,
    ip::{self, Route},
    wire::udp,
    Bytes, Payload,
};

use super::{
    super::{ports::Held, Path},
    Message, Owner, UdpSocket,
};
use crate::{
    inet::{path, Common, Family, Queue, Sender},
    namespace::Net,
};

/// Who takes the datagrams of a socket.
pub trait Tunnel: Send + Sync {
    /// Takes a datagram, or several of one sender whose length
    /// `arrival.segment` says.
    fn receive(&self, message: Message);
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
        let socket = Arc::new_cyclic(|me| UdpSocket {
            tunnel: Some(tunnel),
            ..UdpSocket::bare(me, family, Owner::default(), net.clone())
        });
        socket.state.lock().options.v6only = family == Family::V6;
        socket.bind(SocketAddr::new(family.any(), port))?;
        let local = socket.state.lock().local;
        let port = local.map_or(port, |local| local.port());
        Ok(Socket { socket, port })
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
    /// cut as late as it can be.
    pub fn send(&self, way: &Way, segment: usize, batches: impl IntoIterator<Item = Bytes>) {
        let mut out = Queue::new(&self.socket.net);
        for data in batches {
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
