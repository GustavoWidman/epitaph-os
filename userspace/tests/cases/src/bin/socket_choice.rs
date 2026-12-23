//! Which of two sockets on one port gets a datagram or a connection that both
//! could take.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::{expect, must};
use cases::net::*;
use cases::networks::Machine;

const SO_BINDTODEVICE: i32 = 25;

const HERE: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const HERE6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);
const ANY: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
const ANY6: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);

#[derive(Clone, Copy, Debug, PartialEq)]
struct Place {
    address: IpAddr,
    /// Bound to the interface of the traffic.
    device: bool,
    /// Takes no IPv4 traffic.
    only: bool,
}

const fn at(address: IpAddr) -> Place {
    Place {
        address,
        device: false,
        only: false,
    }
}

const fn on_device(address: IpAddr) -> Place {
    Place {
        device: true,
        ..at(address)
    }
}

const PLACES: [Place; 9] = [
    at(HERE),
    on_device(HERE),
    at(ANY),
    on_device(ANY),
    at(HERE6),
    on_device(HERE6),
    at(ANY6),
    on_device(ANY6),
    Place {
        only: true,
        ..at(ANY6)
    },
];

impl Place {
    fn takes(&self, to: IpAddr) -> bool {
        match self.address {
            ANY => to.is_ipv4(),
            ANY6 => to.is_ipv6() || !self.only,
            address => address == to,
        }
    }
}

/// A kind of socket and the option by which two share a port.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Datagram(i32),
    Listener,
}

impl Kind {
    fn open(self, place: Place, port: u16) -> OwnedFd {
        let family = if place.address.is_ipv4() {
            AF_INET
        } else {
            AF_INET6
        };
        let (kind, share) = match self {
            Kind::Datagram(share) => (SOCK_DGRAM, share),
            Kind::Listener => (SOCK_STREAM, SO_REUSEPORT),
        };
        let socket = must(socket(family, kind | SOCK_NONBLOCK), "socket");
        must(set_int(&socket, SOL_SOCKET, share, 1), "share");
        if family == AF_INET6 {
            let only = set_int(&socket, IPPROTO_IPV6, IPV6_V6ONLY, place.only.into());
            must(only, "v6only");
        }
        if place.device {
            must(set_opt(&socket, SOL_SOCKET, SO_BINDTODEVICE, b"lo\0"), "lo");
        }
        must(bind(&socket, SocketAddr::new(place.address, port)), "bind");
        if self == Kind::Listener {
            must(listen(&socket, 4), "listen");
        }
        socket
    }

    /// Sends one to `to` and says which of `sockets` got it.
    fn send(self, to: SocketAddr, sockets: &[OwnedFd; 2]) -> usize {
        let _stream = match self {
            Kind::Listener => Some(must(TcpStream::connect(to), "connect")),
            Kind::Datagram(_) => {
                let sender = must(UdpSocket::bind((to.ip(), 0)), "a sender");
                must(sender.send_to(b"one", to), "send");
                None
            }
        };
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(5) {
            for (index, socket) in sockets.iter().enumerate() {
                let got = match self {
                    Kind::Listener => accept(socket, 0).map(drop),
                    Kind::Datagram(_) => recv(socket),
                };
                match got {
                    Ok(()) => return index,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(error) => fail(format!("{self:?} got {error}")),
                }
            }
        }
        fail(format!("{self:?}: nobody got what went to {to}"))
    }
}

fn recv(socket: &OwnedFd) -> io::Result<()> {
    let socket = UdpSocket::from(must(socket.try_clone(), "a copy"));
    socket.recv(&mut [0; 8]).map(drop)
}

/// The one of two sockets that are in this order for what goes to `to`, or
/// nothing if they take turns.
fn choice(kind: Kind, places: [Place; 2], to: IpAddr) -> Option<usize> {
    let [first, second] = places;
    if !first.takes(to) || !second.takes(to) {
        return Some(usize::from(!first.takes(to)));
    }
    // An address of its own counts more than all else.
    let own = |place: Place| place.address == to;
    if own(first) != own(second) {
        return Some(usize::from(own(second)));
    }
    if kind == Kind::Datagram(SO_REUSEADDR) {
        // Then the interface, then the family, then who came last.
        let rank = |place: Place| (place.device, place.address.is_ipv4());
        return Some(usize::from(rank(second) >= rank(first)));
    }
    if first == second {
        return None;
    }
    // Groups go by their place in a list alone: IPv4 ones come first, the last
    // of them at the head, and then the IPv6 ones in their order.
    Some(usize::from(second.address.is_ipv4()))
}

fn main() {
    let kinds = [
        Kind::Datagram(SO_REUSEADDR),
        Kind::Datagram(SO_REUSEPORT),
        Kind::Listener,
    ];
    let mut wrong = 0;
    Machine::new().on(|| {
        for kind in kinds {
            for first in PLACES {
                for second in PLACES {
                    for to in [HERE, HERE6] {
                        if !first.takes(to) && !second.takes(to) {
                            continue;
                        }
                        let one = kind.open(first, 0);
                        let port = must(local_addr(&one), "an address").port();
                        let sockets = [one, kind.open(second, port)];
                        let got = kind.send(SocketAddr::new(to, port), &sockets);
                        let wants = choice(kind, [first, second], to);
                        if wants.is_some_and(|wants| wants != got) {
                            wrong += 1;
                            println!("{kind:?} to {to}: {got} got it of {first:?}, {second:?}");
                        }
                    }
                }
            }
        }
    });
    expect(wrong, 0, "how many went to another");
}
