//! Who may bind a port that a connection holds: that depends on what both ask
//! to share and on the addresses, but not on how the connection came to its port
//! or whether it is over.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::os::fd::OwnedFd;

use cases::identity::{expect, must};
use cases::net::*;
use cases::networks::*;

const IP_BIND_ADDRESS_NO_PORT: i32 = 24;

const HERE: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// What a socket asks to share: `SO_REUSEADDR` and `SO_REUSEPORT`.
const SHARES: [(bool, bool); 4] = [(false, false), (true, false), (false, true), (true, true)];

#[derive(Clone, Copy, Debug)]
enum Holder {
    /// A listener's, which is gone.
    Accepted,
    /// The system picked the port at `connect`.
    Client,
    /// At `bind`.
    Bound,
    /// At `connect` after a `bind` that left it out.
    Late,
    /// The program picked it.
    Asked,
    /// An accepted one that this end closed.
    AcceptedOver,
    ClientOver,
    AskedOver,
}

fn tcp(family: i32, (address, port): (bool, bool)) -> OwnedFd {
    let socket = must(socket(family, SOCK_STREAM), "socket");
    must(
        set_int(&socket, SOL_SOCKET, SO_REUSEADDR, address.into()),
        "reuse",
    );
    must(
        set_int(&socket, SOL_SOCKET, SO_REUSEPORT, port.into()),
        "reuse",
    );
    socket
}

/// A connection, with who else has to stay, and its port.
fn hold(holder: Holder, shares: (bool, bool)) -> (Vec<OwnedFd>, u16) {
    let is_server = matches!(holder, Holder::Accepted | Holder::AcceptedOver);
    let is_over = matches!(
        holder,
        Holder::AcceptedOver | Holder::ClientOver | Holder::AskedOver
    );
    let plain = (false, false);
    let listener = tcp(AF_INET, if is_server { shares } else { plain });
    must(bind(&listener, SocketAddr::new(HERE, 0)), "bind");
    must(listen(&listener, 4), "listen");
    let to = must(local_addr(&listener), "an address");
    let client = tcp(AF_INET, if is_server { plain } else { shares });
    match holder {
        Holder::Bound => must(bind(&client, SocketAddr::new(HERE, 0)), "bind"),
        Holder::Late => {
            must(set_int(&client, 0, IP_BIND_ADDRESS_NO_PORT, 1), "no port");
            must(bind(&client, SocketAddr::new(HERE, 0)), "bind");
        }
        Holder::Asked | Holder::AskedOver => {
            let free = must(TcpListener::bind((HERE, 0)), "a port");
            let port = must(free.local_addr(), "an address").port();
            drop(free);
            must(bind(&client, SocketAddr::new(HERE, port)), "bind");
        }
        _ => {}
    }
    must(connect(&client, to), "connect");
    let port = if is_server {
        to
    } else {
        must(local_addr(&client), "an address")
    }
    .port();
    let (server, _) = must(accept(&listener, 0), "accept");
    let mut all = if is_server {
        drop(listener);
        vec![server, client]
    } else {
        vec![client, server, listener]
    };
    if is_over {
        drop(all.remove(0));
        // The other end closes too, and the first one waits.
        drop(all.remove(0));
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    (all, port)
}

/// Whether a socket that `asks` may bind an address that `held` one has too.
fn may_share(held: (bool, bool), asks: (bool, bool)) -> bool {
    held.0 && asks.0 || held.1 && asks.1
}

fn main() {
    let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    let any6 = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
    let mapped = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
    let elsewhere = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    // Addresses, whether for IPv6 only, and whether the connection's is theirs.
    let addresses = [
        (HERE, false, true),
        (any, false, true),
        (any6, false, true),
        (any6, true, false),
        (mapped, false, true),
        (elsewhere, false, false),
    ];
    let holders = [
        Holder::Accepted,
        Holder::Client,
        Holder::Bound,
        Holder::Late,
        Holder::Asked,
        Holder::AcceptedOver,
        Holder::ClientOver,
        Holder::AskedOver,
    ];
    let mut had = HashSet::new();
    let mut try_all = |holder: Holder, held: (bool, bool)| {
        // A connection to another address may get the port of one that is over,
        // and whoever binds the port then meets both.
        let (_all, port) = loop {
            let (all, port) = hold(holder, held);
            if had.insert(port) {
                break (all, port);
            }
        };
        for (address, only, meets) in addresses {
            for asks in SHARES {
                let family = if address.is_ipv4() { AF_INET } else { AF_INET6 };
                let other = tcp(family, asks);
                if address.is_ipv6() {
                    let set = set_int(&other, IPPROTO_IPV6, IPV6_V6ONLY, only.into());
                    must(set, "v6only");
                }
                let bound = bind(&other, SocketAddr::new(address, port));
                expect(
                    bound.is_ok(),
                    !meets || may_share(held, asks),
                    &format!("{holder:?} {held:?}: {address} for one with {asks:?}, only {only}"),
                );
            }
        }
    };
    Machine::new().on(|| {
        for holder in holders {
            for held in SHARES {
                try_all(holder, held);
            }
        }
    });
}
