//! Connections that a router tracks and whose addresses it translates:
//! clients behind one address, ports that lead inside, errors and fragments
//! of a connection, and what is left of one that timed out. Also what
//! kube-proxy sets for them at its start, which any error ends.

use std::fs;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::fs::MetadataExt;
use std::time::Duration;

use cases::identity::expect;
use cases::namespaces::{must, unshare, with_sys, CLONE_NEWNET};
use cases::net::{get_opt, socket, AF_INET, IPPROTO_IP, SOCK_STREAM};
use cases::networks::Machine;
use cases::nftables::*;
use cases::raw::{EINVAL, ENOENT, EOPNOTSUPP};

const SO_ORIGINAL_DST: i32 = 80;
const PORT: u16 = 7000;
const TCP: u8 = 6;
/// `NF_CT_STATE_BIT` of invalid, established and related, and new.
const INVALID: u32 = 1;
const KNOWN: u32 = 2 | 4;
const NEW: u32 = 8;
const SOON: Duration = Duration::from_millis(50);

/// Two clients and a server with a router between them. The server has no way
/// back to the clients, so that it answers only what the router translates.
struct Network {
    clients: [Machine; 2],
    router: Machine,
    server: Machine,
}

impl Network {
    fn new() -> Network {
        let clients = [Machine::new(), Machine::new()];
        let (router, server) = (Machine::new(), Machine::new());
        for (at, client) in clients.iter().enumerate() {
            let near = format!("near{at}");
            client.join("up", &router, &near);
            client.address("up", &format!("10.1.{at}.2/24"));
            client.address("up", &format!("fd01:{at}::2/64"));
            router.address(&near, &format!("10.1.{at}.1/24"));
            router.address(&near, &format!("fd01:{at}::1/64"));
            client.route("default", &format!("10.1.{at}.1"));
            client.route("default6", &format!("fd01:{at}::1"));
        }
        router.join("far", &server, "up");
        router.address("far", "10.2.0.1/24");
        router.address("far", "fd02::1/64");
        server.address("up", "10.2.0.2/24");
        server.address("up", "fd02::2/64");
        router.set("ipv4/ip_forward", 1);
        router.set("ipv6/conf/all/forwarding", 1);
        router.set("ipv4/icmp_ratelimit", 0);
        Batch::new()
            .table()
            .counter("invalid")
            .base("in", ("filter", FORWARD, 0), DROP)
            .rule("in", &[in_state(INVALID), count("invalid")])
            .rule("in", &[in_state(KNOWN), verdict(ACCEPT, "")])
            .rule("in", &[in_state(NEW), out_by("far"), verdict(ACCEPT, "")])
            .base("pre", ("nat", PREROUTING, DESTINATION), ACCEPT)
            .rule("pre", &[to_port(TCP, 8080), redirect(PORT)])
            .rule("pre", &[to_port(TCP, 8081), lead_to([10, 2, 0, 2], PORT)])
            .base("post", ("nat", POSTROUTING, SOURCE), ACCEPT)
            .rule("post", &[out_by("far"), masquerade()])
            .load(&router);
        Network {
            clients,
            router,
            server,
        }
    }
}

fn datagrams(machine: &Machine, address: &str, port: u16) -> UdpSocket {
    let address: std::net::IpAddr = address.parse().unwrap();
    let socket = must(machine.on(|| UdpSocket::bind((address, port))), "a socket");
    must(
        socket.set_read_timeout(Some(Duration::from_secs(3))),
        "a timeout",
    );
    socket
}

fn heard(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut bytes = [0; 9000];
    let (length, from) = must(socket.recv_from(&mut bytes), "a datagram");
    (bytes[..length].to_vec(), from)
}

/// Clients with the same port are told apart, and each hears its own answer.
fn collisions(router: &Machine) -> u64 {
    router.on(|| {
        let text = std::fs::read_to_string("/proc/net/stat/nf_conntrack").unwrap();
        let mut lines = text.lines();
        let found = lines
            .next()
            .unwrap()
            .split_whitespace()
            .position(|s| s == "found")
            .unwrap();
        lines
            .map(|line| {
                u64::from_str_radix(line.split_whitespace().nth(found).unwrap(), 16).unwrap()
            })
            .sum()
    })
}

fn clients(net: &Network, server: &str, addresses: [&str; 2], router: &str) {
    let far = datagrams(&net.server, server, PORT);
    let to = must(far.local_addr(), "an address");
    let [one, two] = [0, 1].map(|at| datagrams(&net.clients[at], addresses[at], 5000));
    let mut seen = Vec::new();
    let before = collisions(&net.router);
    for (socket, text) in [(&one, &b"one"[..]), (&two, b"two")] {
        must(socket.send_to(text, to), "a datagram");
        let (bytes, from) = heard(&far);
        expect(&bytes[..], text, "what came");
        expect(from.ip().to_string(), router.into(), "who it comes from");
        seen.push(from);
    }
    assert!(
        collisions(&net.router) > before,
        "NAT found a port already taken"
    );
    expect(seen[0].port(), 5000, "a port that was free");
    expect(seen[0] == seen[1], false, "two clients that look the same");
    for (at, socket) in [&one, &two].into_iter().enumerate().rev() {
        must(far.send_to(&[at as u8], seen[at]), "an answer");
        expect(heard(socket), (vec![at as u8], to), "the answer");
    }
}

/// What is too long for a wire goes in pieces, which are one datagram for the
/// router and pieces again after it.
fn pieces(net: &Network, client: &str, server: &str) {
    let far = datagrams(&net.server, server, PORT);
    let near = datagrams(&net.clients[0], client, 0);
    let sent: Vec<u8> = (0..5000).map(|at| (at / 3) as u8).collect();
    let to = must(far.local_addr(), "an address");
    must(near.send_to(&sent, to), "a long datagram");
    let (bytes, from) = heard(&far);
    expect(bytes == sent, true, "a long datagram whole");
    must(far.send_to(&sent, from), "a long answer");
    expect(heard(&near).0 == sent, true, "a long answer whole");
    expect(
        packets(&net.router, "invalid"),
        0,
        "pieces without a connection",
    );
}

/// A router cuts a datagram of IPv6 as its sender did, and tells it when the
/// next wire takes less.
fn pieces_as_sent(net: &Network) {
    let far = datagrams(&net.server, "fd02::2", PORT);
    let near = datagrams(&net.clients[0], "fd01:0::2", 0);
    let to = must(far.local_addr(), "an address");
    let mut last = net.server.fragments();
    // How many pieces a wire of each size needs.
    for (near_mtu, far_mtu, count) in [(1280, 1500, 5), (1500, 1300, 5), (1500, 1500, 4)] {
        for (machine, name, mtu) in [
            (&net.clients[0], "up", near_mtu),
            (&net.router, "near0", near_mtu),
            (&net.router, "far", far_mtu),
            (&net.server, "up", far_mtu),
        ] {
            machine.mtu(name, mtu);
        }
        // Forgets what a router said of the way.
        expect(net.clients[0].forget("default6"), 0, "no route");
        net.clients[0].route("default6", "fd01:0::1");
        if near_mtu > far_mtu {
            must(
                near.send_to(&[1; 5000], to),
                "one too long for the next wire",
            );
            must(far.set_read_timeout(Some(SOON)), "a timeout");
            let lost = far.recv(&mut [0; 9000]).map_err(|error| error.kind());
            expect(lost, Err(ErrorKind::WouldBlock), "what the wire took");
            let whole = Some(Duration::from_secs(3));
            must(far.set_read_timeout(whole), "a timeout");
        }
        must(near.send_to(&[2; 5000], to), "a long datagram");
        expect(heard(&far).0, vec![2; 5000], "a long datagram whole");
        let seen = net.server.fragments();
        expect(seen - last, count, "how many pieces it was in");
        last = seen;
    }
}

/// Streams through both translations, into a wire that takes less at once.
fn streams(net: &Network) {
    net.clients[0].streams(&net.server, "10.2.0.2", 4 << 20);
    net.clients[1].streams(&net.server, "fd02::2", 4 << 20);
    net.router.mtu("far", 1300);
    net.server.mtu("up", 1300);
    net.clients[0].streams(&net.server, "10.2.0.2", 1 << 20);
    net.clients[1].streams(&net.server, "fd02::2", 1 << 20);
    expect(
        packets(&net.router, "invalid"),
        0,
        "what belongs to no connection",
    );
}

/// An error about a packet comes to whoever sent it, which knows nothing of
/// the address the packet had.
fn errors(net: &Network) {
    for (from, to) in [("10.1.0.2", "10.2.0.2"), ("fd01:0::2", "fd02::2")] {
        let near = datagrams(&net.clients[0], from, 0);
        let to: std::net::IpAddr = to.parse().unwrap();
        must(near.connect((to, 1)), "a connected socket");
        must(near.send(b"a"), "a datagram to a closed port");
        let error = near.recv(&mut [0; 8]).map_err(|error| error.kind());
        expect(error, Err(ErrorKind::ConnectionRefused), "a closed port");
    }
}

/// Ports of the router that lead to itself and to the server.
fn ports(net: &Network) {
    let listens = |machine: &Machine| {
        let listener = machine.on(|| TcpListener::bind((Ipv4Addr::UNSPECIFIED, PORT)));
        must(listener, "a listener")
    };
    let (here, beyond) = (listens(&net.router), listens(&net.server));
    let connect = |to: &str| {
        let stream = net.clients[0].on(|| TcpStream::connect(to));
        let stream = must(stream, "a connection");
        expect(
            must(stream.peer_addr(), "a peer").to_string(),
            to.into(),
            "the peer",
        );
        stream
    };
    let original = |stream: &TcpStream| {
        let address: std::io::Result<[u8; 16]> = get_opt(stream, IPPROTO_IP, SO_ORIGINAL_DST);
        let address = address.map_err(|error| error.raw_os_error().unwrap_or(0));
        address.map(|bytes| {
            let port = u16::from_be_bytes([bytes[2], bytes[3]]);
            (Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]), port)
        })
    };
    let _redirected = connect("10.2.0.9:8080");
    let (stream, _) = must(here.accept(), "a redirected connection");
    let wanted = (Ipv4Addr::new(10, 2, 0, 9), 8080);
    expect(original(&stream), Ok(wanted), "where it went to");
    let alone = must(net.router.on(|| socket(AF_INET, SOCK_STREAM)), "a socket");
    let nowhere: std::io::Result<[u8; 16]> = get_opt(&alone, IPPROTO_IP, SO_ORIGINAL_DST);
    let error = nowhere.err().and_then(|error| error.raw_os_error());
    expect(error, Some(ENOENT), "where no connection went to");

    let _led = connect("10.1.0.1:8081");
    let (_stream, from) = must(beyond.accept(), "a connection from outside");
    expect(
        from.ip().to_string(),
        "10.2.0.1".into(),
        "who it comes from",
    );
}

/// A connection nobody uses any longer is forgotten, and what comes for it is
/// new, which nothing lets in.
fn ends(net: &Network) {
    net.router.set("netfilter/nf_conntrack_udp_timeout", 1);
    let far = datagrams(&net.server, "10.2.0.2", PORT);
    let near = datagrams(&net.clients[0], "10.1.0.2", 0);
    must(near.send_to(b"a", "10.2.0.2:7000"), "a datagram");
    let (_, from) = heard(&far);
    must(far.send_to(b"b", from), "an answer");
    heard(&near);
    std::thread::sleep(Duration::from_millis(1100));
    must(far.send_to(b"c", from), "a late answer");
    must(near.set_read_timeout(Some(SOON)), "a timeout");
    let late = near.recv(&mut [0; 8]).map_err(|error| error.kind());
    expect(late, Err(ErrorKind::WouldBlock), "a late answer");
}

/// How many connections there may be, and how many lists they are in.
fn sizes() {
    let hashsize = "/sys/module/nf_conntrack/parameters/hashsize";
    let setting = |name: &str| format!("/proc/sys/net/netfilter/nf_conntrack_{name}");
    let number = |path: &str| -> u32 {
        let text = must(fs::read_to_string(path), path);
        must(text.trim().parse(), path)
    };
    let write = |path: &str, text: &str| {
        let written = fs::write(path, text);
        written.map_err(|error| error.raw_os_error().unwrap())
    };
    let mode = must(fs::metadata(hashsize), hashsize).mode() & 0o777;
    expect(mode, 0o600, "the mode of hashsize");
    let (lists, most) = (number(hashsize), number(&setting("max")));
    expect(number(&setting("buckets")), lists, "nf_conntrack_buckets");
    expect(lists >= most / 4, true, "enough lists");
    let raised = most.max(131_072);
    expect(write(&setting("max"), &raised.to_string()), Ok(()), "a max");
    expect(number(&setting("max")), raised, "the max");
    for path in [hashsize, &setting("buckets")] {
        let quarter = (raised / 4).to_string();
        expect(write(path, &quarter), Ok(()), "a number of lists");
        expect(number(path) >= raised / 4, true, "the lists");
        for bad in ["0", "many"] {
            expect(write(path, bad), Err(EINVAL), bad);
        }
        expect(
            write(path, &lists.to_string()),
            Ok(()),
            "the lists as before",
        );
    }
    let times = [
        ("tcp_timeout_established", 86400),
        ("tcp_timeout_close_wait", 3600),
        ("tcp_be_liberal", 1),
        ("udp_timeout", 30),
        ("udp_timeout_stream", 120),
    ];
    for (name, value) in times {
        let old = number(&setting(name));
        expect(write(&setting(name), &value.to_string()), Ok(()), name);
        expect(number(&setting(name)), value, name);
        expect(write(&setting(name), &old.to_string()), Ok(()), name);
    }
    expect(
        write(&setting("max"), &most.to_string()),
        Ok(()),
        "the old max",
    );
    must(unshare(CLONE_NEWNET), "a namespace");
    let refused = write(hashsize, &lists.to_string());
    expect(refused, Err(EOPNOTSUPP), "hashsize from another namespace");
}

fn main() {
    let net = Network::new();
    with_sys(sizes);
    let parts: [(&str, &dyn Fn()); 9] = [
        ("clients", &|| {
            clients(&net, "10.2.0.2", ["10.1.0.2", "10.1.1.2"], "10.2.0.1")
        }),
        ("clients of IPv6", &|| {
            clients(&net, "fd02::2", ["fd01:0::2", "fd01:1::2"], "fd02::1")
        }),
        ("pieces", &|| pieces(&net, "10.1.0.2", "10.2.0.2")),
        ("pieces of IPv6", &|| pieces(&net, "fd01:0::2", "fd02::2")),
        ("pieces as sent", &|| pieces_as_sent(&net)),
        ("errors", &|| errors(&net)),
        ("ports", &|| ports(&net)),
        ("streams", &|| streams(&net)),
        ("ends", &|| ends(&net)),
    ];
    for (name, part) in parts {
        let start = std::time::Instant::now();
        part();
        println!("{name}: {} ms", start.elapsed().as_millis());
    }
}
