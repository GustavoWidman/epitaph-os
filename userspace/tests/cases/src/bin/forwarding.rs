//! A machine between two networks forwards what one sends the other once it
//! is told to, and tells a sender why a packet goes no further: its time is
//! up, it is too big, nothing leads there, another router is nearer. It sends
//! no more such errors than its limits allow, checks where packets come from,
//! also those to a group, lets a sender hear of a host that is not there when
//! it sends by the router's address, and passes the super-segments of TCP on to a link that takes smaller ones.

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, SocketAddrV6, TcpListener, TcpStream, UdpSocket};
use std::time::Duration;

use cases::identity::expect;
use cases::namespaces::must;
use cases::net::{
    get_int, set_int, socket_of, AF_INET, AF_INET6, IPPROTO_IP, IPPROTO_IPV6, IP_TTL, SOCK_RAW,
};
use cases::netlink::{RTA_OIF, RTN_UNICAST};
use cases::networks::*;
use cases::nftables::{masquerade, out_by, Batch, ACCEPT, POSTROUTING};

const IPPROTO_ICMP: i32 = 1;
const IPPROTO_ICMPV6: i32 = 58;
const IP_MTU_DISCOVER: i32 = 10;
const IPV6_UNICAST_HOPS: i32 = 16;
const IPV6_MTU_DISCOVER: i32 = 23;
const PMTUDISC_DONT: i32 = 0;
const PMTUDISC_WANT: i32 = 1;
const PMTUDISC_DO: i32 = 2;
/// Sets the bit that forbids cutting, whatever is known of the path.
const PMTUDISC_PROBE: i32 = 3;

const RTN_BLACKHOLE: u8 = 6;
const RTN_UNREACHABLE: u8 = 7;
const RTN_PROHIBIT: u8 = 8;

/// `NDISC_REDIRECT`
const REDIRECT: u8 = 137;

const PORT: u16 = 7000;
const EMSGSIZE: i32 = 90;

/// A client and a server with a router between them.
struct Network {
    client: Machine,
    router: Machine,
    server: Machine,
}

impl Network {
    fn new() -> Network {
        let [client, router, server] = [Machine::new(), Machine::new(), Machine::new()];
        client.join("up", &router, "near");
        router.join("far", &server, "up");
        client.address("up", "10.1.0.2/24");
        router.address("near", "10.1.0.1/24");
        router.address("far", "10.2.0.1/24");
        server.address("up", "10.2.0.2/24");
        client.address("up", "fd01::2/64");
        router.address("near", "fd01::1/64");
        router.address("far", "fd02::1/64");
        server.address("up", "fd02::2/64");
        client.route("default", "10.1.0.1");
        server.route("default", "10.2.0.1");
        client.route("default6", "fd01::1");
        server.route("default6", "fd02::1");
        Network {
            client,
            router,
            server,
        }
    }

    fn forwarding(self) -> Network {
        self.router.set("ipv4/ip_forward", 1);
        self.router.set("ipv6/conf/all/forwarding", 1);
        self
    }

    /// Has the router say why of every packet.
    fn talkative(self) -> Network {
        self.router.set("ipv4/icmp_ratelimit", 0);
        self.router.set("ipv6/icmp/ratelimit", 0);
        self
    }
}

fn timed(socket: UdpSocket) -> UdpSocket {
    let timeout = Some(Duration::from_secs(3));
    must(socket.set_read_timeout(timeout), "a timeout");
    socket
}

/// A datagram socket of `machine`.
fn datagrams(machine: &Machine, address: &str, port: u16) -> UdpSocket {
    let address: IpAddr = address.parse().unwrap();
    timed(must(
        machine.on(|| UdpSocket::bind((address, port))),
        "a datagram socket",
    ))
}

/// A socket that hears the ICMP messages that come to `machine`.
fn listener(machine: &Machine, v6: bool) -> UdpSocket {
    let fd = machine.on(|| match v6 {
        true => socket_of(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6),
        false => socket_of(AF_INET, SOCK_RAW, IPPROTO_ICMP),
    });
    timed(UdpSocket::from(must(fd, "a raw socket")))
}

/// An ICMP error: its type, its code, the word after its checksum, who sent
/// it.
#[derive(Debug, PartialEq, Eq)]
struct Error {
    kind: u8,
    code: u8,
    word: u32,
    from: String,
}

fn error(kind: u8, code: u8, word: u32, from: &str) -> Error {
    Error {
        kind,
        code,
        word,
        from: from.into(),
    }
}

/// The next ICMP error `socket` hears of a packet to `about`.
fn hear(socket: &UdpSocket, about: &str) -> Option<Error> {
    let about = octets(about.parse().unwrap()).1;
    let mut bytes = [0; 2048];
    loop {
        let (length, from) = match socket.recv_from(&mut bytes) {
            Err(error) if error.kind() == ErrorKind::WouldBlock => return None,
            received => must(received, "an ICMP message"),
        };
        let (message, at) = match from {
            SocketAddr::V4(_) => (&bytes[20..length], 16),
            SocketAddr::V6(_) => (&bytes[..length], 24),
        };
        let quoted = message.get(8 + at..8 + at + about.len());
        // The errors of IPv6 come before its other messages.
        if quoted != Some(&about) || from.is_ipv6() && message[0] >= 128 {
            continue;
        }
        return Some(Error {
            kind: message[0],
            code: message[1],
            word: u32::from_be_bytes(message[4..8].try_into().unwrap()),
            from: from.ip().to_string(),
        });
    }
}

fn set(socket: &UdpSocket, v6: bool, v4_option: i32, v6_option: i32, value: i32) {
    let set = match v6 {
        true => set_int(socket, IPPROTO_IPV6, v6_option, value),
        false => set_int(socket, IPPROTO_IP, v4_option, value),
    };
    must(set, "a socket option");
}

fn send(socket: &UdpSocket, to: &str, length: usize) {
    let to: IpAddr = to.parse().unwrap();
    let data: Vec<u8> = (0..length).map(|at| at as u8).collect();
    must(socket.send_to(&data, (to, PORT)), "a datagram");
}

/// The length of the datagram that comes to `socket`, which has the bytes
/// [`send`] sends.
fn received(socket: &UdpSocket) -> Option<usize> {
    let mut bytes = [0; 65536];
    match socket.recv_from(&mut bytes) {
        Ok((length, _)) => {
            let right = bytes[..length]
                .iter()
                .enumerate()
                .all(|(at, &byte)| byte == at as u8);
            expect(right, true, "the bytes that came");
            Some(length)
        }
        Err(error) if error.kind() == ErrorKind::WouldBlock => None,
        Err(error) => cases::fail(format!("a datagram: {error}")),
    }
}

/// `ip_forward` and `conf/all/forwarding` are one setting, which sets those
/// of every interface.
fn settings() {
    let router = Machine::new();
    let other = Machine::new();
    router.join("one", &other, "two");
    let v4 = |whose: &str| router.get(&format!("ipv4/conf/{whose}/forwarding"));
    expect(router.get("ipv4/ip_forward"), "0".into(), "ip_forward");
    router.set("ipv4/conf/one/forwarding", 1);
    expect(v4("one"), "1".into(), "that of one interface");
    expect(v4("all"), "0".into(), "that of all");
    router.set("ipv4/ip_forward", 1);
    for whose in ["all", "default", "lo", "one"] {
        expect(v4(whose), "1".into(), whose);
    }
    router.set("ipv4/conf/all/forwarding", 0);
    expect(router.get("ipv4/ip_forward"), "0".into(), "ip_forward");
    expect(v4("one"), "0".into(), "that of one interface");
    // What is written for new interfaces reaches those without an address.
    router.address("one", "10.7.0.1/24");
    router.join("bare", &other, "bare");
    router.set("ipv4/conf/default/rp_filter", 2);
    router.join("late", &other, "late");
    let filter = |whose: &str| router.get(&format!("ipv4/conf/{whose}/rp_filter"));
    expect(filter("one") == "2", false, "that of one with an address");
    expect(filter("bare"), "2".into(), "that of one without");
    expect(filter("late"), "2".into(), "that of a new one");

    router.set("ipv6/conf/all/forwarding", 1);
    for whose in ["default", "one"] {
        let setting = router.get(&format!("ipv6/conf/{whose}/forwarding"));
        expect(setting, "1".into(), whose);
    }
    router.address("one", "fd07::1/64");
    router.set("ipv6/conf/one/disable_ipv6", 1);
    let refused = router.on(|| UdpSocket::bind("[fd07::1]:0").is_err());
    expect(refused, true, "an address without IPv6");
}

/// What goes through, each way and of both families.
fn through(net: &Network, v6: bool) {
    let (client, server) = if v6 {
        ("fd01::2", "fd02::2")
    } else {
        ("10.1.0.2", "10.2.0.2")
    };
    let near = datagrams(&net.client, client, 0);
    let far = datagrams(&net.server, server, PORT);
    send(&near, server, 100);
    expect(received(&far), Some(100), "a datagram through the router");
    let back = must(near.local_addr(), "an address");
    must(far.send_to(&[0], back), "an answer");
    expect(received(&near), Some(1), "the answer");
}

fn off_and_on() {
    let net = Network::new();
    let near = datagrams(&net.client, "10.1.0.2", 0);
    let far = datagrams(&net.server, "10.2.0.2", PORT);
    must(
        far.set_read_timeout(Some(Duration::from_millis(50))),
        "a timeout",
    );
    send(&near, "10.2.0.2", 10);
    expect(received(&far), None, "a datagram past no router");
    drop(far);
    let net = net.forwarding();
    through(&net, false);
    through(&net, true);
}

/// The errors of packets that go no further.
fn errors(v6: bool) {
    let net = Network::new().forwarding().talkative();
    let (client, router, server, lost) = if v6 {
        ("fd01::2", "fd01::1", "fd02::2", "fd09::")
    } else {
        ("10.1.0.2", "10.1.0.1", "10.2.0.2", "10.9.0.")
    };
    let heard = listener(&net.client, v6);
    let near = datagrams(&net.client, client, 0);
    let far = datagrams(&net.server, server, PORT);

    set(&near, v6, IP_TTL, IPV6_UNICAST_HOPS, 1);
    send(&near, server, 10);
    let kind = if v6 { 3 } else { 11 };
    let want = Some(error(kind, 0, 0, router));
    expect(hear(&heard, server), want, "a packet whose time is up");
    set(&near, v6, IP_TTL, IPV6_UNICAST_HOPS, 2);
    send(&near, server, 10);
    expect(received(&far), Some(10), "one that arrives with the last");

    // Nothing leads to one, and routes refuse the others.
    let to = |host: u8| format!("{lost}{host}");
    let kinds = [RTN_UNREACHABLE, RTN_PROHIBIT, RTN_BLACKHOLE];
    for (host, kind) in (2..).zip(kinds) {
        expect(
            net.router.try_route(kind, &to(host), "", &[]),
            0,
            "a route that refuses",
        );
    }
    let codes = if v6 { [0, 0, 1] } else { [0, 1, 13] };
    let kind = if v6 { 1 } else { 3 };
    for (host, code) in (1..).zip(codes) {
        send(&near, &to(host), 10);
        let want = Some(error(kind, code, 0, router));
        expect(hear(&heard, &to(host)), want, "a packet that leads nowhere");
    }
    let soon = Some(Duration::from_millis(50));
    must(heard.set_read_timeout(soon), "a timeout");
    send(&near, &to(4), 10);
    expect(hear(&heard, &to(4)), None, "what a blackhole says");
}

/// A host that is not there, which takes a few unanswered questions to find
/// out: those of both families at the same time.
fn nobody() {
    let net = Network::new().forwarding().talkative();
    let asked = [
        ("10.1.0.2", "10.1.0.1", "10.2.0.99", false, (3, 1)),
        ("fd01::2", "fd01::1", "fd02::99", true, (1, 3)),
    ]
    .map(|(client, router, nobody, v6, (kind, code))| {
        let heard = listener(&net.client, v6);
        must(
            heard.set_read_timeout(Some(Duration::from_secs(6))),
            "a timeout",
        );
        send(&datagrams(&net.client, client, 0), nobody, 10);
        (heard, nobody, error(kind, code, 0, router))
    });
    let hidden = hidden();
    for (heard, nobody, want) in asked {
        expect(hear(&heard, nobody), Some(want), "a host that is not there");
    }
    let (_net, heard) = hidden;
    let want = Some(error(3, 1, 0, "10.2.0.1"));
    expect(
        hear(&heard, "10.2.0.99"),
        want,
        "one asked by a hidden sender",
    );
}

/// A client that the router gives its own address asks for a host that is not
/// there.
fn hidden() -> (Network, UdpSocket) {
    let net = Network::new().forwarding().talkative();
    Batch::new()
        .table()
        .base("after", ("nat", POSTROUTING, 100), ACCEPT)
        .rule("after", &[out_by("far"), masquerade()])
        .load(&net.router);
    let heard = listener(&net.client, false);
    let long = Some(Duration::from_secs(6));
    must(heard.set_read_timeout(long), "a timeout");
    send(&datagrams(&net.client, "10.1.0.2", 0), "10.2.0.99", 10);
    (net, heard)
}

/// What is too big for the next link is cut, or its sender is told.
fn sizes() {
    let net = Network::new().forwarding().talkative();
    net.router.mtu("far", 1300);
    net.server.mtu("up", 1300);
    let near = datagrams(&net.client, "10.1.0.2", 0);
    let far = datagrams(&net.server, "10.2.0.2", PORT);
    let heard = listener(&net.client, false);
    let mode = get_int(&near, IPPROTO_IP, IP_MTU_DISCOVER);
    expect(mode.ok(), Some(PMTUDISC_WANT), "what a socket starts with");
    set(&near, false, IP_MTU_DISCOVER, 0, PMTUDISC_PROBE);
    // The second as well, though the first showed what the path takes.
    for _ in 0..2 {
        send(&near, "10.2.0.2", 1400);
        let want = Some(error(3, 4, 1300, "10.1.0.1"));
        expect(hear(&heard, "10.2.0.2"), want, "a packet not to be cut");
    }
    set(&near, false, IP_MTU_DISCOVER, 0, PMTUDISC_DO);
    let sent = near.send_to(&[0; 1400], ("10.2.0.2", PORT));
    expect(
        sent.err().and_then(|error| error.raw_os_error()),
        Some(EMSGSIZE),
        "a send past what the path takes",
    );
    set(&near, false, IP_MTU_DISCOVER, 0, PMTUDISC_DONT);
    for length in [1400, 4000, 60000] {
        send(&near, "10.2.0.2", length);
        expect(received(&far), Some(length), "a packet the router cuts");
    }

    // A router never cuts a packet of IPv6. The sender does, once it was told.
    let near = datagrams(&net.client, "fd01::2", 0);
    let far = datagrams(&net.server, "fd02::2", PORT);
    let heard = listener(&net.client, true);
    set(&near, true, 0, IPV6_MTU_DISCOVER, PMTUDISC_PROBE);
    send(&near, "fd02::2", 1400);
    let want = Some(error(2, 0, 1300, "fd01::1"));
    expect(hear(&heard, "fd02::2"), want, "a packet of IPv6");
    set(&near, true, 0, IPV6_MTU_DISCOVER, PMTUDISC_DO);
    let sent = near.send_to(&[0; 1400], ("fd02::2", PORT));
    expect(
        sent.err().and_then(|error| error.raw_os_error()),
        Some(EMSGSIZE),
        "a send past what the path takes over IPv6",
    );
    for mode in [PMTUDISC_DONT, PMTUDISC_WANT] {
        set(&near, true, 0, IPV6_MTU_DISCOVER, mode);
        for length in [1252, 1253, 1400, 4000, 60000] {
            send(&near, "fd02::2", length);
            expect(
                received(&far),
                Some(length),
                "a packet of IPv6 in fragments",
            );
        }
    }
}

/// Sends `total` bytes from the client to `server` and checks what arrives.
fn stream(net: &Network, server: &str, total: usize) {
    let server: IpAddr = server.parse().unwrap();
    let listener = must(
        net.server.on(|| TcpListener::bind((server, PORT))),
        "a listener",
    );
    let mut near = must(
        net.client.on(|| TcpStream::connect((server, PORT))),
        "a connection",
    );
    let (mut far, _) = must(listener.accept(), "accept");
    let limit = Some(Duration::from_secs(8));
    must(far.set_read_timeout(limit), "a timeout");
    let pattern: Vec<u8> = (0..=250).cycle().take(251 * 1024).collect();
    let sent = pattern.clone();
    let sender = std::thread::spawn(move || {
        let mut left = total;
        while left > 0 {
            let part = left.min(sent.len());
            must(near.write_all(&sent[..part]), "a write");
            left -= part;
        }
    });
    let mut bytes = vec![0; 1 << 18];
    let mut at = 0;
    loop {
        let length = must(far.read(&mut bytes), "a read");
        if length == 0 {
            break;
        }
        for piece in bytes[..length].chunks(1024) {
            let from = at % 251;
            expect(&pattern[from..][..piece.len()] == piece, true, "the bytes");
            at += piece.len();
        }
    }
    expect(at, total, "the bytes that came");
    must(sender.join().map_err(|_| "a panic"), "the sender");
}

/// TCP streams, whose super-segments no link between takes whole when its
/// MTU is smaller than the client's.
fn streams() {
    let net = Network::new().forwarding();
    stream(&net, "10.2.0.2", 8 << 20);
    stream(&net, "fd02::2", 8 << 20);
    // The client has to learn what the link past the router takes, as the
    // server would take more.
    net.client.mtu("up", 4000);
    net.router.mtu("near", 4000);
    net.router.mtu("far", 1400);
    net.server.mtu("up", 4000);
    stream(&net, "10.2.0.2", 4 << 20);
    stream(&net, "fd02::2", 4 << 20);
}

/// The errors one sender gets, within the limits for it.
fn limits() {
    let net = Network::new().forwarding();
    let near = datagrams(&net.client, "10.1.0.2", 0);
    let heard = listener(&net.client, false);
    set(&near, false, IP_TTL, 0, 1);
    for _ in 0..50 {
        send(&near, "10.2.0.2", 10);
    }
    let soon = Some(Duration::from_millis(100));
    must(heard.set_read_timeout(soon), "a timeout");
    let mut count = 0;
    while hear(&heard, "10.2.0.2").is_some() {
        count += 1;
    }
    if !(1..=8).contains(&count) {
        cases::fail(format!("50 packets brought {count} errors"));
    }
}

/// Packets from where they cannot come, by the interface they came by.
fn sources() {
    let net = Network::new().forwarding();
    // The client has an address that the router would look for elsewhere.
    net.client.address("up", "10.3.0.1/32");
    net.router.route("10.3.0.0/24", "10.2.0.2");
    let near = datagrams(&net.client, "10.3.0.1", 0);
    let far = datagrams(&net.server, "10.2.0.2", PORT);
    let soon = Some(Duration::from_millis(50));
    let arrives = |strict: i32, loose: i32| {
        net.router.set("ipv4/conf/all/rp_filter", strict);
        net.router.set("ipv4/conf/near/rp_filter", loose);
        must(far.set_read_timeout(soon), "a timeout");
        send(&near, "10.2.0.2", 10);
        received(&far).is_some()
    };
    expect(arrives(0, 0), true, "any source without a filter");
    expect(arrives(1, 0), false, "one behind another interface");
    // The larger of the two counts, and it is the one that asks less.
    expect(arrives(1, 2), true, "one behind any interface");
    expect(net.router.forget("10.3.0.0/24"), 0, "the route away");
    expect(arrives(0, 2), false, "one behind no interface");

    // The same of what goes to a group.
    let group = datagrams(&net.router, "239.1.2.3", PORT);
    let here = "10.1.0.1".parse().unwrap();
    must(
        group.join_multicast_v4(&"239.1.2.3".parse().unwrap(), &here),
        "a group",
    );
    must(group.set_read_timeout(soon), "a timeout");
    let honest = datagrams(&net.client, "10.1.0.2", 0);
    for (filter, from, arrives) in [
        (0, &near, true),
        (0, &honest, true),
        (1, &near, false),
        (1, &honest, true),
        (2, &near, false),
    ] {
        net.router.set("ipv4/conf/all/rp_filter", filter);
        net.router.set("ipv4/conf/near/rp_filter", 0);
        send(from, "239.1.2.3", 10);
        let what = format!("what arrives of a group with the filter {filter}");
        expect(received(&group).is_some(), arrives, &what);
    }
}

/// A router that sends a packet back out the way it came tells the sender
/// of the shorter way.
fn redirects() {
    let [client, router] = [Machine::new(), Machine::new()];
    client.join("up", &router, "near");
    client.address("up", "10.1.0.2/24");
    router.address("near", "10.1.0.1/24");
    client.route("default", "10.1.0.1");
    router.route("10.5.0.0/16", "10.1.0.3");
    router.set("ipv4/ip_forward", 1);
    let heard = listener(&client, false);
    let near = datagrams(&client, "10.1.0.2", 0);
    send(&near, "10.5.0.1", 10);
    let gateway = u32::from_be_bytes([10, 1, 0, 3]);
    let want = Some(error(5, 1, gateway, "10.1.0.1"));
    expect(hear(&heard, "10.5.0.1"), want, "a redirect");
}

/// One whose address means something on that link only is told as well: the
/// packet stays there.
fn redirect_on_link() {
    let [client, router] = [Machine::new(), Machine::new()];
    client.join("up", &router, "near");
    client.address("up", "fd01::2/64");
    router.address("near", "fd01::1/64");
    client.route("default6", "fd01::1");
    let ready = || ipv6_ready(&client, "up", 2) && ipv6_ready(&router, "near", 2);
    eventually("the addresses", ready);
    let of = |machine: &Machine, name| {
        let all = ipv6_addresses(machine, name).into_iter();
        let mut local = all.filter(|(address, _)| address.segments()[0] == 0xfe80);
        local.next().expect("an address of the link").0
    };
    let nearer = "fe80::3";
    let index = router.index("near").to_ne_bytes();
    expect(
        router.try_route(RTN_UNICAST, "fd05::/64", nearer, &[(RTA_OIF, &index)]),
        0,
        "a route",
    );
    router.set("ipv6/conf/all/forwarding", 1);
    let heard = listener(&client, true);
    let from = SocketAddrV6::new(of(&client, "up"), 0, 0, client.index("up") as u32);
    let near = must(client.on(|| UdpSocket::bind(from)), "a datagram socket");
    send(&near, "fd05::1", 10);
    let told = [nearer, "fd05::1"].map(|address| octets(address.parse().unwrap()).1);
    let mut bytes = [0; 2048];
    loop {
        let (length, _) = must(heard.recv_from(&mut bytes), "a redirect");
        let message = &bytes[..length];
        match message[0] {
            REDIRECT => {
                expect(&message[8..40], &told.concat()[..], "what a redirect says");
                return;
            }
            // Other messages of the link.
            128.. => {}
            kind => cases::fail(format!("the error {kind} {}", message[1])),
        }
    }
}

fn main() {
    let parts: [(&str, fn()); 9] = [
        ("settings", settings),
        ("off and on", off_and_on),
        ("errors", || errors(false)),
        ("errors of IPv6", || errors(true)),
        ("nobody", nobody),
        ("sizes", sizes),
        ("streams", streams),
        ("limits", limits),
        ("sources and redirects", || {
            sources();
            redirects();
            redirect_on_link();
        }),
    ];
    for (name, part) in parts {
        let start = std::time::Instant::now();
        part();
        println!("{name}: {} ms", start.elapsed().as_millis());
    }
}
