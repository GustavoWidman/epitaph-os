//! What `/proc/net` tells of a network namespace: the counters of the
//! standard MIBs go up by what is sent, forwarded, refused and lost, and
//! the lists of routes by address, of groups and of sockets have what there
//! is. Netlink tells the counts of a link by themselves.

use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::net::{Shutdown, TcpListener, TcpStream, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

use cases::identity::expect;
use cases::net::*;
use cases::netlink::{self, Request};
use cases::networks::*;
use cases::raw::{EINVAL, ENODEV};

fn main() {
    let [here, router, there] = [Machine::new(), Machine::new(), Machine::new()];
    here.join("a", &router, "b");
    router.join("c", &there, "d");
    for (machine, name, address) in [
        (&here, "a", "10.5.0.1/24"),
        (&router, "b", "10.5.0.2/24"),
        (&router, "c", "10.6.0.1/24"),
        (&there, "d", "10.6.0.2/24"),
        (&here, "a", "fd05::1/64"),
        (&router, "b", "fd05::2/64"),
        (&router, "c", "fd06::1/64"),
        (&there, "d", "fd06::2/64"),
    ] {
        machine.address(name, address);
    }
    here.route("0.0.0.0/0", "10.5.0.2");
    there.route("0.0.0.0/0", "10.6.0.1");
    here.route("::/0", "fd05::2");
    there.route("::/0", "fd06::1");
    expect(counters(&router)["Ip Forwarding"], 2, "no router");
    router.set("ipv4/ip_forward", 1);
    router.set("ipv6/conf/all/forwarding", 1);
    expect(counters(&router)["Ip Forwarding"], 1, "a router");

    refused(&here, &router, &there);
    fragments(&here, &router, &there);
    connections(&here, &there);
    established(&here, &there);
    lost(&here);
    lists(&here);
    links(&here);
}

fn read(machine: &Machine, name: &str) -> String {
    let path = format!("/proc/net/{name}");
    machine.on(|| must(fs::read_to_string(&path), &path))
}

/// Every number of `snmp`, `netstat` and `snmp6`, by the name of its table
/// and its own, or by its name.
fn counters(machine: &Machine) -> HashMap<String, i64> {
    let mut all = HashMap::new();
    for name in ["snmp", "netstat"] {
        let text = read(machine, name);
        let lines: Vec<&str> = text.lines().collect();
        for pair in lines.chunks(2) {
            let (table, names) = pair[0].split_once(": ").expect("a table");
            let (same, numbers) = pair[1].split_once(": ").expect("its numbers");
            expect(same, table, "the second line of a table");
            let (names, numbers) = (names.split(' '), numbers.split(' '));
            expect(names.clone().count(), numbers.clone().count(), table);
            for (name, number) in names.zip(numbers) {
                let number = number.parse().expect("a number");
                all.insert(format!("{table} {name}"), number);
            }
        }
    }
    for line in read(machine, "snmp6").lines() {
        let mut fields = line.split_whitespace();
        let (name, number) = (fields.next().unwrap(), fields.next().unwrap());
        all.insert(name.to_string(), number.parse().expect("a number"));
    }
    all
}

/// Runs `body` and expects the counters of `machines` to have gone up by at
/// least what `wanted` has of them.
fn counted(body: impl FnOnce(), machines: &[&Machine], wanted: &[&[(&str, i64)]]) {
    let before: Vec<_> = machines.iter().map(|machine| counters(machine)).collect();
    body();
    for ((machine, before), wanted) in machines.iter().zip(before).zip(wanted) {
        for (name, least) in *wanted {
            let more = || counters(machine)[*name] - before.get(*name).copied().unwrap_or(0);
            eventually(name, || more() >= *least);
        }
    }
}

fn socket(address: &str) -> UdpSocket {
    let socket = must(UdpSocket::bind(address), "bind");
    let wait = Some(Duration::from_secs(2));
    must(socket.set_read_timeout(wait), "a timeout");
    socket
}

fn refused(here: &Machine, router: &Machine, there: &Machine) {
    let ask = |from: &str, to: &str| {
        let socket = here.on(|| socket(from));
        must(socket.connect(to), "connect");
        must(socket.send(&[7; 100]), "send");
        let refused = socket.recv(&mut [0; 8]).map(drop);
        must_fail(refused, 111, "nobody there");
    };
    counted(
        || ask("0.0.0.0:0", "10.6.0.2:9"),
        &[here, router, there],
        &[
            &[
                ("Ip OutRequests", 1),
                ("IpExt OutOctets", 128),
                ("Udp OutDatagrams", 1),
                ("Icmp InMsgs", 1),
                ("Icmp InDestUnreachs", 1),
                ("IcmpMsg InType3", 1),
            ],
            &[
                ("Ip InReceives", 2),
                ("Ip ForwDatagrams", 2),
                ("IpExt InOctets", 256),
            ],
            &[
                ("Ip InDelivers", 1),
                ("Udp NoPorts", 1),
                ("Icmp OutMsgs", 1),
                ("Icmp OutDestUnreachs", 1),
            ],
        ],
    );
    counted(
        || ask("[::]:0", "[fd06::2]:9"),
        &[here, router, there],
        &[
            &[
                ("Ip6OutRequests", 1),
                ("Udp6OutDatagrams", 1),
                ("Icmp6InDestUnreachs", 1),
                ("Icmp6OutNeighborSolicits", 1),
            ],
            &[("Ip6InReceives", 2), ("Ip6OutForwDatagrams", 2)],
            &[
                ("Udp6NoPorts", 1),
                ("Icmp6OutDestUnreachs", 1),
                ("Icmp6OutType1", 1),
            ],
        ],
    );
    counted(
        || {
            let socket = here.on(|| socket("0.0.0.0:0"));
            must(socket.set_ttl(1), "IP_TTL");
            must(socket.send_to(b"far", "10.6.0.2:9"), "send");
        },
        &[here, router],
        &[
            &[("Icmp InTimeExcds", 1)],
            &[("Ip InHdrErrors", 1), ("Icmp OutTimeExcds", 1)],
        ],
    );
}

fn fragments(here: &Machine, router: &Machine, there: &Machine) {
    let receiver = there.on(|| socket("10.6.0.2:700"));
    counted(
        || {
            let socket = here.on(|| socket("0.0.0.0:0"));
            // `IP_PMTUDISC_DONT`: the datagram may be cut.
            must(set_int(&socket, IPPROTO_IP, 10, 0), "IP_MTU_DISCOVER");
            must(socket.send_to(&[5; 4000], "10.6.0.2:700"), "send");
            let length = must(receiver.recv(&mut [0; 5000]), "a datagram");
            expect(length, 4000, "its length");
        },
        &[here, router, there],
        &[
            &[("Ip FragOKs", 1), ("Ip FragCreates", 3)],
            &[("Ip ForwDatagrams", 3)],
            &[
                ("Ip ReasmReqds", 3),
                ("Ip ReasmOKs", 1),
                ("Udp InDatagrams", 1),
            ],
        ],
    );
}

fn connections(here: &Machine, there: &Machine) {
    counted(
        || {
            let listener = there.on(|| must(TcpListener::bind("10.6.0.2:80"), "listen"));
            let mut stream = here.on(|| must(TcpStream::connect("10.6.0.2:80"), "connect"));
            let (accepted, _) = must(listener.accept(), "accept");
            expect(counters(here)["Tcp CurrEstab"], 1, "connections");
            drop(accepted);
            expect(must(stream.read(&mut [0; 8]), "the end"), 0, "bytes");
            let refused = here.on(|| TcpStream::connect("10.6.0.2:81"));
            must_fail(refused, 111, "nobody listens");
        },
        &[here, there],
        &[
            &[
                ("Tcp ActiveOpens", 2),
                ("Tcp AttemptFails", 1),
                ("Tcp InSegs", 3),
                ("Tcp OutSegs", 4),
            ],
            &[("Tcp PassiveOpens", 1), ("Tcp OutRsts", 1)],
        ],
    );
}

/// `CurrEstab` has each end of a connection from the handshake until that end
/// closes it or is reset.
fn established(here: &Machine, there: &Machine) {
    let count = |machine: &Machine| counters(machine)["Tcp CurrEstab"];
    let counts = |at: [i64; 2], what: &str| {
        let end = Instant::now() + Duration::from_secs(2);
        while [count(here), count(there)] != at && Instant::now() < end {
            thread::sleep(Duration::from_millis(5));
        }
        expect([count(here), count(there)], at, what);
    };
    counts([0, 0], "before");
    let listener = there.on(|| must(TcpListener::bind("10.6.0.2:80"), "listen"));
    let connect = || here.on(|| must(TcpStream::connect("10.6.0.2:80"), "connect"));
    let accept = || must(listener.accept(), "accept").0;
    let client = connect();
    counts([1, 1], "not accepted yet");
    let server = accept();
    counts([1, 1], "accepted");
    must(client.shutdown(Shutdown::Write), "shutdown");
    counts([0, 1], "one end closed");
    must(server.shutdown(Shutdown::Write), "shutdown");
    counts([0, 0], "both ends closed");
    drop((client, server));
    let (client, server) = (connect(), accept());
    let at_once = Linger {
        onoff: 1,
        seconds: 0,
    };
    let set = set_opt(&client, SOL_SOCKET, SO_LINGER, &at_once);
    must(set, "SO_LINGER");
    counts([1, 1], "another");
    drop(client);
    counts([0, 0], "reset");
    drop(server);
    let refused = here.on(|| TcpStream::connect("10.6.0.2:81"));
    must_fail(refused, 111, "nobody listens");
    counts([0, 0], "refused");

    let local = here.on(|| must(TcpListener::bind("127.0.0.1:80"), "listen"));
    let client = here.on(|| must(TcpStream::connect("127.0.0.1:80"), "connect"));
    let (server, _) = must(local.accept(), "accept");
    counts([2, 0], "both ends here");
    drop(server);
    counts([1, 0], "one is left");
    drop(client);
    counts([0, 0], "none is left");
}

/// Datagrams that nobody has room for.
fn lost(here: &Machine) {
    let receiver = here.on(|| socket("127.0.0.1:900"));
    must(set_int(&receiver, SOL_SOCKET, SO_RCVBUF, 4096), "SO_RCVBUF");
    counted(
        || {
            let sender = here.on(|| socket("127.0.0.1:0"));
            for _ in 0..200 {
                must(sender.send_to(&[1; 1000], "127.0.0.1:900"), "send");
            }
        },
        &[here],
        &[&[("Udp InErrors", 100), ("Udp RcvbufErrors", 100)]],
    );
}

fn lists(here: &Machine) {
    let trie = read(here, "fib_trie");
    let lines: Vec<&str> = trie.lines().map(str::trim).collect();
    assert!(lines.contains(&"Main:") && lines.contains(&"Local:"));
    let leaf = |address: &str, route: &str| {
        let node = format!("|-- {address}");
        lines
            .windows(2)
            .any(|pair| pair[0] == node && pair[1] == route)
    };
    assert!(leaf("10.5.0.1", "/32 host LOCAL"), "an address: {trie}");
    assert!(leaf("10.5.0.0", "/24 link UNICAST"), "a network: {trie}");
    assert!(read(here, "fib_triestat").contains("Local:"));
    assert!(read(here, "rt_cache").starts_with("Iface\tDestination\tGateway"));

    let groups = read(here, "dev_mcast");
    let on_a = |group: &str| {
        groups.lines().any(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            fields[1] == "a" && fields[4] == group
        })
    };
    for group in ["01005e000001", "333300000001", "3333ff000001"] {
        assert!(on_a(group), "{group} in {groups}");
    }
    assert!(read(here, "igmp").contains("010000E0"), "all systems");
    let groups = read(here, "igmp6");
    let solicited = "ff0200000000000000000001ff000001";
    assert!(groups.contains(solicited), "an address's group: {groups}");

    let number = |name: &str, line: &str, field: &str| -> usize {
        let text = read(here, name);
        let line = text.lines().find_map(|text| text.strip_prefix(line));
        let fields: Vec<&str> = line.expect("a line").split_whitespace().collect();
        let at = fields.iter().position(|name| *name == field);
        fields[at.expect("a field") + 1].parse().expect("a number")
    };
    let before = number("sockstat", "UDP:", "inuse");
    let _more = here.on(|| [socket("0.0.0.0:0"), socket("0.0.0.0:0")]);
    expect(number("sockstat", "UDP:", "inuse"), before + 2, "in use");
    assert!(number("sockstat", "sockets:", "used") >= 2, "sockets");
    let raw = here.on(|| must(socket_of(AF_INET, SOCK_RAW, 1), "a raw socket"));
    expect(number("sockstat", "RAW:", "inuse"), 1, "raw sockets");
    let text = read(here, "raw");
    assert!(text.contains("00000000:0001"), "ICMP's: {text}");
    drop(raw);
    let _listener = here.on(|| must(TcpListener::bind("[::]:0"), "listen"));
    expect(number("sockstat6", "TCP6:", "inuse"), 1, "IPv6 sockets");
}

/// `RTM_GETSTATS`: the counts of one link, or of each.
fn links(here: &Machine) {
    const RTM_NEWSTATS: u16 = 92;
    const RTM_GETSTATS: u16 = 94;
    const NLM_F_DUMP: u16 = 0x300;
    const IFLA_STATS64: u16 = 23;
    const IFLA_STATS_LINK_64: u16 = 1;
    let fd = here.on(|| netlink::open(0));
    let body = |index: i32, filter: u32| {
        let mut body = [0u8; 12];
        body[4..8].copy_from_slice(&index.to_ne_bytes());
        body[8..].copy_from_slice(&filter.to_ne_bytes());
        body
    };
    let index = here.index("a");
    Request::new(RTM_GETSTATS, 0, 1, &body(index, 1)).send(&fd);
    let [told] = &netlink::receive(&fd)[..] else {
        panic!("the counts of a link come in one message");
    };
    expect(told.kind, RTM_NEWSTATS, "the answer");
    expect(&told.body[4..12], &body(index, 1)[4..], "whose counts");
    let counts = told.attr(12, IFLA_STATS_LINK_64).expect("the counts");
    let known = here.link("a").attr(16, IFLA_STATS64).expect("the link's");
    // A newer kernel has more of them.
    expect(&counts[..184], &known[..184], "the counts");
    let sent = u64::from_ne_bytes(counts[8..16].try_into().unwrap());
    assert!(sent > 0, "nothing was sent");

    for (index, filter, want, what) in [
        (0, 1, EINVAL, "counts of no link"),
        (9999, 1, ENODEV, "counts of a link that is not there"),
        (index, 0, EINVAL, "no counts of a link"),
    ] {
        let code = here.ask(RTM_GETSTATS, 0, &body(index, filter), &[]);
        expect(code, -want, what);
    }

    let all = Request::new(RTM_GETSTATS, NLM_F_DUMP, 2, &body(0, 1));
    let all = netlink::dump(&fd, all, RTM_NEWSTATS, 2);
    expect(all.len(), here.names().len(), "links with counts");
    assert!(all
        .iter()
        .all(|one| one.attr(12, IFLA_STATS_LINK_64).is_some()));
}
