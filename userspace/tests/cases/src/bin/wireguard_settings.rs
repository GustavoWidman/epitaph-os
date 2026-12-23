//! The settings of WireGuard interfaces: what a new one is like, what the
//! `wireguard` family of generic netlink takes and refuses, and what it shows
//! afterwards.

use cases::{
    identity::expect,
    net::{IFF_RUNNING, IFF_UP},
    netlink::*,
    networks::*,
    wireguard::*,
};

const IFF_LOWER_UP: u32 = 0x10000;
const IFF_POINTOPOINT: u32 = 0x10;
const IFF_NOARP: u32 = 0x80;
const IFLA_TXQLEN: u16 = 13;
const IFLA_OPERSTATE: u16 = 16;
const ARPHRD_NONE: u16 = 0xfffe;
const IF_OPER_UNKNOWN: u8 = 0;

type Attribute<'a> = (u16, &'a [u8]);

/// Keys that nobody has the other half of.
const FIRST: Key = [0x11; 32];
const SECOND: Key = [0x22; 32];
const THIRD: Key = [0x33; 32];

/// What X25519 makes of a private key of ones.
fn clamped() -> Key {
    let mut key = [1; 32];
    key[0] = 0;
    key[31] = 0x41;
    key
}

fn a_new_link(machine: &Machine, control: &Control) {
    let add = |name: &str| machine.add("wireguard", name, &[], &[]);
    expect(add("wg0"), 0, "a WireGuard interface");
    expect(add("wg0"), -17, "another of the same name");
    expect(control.get("wg0"), Shown::default(), "a new one");
    let link = machine.link("wg0");
    let word = |kind| {
        let value = link.attr(16, kind).unwrap();
        u32::from_ne_bytes(value.try_into().unwrap())
    };
    expect(&link.body[2..4], &ARPHRD_NONE.to_ne_bytes(), "its type");
    let shape = IFF_POINTOPOINT | IFF_NOARP;
    expect(machine.flags("wg0"), shape, "its flags");
    expect(word(IFLA_MTU), 1420, "its MTU");
    expect(word(IFLA_TXQLEN), 1000, "its queue");
    expect(link.attr(16, IFLA_ADDRESS), None, "its hardware address");
    let info = Message {
        body: link.attr(16, IFLA_LINKINFO).unwrap(),
        ..link.clone()
    };
    let kind = info.attr(0, INFO_KIND).unwrap();
    expect(&kind[..9], b"wireguard", "its kind");

    let mtu = |mtu: u32| machine.change("wg0", &[(IFLA_MTU, &mtu.to_ne_bytes())]);
    let most = (i32::MAX as u32 & !15) - 80;
    expect(mtu(most + 1), -EINVAL, "an MTU too large");
    expect(mtu(most), 0, "the largest MTU");
    expect(mtu(1420), 0, "the usual MTU");
}

fn up_and_down(machine: &Machine, control: &Control) {
    machine.raise("wg0");
    let up = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
    expect(machine.flags("wg0") & up, up, "the flags when it is up");
    let state = machine.link("wg0").attr(16, IFLA_OPERSTATE).unwrap();
    expect(state, vec![IF_OPER_UNKNOWN], "the state");
    let addresses = ipv6_addresses(machine, "wg0");
    expect(addresses.len(), 0, "the addresses it has by itself");
    for whose in ["wg0", "all"] {
        let setting = format!("ipv4/conf/{whose}/send_redirects");
        expect(machine.get(&setting), "0".into(), &setting);
    }
    let port = control.get("wg0").port;
    expect(port != 0, true, "a port of its own choice");
    machine.lower("wg0");
    machine.raise("wg0");
    expect(control.get("wg0").port, port, "the port the next time");
    machine.lower("wg0");
}

fn requests_that_fail(machine: &Machine, control: &Control) {
    let index = machine.index("wg0").to_ne_bytes();
    let loopback = machine.index("lo").to_ne_bytes();
    let name = (device::IFNAME, &b"wg0\0"[..]);
    let flags = 2u32.to_ne_bytes();
    let requests: &[(&str, &[Attribute], i32)] = &[
        ("no interface", &[], -EBADR),
        ("two names", &[name, (device::IFINDEX, &index)], -EBADR),
        ("none of that name", &[(device::IFNAME, b"wg1\0")], -ENODEV),
        ("a name without end", &[(device::IFNAME, b"wg0")], -EINVAL),
        ("another kind", &[(device::IFINDEX, &loopback)], -EOPNOTSUPP),
        ("only an index", &[(device::IFINDEX, &index)], 0),
        ("an unknown attribute", &[name, (9, &[0; 4])], -EINVAL),
        (
            "a short key",
            &[name, (device::PRIVATE_KEY, &[1; 31])],
            -ERANGE,
        ),
        (
            "a long key",
            &[name, (device::PRIVATE_KEY, &[1; 33])],
            -ERANGE,
        ),
        (
            "a long port",
            &[name, (device::LISTEN_PORT, &[1; 4])],
            -EINVAL,
        ),
        ("an unknown flag", &[name, (device::FLAGS, &flags)], -EINVAL),
        (
            "peers that are not nested",
            &[name, (device::PEERS & 0xff, &list(&[]))],
            -EINVAL,
        ),
        ("no peers", &[name, (device::PEERS, &list(&[]))], 0),
        (
            "a peer without a key",
            &[name, (device::PEERS, &list(&[vec![]]))],
            -EINVAL,
        ),
    ];
    for (what, attributes, error) in requests {
        expect(control.ask(SET_DEVICE, 0, attributes), *error, what);
    }
    let dump = |attributes: &[_]| control.ask(GET_DEVICE, NLM_F_DUMP, attributes);
    expect(dump(&[]), -EBADR, "a dump of nothing");
    expect(
        dump(&[(device::IFNAME, b"wg1\0")]),
        -ENODEV,
        "a dump of none",
    );
    expect(control.ask(GET_DEVICE, 0, &[name]), -EOPNOTSUPP, "no dump");
    expect(
        control.ask(SET_DEVICE, NLM_F_DUMP, &[name]),
        -EOPNOTSUPP,
        "a dump of a change",
    );
    expect(
        control.ask(7, 0, &[name]),
        -EOPNOTSUPP,
        "a request nobody knows",
    );
}

fn peers_that_fail(control: &Control) {
    let no_mask = nest(&[
        (allowed::FAMILY, &2u16.to_ne_bytes()),
        (allowed::ADDRESS, &[10, 0, 0, 1]),
    ]);
    let family = nest(&[
        (allowed::FAMILY, &10u16.to_ne_bytes()),
        (allowed::ADDRESS, &[10, 0, 0, 1]),
        (allowed::MASK, &[8]),
    ]);
    let short = nest(&[
        (allowed::FAMILY, &2u16.to_ne_bytes()),
        (allowed::ADDRESS, &[10, 0, 0]),
        (allowed::MASK, &[8]),
    ]);
    let (remove, update) = (
        peer::REMOVE_ME.to_ne_bytes(),
        peer::UPDATE_ONLY.to_ne_bytes(),
    );
    let requests: &[(&str, &[Attribute], i32, bool)] = &[
        (
            "another version",
            &[(peer::PROTOCOL_VERSION, &2u32.to_ne_bytes())],
            -EPFNOSUPPORT,
            false,
        ),
        (
            "an unknown flag",
            &[(peer::FLAGS, &8u32.to_ne_bytes())],
            -EINVAL,
            false,
        ),
        (
            "a short endpoint",
            &[(peer::ENDPOINT, &[2, 0, 0, 0])],
            -ERANGE,
            false,
        ),
        ("one to remove", &[(peer::FLAGS, &remove)], 0, false),
        ("one to update", &[(peer::FLAGS, &update)], 0, false),
        // What is well formed but makes no sense is found on the way, and
        // what comes before it stays.
        (
            "no mask",
            &[(peer::ALLOWED, &list(&[no_mask]))],
            -EINVAL,
            true,
        ),
        (
            "the wrong family",
            &[(peer::ALLOWED, &list(&[family]))],
            -EINVAL,
            true,
        ),
        (
            "a short address",
            &[(peer::ALLOWED, &list(&[short]))],
            -ERANGE,
            false,
        ),
        (
            "a long mask",
            &[(peer::ALLOWED, &allow_all(&["10.0.0.0/8", "10.1.0.0/33"]))],
            -EINVAL,
            true,
        ),
        // An endpoint of a family that there is not is left alone.
        ("a strange endpoint", &[(peer::ENDPOINT, &[7; 20])], 0, true),
    ];
    for (what, attributes, error, stays) in requests {
        expect(control.try_peer("wg0", &FIRST, attributes), *error, what);
        let peers = control.get("wg0").peers;
        expect(peers.len(), usize::from(*stays), what);
        if *what == "a long mask" {
            expect(&peers[0].allowed[..], &["10.0.0.0/8".to_string()], what);
        }
        control.remove_peer("wg0", &FIRST);
    }
}

/// The kernel wipes keys in a request once it ran, so not even the error
/// quotes them.
fn keys_are_not_quoted(control: &Control) {
    let has = |answer: &[u8], byte: u8| answer.windows(32).any(|some| some == [byte; 32]);
    let private = (device::PRIVATE_KEY, &[7; 32][..]);
    let answer = control.quoted(&[(device::IFNAME, b"wg1\0"), private]);
    expect(has(&answer, 7), false, "a private key in an error");
    let peer = nest(&[
        (peer::PUBLIC_KEY, &FIRST),
        (peer::PRESHARED_KEY, &[8; 32]),
        (peer::PROTOCOL_VERSION, &2u32.to_ne_bytes()),
    ]);
    let answer = control.quoted(&[(device::IFNAME, b"wg0\0"), (device::PEERS, &list(&[peer]))]);
    expect(has(&answer, FIRST[0]), true, "a public key in an error");
    expect(has(&answer, 8), false, "a preshared key in an error");
}

fn what_is_set_is_shown(control: &Control) {
    let mark = 0x1234u32.to_ne_bytes();
    let port = 4000u16.to_ne_bytes();
    let settings = [
        (device::PRIVATE_KEY, &[1; 32][..]),
        (device::LISTEN_PORT, &port),
        (device::FWMARK, &mark),
    ];
    control.set("wg0", &settings);
    let allowed = allow_all(&["10.9.1.7/24", "fd09:1::7/64", "0.0.0.0/0", "::/0"]);
    let interval = 25u16.to_ne_bytes();
    let all = [
        (peer::PRESHARED_KEY, &[9; 32][..]),
        (peer::ENDPOINT, &endpoint("[fd07::9]:500")),
        (peer::KEEPALIVE_INTERVAL, &interval),
        (peer::PROTOCOL_VERSION, &1u32.to_ne_bytes()),
        (peer::ALLOWED, &allowed),
    ];
    control.peer("wg0", &SECOND, &all);
    control.peer(
        "wg0",
        &FIRST,
        &[(peer::ENDPOINT, &endpoint("10.7.0.9:501"))],
    );
    let shown = control.get("wg0");
    let public = shown.public.unwrap();
    let second = ShownPeer {
        key: SECOND,
        preshared: [9; 32],
        endpoint: Some("[fd07::9]:500".parse().unwrap()),
        interval: 25,
        allowed: ["10.9.1.0/24", "fd09:1::/64", "0.0.0.0/0", "::/0"]
            .map(String::from)
            .into(),
        ..ShownPeer::default()
    };
    let first = ShownPeer {
        key: FIRST,
        endpoint: Some("10.7.0.9:501".parse().unwrap()),
        ..ShownPeer::default()
    };
    let expected = Shown {
        port: 4000,
        mark: 0x1234,
        private: Some(clamped()),
        public: Some(public),
        peers: vec![second.clone(), first.clone()],
    };
    expect(shown, expected, "all settings");

    // Allowed IPs belong to one peer at a time, and one that is given again
    // goes last.
    control.peer("wg0", &FIRST, &[(peer::ALLOWED, &allow_all(&["::/0"]))]);
    control.peer(
        "wg0",
        &SECOND,
        &[(peer::ALLOWED, &allow_all(&["10.9.1.0/24"]))],
    );
    let peers = control.get("wg0").peers;
    let mine: Vec<_> = peers.iter().map(|peer| peer.allowed.join(" ")).collect();
    let again = ["fd09:1::/64 0.0.0.0/0 10.9.1.0/24", "::/0"];
    expect(&mine[..], &again.map(String::from)[..], "whose they are");

    // One is taken away only from who has it.
    let flags = allowed::REMOVE_ME.to_ne_bytes();
    let without = |text: &str| {
        let item = [allow(text), nest(&[(allowed::FLAGS, &flags)])].concat();
        list(&[item])
    };
    control.peer("wg0", &FIRST, &[(peer::ALLOWED, &without("0.0.0.0/0"))]);
    control.peer("wg0", &SECOND, &[(peer::ALLOWED, &without("fd09:1::/64"))]);
    let peers = control.get("wg0").peers;
    expect(
        peers[0].allowed.join(" "),
        "0.0.0.0/0 10.9.1.0/24".into(),
        "one less",
    );

    let replace = peer::REPLACE_ALLOWED.to_ne_bytes();
    let attributes = [
        (peer::FLAGS, &replace[..]),
        (peer::ALLOWED, &allow_all(&["10.9.2.0/24"])),
        (peer::PRESHARED_KEY, &[0; 32]),
        (peer::KEEPALIVE_INTERVAL, &[0, 0]),
    ];
    control.peer("wg0", &SECOND, &attributes);
    let shown = &control.get("wg0").peers[0];
    expect(shown.allowed.join(" "), "10.9.2.0/24".into(), "others");
    expect((shown.preshared, shown.interval), ([0; 32], 0), "none");
    let replace = device::REPLACE_PEERS.to_ne_bytes();
    let peers = list(&[nest(&[(peer::PUBLIC_KEY, &THIRD)])]);
    control.set("wg0", &[(device::FLAGS, &replace), (device::PEERS, &peers)]);
    let keys: Vec<_> = control.get("wg0").peers.iter().map(|p| p.key).collect();
    expect(keys, vec![THIRD], "other peers");
    control.remove_peer("wg0", &THIRD);
}

/// The interface's own key as the key of a peer.
fn own_key(control: &Control) {
    let public = control.get("wg0").public.unwrap();
    control.peer("wg0", &public, &[]);
    expect(control.get("wg0").peers.len(), 0, "itself as a peer");
    control.set("wg0", &[(device::PRIVATE_KEY, &[0; 32])]);
    let shown = control.get("wg0");
    expect((shown.private, shown.public), (None, None), "no key");
    control.peer("wg0", &public, &[]);
    control.peer("wg0", &FIRST, &[]);
    expect(control.get("wg0").peers.len(), 2, "peers without a key");
    control.set("wg0", &[(device::PRIVATE_KEY, &[1; 32])]);
    let peers = control.get("wg0").peers;
    let keys: Vec<_> = peers.iter().map(|peer| peer.key).collect();
    expect(keys, vec![FIRST], "the peers with another key");
    control.remove_peer("wg0", &FIRST);
}

/// More allowed IPs than one message holds.
fn a_long_dump(machine: &Machine, control: &Control) {
    const EACH: usize = 1500;
    let own = |n: usize| match n % 3 {
        0 => format!("fd09::{:x}/128", n + 1),
        _ => format!("10.{}.{}.{}/32", 100 + n / 65536, n / 256 % 256, n % 256),
    };
    for (at, key) in [FIRST, SECOND, THIRD].iter().enumerate() {
        for part in 0..2 {
            let from = (at * 2 + part) * EACH;
            let some: Vec<_> = (from..from + EACH).map(own).collect();
            let some: Vec<_> = some.iter().map(|text| &text[..]).collect();
            control.peer("wg0", key, &[(peer::ALLOWED, &allow_all(&some))]);
        }
    }
    let messages = control.messages("wg0").len();
    expect(messages > 1, true, "a dump in several messages");
    // What was not told yet when something changed comes with a word of it,
    // once.
    let mark = 7u32.to_ne_bytes();
    let changed = control.messages_around("wg0", || {
        Control::new(machine).set("wg0", &[(device::FWMARK, &mark)]);
    });
    let flagged = |message: &&Message| message.flags & NLM_F_DUMP_INTR != 0;
    expect(
        changed.iter().filter(flagged).count(),
        1,
        "words of a change",
    );
    expect(flagged(&&changed[0]), false, "one before it");
    control.set("wg0", &[(device::FWMARK, &[0; 4])]);
    let again = control.messages("wg0");
    expect(
        again.iter().any(|m| flagged(&m)),
        false,
        "one without a change",
    );
    let peers = control.get("wg0").peers;
    expect(peers.len(), 3, "the peers of a long dump");
    for (at, peer) in peers.iter().enumerate() {
        let from = at * 2 * EACH;
        let all: Vec<_> = (from..from + 2 * EACH).map(own).collect();
        expect(peer.allowed == all, true, "all allowed IPs in their order");
    }
    let replace = device::REPLACE_PEERS.to_ne_bytes();
    control.set("wg0", &[(device::FLAGS, &replace)]);
    expect(control.get("wg0").peers.len(), 0, "all peers removed");
}

/// Two interfaces cannot have one port.
fn ports(machine: &Machine, control: &Control) {
    expect(machine.add("wireguard", "wg1", &[], &[]), 0, "another");
    let port = |port: u16| port.to_ne_bytes();
    control.set("wg0", &[(device::LISTEN_PORT, &port(4000))]);
    control.set("wg1", &[(device::LISTEN_PORT, &port(4000))]);
    machine.raise("wg0");
    let body = link_body(machine.index("wg1"), IFF_UP, IFF_UP);
    let raise = || machine.ask(RTM_NEWLINK, 0, &body, &[]);
    expect(raise(), -EADDRINUSE, "one more on the same port");
    expect(machine.flags("wg1") & IFF_UP, 0, "the flag after that");
    control.set("wg1", &[(device::LISTEN_PORT, &port(4001))]);
    expect(raise(), 0, "one on its own port");
    let taken = [(device::LISTEN_PORT, &port(4000)[..])];
    expect(control.try_set("wg1", &taken), -EADDRINUSE, "a port taken");
    expect(control.get("wg1").port, 4001, "the port after that");
    control.set("wg0", &[(device::LISTEN_PORT, &port(4002))]);
    control.set("wg1", &taken);
    expect(control.get("wg1").port, 4000, "the port that is free again");
    for name in ["wg0", "wg1"] {
        expect(machine.remove(name), 0, "an interface removed");
    }
    expect(machine.add("wireguard", "wg0", &[], &[]), 0, "a new one");
    control.set("wg0", &taken);
    machine.raise("wg0");
}

fn main() {
    let machine = Machine::new();
    let control = Control::new(&machine);
    a_new_link(&machine, &control);
    up_and_down(&machine, &control);
    requests_that_fail(&machine, &control);
    peers_that_fail(&control);
    keys_are_not_quoted(&control);
    what_is_set_is_shown(&control);
    own_key(&control);
    a_long_dump(&machine, &control);
    ports(&machine, &control);
}
