//! Interfaces that no card has: `dummy`, VLANs and other stations on the link
//! of an interface. They come with the name, address, MTU and group asked for
//! or with those their kind gives, follow the interface they stand on as it
//! goes up, down and away, talk to their like across it, and go with their
//! namespace. What cannot be is refused with the error it has.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

use cases::identity::expect;
use cases::namespaces::must;
use cases::net::{AF_INET, IFF_RUNNING, IFF_UP};
use cases::netlink::*;
use cases::networks::*;
use cases::packet::{bound, receive as receive_frame};

const IFLA_TXQLEN: u16 = 13;
const IFLA_IFALIAS: u16 = 20;
const IFLA_GROUP: u16 = 27;
const IFLA_NUM_TX_QUEUES: u16 = 31;
const IFLA_NUM_RX_QUEUES: u16 = 32;
const IFLA_GSO_MAX_SEGS: u16 = 40;
const IFLA_GSO_MAX_SIZE: u16 = 41;
const IFLA_GRO_MAX_SIZE: u16 = 58;
const IFLA_GSO_IPV4_MAX_SIZE: u16 = 63;
const IFLA_GRO_IPV4_MAX_SIZE: u16 = 64;
const RTM_DELLINK: u16 = 17;

const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
const NUD_PERMANENT: u16 = 0x80;
const SOCK_RAW: i32 = 3;
const ETH_P_ARP: u16 = 0x0806;

const VLAN_ID: u16 = 1;
const VLAN_FLAGS: u16 = 2;
const VLAN_PROTOCOL: u16 = 5;
const LOOSE_BINDING: u32 = 4;
const MACVLAN_MODE: u16 = 1;
const MODE_PRIVATE: u32 = 1;
const MODE_BRIDGE: u32 = 4;

const EBUSY: i32 = 16;
const EEXIST: i32 = 17;
const EINVAL: i32 = 22;
const ENETDOWN: i32 = 100;
const EOPNOTSUPP: i32 = 95;
const EPROTONOSUPPORT: i32 = 93;

const SOON: Duration = Duration::from_secs(3);
const QUIET: Duration = Duration::from_millis(100);

fn word(link: &Message, kind: u16) -> Option<u32> {
    let bytes = link.attr(16, kind)?;
    Some(u32::from_ne_bytes(bytes.try_into().unwrap()))
}

/// The kind of a link and the data of that kind.
fn kind_of(link: &Message) -> (String, Vec<(u16, Vec<u8>)>) {
    let info = link.attr(16, IFLA_LINKINFO).expect("a kind");
    let inner = |bytes: &[u8]| {
        let message = Message {
            kind: 0,
            flags: 0,
            seq: 0,
            body: bytes.to_vec(),
        };
        message.attrs(0)
    };
    let info = inner(&info);
    let find = |kind| {
        info.iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, v)| v.clone())
    };
    let name = find(INFO_KIND).expect("a kind");
    let name = String::from_utf8_lossy(&name).trim_end_matches('\0').into();
    (
        name,
        find(INFO_DATA).map_or(Vec::new(), |data| inner(&data)),
    )
}

fn dummies() {
    let machine = Machine::new();
    let mac = [2, 0, 0, 0, 0, 9];
    let asked: [(u16, &[u8]); 4] = [
        (IFLA_ADDRESS, &mac),
        (IFLA_MTU, &1400u32.to_ne_bytes()),
        (IFLA_GROUP, &7u32.to_ne_bytes()),
        (IFLA_TXQLEN, &50u32.to_ne_bytes()),
    ];
    expect(machine.add("dummy", "one", &[], &asked), 0, "a dummy");
    let alias = (IFLA_IFALIAS, &b"a name for people"[..]);
    expect(machine.change("one", &[alias]), 0, "an alias");
    let link = machine.link("one");
    expect(link.attr(16, IFLA_ADDRESS), Some(mac.into()), "its MAC");
    expect(word(&link, IFLA_MTU), Some(1400), "its MTU");
    expect(word(&link, IFLA_GROUP), Some(7), "its group");
    expect(word(&link, IFLA_TXQLEN), Some(50), "its queue");
    let alias = link.attr(16, IFLA_IFALIAS).expect("its alias");
    expect(alias.starts_with(b"a name for people"), true, "its alias");
    expect(kind_of(&link).0, "dummy".into(), "its kind");

    expect(machine.add("dummy", "one", &[], &[]), -EEXIST, "one more");
    expect(
        machine.add("nothing", "two", &[], &[]),
        -EOPNOTSUPP,
        "no kind",
    );
    expect(
        machine.add("dummy", "d%d", &[], &[]),
        0,
        "one with a number",
    );
    expect(machine.add("dummy", "d%d", &[], &[]), 0, "another");
    expect(
        machine.names(),
        ["lo", "one", "d0", "d1"].map(String::from).into(),
        "the links",
    );

    machine.raise("one");
    machine.address("one", "10.5.0.1/24");
    machine.address("one", "fd05::1/64");
    expect(machine.runs("one"), true, "an interface that is up");
    expect(
        machine.reaches(&machine, "10.5.0.1", SOON),
        true,
        "its address",
    );
    expect(
        machine.reaches(&machine, "fd05::1", SOON),
        true,
        "its address",
    );
    // What it is sent goes nowhere.
    expect(
        machine.reaches(&machine, "10.5.0.2", QUIET),
        false,
        "a neighbor",
    );

    // A connection to an address of the machine ends where the address does.
    machine.address("one", "10.6.0.1/24");
    let listener = machine.on(|| TcpListener::bind("10.6.0.1:0"));
    let listener = must(listener, "a listener");
    let to = must(listener.local_addr(), "its address");
    let mut near = must(machine.on(|| TcpStream::connect(to)), "a connection");
    let (mut far, _) = must(listener.accept(), "the connection");
    must(far.set_read_timeout(Some(QUIET)), "a timeout");
    let mut byte = [0];
    must(near.write_all(b"1"), "a byte");
    must(far.read_exact(&mut byte), "a byte");
    let mut gone = [AF_INET as u8, 24, 0, 0, 0, 0, 0, 0];
    gone[4..].copy_from_slice(&machine.index("one").to_ne_bytes());
    let local: (u16, &[u8]) = (IFA_LOCAL, &[10, 6, 0, 1]);
    expect(machine.ask(RTM_DELADDR, 0, &gone, &[local]), 0, "its end");
    let _ = near.write_all(b"2");
    expect(far.read(&mut byte).is_ok(), false, "a byte after that");

    // Links of a group change and go together.
    let group = (IFLA_GROUP, &9u32.to_ne_bytes()[..]);
    expect(machine.change("d0", &[group]), 0, "a group");
    expect(machine.change("d1", &[group]), 0, "a group");
    let up = link_body(0, IFF_UP, IFF_UP);
    expect(machine.ask(RTM_NEWLINK, 0, &up, &[group]), 0, "a group up");
    expect(machine.runs("d0") && machine.runs("d1"), true, "its links");
    let body = link_body(0, 0, 0);
    expect(
        machine.ask(RTM_DELLINK, 0, &body, &[group]),
        0,
        "a group gone",
    );
    expect(
        machine.names(),
        ["lo", "one"].map(String::from).into(),
        "the links",
    );
    expect(machine.remove("one"), 0, "the end of one");
    expect(machine.remove("lo"), -EOPNOTSUPP, "the end of lo");

    // It goes elsewhere without its addresses, keeping the rest.
    let other = Machine::new();
    expect(machine.add("dummy", "far", &[], &asked[..1]), 0, "a dummy");
    machine.address("far", "10.5.0.1/24");
    let there = other.fd().to_ne_bytes();
    expect(
        machine.change("far", &[(IFLA_NET_NS_FD, &there)]),
        0,
        "a move",
    );
    expect(machine.names(), vec!["lo".to_string()], "the links left");
    let link = other.link("far");
    expect(link.attr(16, IFLA_ADDRESS), Some(mac.into()), "its MAC");
    expect(other.flags("far") & IFF_UP, 0, "its flags");
    expect(
        other.reaches(&other, "10.5.0.1", QUIET),
        false,
        "its address",
    );
}

/// Two machines with a wire between, interface `wire` of each.
fn wired() -> [Machine; 2] {
    let ends = [Machine::new(), Machine::new()];
    ends[0].join("wire", &ends[1], "wire");
    ends
}

fn vlans() {
    let ends = wired();
    let add = |end: &Machine, name: &str, id: u16, more: &[(u16, &[u8])]| {
        let lower = end.index("wire").to_ne_bytes();
        let more = [&[(IFLA_LINK, &lower[..])], more].concat();
        end.add("vlan", name, &[(VLAN_ID, &id.to_ne_bytes())], &more)
    };
    for (at, end) in ends.iter().enumerate() {
        for (name, id) in [("ten", 10), ("twenty", 20)] {
            expect(add(end, name, id, &[]), 0, "a VLAN");
            end.raise(name);
            end.address(name, &format!("10.{id}.0.{}/24", at + 1));
            end.address(name, &format!("fd{id}::{}/64", at + 1));
        }
    }
    let [one, two] = &ends;
    let link = one.link("ten");
    let (kind, data) = kind_of(&link);
    expect(kind, "vlan".into(), "the kind");
    let id = data.iter().find(|(kind, _)| *kind == VLAN_ID).unwrap();
    expect(&id.1[..2], &10u16.to_ne_bytes(), "the number");
    let index = one.index("wire") as u32;
    expect(word(&link, IFLA_LINK), Some(index), "what it stands on");
    let mac = one.link("wire").attr(16, IFLA_ADDRESS);
    expect(link.attr(16, IFLA_ADDRESS), mac, "its MAC");

    for address in ["10.10.0.2", "10.20.0.2", "fd10::2", "fd20::2"] {
        expect(one.reaches(two, address, SOON), true, address);
    }
    // They are links apart.
    two.address("twenty", "10.10.0.3/32");
    two.set("ipv4/conf/all/arp_ignore", 1);
    expect(
        one.reaches(two, "10.10.0.3", QUIET),
        false,
        "the other VLAN",
    );

    // Two within another: the tags nest.
    for (at, end) in ends.iter().enumerate() {
        let lower = end.index("ten").to_ne_bytes();
        let id = 30u16.to_ne_bytes();
        let made = end.add("vlan", "inner", &[(VLAN_ID, &id)], &[(IFLA_LINK, &lower)]);
        expect(made, 0, "a VLAN in a VLAN");
        end.raise("inner");
        end.address("inner", &format!("10.30.0.{}/24", at + 1));
    }
    expect(one.reaches(two, "10.30.0.2", SOON), true, "a tag in a tag");

    expect(add(one, "again", 10, &[]), -EEXIST, "a number taken");
    expect(add(one, "many", 4095, &[]), -ERANGE, "a number too high");
    let lower = one.index("wire").to_ne_bytes();
    expect(
        one.add("vlan", "bare", &[], &[(IFLA_LINK, &lower)]),
        -EINVAL,
        "no number",
    );
    let id = (VLAN_ID, &40u16.to_ne_bytes()[..]);
    expect(
        one.add("vlan", "bare", &[id], &[]),
        -EINVAL,
        "nothing to stand on",
    );
    let missing = 9999u32.to_ne_bytes();
    expect(
        one.add("vlan", "bare", &[id], &[(IFLA_LINK, &missing)]),
        -ENODEV,
        "nothing there",
    );
    let odd = (VLAN_PROTOCOL, &0x1234u16.to_be_bytes()[..]);
    let made = one.add("vlan", "bare", &[id, odd], &[(IFLA_LINK, &lower)]);
    expect(made, -EPROTONOSUPPORT, "no protocol of VLANs");
    let big = 1501u32.to_ne_bytes();
    expect(
        add(one, "big", 50, &[(IFLA_MTU, &big)]),
        -EINVAL,
        "a larger MTU",
    );
    expect(
        one.change("ten", &[(IFLA_MTU, &big)]),
        -ERANGE,
        "a larger MTU later",
    );

    // It follows the interface it stands on, unless it is loose.
    let loose = [LOOSE_BINDING.to_ne_bytes(), LOOSE_BINDING.to_ne_bytes()].concat();
    let data = [(VLAN_ID, &60u16.to_ne_bytes()[..]), (VLAN_FLAGS, &loose)];
    expect(
        one.add("vlan", "loose", &data, &[(IFLA_LINK, &lower)]),
        0,
        "a loose VLAN",
    );
    one.raise("loose");
    one.lower("wire");
    let is_down = |name| one.flags(name) & IFF_UP == 0;
    eventually("a VLAN on an interface down", || is_down("ten"));
    eventually("one on that", || is_down("inner"));
    expect(one.flags("loose") & IFF_UP, IFF_UP, "a loose one");
    let up = link_body(one.index("ten"), IFF_UP, IFF_UP);
    expect(
        one.ask(RTM_NEWLINK, 0, &up, &[]),
        -ENETDOWN,
        "a VLAN up alone",
    );
    one.raise("wire");
    eventually("the VLANs back", || one.runs("ten") && one.runs("inner"));
    expect(
        one.reaches(two, "10.10.0.2", SOON),
        true,
        "a VLAN that is back",
    );
    one.mtu("wire", 1300);
    eventually("its MTU", || word(&one.link("ten"), IFLA_MTU) == Some(1300));

    // And goes with it.
    expect(one.remove("wire"), 0, "the end of the wire");
    expect(one.names(), vec!["lo".to_string()], "what is left");
}

fn stations() {
    let ends = wired();
    let [one, two] = &ends;
    one.address("wire", "10.40.0.1/24");
    two.address("wire", "10.40.0.2/24");
    let lower = one.index("wire").to_ne_bytes();
    let guests = [Machine::new(), Machine::new()];
    for (at, guest) in guests.iter().enumerate() {
        let there = guest.fd().to_ne_bytes();
        let more = [(IFLA_LINK, &lower[..]), (IFLA_NET_NS_FD, &there)];
        let mode = (MACVLAN_MODE, &MODE_BRIDGE.to_ne_bytes()[..]);
        expect(one.add("macvlan", "own", &[mode], &more), 0, "a station");
        guest.raise("own");
        guest.address("own", &format!("10.40.0.{}/24", at + 3));
        eventually("its link", || guest.runs("own"));
    }
    expect(
        kind_of(&guests[0].link("own")).0,
        "macvlan".into(),
        "its kind",
    );
    let [left, right] = &guests;
    expect(
        left.reaches(right, "10.40.0.4", SOON),
        true,
        "from one to another",
    );
    expect(
        left.reaches(two, "10.40.0.2", SOON),
        true,
        "across the wire",
    );
    expect(two.reaches(left, "10.40.0.3", SOON), true, "and back");
    // Not the machine below them.
    expect(
        left.reaches(one, "10.40.0.1", QUIET),
        false,
        "the interface below",
    );
    let private = [(MACVLAN_MODE, &MODE_PRIVATE.to_ne_bytes()[..])];
    let private = nest(&private);
    let info = nest(&[(INFO_KIND, b"macvlan"), (INFO_DATA, &private)]);
    for guest in &guests {
        let code = guest.change("own", &[(IFLA_LINKINFO, &info)]);
        expect(code, 0, "a mode");
    }
    expect(
        left.reaches(right, "10.40.0.4", QUIET),
        false,
        "from one to another",
    );
    expect(
        left.reaches(two, "10.40.0.2", SOON),
        true,
        "across the wire",
    );

    // A port of a bridge has its frames taken already, and the other way
    // around.
    expect(one.add("bridge", "joint", &[], &[]), 0, "a bridge");
    expect(
        one.enslave("wire", "joint"),
        -EBUSY,
        "an interface with stations",
    );
    expect(one.remove("wire"), 0, "the end of the wire");
    expect(left.names(), vec!["lo".to_string()], "what is left");
    expect(one.flags("joint") & IFF_RUNNING, 0, "the bridge");
}

/// The neighbors in 10.0.0.0/8 that `machine` knows on interface `index`.
fn neighbors(machine: &Machine, index: i32) -> Vec<Vec<u8>> {
    let mut body = [0; 12];
    body[0] = AF_INET as u8;
    let request = Request::new(RTM_GETNEIGH, NLM_F_DUMP, 3, &body);
    let all = dump(&machine.netlink, request, RTM_NEWNEIGH, 3);
    all.iter()
        .filter(|entry| entry.body[4..8] == index.to_ne_bytes())
        .filter_map(|entry| entry.attr(12, NDA_DST))
        .filter(|address| address[0] == 10)
        .collect()
}

/// An interface that gets another address forgets its neighbors, even those
/// an administrator set, takes the VLANs along that have its address, and
/// tells its neighbors if `arp_notify` says so.
fn addresses() {
    let [one, two] = &wired();
    let (wire, far) = (one.index("wire"), two.index("wire"));
    one.address("wire", "10.0.0.1/24");
    two.address("wire", "10.0.0.2/24");
    let id = 10u16.to_ne_bytes();
    let lower = (IFLA_LINK, &wire.to_ne_bytes()[..]);
    expect(
        one.add("vlan", "ten", &[(VLAN_ID, &id)], &[lower]),
        0,
        "a VLAN",
    );
    one.raise("ten");
    let mut body = [0; 12];
    body[0] = AF_INET as u8;
    body[4..8].copy_from_slice(&wire.to_ne_bytes());
    body[8..10].copy_from_slice(&NUD_PERMANENT.to_ne_bytes());
    let entry = [
        (NDA_DST, &[10, 0, 0, 9][..]),
        (NDA_LLADDR, &[2, 0, 0, 0, 0, 9]),
    ];
    expect(
        one.ask(RTM_NEWNEIGH, NLM_F_CREATE, &body, &entry),
        0,
        "a neighbor",
    );
    expect(one.reaches(two, "10.0.0.2", SOON), true, "the other end");
    expect(neighbors(one, wire).len(), 2, "two neighbors");

    let heard = two.on(|| bound(SOCK_RAW, ETH_P_ARP, far));
    let announced = |mac: &[u8], wait| {
        let is_it = |frame: &[u8]| frame[22..32] == [mac, &[10, 0, 0, 1]].concat();
        receive_frame(&heard, wait, is_it).is_some()
    };
    let change = |mac: &[u8; 6]| {
        expect(one.change("wire", &[(IFLA_ADDRESS, mac)]), 0, "an address");
        expect(
            one.link("wire").attr(16, IFLA_ADDRESS),
            Some(mac.to_vec()),
            "it",
        );
        let followed = || one.link("ten").attr(16, IFLA_ADDRESS).as_deref() == Some(&mac[..]);
        eventually("the address of the VLAN", followed);
    };
    let [quiet, told] = [[2, 0, 0, 0, 1, 1], [2, 0, 0, 0, 1, 2]];
    change(&quiet);
    expect(
        neighbors(one, wire),
        Vec::<Vec<u8>>::new(),
        "what it still knows",
    );
    expect(
        announced(&quiet, 200),
        false,
        "an announcement nobody asked for",
    );
    one.set("ipv4/conf/wire/arp_notify", 1);
    change(&told);
    expect(announced(&told, 3000), true, "the announcement");
    expect(
        one.reaches(two, "10.0.0.2", SOON),
        true,
        "the other end after that",
    );
}

/// A link can be made again from what a report of it said, which is how the
/// tests of Docker put its bridge back.
fn again() {
    let machine = Machine::new();
    let told = [
        IFLA_ADDRESS,
        IFLA_MTU,
        IFLA_TXQLEN,
        IFLA_GROUP,
        IFLA_NUM_TX_QUEUES,
        IFLA_NUM_RX_QUEUES,
        IFLA_GSO_MAX_SEGS,
        IFLA_GSO_MAX_SIZE,
        IFLA_GRO_MAX_SIZE,
        IFLA_GSO_IPV4_MAX_SIZE,
        IFLA_GRO_IPV4_MAX_SIZE,
    ];
    for kind in ["bridge", "dummy"] {
        expect(machine.add(kind, "it", &[], &[]), 0, kind);
        let read = || {
            let link = machine.link("it");
            told.map(|what| link.attr(16, what).unwrap_or_else(|| panic!("no {what}")))
        };
        let first = read();
        expect(machine.remove("it"), 0, "its end");
        let same: Vec<_> = told
            .into_iter()
            .zip(first.iter().map(Vec::as_slice))
            .collect();
        expect(machine.add(kind, "it", &[], &same), 0, "the same again");
        expect(read(), first.clone(), "what it is like");
        expect(machine.change("it", &same), 0, "a change to the same");

        let much = [
            (IFLA_GSO_MAX_SEGS, 65536u32),
            (IFLA_GSO_MAX_SIZE, 8 * 65535 + 1),
            (IFLA_GRO_MAX_SIZE, 8 * 65535 + 1),
        ];
        for (what, value) in much {
            let asked = [(what, &value.to_ne_bytes()[..])];
            expect(machine.change("it", &asked), -EINVAL, "too much");
        }
        expect(read(), first, "what it is like after that");
        expect(machine.remove("it"), 0, "its end");
    }
}

fn main() {
    again();
    dummies();
    addresses();
    vlans();
    stations();
}
