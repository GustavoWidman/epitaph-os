//! Lists of a network's links, addresses, groups, routes, rules, neighbors,
//! connections and ruleset that are longer than what a receive takes at once:
//! each entry is there once. A change of such entries while a program reads
//! marks the list as interrupted and hides no other entry, and the list of a
//! set that goes ends with an error. Who deletes each connection that a list
//! names leaves none.

use std::collections::BTreeSet;
use std::fmt::Debug;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr, UdpSocket};
use std::os::fd::OwnedFd;

use cases::identity::expect;
use cases::namespaces::must;
use cases::net::recv;
use cases::netlink::*;
use cases::networks::Machine;
use cases::nftables::{
    self, count, in_state, Batch, ACCEPT, INET, INPUT, NETLINK_NETFILTER, NEW_CHAIN, NEW_ELEMENT,
    NEW_OBJECT, NEW_RULE,
};
use cases::raw::ENOENT;
use cases::turns::is_epitaph;

const RTM_DELNEIGH: u16 = 29;
const RTM_NEWRULE: u16 = 32;
const RTM_GETMULTICAST: u16 = 58;
const IFA_MULTICAST: u16 = 7;
const NLM_F_DUMP_INTR: u16 = 0x10;
const FRA_PRIORITY: u16 = 6;
const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
const NUD_PERMANENT: u16 = 0x80;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
/// Look the packet up in a table, and that table.
const FR_ACT_TO_TBL: u8 = 1;
const MAIN: u8 = 254;
/// The messages about connections: a new one, a request for them, and one that
/// deletes one.
const NEW_CONNECTION: u16 = 1 << 8;
const GET_CONNECTION: u16 = NEW_CONNECTION | 1;
const DELETE_CONNECTION: u16 = NEW_CONNECTION | 2;
/// `CTA_TUPLE_ORIG` with the bit of an attribute that holds others.
const ORIGINAL: u16 = 1;
const NESTED: u16 = 0x8000;
/// How much a receive takes.
const PAGE: usize = 4096;
/// How many objects there are of a kind.
const COUNT: u32 = 500;
/// The number of the first rule.
const FIRST: u32 = 1000;

/// The messages of type `kind` that answer a request for all, with
/// `after_first` done once the first of them are read.
fn list(kind: u16, body: &[u8], after_first: impl FnOnce()) -> Vec<Message> {
    let get = Request::new((kind & !3) + 2, NLM_F_DUMP, 1, body);
    let (found, status) = answers(&open(0), get, kind, after_first);
    expect(status, 0, "the status of a list");
    found
}

/// The messages of the next part of a list.
fn part(socket: &OwnedFd) -> Vec<Message> {
    let mut bytes = [0; PAGE];
    let length = must(recv(socket, &mut bytes, 0), "a part");
    parse(&bytes[..length])
}

/// The messages of type `kind` that answer `request`, and the status that
/// ends them.
fn answers(
    socket: &OwnedFd,
    request: Request,
    kind: u16,
    after_first: impl FnOnce(),
) -> (Vec<Message>, i32) {
    request.send(socket);
    let mut found = part(socket);
    after_first();
    let mut receives = 1;
    while found.last().is_some_and(|message| message.kind == kind) {
        found.extend(part(socket));
        receives += 1;
    }
    let last = found.pop().expect("an end");
    expect(last.kind, NLMSG_DONE, "how a list ends");
    assert!(receives > 1, "a list in {receives} parts");
    let status = last.body.first_chunk().expect("a status");
    (found, i32::from_ne_bytes(*status))
}

/// Fails unless `found` has each of `wanted` once.
fn check<T: Ord + Copy + Debug>(what: &str, found: &[T], wanted: impl Iterator<Item = T>) {
    let each: BTreeSet<T> = found.iter().copied().collect();
    expect(each.len(), found.len(), &format!("{what} in the list"));
    let missing: Vec<T> = wanted.filter(|one| !each.contains(one)).collect();
    expect(missing, Vec::new(), &format!("{what} that it misses"));
}

fn number(message: &Message, fixed: usize, kind: u16) -> Option<u32> {
    let bytes = message.attr(fixed, kind)?;
    Some(u32::from_be_bytes(bytes.try_into().ok()?))
}

fn links() {
    let machine = Machine::new();
    let name = |number: u32| format!("lan{number}");
    for number in 0..COUNT {
        expect(machine.add("dummy", &name(number), &[], &[]), 0, "a link");
    }
    // Of those that the first part has.
    let gone = 1;
    let found = machine.on(|| {
        list(RTM_NEWLINK, &ifinfomsg(0), || {
            expect(machine.remove(&name(gone)), 0, "one less");
        })
    });
    let number = |message: &Message| -> Option<u32> {
        let name = String::from_utf8(message.attr(16, IFLA_IFNAME)?).ok()?;
        name.trim_end_matches('\0')
            .strip_prefix("lan")?
            .parse()
            .ok()
    };
    let numbers: Vec<u32> = found.iter().filter_map(number).collect();
    check(
        "links",
        &numbers,
        (0..COUNT).filter(|&number| number != gone),
    );
    let marked = found.iter().any(|m| m.flags & NLM_F_DUMP_INTR != 0);
    expect(marked, true, "a list that changed says so");
}

fn others() {
    let machine = Machine::new();
    expect(machine.add("dummy", "lan", &[], &[]), 0, "an interface");
    machine.raise("lan");
    let of = |first: u32| (0..COUNT).map(move |number| Ipv4Addr::from(first + number));
    let (own, far) = (0x0a00_0001, 0x0a01_0000);
    for (address, to) in of(own).zip(of(far)) {
        machine.address("lan", &format!("{address}/8"));
        machine.route(&to.to_string(), "10.200.0.1");
    }
    // For a part after the two that may be ready before a change.
    for address in own + COUNT..own + 3 * COUNT {
        machine.address("lan", &format!("{}/8", Ipv4Addr::from(address)));
    }
    for priority in FIRST..FIRST + COUNT {
        let body = [AF_INET, 0, 0, 0, MAIN, 0, 0, FR_ACT_TO_TBL, 0, 0, 0, 0];
        let more = [(FRA_PRIORITY, &priority.to_ne_bytes()[..])];
        let made = machine.ask(RTM_NEWRULE, NLM_F_CREATE, &body, &more);
        expect(made, 0, "a rule");
    }
    let index = machine.index("lan");
    let near = 0x0a02_0000;
    for address in of(near) {
        let mut body = vec![AF_INET, 0, 0, 0];
        body.extend(index.to_ne_bytes());
        body.extend(NUD_PERMANENT.to_ne_bytes());
        body.extend([0, 0]);
        let (to, mac) = (address.octets(), [2, 0, 0, 0, 0, 1]);
        let more = [(NDA_DST, &to[..]), (NDA_LLADDR, &mac[..])];
        let made = machine.ask(RTM_NEWNEIGH, NLM_F_CREATE, &body, &more);
        expect(made, 0, "a neighbor");
    }
    machine.on(|| {
        for (what, kind, body, fixed, attribute, first) in [
            ("addresses", RTM_NEWADDR, &[0; 8][..], 8, IFA_LOCAL, own),
            ("neighbors", RTM_NEWNEIGH, &[0; 12], 12, NDA_DST, near),
        ] {
            let found = list(kind, body, || {});
            let all = found.iter().filter_map(|m| number(m, fixed, attribute));
            let all: Vec<u32> = all.collect();
            check(what, &all, first..first + COUNT);
        }
        // Linux goes on by the number of entries, and misses one.
        if is_epitaph() {
            let mut body = vec![AF_INET, 0, 0, 0];
            body.extend(index.to_ne_bytes());
            body.extend([0; 4]);
            let to = [(NDA_DST, &Ipv4Addr::from(near).octets()[..])];
            let found = list(RTM_NEWNEIGH, &[0; 12], || {
                expect(machine.ask(RTM_DELNEIGH, 0, &body, &to), 0, "one less");
            });
            let all = found.iter().filter_map(|m| number(m, 12, NDA_DST));
            let all: Vec<u32> = all.collect();
            check("neighbors", &all, near + 1..near + COUNT);
        }
        let is_marked = |after_first: &dyn Fn()| {
            let found = list(RTM_NEWADDR, &[AF_INET, 0, 0, 0, 0, 0, 0, 0], after_first);
            found.iter().any(|m| m.flags & NLM_F_DUMP_INTR != 0)
        };
        let route = || machine.route("10.3.0.1", "10.200.0.1");
        expect(is_marked(&route), false, "addresses with one more route");
        let address = || machine.address("lan", "10.3.0.2/32");
        expect(is_marked(&address), true, "addresses with one more");
        let found = list(RTM_NEWROUTE, &rtmsg(0, 0), || {});
        // Others came with the addresses.
        let to = |message: &Message| number(message, 12, RTA_DST);
        let to = found.iter().filter_map(to);
        let to: Vec<u32> = to.filter(|to| (far..far + COUNT).contains(to)).collect();
        check("routes", &to, far..far + COUNT);
        let found = list(RTM_NEWRULE, &[0; 12], || {});
        let priority = |message: &Message| -> Option<u32> {
            let bytes = message.attr(12, FRA_PRIORITY)?;
            Some(u32::from_ne_bytes(bytes.try_into().ok()?))
        };
        let all = found.iter().filter_map(priority);
        let all: Vec<u32> = all.filter(|one| *one < FIRST + COUNT).collect();
        check("rules", &all, FIRST..FIRST + COUNT);
    });
}

/// The groups of an interface with many addresses, each of which has one.
fn groups() {
    let (machine, other) = (Machine::new(), Machine::new());
    machine.join("lan", &other, "lan");
    let of = |number: u32| Ipv6Addr::from((0xfd00 << 112) + u128::from(number));
    for number in 1..=COUNT {
        machine.address("lan", &format!("{}/64", of(number)));
    }
    machine.in_groups_of("lan", COUNT as usize);
    // The messages have the type of the request.
    let kind = RTM_GETMULTICAST;
    let get = Request::new(kind, NLM_F_DUMP, 1, &[AF_INET6, 0, 0, 0, 0, 0, 0, 0]);
    let (found, status) = machine.on(|| answers(&open(0), get, kind, || {}));
    expect(status, 0, "the groups");
    let solicited = u128::from(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 1, 0xff00, 0));
    let lan = machine.index("lan").to_ne_bytes();
    let number = |message: &Message| -> Option<u32> {
        // The loopback interface has an address as well.
        if message.body[4..8] != lan {
            return None;
        }
        let group: [u8; 16] = message.attr(8, IFA_MULTICAST)?.try_into().ok()?;
        (u128::from_be_bytes(group) ^ solicited).try_into().ok()
    };
    let numbers = found.iter().filter_map(number);
    // The address that the interface has by itself has one as well.
    let numbers: Vec<u32> = numbers.filter(|&number| number <= COUNT).collect();
    check("groups", &numbers, 1..=COUNT);
}

/// The number in a name of the ruleset.
fn named(message: &Message, kind: u16) -> Option<u32> {
    let name = String::from_utf8(message.attr(4, kind)?).ok()?;
    name.trim_end_matches('\0').strip_prefix("n")?.parse().ok()
}

fn ruleset() {
    const ELEMENTS: u32 = 6000;
    let machine = Machine::new();
    let name = |number: u32| format!("n{number}");
    Batch::new().table().set("numbers").load(&machine);
    for first in (0..COUNT).step_by(50) {
        let some = first..first + 50;
        let counters = some.clone().fold(Batch::new(), |batch, number| {
            batch.counter(&name(number)).chain(&name(number))
        });
        counters.load(&machine);
        let rules = some.fold(Batch::new(), |batch, number| {
            // So long that the kernel lists them in more parts than the two
            // that it may have ready.
            let counts = [(); 5].map(|()| count(&name(number)));
            batch.rule(&name(number), &counts)
        });
        rules.load(&machine);
    }
    for first in (0..ELEMENTS).step_by(1000) {
        let numbers = Batch::new().numbers("numbers", first..first + 1000);
        numbers.load(&machine);
    }
    let get = |kind: u16| {
        let kind = nftables::SUBSYSTEM | (kind + 1);
        Request::new(kind, NLM_F_DUMP, 1, &[INET, 0, 0, 0])
    };
    let list = |kind: u16, request: Request, after_first: &dyn Fn()| {
        let socket = machine.on(|| open_of(NETLINK_NETFILTER, 0));
        let kind = nftables::SUBSYSTEM | kind;
        answers(&socket, request, kind, after_first)
    };
    for (what, kind, attribute) in [
        ("chains", NEW_CHAIN, 3),
        ("rules", NEW_RULE, 2),
        ("objects", NEW_OBJECT, 2),
    ] {
        let (found, status) = list(kind, get(kind), &|| {});
        expect(status, 0, what);
        let all: Vec<u32> = found.iter().filter_map(|m| named(m, attribute)).collect();
        check(what, &all, 0..COUNT);
    }

    let (found, _) = list(NEW_RULE, get(NEW_RULE), &|| {
        Batch::new().chain("late").load(&machine);
    });
    let all: Vec<u32> = found.iter().filter_map(|m| named(m, 2)).collect();
    check("rules", &all, 0..COUNT);
    let marked = found.iter().any(|m| m.flags & NLM_F_DUMP_INTR != 0);
    expect(marked, true, "a ruleset that changed says so");

    // Linux goes on by the number of chains, and misses one.
    if is_epitaph() {
        let (found, _) = list(NEW_CHAIN, get(NEW_CHAIN), &|| {
            let first = Batch::new().flush("n0").forget_chain("n0");
            first.load(&machine);
        });
        let all: Vec<u32> = found.iter().filter_map(|m| named(m, 3)).collect();
        check("chains", &all, 1..COUNT);
    }

    let elements = || {
        let get = get(NEW_ELEMENT);
        get.attr(1, b"tests\0").attr(2, b"numbers\0")
    };
    let (found, status) = list(NEW_ELEMENT, elements(), &|| {});
    expect(status, 0, "the elements");
    let all: Vec<u32> = found.iter().flat_map(numbers).collect();
    check("elements", &all, 0..ELEMENTS);
    let (_, status) = list(NEW_ELEMENT, elements(), &|| {
        Batch::new().forget_set("numbers").load(&machine);
    });
    expect(status, -ENOENT, "the elements of a set that went");
}

/// The numbers in a message with elements, each a list of attributes with a
/// key, which has a value.
fn numbers(message: &Message) -> Vec<u32> {
    let within = |body: Vec<u8>| Message {
        body,
        ..message.clone()
    };
    let elements = message
        .attr(4, 3)
        .map_or(Vec::new(), |list| within(list).attrs(0));
    let number = |(_, element): (u16, Vec<u8>)| {
        let key = within(element).attr(0, 1)?;
        let value = within(key).attr(0, 1)?;
        Some(u32::from_be_bytes(value.try_into().ok()?))
    };
    elements.into_iter().filter_map(number).collect()
}

/// The body of a message about connections of IPv4.
const OF_IPV4: [u8; 4] = [AF_INET, 0, 0, 0];

/// Reads the list of `count` connections, and deletes those of each part
/// before it reads the next one, as `conntrack -D` does.
fn connections(count: u32) {
    let machine = Machine::new();
    let known = [in_state(!0), nftables::count("known")];
    let table = Batch::new().table().counter("known");
    let table = table.base("in", ("filter", INPUT, 0), ACCEPT);
    table.rule("in", &known).load(&machine);
    machine.set("netfilter/nf_conntrack_udp_timeout", 600);
    let list = |seen: &mut dyn FnMut(&[Message])| {
        let socket = open_of(NETLINK_NETFILTER, 0);
        Request::new(GET_CONNECTION, NLM_F_DUMP, 1, &OF_IPV4).send(&socket);
        loop {
            let mut messages = part(&socket);
            let is_over = messages.last().is_some_and(|m| m.kind != NEW_CONNECTION);
            let end = is_over.then(|| messages.pop().unwrap());
            seen(&messages);
            if let Some(end) = end {
                break expect(end.kind, NLMSG_DONE, "how the connections end");
            }
        }
    };
    machine.on(|| {
        let sink = must(UdpSocket::bind("0.0.0.0:9"), "a socket");
        let socket = must(UdpSocket::bind("127.0.0.1:0"), "a socket");
        for number in 0..count {
            let to = Ipv4Addr::from(0x7f01_0000 + number);
            must(socket.send_to(b"?", (to, 9)), "a datagram");
        }
        drop(sink);
        let deletes = open_of(NETLINK_NETFILTER, 0);
        let mut listed = 0;
        list(&mut |messages| {
            for message in messages {
                let original = message.attr(4, ORIGINAL).expect("a connection");
                let delete = Request::new(DELETE_CONNECTION, NLM_F_ACK, 2, &OF_IPV4);
                let delete = delete.attr(ORIGINAL | NESTED, &original);
                let code = ask(&deletes, delete, DELETE_CONNECTION, 2);
                expect(code, 0, "a connection less");
            }
            listed += messages.len() as u32;
        });
        expect(listed, count, "the connections in a list");
        let mut left = 0;
        list(&mut |messages| left += messages.len());
        expect(left, 0, "the connections that are left");
    });
}

/// Runs `body` with room for that many connections.
fn with_room_for(count: u32, body: impl FnOnce()) {
    let path = "/proc/sys/net/netfilter/nf_conntrack_max";
    let old = must(fs::read_to_string(path), path);
    let most: u32 = must(old.trim().parse(), path);
    must(fs::write(path, most.max(count).to_string()), path);
    body();
    must(fs::write(path, old.trim()), path);
}

fn main() {
    links();
    others();
    groups();
    ruleset();
    with_room_for(1 << 16, || {
        connections(8000);
        connections(40_000);
    });
}
