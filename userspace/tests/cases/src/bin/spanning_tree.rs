//! Bridges that speak the spanning tree protocol and are joined in a ring:
//! they agree on a root and close one end, and open it when the root says
//! nothing any more. What others on a link say cannot stop them.

use std::ops::Range;
use std::os::fd::OwnedFd;
use std::thread;
use std::time::{Duration, Instant};

use cases::identity::expect;
use cases::namespaces::must;
use cases::net::{send, IFF_RUNNING, SOCK_RAW};
use cases::netlink::*;
use cases::networks::*;
use cases::packet::bound;

const BR_FORWARD_DELAY: u16 = 1;
const BR_HELLO_TIME: u16 = 2;
const BR_MAX_AGE: u16 = 3;
const BR_AGEING_TIME: u16 = 4;
const BR_STP_STATE: u16 = 5;
const BR_PRIORITY: u16 = 6;
const BR_ROOT_ID: u16 = 10;
const BR_BRIDGE_ID: u16 = 11;
const BR_ROOT_PORT: u16 = 12;
const BR_ROOT_PATH_COST: u16 = 13;
const BR_TOPOLOGY_CHANGE: u16 = 14;
const BR_HELLO_TIMER: u16 = 16;

const PORT_STATE: u16 = 1;
const PORT_COST: u16 = 3;
const PORT_GUARD: u16 = 5;
const PORT_PROTECT: u16 = 6;
const PORT_BRIDGE_ID: u16 = 14;
const PORT_FORWARD_TIMER: u16 = 22;

const DISABLED: u8 = 0;
const LISTENING: u8 = 1;
const FORWARDING: u8 = 3;
const BLOCKING: u8 = 4;

const EBUSY: i32 = 16;
const ETH_P_802_2: u16 = 4;

const SOON: Duration = Duration::from_secs(3);
const QUIET: Duration = Duration::from_millis(100);

/// The payload of a frame that carries the best configuration there is, with
/// the root and the cost of the way to it at these places.
const BEST: [u8; 38] = [
    0x42, 0x42, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x80,
    1, 0, 0, 6, 0, 1, 0, 2, 0,
];

const BEST_ROOT: Range<usize> = 8..16;
const BEST_COST: Range<usize> = 16..20;

/// A bridge `br` on a machine of its own, that speaks if `speaks` says so. It
/// forgets soon where a station is: Linux looks for old ones only that often,
/// also after the tree changed.
fn bridge(priority: u16, speaks: bool) -> Machine {
    let machine = Machine::new();
    let data = [
        (BR_FORWARD_DELAY, &200u32.to_ne_bytes()[..]),
        (BR_HELLO_TIME, &100u32.to_ne_bytes()),
        (BR_MAX_AGE, &600u32.to_ne_bytes()),
        (BR_AGEING_TIME, &300u32.to_ne_bytes()),
        (BR_STP_STATE, &u32::from(speaks).to_ne_bytes()),
        (BR_PRIORITY, &priority.to_ne_bytes()),
    ];
    expect(machine.add("bridge", "br", &data, &[]), 0, "a bridge");
    machine.raise("br");
    machine
}

fn join(one: &Machine, port: &str, other: &Machine, its: &str) {
    one.join(port, other, its);
    expect(one.enslave(port, "br"), 0, "a port");
    expect(other.enslave(its, "br"), 0, "a port");
}

/// What `IFLA_INFO_DATA` or `IFLA_INFO_SLAVE_DATA` of a link has as `kind`.
fn told(machine: &Machine, name: &str, info: u16, kind: u16) -> Vec<u8> {
    let within = |body: Vec<u8>, kind| {
        let nested = Message {
            kind: 0,
            flags: 0,
            seq: 0,
            body,
        };
        nested.attr(0, kind).expect("an attribute")
    };
    let linkinfo = machine.link(name).attr(16, IFLA_LINKINFO);
    within(within(linkinfo.expect("its kind"), info), kind)
}

fn of_bridge(machine: &Machine, kind: u16) -> Vec<u8> {
    told(machine, "br", INFO_DATA, kind)
}

fn number(bytes: &[u8]) -> u64 {
    let mut whole = [0; 8];
    whole[..bytes.len()].copy_from_slice(bytes);
    u64::from_le_bytes(whole)
}

fn state(machine: &Machine, port: &str) -> u8 {
    told(machine, port, INFO_SLAVE_DATA, PORT_STATE)[0]
}

fn set_port(machine: &Machine, port: &str, setting: u16, value: &[u8]) -> i32 {
    let data = nest(&[(setting, value)]);
    let info = nest(&[(INFO_SLAVE_DATA, &data)]);
    machine.change(port, &[(IFLA_LINKINFO, &info)])
}

fn set_bridge(machine: &Machine, setting: u16, value: &[u8]) -> i32 {
    let data = nest(&[(setting, value)]);
    let info = nest(&[(INFO_KIND, b"bridge"), (INFO_DATA, &data)]);
    machine.change("br", &[(IFLA_LINKINFO, &info)])
}

/// Three bridges in a ring, the first of which is to be the root, with a host at
/// the second and at the third.
struct Ring {
    bridges: [Machine; 3],
    hosts: [Machine; 2],
}

impl Ring {
    fn new() -> Self {
        Self {
            bridges: [0x1000, 0x2000, 0x3000].map(|priority| bridge(priority, true)),
            hosts: [Machine::new(), Machine::new()],
        }
    }

    fn close(&self) {
        let [root, second, third] = &self.bridges;
        for (at, (bridge, host)) in [second, third].into_iter().zip(&self.hosts).enumerate() {
            bridge.join("host", host, "up");
            expect(bridge.enslave("host", "br"), 0, "a port");
            host.address("up", &format!("10.3.0.{}/24", at + 1));
        }
        join(root, "a", second, "a");
        join(second, "b", third, "b");
        join(third, "c", root, "c");
    }

    fn passes(&self) -> bool {
        self.hosts[0].reaches(&self.hosts[1], "10.3.0.2", SOON)
    }
}

fn forwards(machine: &Machine, port: &str) -> bool {
    state(machine, port) == FORWARDING
}

/// They agree on a tree, and open its ports.
fn ring() {
    let ring = Ring::new();
    let [root, second, third] = &ring.bridges;
    let news = root.on(|| open(RTMGRP_LINK));
    ring.close();

    // No port forwards before it has listened and learned.
    let start = Instant::now();
    eventually("a port that listens", || state(root, "a") == LISTENING);
    expect(root.flags("br") & IFF_RUNNING, 0, "a link of the bridge");
    let left = told(root, "a", INFO_SLAVE_DATA, PORT_FORWARD_TIMER);
    expect((1..=200).contains(&number(&left)), true, "until it learns");
    eventually("the ring", || {
        let open = [(root, "a"), (root, "c"), (second, "a"), (second, "b")];
        open.iter().all(|&(machine, port)| forwards(machine, port)) && forwards(third, "c")
    });
    expect(start.elapsed() >= SOON, true, "a while");
    expect(root.runs("br"), true, "a link of the bridge");
    // Who listens is told of it, with what the tree is by then.
    let runs = |news: &Message| {
        let flags = u32::from_ne_bytes(news.body[8..12].try_into().unwrap());
        let name = news.attr(16, IFLA_IFNAME);
        name.is_some_and(|name| name == b"br\0") && flags & IFF_RUNNING != 0
    };
    while !receive(&news).iter().any(runs) {}

    // The end that would close it is blocked: that of the bridge that is
    // the last by its name, on the link between those that are not the root.
    expect(state(third, "b"), BLOCKING, "the end that is closed");
    let id = of_bridge(root, BR_BRIDGE_ID);
    expect(id[..2].to_vec(), vec![0x10, 0], "the name of the root");
    for bridge in &ring.bridges {
        expect(of_bridge(bridge, BR_ROOT_ID), id.clone(), "the root");
    }
    let its = of_bridge(second, BR_BRIDGE_ID);
    let there = told(third, "b", INFO_SLAVE_DATA, PORT_BRIDGE_ID);
    expect(there, its, "who speaks there");
    // A veth is a link of 10 Gb/s, which costs 2.
    let cost = |bridge| number(&of_bridge(bridge, BR_ROOT_PATH_COST));
    expect((cost(root), cost(third)), (0, 2), "the way to the root");
    let port = |bridge| number(&of_bridge(bridge, BR_ROOT_PORT));
    expect((port(root), port(third)), (0, 3), "the port to the root");
    expect(
        number(&of_bridge(root, BR_HELLO_TIMER)) <= 100,
        true,
        "until it speaks",
    );

    expect(ring.passes(), true, "from host to host");
    let refused = set_port(third, "b", PORT_STATE, &[FORWARDING]);
    expect(refused, -EBUSY, "a port that is opened by hand");
}

/// The root says nothing any more, and its links are still there. The others
/// take six seconds to notice, in which they open the ports of its tree.
fn silent_root() {
    let ring = Ring::new();
    let [root, second, third] = &ring.bridges;
    ring.close();
    let id = of_bridge(root, BR_BRIDGE_ID);
    let its = of_bridge(second, BR_BRIDGE_ID);
    eventually("a tree", || {
        let agree = |bridge| of_bridge(bridge, BR_ROOT_ID) == id;
        agree(second) && agree(third) && state(third, "b") == BLOCKING
    });
    root.lower("br");
    let silent = Instant::now();
    eventually("the way by the root", || {
        forwards(second, "a") && forwards(second, "b") && forwards(third, "c")
    });
    while of_bridge(third, BR_ROOT_ID) != its {
        expect(silent.elapsed() < 3 * SOON, true, "another root in time");
        thread::sleep(Duration::from_millis(10));
    }
    eventually("the other way", || forwards(third, "b"));
    let changes = || of_bridge(second, BR_TOPOLOGY_CHANGE) == [1];
    expect(changes(), true, "a tree that changes");
    expect(ring.passes(), true, "from host to host");
}

/// What somebody else on the link of a port says.
fn strangers() {
    let middle = bridge(0x8000, true);
    let stranger = Machine::new();
    let hosts = [Machine::new(), Machine::new()];
    for (at, host) in hosts.iter().enumerate() {
        let port = format!("p{at}");
        middle.join(&port, host, "up");
        expect(middle.enslave(&port, "br"), 0, "a port");
        host.address("up", &format!("10.4.0.{}/24", at + 1));
    }
    middle.join("p2", &stranger, "up");
    expect(middle.enslave("p2", "br"), 0, "a port");
    let own = of_bridge(&middle, BR_BRIDGE_ID);
    let root = || of_bridge(&middle, BR_ROOT_ID);
    eventually("the bridge", || {
        (0..3).all(|at| state(&middle, &format!("p{at}")) == FORWARDING)
    });

    let wire = stranger.on(|| bound(SOCK_RAW, ETH_P_802_2, stranger.index("up")));
    say(&wire, &BEST);
    eventually("a better root", || root() == BEST[BEST_ROOT]);
    // It is too far off for a port that is not to lead there.
    let protect = |on| set_port(&middle, "p2", PORT_PROTECT, &[on]);
    expect(protect(1), 0, "a port that is no way to the root");
    // Linux looks at that when it hears something by the port.
    eventually("the bridge as the root", || {
        say(&wire, &BEST);
        root() == own
    });
    eventually("a port that waits", || state(&middle, "p2") != FORWARDING);
    expect(root(), own.clone(), "the root");
    expect(protect(0), 0, "a port like others");

    // Many, and nonsense: the others go on, and hear at most a few.
    let mut frame = BEST;
    for count in 0..20_000u32 {
        frame[BEST_COST].copy_from_slice(&(20_000 - count).to_be_bytes());
        frame[34] = count as u8;
        say(&wire, &frame[..if count % 7 == 0 { 7 } else { 38 }]);
    }
    let reaches = |wait| hosts[0].reaches(&hosts[1], "10.4.0.2", wait);
    expect(reaches(SOON), true, "from host to host");

    // A port where no bridge is to be.
    expect(
        set_port(&middle, "p2", PORT_GUARD, &[1]),
        0,
        "a port that is guarded",
    );
    say(&wire, &BEST);
    eventually("a port that is closed", || state(&middle, "p2") == DISABLED);
    eventually("the bridge as the root", || root() == own);
    expect(reaches(SOON), true, "from host to host");
}

/// The protocol comes and goes on a bridge that forwards.
fn switched() {
    let middle = bridge(0x8000, false);
    let hosts = [Machine::new(), Machine::new()];
    for (at, host) in hosts.iter().enumerate() {
        let port = format!("p{at}");
        middle.join(&port, host, "up");
        expect(middle.enslave(&port, "br"), 0, "a port");
        host.address("up", &format!("10.5.0.{}/24", at + 1));
    }
    let reaches = |wait| hosts[0].reaches(&hosts[1], "10.5.0.2", wait);
    expect(reaches(SOON), true, "from host to host");
    let delay = |time: u32| set_bridge(&middle, BR_FORWARD_DELAY, &time.to_ne_bytes());
    let speak = |on: u32| set_bridge(&middle, BR_STP_STATE, &on.to_ne_bytes());
    expect(delay(0), 0, "no delay");
    expect(speak(7), 0, "the protocol");
    expect(
        number(&of_bridge(&middle, BR_STP_STATE)),
        1,
        "that it is on",
    );
    let shown = number(&of_bridge(&middle, BR_FORWARD_DELAY));
    expect(shown, 200, "the least delay");
    expect(delay(199), -ERANGE, "less than that");
    expect(state(&middle, "p0"), FORWARDING, "a port that forwarded");
    expect(reaches(SOON), true, "from host to host");
    let cost = |value: u32| set_port(&middle, "p0", PORT_COST, &value.to_ne_bytes());
    expect(cost(65536), -ERANGE, "a cost");
    expect(cost(65535), 0, "a cost");

    // A port that comes later waits its time.
    middle.lower("p0");
    middle.raise("p0");
    eventually("a port that listens", || state(&middle, "p0") == LISTENING);
    expect(reaches(QUIET), false, "from host to host");
    expect(speak(0), 0, "no protocol");
    eventually("a port that forwards", || {
        state(&middle, "p0") == FORWARDING
    });
    expect(delay(0), 0, "no delay");
    expect(reaches(SOON), true, "from host to host");
}

/// Sends `payload` on the link of `wire` to the group address of bridges, with
/// its length in place of an ethertype.
fn say(wire: &OwnedFd, payload: &[u8]) {
    let mut frame = vec![1, 0x80, 0xc2, 0, 0, 0, 2, 0, 0, 0, 0, 1];
    frame.extend((payload.len() as u16).to_be_bytes());
    frame.extend(payload);
    frame.resize(60, 0);
    must(send(wire, &frame, 0), "a frame");
}

const PARTS: [(&str, fn()); 4] = [
    ("ring", ring),
    ("silent_root", silent_root),
    ("strangers", strangers),
    ("switched", switched),
];

/// Each part waits for seconds.
fn main() {
    at_once(&PARTS);
}
