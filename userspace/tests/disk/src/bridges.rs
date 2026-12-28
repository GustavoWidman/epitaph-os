//! Interfaces that are made of others: a bridge with a spanning tree, whose
//! ports are tunnels that this program has open, a dummy, and a VLAN and a
//! macvlan on a further tunnel. A port that began anew would pass nothing for
//! as long as its bridge waits before it forwards, which is longer than a look
//! takes, and a bridge with an empty table would send a frame everywhere.

use std::net::Ipv4Addr;
use std::ops::RangeInclusive;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::expect;
use cases::net::AF_INET;
use cases::netlink::*;
use cases::networks::*;
use cases::packet::{ETH_P_IP, ETH_P_TEST};
use cases::raw::EAGAIN;
use cases::tunnel::{ping, Tunnel, IFF_NO_PI, IFF_TAP};

const BR_FORWARD_DELAY: u16 = 1;
const BR_HELLO_TIME: u16 = 2;
const BR_MAX_AGE: u16 = 3;
const BR_AGEING_TIME: u16 = 4;
const BR_STP_STATE: u16 = 5;
/// Whether the bridge tells of a change in the tree, and how long it still
/// does.
const BR_TOPOLOGY_CHANGE: u16 = 14;
const BR_TOPOLOGY_CHANGE_TIMER: u16 = 18;
/// From `IFLA_BR_TOPOLOGY_CHANGE` to `IFLA_BR_GC_TIMER`: the timers, and what
/// ends with one.
const BR_TIMERS: RangeInclusive<u16> = 14..=19;
const PORT_STATE: u16 = 1;
/// From `IFLA_BRPORT_MESSAGE_AGE_TIMER` to `IFLA_BRPORT_HOLD_TIMER`.
const PORT_TIMERS: RangeInclusive<u16> = 21..=23;
const LEARNING: u8 = 2;
const FORWARDING: u8 = 3;
const VLAN_ID: u16 = 1;
const MACVLAN_MODE: u16 = 1;
const MODE_BRIDGE: u32 = 4;

const AF_BRIDGE: u8 = 7;
const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
const NDA_CACHEINFO: u16 = 3;
const NTF_MASTER: u8 = 4;
const NUD_PERMANENT: u16 = 0x80;

const BRIDGE: &str = "br-own";
const DUMMY: &str = "dummy-own";
const VLAN: &str = "vlan-own";
const MACVLAN: &str = "macvlan-own";
const BELOW: &str = "below";
const PORTS: [&str; 3] = ["port-a", "port-b", "port-c"];
/// The port behind which a station was heard, and the one behind which an
/// administrator said that one is.
const LEARNED: usize = 1;
const STATIC: usize = 2;

type Mac = [u8; 6];

const EVERYBODY: Mac = [0xff; 6];
/// Where bridges say hello.
const ALL_BRIDGES: Mac = [1, 0x80, 0xc2, 0, 0, 0];
const OF_BRIDGE: Mac = [2, 0, 0, 0, 0x20, 1];
const OF_MACVLAN: Mac = [2, 0, 0, 0, 0x20, 2];
/// Who asks from the far end of a tunnel.
const FAR: Mac = [2, 0, 0, 0, 0x21, 0];
/// Who is behind each port besides.
const STATIONS: [Mac; 3] = [
    [2, 0, 0, 0, 0x22, 0],
    [2, 0, 0, 0, 0x22, 1],
    [2, 0, 0, 0, 0x22, 2],
];
const TAG: u16 = 20;
const MTU: u32 = 1450;

/// Hundredths of a second, as a bridge has its times.
const SHORT_DELAY: u32 = 200;
const DELAY: u32 = 1500;
const HELLO: u32 = 100;
/// As a port begins to forward, a bridge forgets stations after the forward
/// delay already, and does so for this long and the delay. That has to be over
/// before a station is as old.
const MAX_AGE: u32 = 600;
/// So long that no station is forgotten while the test runs.
const AGEING: u32 = 360_000;

/// How far the age of a station may be from what this program counts.
const APART: Duration = Duration::from_secs(5);
/// The same for the end of a change in the tree.
const SLACK: Duration = Duration::from_secs(2);

/// The address of the machine in the network `10.8.net`, and the one that
/// asks from there.
fn ends(net: u8) -> [Ipv4Addr; 2] {
    [1, 2].map(|end| Ipv4Addr::new(10, 8, net, end))
}

/// The machine's networks, of which nothing is open after it. While `/proc` is
/// mounted.
fn on_machine<T>(ask: impl FnOnce(&Machine) -> T) -> T {
    ask(&Machine::of(1))
}

fn framed(to: Mac, from: Mac, tag: Option<u16>, kind: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = [to, from].concat();
    if let Some(tag) = tag {
        frame.extend(0x8100u16.to_be_bytes());
        frame.extend(tag.to_be_bytes());
    }
    frame.extend(kind.to_be_bytes());
    frame.extend(payload);
    frame
}

fn send(tunnel: &Tunnel, frame: &[u8]) {
    expect(tunnel.write(frame), Ok(frame.len()), "a frame");
}

/// Waits for a frame that `wanted` takes. Others are passed over.
fn hear(tunnel: &Tunnel, what: &str, wanted: impl Fn(&[u8]) -> bool) {
    eventually(what, || match tunnel.read() {
        Ok(frame) => wanted(&frame),
        Err(EAGAIN) => false,
        Err(error) => fail(format!("{what}: error {error}")),
    });
}

/// `to` answers a ping that comes by `tunnel` for the station `mac`.
fn answers(tunnel: &Tunnel, tag: Option<u16>, mac: Mac, from: Ipv4Addr, to: Ipv4Addr) {
    let asked = ping((from, to), 7);
    send(tunnel, &framed(mac, FAR, tag, ETH_P_IP, &asked));
    let header = framed(FAR, mac, tag, ETH_P_IP, &[]);
    let what = format!("the answer of {to}");
    hear(tunnel, &what, |frame| {
        let Some(packet) = frame.strip_prefix(&header[..]) else {
            return false;
        };
        // An answer of ICMP, from who was asked to who asked.
        packet.len() >= 28
            && packet[9] == 1
            && packet[20] == 0
            && packet[12..16] == to.octets()
            && packet[16..20] == from.octets()
    });
}

/// The attributes that are all of `body`.
fn within(body: Vec<u8>) -> Message {
    let (kind, flags, seq) = (0, 0, 0);
    Message {
        kind,
        flags,
        seq,
        body,
    }
}

/// What a link says of itself as a bridge, or as a port of one.
fn told(machine: &Machine, name: &str, info: u16, kind: u16) -> Vec<u8> {
    let linkinfo = machine.link(name).attr(16, IFLA_LINKINFO);
    let info = within(linkinfo.expect("its kind")).attr(0, info);
    let told = within(info.expect("what it says")).attr(0, kind);
    told.expect("an attribute")
}

/// `linkinfo` without what is left of the timers of a bridge and of its ports.
pub fn without_timers(linkinfo: Vec<u8>) -> String {
    let same = |(info, body)| {
        let timers = match info {
            INFO_DATA => BR_TIMERS,
            INFO_SLAVE_DATA => PORT_TIMERS,
            _ => return (info, vec![(0, body)]),
        };
        let mut told = within(body).attrs(0);
        told.retain(|(kind, _)| !timers.contains(kind));
        (info, told)
    };
    let told: Vec<_> = within(linkinfo).attrs(0).into_iter().map(same).collect();
    format!("{told:?}")
}

fn state(name: &str) -> u8 {
    on_machine(|machine| told(machine, name, INFO_SLAVE_DATA, PORT_STATE)[0])
}

/// The header of a request on the neighbor or station `state` of `name`.
fn neighbor(machine: &Machine, family: u8, name: &str, state: u16, flags: u8) -> [u8; 12] {
    let mut body = [0; 12];
    body[0] = family;
    body[4..8].copy_from_slice(&machine.index(name).to_ne_bytes());
    body[8..10].copy_from_slice(&state.to_ne_bytes());
    body[10] = flags;
    body
}

/// The machine has an address in `net` at `name`, which is up, and knows who
/// asks from there.
fn raise_in(machine: &Machine, net: u8, name: &str) {
    let [near, far] = ends(net);
    machine.set(&format!("ipv6/conf/{name}/disable_ipv6"), 1);
    machine.address(name, &format!("{near}/24"));
    machine.raise(name);
    let body = neighbor(machine, AF_INET as u8, name, NUD_PERMANENT, 0);
    let who: [(u16, &[u8]); 2] = [(NDA_DST, &far.octets()), (NDA_LLADDR, &FAR)];
    let made = machine.ask(RTM_NEWNEIGH, NLM_F_CREATE, &body, &who);
    expect(made, 0, "a neighbor");
}

fn tap(name: &str) -> Tunnel {
    let tap = Tunnel::nonblocking(name, IFF_TAP | IFF_NO_PI);
    on_machine(|machine| machine.set(&format!("ipv6/conf/{name}/disable_ipv6"), 1));
    tap
}

fn set_bridge(machine: &Machine, kind: u16, value: u32) {
    let data = nest(&[(kind, &value.to_ne_bytes())]);
    let info = nest(&[(INFO_KIND, b"bridge"), (INFO_DATA, &data)]);
    let set = machine.change(BRIDGE, &[(IFLA_LINKINFO, &info)]);
    expect(set, 0, "a setting of a bridge");
}

pub struct Made {
    ports: [Tunnel; 3],
    /// What the VLAN and the macvlan stand on.
    below: Tunnel,
    /// When the station behind [`LEARNED`] said something.
    heard: Instant,
    /// When the bridge no longer tells of the change that its ports were.
    changes_until: Instant,
}

impl Made {
    /// While `/proc` is mounted.
    pub fn new() -> Self {
        let ports = PORTS.map(tap);
        let below = tap(BELOW);
        on_machine(|machine| {
            let settings = [
                (BR_STP_STATE, 1),
                (BR_FORWARD_DELAY, SHORT_DELAY),
                (BR_HELLO_TIME, HELLO),
                (BR_MAX_AGE, MAX_AGE),
                (BR_AGEING_TIME, AGEING),
            ];
            let settings = settings.map(|(kind, value): (u16, u32)| (kind, value.to_ne_bytes()));
            let data = settings.each_ref().map(|(kind, value)| (*kind, &value[..]));
            let own = [(IFLA_ADDRESS, &OF_BRIDGE[..])];
            expect(machine.add("bridge", BRIDGE, &data, &own), 0, "a bridge");
            for port in PORTS {
                expect(machine.enslave(port, BRIDGE), 0, "a port");
                machine.raise(port);
            }
            // Before it has ports this would last only until it has one.
            machine.mtu(BRIDGE, MTU);
            expect(machine.add("dummy", DUMMY, &[], &[]), 0, "a dummy");
            machine.raise(BELOW);
            let index = machine.index(BELOW).to_ne_bytes();
            let on = (IFLA_LINK, &index[..]);
            let id = [(VLAN_ID, &TAG.to_ne_bytes()[..])];
            expect(machine.add("vlan", VLAN, &id, &[on]), 0, "a VLAN");
            let mode = [(MACVLAN_MODE, &MODE_BRIDGE.to_ne_bytes()[..])];
            let own = [on, (IFLA_ADDRESS, &OF_MACVLAN[..])];
            expect(machine.add("macvlan", MACVLAN, &mode, &own), 0, "a macvlan");
            for (net, name) in [BRIDGE, DUMMY, VLAN, MACVLAN].into_iter().enumerate() {
                raise_in(machine, net as u8 + 1, name);
            }
        });
        for wanted in [LEARNING, FORWARDING] {
            eventually("the ports of a bridge", || {
                PORTS.iter().all(|port| state(port) >= wanted)
            });
        }
        on_machine(|machine| {
            set_bridge(machine, BR_FORWARD_DELAY, DELAY);
            let port = PORTS[STATIC];
            let body = neighbor(machine, AF_BRIDGE, port, NUD_NOARP, NTF_MASTER);
            let who = [(NDA_LLADDR, &STATIONS[STATIC][..])];
            let made = machine.ask(RTM_NEWNEIGH, NLM_F_CREATE, &body, &who);
            expect(made, 0, "a station of an administrator");
        });
        let hello = framed(EVERYBODY, STATIONS[LEARNED], None, ETH_P_TEST, &[0; 46]);
        send(&ports[LEARNED], &hello);
        hear(&ports[0], "a frame for all", |frame| frame == hello);
        let left = on_machine(|machine| {
            let left = told(machine, BRIDGE, INFO_DATA, BR_TOPOLOGY_CHANGE_TIMER);
            u64::from_ne_bytes(left.try_into().expect("a time"))
        });
        let made = Self {
            ports,
            below,
            heard: Instant::now(),
            changes_until: Instant::now() + Duration::from_millis(left * 10),
        };
        made.look();
        made
    }

    /// While `/proc` is mounted.
    pub fn look(&self) {
        for port in PORTS {
            expect(state(port), FORWARDING, "the state of a port");
        }
        let [_, asks] = ends(1);
        // The dummy is reached through the bridge.
        for near in [ends(1)[0], ends(2)[0]] {
            answers(&self.ports[0], None, OF_BRIDGE, asks, near);
        }
        let [own, tagged, stacked] = on_machine(|machine| {
            [BRIDGE, VLAN, MACVLAN].map(|name| {
                let mac = machine.link(name).attr(16, IFLA_ADDRESS);
                Mac::try_from(mac.expect("a MAC")).expect("six bytes")
            })
        });
        expect(own, OF_BRIDGE, "the address of a bridge");
        expect(stacked, OF_MACVLAN, "the address of a macvlan");
        let [near, far] = ends(3);
        answers(&self.below, Some(TAG), tagged, far, near);
        let [near, far] = ends(4);
        answers(&self.below, None, OF_MACVLAN, far, near);

        self.goes_only_to(LEARNED);
        self.goes_only_to(STATIC);
        self.look_at_settings();
        let is_hello = |frame: &[u8]| frame.starts_with(&ALL_BRIDGES);
        hear(&self.ports[STATIC], "a hello of the bridge", is_hello);
    }

    /// The bridge knows that the station of port `at` is there. A frame for
    /// all comes after the one for the station, so nothing is on its way once
    /// it is there.
    fn goes_only_to(&self, at: usize) {
        let test = |to: Mac| framed(to, FAR, None, ETH_P_TEST, &[at as u8; 46]);
        let (for_one, for_all) = (test(STATIONS[at]), test(EVERYBODY));
        send(&self.ports[0], &for_one);
        send(&self.ports[0], &for_all);
        for port in [LEARNED, STATIC] {
            let mut came = false;
            eventually("a frame for all", || {
                let frame = self.ports[port].read().unwrap_or_default();
                came |= frame == for_one;
                frame == for_all
            });
            let what = format!("whether a frame for {} left by {}", PORTS[at], PORTS[port]);
            expect(came, port == at, &what);
        }
    }

    fn look_at_settings(&self) {
        on_machine(|machine| {
            let delay = told(machine, BRIDGE, INFO_DATA, BR_FORWARD_DELAY);
            expect(delay, DELAY.to_ne_bytes().to_vec(), "the forward delay");
            let mtu = machine.link(BRIDGE).attr(16, IFLA_MTU);
            expect(mtu, Some(MTU.to_ne_bytes().to_vec()), "the MTU of a bridge");

            let changes = told(machine, BRIDGE, INFO_DATA, BR_TOPOLOGY_CHANGE) == [1];
            let now = Instant::now();
            let is_early = now + SLACK < self.changes_until;
            let is_late = now > self.changes_until + SLACK;
            if is_early && !changes || is_late && changes {
                fail("the change in the tree does not end in time");
            }

            let mut body = [0; 12];
            body[0] = AF_BRIDGE;
            let request = Request::new(RTM_GETNEIGH, NLM_F_DUMP, 3, &body);
            let entries = dump(&machine.netlink, request, RTM_NEWNEIGH, 3);
            let of = |at: usize| {
                let is_it = |entry: &&Message| {
                    entry.attr(12, NDA_LLADDR).as_deref() == Some(&STATIONS[at][..])
                };
                let found = entries.iter().find(is_it);
                let entry = found.unwrap_or_else(|| fail(format!("no station {at}")));
                let index = machine.index(PORTS[at]).to_ne_bytes();
                expect(&entry.body[4..8], &index[..], "the port of a station");
                entry
            };
            let state = &of(STATIC).body[8..10];
            expect(state, &NUD_NOARP.to_ne_bytes()[..], "a static station");
            let times = of(LEARNED).attr(12, NDA_CACHEINFO).expect("its times");
            let updated = u32::from_ne_bytes(times[8..12].try_into().unwrap());
            let age = Duration::from_millis(u64::from(updated) * 10);
            let wanted = self.heard.elapsed();
            if age.abs_diff(wanted) > APART {
                fail(format!("a station is {age:?} old and not {wanted:?}"));
            }
        });
    }

    /// While `/proc` is mounted.
    pub fn end(self) {
        on_machine(|machine| {
            for name in [BRIDGE, DUMMY, VLAN, MACVLAN] {
                expect(machine.remove(name), 0, name);
            }
        });
    }
}
