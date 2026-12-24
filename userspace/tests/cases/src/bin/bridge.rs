//! A bridge joins the links of its ports: it learns behind which each
//! station is, sends what is for that one there and what is for others
//! everywhere, and is a station itself. Its table, the settings of its ports
//! and its VLANs are read and changed through netlink, `/sys` and the calls of
//! `brctl`.

use std::fs;
use std::net::UdpSocket;
use std::time::Duration;

use cases::identity::expect;
use cases::kernel_log::spares_its_stack;
use cases::namespaces::{mount, must, umount};
use cases::net::{ioctl_ifreq, send, IfReq, IFF_RUNNING, SOCK_RAW};
use cases::netlink::*;
use cases::networks::*;
use cases::packet::{bound, receive, QUIET_MS, WAIT_MS};

const AF_BRIDGE: u8 = 7;
const RTM_DELLINK: u16 = 17;
const RTM_SETLINK: u16 = 19;
const RTM_DELNEIGH: u16 = 29;

const BR_AGEING_TIME: u16 = 4;
const BR_VLAN_FILTERING: u16 = 7;
const BR_GROUP_FWD_MASK: u16 = 9;
const BR_FDB_FLUSH: u16 = 21;
const BR_DEFAULT_PVID: u16 = 39;
const BR_FDB_MAX_LEARNED: u16 = 49;
const PORT_STATE: u16 = 1;
const PORT_HAIRPIN: u16 = 4;
const PORT_LEARNING: u16 = 8;
const PORT_FLOOD: u16 = 9;
const PORT_GROUP_FWD_MASK: u16 = 31;
const PORT_ISOLATED: u16 = 33;
const DISABLED: u8 = 0;
const FORWARDING: u8 = 3;

const IFLA_PROTINFO: u16 = 12;
const IFLA_AF_SPEC: u16 = 26;
const IFLA_EXT_MASK: u16 = 29;
const BRIDGE_VLAN_INFO: u16 = 2;
const VLAN_PVID: u16 = 2;
const VLAN_UNTAGGED: u16 = 4;

const NDA_LLADDR: u16 = 2;
const NDA_VLAN: u16 = 5;
const NDA_MASTER: u16 = 9;
const NTF_MASTER: u8 = 4;
const NUD_REACHABLE: u16 = 0x02;
const NUD_PERMANENT: u16 = 0x80;

/// The ethertype of LLDP.
const LLDP: u16 = 0x88cc;

const EBUSY: i32 = 16;
const EEXIST: i32 = 17;
const EINVAL: i32 = 22;
const ELOOP: i32 = 40;
const ENOENT: i32 = 2;
const EOPNOTSUPP: i32 = 95;

const SOON: Duration = Duration::from_secs(3);
const QUIET: Duration = Duration::from_millis(100);

/// Machines whose interface `up` is a port of the bridge `br` on one in the
/// middle, `p0` and on there.
struct Network {
    middle: Machine,
    hosts: Vec<Machine>,
}

impl Network {
    fn new(hosts: usize) -> Network {
        let middle = Machine::new();
        expect(middle.add("bridge", "br", &[], &[]), 0, "a bridge");
        middle.raise("br");
        let hosts = (0..hosts).map(|at| {
            let host = Machine::new();
            let port = format!("p{at}");
            middle.join(&port, &host, "up");
            expect(middle.enslave(&port, "br"), 0, "a port");
            host.address("up", &format!("10.1.0.{}/24", at + 1));
            host.address("up", &format!("fd01::{}/64", at + 1));
            host
        });
        let hosts = hosts.collect();
        let network = Network { middle, hosts };
        eventually("the bridge", || network.middle.runs("br"));
        network
    }

    /// Whether host `from` reaches host `to` within `wait`.
    fn passes(&self, from: usize, to: usize, wait: Duration) -> bool {
        let address = format!("10.1.0.{}", to + 1);
        self.hosts[from].reaches(&self.hosts[to], &address, wait)
    }

    fn passes_v6(&self, from: usize, to: usize) -> bool {
        let address = format!("fd01::{}", to + 1);
        self.hosts[from].reaches(&self.hosts[to], &address, SOON)
    }

    fn mac(&self, host: usize) -> Vec<u8> {
        let mac = self.hosts[host].link("up").attr(16, IFLA_ADDRESS);
        mac.expect("a MAC")
    }

    /// Changes a setting of port `at`.
    fn set_port(&self, at: usize, setting: u16, value: u8) -> i32 {
        self.set_port_value(at, setting, &[value])
    }

    fn set_port_value(&self, at: usize, setting: u16, value: &[u8]) -> i32 {
        let data = nest(&[(setting, value)]);
        let info = nest(&[(INFO_SLAVE_DATA, &data)]);
        self.middle
            .change(&format!("p{at}"), &[(IFLA_LINKINFO, &info)])
    }

    /// Puts port `at` in `state`.
    fn set_state(&self, at: usize, state: u8) -> i32 {
        let mut body = link_body(self.middle.index(&format!("p{at}")), 0, 0);
        body[0] = AF_BRIDGE;
        let info = nest(&[(PORT_STATE, &[state])]);
        let nested = IFLA_PROTINFO | 0x8000;
        self.middle.ask(RTM_SETLINK, 0, &body, &[(nested, &info)])
    }

    fn set_bridge(&self, setting: u16, value: &[u8]) -> i32 {
        let data = nest(&[(setting, value)]);
        let info = nest(&[(INFO_KIND, b"bridge"), (INFO_DATA, &data)]);
        self.middle.change("br", &[(IFLA_LINKINFO, &info)])
    }

    /// The entries of the bridge for `mac`: the interface, the state and the
    /// VLAN.
    fn stations(&self, mac: &[u8]) -> Vec<(i32, u16, u16)> {
        let mut body = [0; 12];
        body[0] = AF_BRIDGE;
        let request = Request::new(RTM_GETNEIGH, NLM_F_DUMP, 3, &body);
        let entries = dump(&self.middle.netlink, request, RTM_NEWNEIGH, 3);
        let bridge = self.middle.index("br").to_ne_bytes().to_vec();
        let mut found: Vec<(i32, u16, u16)> = entries
            .iter()
            .filter(|entry| entry.attr(12, NDA_LLADDR).as_deref() == Some(mac))
            .filter(|entry| entry.attr(12, NDA_MASTER).as_ref() == Some(&bridge))
            .map(|entry| {
                let vlan = entry.attr(12, NDA_VLAN);
                let vlan = vlan.map_or(0, |v| u16::from_ne_bytes([v[0], v[1]]));
                let index = i32::from_ne_bytes(entry.body[4..8].try_into().unwrap());
                let state = u16::from_ne_bytes([entry.body[8], entry.body[9]]);
                (index, state, vlan)
            })
            .collect();
        found.sort();
        found
    }

    /// Asks for the entry of `mac` at port `at`, or for its end.
    fn station(&self, kind: u16, flags: u16, at: usize, mac: &[u8], state: u16) -> i32 {
        let mut body = [0; 12];
        body[0] = AF_BRIDGE;
        let index = self.middle.index(&format!("p{at}"));
        body[4..8].copy_from_slice(&index.to_ne_bytes());
        body[8..10].copy_from_slice(&state.to_ne_bytes());
        body[10] = NTF_MASTER;
        self.middle.ask(kind, flags, &body, &[(NDA_LLADDR, mac)])
    }

    /// Asks for port `at` in a VLAN, or out of it.
    fn vlan(&self, kind: u16, at: usize, vid: u16, flags: u16) -> i32 {
        let mut body = link_body(self.middle.index(&format!("p{at}")), 0, 0);
        body[0] = AF_BRIDGE;
        let info = [flags.to_ne_bytes(), vid.to_ne_bytes()].concat();
        let spec = nest(&[(BRIDGE_VLAN_INFO, &info)]);
        self.middle.ask(kind, 0, &body, &[(IFLA_AF_SPEC, &spec)])
    }

    /// The VLANs of port `at` with their flags.
    fn vlans(&self, at: usize) -> Vec<(u16, u16)> {
        let mut body = link_body(0, 0, 0);
        body[0] = AF_BRIDGE;
        let request = Request::new(RTM_GETLINK, NLM_F_DUMP, 4, &body);
        let request = request.attr(IFLA_EXT_MASK, &2u32.to_ne_bytes());
        let links = dump(&self.middle.netlink, request, RTM_NEWLINK, 4);
        let index = self.middle.index(&format!("p{at}")).to_ne_bytes();
        let link = links.iter().find(|link| link.body[4..8] == index);
        let spec = link.expect("the port").attr(16, IFLA_AF_SPEC);
        let inner = Message {
            kind: 0,
            flags: 0,
            seq: 0,
            body: spec.expect("its VLANs"),
        };
        let vlans = inner.attrs(0).into_iter();
        let half = |v: &[u8], at: usize| u16::from_ne_bytes([v[at], v[at + 1]]);
        vlans.map(|(_, v)| (half(&v, 2), half(&v, 0))).collect()
    }
}

/// Stations find each other and the bridge's own interface, and the bridge
/// remembers where they are.
fn joins() {
    let network = Network::new(3);
    let middle = &network.middle;
    for (from, to) in [(0, 1), (1, 2), (2, 0)] {
        expect(network.passes(from, to, SOON), true, "from host to host");
        expect(network.passes_v6(from, to), true, "by IPv6");
    }
    middle.address("br", "10.1.0.100/24");
    let host = &network.hosts[0];
    expect(
        host.reaches(middle, "10.1.0.100", SOON),
        true,
        "the bridge itself",
    );
    expect(middle.reaches(host, "10.1.0.1", SOON), true, "and from it");

    let port = |at: usize| middle.index(&format!("p{at}"));
    for at in 0..3 {
        let found = network.stations(&network.mac(at));
        expect(found, vec![(port(at), NUD_REACHABLE, 0)], "where a host is");
    }
    // The addresses of the ports are this machine's, in every VLAN and none.
    let own = middle.link("p1").attr(16, IFLA_ADDRESS).unwrap();
    let found: Vec<(i32, u16)> = network
        .stations(&own)
        .iter()
        .map(|(index, state, _)| (*index, *state))
        .collect();
    expect(found, vec![(port(1), NUD_PERMANENT); 2], "where a port is");
    // The bridge has the lowest.
    let macs = (0..3).map(|at| middle.link(&format!("p{at}")).attr(16, IFLA_ADDRESS));
    let mac = middle.link("br").attr(16, IFLA_ADDRESS);
    expect(mac, macs.min().unwrap(), "the address of the bridge");

    // It has the smallest MTU of its ports.
    middle.mtu("p2", 1400);
    let mtu = middle.link("br").attr(16, IFLA_MTU);
    expect(mtu, Some(1400u32.to_ne_bytes().into()), "its MTU");

    // A host that goes elsewhere is found there.
    expect(network.set_bridge(BR_FDB_FLUSH, &[]), 0, "a flush");
    expect(network.stations(&network.mac(0)), vec![], "what it knew");
    expect(network.passes(0, 1, SOON), true, "from host to host");
    let mac = network.mac(0);
    let other = &network.hosts[2];
    expect(
        other.change("up", &[(IFLA_ADDRESS, &mac)]),
        0,
        "another's MAC",
    );
    other.address("up", "10.1.0.9/24");
    expect(network.passes(2, 1, SOON), true, "from host to host");
    let found = network.stations(&mac);
    expect(found, vec![(port(2), NUD_REACHABLE, 0)], "where it is then");

    // A port that leaves is joined no more.
    expect(middle.enslave("p1", ""), 0, "a port out");
    expect(middle.link("p1").attr(16, IFLA_MASTER), None, "its master");
    expect(network.passes(0, 1, QUIET), false, "from host to host");
    expect(network.stations(&own), vec![], "where it was");

    // The bridge has a link while a port has.
    middle.lower("p0");
    middle.lower("p2");
    eventually("no link", || middle.flags("br") & IFF_RUNNING == 0);
    expect(middle.remove("br"), 0, "the end of the bridge");
    expect(middle.link("p0").attr(16, IFLA_MASTER), None, "its master");
}

/// A stream from one host to another, through two bridges.
fn streams() {
    let network = Network::new(2);
    let middle = &network.middle;
    let second = Machine::new();
    expect(second.add("bridge", "br", &[], &[]), 0, "a bridge");
    second.raise("br");
    middle.join("trunk", &second, "trunk");
    let last = Machine::new();
    second.join("p0", &last, "up");
    last.address("up", "10.1.0.50/24");
    expect(middle.enslave("trunk", "br"), 0, "a port");
    for port in ["trunk", "p0"] {
        expect(second.enslave(port, "br"), 0, "a port");
    }
    eventually("the second bridge", || second.runs("br"));
    network.hosts[0].streams(&last, "10.1.0.50", 8 << 20);
}

/// What can be set for a port, and what an administrator puts in the table.
fn ports() {
    let network = Network::new(3);
    expect(network.passes(0, 1, SOON), true, "from host to host");

    expect(network.set_state(0, DISABLED), 0, "a port off");
    expect(
        network.passes(0, 1, QUIET),
        false,
        "through a port that is off",
    );
    expect(network.set_state(0, FORWARDING), 0, "a port on");
    expect(network.passes(0, 1, SOON), true, "through it again");
    network.middle.lower("p0");
    expect(network.set_state(0, FORWARDING), -100, "a port down");
    network.middle.raise("p0");
    let host = &network.hosts[0];
    eventually("a link", || network.middle.runs("p0") && host.runs("up"));

    // Isolated ports do not hear each other.
    expect(network.set_port(0, PORT_ISOLATED, 1), 0, "an isolated port");
    expect(network.passes(0, 1, SOON), true, "from one of them");
    expect(network.set_port(1, PORT_ISOLATED, 1), 0, "an isolated port");
    expect(network.passes(0, 1, QUIET), false, "between two");
    expect(network.passes(0, 2, SOON), true, "to another");
    for at in [0, 1] {
        expect(network.set_port(at, PORT_ISOLATED, 0), 0, "an open port");
    }

    // A frame goes back where it came from only if the port is for that.
    let mac = [2, 0, 0, 0, 1, 1];
    let guest = Machine::new();
    let lower = host.index("up").to_ne_bytes();
    let there = guest.fd().to_ne_bytes();
    let made = host.add(
        "macvlan",
        "own",
        &[(1, &2u32.to_ne_bytes())],
        &[
            (IFLA_LINK, &lower),
            (IFLA_NET_NS_FD, &there),
            (IFLA_ADDRESS, &mac),
        ],
    );
    expect(made, 0, "a station");
    guest.raise("own");
    guest.address("own", "10.1.0.20/24");
    eventually("a link", || guest.runs("own"));
    expect(host.reaches(&guest, "10.1.0.20", QUIET), false, "back");
    expect(
        network.set_port(0, PORT_HAIRPIN, 1),
        0,
        "a port that reflects",
    );
    expect(host.reaches(&guest, "10.1.0.20", SOON), true, "back");

    // Who is not known is not heard of where nothing unknown goes.
    expect(
        network.set_port(2, PORT_LEARNING, 0),
        0,
        "a port that forgets",
    );
    expect(network.set_port(2, PORT_FLOOD, 0), 0, "a port not flooded");
    expect(network.set_bridge(BR_FDB_FLUSH, &[]), 0, "a flush");
    expect(network.passes(0, 2, QUIET), false, "to an unknown host");
    let mac = network.mac(2);
    let code = network.station(RTM_NEWNEIGH, CREATE, 2, &mac, NUD_NOARP);
    expect(code, 0, "where it is");
    expect(network.passes(0, 2, SOON), true, "to one that is known");
    let code = network.station(RTM_NEWNEIGH, CREATE, 2, &mac, NUD_NOARP);
    expect(code, -EEXIST, "where it is, again");
    let found = network.stations(&mac);
    let port = network.middle.index("p2");
    expect(
        found,
        vec![(port, NUD_NOARP, 0), (port, NUD_NOARP, 1)],
        "the entries",
    );
    expect(network.set_bridge(BR_FDB_FLUSH, &[]), 0, "a flush");
    expect(network.station(RTM_DELNEIGH, 0, 2, &mac, 0), 0, "its end");
    expect(
        network.station(RTM_DELNEIGH, 0, 2, &mac, 0),
        -ENOENT,
        "its end, again",
    );
    let group = [1, 0, 0x5e, 0, 0, 1];
    expect(
        network.station(RTM_NEWNEIGH, 0, 1, &mac, NUD_NOARP),
        -ENOENT,
        "none to change",
    );
    let code = network.station(RTM_NEWNEIGH, CREATE, 2, &group[..3], NUD_NOARP);
    expect(code, -EINVAL, "half an address");

    // A bridge that may know one station knows the first it hears.
    let limit = |most: u32| network.set_bridge(BR_FDB_MAX_LEARNED, &most.to_ne_bytes());
    expect(network.set_bridge(BR_FDB_FLUSH, &[]), 0, "a flush");
    expect(limit(1), 0, "a limit");
    expect(network.passes(0, 1, SOON), true, "from host to host");
    expect(network.passes(1, 0, SOON), true, "and back");
    let known = [0, 1].map(|at| network.stations(&network.mac(at)).len());
    expect(known, [1, 0], "the stations it knows");
    expect(limit(0), 0, "no limit");
    expect(network.passes(0, 1, SOON), true, "from host to host");
    expect(network.passes(1, 0, SOON), true, "and back");
    let known = [0, 1].map(|at| network.stations(&network.mac(at)).len());
    expect(known, [1, 1], "the stations it knows");

    // Frames to the reserved groups pass where the bridge or a port says so.
    let [from, to] = [0, 1].map(|at| {
        let host = &network.hosts[at];
        host.on(|| bound(SOCK_RAW, LLDP, host.index("up")))
    });
    let lldp = |wait| {
        let mut frame = vec![1, 0x80, 0xc2, 0, 0, 0x0e];
        frame.extend(network.mac(0));
        frame.extend(LLDP.to_be_bytes());
        frame.resize(60, 7);
        must(send(&from, &frame, 0), "send");
        receive(&to, wait, |got| got[..6] == frame[..6]).is_some()
    };
    expect(lldp(QUIET_MS), false, "a reserved group");
    let mask = |value: u16| network.set_bridge(BR_GROUP_FWD_MASK, &value.to_ne_bytes());
    let own = |value: u16| network.set_port_value(0, PORT_GROUP_FWD_MASK, &value.to_ne_bytes());
    expect(mask(1 << 14), 0, "a group that passes");
    expect(lldp(WAIT_MS), true, "by the bridge's word");
    expect(mask(0), 0, "none that passes");
    expect(own(1 << 14), 0, "a group that passes");
    expect(lldp(WAIT_MS), true, "by the port's word");
    expect(
        (mask(4), own(2)),
        (-EINVAL, -EINVAL),
        "groups that never do",
    );

    // What nobody hears of for long is forgotten.
    let age = 50u32.to_ne_bytes();
    expect(
        network.set_bridge(BR_AGEING_TIME, &age),
        0,
        "a short memory",
    );
    expect(network.passes(0, 1, SOON), true, "from host to host");
    let mac = network.mac(1);
    let heard = |found: &[(i32, u16, u16)]| found.iter().any(|f| f.1 == NUD_REACHABLE);
    eventually("a host forgotten", || !heard(&network.stations(&mac)));
}

/// A bridge that minds VLANs.
fn vlans() {
    let network = Network::new(3);
    expect(
        network.vlans(0),
        vec![(1, VLAN_PVID | VLAN_UNTAGGED)],
        "the VLANs of a port",
    );
    expect(
        network.set_bridge(BR_VLAN_FILTERING, &[1]),
        0,
        "a bridge that minds",
    );
    expect(network.passes(0, 1, SOON), true, "in the VLAN of all");
    let code = network.set_bridge(BR_DEFAULT_PVID, &5u16.to_ne_bytes());
    expect(code, 0, "another VLAN of all");
    let own = VLAN_PVID | VLAN_UNTAGGED;
    expect(network.vlans(0), vec![(5, own)], "the VLANs of a port");
    expect(network.passes(0, 1, SOON), true, "in that VLAN");
    let code = network.set_bridge(BR_DEFAULT_PVID, &1u16.to_ne_bytes());
    expect(code, 0, "the first VLAN of all");

    expect(network.vlan(RTM_SETLINK, 0, 10, own), 0, "a VLAN");
    expect(
        network.vlans(0),
        vec![(1, VLAN_UNTAGGED), (10, own)],
        "the VLANs of a port",
    );
    expect(network.passes(0, 1, QUIET), false, "between VLANs");
    expect(network.vlan(RTM_SETLINK, 1, 10, own), 0, "a VLAN");
    expect(network.passes(0, 1, SOON), true, "in one VLAN");
    expect(network.passes(0, 2, QUIET), false, "between VLANs");
    // The third has the frames of that with their tags.
    expect(network.vlan(RTM_SETLINK, 2, 10, 0), 0, "a VLAN");
    let host = &network.hosts[2];
    let lower = host.index("up").to_ne_bytes();
    let id = 10u16.to_ne_bytes();
    let made = host.add("vlan", "ten", &[(1, &id)], &[(IFLA_LINK, &lower)]);
    expect(made, 0, "a VLAN");
    host.raise("ten");
    host.address("ten", "10.1.0.33/32");
    host.set("ipv4/conf/all/arp_ignore", 0);
    expect(
        network.hosts[0].reaches(host, "10.1.0.33", SOON),
        true,
        "with a tag",
    );

    expect(network.vlan(RTM_DELLINK, 1, 10, 0), 0, "a VLAN left");
    expect(
        network.vlans(1),
        vec![(1, VLAN_UNTAGGED)],
        "the VLANs of a port",
    );
    expect(network.passes(0, 1, QUIET), false, "from host to host");
    expect(network.vlan(RTM_SETLINK, 1, 0, 0), -EINVAL, "no VLAN");
    expect(network.vlan(RTM_SETLINK, 1, 4095, 0), -EINVAL, "no VLAN");
}

/// `/sys/class/net` of a namespace shows its interfaces, and those of a bridge
/// take its settings.
fn files() {
    let network = Network::new(1);
    let middle = &network.middle;
    let root = "/tmp/bridge-sys";
    must(fs::create_dir_all(root), root);
    must(middle.on(|| mount("sysfs", root, "sysfs", 0)), "a mount");
    let path = |name: &str| format!("{root}/class/net/{name}");
    let text = |name: &str| must(fs::read_to_string(path(name)), name);
    let write = |name: &str, text: &str| fs::write(path(name), text);
    let list = |name: &str| {
        let entries = must(fs::read_dir(path(name)), name);
        let names = entries.map(|entry| entry.unwrap().file_name().into_string().unwrap());
        let mut names: Vec<String> = names.collect();
        names.sort();
        names
    };
    expect(
        list(""),
        ["br", "lo", "p0"].map(String::from).into(),
        "the interfaces",
    );
    let index = middle.index("p0");
    expect(text("p0/ifindex"), format!("{index}\n"), "its index");
    expect(text("p0/operstate"), "up\n".into(), "its state");
    expect(text("p0/carrier"), "1\n".into(), "its link");
    expect(text("p0/type"), "1\n".into(), "its type");
    expect(
        text("lo/address"),
        "00:00:00:00:00:00\n".into(),
        "the address of lo",
    );
    let mac = middle.link("br").attr(16, IFLA_ADDRESS).unwrap();
    let mac: Vec<String> = mac.iter().map(|byte| format!("{byte:02x}")).collect();
    expect(
        text("br/address"),
        format!("{}\n", mac.join(":")),
        "an address",
    );
    expect(
        text("br/bridge/bridge_id"),
        format!("8000.{}\n", mac.concat()),
        "its name",
    );
    let received = text("p0/statistics/rx_packets");
    expect(received.trim().parse::<u64>().is_ok(), true, "a count");
    expect(list("br/brif"), vec!["p0".to_string()], "the ports");
    let same = |one: &str, other: &str| {
        let real = |name: &str| must(fs::canonicalize(path(name)), name);
        expect(real(one), real(other), one);
    };
    same("p0/master", "br");
    same("p0/brport/bridge", "br");
    same("br/brif/p0", "p0/brport");
    same("p0/subsystem", "");
    expect(text("p0/brport/state"), "3\n".into(), "the state of a port");
    expect(text("p0/brport/port_no"), "0x1\n".into(), "its number");

    expect(text("br/bridge/ageing_time"), "30000\n".into(), "a setting");
    must(write("br/bridge/ageing_time", "6000\n"), "a setting");
    expect(text("br/bridge/ageing_time"), "6000\n".into(), "a setting");
    must(write("br/bridge/vlan_filtering", "1"), "a setting");
    let refused = write("br/bridge/default_pvid", "7").map_err(|err| err.raw_os_error());
    expect(refused, Err(Some(1)), "another VLAN of all");
    must(write("p0/brport/isolated", "1"), "a setting");
    expect(text("p0/brport/isolated"), "1\n".into(), "a setting");
    must(write("p0/mtu", "1300"), "an MTU");
    expect(text("br/mtu"), "1300\n".into(), "the MTU of the bridge");
    let refused = write("p0/ifindex", "7").map_err(|err| err.raw_os_error());
    expect(refused, Err(Some(13)), "an index written");

    // The calls of brctl.
    const ADD_BRIDGE: i32 = 0x89a0;
    const DELETE_BRIDGE: i32 = 0x89a1;
    const ADD_PORT: i32 = 0x89a2;
    const DELETE_PORT: i32 = 0x89a3;
    let socket = must(middle.on(|| UdpSocket::bind("0.0.0.0:0")), "a socket");
    let call = |request: i32, name: &str, value: i32| {
        let mut ifreq = IfReq::named(name);
        ifreq.set_int(value);
        let done = ioctl_ifreq(&socket, request, &mut ifreq);
        done.map_or_else(|err| -err.raw_os_error().unwrap(), |()| 0)
    };
    expect(call(ADD_BRIDGE, "old", 0), 0, "a bridge");
    expect(call(ADD_BRIDGE, "old", 0), -EEXIST, "one more");
    expect(call(ADD_PORT, "old", index), -EBUSY, "a port of another");
    expect(call(DELETE_PORT, "br", index), 0, "a port out");
    expect(call(DELETE_PORT, "br", index), -EINVAL, "a port out");
    expect(call(ADD_PORT, "old", index), 0, "a port");
    same("p0/master", "old");
    expect(list("br/brif"), Vec::<String>::new(), "the ports");
    expect(call(DELETE_BRIDGE, "br", 0), -EBUSY, "a bridge that is up");
    expect(call(DELETE_BRIDGE, "p0", 0), -1, "a bridge that is none");
    expect(call(DELETE_BRIDGE, "old", 0), 0, "the end of a bridge");
    expect(path_exists(&path("old")), false, "its directory");
    must(umount(root, 0), "the mount");
}

fn path_exists(path: &str) -> bool {
    fs::symlink_metadata(path).is_ok()
}

/// What cannot be a port, and what a machine without rights asks for.
fn refusals() {
    let middle = Machine::new();
    expect(middle.add("bridge", "one", &[], &[]), 0, "a bridge");
    expect(middle.add("bridge", "two", &[], &[]), 0, "a bridge");
    expect(middle.add("dummy", "port", &[], &[]), 0, "a dummy");
    expect(middle.enslave("two", "one"), -ELOOP, "a bridge in a bridge");
    expect(middle.enslave("lo", "one"), -EINVAL, "lo in a bridge");
    expect(
        middle.enslave("one", "port"),
        -EOPNOTSUPP,
        "a bridge in a dummy",
    );
    let missing = 9999u32.to_ne_bytes();
    expect(
        middle.change("port", &[(IFLA_MASTER, &missing)]),
        -EINVAL,
        "no bridge",
    );
    expect(middle.enslave("port", "one"), 0, "a port");
    expect(middle.enslave("port", "two"), 0, "a port of another");
    let two = middle.index("two").to_ne_bytes().to_vec();
    expect(
        middle.link("port").attr(16, IFLA_MASTER),
        Some(two),
        "its master",
    );
    let lower = middle.index("two").to_ne_bytes();
    let id = 7u16.to_ne_bytes();
    let made = middle.add("vlan", "above", &[(1, &id)], &[(IFLA_LINK, &lower)]);
    expect(made, 0, "a VLAN of a bridge");
    expect(middle.enslave("above", "two"), -EBUSY, "a bridge in itself");
    expect(middle.enslave("above", "one"), 0, "a bridge above a bridge");
    let there = Machine::new();
    let fd = there.fd().to_ne_bytes();
    expect(
        middle.change("one", &[(IFLA_NET_NS_FD, &fd)]),
        -EINVAL,
        "a bridge elsewhere",
    );
    // A port that goes elsewhere leaves its bridge.
    expect(
        middle.change("port", &[(IFLA_NET_NS_FD, &fd)]),
        0,
        "a port elsewhere",
    );
    expect(there.link("port").attr(16, IFLA_MASTER), None, "its master");
}

fn main() {
    spares_its_stack(|| {
        joins();
        streams();
        ports();
        vlans();
        files();
        refusals();
    });
}
