//! Address translation under one kernel after another: every way to translate,
//! what is said over a connection, and what a new one gets while others have
//! theirs.

use crate::common;

use std::{net::IpAddr, time::Duration};

use common::{
    checked, datagram, ends, expression, extension, hook, load, masquerading, packet, tcp, udp,
    Batch, World, ACCEPT, ACK, INSIDE, OUTSIDE, ROUTER, ROUTER6, RST, SYN,
};
use filter::{
    conntrack::{nat::flag, Space},
    context::{family, Hook, Host, Meta},
    hooks::Outcome,
    wire::Put,
};
use net::ip::Datagram;

const FIN: u8 = 1;
const DESTINATION: i32 = -100;
const SOURCE: i32 = 100;

type End = (IpAddr, u16);

fn ip(text: &str) -> IpAddr {
    text.parse().expect("an address")
}

/// Host `last` of a network of each family.
fn host(network: [&str; 2], v6: bool, last: u8) -> IpAddr {
    ip(&format!("{}{last}", network[usize::from(v6)]))
}

fn inside(v6: bool, last: u8) -> IpAddr {
    host(["10.0.0.", "fd00::"], v6, last)
}

fn outside(v6: bool, last: u8) -> IpAddr {
    host(["198.51.100.", "2001:db8:9::"], v6, last)
}

/// Where the router may send from beside its own address.
fn pool(v6: bool, last: u8) -> IpAddr {
    host(["192.0.2.", "2001:db8:2::"], v6, last)
}

fn router(v6: bool) -> IpAddr {
    match v6 {
        false => ROUTER.into(),
        true => ROUTER6.into(),
    }
}

/// Which way the first packet of a connection takes, and its answers come back.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Way {
    /// From the inside to the outside.
    Out,
    /// The other way round.
    In,
    /// From the outside to the router itself.
    ToRouter,
    /// From the router to the outside.
    FromRouter,
}

/// Takes a packet through the hooks of its way.
fn pass(world: &World, way: Way, is_answer: bool, bytes: &[u8]) -> (Outcome, Datagram, Meta) {
    let (one, other) = (Some(&INSIDE), Some(&OUTSIDE));
    let [pre, post] = [Hook::Prerouting, Hook::Postrouting];
    let hooks = match (way, is_answer) {
        (Way::Out, false) | (Way::In, true) => vec![
            (pre, one, None),
            (Hook::Forward, one, other),
            (post, None, other),
        ],
        (Way::In, false) | (Way::Out, true) => vec![
            (pre, other, None),
            (Hook::Forward, other, one),
            (post, None, one),
        ],
        (Way::ToRouter, false) | (Way::FromRouter, true) => {
            vec![(pre, other, None), (Hook::Input, other, None)]
        }
        (Way::FromRouter, false) | (Way::ToRouter, true) => {
            vec![(Hook::Output, None, other), (post, None, other)]
        }
    };
    let (mut packet, mut meta) = (datagram(bytes.to_vec()), Meta::default());
    for (hook, from, to) in hooks {
        match world.hook(hook, &mut packet, &mut meta, from, to) {
            Outcome::Accept | Outcome::Reroute => {}
            outcome => return (outcome, packet, meta),
        }
    }
    (Outcome::Accept, packet, meta)
}

/// Two machines with the same rules and the same packets. One of them starts
/// another kernel after each packet.
struct Twins {
    stays: World,
    goes: World,
}

impl Twins {
    fn new(make: impl Fn() -> World) -> Twins {
        let [stays, goes] = [make(), make()];
        for world in [&stays, &goes] {
            world.space.listen(!0);
        }
        Twins { stays, goes }
    }

    fn wait(&self, time: Duration) {
        for world in [&self.stays, &self.goes] {
            world.machine.wait(time);
        }
    }

    /// What becomes of a packet, if it gets through.
    fn pass(&mut self, way: Way, is_answer: bool, bytes: &[u8]) -> Option<Datagram> {
        let of = |world: &World| {
            let (outcome, packet, meta) = pass(world, way, is_answer, bytes);
            let track = meta.track;
            let id = track.conn.as_ref().map(|conn| conn.id);
            let all = (
                outcome,
                packet.packet.to_wire(),
                track.state,
                track.reply,
                id,
            );
            (all, packet)
        };
        let [(one, packet), (other, _)] = [of(&self.stays), of(&self.goes)];
        assert_eq!(one, other);
        assert_eq!(self.stays.space.events(), self.goes.space.events());
        self.goes.go_on().expect("another kernel");
        self.goes.space.listen(!0);
        let [stays, goes] =
            [&self.stays, &self.goes].map(|world| (world.record(), world.record_connections()));
        assert!(stays == goes, "the kernels know other things");
        (one.0 == Outcome::Accept).then_some(packet)
    }

    /// The ends of a segment when it is through.
    fn segment(&mut self, way: Way, is_answer: bool, bytes: &[u8]) -> Option<(End, End)> {
        self.pass(way, is_answer, bytes).map(|packet| ends(&packet))
    }

    /// Opens a connection, and returns the ends that it has once it is through.
    fn open(&mut self, way: Way, from: End, to: End) -> Option<(End, End)> {
        let there = self.segment(way, false, &tcp(from, to, SYN, 10, 0))?;
        let back = self.segment(way, true, &tcp(there.1, there.0, SYN | ACK, 900, 11));
        assert_eq!(back, Some((to, from)));
        let again = self.segment(way, false, &tcp(from, to, ACK, 11, 901));
        assert_eq!(again, Some(there));
        Some(there)
    }
}

/// `snat to`, `dnat to` and the like, with a range of addresses, one of ports or
/// both.
fn nat(v6: bool, end: u32, addresses: Option<[IpAddr; 2]>, ports: Ports, flags: u32) -> Rule {
    let mut rule = Vec::new();
    let bytes = |address| match address {
        IpAddr::V4(address) => address.octets().to_vec(),
        IpAddr::V6(address) => address.octets().to_vec(),
    };
    for (register, address) in [1, 2].into_iter().zip(addresses.into_iter().flatten()) {
        rule.push(load(register, &bytes(address)));
    }
    rule.extend(load_ports(ports));
    rule.push(expression("nat", |out| {
        out.be32(1, end);
        out.be32(2, family_of(v6).into());
        if addresses.is_some() {
            out.be32(3, 1);
            out.be32(4, 2);
        }
        if ports.is_some() {
            out.be32(5, 3);
            out.be32(6, 4);
        }
        if flags != 0 {
            out.be32(7, flags);
        }
    }));
    rule
}

type Rule = Vec<Vec<u8>>;
type Ports = Option<(u16, u16)>;

/// Has the first port in register 3 and the last in register 4.
fn load_ports(ports: Ports) -> impl Iterator<Item = Vec<u8>> {
    let both = ports.into_iter().flat_map(|(first, last)| [first, last]);
    (3..)
        .zip(both)
        .map(|(register, port)| load(register, &port.to_be_bytes()))
}

fn family_of(v6: bool) -> u8 {
    match v6 {
        false => family::IPV4,
        true => family::IPV6,
    }
}

/// `masquerade to` or `redirect to` with ports.
fn of_own(name: &str, least: u16, ports: (u16, u16)) -> Rule {
    let mut rule: Rule = load_ports(Some(ports)).collect();
    rule.push(expression(name, |out| {
        out.be32(least, 3);
        out.be32(least + 1, 4);
    }));
    rule
}

/// A target of iptables with `struct nf_nat_range2`.
fn target(name: &str, revision: u32, flags: u32, addresses: [IpAddr; 2], ports: Ports) -> Rule {
    let mut info = vec![0; 44];
    let (first, last) = ports.unwrap_or_default();
    info[..4].copy_from_slice(&flags.to_ne_bytes());
    for (at, address) in [4, 20].into_iter().zip(addresses) {
        match address {
            IpAddr::V4(address) => info[at..at + 4].copy_from_slice(&address.octets()),
            IpAddr::V6(address) => info[at..at + 16].copy_from_slice(&address.octets()),
        }
    }
    info[36..38].copy_from_slice(&first.to_be_bytes());
    info[38..40].copy_from_slice(&last.to_be_bytes());
    if revision != 2 {
        info.truncate(40);
    }
    vec![extension("target", name, revision, &info)]
}

/// The same with `struct nf_nat_ipv4_multi_range_compat`.
fn short_target(name: &str, flags: u32, addresses: [IpAddr; 2], ports: Ports) -> Rule {
    const RANGES: u32 = 1;
    let (first, last) = ports.unwrap_or_default();
    let mut info = [RANGES, flags].map(u32::to_ne_bytes).concat();
    for address in addresses {
        let IpAddr::V4(address) = address else {
            panic!("it is of IPv4 alone");
        };
        info.extend(address.octets());
    }
    info.extend([first, last].map(u16::to_be_bytes).concat());
    vec![extension("target", name, 0, &info)]
}

/// A table with one chain that translates, and one rule in it.
fn world(v6: bool, way: Way, of_source: bool, rule: &Rule) -> World {
    let (at, priority) = match (way, of_source) {
        (_, true) => (hook::POSTROUTING, SOURCE),
        (Way::FromRouter, false) => (hook::OUTPUT, DESTINATION),
        (_, false) => (hook::PREROUTING, DESTINATION),
    };
    let mut world = World::new();
    let mut batch = Batch::named(family_of(v6), "nat");
    batch.table().base("all", "nat", (at, priority), ACCEPT);
    // What is of TCP and of UDP, as rules with ports have to say.
    for protocol in [6, 17] {
        batch.rule_for("all", protocol, rule);
    }
    world.load(&batch.end());
    world
}

/// A way to translate, and what the end that it is about may become.
struct Case {
    name: &'static str,
    way: Way,
    of_source: bool,
    rule: Rule,
    addresses: [IpAddr; 2],
    ports: (u16, u16),
}

fn cases(v6: bool) -> Vec<Case> {
    const SOURCE: u32 = 0;
    const DESTINATION: u32 = 1;
    let mut cases = Vec::new();
    let mut add = |name, way, of_source, rule, addresses, ports: Ports| {
        cases.push(Case {
            name,
            way,
            of_source,
            rule,
            addresses,
            ports: ports.unwrap_or((1, u16::MAX)),
        });
    };
    let one = [pool(v6, 16); 2];
    let some = [pool(v6, 16), pool(v6, 23)];
    let ports = Some((5000, 5100));
    let own = [router(v6); 2];
    let within = [inside(v6, 40), inside(v6, 47)];
    let at_home = match v6 {
        false => [ip("127.0.0.1"); 2],
        true => [ip("::1"); 2],
    };
    let snat = |addresses, ports, flags| nat(v6, SOURCE, addresses, ports, flags);
    let dnat = |addresses, ports, flags| nat(v6, DESTINATION, addresses, ports, flags);
    add(
        "snat to one",
        Way::Out,
        true,
        snat(Some(one), None, 0),
        one,
        None,
    );
    add(
        "snat to some",
        Way::Out,
        true,
        snat(Some(some), None, 0),
        some,
        None,
    );
    let rule = snat(Some(some), ports, flag::PERSISTENT);
    add("snat to some with ports", Way::Out, true, rule, some, ports);
    let rule = snat(Some(one), None, flag::RANDOM_FULLY);
    add("snat to any port", Way::Out, true, rule, one, None);
    let rule = dnat(Some(within), Some((8080, 8080)), 0);
    add("dnat", Way::In, false, rule, within, Some((8080, 8080)));
    let rule = dnat(Some(one), None, 0);
    add("dnat of its own", Way::FromRouter, false, rule, one, None);
    let rule = dnat(None, ports, 0);
    let behind = [inside(v6, 5); 2];
    add("dnat to a port alone", Way::In, false, rule, behind, ports);
    add(
        "masquerade",
        Way::Out,
        true,
        of_own("masq", 2, (5000, 5100)),
        own,
        ports,
    );
    let rule = of_own("redir", 1, (8080, 8080));
    add(
        "redirect",
        Way::ToRouter,
        false,
        rule,
        own,
        Some((8080, 8080)),
    );
    let rule = of_own("redir", 1, (8080, 8080));
    add(
        "redirect of its own",
        Way::FromRouter,
        false,
        rule,
        at_home,
        Some((8080, 8080)),
    );
    const NETWORK: u32 = flag::ADDRESSES | flag::NETMAP;
    // Host 5 of one network becomes host 5 of the other.
    let whole = [pool(v6, 0), pool(v6, 7)];
    let same = [pool(v6, 5); 2];
    let rule = snat(Some(whole), None, flag::NETMAP);
    add("snat to a network", Way::Out, true, rule, same, None);
    let rule = target("SNAT", 2, flag::ADDRESSES | flag::PORTS, some, ports);
    add("SNAT", Way::Out, true, rule, some, ports);
    let rule = target("DNAT", 2, flag::ADDRESSES | flag::PORTS, within, ports);
    add("DNAT", Way::In, false, rule, within, ports);
    if v6 {
        let rule = target("MASQUERADE", 0, flag::PORTS, [ip("::"); 2], ports);
        add("MASQUERADE", Way::Out, true, rule, own, ports);
        let rule = target("REDIRECT", 0, flag::PORTS, [ip("::"); 2], ports);
        add("REDIRECT", Way::ToRouter, false, rule, own, ports);
        let rule = target("NETMAP", 0, NETWORK, whole, None);
        add("NETMAP", Way::Out, true, rule, same, None);
    } else {
        let none = [ip("0.0.0.0"); 2];
        let rule = short_target("SNAT", flag::ADDRESSES, one, None);
        add("SNAT, revision 0", Way::Out, true, rule, one, None);
        let rule = short_target("DNAT", flag::ADDRESSES, one, None);
        add("DNAT, revision 0", Way::FromRouter, false, rule, one, None);
        let rule = short_target("MASQUERADE", flag::PORTS, none, ports);
        add("MASQUERADE", Way::Out, true, rule, own, ports);
        let rule = short_target("REDIRECT", flag::PORTS, none, ports);
        add("REDIRECT", Way::ToRouter, false, rule, own, ports);
        let rule = short_target("NETMAP", NETWORK, whole, None);
        add("NETMAP", Way::Out, true, rule, same, None);
    }
    cases
}

/// An answer of ICMP by a router on the way that `quoted` is too long.
fn too_long(v6: bool, from: IpAddr, quoted: &Datagram) -> Vec<u8> {
    let (kind, code, protocol) = match v6 {
        false => (3, 4, 1),
        true => (2, 0, 58),
    };
    let mut error = vec![kind, code, 0, 0, 0, 0, 5, 0];
    error.extend(checked(quoted));
    packet(from, quoted.src, protocol, &error, 2)
}

#[test]
fn every_translation_goes_on() {
    for v6 in [false, true] {
        for case in cases(v6) {
            let Case {
                name,
                way,
                of_source,
                ref rule,
                addresses,
                ports,
            } = case;
            let mut twins = Twins::new(|| world(v6, way, of_source, rule));
            let from = match way {
                Way::Out => inside(v6, 5),
                Way::FromRouter => router(v6),
                Way::In | Way::ToRouter => outside(v6, 9),
            };
            let to = match way {
                Way::Out | Way::FromRouter => outside(v6, 9),
                Way::In => inside(v6, 5),
                Way::ToRouter => router(v6),
            };
            let what = format!("{name}, IPv6 {v6}");
            // Two connections, which differ in one port alone.
            for port in [3000, 3001] {
                let (from, to) = ((from, port), (to, 80));
                let there = twins.open(way, from, to).expect(&what);
                let (changed, stays) = match of_source {
                    true => (there.0, there.1 == to),
                    false => (there.1, there.0 == from),
                };
                assert!(stays, "{what}: {there:?}");
                assert!(
                    (addresses[0]..=addresses[1]).contains(&changed.0)
                        && (ports.0..=ports.1).contains(&changed.1),
                    "{what}: {changed:?}"
                );
                // Somebody on the way says something about a segment.
                let long = tcp(from, to, ACK, 11, 901);
                let left = twins.pass(way, false, &long).expect(&what);
                let error = too_long(v6, outside(v6, 1), &left);
                let told = twins.pass(way, true, &error).expect(&what);
                assert_eq!(told.dst, from.0, "{what}");
                let told = checked(&told);
                let quoted = datagram(told[told.len() - long.len()..].to_vec());
                assert_eq!(ends(&quoted), (from, to), "{what}");
                let question = udp(from, (to.0, 53), b"?");
                let there = twins.segment(way, false, &question).expect(&what);
                let answer = udp(there.1, there.0, b"yes");
                let back = twins.segment(way, true, &answer);
                assert_eq!(back, Some(((to.0, 53), from)), "{what}");
            }
            // The first ends, from both sides.
            let (from, to) = ((from, 3000), (to, 80));
            let mut go = |is_answer, flags, seq, ack| {
                let first = tcp(from, to, ACK, 11, 901);
                let there = twins.segment(way, false, &first).expect(&what);
                let bytes = match is_answer {
                    false => tcp(from, to, flags, seq, ack),
                    true => tcp(there.1, there.0, flags, seq, ack),
                };
                let wanted = if is_answer { (to, from) } else { there };
                let through = twins.segment(way, is_answer, &bytes);
                assert_eq!(through, Some(wanted), "{what}");
            };
            go(false, ACK | FIN, 11, 901);
            go(true, ACK | FIN, 901, 12);
        }
    }
}

/// Two ports for all: who comes third gets none for as long as anything is left
/// of the first connection, also when that is over and only waits for its time.
#[test]
fn a_port_that_somebody_has_is_nobody_elses() {
    const PORTS: (u16, u16) = (3000, 3001);
    let server = (outside(false, 9), 80);
    let client = |last| (inside(false, last), 3000);
    let own = router(false);
    // What the table has of the first connection, and for how long.
    for (state, time) in [
        ("ESTABLISHED", None),
        ("TIME_WAIT", Some(Duration::from_secs(120))),
        ("CLOSE", Some(Duration::from_secs(10))),
    ] {
        let rule = of_own("masq", 2, PORTS);
        let mut twins = Twins::new(|| world(false, Way::Out, true, &rule));
        let first = twins.open(Way::Out, client(5), server);
        assert_eq!(first, Some(((own, 3000), server)));
        let mut say = |flags, seq, ack| {
            let there = twins.segment(Way::Out, false, &tcp(client(5), server, flags, seq, ack));
            assert!(there.is_some(), "{state}");
        };
        match state {
            "CLOSE" => say(RST, 11, 0),
            "TIME_WAIT" => {
                say(ACK | FIN, 11, 901);
                let end = tcp(server, (own, 3000), ACK | FIN, 901, 12);
                let back = twins.segment(Way::Out, true, &end);
                assert_eq!(back, Some((server, client(5))));
                let last = tcp(client(5), server, ACK, 12, 902);
                assert!(twins.segment(Way::Out, false, &last).is_some());
            }
            _ => {}
        }
        let list = list(&twins.goes);
        assert!(list.contains(&format!(" {state} ")), "{list}");
        // The same server and the same port of another client.
        let second = twins.open(Way::Out, client(6), server);
        assert_eq!(second, Some(((own, 3001), server)), "{state}");
        let third = tcp(client(7), server, SYN, 10, 0);
        assert_eq!(twins.segment(Way::Out, false, &third), None, "{state}");
        const SECOND: Duration = Duration::from_secs(1);
        twins.wait(time.map_or(Duration::from_secs(3600), |time| time - SECOND));
        assert_eq!(twins.segment(Way::Out, false, &third), None, "{state}");
        twins.wait(2 * SECOND);
        let free = twins.segment(Way::Out, false, &third);
        let wanted = time.map(|_| ((own, 3000), server));
        assert_eq!(free, wanted, "{state}");
        // The second one goes on through all of this.
        let bytes = tcp(client(6), server, ACK, 11, 901);
        let through = twins.segment(Way::Out, false, &bytes);
        assert_eq!(through, Some(((own, 3001), server)), "{state}");
    }
}

/// The connections of a machine, as `/proc/net/nf_conntrack` has them.
fn list(world: &World) -> String {
    let mut list = String::new();
    for conn in world.space.all() {
        let shown = world.space.show(&conn, world.machine.now(), &mut list);
        shown.expect("a string takes all");
    }
    list
}

/// What a host gets out of a range of addresses is the same for all that it
/// opens: to one server, or to all of them if a rule says so.
#[test]
fn a_host_keeps_its_address_of_a_range() {
    const HOSTS: u8 = 20;
    for v6 in [false, true] {
        for flags in [0, flag::PERSISTENT] {
            let range = [pool(v6, 16), pool(v6, 23)];
            let rule = nat(v6, 0, Some(range), None, flags);
            let mut twins = Twins::new(|| world(v6, Way::Out, true, &rule));
            let mut open = |last, port, server| {
                let to = (outside(v6, server), 80);
                let there = twins.open(Way::Out, (inside(v6, last), port), to);
                there.expect("a connection").0 .0
            };
            let first: Vec<_> = (1..=HOSTS).map(|last| open(last, 1000, 9)).collect();
            let different: std::collections::BTreeSet<_> = first.iter().collect();
            assert!(different.len() > 1, "all get {different:?}");
            let again: Vec<_> = (1..=HOSTS).map(|last| open(last, 1001, 9)).collect();
            assert_eq!(first, again);
            let elsewhere: Vec<_> = (1..=HOSTS).map(|last| open(last, 1002, 10)).collect();
            assert_eq!(first == elsewhere, flags == flag::PERSISTENT);
        }
    }
}

/// Rules that translate have a record of connections also before there is one:
/// what is drawn for them at first, and the numbers that they get, go on.
#[test]
fn rules_without_a_connection_have_a_record_of_them() {
    let v6 = false;
    let range = [pool(v6, 16), pool(v6, 23)];
    let rule = nat(v6, 0, Some(range), None, 0);
    let make = || World {
        // Nobody has opened a table yet.
        space: Space::default(),
        ..world(v6, Way::Out, true, &rule)
    };
    let mut twins = Twins::new(make);
    for world in [&mut twins.stays, &mut twins.goes] {
        assert!(world.record_connections().is_empty());
        // As a machine does that loads such rules.
        assert!(world.ruleset.hooks.tracks());
        world.space.open(&world.machine);
        assert_eq!(world.space.count(), 0);
        assert!(!world.record_connections().is_empty());
    }
    twins.goes.go_on().expect("another kernel");
    twins.goes.space.listen(!0);
    for last in 1..=20 {
        let to = (outside(v6, 9), 80);
        twins
            .open(Way::Out, (inside(v6, last), 1000), to)
            .expect("a connection");
    }
    // A chain that translates is enough, without any rule.
    let mut world = World::new();
    let mut batch = Batch::new(family::IPV4);
    batch
        .table()
        .base("empty", "nat", (hook::OUTPUT, DESTINATION), ACCEPT);
    world.load(&batch.end());
    assert!(world.ruleset.hooks.tracks());
}

/// A connection that nobody confirmed is not in the table. The next packet of
/// its sender goes through the rules anew, and may get something else.
#[test]
fn what_nobody_confirmed_is_translated_anew() {
    let mut world = masquerading(family::IPV4);
    let from = (inside(false, 5), 3000);
    let to = (outside(false, 9), 80);
    let bytes = tcp(from, to, SYN, 10, 0);
    let (mut packet, mut meta) = (datagram(bytes.clone()), Meta::default());
    let outcome = world.hook(
        Hook::Prerouting,
        &mut packet,
        &mut meta,
        Some(&INSIDE),
        None,
    );
    assert_eq!((outcome, world.space.count()), (Outcome::Accept, 0));
    world.go_on().expect("another kernel");
    assert_eq!(world.space.count(), 0);
    let (outcome, packet, _) = pass(&world, Way::Out, false, &bytes);
    assert_eq!(outcome, Outcome::Accept);
    assert_eq!(ends(&packet), ((router(false), 3000), to));
}
