//! Bridges with a spanning tree, joined by links that carry what they send:
//! whatever the links are, the ports that forward make no loop at any time,
//! and in the end they reach everybody.

use crate::sim;

use std::time::Duration;

use net::bridge::State;
use net::spanning_tree::{
    Config, Heard, Id, Message, Port, Setup, Times, Tree, Wanted, MOST_IN_SECOND,
};
use net::wire::ethernet::Mac;
use net::Instant;
use sim::Rng;

const TIMES: Times = Times {
    max_age: Duration::from_secs(20),
    hello: Duration::from_secs(2),
    forward_delay: Duration::from_secs(15),
};
/// By then a tree has settled after any change: what was said is too old, a
/// port has listened and learned, and the root has told of it for long enough.
const SETTLED: Duration = Duration::from_secs(20 + 2 * 15 + (20 + 15) + 5);

fn seconds(count: u64) -> Instant {
    Instant(count * 1_000_000_000)
}

fn id(number: usize) -> Id {
    Id::new(0x8000, Mac([2, 0, 0, 0, 0, number as u8]))
}

fn setup(number: usize) -> Setup {
    Setup {
        id: id(number),
        times: TIMES,
        up: true,
        speaks: true,
    }
}

fn wanted(number: u16) -> Wanted {
    Wanted {
        number,
        works: true,
        before: None,
        cost: 4,
        id: 0x8000 | number,
        guard: false,
        root_block: false,
    }
}

struct Bridge {
    tree: Tree,
    setup: Setup,
    ports: Vec<Wanted>,
}

/// A link joins ports of bridges, each with the number of its bridge.
type Link = Vec<(usize, u16)>;

struct Net {
    now: Instant,
    bridges: Vec<Bridge>,
    links: Vec<Link>,
    sent: usize,
    /// The number of a bridge that does nothing, and hears nothing.
    stopped: Option<usize>,
}

impl Net {
    /// Bridges in numbers, with the links between them.
    fn new(bridges: usize, links: &[&[usize]]) -> Net {
        let bridge = |number| Bridge {
            tree: Tree::new(setup(number)),
            setup: setup(number),
            ports: Vec::new(),
        };
        let mut net = Net {
            now: seconds(1000),
            bridges: (0..bridges).map(bridge).collect(),
            links: Vec::new(),
            sent: 0,
            stopped: None,
        };
        for link in links {
            net.join(link);
        }
        net
    }

    fn join(&mut self, link: &[usize]) {
        let join = |&at: &usize| {
            let ports = &mut self.bridges[at].ports;
            let number = ports.len() as u16 + 1;
            ports.push(wanted(number));
            (at, number)
        };
        let link = link.iter().map(join).collect();
        self.links.push(link);
        for at in 0..self.bridges.len() {
            self.align(at);
        }
    }

    fn align(&mut self, at: usize) {
        let bridge = &mut self.bridges[at];
        bridge.tree.align(bridge.setup, &bridge.ports, self.now);
        self.deliver();
    }

    fn state(&self, at: usize, port: u16) -> State {
        let port = self.bridges[at].tree.port(port);
        port.map_or(State::Disabled, |port| port.state)
    }

    fn deliver(&mut self) {
        loop {
            let mut sent = Vec::new();
            for (at, bridge) in self.bridges.iter_mut().enumerate() {
                let messages = bridge.tree.take_messages();
                sent.extend(messages.map(|(port, message)| (at, port, message)));
            }
            if sent.is_empty() {
                break;
            }
            self.sent += sent.len();
            for (from, port, message) in sent {
                let link = self.links.iter().find(|link| link.contains(&(from, port)));
                let frame = message.emit();
                let message = Message::parse(&frame).unwrap();
                for &(to, number) in link.unwrap() {
                    if (to, number) != (from, port) && self.stopped != Some(to) {
                        self.bridges[to].tree.receive(number, &message, self.now);
                    }
                }
            }
        }
        self.check_loops();
    }

    /// The groups of bridges and links that the forwarding ports join, or
    /// none if they close a loop.
    fn groups(&self) -> Option<usize> {
        let nodes = self.bridges.len() + self.links.len();
        let mut group: Vec<usize> = (0..nodes).collect();
        let mut count = nodes;
        for (index, link) in self.links.iter().enumerate() {
            for &(at, port) in link {
                if self.state(at, port) != State::Forwarding {
                    continue;
                }
                let (from, to) = (group[at], group[self.bridges.len() + index]);
                if from == to {
                    return None;
                }
                group
                    .iter_mut()
                    .filter(|group| **group == from)
                    .for_each(|group| *group = to);
                count -= 1;
            }
        }
        Some(count)
    }

    fn check_loops(&self) {
        assert!(self.groups().is_some(), "a loop at {:?}", self.now);
    }

    fn run(&mut self, time: Duration) {
        let end = self.now + time;
        loop {
            let due = self
                .bridges
                .iter()
                .enumerate()
                .filter(|(at, _)| self.stopped != Some(*at))
                .filter_map(|(_, bridge)| bridge.tree.deadline())
                .min();
            let Some(due) = due.filter(|due| *due <= end) else {
                break;
            };
            assert!(due >= self.now, "a deadline that is over");
            self.now = due;
            for (at, bridge) in self.bridges.iter_mut().enumerate() {
                if self.stopped != Some(at) {
                    bridge.tree.expire(due);
                }
            }
            self.deliver();
        }
        self.now = end;
    }

    /// Everybody has the same root and is reached.
    fn check_settled(&self, root: usize) {
        assert_eq!(self.groups(), Some(1));
        for bridge in self.bridges.iter().filter(|bridge| bridge.setup.up) {
            assert_eq!(bridge.tree.root, id(root));
            assert!(!bridge.tree.change, "it still changes");
            assert!(!bridge.tree.detected);
        }
    }
}

const RING: [&[usize]; 3] = [&[0, 1], &[1, 2], &[2, 0]];

#[test]
fn ring_opens_all_but_one_port() {
    let mut net = Net::new(3, &RING);
    assert_eq!(net.state(0, 1), State::Listening);
    net.run(Duration::from_secs(16));
    assert_eq!(net.state(0, 1), State::Learning);
    net.run(SETTLED);
    net.check_settled(0);
    // The link between the others is closed at the end of the higher one.
    assert_eq!(net.state(1, 2), State::Forwarding);
    assert_eq!(net.state(2, 1), State::Blocking);
    let tree = &net.bridges[2].tree;
    assert_eq!((tree.root_port, tree.cost), (2, 4));
    assert_eq!(tree.ageing(), None);

    // Then only the root speaks, once in two seconds by each port, and the
    // one that has the link to the closed port passes it on.
    net.sent = 0;
    net.run(Duration::from_secs(20));
    assert_eq!(net.sent, 30);
}

#[test]
fn ring_heals_without_its_root() {
    let mut net = Net::new(3, &RING);
    net.run(SETTLED);
    net.check_settled(0);
    // It says nothing any more, and nobody sees its links go.
    net.links[0].retain(|end| end.0 != 0);
    net.links[2].retain(|end| end.0 != 0);
    for port in &mut net.bridges[0].ports {
        port.works = false;
    }
    net.bridges[0].setup.up = false;
    net.align(0);
    net.run(Duration::from_secs(19));
    assert_eq!(net.bridges[2].tree.root, id(0));
    net.run(Duration::from_secs(3));
    assert_eq!(net.bridges[1].tree.root, id(1));
    assert_eq!(net.bridges[2].tree.root, id(1));
    assert_eq!(net.state(2, 1), State::Listening);
    net.run(Duration::from_secs(31));
    assert_eq!(net.state(2, 1), State::Forwarding);
    // What was heard before counts for less until the change is over.
    assert_eq!(net.bridges[2].tree.ageing(), Some(TIMES.forward_delay));
    net.run(SETTLED);
    assert_eq!(net.bridges[2].tree.ageing(), None);
}

#[test]
fn change_reaches_the_root() {
    // A line, with a port at its end that comes later.
    let mut net = Net::new(4, &[&[0, 1], &[1, 2]]);
    net.run(SETTLED);
    net.join(&[2, 3]);
    net.run(Duration::from_secs(29));
    assert!(!net.bridges[0].tree.change);
    net.run(Duration::from_secs(2));
    assert!(net.bridges[0].tree.change);
    net.run(Duration::from_secs(3));
    assert!(net.bridges.iter().all(|bridge| bridge.tree.change));
    net.run(Duration::from_secs(60));
    net.check_settled(0);
}

#[test]
fn port_that_loops_back_is_closed() {
    let mut net = Net::new(1, &[&[0, 0]]);
    net.run(SETTLED);
    assert_eq!(net.state(0, 1), State::Forwarding);
    assert_eq!(net.state(0, 2), State::Blocking);
}

#[test]
fn random_nets_have_no_loop() {
    let mut rng = Rng::new(0x5eed);
    for _ in 0..200 {
        let count = 2 + rng.below(7) as usize;
        let mut links: Vec<Vec<usize>> = Vec::new();
        for at in 1..count {
            links.push(vec![at, rng.below(at as u64) as usize]);
        }
        for _ in 0..rng.below(8) {
            let ends = 2 + rng.below(3);
            links.push(
                (0..ends)
                    .map(|_| rng.below(count as u64) as usize)
                    .collect(),
            );
        }
        let links: Vec<&[usize]> = links.iter().map(Vec::as_slice).collect();
        let mut net = Net::new(count, &links);
        net.run(SETTLED * 2);
        net.check_settled(0);
        // Links fail and come back, costs and names change.
        for _ in 0..6 {
            let at = rng.below(count as u64) as usize;
            let port = rng.below(net.bridges[at].ports.len() as u64) as usize;
            let port = &mut net.bridges[at].ports[port];
            match rng.below(3) {
                0 => port.works = !port.works,
                1 => port.cost = 1 + rng.below(100) as u32,
                _ => port.id = (rng.below(64) as u16) << 10 | port.number,
            }
            net.align(at);
            net.run(Duration::from_millis(rng.below(40_000)));
        }
        for at in 0..count {
            net.bridges[at]
                .ports
                .iter_mut()
                .for_each(|port| port.works = true);
            net.align(at);
        }
        net.run(SETTLED * 3);
        net.check_settled(0);
    }
}

#[test]
fn silence_opens_every_port_and_ends() {
    let mut net = Net::new(3, &RING);
    net.run(SETTLED);
    let bridge = &mut net.bridges[2];
    bridge.setup.speaks = false;
    bridge.tree.align(bridge.setup, &bridge.ports, net.now);
    assert_eq!(bridge.tree.port(1).unwrap().state, State::Blocking);
    assert!(!bridge.tree.is_idle());
    while let Some(due) = bridge.tree.deadline() {
        assert!(due <= net.now + TIMES.max_age);
        bridge.tree.expire(due);
    }
    assert_eq!(bridge.tree.port(1).unwrap().state, State::Forwarding);
    assert!(bridge.tree.is_idle());
    assert_eq!(bridge.tree.take_messages().count(), 0);
}

/// A bridge with two ports, both forwarding.
fn settled() -> Net {
    let mut net = Net::new(1, &[&[0], &[0]]);
    net.run(SETTLED * 2);
    net
}

fn better() -> Config {
    Config {
        change: false,
        acknowledged: false,
        root: Id([0; 8]),
        cost: 0,
        bridge: Id([0; 8]),
        port: 1,
        age: Duration::ZERO,
        times: TIMES,
    }
}

#[test]
fn guards() {
    let mut net = settled();
    net.bridges[0].ports[0].guard = true;
    net.bridges[0].ports[1].root_block = true;
    net.align(0);
    let (tree, now) = (&mut net.bridges[0].tree, net.now);
    assert_eq!(tree.receive(1, &Message::Other, now), Heard::Guarded);
    assert_eq!(tree.port(1).unwrap().state, State::Disabled);
    let message = Message::Config(better());
    assert_eq!(tree.receive(1, &message, now), Heard::Ignored);
    assert_eq!(tree.receive(2, &message, now), Heard::Taken);
    assert!(tree.is_root());
    assert_eq!(tree.port(2).unwrap().state, State::Listening);
    // The port stays closed until its link comes back.
    net.align(0);
    assert_eq!(net.state(0, 1), State::Disabled);
    for works in [false, true] {
        net.bridges[0].ports[0].works = works;
        net.align(0);
    }
    assert_eq!(net.state(0, 1), State::Listening);
}

#[test]
fn flood_is_bounded() {
    let mut net = settled();
    let (tree, now) = (&mut net.bridges[0].tree, net.now);
    let taken = (0..10_000u32).filter(|&count| {
        let config = Config {
            cost: 10_000 - count,
            ..better()
        };
        tree.receive(1, &Message::Config(config), now) == Heard::Taken
    });
    assert_eq!(taken.count(), usize::from(MOST_IN_SECOND));
    // One configuration by the other port, whatever came.
    let sent: Vec<_> = tree.take_messages().collect();
    let configs = sent
        .iter()
        .filter(|(_, message)| matches!(message, Message::Config(_)));
    assert!(configs.count() <= 1);
    assert!(sent.len() <= 2, "{sent:?}");
}

#[test]
fn nonsense_is_harmless() {
    let mut rng = Rng::new(7);
    for _ in 0..50 {
        let mut net = Net::new(3, &RING);
        for _ in 0..2000 {
            let mut frame = Message::Config(better()).emit();
            for _ in 0..rng.below(6) {
                let at = rng.below(frame.len() as u64) as usize;
                frame[at] = rng.below(256) as u8;
            }
            frame.truncate(rng.below(60) as usize);
            let at = rng.below(3) as usize;
            if let Some(message) = Message::parse(&frame) {
                let port = rng.below(4) as u16;
                net.bridges[at].tree.receive(port, &message, net.now);
            }
            let sent = net.bridges[at].tree.take_messages().count();
            assert!(sent <= 8, "{sent}");
            net.now = net.now + Duration::from_millis(rng.below(500));
            for bridge in &mut net.bridges {
                bridge.tree.expire(net.now);
                assert!(bridge.tree.take_messages().count() <= 8);
                assert!(bridge.tree.deadline().is_none_or(|due| due > net.now));
            }
        }
    }
}

#[test]
fn message_is_what_the_standard_says() {
    let config = Config {
        change: true,
        acknowledged: true,
        root: id(1),
        cost: 0x0102_0304,
        bridge: id(2),
        port: 0x8003,
        age: Duration::from_secs(1),
        times: TIMES,
    };
    let frame = Message::Config(config).emit();
    let expected = [
        0x42, 0x42, 0x03, 0, 0, 0, 0, 0x81, 0x80, 0, 2, 0, 0, 0, 0, 1, 1, 2, 3, 4, 0x80, 0, 2, 0,
        0, 0, 0, 2, 0x80, 3, 1, 0, 20, 0, 2, 0, 15, 0,
    ];
    assert_eq!(frame, expected);
    assert_eq!(Message::parse(&frame), Some(Message::Config(config)));
    // There may be more in a message of a later kind.
    let padded = [&frame[..], &[0xff; 8]].concat();
    assert_eq!(Message::parse(&padded), Some(Message::Config(config)));
    assert_eq!(Message::parse(&frame[..37]), Some(Message::Other));
    assert_eq!(Message::parse(&frame[..6]), None);

    let notice = Message::Notice.emit();
    assert_eq!(notice, [0x42, 0x42, 0x03, 0, 0, 0, 0x80]);
    assert_eq!(Message::parse(&notice), Some(Message::Notice));
    // Older than it may get, and the rapid protocol.
    let old = Config {
        age: Duration::from_secs(21),
        ..config
    };
    let old = Message::Config(old).emit();
    assert_eq!(Message::parse(&old), Some(Message::Other));
    assert_eq!(Message::parse(&[0x42, 0x42, 3, 0, 0, 2, 2]), None);
}

/// The tree of a kernel that goes on with what another one knew.
fn known_again(old: &Tree, wanted: &[Wanted], now: Instant) -> Tree {
    let ports = old.ports().iter().zip(wanted).map(|(port, wanted)| {
        let mut again = Port::again(*wanted, port.state, port.claim, port.since);
        (again.acknowledge, again.pending) = (port.acknowledge, port.pending);
        (again.aged, again.forward, again.hold) = (port.aged, port.forward, port.hold);
        again
    });
    let mut tree = Tree::again(*old.setup(), ports.collect());
    (tree.times, tree.root, tree.cost) = (old.times, old.root, old.cost);
    tree.root_port = old.root_port;
    (tree.change, tree.detected) = (old.change, old.detected);
    (tree.hello, tree.notice, tree.settled) = (old.hello, old.notice, old.settled);
    tree.excuse_silence(now);
    tree
}

/// A bridge whose kernel gives way to another hears nothing meanwhile, and
/// forwards as it did, or once it has listened for long enough.
#[test]
fn a_bridge_goes_on_under_another_kernel() {
    let states = |net: &Net| -> Vec<State> {
        let ports = (0..3).flat_map(|at| [(at, 1), (at, 2)]);
        ports.map(|(at, port)| net.state(at, port)).collect()
    };
    for at in 0..3 {
        // Before a port opens, while it learns, and when all are as they stay.
        for seconds in [3, 20, 200] {
            let mut net = Net::new(3, &RING);
            net.run(Duration::from_secs(seconds));
            let before = states(&net);
            net.stopped = Some(at);
            net.run(Duration::from_secs(12));
            net.stopped = None;
            let (now, bridge) = (net.now, &mut net.bridges[at]);
            bridge.tree = known_again(&bridge.tree, &bridge.ports, now);
            let kept = states(&net);
            net.align(at);
            assert_eq!(states(&net), kept, "bridge {at} after {seconds} s");
            net.bridges[at].tree.expire(now);
            net.deliver();
            if seconds == 200 {
                net.run(Duration::from_secs(60));
                assert_eq!(states(&net), before, "bridge {at}");
            }
            net.run(SETTLED);
            assert_eq!(net.groups(), Some(1), "bridge {at} after {seconds} s");
        }
    }
}

/// The port that led to the root is gone with its card, so the way there is by
/// the other one, or this bridge is the root.
#[test]
fn a_lost_port_does_not_lead_to_the_root() {
    for links in [&RING[..], &[&[0, 2], &[1]]] {
        let mut net = Net::new(3, links);
        net.run(Duration::from_secs(200));
        let now = net.now;
        for bridge in net.bridges.iter().filter(|one| !one.tree.is_root()) {
            let old = &bridge.tree;
            let ports = old.ports().iter().zip(&bridge.ports);
            let ports = ports.filter(|(_, wanted)| wanted.number != old.root_port);
            let ports = ports.map(|(port, _)| port.clone()).collect();
            let mut tree = Tree::again(*old.setup(), ports);
            (tree.times, tree.root, tree.cost) = (old.times, old.root, old.cost);
            tree.root_port = old.root_port;
            tree.seek_lost_root(now);
            let leads = tree.port(tree.root_port).is_some();
            assert!(leads != tree.is_root(), "{tree:?}");
            assert_eq!(leads, tree.root == old.root, "{tree:?}");
        }
    }
}

/// Without that, a neighbor would count as gone after a long silence.
#[test]
fn silence_is_excused_for_a_while() {
    let mut net = Net::new(2, &[&[0, 1]]);
    net.run(SETTLED);
    let later = net.now + Duration::from_secs(60);
    let tree = &mut net.bridges[1].tree;
    let mut other = tree.clone();
    other.expire(later);
    assert!(!tree.is_root() && other.is_root());
    tree.excuse_silence(later);
    tree.expire(later + Duration::from_millis(5900));
    assert!(!tree.is_root());
    tree.expire(later + Duration::from_secs(6));
    assert!(tree.is_root());
}
