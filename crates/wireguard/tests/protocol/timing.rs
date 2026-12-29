//! When an end speaks up by itself, as the reference does.

use net::Instant;
use wireguard::{
    message::Kind,
    peer::{Outgoing, Peer},
    transport::REKEY_AFTER_MESSAGES,
};

use crate::ends::{millis, seconds, World};

const JITTER: f64 = 1.0 / 3.0;

/// Whether `times` are `want` seconds apart, with some jitter on each.
fn apart(times: &[f64], want: f64) -> bool {
    let gap = |pair: &[f64]| (want..want + JITTER).contains(&(pair[1] - pair[0]));
    times.windows(2).all(gap)
}

fn connected(seed: u64) -> World {
    let mut world = World::new(seed);
    world.send(0, b"hello");
    world.pass(seconds(1));
    assert_eq!(world.ends[1].came, [b"hello"]);
    world
}

/// The packets that were not empty.
fn data(world: &World, from: usize) -> usize {
    let address = world.ends[from].address;
    let sent = world.log.iter().filter(|(_, letter)| {
        letter.from == address && letter.kind() == Kind::Data && !letter.is_keepalive()
    });
    sent.count()
}

#[test]
fn the_first_packet_starts_a_handshake() {
    let mut world = connected(1);
    assert_eq!(world.sent(0, Kind::Initiation), [0.0]);
    assert_eq!(world.sent(1, Kind::Response), [0.01]);
    assert_eq!(world.sent(0, Kind::Data), [0.02]);
    world.send(1, b"back");
    world.pass(seconds(1));
    assert_eq!(world.ends[0].came, [b"back"]);
    // One handshake is enough for both directions.
    assert_eq!(world.sent(1, Kind::Initiation), []);
    assert!(world.ends.iter().all(|end| end.agreed == 1));
}

/// A side that has nothing to send confirms the session at once all the
/// same, so that the other can use it.
#[test]
fn an_answer_is_confirmed_with_an_empty_packet() {
    let mut world = World::new(2);
    world.ends[0].initiate();
    world.pass(seconds(1));
    assert!(world.log.last().unwrap().1.is_keepalive());
    assert!(world.ends.iter().all(|end| end.agreed == 1));
}

/// Two initiations that cross are both answered, and neither answer counts, as
/// each end gave up its own for the other's. The ends do not go on like that,
/// even if both have packets at every moment.
#[test]
fn both_may_begin_at_once() {
    for seed in 0..200 {
        let mut world = World::new(seed);
        world.weather.delay = millis(1);
        for _ in 0..7000 {
            world.send(0, b"to one");
            world.send(1, b"to the other");
            world.pass(millis(1));
        }
        let begun = [0, 1].map(|end| world.sent(end, Kind::Initiation).len());
        // One each, and the one that ends it.
        assert!(begun[0] + begun[1] > 2, "seed {seed}: they did not cross");
        assert!(
            world.ends.iter().all(|end| end.agreed != 0),
            "seed {seed}: no key after {begun:?} handshakes"
        );
    }
}

/// Packets wait for a key: the last one, and the 128 before it.
#[test]
fn packets_wait_for_the_handshake() {
    let mut world = World::new(3);
    for n in 0..200u8 {
        world.send(0, &[n]);
    }
    assert_eq!(world.ends[0].dropped, 71);
    world.pass(seconds(1));
    let came: Vec<u8> = world.ends[1].came.iter().map(|packet| packet[0]).collect();
    assert_eq!(came, (71..200).collect::<Vec<u8>>());
    assert_eq!(world.sent(0, Kind::Initiation).len(), 1);
}

/// Those that make several messages count as so many.
#[test]
fn bursts_wait_by_their_messages() {
    struct Burst(u64);
    impl Outgoing for Burst {
        fn messages(&self) -> u64 {
            self.0
        }
    }
    let mut peer = Peer::default();
    let mut stage = |count| {
        peer.stage(Burst(count))
            .iter()
            .map(|old| old.0)
            .sum::<u64>()
    };
    assert_eq!([100, 28, 45].map(&mut stage), [0, 0, 0]);
    assert_eq!(stage(1), 100);
    assert_eq!([55, 1].map(&mut stage), [0, 28]);
    assert_eq!(peer.unstage().len(), 4);
    assert!(peer.stage(Burst(128)).is_empty() && peer.stage(Burst(1)).is_empty());
}

/// 20 initiations, five seconds and up to a third apart. Then the packets go
/// that waited, and much later the keys.
#[test]
fn an_initiation_is_repeated_for_a_while() {
    let mut world = World::new(4);
    world.weather.lost = 100;
    world.send(0, b"anyone?");
    world.pass(seconds(91));
    assert_eq!(world.ends[0].peer.staged(), 1);
    world.pass(seconds(400));
    let times = world.sent(0, Kind::Initiation);
    assert_eq!(times.len(), 20);
    assert!(apart(&times, 5.0), "{times:?}");
    let mut gaps: Vec<_> = times.windows(2).map(|pair| pair[1] - pair[0]).collect();
    gaps.dedup();
    assert!(gaps.len() > 10, "no jitter: {gaps:?}");
    assert_eq!((world.ends[0].peer.staged(), world.ends[0].dropped), (0, 1));

    assert!(world.ends[0].handshake.index().is_some());
    world.pass(seconds(160));
    assert!(world.ends[0].handshake.index().is_none());
    assert_eq!(world.ends[0].peer.timers.next(), None);
    // The next packet starts over.
    world.weather.lost = 0;
    world.send(0, b"again");
    world.pass(seconds(1));
    assert_eq!(world.ends[1].came, [b"again"]);
}

/// Who received and has nothing to send says after ten seconds that it is
/// there, once.
#[test]
fn a_packet_without_an_answer_gets_an_empty_one() {
    let mut world = connected(5);
    world.pass(seconds(100));
    let empty = world.sent(1, Kind::Data);
    assert_eq!(empty.len(), 1);
    assert!((empty[0] - 10.03).abs() < 0.001, "{empty:?}");
    assert_eq!(world.sent(0, Kind::Data).len(), 1);
    assert_eq!(world.sent(0, Kind::Initiation).len(), 1);

    // As long as packets come, every ten seconds.
    let mut world = connected(6);
    for _ in 0..60 {
        world.send(0, b"more");
        world.pass(seconds(1));
    }
    let empty = world.sent(1, Kind::Data);
    assert!((5..=6).contains(&empty.len()), "{empty:?}");
    assert_eq!(world.sent(0, Kind::Initiation).len(), 1);
}

/// Who sent and hears nothing for 15 seconds shakes hands again, which finds
/// a peer that lost its keys.
#[test]
fn silence_leads_to_a_handshake() {
    let mut world = connected(7);
    world.pass(seconds(20));
    world.restart(1);
    let start = (world.now.nanos() - 5_000_000_000) as f64 / 1e9;
    world.send(0, b"lost");
    world.pass(seconds(14));
    assert_eq!(world.sent(0, Kind::Initiation).len(), 1);
    world.pass(seconds(2));
    let times = world.sent(0, Kind::Initiation);
    assert!(apart(&[start, times[1]], 15.0), "{times:?}");
    world.send(0, b"found");
    world.pass(seconds(1));
    assert_eq!(world.ends[1].came, [b"found"]);

    // The other way around, the one that restarted starts.
    world.restart(0);
    world.send(0, b"me again");
    world.pass(seconds(1));
    assert_eq!(world.ends[1].came.last().unwrap(), b"me again");
}

/// Under traffic, the side that started it asks for a new key after two
/// minutes, and not a packet is lost for it.
#[test]
fn a_key_is_replaced_under_traffic() {
    let mut world = World::new(8);
    let mut sent = [Vec::new(), Vec::new()];
    for n in 0..20_000u32 {
        let from = usize::from(n % 3 != 0);
        let packet = n.to_le_bytes();
        world.send(from, &packet);
        sent[from].push(packet.to_vec());
        world.pass(std::time::Duration::from_millis(50));
    }
    world.pass(seconds(1));
    for (from, sent) in sent.iter().enumerate() {
        assert_eq!(&world.ends[1 - from].came, sent);
    }
    // 1000 seconds.
    let times = world.sent(0, Kind::Initiation);
    assert_eq!(times.len(), 9, "{times:?}");
    let gaps = |pair: &[f64]| (120.0..120.2).contains(&(pair[1] - pair[0]));
    assert!(times.windows(2).all(gaps), "{times:?}");
    // Only the one that got a packet from the other first may have started.
    assert!(world.sent(1, Kind::Initiation).len() <= 1);
    assert!(world.ends.iter().all(|end| end.keys.len() <= 3));
}

/// So does a key that sealed very many packets, whichever side sent them.
#[test]
fn a_key_is_replaced_after_many_packets() {
    for from in [0, 1] {
        let mut world = connected(14);
        world.pass(seconds(10));
        let sent = |world: &World| world.sent(from, Kind::Initiation).len();
        let before = sent(&world);
        let key = world.ends[from].keys.values().next().unwrap();
        key.take(REKEY_AFTER_MESSAGES - 10, world.now).unwrap();
        for _ in 0..20 {
            world.send(from, b"one more");
        }
        assert_eq!(sent(&world), before + 1);
        world.pass(seconds(1));
        assert_eq!(world.ends[1 - from].agreed, 2);
        world.send(from, b"with the new key");
        world.pass(seconds(1));
        assert_eq!(
            world.ends[1 - from].came.last().unwrap(),
            b"with the new key"
        );
        assert_eq!(sent(&world), before + 1);
    }
}

/// A key with less than 15 seconds left is replaced when a packet comes, so
/// that there is one to answer with. That goes for each key.
#[test]
fn a_receiver_asks_before_its_key_ends() {
    let mut world = World::new(9);
    world.ends[0].initiate();
    world.pass(seconds(1));
    for keys in 1..5 {
        world.pass(seconds(162));
        world.send(1, b"early");
        world.pass(seconds(1));
        assert_eq!(world.sent(0, Kind::Initiation).len(), keys);
        world.pass(seconds(2));
        world.send(1, b"late");
        world.send(1, b"later");
        world.pass(seconds(1));
        assert_eq!(world.sent(0, Kind::Initiation).len(), keys + 1);
    }
    assert_eq!(world.sent(1, Kind::Initiation), []);
}

/// An answer in time takes the place of an empty packet.
#[test]
fn an_answer_needs_no_empty_packet() {
    let mut world = connected(15);
    for _ in 0..10 {
        world.send(1, b"answer");
        world.pass(seconds(5));
        world.send(0, b"question");
        world.pass(seconds(5));
    }
    assert!(!world.log.iter().any(|(_, letter)| letter.is_keepalive()));
}

/// Without packets there is no traffic, and after nine minutes no key.
#[test]
fn an_idle_peer_is_silent_and_forgets_its_keys() {
    let mut world = connected(10);
    world.pass(seconds(30));
    let sent = world.log.len();
    assert!(world.ends.iter().all(|end| end.keys.len() == 1));
    world.pass(seconds(500));
    assert!(world.ends.iter().all(|end| end.keys.len() == 1));
    world.pass(seconds(20));
    assert!(world.ends.iter().all(|end| end.keys.is_empty()));
    assert!(world
        .ends
        .iter()
        .all(|end| end.peer.timers.next().is_none()));
    assert_eq!(world.log.len(), sent);
}

#[test]
fn a_keepalive_that_was_asked_for_never_stops() {
    let mut world = World::new(11);
    world.ends[0].peer.timers.set_interval(Some(seconds(25)));
    world.ends[0].keepalive();
    world.pass(seconds(3600));
    assert_eq!(data(&world, 0) + data(&world, 1), 0);
    let mut times = world.sent(0, Kind::Data);
    times.extend(world.sent(0, Kind::Initiation));
    times.sort_by(f64::total_cmp);
    assert!(times.windows(2).all(|pair| pair[1] - pair[0] < 25.001));
    let empty = world.sent(0, Kind::Data).len();
    assert!((140..=175).contains(&empty), "{empty}");

    world.ends[0].peer.timers.set_interval(None);
    world.pass(seconds(600));
    assert_eq!(world.ends[0].peer.timers.next(), None);
}

/// An end that is down does nothing by itself, and is up again at once.
#[test]
fn timers_stop() {
    let mut world = connected(12);
    let timers = &mut world.ends[0].peer.timers;
    timers.set_interval(Some(seconds(5)));
    timers.stop();
    assert_eq!(timers.next(), None);
    timers.sent_data(Instant(0), 0);
    timers.received_data(Instant(0));
    timers.initiated(Instant(0), 0);
    timers.keyed(Instant(0));
    assert_eq!(timers.next(), None);
    assert!(!timers.initiate(world.now));
    timers.stop();
    timers.start();
    assert_eq!(timers.interval(), Some(seconds(5)));
    assert!(timers.initiate(world.now));
}

/// With an identity that changed, the old keys open but do not seal, and
/// the next packet shakes hands again without waiting.
#[test]
fn keys_that_must_not_seal_are_replaced() {
    let mut world = connected(13);
    world.ends[0].peer.stop_sealing();
    world.send(1, b"still opens");
    world.send(0, b"with a new key");
    assert_eq!(world.sent(0, Kind::Initiation).len(), 2);
    world.pass(seconds(1));
    assert_eq!(world.ends[0].came, [b"still opens"]);
    assert_eq!(world.ends[1].came[1], b"with a new key");
}
