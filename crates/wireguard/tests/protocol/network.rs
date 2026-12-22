//! Networks that lose, repeat and reorder.

use std::{collections::HashSet, time::Duration};

use wireguard::{message::Kind, Secret};

use crate::ends::{millis, seconds, source, Random, Weather, World};

/// Every packet that comes was sent, by the other, and comes once.
fn check(world: &World, sent: &[HashSet<Vec<u8>>; 2]) {
    for (from, sent) in sent.iter().enumerate() {
        let came = &world.ends[1 - from].came;
        let once: HashSet<_> = came.iter().cloned().collect();
        assert_eq!(once.len(), came.len(), "a packet came twice");
        assert!(once.is_subset(sent), "a packet came that was not sent");
    }
}

/// Two ends that talk now and then for an hour, and then on a network
/// without faults.
fn talk(seed: u64, weather: Weather) -> World {
    let mut world = World::new(seed);
    let mut random = Random::new(seed);
    world.weather = weather;
    let mut sent = [HashSet::new(), HashSet::new()];
    let end = world.now + seconds(3600);
    let mut number = 0u32;
    while world.now < end {
        // Bursts, and between them silence that may outlast a key.
        for _ in 0..random.below(60) {
            let from = random.below(2) as usize;
            let mut packet = number.to_le_bytes().to_vec();
            packet.resize(4 + random.below(100) as usize, from as u8);
            number += 1;
            world.send(from, &packet);
            sent[from].insert(packet);
            world.pass(millis(random.below(40)));
        }
        let longest = if random.chance(5) { 400_000 } else { 10_000 };
        world.pass(millis(random.below(longest)));
    }
    check(&world, &sent);
    world.weather = Weather {
        delay: weather.delay,
        ..Weather::default()
    };
    // The last handshake may still have to be found lost.
    world.pass(seconds(30));
    for from in [0, 1] {
        world.send(from, b"the end");
        world.pass(seconds(7));
        assert_eq!(world.ends[1 - from].came.last().unwrap(), b"the end");
    }
    // Of the keys that were given up, none is left behind.
    for end in &mut world.ends {
        for key in end.peer.clear().into_iter().flatten() {
            end.keys.remove(&key.local()).unwrap();
        }
        assert!(end.keys.is_empty());
    }
    world
}

fn arrived(world: &World) -> f64 {
    let data = [0, 1]
        .map(|from| world.ends[from].came.len())
        .iter()
        .sum::<usize>();
    let log = world.log.iter();
    let sent = log.filter(|(_, letter)| letter.kind() == Kind::Data && !letter.is_keepalive());
    data as f64 / sent.count() as f64
}

#[test]
fn nothing_is_lost_on_a_good_network() {
    for seed in 0..10 {
        let weather = Weather {
            delay: millis(20),
            ..Weather::default()
        };
        assert_eq!(arrived(&talk(seed, weather)), 1.0);
    }
}

/// Repeated and reordered messages cost next to nothing. What is lost is on
/// the way when its key ends, or when handshakes of both sides cross.
#[test]
fn order_does_not_matter() {
    for seed in 0..10 {
        let weather = Weather {
            repeated: 30,
            delay: millis(5),
            spread: millis(300),
            ..Weather::default()
        };
        let arrived = arrived(&talk(seed, weather));
        assert!(arrived > 0.99, "{arrived}");
    }
}

#[test]
fn a_bad_network_loses_only_what_it_drops() {
    for seed in 0..10 {
        let weather = Weather {
            lost: 30,
            repeated: 10,
            delay: millis(5),
            spread: millis(200),
        };
        let arrived = arrived(&talk(seed, weather));
        assert!(arrived > 0.6, "{arrived}");
    }
}

/// Both start at the same moment. They come to agree, on keys that work both
/// ways.
#[test]
fn two_handshakes_at_once_end_in_one_session() {
    for seed in 0..50 {
        let mut world = World::new(seed);
        world.weather.spread = millis(seed % 5);
        world.send(0, b"zero");
        world.send(1, b"one");
        world.pass(seconds(20));
        for n in 0..10u8 {
            world.send(usize::from(n % 2), &[n]);
        }
        world.pass(seconds(20));
        assert_eq!(world.ends[0].came.len(), 6, "seed {seed}");
        assert_eq!(world.ends[1].came.len(), 6, "seed {seed}");
    }
}

/// An end that moves is found by its next packet, whichever that is.
#[test]
fn an_end_can_move() {
    let mut world = World::new(3);
    world.send(0, b"here");
    world.pass(seconds(1));
    for (n, address) in ["198.51.100.7:9", "[2001:db8:7::1]:1024", "192.0.2.1:51820"]
        .map(source)
        .into_iter()
        .enumerate()
    {
        world.ends[0].address = address;
        if n == 1 {
            world.ends[0].initiate();
        } else {
            world.send(0, b"moved");
        }
        world.pass(seconds(6));
        assert_eq!(world.ends[1].endpoint, address);
        world.send(1, b"answer");
        world.pass(seconds(6));
        assert_eq!(world.ends[0].came.len(), n + 1);
    }
    // A stranger who repeats an old message from elsewhere moves no one.
    let (_, mut old) = world
        .log
        .iter()
        .rev()
        .find(|(_, letter)| letter.kind() == Kind::Data)
        .cloned()
        .unwrap();
    let endpoint = world.ends[0].endpoint;
    old.from = source("203.0.113.1:1");
    assert_eq!(old.to, world.ends[0].address);
    world.carry(old);
    world.pass(seconds(1));
    assert_eq!(world.ends[0].endpoint, endpoint);
}

/// A recorded initiation starts nothing, whether at once or later.
#[test]
fn an_old_initiation_is_worth_nothing() {
    let mut world = World::new(4);
    world.send(0, b"one");
    world.pass(seconds(1));
    let initiation = world.log[0].1.clone();
    assert_eq!(initiation.kind(), Kind::Initiation);
    for wait in [0, 1, 100, 1000] {
        world.pass(seconds(wait));
        world.carry(initiation.clone());
        world.pass(seconds(1));
        assert_eq!(world.sent(1, Kind::Response).len(), 1);
    }
}

/// More than one initiation in 20 milliseconds is a flood, even from the
/// peer itself.
#[test]
fn initiations_have_to_be_apart() {
    let mut world = World::new(5);
    for _ in 0..3 {
        world.ends[0].initiate();
        world.pass(millis(17));
    }
    world.pass(seconds(1));
    assert_eq!(world.sent(0, Kind::Initiation).len(), 3);
    assert_eq!(world.sent(1, Kind::Response).len(), 2);
}

/// A preshared key that only one side has makes the answer worthless. Once
/// the other has it too, the handshake goes through.
#[test]
fn both_need_the_preshared_key() {
    let mut world = World::new(6);
    world.ends[0].handshake.preshare(Secret::copy(&[5; 32]));
    world.send(0, b"psst");
    world.pass(seconds(12));
    assert_eq!(world.ends[1].agreed + world.ends[0].agreed, 0);
    assert!(world.sent(1, Kind::Response).len() >= 2);
    world.ends[1].handshake.preshare(Secret::copy(&[5; 32]));
    world.pass(seconds(12));
    assert_eq!(world.ends[1].came, [b"psst"]);
}

/// An end that sleeps for longer than any key lives finds new ones.
#[test]
fn a_long_sleep_ends_well() {
    let mut world = World::new(7);
    world.send(0, b"before");
    world.pass(seconds(1));
    world.pass(Duration::from_secs(86_400 * 30));
    world.send(1, b"after");
    world.pass(seconds(1));
    assert_eq!(world.ends[0].came, [b"after"]);
}
