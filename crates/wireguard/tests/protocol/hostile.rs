//! Messages that no honest peer sends. None may change anything, and none
//! may panic: tests are built with overflow checks.
//!
//! `WIREGUARD_CASES` sets how many each test tries.

use std::sync::Arc;

use wireguard::{
    cookie::{Admission, Checker, Signer},
    handshake::Opened,
    inner,
    message::{Cookie, Data, Initiation, Kind, Response},
};

use crate::ends::{seconds, source, Letter, Random, World};

fn cases() -> u64 {
    let cases = std::env::var("WIREGUARD_CASES").ok();
    cases.map_or(3000, |cases| cases.parse().unwrap())
}

/// Bytes of any length up to `most`, that often start like a message.
fn garbage(random: &mut Random, most: u64) -> Vec<u8> {
    let len = match random.below(4) {
        0 => [16, 32, 64, 92, 148][random.below(5) as usize],
        _ => random.below(most),
    };
    let mut bytes: Vec<u8> = (0..len).map(|_| random.number() as u8).collect();
    if random.chance(80) && len >= 4 {
        bytes[..4].copy_from_slice(&[random.below(6) as u8, 0, 0, 0]);
    }
    bytes
}

/// `message` with something wrong.
fn damaged(random: &mut Random, message: &[u8]) -> Vec<u8> {
    let mut bytes = message.to_vec();
    match random.below(4) {
        0 => bytes.truncate(random.below(bytes.len() as u64) as usize),
        1 => bytes.push(random.number() as u8),
        _ => {
            for _ in 0..=random.below(3) {
                let at = random.below(bytes.len() as u64) as usize;
                bytes[at] ^= 1 << random.below(8);
            }
        }
    }
    bytes
}

#[test]
fn garbage_is_no_message() {
    let mut random = Random::new(1);
    let mut world = World::new(1);
    world.send(0, b"a session to disturb");
    world.pass(seconds(1));
    let sent = world.log.len();
    for _ in 0..cases() {
        let message = garbage(&mut random, 300);
        let Some(head) = message.first_chunk() else {
            continue;
        };
        if Kind::of(*head, message.len()).is_none() {
            continue;
        }
        let from = source("203.0.113.9:9");
        for to in [0, 1] {
            let to = world.ends[to].address;
            let message = message.clone();
            world.carry(Letter { from, to, message });
        }
    }
    world.pass(seconds(1));
    assert_eq!(world.log.len(), sent, "garbage was answered");
    assert_eq!(world.ends[1].came.len(), 1);
    assert!(world.ends.iter().all(|end| end.endpoint.port >= 51820));
}

/// Every message of a session, damaged, changes neither side: the session
/// goes on, and nothing else comes out.
#[test]
fn a_damaged_message_is_worth_nothing() {
    let mut random = Random::new(2);
    for seed in 0..cases() / 100 {
        let mut world = World::new(seed);
        world.send(0, b"forth");
        world.pass(seconds(1));
        world.send(1, b"back");
        world.pass(seconds(1));
        let recorded = world.log.clone();
        for (_, letter) in &recorded {
            for _ in 0..20 {
                let mut letter = letter.clone();
                letter.message = damaged(&mut random, &letter.message);
                if letter.message.len() < 4 {
                    continue;
                }
                world.carry(letter);
            }
        }
        world.pass(seconds(2));
        assert_eq!(world.log.len(), recorded.len());
        assert_eq!(world.ends[0].came, [b"back"]);
        assert_eq!(world.ends[1].came, [b"forth"]);
        world.send(0, b"on");
        world.pass(seconds(1));
        assert_eq!(world.ends[1].came.last().unwrap(), b"on");
    }
}

/// What gets past the codes, because its sender knows the public key, still
/// has to be sealed.
#[test]
fn a_well_signed_message_can_still_be_garbage() {
    let mut random = Random::new(3);
    let world = World::new(3);
    let end = &world.ends[1];
    let public = end.identity.public();
    let checker = Checker::new(public, random.secret(), world.now);
    let mut signer = Signer::new(public);
    let from = source("203.0.113.9:9");
    for _ in 0..cases() / 10 {
        let mut message = [0; Initiation::LEN];
        message.fill_with(|| random.number() as u8);
        signer.sign(&mut message, world.now);
        let admitted = checker.admit(&message, &from, false, || false);
        assert_eq!(admitted, Admission::Take);
        let initiation = Initiation::read(&message);
        assert!(Opened::new(&end.identity, initiation).is_none());

        let mut reply = checker.reply(&message, 1, &from, random.bytes()).unwrap();
        reply.cookie[random.below(32) as usize] ^= 1 << random.below(8);
        assert!(!signer.take(&reply, world.now));
    }
    for len in 0..100 {
        let short = vec![0; len];
        let admitted = checker.admit(&short, &from, true, || true);
        assert_eq!(admitted, Admission::Drop);
        assert_eq!(
            checker.reply(&short, 1, &from, [0; 24]).is_some(),
            len >= 32
        );
    }
}

/// An ephemeral key that makes every exchange zero ends a handshake.
#[test]
fn a_degenerate_key_ends_the_handshake() {
    let mut world = World::new(4);
    world.ends[0].initiate();
    let letter = world.ends[0].out.pop().unwrap();
    let message: &[u8; 148] = letter.message[..].try_into().unwrap();
    let mut initiation = Initiation::read(message);
    initiation.ephemeral = [0; 32];
    assert!(Opened::new(&world.ends[1].identity, initiation).is_none());
    let response = Response {
        sender: 1,
        receiver: world.ends[0].handshake.index().unwrap(),
        ephemeral: [0; 32],
        empty: [0; 16],
    };
    let sent = world.ends[0].handshake.sent(&response).unwrap();
    let identity = &world.ends[0].identity;
    assert!(sent.answered(identity, &response, world.now).is_none());
}

/// Any counter and any text, with a key that is real.
#[test]
fn a_packet_with_a_real_index_still_needs_the_key() {
    let mut random = Random::new(5);
    let mut world = World::new(5);
    world.send(0, b"x");
    world.pass(seconds(1));
    let key: Arc<_> = world.ends[1].keys.values().next().unwrap().clone();
    for _ in 0..cases() {
        let mut sealed = garbage(&mut random, 2000);
        assert!(key.open(random.number(), &mut sealed).is_none());
    }
    // Lengths the header promises and the message does not keep.
    for len in 0..16 {
        assert!(key.open(0, &mut vec![0; len]).is_none());
    }
}

#[test]
fn any_bytes_can_be_read() {
    let mut random = Random::new(6);
    for _ in 0..cases() * 10 {
        let bytes: [u8; 148] = random.bytes();
        assert_eq!(Initiation::read(&bytes).write()[4..116], bytes[4..116]);
        let bytes: [u8; 92] = random.bytes();
        assert_eq!(Response::read(&bytes).write()[4..60], bytes[4..60]);
        let bytes: [u8; 64] = random.bytes();
        assert_eq!(Cookie::read(&bytes).write()[4..], bytes[4..]);
        let bytes: [u8; 16] = random.bytes();
        assert_eq!(Data::read(&bytes).write()[4..], bytes[4..]);
    }
}

/// The length and the address that a packet says are within it.
#[test]
fn any_packet_can_be_inside() {
    let mut random = Random::new(7);
    let mut good = 0;
    for _ in 0..cases() * 10 {
        let mut packet = garbage(&mut random, 100);
        if let Some(first) = packet.first_mut().filter(|_| random.chance(90)) {
            *first = [0x45, 0x60][random.below(2) as usize] | *first & 0xf;
        }
        if random.chance(80) && packet.len() >= 6 {
            packet[2] = 0;
            packet[4] = 0;
        }
        if let Ok(inner) = inner::read(&packet, packet.len()) {
            assert!((20..=packet.len()).contains(&inner.len));
            good += 1;
        }
    }
    assert!(good > cases() / 10, "{good}");
}
