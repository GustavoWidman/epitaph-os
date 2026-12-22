//! An end with too much to do, and who may still shake hands with it.

use net::Instant;
use wireguard::{
    cookie::{Admission, Checker, Signer, Source},
    message::{Initiation, Kind},
    Secret,
};

use crate::ends::{millis, seconds, source, Random, World};

/// An end that is busy answers with a cookie, and takes the next try, five
/// seconds later, that has it.
#[test]
fn a_busy_end_asks_for_an_address() {
    let mut world = World::new(1);
    world.ends[1].waiting = 512;
    world.send(0, b"please");
    world.pass(seconds(4));
    assert_eq!(world.sent(1, Kind::Cookie), [0.01]);
    assert_eq!(world.sent(1, Kind::Response), []);
    world.pass(seconds(2));
    assert_eq!(world.sent(1, Kind::Cookie).len(), 1);
    assert_eq!(world.sent(1, Kind::Response).len(), 1);
    assert_eq!(world.ends[1].came, [b"please"]);
}

/// The one that is busy can also be who started the handshake.
#[test]
fn a_busy_end_asks_for_a_cookie_with_a_response_too() {
    let mut world = World::new(2);
    world.ends[0].waiting = 4096;
    world.send(0, b"hello");
    world.pass(seconds(1));
    assert_eq!(world.sent(1, Kind::Response).len(), 1);
    assert_eq!(world.sent(0, Kind::Cookie).len(), 1);
    assert_eq!(world.ends[0].agreed, 0);
    world.pass(seconds(6));
    assert_eq!(world.ends[1].came, [b"hello"]);
}

/// Who sends from an address it is not at never gets its cookie, and a
/// cookie of one address is none for another.
#[test]
fn a_cookie_is_for_one_address() {
    let mut random = Random::new(3);
    let public = [9; 32];
    let now = Instant(0);
    let checker = Checker::new(&public, random.secret(), now);
    let mut signer = Signer::new(&public);
    let mut message = [7; Initiation::LEN];
    let here = source("192.0.2.1:1000");
    signer.sign(&mut message, now);
    let reply = checker.reply(&message, 5, &here, random.bytes()).unwrap();
    assert!(signer.take(&reply, now));
    signer.sign(&mut message, now);
    let admit = |message: &[u8], source: &Source| checker.admit(message, source, true, || true);
    assert_eq!(admit(&message, &here), Admission::Take);
    for there in [
        "192.0.2.1:1001",
        "192.0.2.2:1000",
        "[::ffff:192.0.2.1]:1000",
    ] {
        assert_eq!(admit(&message, &source(there)), Admission::Cookie);
    }
    message[8] ^= 1;
    assert_eq!(admit(&message, &here), Admission::Drop);
}

/// A cookie answers one message of the peer, and no other.
#[test]
fn a_cookie_no_one_asked_for_is_none() {
    let mut random = Random::new(4);
    let public = [9; 32];
    let now = Instant(0);
    let checker = Checker::new(&public, random.secret(), now);
    let mut signer = Signer::new(&public);
    let here = source("192.0.2.1:1000");
    let mut message = [7; Initiation::LEN];
    signer.sign(&mut message, now);
    let reply = checker.reply(&message, 5, &here, random.bytes()).unwrap();
    assert!(!Signer::new(&public).take(&reply, now), "nothing was sent");
    let mut other = [8; Initiation::LEN];
    signer.sign(&mut other, now);
    assert!(!signer.take(&reply, now), "it is for an older message");
    signer.sign(&mut message, now);
    assert!(signer.take(&reply, now));
    assert!(!signer.take(&reply, now), "it came already");
}

/// The secret changes after two minutes, and a cookie is not used in the
/// last five seconds before that.
#[test]
fn a_cookie_gets_old() {
    let mut random = Random::new(5);
    let public = [9; 32];
    let at = |time| Instant(0) + seconds(time);
    let mut checker = Checker::new(&public, random.secret(), at(0));
    let mut signer = Signer::new(&public);
    let here = source("[2001:db8::1]:7");
    let mut message = [7; Initiation::LEN];
    signer.sign(&mut message, at(0));
    let reply = checker.reply(&message, 5, &here, random.bytes()).unwrap();
    assert!(signer.take(&reply, at(0)));
    signer.sign(&mut message, at(114));
    let with = message;
    assert_ne!(with[132..], [0; 16]);
    signer.sign(&mut message, at(115));
    assert_eq!(message[132..], [0; 16]);

    checker.renew(|| Secret::copy(&[1; 32]), at(119));
    assert_eq!(checker.admit(&with, &here, true, || true), Admission::Take);
    checker.renew(|| Secret::copy(&[1; 32]), at(120));
    assert_eq!(
        checker.admit(&with, &here, true, || true),
        Admission::Cookie
    );
}

/// Who proved its address is still held to a rate, and is not told.
#[test]
fn a_known_address_has_a_rate() {
    let mut world = World::new(6);
    world.ends[1].waiting = 512;
    world.ends[0].initiate();
    world.pass(millis(100));
    for _ in 0..20 {
        world.ends[0].initiate();
        world.pass(millis(25));
    }
    // One that asked, five at once, and those that half a second makes room
    // for.
    assert_eq!(world.sent(1, Kind::Cookie).len(), 1);
    let taken = world.sent(1, Kind::Response).len();
    assert!((13..=16).contains(&taken), "{taken}");
}
