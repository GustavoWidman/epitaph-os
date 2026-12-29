//! Nothing of a session or a handshake is kept once it is to be forgotten.
//! The keys are counted for the whole process, so this is one test.

use std::{sync::Arc, time::Duration};

use net::Instant;
use wireguard::{
    handshake::{Handshake, Identity, Opened},
    message::{Initiation, Response},
    transport::{is_any_alive, Keypair, LeftKey},
    Secret,
};

fn identity(number: u8) -> Identity {
    Identity::new(&Secret::copy(&[number; 32])).unwrap()
}

/// Has `first` start a handshake with `second` and take the answer, unless
/// `between` says something else.
fn shake(
    ends: &mut [(Identity, Handshake); 2],
    seconds: u64,
    between: impl FnOnce(&mut Handshake),
) -> Option<[Keypair; 2]> {
    let [(first, asks), (second, answers)] = ends;
    let now = Instant(0) + Duration::from_secs(seconds);
    let random = |number| Secret::copy(&[number; 32]);
    let wall = Duration::from_secs(seconds);
    let initiation = asks.initiate(first, 1, &random(20), wall)?;
    let opened = Opened::new(second, Initiation::read(&initiation.write()))?;
    assert!(answers.accept(second, opened, now));
    let (response, theirs) = answers.respond(2, &random(21), now)?;
    between(asks);
    let response = Response::read(&response.write());
    let own = asks.sent(&response)?.answered(first, &response, now)?;
    Some([own, theirs])
}

#[test]
fn what_is_forgotten_is_gone() {
    let (first, second) = (identity(1), identity(2));
    let (asks, answers) = (*second.public(), *first.public());
    let mut ends = [
        (first, Handshake::new(asks)),
        (second, Handshake::new(answers)),
    ];
    for (_, handshake) in &mut ends {
        handshake.preshare(Secret::copy(&[3; 32]));
    }
    assert!(!is_any_alive());
    let keys = shake(&mut ends, 1, |_| {}).unwrap().map(Arc::new);
    // Whoever still has one keeps it from being gone.
    let last = keys[1].clone();
    drop(keys);
    assert!(is_any_alive());
    let again = Keypair::again(LeftKey {
        initiator: true,
        local: 1,
        remote: 2,
        born: Instant(0),
        sending: None,
        receiving: Secret::copy(&[4; 32]),
        next: 7,
    });
    drop(last);
    assert!(is_any_alive());
    drop(again);
    assert!(!is_any_alive());

    // An answer that comes afterwards finds nothing to go with it.
    assert!(shake(&mut ends, 2, Handshake::forget).is_none());
    assert!(!is_any_alive());
    assert!(ends[0].1.preshared().is_zero());
    // The next handshake begins without the preshared key.
    assert!(shake(&mut ends, 3, |_| {}).is_none());
    ends[1].1.forget();
    assert!(shake(&mut ends, 4, |_| {}).is_some());
}
