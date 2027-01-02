use crate::common;

use common::{address, Noise, SECOND};
use nfsd::{
    address::Address,
    connections::{
        Admission, ConnectionId, Connections, ARRIVAL, IDLE, PAUSE, STRANGERS, STRANGERS_BESIDE,
    },
};

const MOST: usize = 256;

fn admit(all: &mut Connections, from: Address, now: u64) -> (ConnectionId, Option<ConnectionId>) {
    match all.admit(from, now) {
        Admission::Admitted(id, gone) => (id, gone),
        Admission::Refused => panic!("refused"),
    }
}

#[test]
fn a_place_makes_room_by_its_own() {
    let all = &mut Connections::new(MOST);
    let (honest, _) = admit(all, address(1), 0);
    let ids: Vec<_> = (0..STRANGERS_BESIDE as u64)
        .map(|now| admit(all, address(2), 1 + now))
        .collect();
    assert!(ids.iter().all(|(_, gone)| gone.is_none()));
    let (_, gone) = admit(all, address(2), 100);
    assert_eq!(gone, Some(ids[0].0));
    // Its requests are being carried out, or it has a client.
    all.begin(ids[1].0);
    all.begin(ids[2].0);
    all.end(ids[2].0, 100, true);
    let (_, gone) = admit(all, address(2), 101);
    assert_eq!(gone, None);
    let (_, gone) = admit(all, address(2), 102);
    assert_eq!(gone, Some(ids[3].0));
    all.remove(honest);
    all.remove(honest);
    assert_eq!(all.len(), STRANGERS_BESIDE + 1);
}

#[test]
fn many_places_do_not_push_out_a_busy_one() {
    let all = &mut Connections::new(MOST);
    let (honest, _) = admit(all, address(1), 0);
    all.begin(honest);
    for at in 0..2000_u64 {
        let [.., high, low] = at.to_be_bytes();
        let (_, gone) = admit(all, Address::v4([10, 0, high, low]), 1 + at);
        assert_ne!(gone, Some(honest));
        assert!(all.len() <= STRANGERS);
    }
    all.end(honest, 5000, false);
    // From here on it is the oldest of all that are alone.
    let (_, gone) = admit(all, address(9), 5000);
    assert_eq!(gone, Some(honest));
}

/// Clients take the places of strangers, and nobody takes theirs.
#[test]
fn clients_can_have_all() {
    let all = &mut Connections::new(8);
    for at in 0..8 {
        let (id, _) = admit(all, address(at), 0);
        all.begin(id);
        all.end(id, 0, true);
    }
    assert_eq!(all.admit(address(9), 1), Admission::Refused);
    assert_eq!(all.len(), 8);
}

#[test]
fn strangers_have_half_at_most() {
    let all = &mut Connections::new(8);
    for at in 0..100 {
        admit(all, address(at), at.into());
        assert!(all.len() <= 4);
    }
}

/// If a request of each is being carried out, there is no room for a new one.
#[test]
fn none_goes_that_is_busy() {
    let all = &mut Connections::new(MOST);
    for at in 0..STRANGERS as u8 {
        let (id, _) = admit(all, address(at), 0);
        all.begin(id);
    }
    assert_eq!(all.admit(address(200), 1), Admission::Refused);
    assert_eq!(all.next_time(), None);
}

#[test]
fn silent_ones_go() {
    let all = &mut Connections::new(MOST);
    let (idle, _) = admit(all, address(1), 0);
    let (amid, _) = admit(all, address(2), 0);
    all.heard(amid, 10, true);
    assert_eq!(all.next_time(), Some(10 + PAUSE));
    assert_eq!(all.expire(9 + PAUSE), None);
    all.heard(amid, 9 + PAUSE, true);
    // A byte now and then is not enough.
    let mut now = 9 + PAUSE;
    while all.next_time() == Some(now + PAUSE) {
        now += PAUSE - SECOND;
        all.heard(amid, now, true);
    }
    assert_eq!(all.next_time(), Some(10 + ARRIVAL));
    assert_eq!(all.expire(10 + ARRIVAL), Some(amid));
    assert_eq!(all.expire(10 + ARRIVAL), None);
    all.begin(idle);
    assert_eq!(all.expire(IDLE), None);
    all.end(idle, SECOND, true);
    assert_eq!(all.expire(IDLE), None);
    assert_eq!(all.expire(IDLE + SECOND), Some(idle));
    assert!(all.is_empty());
}

#[test]
fn numbers_are_used_once() {
    let mut noise = Noise::new(8);
    let all = &mut Connections::new(MOST);
    let mut seen = std::collections::HashSet::new();
    for now in 0..5000 {
        let (id, _) = admit(all, address(noise.below(256) as u8), now);
        assert!(seen.insert(id));
        if noise.below(3) == 0 {
            all.remove(id);
        }
    }
}
