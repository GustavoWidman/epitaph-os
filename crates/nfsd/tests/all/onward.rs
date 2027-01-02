//! A server that goes on in the place of another one.

use crate::common;

use std::rc::Rc;

use common::{address, connection, files::Files, limits, onward::go_on, Client, ROOT, SECOND};
use nfs::{
    attr::Kind,
    handle::{Handle, StateId},
    ops::{Channel, Claim, Open, Operation},
    status::Status,
};
use nfsd::{
    connections::{Admission, Connections},
    limits::Limits,
    state::{
        Arrival, Known, KnownBinding, KnownClient, KnownGrace, KnownLocker, KnownOpen,
        KnownRevoked, KnownSession, KnownSlot, Peer, State,
    },
};

const NOW: u64 = 1_000 * SECOND;
const WRONG: Status = Status::SERVERFAULT;

fn open(client: &mut Client, handle: &Handle, owner: &[u8]) -> Result<StateId, Status> {
    let open = Open {
        access: 3,
        owner,
        making: None,
        claim: Claim::Current,
    };
    client.ask(
        |compound| {
            compound.put(handle);
            compound.open(&open);
        },
        |mut answers| {
            let status = answers.status();
            answers.done(Operation::PUTFH).unwrap();
            answers.open().map(|open| open.state).map_err(|_| status)
        },
    )
}

fn close(client: &mut Client, handle: &Handle, state: StateId) -> Status {
    client.status(|compound| {
        compound.put(handle);
        compound.close(state);
    })
}

/// Whatever clients had is there, by the names that they know, and a request
/// that is sent again is not carried out again.
#[test]
fn clients_do_not_see_that_it_is_another_one() {
    let files = Files::new(limits());
    let node = files.add(ROOT, "file", Kind::Regular, b"some bytes");
    let handle = files.handle_of(node);
    let mut gone = Client::new(&files, "gone", 1);
    let mut client = Client::new(&files, "client", 2);
    let states = [b"a", b"b", b"c"].map(|owner| open(&mut client, &handle, owner).unwrap());
    open(&mut gone, &handle, b"a").unwrap();
    let key = files.state.borrow().clients(0).next().unwrap().key;
    files.state.borrow_mut().drop_client(key);
    nfsd::serve::let_go(&files);
    assert_eq!(close(&mut client, &handle, states[1]), Status::OK);
    // It changes something, so the client may want the answer again.
    let request = client.request(3, |compound| {
        compound.put_root();
        compound.remove(b"file");
    });
    let answer = client.send(&request);

    files.go_on();
    assert_eq!(client.send(&request), answer);
    for state in [states[0], states[2]] {
        let tested = client.ask(
            |compound| compound.test_states(&[state]),
            |mut answers| answers.test_states(1).unwrap().collect::<Vec<_>>(),
        );
        assert_eq!(tested, [Status::OK]);
        assert_eq!(close(&mut client, &handle, state), Status::OK);
    }
    // What is new gets a place that was free, and a name that nothing had.
    let state = open(&mut client, &handle, b"d").unwrap();
    assert!(!states.contains(&state));
    assert_eq!(close(&mut client, &handle, state), Status::OK);
    assert_eq!(files.open_count(), 0);
    let state = &mut *files.state.borrow_mut();
    let key = state.clients(0).next().unwrap().key;
    state.drop_client(key);
    assert_eq!(state.used(), 0);
}

/// A server with less memory has all that there is, and nothing more until
/// there is room.
#[test]
fn a_smaller_server_takes_nobody_anything() {
    let files = Files::new(limits());
    let node = files.add(ROOT, "file", Kind::Regular, b"some bytes");
    let handle = files.handle_of(node);
    let mut client = Client::new(&files, "client", 1);
    let mut other = Client::new(&files, "other", 2);
    let owners: Vec<_> = (0..200_u32).map(u32::to_be_bytes).collect();
    let states = owners.iter().map(|owner| open(&mut client, &handle, owner));
    let states: Vec<_> = states.map(Result::unwrap).collect();
    let small = Limits {
        memory: 1 << 17,
        clients: 1,
        ..limits()
    };
    let next = go_on(&files.state.borrow(), small, files.now.get());
    assert!(next.used() > small.memory);
    *files.state.borrow_mut() = next;
    for client in [&mut client, &mut other] {
        assert_eq!(open(client, &handle, b"new"), Err(Status::DELAY));
    }
    assert_eq!(files.state.borrow().clients(0).count(), 2);
    for state in states {
        assert_eq!(close(&mut client, &handle, state), Status::OK);
    }
    assert!(open(&mut other, &handle, b"new").is_ok());
}

#[test]
fn connections_go_on_whatever_the_limit() {
    let all = &mut Connections::new(2);
    let ids: Vec<_> = (0..3).map(|at| all.go_on(address(at), NOW)).collect();
    assert!(ids.iter().all(Result::is_ok));
    assert_eq!(all.len(), 3);
    assert_eq!(all.admit(address(9), NOW), Admission::Refused);

    let files = Files::new(limits());
    let _client = Client::new(&files, "client", 1);
    let state = &mut *files.state.borrow_mut();
    let place = 0;
    let (first, second) = (connection(), connection());
    state.bind_again(first, place, false).unwrap();
    state.bind_again(second, place, true).unwrap();
    assert_eq!(state.bind_again(second, 1, true), Err(WRONG));
    let bound: Vec<_> = state.known_bindings().collect();
    let wanted = [(first, false), (second, true)].map(|(connection, calls_back)| KnownBinding {
        connection,
        session: place,
        calls_back,
    });
    assert!(bound.ends_with(&wanted), "{bound:?}");
}

const KNOWN: Known = Known {
    secret: [1, 2],
    instance: 5,
    serial: 9,
    number: 3,
    grace: KnownGrace::Open {
        ends: SECOND,
        most: SECOND,
    },
};

const FORE: Channel = Channel {
    most_request: 1024,
    most_reply: 1024,
    most_kept: 512,
    most_operations: 8,
    slots: 1,
};

fn known_client(place: u32, name: &[u8]) -> KnownClient<'_> {
    KnownClient {
        id: 7 << 32 | u64::from(place),
        name,
        verifier: [0; 8],
        peer: Peer {
            address: address(1),
            who: None,
        },
        has_reclaimed: true,
        may_be_listed: true,
        creation: 1,
        created: None,
    }
}

fn known_session(place: u32, client: u32) -> KnownSession {
    let mut id = [0; 16];
    id[..4].copy_from_slice(&place.to_be_bytes());
    KnownSession {
        id,
        client,
        fore: FORE,
        program: 1,
    }
}

fn known_open(place: u32, owner: &[u8]) -> KnownOpen<'_, Rc<u32>> {
    KnownOpen {
        place,
        client: 2,
        serial: 1,
        sequence: 1,
        owner,
        handle: Handle::new(b"file").unwrap(),
        files: [Some(Rc::new(0)), None],
        // To read, and nobody else is denied anything.
        kinds: 1 << 1,
    }
}

fn known_locker(place: u32, open: u32, owner: &[u8]) -> KnownLocker<'_> {
    KnownLocker {
        place,
        open,
        serial: 1,
        sequence: 1,
        owner,
        number: 1,
        runs: 2,
    }
}

fn arrival() -> Arrival<Rc<u32>> {
    let mut all = Arrival::new(limits(), NOW, &KNOWN);
    all.before(b"b", true).unwrap();
    all.client(&known_client(2, b"a")).unwrap();
    let slot = std::iter::once(KnownSlot::default());
    all.session(&known_session(4, 2), slot).unwrap();
    all.open(known_open(3, b"x")).unwrap();
    all.open(known_open(5, b"y")).unwrap();
    all.locker(&known_locker(1, 3, b"it")).unwrap();
    all
}

/// Puts something into what arrives.
type Put<'a> = &'a dyn Fn(&mut Arrival<Rc<u32>>) -> Result<(), Status>;

/// Things that no server has are found, and are no reason to stop.
#[test]
fn what_does_not_belong_together_is_refused() {
    let state: State<_> = arrival().finish().unwrap();
    assert_eq!(state.clients(NOW).count(), 1);
    let refused = |put: Put<'_>| {
        assert_eq!(put(&mut arrival()), Err(WRONG));
    };
    // Names that are not in order, and two clients with one place or name.
    refused(&|all| all.before(b"b", true));
    refused(&|all| all.client(&known_client(2, b"c")));
    refused(&|all| all.client(&known_client(3, b"a")));

    let slots = |count| std::iter::repeat_n(KnownSlot::default(), count);
    refused(&|all| all.session(&known_session(4, 2), slots(1)));
    refused(&|all| all.session(&known_session(5, 1), slots(1)));
    refused(&|all| all.session(&known_session(5, 2), slots(0)));
    refused(&|all| all.session(&known_session(5, 2), slots(2)));

    refused(&|all| all.open(known_open(3, b"z")));
    refused(&|all| all.open(known_open(1 << 31, b"z")));
    refused(&|all| all.open(known_open(6, b"x")));
    let open = |change: fn(&mut KnownOpen<'_, Rc<u32>>)| {
        let mut open = known_open(6, b"z");
        change(&mut open);
        assert_eq!(arrival().open(open), Err(WRONG));
    };
    open(|open| open.client = 1);
    open(|open| open.files = [None, None]);
    open(|open| open.kinds = 1 << 2);
    open(|open| open.kinds = 0);

    refused(&|all| all.locker(&known_locker(1, 5, b"it")));
    refused(&|all| all.locker(&known_locker(1 << 31, 5, b"it")));
    refused(&|all| all.locker(&known_locker(2, 4, b"it")));
    // One number for two owners, two for one, and one that nobody has yet.
    refused(&|all| all.locker(&known_locker(2, 5, b"other")));
    let locker = |change: fn(&mut KnownLocker<'_>)| {
        let mut locker = known_locker(2, 5, b"it");
        change(&mut locker);
        assert_eq!(arrival().locker(&locker), Err(WRONG));
    };
    locker(|locker| locker.number = 2);
    locker(|locker| locker.number = 4);
    locker(|locker| locker.runs = 1);
    arrival().locker(&known_locker(2, 5, b"it")).unwrap();
    let revoked = KnownRevoked {
        client: 1,
        place: 0,
        serial: 1,
    };
    refused(&|all| all.revoked(&revoked));
}

/// The time for those of before goes on where it was.
#[test]
fn a_time_of_grace_goes_on() {
    let mut state = arrival().finish().unwrap();
    assert_eq!(state.check_grace(), Err(Status::GRACE));
    state.expire(NOW + SECOND);
    assert_eq!(state.known(NOW + SECOND / 2).grace, {
        let half = SECOND / 2;
        KnownGrace::Open {
            ends: half,
            most: half,
        }
    });
    state.expire(NOW + SECOND + 1);
    assert_eq!(state.known(NOW).grace, KnownGrace::Ending);
    let next = go_on(&state, limits(), NOW);
    assert!(!next.is_listed());
}
