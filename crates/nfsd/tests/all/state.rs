//! What the server knows of its clients, without the files.

use crate::common;

use std::{collections::BTreeMap, rc::Rc};

use buffer::Bytes;
use common::{address, connection, limits, onward::go_on, Noise, CHANNEL, SECOND};
use nfs::{
    handle::{Handle, StateId},
    ops::{exchange, Channel, Turn},
    status::Status,
    xdr::View,
};
use nfsd::{
    address::Address,
    limits::{Limits, SESSIONS, SLOTS, UNCONFIRMED, UNCONFIRMED_BESIDE},
    request::{Introduction, NewSession, Protection},
    state::{
        ClientKey, NewClient, News, OpenedSession, Peer, Random, Shape, Standing, Started, State,
        Ticket, EXPIRED,
    },
    Outcome,
};

type Known = State<Rc<u32>>;

const NOW: u64 = 1_000 * SECOND;
const STANDING: Standing = Standing { slots: 8, lost: 0 };

fn state(limits: Limits) -> Known {
    State::new(limits, 5, Random([1, 2]))
}

/// Does what the caller of the state has to do for those who went.
fn settle(state: &mut Known) {
    while state.take_gone().is_some() {}
    write_list(state);
}

fn write_list(state: &mut Known) {
    while let Some(news) = state.news() {
        assert!(!state.is_listed());
        state.is_written(&news);
    }
    assert!(state.is_listed());
}

fn peer(last: u8) -> Peer {
    Peer {
        address: address(last),
        who: Some((0, 0)),
    }
}

/// A client says who it is.
fn introduce(
    state: &mut Known,
    now: u64,
    peer: &Peer,
    name: &str,
    verifier: u8,
    flags: u32,
) -> Outcome<NewClient> {
    let name = [Bytes::copy_from(name.as_bytes())];
    let introduction = Introduction {
        verifier: [verifier; 8],
        name: View::new(&name),
        flags,
        protection: Protection::None,
    };
    state.introduce(now, peer, &introduction, now as u32)
}

fn create(
    state: &mut Known,
    now: u64,
    peer: &Peer,
    client: &NewClient,
    fore: Channel,
) -> Outcome<OpenedSession> {
    let new = NewSession {
        client: client.id,
        sequence: client.sequence,
        flags: 0,
        fore,
        back: CHANNEL,
        program: 1,
    };
    state.create_session(now, peer, connection(), &new, Random([now, 0]))
}

/// A client that has a session.
fn client(
    state: &mut Known,
    now: u64,
    peer: &Peer,
    name: &str,
) -> Outcome<(ClientKey, OpenedSession)> {
    let new = introduce(state, now, peer, name, 1, 0)?;
    let session = create(state, now, peer, &new, CHANNEL)?;
    let key = state
        .clients(now)
        .find(|about| about.key.id() == new.id)
        .unwrap()
        .key;
    write_list(state);
    assert_eq!(state.name_to_write(key)?, name.as_bytes());
    state.complete_reclaim(key)?;
    Ok((key, session))
}

fn shape(start: &[u8]) -> Shape<'_> {
    Shape {
        operations: 3,
        len: 100,
        who: Some((0, 0)),
        start,
        rest: start.len(),
    }
}

fn start(
    state: &mut Known,
    now: u64,
    session: &OpenedSession,
    slot: u32,
    sequence: u32,
    is_kept: bool,
    bytes: &[u8],
) -> Outcome<Started> {
    let turn = Turn {
        session: session.id,
        sequence,
        slot,
        highest: slot,
    };
    state.start(now, connection(), &turn, is_kept, &shape(bytes))
}

fn ticket(started: Outcome<Started>) -> Ticket {
    match started {
        Ok(Started::New(ticket)) => ticket,
        other => panic!("not a new one: {other:?}"),
    }
}

/// The server of another kernel, which another compiler may have made, compares
/// these numbers with its own. They are SipHash-2-4 of a byte for whether there is
/// a user, the user and the group, the length of the start, the start, and the
/// length of the rest, all numbers with the lowest byte first.
#[test]
fn requests_have_the_same_hash_in_each_kernel() {
    let state = &mut state(limits());
    let (_, session) = client(state, NOW, &peer(1), "a").unwrap();
    for (slot, who) in [(0, Some((1000, 100))), (1, None)] {
        let turn = Turn {
            session: session.id,
            sequence: 1,
            slot,
            highest: slot,
        };
        let shape = Shape {
            who,
            rest: 300,
            ..shape(b"a request")
        };
        let ticket = ticket(state.start(NOW, connection(), &turn, true, &shape));
        state.finish(NOW, &ticket, None);
    }
    let (_, slots) = state.known_sessions().next().unwrap();
    let requests: Vec<_> = slots.take(2).map(|slot| slot.request).collect();
    assert_eq!(requests, [0x28a7_9668_cafa_fd98, 0xfa2d_bd80_e015_05ce]);
}

/// The table of RFC 8881, section 18.35.4.
#[test]
fn clients_introduce_themselves() {
    let state = &mut state(limits());
    let own = peer(1);
    let updates = exchange::UPDATES;
    assert_eq!(
        introduce(state, NOW, &own, "a", 1, updates),
        Err(Status::NOENT)
    );
    assert_eq!(introduce(state, NOW, &own, "a", 1, 8), Err(Status::INVAL));
    let first = introduce(state, NOW, &own, "a", 1, 0).unwrap();
    assert_eq!(first.flags & exchange::CONFIRMED, 0);
    // The same again, before it has a session: the number before is gone.
    let second = introduce(state, NOW + 1, &own, "a", 1, 0).unwrap();
    assert_ne!(first.id, second.id);
    let lost = create(state, NOW, &own, &first, CHANNEL);
    assert_eq!(lost, Err(Status::STALE_CLIENTID));
    create(state, NOW, &own, &second, CHANNEL).unwrap();
    let known = introduce(state, NOW, &own, "a", 1, 0).unwrap();
    assert_eq!((known.id, known.sequence), (second.id, second.sequence + 1));
    assert_ne!(known.flags & exchange::CONFIRMED, 0);
    assert_eq!(introduce(state, NOW, &own, "a", 1, updates), Ok(known));
    assert_eq!(
        introduce(state, NOW, &own, "a", 2, updates),
        Err(Status::NOT_SAME)
    );
    let other = Peer {
        who: Some((1000, 100)),
        ..own
    };
    assert_eq!(
        introduce(state, NOW, &other, "a", 1, updates),
        Err(Status::PERM)
    );
    assert_eq!(
        introduce(state, NOW, &other, "a", 1, 0),
        Err(Status::CLID_INUSE)
    );
    // After the lease the name is free.
    let late = NOW + 91 * SECOND;
    introduce(state, late, &other, "a", 1, 0).unwrap();
}

/// A client that restarted has a new verifier. What it had before goes with
/// the first session of the new one.
#[test]
fn a_restart_ends_what_a_client_had() {
    let state = &mut state(limits());
    let own = peer(1);
    let (key, session) = client(state, NOW, &own, "a").unwrap();
    let handle = Handle::new(b"file").unwrap();
    state
        .open(NOW, key, b"owner", &handle, 1, 0, Rc::new(1))
        .unwrap();
    let new = introduce(state, NOW, &own, "a", 2, 0).unwrap();
    let running = ticket(start(state, NOW, &session, 0, 1, false, b"x"));
    // A request of the old one is still being carried out.
    assert_eq!(create(state, NOW, &own, &new, CHANNEL), Err(Status::DELAY));
    state.finish(NOW, &running, None);
    create(state, NOW, &own, &new, CHANNEL).unwrap();
    assert!(state.take_gone().is_some() && state.take_gone().is_none());
    let old = start(state, NOW, &session, 0, 2, false, b"x");
    assert!(matches!(old, Err(Status::BADSESSION)));
    assert_eq!(state.clients(NOW).count(), 1);
}

#[test]
fn sessions_are_made_once_for_each_number() {
    let state = &mut state(limits());
    let own = peer(1);
    let mut new = introduce(state, NOW, &own, "a", 1, 0).unwrap();
    new.sequence += 1;
    let misordered = Err(Status::SEQ_MISORDERED);
    assert_eq!(create(state, NOW, &own, &new, CHANNEL), misordered);
    new.sequence -= 2;
    assert_eq!(create(state, NOW, &own, &new, CHANNEL), misordered);
    new.sequence += 1;
    assert_eq!(
        create(state, NOW, &peer(2), &new, CHANNEL),
        Err(Status::CLID_INUSE)
    );
    // That was the answer to this number.
    assert_eq!(
        create(state, NOW, &own, &new, CHANNEL),
        Err(Status::CLID_INUSE)
    );
    new.sequence += 1;
    let session = create(state, NOW, &own, &new, CHANNEL).unwrap();
    assert_eq!(create(state, NOW, &own, &new, CHANNEL), Ok(session));
    new.sequence += 1;
    let other = create(state, NOW, &own, &new, CHANNEL).unwrap();
    assert_ne!(other.id, session.id);
    let small = Channel {
        most_reply: 100,
        ..CHANNEL
    };
    new.sequence += 1;
    assert_eq!(create(state, NOW, &own, &new, small), Err(Status::TOOSMALL));
    let large = Channel {
        slots: 5000,
        most_operations: 5000,
        most_kept: 1 << 20,
        ..CHANNEL
    };
    let session = create(state, NOW, &own, &new, large).unwrap();
    assert_eq!(session.fore.slots, SLOTS);
    assert_eq!(
        (session.fore.most_operations, session.fore.most_kept),
        (200, 2048)
    );
}

#[test]
fn a_request_is_carried_out_once() {
    let state = &mut state(limits());
    let (_, session) = client(state, NOW, &peer(1), "a").unwrap();
    let status = |started: Outcome<Started>| started.err();
    let first = ticket(start(state, NOW, &session, 0, 1, true, b"x"));
    let again = start(state, NOW, &session, 0, 1, true, b"x");
    assert_eq!(status(again), Some(Status::DELAY));
    let next = start(state, NOW, &session, 0, 2, true, b"x");
    assert_eq!(status(next), Some(Status::SEQ_MISORDERED));
    state.finish(NOW, &first, Some(b"answer".into()));
    let again = start(state, NOW, &session, 0, 1, true, b"x").unwrap();
    assert!(
        matches!(again, Started::Again(Some(body), all) if body == b"answer" && all == STANDING)
    );
    let other = start(state, NOW, &session, 0, 1, true, b"y");
    assert_eq!(status(other), Some(Status::SEQ_FALSE_RETRY));
    let late = start(state, NOW, &session, 0, 3, true, b"x");
    assert_eq!(status(late), Some(Status::SEQ_MISORDERED));
    // One that the client does not ask for again is not kept.
    let second = ticket(start(state, NOW, &session, 0, 2, false, b"x"));
    state.finish(NOW, &second, None);
    let again = start(state, NOW, &session, 0, 2, false, b"x").unwrap();
    assert!(matches!(again, Started::Again(None, STANDING)));
    // A slot that nobody used has no last request.
    let unused = start(state, NOW, &session, 1, 0, true, b"x");
    assert_eq!(status(unused), Some(Status::SEQ_MISORDERED));
    let beyond = start(state, NOW, &session, 8, 1, true, b"x");
    assert_eq!(status(beyond), Some(Status::BADSLOT));
    let mut unknown = session;
    unknown.id[15] ^= 1;
    let unknown = start(state, NOW, &unknown, 0, 3, true, b"x");
    assert_eq!(status(unknown), Some(Status::BADSESSION));
}

#[test]
fn sessions_and_clients_end() {
    let state = &mut state(limits());
    let own = peer(1);
    let (key, session) = client(state, NOW, &own, "a").unwrap();
    assert_eq!(state.leave(key.id()), Err(Status::CLIENTID_BUSY));
    let here = ticket(start(state, NOW, &session, 0, 1, true, b"x"));
    let mut end = |here, is_last| state.destroy_session(&session.id, here, is_last);
    assert_eq!(end(Some(&here), false), Err(Status::NOT_ONLY_OP));
    // Another request is under way.
    assert_eq!(end(None, true), Err(Status::DELAY));
    assert_eq!(end(Some(&here), true), Ok(()));
    assert_eq!(end(None, true), Err(Status::BADSESSION));
    state.finish(NOW, &here, Some(b"answer".into()));
    assert_eq!(state.leave(key.id()), Ok(()));
    assert_eq!(state.leave(key.id()), Err(Status::STALE_CLIENTID));
    assert_eq!(state.used(), 0);
}

/// A client whose lease is over loses nothing until somebody wants it.
#[test]
fn a_silent_client_keeps_what_nobody_wants() {
    let state = &mut state(limits());
    let handle = Handle::new(b"file").unwrap();
    let (first, session) = client(state, NOW, &peer(1), "a").unwrap();
    let (idle, _) = client(state, NOW, &peer(1), "idle").unwrap();
    let id = state
        .open(NOW, first, b"one", &handle, 1, 2, Rc::new(1))
        .unwrap();
    let late = NOW + 91 * SECOND;
    let (second, _) = client(state, late, &peer(2), "b").unwrap();
    assert!(!state.expire(late));
    let has = |state: &Known, key| state.clients(late).any(|about| about.key == key);
    assert!(has(state, first) && !has(state, idle));
    settle(state);
    // To read is no conflict.
    state
        .open(late, second, b"two", &handle, 1, 0, Rc::new(2))
        .unwrap();
    assert!(state.file(first, &id, &handle, 1).is_ok());
    // It comes back, and its lease with it.
    let back = ticket(start(state, late, &session, 0, 1, false, b"x"));
    state.finish(late, &back, None);
    let denied = state.open(late, second, b"three", &handle, 2, 0, Rc::new(3));
    assert_eq!(denied, Err(Status::SHARE_DENIED));
    // It goes, and has nothing back after a restart when the other one gets the
    // file.
    let later = late + 91 * SECOND;
    let mut open = || state.open(later, second, b"three", &handle, 2, 0, Rc::new(3));
    assert_eq!([open(), open()], [Err(Status::DELAY); 2]);
    settle(state);
    let opened = state.open(later, second, b"three", &handle, 2, 0, Rc::new(3));
    assert!(opened.is_ok() && !has(state, first));
}

/// Many whose leases end at once go a few at a time.
#[test]
fn silent_clients_go_in_parts() {
    let state = &mut state(limits());
    for at in 0..EXPIRED + 5 {
        client(state, NOW, &peer(at as u8), &format!("client{at}")).unwrap();
    }
    let late = NOW + 91 * SECOND;
    assert!(state.expire(late));
    assert_eq!(state.clients(late).count(), 5);
    assert!(!state.expire(late));
    assert_eq!((state.clients(late).count(), state.used()), (0, 0));
}

/// The one that wants a file asks again while silent clients that have it go.
#[test]
fn silent_clients_in_the_way_go_in_parts() {
    let state = &mut state(limits());
    let handle = Handle::new(b"file").unwrap();
    for at in 0..10_u8 {
        let (key, _) = client(state, NOW, &peer(at), &format!("client{at}")).unwrap();
        for owner in 0..100_u8 {
            state
                .open(NOW, key, &[owner], &handle, 1, 0, Rc::new(0))
                .unwrap();
        }
    }
    let late = NOW + 91 * SECOND;
    let (key, _) = client(state, late, &peer(99), "late").unwrap();
    let mut counts = Vec::new();
    while state
        .open(late, key, b"one", &handle, 1, 1, Rc::new(0))
        .is_err()
    {
        settle(state);
        counts.push(state.clients(late).count());
    }
    assert_eq!(counts, [3, 1]);
    assert_eq!(state.clients(late).count(), 1);
}

#[test]
fn an_open_denies_what_it_says() {
    let state = &mut state(limits());
    let handle = Handle::new(b"file").unwrap();
    let (one, _) = client(state, NOW, &peer(1), "a").unwrap();
    let (two, _) = client(state, NOW, &peer(2), "b").unwrap();
    let open = |state: &mut Known, client, owner: &[u8], access, deny| {
        state.open(NOW, client, owner, &handle, access, deny, Rc::new(0))
    };
    let first = open(state, one, b"x", 1, 1).unwrap();
    assert_eq!(open(state, two, b"x", 1, 0), Err(Status::SHARE_DENIED));
    assert_eq!(open(state, one, b"y", 1, 0), Err(Status::SHARE_DENIED));
    assert_eq!(open(state, two, b"x", 2, 1), Err(Status::SHARE_DENIED));
    assert_eq!(open(state, one, b"x", 1, 0), Ok(first.next()));
    assert_eq!(state.check_unopened(NOW, &handle, 1), Err(Status::LOCKED));
    let other = Handle::new(b"other").unwrap();
    assert_eq!(state.check_unopened(NOW, &other, 1), Ok(()));
    state.close(one, &first.latest(), &handle).unwrap();
    open(state, two, b"x", 1, 0).unwrap();
    assert_eq!(
        state.file(one, &first, &handle, 1),
        Err(Status::BAD_STATEID)
    );
}

/// An open that has less from here on lets go of the file that it does not
/// need, and of nothing that it has.
#[test]
fn an_open_is_left_with_less() {
    let state = &mut state(limits());
    let handle = Handle::new(b"file").unwrap();
    let (one, _) = client(state, NOW, &peer(1), "a").unwrap();
    let (two, _) = client(state, NOW, &peer(2), "b").unwrap();
    let (reads, writes) = (Rc::new(1), Rc::new(2));
    let first = state
        .open(NOW, one, b"x", &handle, 1, 0, reads.clone())
        .unwrap();
    let both = state
        .open(NOW, one, b"x", &handle, 2, 1, writes.clone())
        .unwrap();
    assert_eq!(both, first.next());
    assert_eq!(state.file(one, &both, &handle, 1), Ok(reads.clone()));
    assert_eq!(state.file(one, &both, &handle, 2), Ok(writes.clone()));
    let denied = state.open(NOW, two, b"x", &handle, 1, 0, Rc::new(0));
    assert_eq!(denied, Err(Status::SHARE_DENIED));
    // Nobody opened it to write without denying others to read.
    for (access, deny) in [(2, 0), (3, 0), (1, 1), (1, 2)] {
        let result = state.downgrade(one, &both, &handle, access, deny);
        assert_eq!(result, Err(Status::INVAL), "{access} {deny}");
    }
    let (less, unused) = state.downgrade(one, &both, &handle, 1, 0).unwrap();
    assert_eq!((less, unused), (both.next(), [None, Some(writes.clone())]));
    assert_eq!(state.file(one, &less, &handle, 2), Err(Status::OPENMODE));
    assert_eq!(state.file(one, &both, &handle, 1), Err(Status::OLD_STATEID));
    assert!(state
        .open(NOW, two, b"x", &handle, 1, 0, Rc::new(0))
        .is_ok());
}

/// States of another client, another file or another start of the server.
#[test]
fn a_state_is_that_of_one_client_and_file() {
    let state = &mut state(limits());
    let handle = Handle::new(b"file").unwrap();
    let (one, _) = client(state, NOW, &peer(1), "a").unwrap();
    let (two, _) = client(state, NOW, &peer(2), "b").unwrap();
    let id = state
        .open(NOW, one, b"x", &handle, 1, 0, Rc::new(0))
        .unwrap();
    let other = Handle::new(b"other").unwrap();
    let bad = Err(Status::BAD_STATEID);
    assert_eq!(state.file(two, &id, &handle, 1), bad);
    assert_eq!(state.file(one, &id, &other, 1), bad);
    assert_eq!(state.file(one, &id.next(), &handle, 1), bad);
    assert_eq!(state.file(one, &id, &handle, 2), Err(Status::OPENMODE));
    assert_eq!(state.free(one, &id), Err(Status::LOCKS_HELD));
    assert_eq!(state.test(one, &id), Status::OK);
    let mut old = id;
    old.other[3] ^= 1;
    assert_eq!(state.test(one, &old), Status::STALE_STATEID);
    assert_eq!(state.test(one, &StateId::ANONYMOUS), Status::BAD_STATEID);
    let ones = StateId {
        sequence: u32::MAX,
        other: [0xff; 12],
    };
    assert_eq!(state.test(one, &ones), Status::BAD_STATEID);
    let mut far = id;
    far.other[4..].fill(0xff);
    assert_eq!(state.test(one, &far), Status::BAD_STATEID);
}

/// One place that has many clients pushes out its own.
#[test]
fn a_crowd_does_not_keep_others_out() {
    let state = &mut state(limits());
    let honest = introduce(state, NOW, &peer(1), "honest", 1, 0).unwrap();
    for at in 0..1000 {
        introduce(state, NOW + 1 + at, &peer(2), &format!("many{at}"), 1, 0).unwrap();
    }
    assert_eq!(state.clients(NOW).count(), 1 + UNCONFIRMED_BESIDE);
    // From many places, too: those of the honest one are the fewest.
    for at in 0..5000_u32 {
        let [_, _, high, low] = at.to_be_bytes();
        let from = Peer {
            address: Address::v4([10, high, low & 0xf8, 0]),
            who: Some((0, 0)),
        };
        introduce(
            state,
            NOW + 2000 + u64::from(at),
            &from,
            &format!("far{at}"),
            1,
            0,
        )
        .unwrap();
    }
    assert!(state.clients(NOW).count() <= UNCONFIRMED);
    create(state, NOW + SECOND, &peer(1), &honest, CHANNEL).unwrap();
    // With IPv6 a place is a network.
    let before = state.clients(NOW).count();
    for at in 0..100 {
        let mut address = [0x20; 16];
        address[15] = at;
        let from = Peer {
            address: Address(address),
            who: None,
        };
        introduce(state, NOW + 9000, &from, &format!("six{at}"), 1, 0).unwrap();
    }
    assert!(state.clients(NOW).count() <= before + UNCONFIRMED_BESIDE);
}

/// With as many clients as there may be, one without open files goes for a new
/// one, and those with files stay.
#[test]
fn clients_with_files_stay() {
    let few = Limits {
        clients: 20,
        ..limits()
    };
    let state = &mut state(few);
    let handle = Handle::new(b"file").unwrap();
    let (honest, _) = client(state, NOW, &peer(1), "honest").unwrap();
    state
        .open(NOW, honest, b"x", &handle, 1, 0, Rc::new(0))
        .unwrap();
    for at in 0..200 {
        client(state, NOW + at, &peer(2), &format!("many{at}")).unwrap();
        assert!(state.clients(NOW).count() <= 21);
    }
    settle(state);
    assert!(state.clients(NOW).any(|about| about.key == honest));
    // All of them with files: nobody goes while the leases hold.
    let keys: Vec<_> = state.clients(NOW).map(|about| about.key).collect();
    for key in keys {
        state
            .open(NOW, key, b"y", &handle, 1, 0, Rc::new(0))
            .unwrap();
    }
    let new = introduce(state, NOW, &peer(3), "new", 1, 0).unwrap();
    assert_eq!(
        create(state, NOW, &peer(3), &new, CHANNEL),
        Err(Status::DELAY)
    );
    // Clients that never had a session make no room, however old they are.
    for at in 0..5 {
        introduce(state, NOW, &peer(4), &format!("stranger{at}"), 1, 0).unwrap();
    }
    let late = NOW + 100 * SECOND;
    for at in 0..5 {
        client(state, late, &peer(5), &format!("late{at}")).unwrap();
        let confirmed = state.clients(late).filter(|about| about.is_confirmed);
        assert_eq!(confirmed.count(), 20);
    }
}

#[test]
fn a_client_has_only_so_many_sessions() {
    let state = &mut state(limits());
    let own = peer(1);
    let mut new = introduce(state, NOW, &own, "a", 1, 0).unwrap();
    let mut sessions = Vec::new();
    for at in 0..SESSIONS as u64 + 5 {
        sessions.push(create(state, NOW + at, &own, &new, CHANNEL).unwrap());
        new.sequence += 1;
    }
    let mut lives = |session: &OpenedSession| start(state, NOW, session, 0, 1, false, b"x").is_ok();
    let count = sessions.iter().filter(|session| lives(session)).count();
    assert_eq!(count, SESSIONS);
}

/// Answers are kept in the memory that there is, and one request of a session
/// always goes on.
#[test]
fn memory_for_answers_ends() {
    let small = Limits {
        memory: 300_000,
        ..limits()
    };
    let state = &mut state(small);
    let mut sessions = Vec::new();
    for at in 0..40 {
        match client(state, NOW, &peer(1), &format!("client{at}")) {
            Ok((_, session)) => sessions.push(session),
            Err(status) => assert_eq!(status, Status::DELAY),
        }
        assert!(state.used() <= 300_000);
    }
    assert!(sessions.len() > 10, "{} sessions", sessions.len());
    let kept = vec![1; 2048];
    let mut refused = 0;
    for session in &sessions {
        for slot in 0..session.fore.slots {
            match start(state, NOW, session, slot, 1, true, b"x") {
                Ok(Started::New(ticket)) => state.finish(NOW, &ticket, Some(kept.clone())),
                Err(Status::DELAY) => refused += 1,
                other => panic!("{other:?}"),
            }
            assert!(state.used() <= 300_000);
        }
    }
    assert!(refused > 0);
    // The first slot goes on however little there is.
    for session in &sessions {
        let next = ticket(start(state, NOW, session, 0, 2, true, b"x"));
        state.finish(NOW, &next, Some(b"short".into()));
        let again = start(state, NOW, session, 0, 2, true, b"x").unwrap();
        assert!(matches!(again, Started::Again(Some(body), _) if body == b"short"));
    }
    let keys: Vec<_> = state.clients(NOW).map(|about| about.key).collect();
    keys.into_iter().for_each(|key| state.drop_client(key));
    assert_eq!(state.used(), 0);
}

/// One client gets no more than its share.
#[test]
fn a_client_cannot_take_all_memory() {
    let small = Limits {
        memory: 1 << 20,
        ..limits()
    };
    let state = &mut state(small);
    let (many, _) = client(state, NOW, &peer(1), "many").unwrap();
    let mut open = |client, at: u32| {
        let handle = Handle::new(&at.to_be_bytes()).unwrap();
        state.open(NOW, client, b"x", &handle, 1, 0, Rc::new(0))
    };
    let count = (0..5000).take_while(|&at| open(many, at).is_ok()).count();
    assert!((20..200).contains(&count), "{count}");
    assert!(state.used() <= (1 << 20) / 8);
    let (other, _) = client(state, NOW, &peer(2), "other").unwrap();
    let handle = Handle::new(b"file").unwrap();
    state
        .open(NOW, other, b"x", &handle, 1, 0, Rc::new(0))
        .unwrap();
}

/// An open as simple as it can be: the sequence of the state, what it allows
/// and what it denies, the state, and what each OPEN asked for.
type Model = BTreeMap<(usize, u8, u8), (u32, u32, StateId, Vec<(u32, u32)>)>;

/// Random calls, beside a map that says what has to come out.
#[test]
fn opens_are_those_of_a_simple_model() {
    const CLIENTS: usize = 4;
    let mut noise = Noise::new(3);
    let state = &mut state(limits());
    let mut now = NOW;
    let mut names = 0;
    let mut clients: Vec<_> = (0..CLIENTS as u8)
        .map(|at| client(state, now, &peer(at), &format!("client{at}")).unwrap())
        .collect();
    let mut turns = [0; CLIENTS];
    let mut model = Model::new();
    let counter = Rc::new(0);
    for _ in 0..60_000 {
        let at = noise.below(CLIENTS);
        let (owner, file) = (noise.below(6) as u8, noise.below(40) as u8);
        let handle = Handle::new(&[file; 20]).unwrap();
        let key = clients[at].0;
        let place = (at, owner, file);
        now += noise.next() % (SECOND / 100);
        if noise.below(500) == 0 {
            settle(state);
            *state = go_on(state, limits(), now);
        }
        match noise.below(10) {
            0..5 => {
                let access = 1 + noise.below(3) as u32;
                let deny = if noise.below(4) == 0 {
                    noise.below(4) as u32
                } else {
                    0
                };
                let mut others = model
                    .iter()
                    .filter(|(one, _)| one.2 == file && **one != place);
                let is_denied = others.any(|(_, one)| one.1 & access != 0 || one.0 & deny != 0);
                let opened = state.open(now, key, &[owner], &handle, access, deny, counter.clone());
                if is_denied {
                    assert_eq!(opened, Err(Status::SHARE_DENIED));
                    continue;
                }
                let opened = opened.unwrap();
                let known = model.entry(place).or_insert((0, 0, opened, vec![]));
                if known.0 != 0 {
                    assert_eq!(opened, known.2.next());
                }
                (known.0, known.1, known.2) = (known.0 | access, known.1 | deny, opened);
                known.3.push((access, deny));
            }
            5 => {
                let Some(known) = model.get_mut(&place) else {
                    continue;
                };
                let (access, deny) = (1 + noise.below(3) as u32, noise.below(4) as u32);
                let mut kinds = known.3.clone();
                kinds.retain(|one| one.0 & !access == 0 && one.1 & !deny == 0);
                let all = kinds
                    .iter()
                    .fold((0, 0), |all, one| (all.0 | one.0, all.1 | one.1));
                let reduced = state.downgrade(key, &known.2, &handle, access, deny);
                if all != (access, deny) {
                    assert_eq!(reduced, Err(Status::INVAL));
                    continue;
                }
                let (id, _) = reduced.unwrap();
                assert_eq!(id, known.2.next());
                *known = (access, deny, id, kinds);
            }
            6..8 => {
                let Some((_, _, id, _)) = model.remove(&place) else {
                    continue;
                };
                state.close(key, &id, &handle).unwrap();
                assert_eq!(state.close(key, &id, &handle), Err(Status::BAD_STATEID));
            }
            8 => {
                turns[at] += 1;
                let session = clients[at].1;
                let ticket = ticket(start(state, now, &session, 0, turns[at], true, b"x"));
                state.finish(now, &ticket, Some(vec![0; noise.below(2048)]));
            }
            _ if noise.below(200) == 0 => {
                state.drop_client(key);
                model.retain(|one, _| one.0 != at);
                names += 1;
                let name = format!("again{names}");
                clients[at] = client(state, now, &peer(at as u8), &name).unwrap();
                turns[at] = 0;
            }
            _ => {
                let access = 1 + noise.below(3) as u32;
                let Some((has, _, id, _)) = model.get(&place) else {
                    continue;
                };
                let wanted = has & access == access;
                assert_eq!(state.file(key, id, &handle, access).is_ok(), wanted);
            }
        }
        settle(state);
        // Each has the file once to read and once to write.
        let files: u32 = model.values().map(|one| one.0.count_ones()).sum();
        assert_eq!(Rc::strong_count(&counter) - 1, files as usize);
        // Leases do not end here, whatever the time.
        assert_eq!(state.clients(now).count(), CLIENTS);
    }
    let count: usize = clients
        .iter()
        .map(|(key, _)| state.opens(*key).count())
        .sum();
    assert_eq!(count, model.len());
    for ((at, _, file), (_, _, id, _)) in &model {
        let handle = Handle::new(&[*file; 20]).unwrap();
        assert!(state.file(clients[*at].0, id, &handle, 0).is_ok());
    }
    clients.iter().for_each(|(key, _)| state.drop_client(*key));
    assert_eq!(state.used(), 0);
}

/// Somebody may have begun to put a client on the list that has not come to be
/// told so. It goes from there, too, also if it restarted meanwhile.
#[test]
fn a_client_goes_off_the_list_that_may_be_on_it() {
    let mut state = state(limits());
    let own = peer(1);
    let start = |state: &mut Known, name, verifier| {
        let new = introduce(state, NOW, &own, name, verifier, 0).unwrap();
        create(state, NOW, &own, &new, CHANNEL).unwrap();
        let mut all = state.clients(NOW);
        all.find(|about| about.key.id() == new.id).unwrap().key
    };
    let [begun, never, before] = ["begun", "never", "again"].map(|name| start(&mut state, name, 1));
    state.name_to_write(begun).unwrap();
    state.name_to_write(before).unwrap();
    let again = start(&mut state, "again", 2);
    assert_eq!(state.news(), None);
    for (key, name) in [
        (begun, Some("begun")),
        (never, None),
        (again, Some("again")),
    ] {
        state.drop_client(key);
        let gone = name.map(|name| News::Gone(name.into()));
        assert_eq!(state.news(), gone);
        settle(&mut state);
    }
}
