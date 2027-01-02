//! Locks on bytes of files, from the request to where the bytes are known.

use crate::common;

use std::collections::BTreeMap;

use common::{
    files::{Files, Locked, ROOT},
    limits, results, Client, Noise, SECOND,
};
use nfs::{
    answer::{self, lost},
    attr::Kind,
    handle::{Handle, StateId},
    locks::{Span, WHOLE},
    ops::{Claim, Compound, Locker, Open, Operation, Range, Taking},
    status::{Failure, Status},
};
use nfsd::{
    limits::{Limits, LOCKERS},
    serve::{let_go, Home},
};

/// The start and the length of what is in the way, whether nobody else may have
/// it, and who has it.
type InTheWay = (u64, u64, bool, u64, Vec<u8>);

fn span(start: u64, len: u64, is_write: bool) -> Span {
    Span {
        range: Range { start, len },
        is_write,
    }
}

fn holder(holder: &answer::Holder<'_>) -> InTheWay {
    let owner = holder.owner.to_vec().unwrap();
    let Range { start, len } = holder.range;
    (start, len, holder.is_write, holder.client, owner)
}

fn on_file<T>(
    client: &mut Client,
    handle: &Handle,
    put: impl FnOnce(&mut Compound),
    read: impl FnOnce(&mut nfs::answer::Answers<'_>) -> T,
) -> T {
    client.ask(
        |compound| {
            compound.put(handle);
            put(compound);
        },
        |mut answers| {
            answers.done(Operation::PUTFH).unwrap();
            read(&mut answers)
        },
    )
}

fn open(client: &mut Client, handle: &Handle, owner: &[u8], access: u32) -> StateId {
    let open = Open {
        access,
        owner,
        making: None,
        claim: Claim::Current,
    };
    let opened = on_file(
        client,
        handle,
        |compound| compound.open(&open),
        |answers| answers.open(),
    );
    let opened = opened.unwrap();
    // Locks are as those of POSIX.
    assert_eq!(opened.flags, 4);
    opened.state
}

fn lock(
    client: &mut Client,
    handle: &Handle,
    locker: Locker<'_>,
    span: Span,
) -> Result<Result<StateId, InTheWay>, Failure> {
    on_file(
        client,
        handle,
        |compound| compound.lock(span, Taking::Now, locker),
        |answers| {
            Ok(match answers.lock()? {
                answer::Locked::Granted(state) => Ok(state),
                answer::Locked::Denied(one) => Err(holder(&one)),
            })
        },
    )
}

fn test(client: &mut Client, handle: &Handle, owner: &[u8], span: Span) -> Option<InTheWay> {
    let found = on_file(
        client,
        handle,
        |compound| compound.test_lock(span.range, span.is_write, owner),
        |answers| Ok::<_, Failure>(answers.test_lock()?.map(|one| holder(&one))),
    );
    found.unwrap()
}

fn unlock(
    client: &mut Client,
    handle: &Handle,
    state: StateId,
    range: Range,
) -> Result<StateId, Failure> {
    on_file(
        client,
        handle,
        |compound| compound.unlock(range, state),
        |answers| answers.unlock(),
    )
}

fn close(client: &mut Client, handle: &Handle, state: StateId) {
    let status = client.status(|compound| {
        compound.put(handle);
        compound.close(state);
    });
    assert_eq!(status, Status::OK);
}

fn one_file() -> (Files, usize) {
    let files = Files::new(limits());
    let node = files.add(ROOT, "file", Kind::Regular, b"some bytes");
    (files, node)
}

#[test]
fn locks_are_taken_and_let_go() {
    let (files, node) = one_file();
    let handle = files.handle_of(node);
    let mut one = Client::new(&files, "one", 1);
    let mut two = Client::new(&files, "two", 2);
    let opens = [&mut one, &mut two].map(|client| open(client, &handle, b"owner", 3));
    let [first, second] = opens.map(|open| Locker::New { open, owner: b"it" });
    let state = lock(&mut one, &handle, first, span(10, 20, true));
    let state = state.unwrap().unwrap();
    assert_eq!(state.sequence, 1);

    let against = (10, 20, true, one.id, b"it".to_vec());
    let found = lock(&mut two, &handle, second, span(29, Range::TO_END, false));
    assert_eq!(found, Ok(Err(against.clone())));
    // Nobody is in its own way.
    assert_eq!(test(&mut one, &handle, b"it", span(0, 100, true)), None);
    let found = test(&mut one, &handle, b"other", span(0, 11, false));
    assert_eq!(found, Some(against.clone()));
    assert_eq!(test(&mut two, &handle, b"it", span(0, 10, true)), None);
    assert_eq!(test(&mut two, &handle, b"it", span(30, 1, true)), None);

    // A piece out of the middle leaves two, and the state goes on.
    let middle = Range { start: 15, len: 5 };
    let state = unlock(&mut one, &handle, state, middle).unwrap();
    assert_eq!(state.sequence, 2);
    let theirs = lock(&mut two, &handle, second, span(15, 5, true));
    let theirs = theirs.unwrap().unwrap();
    assert_eq!(files.locks.borrow().len(), 3);
    // An owner that shows its open again has the state that it had.
    let again = lock(&mut one, &handle, first, span(20, 2, false));
    assert_eq!(again, Ok(Ok(state.next())));

    // A state goes when nothing is locked with it, or with its open.
    assert_eq!(two.status(|it| it.free_state(theirs)), Status::LOCKS_HELD);
    let all = Range {
        start: 0,
        len: Range::TO_END,
    };
    let theirs = unlock(&mut two, &handle, theirs, all).unwrap();
    assert_eq!(two.status(|it| it.free_state(theirs)), Status::OK);
    assert_eq!(two.status(|it| it.free_state(theirs)), Status::BAD_STATEID);
    close(&mut one, &handle, opens[0]);
    assert_eq!(*files.locks.borrow(), []);
    let known = lock(&mut one, &handle, Locker::Known(state), span(0, 1, true));
    assert_eq!(known, Err(Status::BAD_STATEID.into()));
}

/// Two opens of a client may have the same owner of locks, which is not in its
/// own way and has its locks until both are closed.
#[test]
fn an_owner_may_come_by_two_opens() {
    let (files, node) = one_file();
    let handle = files.handle_of(node);
    let mut client = Client::new(&files, "client", 1);
    let opens = [b"one", b"two"].map(|owner| open(&mut client, &handle, owner, 3));
    let states = opens.map(|open| {
        let locker = Locker::New { open, owner: b"it" };
        let taken = lock(&mut client, &handle, locker, span(3, 4, true));
        taken.unwrap().unwrap()
    });
    assert_ne!(states[0], states[1]);
    close(&mut client, &handle, opens[0]);
    assert_eq!(files.locks.borrow().len(), 1);
    close(&mut client, &handle, opens[1]);
    assert_eq!(*files.locks.borrow(), []);

    // Either state can let go of all, and neither goes before that.
    let opens = [b"one", b"two"].map(|owner| open(&mut client, &handle, owner, 3));
    let [first, second] = [(opens[0], 0), (opens[1], 10)].map(|(open, start)| {
        let locker = Locker::New { open, owner: b"it" };
        let taken = lock(&mut client, &handle, locker, span(start, 4, true));
        taken.unwrap().unwrap()
    });
    assert_eq!(files.locks.borrow().len(), 2);
    for state in [first, second] {
        assert_eq!(client.status(|it| it.free_state(state)), Status::LOCKS_HELD);
    }
    let second = unlock(&mut client, &handle, second, WHOLE).unwrap();
    assert_eq!(*files.locks.borrow(), []);
    for state in [first, second] {
        assert_eq!(client.status(|it| it.free_state(state)), Status::OK);
    }
    let state = &mut *files.state.borrow_mut();
    let key = state.clients(0).next().unwrap().key;
    state.drop_client(key);
    assert_eq!(state.used(), 0);
}

#[test]
fn a_lock_needs_the_right_open() {
    let (files, node) = one_file();
    let handle = files.handle_of(node);
    let mut client = Client::new(&files, "client", 1);
    let state = open(&mut client, &handle, b"owner", 1);
    let new = Locker::New {
        open: state,
        owner: b"it",
    };
    let wanted = [
        (span(0, 1, true), Status::OPENMODE),
        (span(0, 0, false), Status::INVAL),
        (span(2, u64::MAX - 1, false), Status::INVAL),
        (span(1 << 63, 1, false), Status::BAD_RANGE),
    ];
    for (span, status) in wanted {
        let found = lock(&mut client, &handle, new, span);
        assert_eq!(found, Err(status.into()), "{span:?}");
    }
    let known = lock(
        &mut client,
        &handle,
        Locker::Known(state),
        span(0, 1, false),
    );
    assert_eq!(known, Err(Status::BAD_STATEID.into()));
    // The state of its locks says as much as that of the open.
    let locked = lock(&mut client, &handle, new, span(0, Range::TO_END, false));
    let locked = locked.unwrap().unwrap();
    let mut read = |state| {
        client.status(|compound| {
            compound.put(&handle);
            compound.read(state, 0, 1);
        })
    };
    assert_eq!(read(locked), Status::OK);
    assert_eq!(read(locked.next()), Status::BAD_STATEID);
    let status = client.status(|compound| {
        compound.put(&handle);
        compound.close(locked);
    });
    assert_eq!(status, Status::BAD_STATEID);
    let root = files.handle_of(ROOT);
    let status = client.status(|compound| {
        compound.put(&root);
        let everything = span(0, Range::TO_END, false);
        compound.test_lock(everything.range, false, b"it");
    });
    assert_eq!(status, Status::ISDIR);
}

#[test]
fn a_program_here_is_in_the_way() {
    let (files, node) = one_file();
    let handle = files.handle_of(node);
    let mut client = Client::new(&files, "client", 1);
    let theirs = Locked::new(node, 0, &span(5, 5, false));
    files.locks.borrow_mut().push(theirs);
    let state = open(&mut client, &handle, b"owner", 3);
    let new = Locker::New {
        open: state,
        owner: b"it",
    };
    let found = lock(&mut client, &handle, new, span(0, 6, true));
    assert_eq!(found, Ok(Err((5, 5, false, 0, vec![]))));
    let found = lock(&mut client, &handle, new, span(0, 6, false));
    assert!(matches!(found, Ok(Ok(_))));
}

/// A client whose lease is over has its locks until somebody wants the bytes.
#[test]
fn a_silent_client_goes_for_a_lock() {
    let (files, node) = one_file();
    let handle = files.handle_of(node);
    let mut silent = Client::new(&files, "silent", 1);
    let mut other = Client::new(&files, "other", 2);
    let opens = [&mut silent, &mut other].map(|client| open(client, &handle, b"owner", 3));
    let [first, second] = opens.map(|open| Locker::New { open, owner: b"it" });
    lock(&mut silent, &handle, first, span(0, 5, true))
        .unwrap()
        .unwrap();
    files.wait(91 * SECOND);
    lock(&mut other, &handle, second, span(5, 5, true))
        .unwrap()
        .unwrap();
    assert_eq!(files.state.borrow().clients(0).count(), 2);
    lock(&mut other, &handle, second, span(4, 1, true))
        .unwrap()
        .unwrap();
    assert_eq!(files.state.borrow().clients(0).count(), 1);
    assert_eq!(files.locks.borrow().len(), 2);
}

/// One client can neither lock without end nor have others look at more than so
/// many owners.
#[test]
fn there_are_only_so_many_locks() {
    let (files, node) = one_file();
    let handle = files.handle_of(node);
    let mut client = Client::new(&files, "client", 1);
    let state = open(&mut client, &handle, b"owner", 3);
    let mut owners = 0;
    let refused = loop {
        let owner = u32::to_be_bytes(owners);
        let new = Locker::New {
            open: state,
            owner: &owner,
        };
        match lock(&mut client, &handle, new, span(0, 1, false)) {
            Ok(taken) => drop(taken.unwrap()),
            Err(failure) => break failure,
        }
        owners += 1;
    };
    assert_eq!((owners, refused), (LOCKERS, Status::DELAY.into()));
    close(&mut client, &handle, state);

    let small = Limits {
        memory: 1 << 20,
        ..limits()
    };
    let files = Files::new(small);
    let node = files.add(ROOT, "file", Kind::Regular, b"");
    let handle = files.handle_of(node);
    let mut client = Client::new(&files, "client", 1);
    let state = open(&mut client, &handle, b"owner", 3);
    let new = Locker::New {
        open: state,
        owner: b"it",
    };
    let mut count = 0;
    while lock(&mut client, &handle, new, span(count * 2, 1, true)).is_ok() {
        count += 1;
    }
    assert!((200..1500).contains(&count), "{count}");
    assert!(files.state.borrow().used() <= small.memory / 8);
}

/// What an owner has locked of each byte: nothing, to read or to write.
const BYTES: usize = 24;
type Model = BTreeMap<(usize, usize, usize), (StateId, [u8; BYTES])>;

/// Random calls, beside a map of single bytes that says what has to come out.
#[test]
fn locks_are_those_of_a_simple_model() {
    const CLIENTS: usize = 3;
    let files = Files::new(limits());
    let nodes = ["one", "two"].map(|name| files.add(ROOT, name, Kind::Regular, b""));
    let handles = nodes.map(|node| files.handle_of(node));
    let mut clients: Vec<_> = (0..CLIENTS)
        .map(|at| Client::new(&files, &format!("client{at}"), at as u8))
        .collect();
    let mut opens: Vec<[Option<StateId>; 2]> = vec![[None; 2]; CLIENTS];
    let mut model = Model::new();
    let mut noise = Noise::new(5);
    for _ in 0..20_000 {
        let (at, file, owner) = (noise.below(CLIENTS), noise.below(2), noise.below(3));
        if noise.below(200) == 0 {
            files.go_on();
        }
        let (client, handle) = (&mut clients[at], &handles[file]);
        let state = *opens[at][file].get_or_insert_with(|| open(client, handle, b"owner", 3));
        let start = noise.below(BYTES);
        let end = start + 1 + noise.below(BYTES - start);
        let is_write = noise.below(2) == 0;
        let wanted = span(start as u64, (end - start) as u64, is_write);
        let name = [owner as u8];
        let place = (at, file, owner);
        let is_against = model.iter().any(|(one, (_, bytes))| {
            let against = |&byte: &u8| byte == 2 || byte == 1 && is_write;
            one.1 == file && *one != place && bytes[start..end].iter().any(against)
        });
        match noise.below(20) {
            0 => {
                close(client, handle, state);
                opens[at][file] = None;
                model.retain(|one, _| (one.0, one.1) != (at, file));
            }
            1..4 => {
                let found = test(client, handle, &name, wanted);
                assert_eq!(found.is_some(), is_against);
            }
            4..10 => {
                let Some((state, bytes)) = model.get_mut(&place) else {
                    continue;
                };
                *state = unlock(client, handle, *state, wanted.range).unwrap();
                bytes[start..end].fill(0);
            }
            _ => {
                let locker = match model.get(&place) {
                    Some((state, _)) => Locker::Known(*state),
                    None => Locker::New {
                        open: state,
                        owner: &name,
                    },
                };
                let taken = lock(client, handle, locker, wanted).unwrap();
                assert_eq!(taken.is_err(), is_against);
                if let Ok(state) = taken {
                    let known = model.entry(place).or_insert((state, [0; BYTES]));
                    known.0 = state;
                    known.1[start..end].fill(1 + u8::from(is_write));
                }
            }
        }
        let bytes = model.values().flat_map(|(_, bytes)| bytes);
        let count = bytes.filter(|&&byte| byte != 0).count() as u64;
        let locks = files.locks.borrow();
        let locked: u64 = locks.iter().map(|one| one.last - one.first + 1).sum();
        assert_eq!(locked, count);
    }
    for (at, opens) in opens.iter().enumerate() {
        for (state, handle) in opens.iter().zip(&handles) {
            if let Some(state) = state {
                close(&mut clients[at], handle, *state);
            }
        }
    }
    let mut state = files.state.borrow_mut();
    let keys: Vec<_> = state.clients(0).map(|about| about.key).collect();
    keys.into_iter().for_each(|key| state.drop_client(key));
    assert_eq!(state.used(), 0);
}

/// What the client hears that it lost, with any request.
fn lost_by(client: &mut Client) -> u32 {
    let request = client.request(0, Compound::put_root);
    results(&client.send(&request), |mut answers| {
        answers.sequence().unwrap().flags
    })
}

/// What an administrator takes away is gone for good, and each client hears of
/// it until it has said that it knows.
#[test]
fn clients_hear_of_what_is_taken_from_them() {
    let (files, node) = one_file();
    let other = files.add(ROOT, "other", Kind::Regular, b"");
    let [handle, kept] = [node, other].map(|node| files.handle_of(node));
    let mut client = Client::new(&files, "one", 1);
    let mut beside = Client::new(&files, "two", 2);
    let state = open(&mut client, &handle, b"owner", 3);
    let kept_state = open(&mut client, &kept, b"owner", 3);
    let first = Locker::New {
        open: state,
        owner: b"it",
    };
    let locked = lock(&mut client, &handle, first, span(0, 10, true));
    let states = [state, locked.unwrap().unwrap(), kept_state];
    let next = files.with_state(|state| state.revoke(0, |file| file.node == node));
    assert_eq!(next, None);
    let_go(&files);
    assert_eq!(files.open_count(), 2);
    assert!(files.locks.borrow().is_empty());
    files.go_on();

    let tested = client.ask(
        |compound| compound.test_states(&states),
        |mut answers| answers.test_states(3).unwrap().collect::<Vec<_>>(),
    );
    let gone = Status::ADMIN_REVOKED;
    assert_eq!(tested, [gone, gone, Status::OK]);
    for state in &states[..2] {
        let reads = client.status(|compound| {
            compound.put(&handle);
            compound.read(*state, 0, 1);
        });
        assert_eq!(reads, gone);
        let theirs = beside.status(|compound| compound.free_state(*state));
        assert_eq!(theirs, Status::BAD_STATEID);
    }
    for state in &states[..2] {
        assert_eq!(lost_by(&mut client), lost::BY_ADMINISTRATOR);
        let freed = client.status(|compound| compound.free_state(*state));
        assert_eq!(freed, Status::OK);
    }
    assert_eq!(lost_by(&mut client), 0);
    let unknown = client.status(|compound| compound.free_state(states[0]));
    assert_eq!(unknown, Status::BAD_STATEID);
    let again = open(&mut client, &handle, b"owner", 3);
    close(&mut client, &handle, again);
    close(&mut client, &kept, kept_state);

    // One that never says so is forgotten with all of it.
    open(&mut client, &handle, b"owner", 3);
    files.with_state(|state| state.revoke(0, |_| true));
    let key = files.with_state(|state| state.clients(0).next().unwrap().key);
    files.with_state(|state| state.drop_client(key));
    let_go(&files);
    assert_eq!(files.open_count(), 0);
}
