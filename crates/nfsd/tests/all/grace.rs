//! What clients have back after the server restarted.

use crate::common;

use abi::Errno;
use common::{files::Files, limits, results, Client, ROOT, SECOND};
use nfs::{
    answer::Locked,
    attr::Kind,
    handle::{Handle, StateId},
    locks::{Span, WHOLE},
    ops::{Claim, Compound, Locker, Open, Operation, Taking},
    status::Status,
};
use nfsd::{
    cld::{self, Answer, Command},
    serve::write_list,
};

fn open(client: &mut Client, handle: &Handle, claim: Claim<'_>) -> Result<StateId, Status> {
    let open = Open {
        access: 3,
        owner: b"owner",
        making: None,
        claim,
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

/// Locks all of a file.
fn lock(
    client: &mut Client,
    handle: &Handle,
    open: StateId,
    taking: Taking,
) -> Result<StateId, Status> {
    let span = Span {
        range: WHOLE,
        is_write: true,
    };
    client.ask(
        |compound| {
            compound.put(handle);
            compound.lock(span, taking, Locker::New { open, owner: b"it" });
        },
        |mut answers| {
            let status = answers.status();
            answers.done(Operation::PUTFH).unwrap();
            match answers.lock() {
                Ok(Locked::Granted(state)) => Ok(state),
                _ => Err(status),
            }
        },
    )
}

fn complete(client: &mut Client) -> Status {
    client.status(Compound::reclaim_complete)
}

fn one_file() -> (Files, Handle) {
    let files = Files::new(limits());
    let node = files.add(ROOT, "file", Kind::Regular, b"some bytes");
    let handle = files.handle_of(node);
    (files, handle)
}

const BEFORE: Claim<'_> = Claim::Previous(None);

#[test]
fn clients_have_back_what_they_had() {
    let (files, handle) = one_file();
    let mut one = Client::new(&files, "one", 1);
    let mut two = Client::new(&files, "two", 2);
    let state = open(&mut one, &handle, Claim::Current).unwrap();
    lock(&mut one, &handle, state, Taking::Now).unwrap();
    files.restart();
    let request = one.request(0, |compound| compound.put(&handle));
    let status = results(&one.send(&request), |answers| answers.status());
    assert_eq!(status, Status::BADSESSION);

    one.come_back();
    two.come_back();
    assert_eq!(open(&mut one, &handle, Claim::Current), Err(Status::GRACE));
    let state = open(&mut one, &handle, BEFORE).unwrap();
    let new = lock(&mut one, &handle, state, Taking::Now);
    assert_eq!(new, Err(Status::GRACE));
    lock(&mut one, &handle, state, Taking::Back).unwrap();
    // One that has all still waits for the others, also at a server that goes on
    // in the place of this one.
    assert_eq!(complete(&mut one), Status::OK);
    files.go_on();
    assert_eq!(open(&mut one, &handle, Claim::Current), Err(Status::GRACE));
    assert_eq!(open(&mut one, &handle, BEFORE), Err(Status::NO_GRACE));
    let removes = |client: &mut Client| {
        client.status(|compound| {
            compound.put_root();
            compound.remove(b"nothing");
        })
    };
    assert_eq!(removes(&mut one), Status::GRACE);
    let reads = |client: &mut Client| {
        client.status(|compound| {
            compound.put(&handle);
            compound.read(StateId::ANONYMOUS, 0, 1);
        })
    };
    assert_eq!(reads(&mut two), Status::GRACE);
    assert_eq!(files.before.borrow().len(), 2);
    assert_eq!(complete(&mut two), Status::OK);
    assert_eq!(files.before.borrow().len(), 0);
    assert_eq!(removes(&mut one), Status::NOENT);
    assert_eq!(reads(&mut two), Status::OK);
    let theirs = open(&mut two, &handle, Claim::Current).unwrap();
    let theirs = lock(&mut two, &handle, theirs, Taking::Now);
    assert_eq!(theirs, Err(Status::DENIED));
}

/// Nobody has anything back that the list does not know, or that a program here
/// took.
#[test]
fn others_have_nothing_back() {
    let (files, handle) = one_file();
    let mut known = Client::new(&files, "known", 1);
    files.restart();
    let mut other = Client::stranger(&files, "other", 2);
    other.come_back();
    assert_eq!(open(&mut other, &handle, BEFORE), Err(Status::NO_GRACE));
    known.come_back();
    let state = open(&mut known, &handle, BEFORE).unwrap();
    let span = Span {
        range: WHOLE,
        is_write: false,
    };
    let node = nfsd::serve::Host::find(&files, &handle).unwrap();
    let program = common::files::Locked::new(node, 0, &span);
    files.locks.borrow_mut().push(program);
    let back = lock(&mut known, &handle, state, Taking::Back);
    assert_eq!(back, Err(Status::RECLAIM_CONFLICT));
}

/// The time ends without those who do not come back. Whoever is still at it gets
/// a little more, but no more than so much.
#[test]
fn nobody_is_waited_for_without_end() {
    let (files, handle) = one_file();
    let mut client = Client::new(&files, "client", 1);
    Client::new(&files, "gone", 2);
    files.restart();
    client.come_back();
    assert_eq!(complete(&mut client), Status::OK);
    files.wait(89 * SECOND);
    let early = open(&mut client, &handle, Claim::Current);
    assert_eq!(early, Err(Status::GRACE));
    files.wait(2 * SECOND);
    assert_eq!(client.status(Compound::put_root), Status::OK);
    open(&mut client, &handle, Claim::Current).unwrap();
    assert!(files.before.borrow().is_empty());

    files.restart();
    client.come_back();
    let mut seconds = 0;
    while open(&mut client, &handle, BEFORE).is_ok() {
        files.wait(10 * SECOND);
        seconds += 10;
    }
    assert_eq!(seconds, 280);
}

/// The time is not over before the list says so, whoever is asked for that.
#[test]
fn a_list_that_says_nothing_is_asked_again() {
    let (files, handle) = one_file();
    let mut client = Client::new(&files, "client", 1);
    files.restart();
    client.come_back();
    files.is_list_silent.set(true);
    assert_eq!(complete(&mut client), Status::OK);
    let early = open(&mut client, &handle, Claim::Current);
    assert_eq!(early, Err(Status::GRACE));
    assert_eq!(files.before.borrow().len(), 1);
    files.is_list_silent.set(false);
    write_list(&files, &files);
    assert!(files.before.borrow().is_empty());
    open(&mut client, &handle, Claim::Current).unwrap();
}

/// A second restart during that time takes nothing from those who had not come
/// back yet, and a client that went for another has nothing back.
#[test]
fn the_list_outlives_the_server() {
    let (files, handle) = one_file();
    let mut one = Client::new(&files, "one", 1);
    let mut two = Client::new(&files, "two", 2);
    files.restart();
    one.come_back();
    assert_eq!(complete(&mut one), Status::OK);
    files.restart();
    two.come_back();
    let state = open(&mut two, &handle, BEFORE).unwrap();
    assert_eq!(complete(&mut two), Status::OK);
    one.come_back();
    assert_eq!(complete(&mut one), Status::OK);
    lock(&mut two, &handle, state, Taking::Now).unwrap();
    files.wait(91 * SECOND);
    let state = open(&mut one, &handle, Claim::Current).unwrap();
    lock(&mut one, &handle, state, Taking::Now).unwrap();
    assert_eq!(*files.listed.borrow(), [b"one".to_vec()]);
    // Without anybody on the list nobody waits.
    files.listed.borrow_mut().clear();
    files.restart();
    let mut new = Client::new(&files, "new", 3);
    open(&mut new, &handle, Claim::Current).unwrap();
}

#[test]
fn messages_are_those_of_the_program() {
    assert_eq!((cld::len(1), cld::len(2)), (1034, 1067));
    assert_eq!([0, 1, 2, 3].map(cld::version), [1, 1, 2, 2]);
    for version in [1, 2] {
        let question = cld::question(version, 7, &Command::Create(b"name")).unwrap();
        assert_eq!(question.len(), cld::len(version));
        assert_eq!(question[..4], [version, 0, 0, 0]);
        assert_eq!(question[4..8], 7_u32.to_ne_bytes());
        assert_eq!(question[8..10], 4_u16.to_ne_bytes());
        assert_eq!(question[10..15], *b"name\0");
        let answer = |status: i16| {
            let mut answer = question.clone();
            answer[2..4].copy_from_slice(&status.to_ne_bytes());
            answer
        };
        let read = |status| {
            let answer = answer(status);
            let (number, said) = cld::answer(version, &answer).unwrap();
            assert_eq!(number, 7);
            match said {
                Answer::Name(name) => Ok(name.to_vec()),
                other => Err(format!("{other:?}")),
            }
        };
        assert_eq!(read(-115), Ok(b"name".to_vec()));
        assert_eq!(read(0), Err("Done(4)".into()));
        assert_eq!(read(-13), Err("Failed(EACCES)".into()));
        assert_eq!(read(i16::MIN), Err("Failed(EIO)".into()));
        for len in [0, 9] {
            let short = cld::answer(version, &question[..len]);
            assert_eq!(short, Err(Errno::EINVAL));
        }
        for len in [0_u16, 1025, u16::MAX] {
            let mut answer = answer(-115);
            answer[8..10].copy_from_slice(&len.to_ne_bytes());
            assert_eq!(cld::answer(version, &answer), Err(Errno::EINVAL));
        }
    }
    let numbers = [Command::Remove(b""), Command::EndGrace]
        .map(|command| cld::question(1, 0, &command).unwrap()[1]);
    assert_eq!(numbers, [1, 3]);
    assert_eq!(cld::question(2, 0, &Command::Create(&[1; 1025])), None);
}
