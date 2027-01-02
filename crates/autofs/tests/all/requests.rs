use abi::Errno;
use autofs::{
    packet::{Kind, Requester},
    requests::{New, Requests, MOST, MOST_OF_USER},
};

/// The signal of each request is its token.
type Table = Requests<u32>;

fn ask(table: &mut Table, token: u32, user: u32) {
    let new = New {
        token,
        user,
        requester: Requester::default(),
        owner: (user, user),
        signal: token,
    };
    table.make(Kind::Missing, &token.to_ne_bytes(), new);
}

fn ask_for(table: &mut Table, kind: Kind, token: u32, name: &str) {
    let new = New {
        token,
        user: 0,
        requester: Requester::default(),
        owner: (0, 0),
        signal: token,
    };
    table.make(kind, name.as_bytes(), new);
}

fn write(table: &mut Table, token: u32) -> bool {
    let is_there = table.to_write(token).is_some();
    if is_there {
        table.written(token, true);
    }
    is_there
}

/// Has the user ask for as much as one may, from `first` on, all written.
fn fill(table: &mut Table, user: u32, first: u32) {
    for token in first..first + MOST_OF_USER as u32 {
        ask(table, token, user);
        assert!(write(table, token), "{token}");
    }
}

fn end(table: &mut Table, token: u32) -> Option<u32> {
    table.end(token, Ok(())).expect("a request").next
}

#[test]
fn a_request_is_written_once() {
    let mut table = Table::default();
    ask(&mut table, 1, 7);
    table.join(1);
    assert!(table.needs_room(1));
    assert_eq!(table.to_write(1).unwrap().name, 1u32.to_ne_bytes());
    assert!(table.to_write(1).is_none(), "somebody writes it");
    table.written(1, false);
    assert!(write(&mut table, 1), "there was no room before");
    assert!(!write(&mut table, 1) && !table.needs_room(1));
}

#[test]
fn an_answer_may_come_before_the_writer_says_so() {
    let mut table = Table::default();
    ask(&mut table, 1, 7);
    table.to_write(1).unwrap();
    assert!(table.end(1, Err(Errno::ENODEV)).is_some());
    table.written(1, true);
    assert_eq!(table.answer_to(1), Some(Err(Errno::ENODEV)));
    assert!(table.end(1, Ok(())).is_none(), "one answer is all");
    assert_eq!(table.answer_to(1), Some(Err(Errno::ENODEV)));
    assert_eq!(table.leave(1), None);
    assert_eq!(table.answer_to(1), None);
}

#[test]
fn a_request_goes_with_its_last_visitor_until_the_daemon_has_it() {
    let mut table = Table::default();
    let name = 1u32.to_ne_bytes();
    ask(&mut table, 1, 7);
    table.join(1);
    table.leave(1);
    assert_eq!(table.find(&name), Some((1, Kind::Missing)));
    table.leave(1);
    assert_eq!(table.find(&name), None);

    ask(&mut table, 1, 7);
    write(&mut table, 1);
    table.leave(1);
    assert_eq!(table.find(&name), Some((1, Kind::Missing)));
    assert!(table.end(1, Ok(())).is_some());
    assert_eq!((table.find(&name), table.answer_to(1)), (None, None));
}

#[test]
fn one_user_leaves_places_for_others() {
    let mut table = Table::default();
    fill(&mut table, 7, 1);
    let (second, third) = (1001, 1002);
    ask(&mut table, second, 7);
    ask(&mut table, third, 7);
    assert!(!write(&mut table, second) && !table.needs_room(second));
    ask(&mut table, 2000, 8);
    assert!(write(&mut table, 2000));

    // Each free place goes to one, in the order they came.
    assert_eq!(end(&mut table, 2000), None, "of another user");
    assert_eq!(end(&mut table, 1), Some(second));
    assert!(write(&mut table, second) && !write(&mut table, third));
    assert_eq!(end(&mut table, 2), Some(third));
    assert_eq!(end(&mut table, 3), None);
}

#[test]
fn who_stops_waiting_for_a_place_gets_none() {
    let mut table = Table::default();
    fill(&mut table, 7, 1);
    ask(&mut table, 1001, 7);
    ask(&mut table, 1002, 7);
    assert_eq!(table.leave(1001), None);
    assert_eq!(end(&mut table, 1), Some(1002));
    // One that has a place and leaves before it is written hands it on.
    ask(&mut table, 1003, 7);
    assert_eq!(table.leave(1002), Some(1003));
}

#[test]
fn an_autofs_has_so_many_places_and_users_take_turns() {
    let mut table = Table::default();
    let users = (MOST / MOST_OF_USER) as u32;
    for user in 1..=users {
        fill(&mut table, user, user * 1000);
    }
    // Root has no limit of its own, but this one.
    for (token, user) in [(1, 0), (2, 50), (3, 50), (4, 60)] {
        ask(&mut table, token, user);
        assert!(!write(&mut table, token), "{token}");
    }
    assert_eq!(end(&mut table, 8000), Some(2));
    assert_eq!(end(&mut table, 2), Some(4));
    assert_eq!(end(&mut table, 4), Some(1));
    assert_eq!(end(&mut table, 1), Some(3));
    assert_eq!(end(&mut table, 3), None);
}

#[test]
fn root_may_have_all_places() {
    let mut table = Table::default();
    for token in 1..=MOST as u32 {
        ask(&mut table, token, 0);
        assert!(write(&mut table, token), "{token}");
    }
    ask(&mut table, 5000, 0);
    assert!(!write(&mut table, 5000));
}

#[test]
fn an_expiry_needs_no_place() {
    let mut table = Table::default();
    fill(&mut table, 7, 1);
    ask(&mut table, 1001, 7);
    let new = New {
        token: 1002,
        user: 7,
        requester: Requester::default(),
        owner: (0, 0),
        signal: 1002,
    };
    table.make(Kind::Expire, b"idle", new);
    assert!(!write(&mut table, 1002), "whoever asked has yet to say so");
    table.written(1002, false);
    assert!(write(&mut table, 1002));
    assert_eq!(end(&mut table, 1002), None, "it had none to leave");
}

#[test]
fn all_end_with_the_daemon() {
    let mut table = Table::default();
    fill(&mut table, 7, 1);
    ask(&mut table, 1001, 7);
    end(&mut table, 1);
    table.leave(2);
    let mut told = table.end_all(Err(Errno::ENOENT));
    told.sort();
    assert_eq!(told, (3..=128).chain([1001]).collect::<Vec<_>>());
    assert_eq!(table.answer_to(1), Some(Ok(())));
    assert_eq!(table.answer_to(1001), Some(Err(Errno::ENOENT)));
    // The places are free.
    for token in (1..=128).filter(|token| *token != 2).chain([1001]) {
        assert_eq!(table.leave(token), None);
    }
    fill(&mut table, 7, 1);
}

#[test]
fn an_expiry_is_for_all_that_is_below() {
    let mut table = Table::default();
    ask_for(&mut table, Kind::Expire, 1, "a/b");
    ask_for(&mut table, Kind::Missing, 2, "c");
    let found = |name: &str| table.find_expiry(name.as_bytes());
    for name in ["a/b", "a/b/c", "a/b/c/d"] {
        assert_eq!(found(name), Some(1), "{name}");
    }
    for name in ["", "a", "a/bc", "a/c", "c", "c/d"] {
        assert_eq!(found(name), None, "{name}");
    }
    let is_near = |name: &str| table.has_near(name.as_bytes());
    for name in ["a", "a/b", "a/b/c", "c"] {
        assert!(is_near(name), "{name}");
    }
    for name in ["a/bc", "a/a", "b", "c/d", "d"] {
        assert!(!is_near(name), "{name}");
    }
}

/// The requests that the daemon works on, under another kernel.
fn under_another(table: &Table) -> Table {
    let mut other = Table::default();
    let mut last = 0;
    while let Some(sent) = table.sent_after(last) {
        last = sent.token;
        other.go_on(sent, last);
    }
    other
}

#[test]
fn what_the_daemon_works_on_goes_on() {
    let mut table = Table::default();
    ask_for(&mut table, Kind::Missing, 1, "sent");
    assert!(write(&mut table, 1));
    ask_for(&mut table, Kind::Missing, 2, "unsent");
    ask_for(&mut table, Kind::Missing, 3, "answered");
    assert!(write(&mut table, 3));
    end(&mut table, 3);
    let mut table = under_another(&table);
    assert_eq!(table.find(b"sent"), Some((1, Kind::Missing)));
    assert_eq!(table.find(b"unsent"), None);
    assert_eq!(table.find(b"answered"), None);
    assert!(table.to_write(1).is_none(), "it is written");
    // Whoever waited comes again, and hears of the answer.
    table.join(1);
    end(&mut table, 1);
    assert_eq!(table.answer_to(1), Some(Ok(())));
    table.leave(1);
    assert_eq!(table.answer_to(1), None);
}

#[test]
fn an_answer_may_come_before_who_waits() {
    let mut table = Table::default();
    ask(&mut table, 1, 7);
    assert!(write(&mut table, 1));
    let mut table = under_another(&table);
    end(&mut table, 1);
    assert_eq!(table.answer_to(1), None);
    assert!(table.end(1, Ok(())).is_none());
}

#[test]
fn places_stay_taken() {
    let mut table = Table::default();
    fill(&mut table, 7, 1);
    let mut table = under_another(&table);
    let another = 1 + MOST_OF_USER as u32;
    ask(&mut table, another, 7);
    assert!(!write(&mut table, another), "the user has no place left");
    assert_eq!(end(&mut table, 1), Some(another));
    assert!(write(&mut table, another));
}

/// Who has something unmounted finds no name whose mount is going, so it has to
/// be led back to its own.
#[test]
fn who_asked_for_an_expiry_waits_for_it_again() {
    let mut table = Table::default();
    ask_for(&mut table, Kind::Missing, 1, "wanted");
    assert!(write(&mut table, 1));
    for (token, name) in [(2, "idle"), (3, "unsent")] {
        ask_for(&mut table, Kind::Expire, token, name);
    }
    table.written(2, true);
    table.join(2);
    assert_eq!(table.return_to_expiry(), None);
    let mut table = under_another(&table);
    assert_eq!(table.find_expiry(b"idle/below"), Some(2));
    assert_eq!(table.find(b"unsent"), None);
    assert_eq!(table.return_to_expiry(), Some(2));
    assert_eq!(table.return_to_expiry(), Some(2));
    assert_eq!(table.return_to_expiry(), None);
    // It took no place that it could hand on.
    assert_eq!(end(&mut table, 2), None);
    assert_eq!(table.leave(2), None);
    assert_eq!(table.answer_to(2), Some(Ok(())), "for the other one");
    // One that nobody waited for is nobody's.
    let mut table = Table::default();
    ask_for(&mut table, Kind::Expire, 4, "idle");
    table.written(4, true);
    table.leave(4);
    assert_eq!(under_another(&table).return_to_expiry(), None);
}
