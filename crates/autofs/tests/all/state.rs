use abi::Errno;
use autofs::{
    packet::Requester,
    requests::{New, Requests},
    state::{Place, State, Step, There, Visit},
};

const SECOND: u64 = 1_000_000_000;
const USER: (u32, u32) = (1000, 100);
const WANTED: Visit = Visit {
    name: b"",
    there: There::Bare,
    wants: true,
};
const COVERED: Visit = Visit {
    there: There::Covered,
    ..WANTED
};
const LOOK: Visit = Visit {
    wants: false,
    ..WANTED
};

fn new(token: u32) -> New<u32> {
    New {
        token,
        user: USER.0,
        requester: Requester::default(),
        owner: USER,
        signal: token,
    }
}

fn arrive(state: &mut State<u32>, visit: Visit, token: u32) -> Step {
    state.arrive(&visit, || new(token))
}

fn answer(state: &mut State<u32>, place: &mut Place, now: u64, token: u32, how: Result<(), Errno>) {
    let answered = state.answer(token, how).expect("a request");
    assert_eq!(answered.signal, token);
    place.hear(now, &answered, how);
}

/// Something is mounted since `now`, and idle after ten seconds.
fn mounted(now: u64) -> (State<u32>, Place) {
    let (mut state, mut place) = (State::new(), Place::new(now));
    state.set_timeout(10);
    assert_eq!(arrive(&mut state, WANTED, 1), Step::Ask(1));
    answer(&mut state, &mut place, now, 1, Ok(()));
    (state, place)
}

#[test]
fn a_place_may_have_a_timeout_of_its_own() {
    let (mut state, mut place) = mounted(0);
    let mut idle_after = |place: &mut Place, seconds: u64| {
        let new = || new(2);
        let step = state.expire(place, b"", seconds * SECOND, 0, false, new);
        let is_idle = step.is_ok();
        if is_idle {
            state.answer(2, Ok(())).expect("a request");
            assert_eq!(state.requests.leave(2), None);
        }
        is_idle
    };
    assert!(!idle_after(&mut place, 9) && idle_after(&mut place, 10));
    assert_eq!(place.set_timeout(20, 10), 10);
    assert!(!idle_after(&mut place, 19) && idle_after(&mut place, 20));
    assert_eq!(place.set_timeout(0, 10), 20);
    assert!(!idle_after(&mut place, 1000));
    assert_eq!(place.set_timeout(u64::MAX, 10), 10);
    assert!(idle_after(&mut place, 10));
}

#[test]
fn all_who_come_wait_for_one_request() {
    let (mut state, mut place) = (State::new(), Place::new(0));
    assert_eq!(arrive(&mut state, WANTED, 1), Step::Ask(1));
    assert_eq!(arrive(&mut state, WANTED, 2), Step::Wait(1));
    // Also who does not want the mount, and who sees it before it is ready.
    assert_eq!(arrive(&mut state, LOOK, 3), Step::Wait(1));
    assert_eq!(arrive(&mut state, COVERED, 4), Step::Wait(1));
    assert_eq!(state.requests.answer_to(1), None);
    answer(&mut state, &mut place, 4, 1, Ok(()));
    assert_eq!(state.requests.answer_to(1), Some(Ok(())));
    assert_eq!(place.owner, USER);
    assert_eq!(arrive(&mut state, COVERED, 5), Step::Enter);
}

#[test]
fn who_does_not_want_the_mount_stays_outside() {
    assert_eq!(arrive(&mut State::new(), LOOK, 1), Step::Pass);
}

#[test]
fn whoever_comes_wants_what_is_missing_and_nobody_what_is_made() {
    let mut state = State::new();
    let at = |name, there, wants| Visit { name, there, wants };
    let missing = at(b"home", There::Nothing, false);
    assert_eq!(arrive(&mut state, missing, 1), Step::Ask(1));
    // Each name has a request of its own, which stays when the name is made.
    let other = at(b"data", There::Bare, true);
    assert_eq!(arrive(&mut state, other, 2), Step::Ask(2));
    let made = at(b"home", There::Bare, false);
    assert_eq!(arrive(&mut state, made, 3), Step::Wait(1));
    assert_eq!(arrive(&mut state, missing, 4), Step::Wait(1));
    let link = at(b"link", There::Made, true);
    assert_eq!(arrive(&mut state, link, 5), Step::Pass);
    state.lose_daemon();
    assert_eq!(arrive(&mut state, missing, 6), Step::Pass);
}

#[test]
fn a_failure_reaches_who_waits_and_the_next_asks_again() {
    let (mut state, mut place) = (State::new(), Place::new(0));
    arrive(&mut state, WANTED, 1);
    answer(&mut state, &mut place, 1, 1, Err(Errno::ENODEV));
    assert_eq!(place.owner, (0, 0));
    assert_eq!(arrive(&mut state, WANTED, 2), Step::Ask(2));
    // Who slept through that still hears of theirs.
    answer(&mut state, &mut place, 3, 2, Ok(()));
    assert_eq!(state.requests.answer_to(1), Some(Err(Errno::ENODEV)));
    assert_eq!(state.requests.answer_to(2), Some(Ok(())));
}

#[test]
fn only_a_request_that_is_there_is_answered() {
    let mut state = State::new();
    let mut answer = |token| state.answer(token, Ok(())).map(drop);
    assert_eq!(answer(0), Err(Errno::EINVAL));
    arrive(&mut state, WANTED, 5);
    let mut answer = |token| state.answer(token, Ok(())).map(drop);
    assert_eq!(answer(4), Err(Errno::EINVAL));
    assert_eq!(answer(5), Ok(()));
    assert_eq!(answer(5), Err(Errno::EINVAL));
}

#[test]
fn nobody_waits_without_a_daemon() {
    let (mut state, mut place) = (State::new(), Place::new(0));
    arrive(&mut state, WANTED, 1);
    assert_eq!(state.lose_daemon(), [1]);
    assert_eq!(state.requests.answer_to(1), Some(Err(Errno::ENOENT)));
    assert_eq!(arrive(&mut state, WANTED, 2), Step::Pass);
    assert_eq!(arrive(&mut state, COVERED, 2), Step::Pass);
    let expiry = state.expire(&mut place, b"", 2, 1, false, || new(3));
    assert_eq!(expiry, Err(Errno::ENOENT));
    assert_eq!(state.gain_daemon(), Ok(()));
    assert_eq!(state.gain_daemon(), Err(Errno::EBUSY));
    assert_eq!(arrive(&mut state, WANTED, 4), Step::Ask(4));
}

#[test]
fn a_mount_expires_once_it_is_idle() {
    let (mut state, mut place) = mounted(0);
    let expire = |state: &mut State<u32>, place: &mut Place, now, used| {
        state.expire(place, b"", now, 0, used, || new(2))
    };
    let nothing = Err(Errno::EAGAIN);
    let (state, place) = (&mut state, &mut place);
    assert_eq!(expire(state, place, 10 * SECOND - 1, false), nothing);
    assert_eq!(expire(state, place, 10 * SECOND, true), nothing);
    // That was a use.
    assert_eq!(expire(state, place, 19 * SECOND, false), nothing);
    place.touch(19 * SECOND);
    assert_eq!(expire(state, place, 20 * SECOND, false), nothing);
    assert_eq!(expire(state, place, 29 * SECOND, false), Ok(Step::Ask(2)));
    // Nobody gets in meanwhile, and a second call waits for the same.
    assert_eq!(arrive(state, COVERED, 3), Step::Outlast(2));
    assert_eq!(expire(state, place, 30 * SECOND, false), Ok(Step::Wait(2)));
    answer(state, place, 31 * SECOND, 2, Ok(()));
    assert_eq!(expire(state, place, 32 * SECOND, false), nothing);
}

#[test]
fn a_daemon_may_be_in_a_hurry() {
    let (mut state, mut place) = mounted(0);
    let (state, place) = (&mut state, &mut place);
    let expire = |state: &mut State<u32>, place: &mut Place, how, used, token| {
        state.expire(place, b"", 1, how, used, || new(token))
    };
    assert_eq!(expire(state, place, 1, true, 2), Err(Errno::EAGAIN));
    assert_eq!(expire(state, place, 1, false, 2), Ok(Step::Ask(2)));
    answer(state, place, 1, 2, Err(Errno::EBUSY));
    assert_eq!(expire(state, place, 4, true, 3), Ok(Step::Ask(3)));
}

#[test]
fn nothing_expires_by_itself_without_a_timeout_or_while_it_is_mounted() {
    let (mut state, mut place) = (State::new(), Place::new(0));
    let mut expire = |state: &mut State<u32>, how| {
        state.expire(&mut place, b"", u64::MAX, how, false, || new(2))
    };
    assert_eq!(expire(&mut state, 0), Err(Errno::EAGAIN));
    assert_eq!(state.set_timeout(u64::MAX), 0);
    assert_eq!(state.set_timeout(1), u64::MAX);
    arrive(&mut state, WANTED, 1);
    assert_eq!(expire(&mut state, 4), Err(Errno::EAGAIN));
}

#[test]
fn who_would_wait_is_known_before_they_come() {
    let mut state = State::new();
    assert!(!state.makes_wait(&LOOK) && !state.makes_wait(&COVERED));
    assert!(state.asks(&WANTED) && state.makes_wait(&WANTED));
    arrive(&mut state, WANTED, 1);
    assert!(!state.asks(&WANTED));
    // Also who would not ask, and who finds a mount there.
    assert!(state.makes_wait(&LOOK) && state.makes_wait(&COVERED));
    state.lose_daemon();
    assert!(!state.asks(&WANTED) && !state.makes_wait(&WANTED));
}

#[test]
fn who_is_below_waits_too_while_all_of_it_goes() {
    let mut state = State::new();
    let (mut place, mut leaf) = (Place::new(0), Place::new(0));
    let below = Visit {
        name: b"tree/one",
        there: There::Made,
        wants: false,
    };
    assert_eq!(arrive(&mut state, below, 1), Step::Pass);
    let expiry = state.expire(&mut place, b"tree", 0, 1, false, || new(2));
    assert_eq!(expiry, Ok(Step::Ask(2)));
    let beside = Visit {
        name: b"trees",
        ..below
    };
    assert!(state.makes_wait(&below) && !state.makes_wait(&beside));
    assert_eq!(arrive(&mut state, below, 3), Step::Outlast(2));
    answer(&mut state, &mut place, 0, 2, Err(Errno::EBUSY));
    assert_eq!(arrive(&mut state, below, 4), Step::Pass);

    // One below is idle after as long as the name, from its own last use on.
    place.set_timeout(3, 0);
    leaf.touch(SECOND);
    leaf.follow(&place);
    let mut expire = |now| state.expire(&mut leaf, b"tree/one", now, 2, false, || new(5));
    assert_eq!(expire(3 * SECOND), Err(Errno::EAGAIN));
    assert_eq!(expire(4 * SECOND), Ok(Step::Ask(5)));
}

/// The daemon comes back with its open files, after the autofs.
#[test]
fn a_state_goes_on_once_its_daemon_is_there() {
    let (mut state, _) = mounted(0);
    let elsewhere = Visit {
        name: b"elsewhere",
        ..WANTED
    };
    assert_eq!(arrive(&mut state, elsewhere, 2), Step::Ask(2));
    state.requests.to_write(2);
    state.requests.written(2, true);
    let mut requests = Requests::default();
    let sent = state.requests.sent_after(0).unwrap();
    requests.go_on(sent, sent.token);
    assert_eq!(state.requests.sent_after(sent.token), None);
    let mut state = State::arrived(requests, state.timeout());
    assert_eq!((state.has_daemon(), state.timeout()), (false, 10));
    assert_eq!(state.gain_daemon(), Ok(()));
    assert_eq!(arrive(&mut state, elsewhere, 3), Step::Wait(2));
    assert_eq!(arrive(&mut state, WANTED, 3), Step::Ask(3));
}
