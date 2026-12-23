use abi::Errno;
use autofs::state::{State, Step};

const SECOND: u64 = 1_000_000_000;
const USER: (u32, u32) = (1000, 100);

/// Someone wants what is to be mounted.
fn come(state: &mut State, now: u64, token: u32) -> Step {
    state.arrive(now, false, true, USER, || token)
}

fn mounted(now: u64) -> State {
    let mut state = State::new(now);
    state.set_timeout(10);
    assert_eq!(come(&mut state, now, 1), Step::Ask(1));
    assert_eq!(state.answer(now, 1, Ok(())), Ok(()));
    state
}

#[test]
fn all_who_come_wait_for_one_request() {
    let mut state = State::new(0);
    assert_eq!(come(&mut state, 0, 1), Step::Ask(1));
    assert_eq!(come(&mut state, 1, 2), Step::Wait(1));
    // Also who does not want the mount, and who sees it before it is ready.
    assert_eq!(state.arrive(2, false, false, USER, || 3), Step::Wait(1));
    assert_eq!(state.arrive(3, true, true, USER, || 4), Step::Wait(1));
    assert_eq!(state.answer_to(1), None);
    assert_eq!(state.answer(4, 1, Ok(())), Ok(()));
    assert_eq!(state.answer_to(1), Some(Ok(())));
    assert_eq!(state.owner(), USER);
    assert_eq!(state.arrive(5, true, true, USER, || 5), Step::Enter);
}

#[test]
fn who_does_not_want_the_mount_stays_outside() {
    let mut state = State::new(0);
    assert_eq!(state.arrive(0, false, false, USER, || 1), Step::Pass);
}

#[test]
fn a_failure_reaches_who_waits_and_the_next_asks_again() {
    let mut state = State::new(0);
    come(&mut state, 0, 1);
    assert_eq!(state.answer(1, 1, Err(Errno::ENODEV)), Ok(()));
    assert_eq!(state.answer_to(1), Some(Err(Errno::ENODEV)));
    assert_eq!(state.owner(), (0, 0));
    assert_eq!(come(&mut state, 2, 2), Step::Ask(2));
    // Who slept through that looks again.
    assert_eq!(state.answer_to(1), Some(Err(Errno::ENODEV)));
    state.answer(3, 2, Ok(())).unwrap();
    assert_eq!(state.answer_to(1), Some(Ok(())));
}

#[test]
fn only_a_request_that_is_there_is_answered() {
    let mut state = State::new(0);
    assert_eq!(state.answer(0, 0, Ok(())), Err(Errno::EINVAL));
    come(&mut state, 0, 5);
    assert_eq!(state.answer(0, 4, Ok(())), Err(Errno::EINVAL));
    assert_eq!(state.answer(0, 5, Ok(())), Ok(()));
    assert_eq!(state.answer(0, 5, Ok(())), Err(Errno::EINVAL));
}

#[test]
fn nobody_waits_without_a_daemon() {
    let mut state = State::new(0);
    come(&mut state, 0, 1);
    state.lose_daemon();
    assert_eq!(state.answer_to(1), Some(Err(Errno::ENOENT)));
    assert_eq!(come(&mut state, 1, 2), Step::Pass);
    assert_eq!(state.expire(2, 1, false, || 3), Err(Errno::ENOENT));
    assert_eq!(state.gain_daemon(), Ok(()));
    assert_eq!(state.gain_daemon(), Err(Errno::EBUSY));
    assert_eq!(come(&mut state, 3, 4), Step::Ask(4));
}

#[test]
fn a_mount_expires_once_it_is_idle() {
    let mut state = mounted(0);
    let expire = |state: &mut State, now, used| state.expire(now, 0, used, || 2);
    let nothing = Err(Errno::EAGAIN);
    assert_eq!(expire(&mut state, 10 * SECOND - 1, false), nothing);
    assert_eq!(expire(&mut state, 10 * SECOND, true), nothing);
    // That was a use.
    assert_eq!(expire(&mut state, 19 * SECOND, false), nothing);
    state.touch(19 * SECOND);
    assert_eq!(expire(&mut state, 20 * SECOND, false), nothing);
    assert_eq!(expire(&mut state, 29 * SECOND, false), Ok(Step::Ask(2)));
    // Nobody gets in meanwhile, and a second call waits for the same.
    let come = state.arrive(29 * SECOND, true, true, USER, || 3);
    assert_eq!(come, Step::Outlast(2));
    assert_eq!(expire(&mut state, 30 * SECOND, false), Ok(Step::Wait(2)));
    state.answer(31 * SECOND, 2, Ok(())).unwrap();
    assert_eq!(expire(&mut state, 32 * SECOND, false), nothing);
}

#[test]
fn an_expiry_can_be_given_up() {
    let mut state = mounted(0);
    assert_eq!(state.expire(20 * SECOND, 0, false, || 2), Ok(Step::Ask(2)));
    state.give_up(20 * SECOND, 1);
    assert_eq!(state.answer_to(2), None);
    state.give_up(20 * SECOND, 2);
    assert_eq!(state.answer_to(2), Some(Ok(())));
    let come = state.arrive(20 * SECOND, true, true, USER, || 3);
    assert_eq!(come, Step::Enter);
    let next = state.expire(21 * SECOND, 0, false, || 4);
    assert_eq!(next, Err(Errno::EAGAIN));
}

#[test]
fn a_daemon_may_be_in_a_hurry() {
    let mut state = mounted(0);
    assert_eq!(state.expire(1, 1, true, || 2), Err(Errno::EAGAIN));
    assert_eq!(state.expire(1, 1, false, || 2), Ok(Step::Ask(2)));
    state.answer(1, 2, Err(Errno::EBUSY)).unwrap();
    assert_eq!(state.expire(1, 4, true, || 3), Ok(Step::Ask(3)));
}

#[test]
fn nothing_expires_by_itself_without_a_timeout_or_while_it_is_mounted() {
    let mut state = State::new(0);
    assert_eq!(state.expire(u64::MAX, 0, false, || 1), Err(Errno::EAGAIN));
    assert_eq!(state.set_timeout(u64::MAX), 0);
    assert_eq!(state.set_timeout(1), u64::MAX);
    come(&mut state, 0, 1);
    let while_mounting = state.expire(u64::MAX, 4, false, || 2);
    assert_eq!(while_mounting, Err(Errno::EAGAIN));
}

#[test]
fn who_would_wait_is_known_before_they_come() {
    let mut state = State::new(0);
    assert!(!state.makes_wait(false, false) && !state.makes_wait(true, true));
    assert!(state.asks(false, true) && state.makes_wait(false, true));
    come(&mut state, 0, 1);
    assert!(!state.asks(false, true));
    // Also who would not ask, and who finds a mount there.
    assert!(state.makes_wait(false, false) && state.makes_wait(true, false));
    state.lose_daemon();
    assert!(!state.asks(false, true) && !state.makes_wait(false, true));
}
