use super::*;

fn with(ids: impl IntoIterator<Item = Pid>) -> Numbers {
    let mut numbers = Numbers::new();
    for id in ids {
        numbers.enter(id, None).unwrap();
        numbers.start();
    }
    numbers
}

#[test]
fn numbers_rise_from_one() {
    let numbers = with([40, 12, 77]);
    assert_eq!(numbers.number(40), Some(REAPER));
    assert_eq!(numbers.number(77), Some(3));
    assert_eq!(numbers.id(2), Some(12));
    assert_eq!(numbers.last(), 3);
}

#[test]
fn what_never_came_in_has_no_number() {
    let mut numbers = with([40]);
    assert_eq!(numbers.number(41), None);
    assert_eq!(numbers.id(40), None);
    numbers.hold(41);
    numbers.let_go(41);
    assert_eq!(numbers.number(41), None);
}

#[test]
fn a_number_lasts_while_somebody_holds_it() {
    let mut numbers = with([40, 41]);
    numbers.hold(41);
    numbers.let_go(41);
    assert_eq!(numbers.number(41), Some(2));
    numbers.let_go(41);
    assert_eq!(numbers.number(41), None);
    assert_eq!(numbers.id(2), None);
}

#[test]
fn a_freed_number_is_not_the_next_one() {
    let mut numbers = with([40, 41]);
    numbers.let_go(41);
    assert_eq!(numbers.enter(42, None), Ok(3));
}

#[test]
fn numbers_start_over_past_the_low_ones() {
    let mut numbers = with([40]);
    assert_eq!(numbers.enter(41, Some(FIRST_REUSED)), Ok(FIRST_REUSED));
    numbers.next = MAX - 1;
    assert_eq!(numbers.enter(42, None), Ok(MAX - 1));
    assert_eq!(numbers.enter(43, None), Ok(FIRST_REUSED + 1));
}

#[test]
fn a_number_can_be_asked_for() {
    let mut numbers = with([40]);
    assert_eq!(numbers.enter(41, Some(0)), Err(Errno::EINVAL));
    assert_eq!(numbers.enter(41, Some(MAX)), Err(Errno::EINVAL));
    assert_eq!(numbers.enter(41, Some(1)), Err(Errno::EEXIST));
    assert_eq!(numbers.enter(41, Some(2)), Ok(2));
    assert_eq!(numbers.enter(42, Some(5)), Ok(5));
    assert_eq!(numbers.enter(43, None), Ok(3));
    assert_eq!(numbers.enter(44, None), Ok(4));
    assert_eq!(numbers.enter(45, None), Ok(6));
}

#[test]
fn the_first_is_the_reaper() {
    let mut numbers = Numbers::new();
    assert_eq!(numbers.enter(40, Some(2)), Err(Errno::EINVAL));
    assert_eq!(numbers.enter(40, Some(REAPER)), Ok(REAPER));
}

#[test]
fn a_first_process_that_never_came_to_be_leaves_its_number() {
    let mut numbers = Numbers::new();
    assert_eq!(numbers.enter(40, None), Ok(REAPER));
    assert_eq!(numbers.enter(41, None), Err(Errno::EINVAL));
    numbers.let_go(40);
    assert_eq!(numbers.last(), 0);
    assert_eq!(numbers.enter(41, None), Ok(REAPER));
}

#[test]
fn a_closed_namespace_takes_nobody() {
    let mut numbers = with([40, 41]);
    numbers.close();
    assert_eq!(numbers.enter(42, None), Err(Errno::ENOMEM));
    assert_eq!(numbers.number(41), Some(2));
    numbers.let_go(41);
    assert!(numbers.ids().eq([40]));
}
