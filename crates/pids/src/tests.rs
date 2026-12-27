use alloc::vec::Vec;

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

#[test]
fn a_table_has_nothing_twice() {
    let of = |all: &[[Pid; 2]]| Numbers::of(Numbers::new().state(), all.iter().copied());
    assert!(of(&[[40, 1], [41, 2]]).is_some());
    assert!(of(&[[40, 1], [40, 2]]).is_none());
    assert!(of(&[[40, 1], [41, 1]]).is_none());
}

#[test]
fn it_shows_who_holds_a_number() {
    let mut numbers = with([40, 41]);
    numbers.hold(41);
    // One that is outside has none.
    assert!(numbers.are_held_by(&[7, 40, 41, 41, 50]));
    assert!(!numbers.are_held_by(&[40, 41]));
    assert!(!numbers.are_held_by(&[40, 41, 41, 41]));
    assert!(!numbers.are_held_by(&[41, 41]));
    let again = Numbers::of(numbers.state(), numbers.all()).unwrap();
    assert!(!again.are_held_by(&[]));
}

struct Random(u64);

impl Random {
    fn below(&mut self, end: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % end
    }
}

/// Every now and then a table is made again from what it says of itself, and
/// then answers like one that stayed.
#[test]
fn a_table_that_is_made_again_goes_on() {
    for seed in 1..=20 {
        let mut random = Random(seed * 0x9e37_79b9);
        let mut both = [Numbers::new(), Numbers::new()];
        let mut held: Vec<Pid> = Vec::new();
        let mut again = 0;
        for id in 1000..3000 {
            match random.below(20) {
                0..8 => {
                    let near = random.below(40) as Pid - 2;
                    let wanted = match random.below(6) {
                        0 => Some(near),
                        1 => Some(MAX - near),
                        _ => None,
                    };
                    let [one, other] = both.each_mut().map(|own| own.enter(id, wanted));
                    assert_eq!(one, other);
                    if one.is_ok() {
                        both.iter_mut().for_each(Numbers::start);
                        held.push(id);
                    }
                }
                8..11 if !held.is_empty() => {
                    let id = held[random.below(held.len() as u64) as usize];
                    both.iter_mut().for_each(|own| own.hold(id));
                    held.push(id);
                }
                11..18 if !held.is_empty() => {
                    let id = held.swap_remove(random.below(held.len() as u64) as usize);
                    both.iter_mut().for_each(|own| own.let_go(id));
                }
                18 => {
                    let last = match random.below(2) {
                        0 => MAX - random.below(4) as Pid,
                        _ => random.below(500) as Pid,
                    };
                    both.iter_mut().for_each(|own| own.set_last(last));
                }
                _ => {
                    held.sort_unstable();
                    let own = &both[1];
                    assert!(own.are_held_by(&held));
                    let mut made = Numbers::of(own.state(), own.all()).unwrap();
                    held.iter().for_each(|&id| made.hold(id));
                    both[1] = made;
                    again += 1;
                }
            }
            if id == 2900 {
                both.iter_mut().for_each(Numbers::close);
            }
            let [one, other] = &both;
            assert_eq!(one.state(), other.state());
            assert!(one.all().eq(other.all()));
            assert!(one.all().all(|[id, number]| other.id(number) == Some(id)));
        }
        assert!(again > 50, "seed {seed}: {again}");
    }
}
