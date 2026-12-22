use std::ops::Range;

use vfs::ahead::{Faults, Marks, Nearby, Reads};

#[test]
fn a_sequential_reader_keeps_a_growing_window_in_flight() {
    let mut reads = Reads::default();
    assert_eq!(reads.plan(0, 0), (0..32, None));
    assert_eq!(reads.plan(1, 1), (1..2, Some(32..64)));
    let mut frontier = 64;
    for page in 2..10_000 {
        let (wanted, ahead) = reads.plan(page, page);
        assert_eq!(wanted, page..page + 1);
        if let Some(ahead) = ahead {
            assert_eq!(ahead.start, frontier, "no page is left out");
            assert!(ahead.end - ahead.start <= 1024);
            frontier = ahead.end;
        }
        assert!(frontier > page + 1, "the window ends before the reader");
    }
}

#[test]
fn a_window_stays_within_what_is_wanted() {
    let mut reads = Reads::default();
    assert_eq!(reads.plan_within(0, 0, 8), (0..8, None));
    assert_eq!(reads.plan_within(1, 1, 8), (1..2, Some(8..16)));
    assert_eq!(reads.plan_within(2, 9, 8), (2..10, Some(16..24)));
    let mut reads = Reads::default();
    for page in 0..100 {
        assert_eq!(reads.plan_within(page, page, 0), (page..page + 1, None));
    }
}

#[test]
fn a_read_elsewhere_ends_the_run() {
    let mut reads = Reads::default();
    reads.plan(0, 3);
    reads.plan(4, 7);
    assert_eq!(reads.plan(1000, 1003), (1000..1004, None));
    assert_eq!(reads.plan(1003, 1003), (1003..1004, None), "the same page");
}

#[test]
fn a_fault_waits_for_few_of_the_pages_around_it() {
    let (mut faults, marks) = (Faults::default(), Marks::default());
    let mut plan = |index| faults.plan(&marks, index, Nearby::Unknown, false);
    assert_eq!(plan(40), (32..64, 0..256));
    assert_eq!(plan(700), (672..704, 512..768));
}

#[test]
fn faults_all_over_read_one_page_each() {
    let (mut faults, marks) = (Faults::default(), Marks::default());
    let mut plan = |index| faults.plan(&marks, index, Nearby::Unknown, false);
    for n in 0..=100 {
        assert_eq!(plan(n * 1000).1.count(), 256, "fault {n}");
    }
    assert_eq!(plan(200_003), (200_003..200_004, 200_003..200_004));
    assert_eq!(plan(200_010).1.count(), 256, "once they get close again");
}

#[test]
fn what_is_known_of_the_use_decides() {
    let (mut faults, marks) = (Faults::default(), Marks::default());
    let mut plan = |index, nearby, runs| faults.plan(&marks, index, nearby, runs);
    assert_eq!(plan(9, Nearby::Unlikely, true), (9..10, 9..10));
    assert_eq!(plan(9, Nearby::Following, false), (9..41, 9..265));
    for n in 0..1000 {
        let code = plan(1000 * n, Nearby::Unknown, true);
        assert_eq!(code.1.count(), 256, "code is needed all over");
    }
}

/// Goes through `pages` of a mapping in order, 16 at a time as a fault maps
/// them, and returns how many faults found nothing read.
fn go_through(
    faults: &mut Faults,
    marks: &Marks,
    read: &mut Vec<Range<u64>>,
    pages: Range<u64>,
) -> usize {
    let holds = |read: &[Range<u64>], page| read.iter().any(|range| range.contains(&page));
    let mut missed = 0;
    for page in pages.step_by(16) {
        if !holds(read, page) {
            read.push(faults.plan(marks, page, Nearby::Unknown, false).1);
            missed += 1;
        }
        let mapped = page..page + 16;
        if marks.any_in(&mapped) {
            let next = faults.read_on(marks, &mapped, |page| holds(read, page));
            read.extend(next);
        }
    }
    missed
}

#[test]
fn a_reader_in_order_waits_once() {
    let (mut faults, marks, mut read) = (Faults::default(), Marks::default(), Vec::new());
    assert_eq!(go_through(&mut faults, &marks, &mut read, 0..100_000), 1);
    for (before, after) in read.iter().zip(&read[1..]) {
        assert_eq!(before.end, after.start, "each page is read once");
    }
    let longest = read.iter().map(|range| range.end - range.start).max();
    assert_eq!(longest, Some(1024));
}

#[test]
fn eight_readers_in_order_wait_once_each() {
    let (mut faults, marks, mut read) = (Faults::default(), Marks::default(), Vec::new());
    let mut missed = 0;
    for step in 0..50 {
        for reader in 0..8 {
            let start = reader * 1_000_000 + step * 160;
            missed += go_through(&mut faults, &marks, &mut read, start..start + 160);
        }
    }
    assert_eq!(missed, 8);
}

#[test]
fn a_reader_of_what_is_in_memory_is_left_alone() {
    let (mut faults, marks) = (Faults::default(), Marks::default());
    faults.plan(&marks, 0, Nearby::Unknown, false);
    assert!(!marks.any_in(&(0..128)));
    assert!(marks.any_in(&(128..144)));
    assert_eq!(faults.read_on(&marks, &(128..144), |_| true), None);
    assert!(!marks.any_in(&(0..100_000)));
}
