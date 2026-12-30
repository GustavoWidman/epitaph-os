use crate::{Dropped, Look, Memory, Need};

const MS: u64 = 1_000_000;
/// A machine of 256 MiB, of which an eighth is kept for files at most.
const ALL: u64 = 1 << 16;

/// Memory with `files` pages of files, where programs hold all others, and
/// `taken` that something else had.
fn memory(files: u64, taken: u64) -> Memory {
    Memory {
        all: ALL,
        files,
        programs: 4 * ALL - files + taken,
    }
}

/// Goes on with looks 10 ms apart from `*now` on for `ms`, with `files` by
/// the time in ms, dropping 100 pages for each of which `back` come back.
/// Programs take 200 pages a second. Returns when it was over, in ms.
fn go_on(
    need: &mut Need,
    now: &mut u64,
    counts: &mut [u32; 2],
    ms: u64,
    back: u32,
    files: impl Fn(u64) -> u64,
) -> Option<u64> {
    for at in (0..ms).step_by(10) {
        *now += 10 * MS;
        counts[0] += 100;
        counts[1] += back;
        if need
            .look(*now, memory(files(at), *now / (5 * MS)), *counts)
            .is_over
        {
            return Some(at);
        }
        need.found_enough();
    }
    None
}

/// The same from the start, with time and counts of its own.
fn over_after(ms: u64, back: u32, files: impl Fn(u64) -> u64) -> Option<u64> {
    go_on(
        &mut Need::new(),
        &mut (5000 * MS),
        &mut [7, 3],
        ms,
        back,
        files,
    )
}

#[test]
fn files_that_go_and_come_back_end_it() {
    // From 14000 pages down to 1000 in five seconds; 8192 are to stay.
    let after = over_after(20_000, 35, |at| {
        14_000u64.saturating_sub(at * 13 / 5).max(1000)
    });
    let after = after.expect("it is over");
    assert!((3500..4500).contains(&after), "{after}");
}

#[test]
fn pages_that_stay_away_do_not() {
    assert_eq!(
        over_after(60_000, 5, |at| 14_000 - (at / 10).min(9000)),
        None
    );
}

#[test]
fn a_program_that_goes_through_a_large_file_does_not() {
    // Two pages in five come back soon, but there are as many as before.
    assert_eq!(over_after(60_000, 40, |at| 12_700 + at % 7 * 100), None);
    assert_eq!(over_after(60_000, 40, |at| 3650 + at % 7 * 20), None);
}

#[test]
fn files_that_go_slowly_do_not() {
    assert_eq!(over_after(120_000, 40, |at| 8000 - at / 40), None);
}

#[test]
fn a_program_that_took_what_it_needs_does_not() {
    // 3000 pages in a second, which all others come to do without.
    let mut need = Need::new();
    let (mut now, mut counts) = (5000 * MS, [0; 2]);
    let took = go_on(&mut need, &mut now, &mut counts, 1000, 30, |at| {
        9000 - at * 3
    });
    assert_eq!(took, None);
    let after = go_on(&mut need, &mut now, &mut counts, 60_000, 2, |_| 6000);
    assert_eq!(after, None);
}

#[test]
fn a_pause_neither_counts_nor_starts_it_over() {
    let mut need = Need::new();
    let (mut now, mut counts) = (5000 * MS, [0; 2]);
    let files = |at: u64| if at < 100 { 14_000 } else { 5000 };
    assert_eq!(
        go_on(&mut need, &mut now, &mut counts, 1000, 35, files),
        None
    );
    // Nobody looks for five seconds, as the one that takes memory is stopped.
    now += 5000 * MS;
    let after = go_on(&mut need, &mut now, &mut counts, 5000, 35, |_| 5000);
    let after = after.expect("it is over");
    // Nearly a second counted before the pause.
    assert!((300..700).contains(&after), "{after}");
}

/// Asks for memory every 10 ms from `*now` on for `ms`, with 10000 pages of
/// files, which are more than have to stay. `got` says who gets some, by the
/// time in ms. Returns when it was over, in ms.
fn ask(need: &mut Need, now: &mut u64, ms: u64, got: impl Fn(u64) -> bool) -> Option<u64> {
    for at in (0..ms).step_by(10) {
        *now += 10 * MS;
        if need.look(*now, memory(10_000, 0), [0; 2]).is_over {
            return Some(at);
        }
        need.asked(*now - 10 * MS, *now, got(at));
    }
    None
}

#[test]
fn it_is_over_when_nobody_gets_anything() {
    let mut need = Need::new();
    let mut now = 5000 * MS;
    // Memory was not short for long enough to know what nobody uses.
    assert_eq!(ask(&mut need, &mut now, 5000, |_| false), Some(1250));
    // Here it was.
    let mut need = Need::new();
    assert_eq!(ask(&mut need, &mut now, 2000, |_| true), None);
    assert_eq!(ask(&mut need, &mut now, 5000, |_| false), Some(500));
}

#[test]
fn one_that_gets_something_now_and_then_is_enough() {
    let mut need = Need::new();
    let mut now = 5000 * MS;
    let got = |at: u64| at % 600 >= 300;
    assert_eq!(ask(&mut need, &mut now, 60_000, got), None);
    // A third of the time is not.
    let got = |at: u64| at % 600 >= 400;
    assert!(ask(&mut need, &mut now, 60_000, got).is_some());
}

/// Someone is short of memory every `apart` ms for `ms`. The first attempt
/// takes 3 ms and gets nothing, and `then` is what happens 2 ms later. Returns
/// when it was over, in ms.
fn moments(ms: u64, apart: u64, then: impl Fn(&mut Need, u64)) -> Option<u64> {
    let mut need = Need::new();
    let mut is_over = |at: u64| {
        let at = (5000 + at) * MS;
        let look = need.look(at, memory(10_000, 0), [0; 2]);
        need.asked(at, at + 3 * MS, false);
        then(&mut need, at + 5 * MS);
        look.is_over
    };
    (0..ms).step_by(apart as usize).find(|&at| is_over(at))
}

#[test]
fn moments_after_which_everybody_got_some_do_not_add_up() {
    let got = |need: &mut Need, now: u64| need.asked(now - MS, now, true);
    // The other ended without it.
    let ended = |need: &mut Need, _: u64| need.gave_up();
    for apart in [20, 100, 300, 2000, 9000] {
        assert_eq!(moments(600_000, apart, got), None, "{apart}");
    }
    for apart in [20, 100, 300, 2000, 9000] {
        assert_eq!(moments(600_000, apart, ended), None, "{apart}");
    }
}

#[test]
fn one_that_never_gets_any_ends_it_however_seldom_it_can_ask() {
    // At most a quarter of a second counts of each pause.
    for (apart, end) in [
        (20, 1260),
        (100, 1300),
        (300, 1500),
        (2000, 10_000),
        (9000, 45_000),
    ] {
        assert_eq!(moments(600_000, apart, |_, _| ()), Some(end), "{apart}");
    }
}

#[test]
fn long_attempts_that_get_nothing_count_after_a_pause_too() {
    let mut need = Need::new();
    // One is short every two seconds, for 300 ms, and gives up.
    let end = (0..100u64).find(|at| {
        let began = (5000 + at * 2000) * MS;
        let is_over = need.look(began, memory(10_000, 0), [0; 2]).is_over;
        need.asked(began, began + 300 * MS, false);
        need.gave_up();
        is_over
    });
    assert_eq!(end, None, "the pauses are longer");
    // Then it goes on without a pause.
    let end = (0..100u64).find(|at| {
        let began = (205_000 + at * 300) * MS;
        let is_over = need.look(began, memory(10_000, 0), [0; 2]).is_over;
        need.asked(began, began + 300 * MS, false);
        need.gave_up();
        is_over
    });
    assert_eq!(end, Some(2));
}

#[test]
fn few_files_do_not_end_it_once_nobody_takes_more() {
    // One took a third of what the files had within a second.
    let mut need = Need::new();
    let mut now = 5000 * MS;
    let mut counts = [0; 2];
    for at in 0..6000 {
        now += 10 * MS;
        counts = [counts[0] + 100, counts[1] + 25];
        let taken = (at * 10).min(1000);
        let look = need.look(now, memory(3000 - taken, 0), counts);
        assert!(!look.is_over, "{at}");
        need.asked(now - 10 * MS, now, true);
        need.found_enough();
    }
}

#[test]
fn a_program_that_reads_may_go_on_with_few_files() {
    // One took a quarter of what the files had, and pages that are being read
    // are not counted yet.
    let mut need = Need::new();
    let mut look = |at: u64, files, programs| {
        let memory = Memory {
            all: ALL,
            files,
            programs,
        };
        need.look((5000 + at * 10) * MS, memory, [0; 2])
    };
    let kept = [look(0, 4400, 200_000), look(1, 2600, 201_100)].map(|look| look.kept);
    assert_eq!(kept, [0, 0]);
    // It takes more than a third.
    assert_eq!(look(2, 2600, 201_500).kept, 2934);
}

#[test]
fn pages_found_count_once_it_shows_whether_they_come_back() {
    let end = |back: u32| {
        let mut need = Need::new();
        let mut now = 5000 * MS;
        assert_eq!(ask(&mut need, &mut now, 1000, |_| true), None);
        // One finds enough, and it takes a while until pages are read again.
        need.found_enough();
        (0..300u32).find(|&at| {
            now += 10 * MS;
            let counts = [at.min(60) * 10, at.saturating_sub(20).min(40) * back];
            let is_over = need.look(now, memory(10_000, 0), counts).is_over;
            need.asked(now - 10 * MS, now, false);
            is_over
        })
    };
    // Half a second in which nobody gets anything.
    assert_eq!(end(5), Some(50));
    // The pages stayed away, so it started over when that was clear.
    assert!(end(0).expect("it is over") > 125);
}

#[test]
fn a_few_pages_that_programs_let_go_make_no_difference() {
    let mut need = Need::new();
    let end = (0..400u64).find(|&at| {
        let files = if at == 0 { 9000 } else { 6000 };
        // They took just as much as may go, and hold less for a moment every
        // half a second.
        let less = if at % 50 == 25 { 500 } else { 0 };
        let programs = 200_000 + at.min(1) * 3000 + at * 2 - less;
        let memory = Memory {
            all: ALL,
            files,
            programs,
        };
        need.look((5000 + at * 10) * MS, memory, [0; 2]).is_over
    });
    assert!(end.expect("it is over") < 200, "{end:?}");
}

#[test]
fn readers_get_the_files_back_once_nobody_takes_more() {
    let mut need = Need::new();
    let mut kept_for = 0;
    for at in 0..1000u64 {
        // One takes a third of the 9000 pages within a second. The number goes
        // up and down a little afterwards, as pages come from swap.
        let taken = (at * 32).min(3200) - if at > 100 { at % 20 * 10 } else { 0 };
        let memory = Memory {
            all: ALL,
            files: 9000 - taken,
            programs: 200_000 + taken,
        };
        let now = (5000 + at * 10) * MS;
        let look = need.look(now, memory, [0; 2]);
        assert!(!look.is_over, "{at}");
        kept_for += u64::from(look.kept > 0);
        // Another reads a mapped file, and only gets a page for one that goes.
        need.asked(now - 10 * MS, now, look.kept == 0);
    }
    assert!((1..=40).contains(&kept_for), "{kept_for}");
}

#[test]
fn programs_that_take_more_in_bursts_do_not_start_over() {
    let mut need = Need::new();
    let end = (0..1000u64).find(|at| {
        // Half of the 16,000 pages go within a second. More go every 600 ms.
        let taken = (at * 100).min(10_000) + at.saturating_sub(100) / 60 * 300;
        let memory = Memory {
            all: ALL,
            files: 16_000 - taken.min(15_000),
            programs: 200_000 + taken,
        };
        let now = (5000 + at * 10) * MS;
        let is_over = need.look(now, memory, [0; 2]).is_over;
        need.asked(now - 10 * MS, now, true);
        is_over
    });
    let end = end.expect("it is over");
    assert!((200..=400).contains(&end), "{end}");
}

/// One takes half of 16,000 pages of files within a second and 300 more every
/// two seconds, and `back` of 100 pages that go are read again. Returns when
/// it was over, in ms.
fn takes_a_little_every_two_seconds(back: u32) -> Option<u64> {
    let mut need = Need::new();
    (0..3000u64).map(|at| at * 10).find(|at| {
        let taken = (at * 10).min(10_000) + at.saturating_sub(1000) / 2000 * 300;
        let memory = Memory {
            all: ALL,
            files: 16_000 - taken,
            programs: 200_000 + taken,
        };
        let now = (5000 + at) * MS;
        let looks = *at as u32 / 10;
        let is_over = need.look(now, memory, [looks * 100, looks * back]).is_over;
        need.asked(now - 10 * MS, now, true);
        need.found_enough();
        is_over
    })
}

#[test]
fn pages_that_come_right_back_are_not_what_one_wanted() {
    let end = takes_a_little_every_two_seconds(25).expect("it is over");
    assert!((3000..6000).contains(&end), "{end}");
    assert_eq!(takes_a_little_every_two_seconds(5), None);
}

#[test]
fn many_pages_that_go_at_once_take_a_while_to_come_back() {
    let mut need = Need::new();
    let (mut now, mut counts) = (5000 * MS, [0; 2]);
    let end = (0..500u32).find(|&at| {
        now += 10 * MS;
        // Once a second one finds enough, and 5000 pages go within 50 ms, a
        // fifth of which is read again by the end of half a second.
        match at % 100 {
            50 => need.found_enough(),
            51..=55 => counts[0] += 1000,
            56..=95 => counts[1] += 25,
            _ => {}
        }
        need.asked(now - 10 * MS, now, at % 100 == 50);
        need.look(now, memory(10_000, 0), counts).is_over
    });
    assert!(end.expect("it is over") < 150, "{end:?}");
}

/// Looks every 10 ms for `ms` at memory that `files` tells by the time in ms,
/// where nobody gets any if `is_stuck`, and a server has pages on their way
/// from `begins` on. Returns when a process ends, in ms.
fn beside_server(ms: u64, is_stuck: bool, begins: u64, files: impl Fn(u64) -> u64) -> Option<u64> {
    let mut need = Need::new();
    for at in (0..ms).step_by(10) {
        let now = (5000 + at) * MS;
        let programs = now / (5 * MS);
        let counts = [at as u32 * 10, at as u32 * 4];
        let look = need.look(now, memory(files(at), programs), counts);
        let waits = at >= begins && need.waits_for_server(now, now);
        if look.is_over && !waits {
            return Some(at);
        }
        need.found_enough();
        need.asked(now, now + 10 * MS, !is_stuck);
    }
    None
}

#[test]
fn a_server_that_never_answers_has_its_time_while_files_go() {
    let files = |at: u64| 14_000u64.saturating_sub(at * 13 / 5).max(1000);
    let alone = beside_server(20_000, false, u64::MAX, files).expect("it is over");
    // Its time and that of the files run side by side.
    let beside = beside_server(20_000, false, 0, files).expect("it is over");
    assert!((alone..alone + 100).contains(&beside), "{alone} {beside}");
}

#[test]
fn a_server_that_begins_late_has_as_long() {
    let files = |at: u64| 14_000u64.saturating_sub(at * 13 / 5).max(1000);
    let alone = beside_server(20_000, false, u64::MAX, files).expect("it is over");
    let late = beside_server(20_000, false, alone - 10, files).expect("it is over");
    assert!((1450..1550).contains(&(late - alone)), "{alone} {late}");
}

#[test]
fn a_server_that_never_answers_ends_when_nobody_gets_anything() {
    let alone = beside_server(20_000, true, u64::MAX, |_| 10_000);
    assert_eq!(alone, Some(1250));
    let beside = beside_server(20_000, true, 0, |_| 10_000).expect("it is over");
    assert!((1450..1550).contains(&beside), "{beside}");
}

#[test]
fn a_server_has_its_time_again_after_an_end_or_a_pause() {
    let mut need = Need::new();
    let mut now = 5000 * MS;
    let last = |need: &mut Need, now: &mut u64| {
        let from = *now;
        while need.waits_for_server(*now, *now) {
            *now += 10 * MS;
            assert!(*now < from + 10_000 * MS);
        }
        (*now - from) / MS
    };
    assert_eq!(last(&mut need, &mut now), 1500);
    assert_eq!(last(&mut need, &mut now), 0);
    now += 1010 * MS;
    assert_eq!(last(&mut need, &mut now), 1500);
    need.end();
    assert_eq!(last(&mut need, &mut now), 1500);
}

/// A look at all of memory may take longer than the pause after which servers
/// have their time again.
#[test]
fn a_server_that_never_answers_ends_when_looks_take_long() {
    for look_takes in [10, 400, 1100, 5000] {
        let mut need = Need::new();
        let mut now = 5000 * MS;
        let mut rounds = 0;
        loop {
            let began = now;
            // Once when the round begins, and once when it found nothing.
            let _ = need.waits_for_server(began, now);
            now += look_takes * MS;
            if !need.waits_for_server(began, now) {
                break;
            }
            now += MS;
            rounds += 1;
            assert!(rounds < 200, "rounds of {look_takes} ms go on for ever");
        }
        let most = 1510u64.div_ceil(look_takes).max(3);
        assert!((2..=most).contains(&rounds), "{look_takes}: {rounds}");
        assert!(now >= 6500 * MS, "{look_takes}: over too early");
    }
}

#[test]
fn an_end_starts_it_over() {
    let mut need = Need::new();
    let (mut now, mut counts) = (5000 * MS, [0; 2]);
    let files = |at: u64| if at < 100 { 14_000 } else { 5000 };
    let after = go_on(&mut need, &mut now, &mut counts, 5000, 35, files);
    assert!(after.is_some());
    need.end();
    let after = go_on(&mut need, &mut now, &mut counts, 60_000, 35, |_| 5000);
    assert_eq!(after, None);
}

#[test]
fn without_a_look_for_unused_pages_it_is_over_as_well() {
    // Nobody finds enough, and nothing comes back, as nothing goes.
    let mut need = Need::new();
    let is_over = |need: &mut Need, at: u64| {
        let files = if at == 0 { 8000 } else { 5000 };
        need.look((5000 + at * 100) * MS, memory(files, at * 20), [0; 2])
    };
    let first = is_over(&mut need, 0);
    let nothing_yet = Look {
        kept: 0,
        is_over: false,
    };
    assert_eq!(first, nothing_yet);
    let end = (1..100).find(|&at| is_over(&mut need, at).is_over);
    assert_eq!(end, Some(16));
}

#[test]
fn a_page_comes_back_soon_or_late() {
    // Large enough that no two of the pages share a slot.
    let dropped = Dropped::<{ 1 << 16 }>::new();
    let page = |index: u64| [0x1000, index];
    for index in 0..100 {
        dropped.drop_page(page(index), 1);
    }
    let returned = |index: u64, files: u64| {
        let before = dropped.counts()[1];
        dropped.read_page(page(index), 1, || files);
        dropped.counts()[1] - before
    };
    assert_eq!(dropped.counts(), [100, 0]);
    assert_eq!(returned(99, 0), 1);
    assert_eq!(returned(99, 100), 0, "it came back before");
    assert_eq!(returned(49, 49), 0, "fifty went after it");
    assert_eq!(returned(48, 51), 1);
    assert_eq!(returned(1000, 1000), 0, "it never went");
}

#[test]
fn a_large_machine_keeps_a_sample() {
    assert_eq!(Dropped::<4096>::one_in(ALL), 2);
    assert_eq!(Dropped::<4096>::one_in(1 << 10), 1);
    let one_in = Dropped::<4096>::one_in(1 << 23);
    assert_eq!(one_in, 256);
    let dropped = Dropped::<4096>::new();
    for index in 0..1 << 20 {
        dropped.drop_page([0xffff_8000_1234_5678, index], one_in);
    }
    let [all, _] = dropped.counts();
    assert!((3700..4500).contains(&all), "{all}");
    for index in 0..1 << 20 {
        dropped.read_page([0xffff_8000_1234_5678, index], one_in, || 1 << 21);
    }
    let [_, back] = dropped.counts();
    assert!(back > all / 2, "{back} of {all}");
}
