use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    thread,
};

use abi::Errno;

use super::{
    amount, limit, line, Account, Batch, Bytes, Counted, Kind, Looks, Loose, Protection, Reclaimer,
    Settings, Stock, SwapEvent, BATCH, NO_LIMIT,
};

fn account(
    name: &'static str,
    parent: Option<&Arc<Account<&'static str>>>,
) -> Arc<Account<&'static str>> {
    Account::new(name, parent.cloned(), 4)
}

fn limited(max: u64, high: u64) -> Settings {
    Settings {
        max,
        high,
        ..Settings::DEFAULT
    }
}

/// What Linux 7.0 makes of the same text.
#[test]
fn limits_are_read_as_linux_reads_them() {
    for (text, pages) in [
        ("max", NO_LIMIT),
        ("", 0),
        ("0", 0),
        ("4095", 0),
        ("4096", 1),
        ("5000", 1),
        ("1K", 0),
        ("8k", 2),
        ("1M", 256),
        ("1m", 256),
        ("2G", 1 << 19),
        ("1T", 1 << 28),
        ("1E", 1 << 48),
        ("16E", 0),
        ("0x10000", 16),
        ("010000", 1),
        ("9223372036854771712", NO_LIMIT),
        ("18446744073709551615", NO_LIMIT),
        ("18446744073709551616", 0),
    ] {
        assert_eq!(limit(text), Ok(pages), "{text:?}");
    }
    for text in [
        "1.5M", "-1", "+8192", "8192x", "8 192", "8192 k", "MAX", "10KB", "0x", "089",
    ] {
        assert_eq!(limit(text), Err(Errno::EINVAL), "{text:?}");
    }
    assert_eq!(line(NO_LIMIT), "max\n");
    assert_eq!(line(2), "8192\n");
}

#[test]
fn an_amount_to_reclaim_is_not_a_limit() {
    assert_eq!(amount("1M"), Ok(256));
    assert_eq!(amount("1M swappiness=0"), Ok(256));
    assert_eq!(amount("1M swappiness=max"), Ok(256));
    for text in ["", "max", "1M 1M", "1M swappiness=201", "1M swappiness="] {
        assert_eq!(amount(text), Err(Errno::EINVAL), "{text:?}");
    }
}

#[test]
fn a_limit_above_stops_a_charge_below() {
    let top = account("top", None);
    let middle = account("middle", Some(&top));
    let low = account("low", Some(&middle));
    middle.configure(limited(10, NO_LIMIT));
    low.configure(limited(20, NO_LIMIT));
    assert!(low.try_charge(10).is_ok());
    let full = low.try_charge(1).expect_err("the middle is full");
    assert_eq!(full.owner, "middle");
    // Nothing of the failed charge stays, above or below the limit.
    assert_eq!([&top, &middle, &low].map(|a| a.pages()), [10; 3]);
    assert!(top.try_charge(5).is_ok());
    assert_eq!([&top, &middle, &low].map(|a| a.pages()), [15, 10, 10]);
    low.charge(1);
    assert_eq!([&top, &middle, &low].map(|a| a.pages()), [16, 11, 11]);
}

#[test]
fn the_nearest_limit_says_how_much_room_is_left() {
    let top = account("top", None);
    let middle = account("middle", Some(&top));
    let low = account("low", Some(&middle));
    top.configure(limited(100, NO_LIMIT));
    middle.configure(limited(10, NO_LIMIT));
    middle.charge(4);
    assert_eq!([&top, &middle, &low].map(|a| a.room()), [96, 6, 6]);
    low.configure(limited(3, NO_LIMIT));
    low.charge(1);
    assert_eq!([&top, &middle, &low].map(|a| a.room()), [95, 5, 2]);
    low.charge(4);
    assert_eq!([&top, &middle, &low].map(|a| a.room()), [91, 1, 0]);
}

#[test]
fn peaks_stay() {
    let group = account("group", None);
    group.charge(7);
    group.uncharge(5, |_| panic!("the group is there"));
    assert_eq!(
        (group.pages(), group.peak(), group.recent_peak()),
        (2, 7, 7)
    );
    assert_eq!(group.restart_peak(), (2, 7));
    group.charge(3);
    assert_eq!((group.peak(), group.recent_peak()), (7, 5));
}

#[test]
fn an_account_goes_on_from_what_it_counted() {
    let old = account("old", None);
    old.charge(9);
    old.uncharge(7, |_| {});
    old.restart_peak();
    old.charge(1);
    assert!(old.try_charge_swap().is_ok());
    old.uncharge_swap(|_| {});
    old.count_swap(SwapEvent::Max);
    (0..2).for_each(|_| old.count_swap(SwapEvent::Fail));
    (0..4).for_each(|cpu| old.faulted(cpu));
    (1..4).for_each(|cpu| old.read(cpu));
    for (cpu, by) in [Reclaimer::Background, Reclaimer::Direct, Reclaimer::Asked]
        .into_iter()
        .enumerate()
    {
        (0..=cpu).for_each(|_| old.reclaimed(cpu, by, Looks::SCANNED));
        old.reclaimed(cpu, by, Looks::TAKEN.and(Looks::AGED));
    }
    let counted = old.counted();
    let expected = (9, 3, 1, [1, 2], 4, 3);
    let Counted {
        peak,
        recent_peak,
        swap_peak,
        swap_events,
        reclaimed,
        faults,
        major_faults,
    } = counted;
    let found = (
        peak,
        recent_peak,
        swap_peak,
        swap_events,
        faults,
        major_faults,
    );
    assert_eq!(found, expected);
    assert_eq!((reclaimed.scanned, reclaimed.taken), ([1, 2, 3], [1; 3]));
    let new = Account::new("new", None, 1);
    new.go_on(counted);
    assert_eq!(new.counted(), counted);
    assert_eq!(new.pages(), 0);
    new.charge(4);
    new.faulted(0);
    let now = new.counted();
    assert_eq!((now.peak, now.recent_peak, now.faults), (9, 4, 5));
}

#[test]
fn an_account_goes_with_its_last_page() {
    let top = account("top", None);
    let low = account("low", Some(&top));
    low.charge(2);
    assert!(!low.retire());
    assert_eq!(top.pages(), 2, "a group that is gone still counts above");
    low.uncharge(1, |_| panic!("a page is left"));
    let mut gone = Vec::new();
    low.uncharge(1, |account| gone.push(account.owner));
    assert_eq!(gone, ["low"]);
    assert!(top.retire());

    // Both go at once when both are gone.
    let top = account("top", None);
    let low = account("low", Some(&top));
    low.charge(1);
    assert!(!low.retire() && !top.retire());
    low.uncharge(1, |account| gone.push(account.owner));
    assert_eq!(gone, ["low", "low", "top"]);
}

/// Whichever of the last page and the group is the last, exactly one says
/// that nothing is left.
#[test]
fn one_of_many_ends_an_account() {
    for _ in 0..200 {
        let group = account("group", None);
        group.charge(8);
        let ends = AtomicUsize::new(0);
        thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..2 {
                        group.uncharge(1, |_| {
                            ends.fetch_add(1, Ordering::Relaxed);
                        });
                    }
                });
            }
            scope.spawn(|| ends.fetch_add(group.retire().into(), Ordering::Relaxed));
        });
        assert_eq!(ends.load(Ordering::Relaxed), 1);
    }
}

#[test]
fn tallies_add_up_over_groups_and_cpus() {
    let top = account("top", None);
    let low = account("low", Some(&top));
    low.add(0, Kind::Private, 1);
    low.add(1, Kind::File, 1);
    low.add(1, Kind::Shared, 1);
    low.add(2, Kind::Stack, 5);
    low.add(2, Kind::Table, 3);
    low.add(2, Kind::Buffer, 4);
    low.add(3, Kind::Object, 2);
    top.add(2, Kind::File, 1);
    low.faulted(3);
    low.read(3);
    let looks = |scanned, taken, aged| Looks {
        scanned,
        taken,
        aged,
    };
    low.reclaimed(0, Reclaimer::Direct, looks(12, 9, 5));
    low.reclaimed(1, Reclaimer::Background, looks(4, 3, 1));
    top.reclaimed(1, Reclaimer::Asked, looks(2, 1, 0));
    // Freed on another CPU than it was first used on.
    low.remove(3, Kind::Private, 1);
    low.remove(3, Kind::Buffer, 2);
    let (low, top) = (low.tally(), top.tally());
    assert_eq!((low.private, low.files, low.shared), (0, 1, 1));
    assert_eq!((top.private, top.files, top.shared), (0, 2, 1));
    for tally in [&low, &top] {
        assert_eq!((tally.stacks, tally.tables), (5, 3));
        assert_eq!((tally.buffers, tally.objects), (2, 2));
    }
    assert_eq!((top.faults, top.major_faults), (1, 1));
    assert_eq!(low.reclaimed.scanned, [4, 12, 0]);
    assert_eq!(top.reclaimed.scanned, [4, 12, 2]);
    assert_eq!(top.reclaimed.taken, [3, 9, 1]);
    let text = top.text();
    for line in [
        "anon 0",
        "file 12288",
        "kernel 49152",
        "kernel_stack 20480",
        "pagetables 12288",
        "vmalloc 8192",
        "slab 8192",
        "shmem 4096",
        "inactive_file 8192",
        "pgsteal_kswapd 3",
        "pgsteal_direct 9",
        "pgsteal_proactive 1",
        "pgscan_kswapd 4",
        "pgscan_direct 12",
        "pgscan_proactive 2",
        "pgrefill 6",
        "pgscan 18",
        "pgsteal 13",
        "pgfault 1",
    ] {
        assert!(text.lines().any(|found| found == line), "{line} in {text}");
    }
}

/// What reclaim looks at is counted for whoever pays for the page, though it
/// is added for many pages at once and the payer may be gone by then.
#[test]
fn a_batch_counts_for_each_payer() {
    let top = account("top", None);
    let groups = [account("one", Some(&top)), account("other", Some(&top))];
    let (batch, adds) = (Batch::new(), AtomicUsize::new(0));
    let add = |payer: &Arc<Account<&str>>, looks| {
        adds.fetch_add(1, Ordering::Relaxed);
        payer.reclaimed(0, Reclaimer::Direct, looks);
    };
    let count = |group: usize, look| {
        batch.count(group as u32, look, || groups[group].clone(), add);
    };
    for _ in 0..3 {
        count(0, Looks::AGED);
        count(0, Looks::SCANNED);
        count(0, Looks::TAKEN);
    }
    assert_eq!(adds.load(Ordering::Relaxed), 0);
    count(1, Looks::SCANNED);
    let one = groups[0].tally().reclaimed;
    assert_eq!((one.scanned[1], one.taken[1], one.aged), (3, 3, 3));
    assert_eq!(groups[1].tally().reclaimed.scanned, [0; 3]);
    batch.flush(add);
    batch.flush(add);
    assert_eq!(adds.load(Ordering::Relaxed), 2);
    assert_eq!(groups[1].tally().reclaimed.scanned, [0, 1, 0]);
    assert_eq!(top.tally().reclaimed.scanned, [0, 4, 0]);

    // A long shortage of one group shows before it is over.
    for _ in 0..Batch::<()>::MOST + 7 {
        count(1, Looks::SCANNED);
    }
    assert_eq!(
        groups[1].tally().reclaimed.scanned[1],
        1 + Batch::<()>::MOST
    );
    let group = Arc::downgrade(&groups[1]);
    drop(groups);
    batch.flush(add);
    assert!(group.upgrade().is_some());
    drop(batch);
    assert!(group.upgrade().is_none());
    assert_eq!(top.tally().reclaimed.scanned[1], 4 + Batch::<()>::MOST + 7);
}

#[test]
fn a_stock_holds_pages_of_one_account() {
    let stock = Stock::new();
    assert!(!stock.take(1));
    assert_eq!(stock.put(1, BATCH), None);
    assert!(!stock.take(2), "the pages of another");
    assert!(stock.take(1));
    assert_eq!(stock.get(), (1, BATCH - 1));
    assert!(!stock.take_all(1, BATCH), "one more than there are");
    assert!(stock.take_all(1, BATCH - 1), "all there are");
    assert!(!stock.take(1));
    assert_eq!(stock.put(1, BATCH - 1), None);
    assert_eq!(stock.put(2, 3), Some((1, BATCH - 1)), "all that 1 had");
    assert_eq!(stock.put(2, 2 * BATCH - 3), None);
    assert_eq!(stock.put(2, 1), Some((2, BATCH + 1)), "more than fits");
    assert_eq!(stock.get(), (2, BATCH));
    assert_eq!(stock.empty(|account| account == 1), None);
    assert_eq!(stock.empty(|account| account == 2), Some((2, BATCH)));
    assert_eq!(stock.empty(|_| true), None);
    assert!(!stock.take(0), "no account");
}

#[test]
fn freed_pages_fill_the_stock_of_their_account_only() {
    let stock = Stock::new();
    for _ in 0..2 * BATCH {
        assert_eq!(stock.put_back(1, 1), None);
    }
    assert_eq!(stock.put_back(1, 1), Some((1, BATCH + 1)));
    assert_eq!(stock.get(), (1, BATCH));
    assert_eq!(stock.put_back(2, 3), Some((2, 3)));
    assert_eq!(stock.get(), (1, BATCH));
    assert_eq!(stock.put_back(1, BATCH), None);
    assert_eq!(stock.put_back(1, 100), Some((1, BATCH + 100)));
    assert_eq!(stock.get(), (1, BATCH));
}

/// A page is in the stock, with a thread or given back, whoever empties the
/// stock meanwhile.
#[test]
fn stocked_pages_are_not_lost() {
    let group = Mutex::new(0u64);
    let stock = Stock::new();
    let give = |spilled: Option<(u32, u32)>| {
        if let Some((1, pages)) = spilled {
            *group.lock().unwrap() -= u64::from(pages);
        }
    };
    thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                for _ in 0..20_000 {
                    if !stock.take(1) {
                        *group.lock().unwrap() += u64::from(BATCH);
                        give(stock.put(1, BATCH - 1));
                    }
                    give(stock.put_back(1, 1));
                }
            });
        }
        scope.spawn(|| {
            for _ in 0..20_000 {
                give(stock.empty(|_| true));
            }
        });
    });
    give(stock.empty(|_| true));
    assert_eq!(*group.lock().unwrap(), 0);
}

#[test]
fn swap_is_charged_apart_from_memory_and_keeps_the_account() {
    let top = account("top", None);
    let low = account("low", Some(&top));
    top.configure(Settings {
        swap_max: 2,
        ..limited(NO_LIMIT, NO_LIMIT)
    });
    low.charge(3);
    assert!(low.try_charge_swap().is_ok());
    assert!(low.try_charge_swap().is_ok());
    let refused = low.try_charge_swap().err().map(|account| account.owner);
    assert_eq!(refused, Some("top"));
    assert_eq!(top.swap_events(SwapEvent::Max), 1);
    assert_eq!((low.pages(), low.swap(), top.swap()), (3, 2, 2));
    assert_eq!(top.swap_peak(), 2);
    let gone = Mutex::new(Vec::new());
    low.uncharge(3, |account| gone.lock().unwrap().push(account.owner));
    assert!(!low.retire());
    low.uncharge_swap(|account| gone.lock().unwrap().push(account.owner));
    low.uncharge_swap(|account| gone.lock().unwrap().push(account.owner));
    assert_eq!(*gone.lock().unwrap(), ["low"]);
    assert_eq!((low.pages(), low.swap()), (0, 0));
}

#[test]
fn a_line_of_accounts_goes_one_after_the_other() {
    let mut deepest = account("top", None);
    for _ in 0..100_000 {
        deepest = account("below", Some(&deepest));
    }
    drop(deepest);
}

#[test]
fn bytes_ahead_are_of_one_account() {
    let ahead = Bytes::new();
    assert!(!ahead.take(1, 16));
    assert_eq!(ahead.take_of_page(1, 96), None);
    assert!(ahead.take(1, 4000), "all there are");
    assert!(!ahead.take(1, 16));
    assert_eq!(ahead.put(1, 4000), Some(0));
    assert_eq!(ahead.put(2, 16), None, "the bytes of another");
    assert_eq!(ahead.take_of_page(1, 96), None);
    assert!(ahead.take(1, 8000), "what was left of two pages");
    assert_eq!(ahead.put(1, 8000), Some(0));
    assert_eq!(ahead.take_of_page(2, 1024), Some((1, 8000)));
    assert_eq!(ahead.account(), 2);
    assert_eq!(ahead.empty(), Some((2, 3072)));
    assert_eq!(ahead.empty(), None);
    assert_eq!((ahead.account(), ahead.put(2, 16)), (0, None));
}

#[test]
fn a_cpu_gives_back_what_it_has_too_much() {
    let ahead = Bytes::new();
    ahead.take_of_page(1, 2048);
    let pages: Vec<u32> = (0..16).filter_map(|_| ahead.put(1, 1024)).collect();
    assert_eq!(pages.iter().sum::<u32>(), 2);
    assert_eq!(ahead.empty(), Some((1, 2048 + 16 * 1024 - 2 * 4096)));
}

/// CPUs that make objects of two accounts and free those of each other. Each
/// page that was charged comes back once nothing has any of it.
#[test]
fn all_pages_come_back_from_bytes() {
    const SIZES: [u32; 4] = [16, 112, 1280, 3072];
    let charged = [const { AtomicUsize::new(0) }; 3];
    let loose = [const { Loose::new() }; 3];
    let objects = Mutex::new(Vec::new());
    let give = |account: u32, pages: u32| {
        charged[account as usize].fetch_sub(pages as usize, Ordering::Relaxed);
    };
    let loosen = |(account, bytes): (u32, u32)| {
        give(account, loose[account as usize].add(bytes));
    };
    thread::scope(|scope| {
        for cpu in 0..4usize {
            let (charged, objects) = (&charged, &objects);
            scope.spawn(move || {
                let ahead = Bytes::new();
                for turn in 0..20_000 {
                    let account = 1 + (turn / 64 + cpu as u32) % 2;
                    let size = SIZES[(turn as usize * 7 + cpu) % SIZES.len()];
                    if !ahead.take(account, size) {
                        charged[account as usize].fetch_add(1, Ordering::Relaxed);
                        ahead.take_of_page(account, size).map(loosen);
                    }
                    let freed = {
                        let mut objects = objects.lock().unwrap();
                        objects.push((account, size));
                        let at = turn as usize * 31 % objects.len();
                        (objects.len() > 500).then(|| objects.swap_remove(at))
                    };
                    if let Some((account, size)) = freed {
                        match ahead.put(account, size) {
                            Some(pages) => give(account, pages),
                            None => loosen((account, size)),
                        }
                    }
                }
                ahead.empty().map(loosen);
            });
        }
    });
    let held = |account: u32| {
        let objects = objects.lock().unwrap();
        let sizes = objects.iter().filter(|object| object.0 == account);
        sizes.map(|object| object.1 as usize).sum::<usize>()
    };
    for account in [1, 2] {
        let pages = charged[account as usize].load(Ordering::Relaxed);
        assert_eq!(pages, held(account).div_ceil(4096), "and no more");
    }
    objects.lock().unwrap().drain(..).for_each(loosen);
    assert_eq!(charged.map(AtomicUsize::into_inner), [0; 3]);
}

/// Accounts that use `pages`, each with `min` and `low`, below the one with
/// the index: `(parent, pages, min, low)`. An account's number is its index.
type Spec = (Option<usize>, u64, u64, u64);

fn protected_tree(specs: &[Spec]) -> Vec<Arc<Account<u64>>> {
    let mut all: Vec<Arc<Account<u64>>> = Vec::new();
    for (index, &(parent, _, min, low)) in specs.iter().enumerate() {
        let parent = parent.map(|parent| all[parent].clone());
        let account = Account::new(index as u64, parent, 1);
        account.configure(Settings {
            min,
            low,
            ..Settings::DEFAULT
        });
        all.push(account);
    }
    for (account, &(_, pages, ..)) in all.iter().zip(specs) {
        account.charge(pages);
    }
    all
}

/// How many pages of each group go before `protection` keeps the rest.
fn taken<const N: usize>(
    protection: &Protection<'_, u64>,
    all: &[Arc<Account<u64>>],
    numbers: [usize; N],
) -> [u64; N] {
    numbers.map(|index| {
        let account = &all[index];
        let mut taken = 0;
        while taken < account.pages() && protection.may_take(account.owner, account) {
            protection.take(account.owner, account);
            taken += 1;
        }
        account.uncharge(taken, |_| {});
        taken
    })
}

#[test]
fn a_claim_holds_against_others_and_not_against_the_own_limit() {
    let all = protected_tree(&[(None, 0, 50, 50), (Some(0), 100, 0, 0)]);
    let own = Protection::new(Some(&*all[0]), true);
    assert_eq!(taken(&own, &all, [1]), [100]);
    all[1].charge(100);
    let machine = Protection::new(None, true);
    assert_eq!(taken(&machine, &all, [1]), [50]);
}

#[test]
fn low_gives_way_when_nothing_else_is_left_and_min_never() {
    let all = protected_tree(&[
        (None, 100, 20, 50),
        (None, 100, 30, 0),
        (None, 100, 0, 100),
        (None, 100, 0, 0),
    ]);
    let it = Protection::new(None, true);
    assert_eq!(taken(&it, &all, [0, 1, 2, 3]), [50, 70, 0, 100]);
    assert!(it.may_deepen() && it.deepen());
    assert!(!it.may_deepen(), "what low kept may go already");
    assert_eq!(taken(&it, &all, [0, 1, 2]), [30, 0, 100]);
    assert!(!it.deepen(), "there is nothing below min");
    assert_eq!(it.breached().collect::<Vec<_>>(), [0, 2]);
}

#[test]
fn there_is_no_second_pass_when_low_kept_nothing() {
    let all = protected_tree(&[(None, 100, 40, 40)]);
    let it = Protection::new(None, true);
    assert_eq!(taken(&it, &all, [0]), [60]);
    assert!(!it.deepen());
}

#[test]
fn a_claim_past_what_is_above_is_shared_by_use() {
    let all = protected_tree(&[
        (None, 0, 0, 50),
        (Some(0), 50, 0, 75),
        (Some(0), 50, 0, 25),
        (Some(0), 50, 0, 0),
        (Some(0), 0, 0, 500),
    ]);
    // 50 and 25 are in use of what is claimed, of 50 there are.
    let spare = |index: usize| all[index].spare(None, true).above_low;
    assert_eq!([1, 2, 3].map(spare), [17, 34, u64::MAX]);
}

#[test]
fn what_nobody_claims_protects_the_rest_by_use() {
    let all = protected_tree(&[
        (None, 0, 100, 0),
        (Some(0), 100, 40, 0),
        (Some(0), 0, 0, 0),
        (Some(2), 60, 0, 0),
    ]);
    // 60 pages are left for 60 beyond the claim in one and 60 in the other.
    let spare = |index: usize| all[index].spare(None, true).above_min;
    assert_eq!([1, 2, 3].map(spare), [30, 30, 30]);
    // Without `memory_recursiveprot` they protect nobody.
    let spare = |index: usize| all[index].spare(None, false).above_min;
    assert_eq!([1, 2, 3].map(spare), [60, u64::MAX, u64::MAX]);
}

#[test]
fn a_group_without_protection_above_has_none() {
    let all = protected_tree(&[(None, 0, 0, 0), (Some(0), 100, 80, 80)]);
    assert_eq!(all[1].spare(None, true).above_min, u64::MAX);
    // But against its parent's own limit its claim holds.
    assert_eq!(all[1].spare(Some(&*all[0]), true).above_min, 20);
}

/// The claims in use follow charges, their end, new settings and the end of
/// a group, from any thread.
#[test]
fn claims_in_use_are_counted() {
    let all = protected_tree(&[
        (None, 0, 1000, 0),
        (Some(0), 0, 100, 0),
        (Some(0), 200, 0, 0),
    ]);
    thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                for _ in 0..1000 {
                    all[1].charge(3);
                    all[1].uncharge(3, |_| {});
                }
            });
        }
    });
    // Whatever the threads left is put right by the next charge.
    all[1].charge(100);
    // 900 of the protection are free for the 200 pages beside the claim.
    let spare = |index: usize| all[index].spare(None, false).above_min;
    assert_eq!(spare(1), 0);
    let claim = |max| Settings {
        min: max,
        ..Settings::DEFAULT
    };
    all[0].configure(claim(50));
    all[2].configure(claim(200));
    // 300 claimed and used of 50.
    assert_eq!([1, 2].map(spare), [100 - 16, 200 - 33]);
    all[2].retire();
    assert_eq!([1, 2].map(spare), [50, u64::MAX]);
}

/// A CPU that read the claim before the group ended may note its use after
/// that. Whoever sees the account go takes it back, or the group beside it
/// gets less for good.
#[test]
fn an_account_that_goes_leaves_no_claim_in_use() {
    let all = protected_tree(&[(None, 0, 10, 0), (Some(0), 10, 10, 0), (Some(0), 2, 10, 0)]);
    let spare = || all[1].spare(None, true).above_min;
    assert_eq!(spare(), 2);
    assert!(!all[2].retire());
    assert_eq!(spare(), 0);
    all[2].min.note(2, Some(&all[0].min));
    assert_eq!(spare(), 2);
    assert!(all[2].give_back(2), "it had the last pages");
    assert_eq!(spare(), 0);
}

/// Groups far down are protected as the one above that is still counted.
#[test]
fn deep_groups_are_protected_together() {
    let mut specs: Vec<Spec> = vec![(None, 0, 10, 0)];
    specs.extend((0..200).map(|above| (Some(above), 0, 0, 0)));
    specs[200].1 = 100;
    let all = protected_tree(&specs);
    assert_eq!(all[200].spare(None, true).above_min, 90);
    assert_eq!(all[200].spare(None, false).above_min, u64::MAX);
}
