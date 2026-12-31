//! How reclaim finds the files that have pages, and which inodes it lets go.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::{
    cell::RefCell,
    hint::spin_loop,
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};

use vfs::Page;

use super::{check, sched::Join, Test, TestResult};
use crate::{
    block::{
        filled::{number_at, place_of, Filled},
        pages::{self, Pages},
    },
    cgroup::memory::{Choice, Reclaimer},
    fs::{
        caches,
        clock::{forget_any, Clock, Forgettable, HasPages, Pieces, Table},
        served,
    },
    log,
    percpu::{self, CpuSet},
    sched,
    sync::SpinLock,
    time,
};

pub(super) const TESTS: &[Test] = &[
    ("places_of_files", places_of_files),
    ("first_page_as_a_look_goes_on", first_page_as_a_look_goes_on),
    ("back_in_the_list", back_in_the_list),
    ("pages_of_a_few_files", pages_of_a_few_files),
    ("files_from_the_hand_on", files_from_the_hand_on),
    ("inodes_in_turn", inodes_in_turn),
    ("inodes_at_a_pressure", inodes_at_a_pressure),
    ("pieces_of_a_page", pieces_of_a_page),
    ("nothing_goes_but_stuck_pages", nothing_goes_but_stuck_pages),
];

/// An inode of no filesystem.
struct File {
    pages: Pages,
    was_used: AtomicBool,
}

impl File {
    fn new(filled: &Arc<Filled>, number: u32) -> Arc<File> {
        Arc::new(File {
            pages: Pages::of_file(filled, number.into()),
            was_used: AtomicBool::new(false),
        })
    }
}

impl HasPages for File {
    fn pages(&self) -> &Pages {
        &self.pages
    }

    fn is_unsaved(&self, _: u64) -> bool {
        false
    }

    fn may_be_unsaved(&self, _: u64) -> bool {
        false
    }
}

impl Forgettable for File {
    fn is_unused(self: &Arc<File>) -> bool {
        Arc::strong_count(self) == 1
    }

    fn was_used(&self) -> &AtomicBool {
        &self.was_used
    }
}

fn new_page() -> Result<Arc<Page>, &'static str> {
    Page::new()
        .map(Arc::new)
        .map_err(|_| "no memory for a page")
}

/// Every number has a place of its own, and neighbours are beside each other.
fn places_of_files() -> TestResult {
    let filled = Filled::default();
    let numbers = [
        0,
        1,
        1023,
        1024,
        65_535,
        65_536,
        1 << 32,
        1 << 63,
        u64::MAX - 1,
    ];
    for &number in &numbers {
        check(
            number_at(place_of(number)) == number,
            "a place is that of another number",
        )?;
        filled.add(number);
    }
    check(place_of(1) == place_of(0) + 1, "neighbours are apart")?;
    let mut from = 0;
    let mut found = 0;
    while let Some(place) = filled.next(from, true) {
        check(numbers.contains(&number_at(place)), "a file was made up")?;
        found += 1;
        from = place + 1;
    }
    check(found == numbers.len(), "a file was not found")
}

/// A look finds a file without pages and is about to take it out of the list
/// when the first page comes. The list has it after that.
fn first_page_as_a_look_goes_on() -> TestResult {
    /// The thread that looks, and how far it is.
    static LOOKS: AtomicUsize = AtomicUsize::new(0);
    static IS_BETWEEN: AtomicBool = AtomicBool::new(false);
    static HAS_COME: AtomicBool = AtomicBool::new(false);
    /// Lets the page come now, if it can.
    fn between() {
        if LOOKS.load(Ordering::Relaxed) != Arc::as_ptr(&sched::current()).addr() {
            return;
        }
        IS_BETWEEN.store(true, Ordering::Release);
        let end = time::now() + Duration::from_millis(2);
        while !HAS_COME.load(Ordering::Acquire) && time::now() < end {
            spin_loop();
        }
    }
    let here = percpu::this().id;
    let Some(other) = percpu::online().iter().find(|&cpu| cpu != here) else {
        return Ok(());
    };
    for flag in [&IS_BETWEEN, &HAS_COME] {
        flag.store(false, Ordering::Relaxed);
    }
    let filled = Arc::<Filled>::default();
    let file = File::new(&filled, 5);
    check(file.pages.insert(0, new_page()?), "a slot was taken")?;
    file.pages.forget(0..1);
    let (pages_of, page, join) = (file.clone(), new_page()?, Join::new());
    join.spawn_on(CpuSet(1 << other), move || {
        while !IS_BETWEEN.load(Ordering::Acquire) {
            spin_loop();
        }
        let is_in = pages_of.pages.insert(0, page);
        HAS_COME.store(true, Ordering::Release);
        check(is_in, "a slot was taken")
    })?;
    LOOKS.store(Arc::as_ptr(&sched::current()).addr(), Ordering::Relaxed);
    pages::set_as_one_leaves(Some(between));
    file.pages.leave_if_empty();
    pages::set_as_one_leaves(None);
    let was_between = IS_BETWEEN.swap(true, Ordering::Release);
    join.wait(1)?;
    check(was_between, "the look did not come to the file")?;
    check(
        filled.next(0, true) == Some(place_of(5)),
        "a file with a page is not in the list",
    )
}

/// A file that was out of the table of its filesystem while a look came by is
/// found once it is back.
fn back_in_the_list() -> TestResult {
    let filled = Arc::<Filled>::default();
    let files = SpinLock::new(BTreeMap::new());
    let table = Table {
        files: &files,
        filled: &filled,
    };
    let clock = Clock::new();
    let file = File::new(&filled, 7);
    file.pages.insert(0, new_page()?);
    let look = || clock.sweep(&table, &Choice::all(), 10, &mut 10).0;
    check(look() == 0, "a page of a file that is not there went")?;
    file.pages.note_again();
    files.lock().insert(7_u32, file);
    // The first look finds that it was used.
    check(
        look() + look() == 1,
        "the page of a file that is back did not go",
    )
}

/// A look at the pages takes none for the files that have none, and a file
/// that lost its pages is not looked at any more.
fn pages_of_a_few_files() -> TestResult {
    const FILES: u32 = 10_000;
    const WITH_PAGES: [u32; 3] = [17, 1100, 9_999];
    let filled = Arc::<Filled>::default();
    let files = SpinLock::new(BTreeMap::new());
    for number in 0..FILES {
        files.lock().insert(number, File::new(&filled, number));
    }
    for number in WITH_PAGES {
        for index in 0..4 {
            files.lock()[&number].pages.insert(index, new_page()?);
        }
    }
    let table = Table {
        files: &files,
        filled: &filled,
    };
    let clock = Clock::new();
    let look = |most: usize| {
        let mut visits = most;
        let (gone, is_over) = clock.sweep(&table, &Choice::all(), 100, &mut visits);
        (gone, is_over, most - visits)
    };
    check(look(100) == (0, true, 12), "a page went that was just used")?;
    check(look(5) == (5, false, 5), "not five pages went")?;
    check(look(100) == (7, true, 7), "the others did not go")?;
    check(
        filled.next(0, true).is_none(),
        "a file without pages is in the list",
    )?;
    check(
        look(100) == (0, true, 0),
        "a look found something in nothing",
    )?;
    let first = files.lock()[&WITH_PAGES[1]].clone();
    first.pages.insert(0, new_page()?);
    drop(first);
    check(
        table.reclaim(&Choice::all(), 1, true) == 1,
        "the page of the only file with one did not go",
    )
}

/// A turn over the files with pages begins with the one that gave the last
/// ones, comes to each once, and ends where it began.
fn files_from_the_hand_on() -> TestResult {
    let filled = Arc::<Filled>::default();
    let files = SpinLock::new(BTreeMap::new());
    // Each is known by how many pages it has.
    for (number, pages) in [(10, 1), (50, 2), (90, 3)] {
        let file = File::new(&filled, number);
        for index in 0..pages {
            file.pages.insert(index, new_page()?);
        }
        files.lock().insert(number, file);
    }
    let table = Table {
        files: &files,
        filled: &filled,
    };
    let hand = AtomicU64::new(0);
    // Which ones it comes to for `want`, when only the one with `gives` pages
    // gives one.
    let turn = |want: usize, gives: usize| {
        let seen = RefCell::new(Vec::new());
        let looks = |file: &File| {
            seen.borrow_mut().push(file.pages.len());
            1
        };
        table.take_from_all(&hand, want, true, looks, |file, _, visits| {
            *visits = 0;
            usize::from(file.pages.len() == gives)
        });
        seen.into_inner()
    };
    check(turn(1, 2) == [1, 2], "a turn did not begin with the first")?;
    check(turn(1, 3) == [2, 3], "a turn did not go on from the hand")?;
    check(
        turn(2, 1) == [3, 1, 2],
        "a turn did not go around, or not only once",
    )?;
    check(turn(1, 0) == [1, 2, 3], "a turn did not come to all")
}

/// Inodes go in the order of their numbers, but for those that somebody holds
/// or that have pages. One that was used stays for one turn.
fn inodes_in_turn() -> TestResult {
    const FILES: u32 = 100;
    const HELD: u32 = 3;
    const USED: u32 = 5;
    const FULL: u32 = 8;
    let filled = Arc::<Filled>::default();
    let files = SpinLock::new(BTreeMap::new());
    for number in 0..FILES {
        files.lock().insert(number, File::new(&filled, number));
    }
    let held = files.lock()[&HELD].clone();
    files.lock()[&USED].was_used.store(true, Ordering::Relaxed);
    files.lock()[&FULL].pages.insert(0, new_page()?);
    let clock = Clock::new();
    let is_there = |number: u32| files.lock().contains_key(&number);
    check(
        clock.forget(&files, &Choice::all(), 10) == 7,
        "not seven of ten went",
    )?;
    check(
        [HELD, USED, FULL, 10].into_iter().all(is_there) && !is_there(9),
        "the wrong ones went",
    )?;
    check(
        clock.forget(&files, &Choice::all(), 90) == 90,
        "the others did not go",
    )?;
    drop(held);
    // Who held it used it.
    check(
        clock.forget(&files, &Choice::all(), 3) == 1 && is_there(HELD) && !is_there(USED),
        "one that was used did not go in the next turn, or one that was held did",
    )?;
    check(
        forget_any(&files, 10) == 1 && is_there(FULL) && !is_there(HELD),
        "one that nobody holds is left",
    )
}

/// `vm.vfs_cache_pressure` has looks come by inodes more or less often, and
/// changes nothing for pages.
fn inodes_at_a_pressure() -> TestResult {
    /// Of 1000 things, 400 inodes and 500 pages of files.
    const ALL: u64 = 1000;
    let looked_at = |pressure| {
        let looks = (0..10).map(|look| caches::Share::new([look * 7, 7, ALL], pressure));
        looks.fold((0, 0), |(inodes, pages), share| {
            (inodes + share.of_known(400), pages + share.of(500))
        })
    };
    let expected = [(0, 0), (50, 14), (100, 28), (1000, 280)];
    for (pressure, inodes) in expected {
        check(
            looked_at(pressure) == (inodes, 35),
            "a look did not go over its part",
        )?;
    }
    let share = caches::Share::new([0, 7, ALL], i32::MAX as u32);
    check(share.of_known(400) == 400, "a look goes over some twice")
}

/// Looks that free less than a page each add up to all that went.
fn pieces_of_a_page() -> TestResult {
    let gone = Pieces::new();
    let pages = [3, 0, 1, 3, 3, 9, 1].map(|count| gone.pages(count, 4));
    check(
        pages == [0, 0, 1, 0, 1, 2, 1],
        "the pages are not those that the pieces filled",
    )
}

/// With nothing left but pages that a server never takes, a look for memory
/// says so, as a process ends only then. It comes to each page twice at most,
/// and once if the last look found nothing either. What can go after that goes.
fn nothing_goes_but_stuck_pages() -> TestResult {
    const PAGES: u64 = 4096;
    let file = served::Data::new();
    for index in 0..=PAGES {
        file.pages.insert(index, new_page()?);
    }
    file.have_stuck(0..PAGES);
    let choice = Choice::new(None, Reclaimer::Direct);
    let look = || {
        let before = pages::LOOKS.load(Ordering::Relaxed);
        let dropped = caches::drop_all_unused(&choice, 1024);
        (dropped, pages::LOOKS.load(Ordering::Relaxed) - before)
    };
    // What other tests left goes first.
    let ends = (0..1000).any(|_| look().0 == 0);
    let again = look();
    file.pages.insert(PAGES, new_page()?);
    let more = look().0;
    let first = look();
    let left = file.pages.len();
    file.forget();
    check(ends, "looks find something for ever")?;
    check(more > 0, "a page that can go stays")?;
    check(
        again.0 == 0 && first.0 == 0,
        "a look says that something went",
    )?;
    check(left == PAGES as usize, "a page went that has to stay")?;
    log!(Info, "{} and {} looks at {PAGES} pages", first.1, again.1);
    check(
        first.1 <= 2 * PAGES + PAGES / 4,
        "a look came to each page more often than twice",
    )?;
    check(
        again.1 <= PAGES + PAGES / 4,
        "one after a look that found nothing came to each page twice",
    )
}
