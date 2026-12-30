//! How reclaim finds the files that have pages.

use alloc::{collections::BTreeMap, sync::Arc};
use core::{
    hint::spin_loop,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::Duration,
};

use vfs::Page;

use super::{check, sched::Join, Test, TestResult};
use crate::{
    block::{
        filled::{number_at, place_of, Filled},
        pages::{self, Pages},
    },
    cgroup::memory::Choice,
    fs::clock::{Clock, HasPages, Table},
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
];

/// A file of no filesystem.
struct File {
    pages: Pages,
}

impl File {
    fn new(filled: &Arc<Filled>, number: u32) -> Arc<File> {
        Arc::new(File {
            pages: Pages::of_file(filled, number.into()),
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
