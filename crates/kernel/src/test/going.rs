//! Pages of files that reclaim unmaps and drops, beside programs that use
//! them. However a round ends, each page has gone or stays, and none is left
//! in between.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use cred::UserNs;
use vfs::{FileSystem, OpenFile, Page, Vfs};

use super::{
    cairn, check, file_map::create_in, rounds_of_race, sched::Join, storage, Test, TestResult,
};
use crate::{
    block::{
        cache::page_address,
        pages::{Going, Lookup, Pages},
    },
    cgroup::memory::Choice,
    dev,
    fs::caches,
    mm::{
        frame,
        user::{
            AddressSpace, Advice, Backing, FileObject, Placement, Protection, Sharing, Traits,
            VmaName,
        },
        PhysAddr, VirtAddr, PAGE_SIZE,
    },
    percpu::{self, CpuSet},
    process::{self, Mm},
    sched,
};

pub(super) const TESTS: &[Test] = &[
    ("each_way_out", each_way_out),
    ("mapped_by_nobody", mapped_by_nobody),
    ("waited_for", waited_for),
    ("beside_faults", beside_faults),
    ("beside_stores", beside_stores),
    ("beside_mlock", beside_mlock),
    ("beside_a_cut", beside_a_cut),
    ("beside_dontneed", beside_dontneed),
];

const PAGE: u64 = PAGE_SIZE as u64;
const RW: Protection = Protection::READ.union(Protection::WRITE);

/// The page that each test of a single file's pages looks at, and how many
/// there are.
const AT: u64 = 3;
const FEW: u64 = 8;

/// A second owner of a page's frame, as a mapping is.
struct Mapping(PhysAddr);

impl Mapping {
    fn of(page: &Page) -> Mapping {
        let frame = PhysAddr::new(page_address(page, 0));
        frame::page_info(frame).get();
        Mapping(frame)
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        frame::put_frames(self.0);
    }
}

fn new_page() -> Result<Arc<Page>, &'static str> {
    Page::new()
        .map(Arc::new)
        .map_err(|_| "no memory for a page")
}

fn nothing(_: u64) -> bool {
    false
}

fn is_mappable(pages: &Pages, index: u64) -> bool {
    pages.with_mappable(index, |page| page.is_some())
}

/// Runs `round` on [`FEW`] pages that are about to go, which were mapped until
/// then, and says whether the one at [`AT`] is still there. No mark is left.
fn after(round: impl FnOnce(&Pages, Going) -> TestResult) -> Result<bool, &'static str> {
    let pages = Pages::new();
    let mut mappings = Vec::new();
    for index in 0..FEW {
        let page = new_page()?;
        mappings.push(Mapping::of(&page));
        check(pages.insert(index, page), "a slot was taken")?;
    }
    let mut found = Vec::with_capacity(FEW as usize);
    let mut visits = usize::MAX;
    pages.next_mapped(&Choice::all(), 1, &mut found, &mut visits, true, &nothing);
    let going = pages.begin_to_drop(found, &nothing);
    check(going.pages().len() as u64 == FEW, "a page was not marked")?;
    mappings.clear();
    round(&pages, going)?;
    let mut stay = 0;
    for index in 0..FEW {
        // Returns only if there is no mark.
        pages.stand_by(index);
        let is_there = pages.holds(index);
        check(
            is_mappable(&pages, index) == is_there,
            "a page that stays cannot be mapped",
        )?;
        stay += usize::from(is_there);
    }
    check(pages.len() == stay, "the pages were counted wrong")?;
    Ok(pages.holds(AT))
}

fn drop_all(going: Going) -> usize {
    going.drop_unmapped(&Choice::all(), &nothing)
}

/// A round drops a page that nobody wants, and leaves one that somebody came
/// to use, hold, map or change, that left the file, or that it did not get to.
fn each_way_out() -> TestResult {
    let gone = after(|_, going| check(drop_all(going) as u64 == FEW, "a page did not go"))?;
    check(!gone, "a page that went is there")?;

    type Use = fn(&Pages) -> bool;
    let uses: [(Use, &str); 3] = [
        (
            |pages| matches!(pages.get(AT), Lookup::Ready(_)),
            "a page went that a program looked up",
        ),
        (
            |pages| pages.with_ready(AT, |page| page.is_some()),
            "a page went that a program read",
        ),
        (
            |pages| pages.ready_run(AT..AT + 1).len() == 1,
            "a page went that a program read with others",
        ),
    ];
    for (used, why) in uses {
        let stays = after(|pages, going| {
            check(used(pages), "a page about to go was not found")?;
            check(drop_all(going) as u64 == FEW - 1, "other pages stay")
        })?;
        check(stays, why)?;
    }

    let stays = after(|_, going| {
        let held = going.pages()[AT as usize].1.clone();
        let dropped = drop_all(going);
        drop(held);
        check(dropped as u64 == FEW - 1, "other pages than the held stay")
    })?;
    check(stays, "a page went that somebody holds")?;

    let stays = after(|_, going| {
        let mapping = Mapping::of(&going.pages()[AT as usize].1);
        let dropped = drop_all(going);
        drop(mapping);
        check(
            dropped as u64 == FEW - 1,
            "other pages than the mapped stay",
        )
    })?;
    check(stays, "a page went that is mapped")?;

    let stays = after(|_, going| {
        let dropped = going.drop_unmapped(&Choice::all(), &|index| index == AT);
        check(
            dropped as u64 == FEW - 1,
            "other pages than the changed stay",
        )
    })?;
    check(stays, "a page went that the disk does not have")?;

    let stays = after(|_, going| {
        drop(going);
        Ok(())
    })?;
    check(stays, "a page went in a round that was given up")?;

    let stays = after(|pages, going| {
        pages.remove(AT..FEW);
        check(drop_all(going) as u64 == AT, "a page went twice")
    })?;
    check(!stays, "a page came back to a file that was cut")?;

    // The file is cut and grows again, with another page in the place.
    let stays = after(|pages, going| {
        pages.forget(AT..AT + 1);
        check(pages.insert(AT, new_page()?), "a slot was taken")?;
        check(drop_all(going) as u64 == FEW - 1, "a new page went")
    })?;
    check(stays, "a page went that came later")
}

/// Who maps pages passes by one that is about to go, and does not keep it.
fn mapped_by_nobody() -> TestResult {
    let stays = after(|pages, going| {
        let mut mapped = 0;
        pages.each_ready(0..FEW, &mut |_, _| mapped += 1);
        check(mapped == 0, "pages about to go were handed out")?;
        check(!is_mappable(pages, AT), "a page about to go was handed out")?;
        check(pages.holds(AT), "a page about to go counts as gone")?;
        check(drop_all(going) as u64 == FEW, "a page did not go")
    })?;
    check(!stays, "a page that went is there")
}

/// Who wants to map a page that is about to go has it back only after the
/// round.
fn waited_for() -> TestResult {
    let me = percpu::this().id;
    let Some(other) = percpu::online().iter().find(|&cpu| cpu != me) else {
        return Ok(());
    };
    let pages = Arc::new(Pages::new());
    let page = new_page()?;
    let mapping = Mapping::of(&page);
    check(pages.insert(AT, page), "a slot was taken")?;
    let mut found = Vec::with_capacity(1);
    let choice = Choice::all();
    pages.next_mapped(&choice, 1, &mut found, &mut 1000, true, &nothing);
    let going = pages.begin_to_drop(found, &nothing);
    let (join, step) = (Join::new(), Arc::new(AtomicUsize::new(0)));
    let (theirs, their_step) = (pages.clone(), step.clone());
    join.spawn_on(CpuSet(1 << other), move || {
        their_step.store(1, Ordering::SeqCst);
        theirs.stand_by(AT);
        let was_over = their_step.swap(3, Ordering::SeqCst) == 2;
        check(was_over, "a page about to go was not waited for")?;
        check(!theirs.holds(AT), "a page that went is there")
    })?;
    while step.load(Ordering::SeqCst) == 0 {
        sched::yield_now();
    }
    for _ in 0..100_000 {
        core::hint::spin_loop();
    }
    drop(mapping);
    let is_waiting = step.swap(2, Ordering::SeqCst) == 1;
    let dropped = going.drop_unmapped(&choice, &nothing);
    join.wait(1)?;
    check(is_waiting, "nobody waited for a page about to go")?;
    check(dropped == 1, "a page did not go")
}

/// The pages of a file that rounds go over.
const PAGES: u64 = 256;
/// From this page on the file is cut in [`beside_a_cut`].
const CUT: u64 = PAGES / 2;

/// A process that has the whole file mapped.
struct Program {
    mm: Arc<Mm>,
    base: u64,
    /// How many rounds there were, or the most there can be after the last.
    rounds: Arc<AtomicUsize>,
}

impl Program {
    fn new(file: &Arc<OpenFile>, rounds: &Arc<AtomicUsize>) -> Result<Program, &'static str> {
        let mut space = AddressSpace::new().map_err(|_| "no memory for an address space")?;
        let mut object =
            FileObject::new(file.clone(), true).map_err(|_| "a file cannot be mapped")?;
        // So that a sync has the next store to a page fault again.
        object
            .hold_writes()
            .map_err(|_| "a file cannot be mapped for stores")?;
        let base = space
            .map(
                Placement::Anywhere,
                PAGES as usize * PAGE_SIZE,
                RW,
                Sharing::Shared,
                Backing::Object {
                    object: Arc::new(object),
                    first_page: 0,
                },
                VmaName::Anonymous,
            )
            .map_err(|_| "mapping a file failed")?
            .as_u64();
        Ok(Program {
            mm: Mm::new(space, UserNs::INITIAL),
            base,
            rounds: rounds.clone(),
        })
    }

    fn at(&self, index: u64) -> VirtAddr {
        VirtAddr::new(self.base + index * PAGE)
    }

    /// The number at the start of a page, as the program loads it.
    fn load(&self, index: u64) -> Option<u64> {
        self.mm.with_faults(|space| {
            let mut bytes = [0; 8];
            let read = space.copy_from_user(self.at(index), &mut bytes);
            read.ok().map(|()| u64::from_le_bytes(bytes))
        })
    }

    fn store(&self, index: u64, number: u64) -> TestResult {
        self.mm
            .with_faults(|space| space.copy_to_user(self.at(index), &number.to_le_bytes()))
            .map_err(|_| "a store to a mapping failed")
    }

    /// Lets go by as many rounds as it takes for one to be whole, so that what
    /// the program did before can go in it.
    fn rest(&self) {
        let until = self.rounds.load(Ordering::Acquire).saturating_add(2);
        while self.rounds.load(Ordering::Acquire) < until {
            sched::yield_now();
        }
    }

    fn advise(&self, advice: Advice) -> TestResult {
        self.mm
            .advise(self.base..self.base + PAGES * PAGE, advice)
            .map_err(|_| "advice was not taken")
    }
}

fn first(index: u64) -> u64 {
    index + 1
}

type Beside = fn(&Program, &OpenFile, usize) -> TestResult;

/// Rounds over the mapped pages of a file in `fs`, while a program on each
/// other CPU reads them and one more does `beside` again and again, which gets
/// the number of the pass. A page has the number that [`first`] gives, unless
/// `beside` changes it, or 0 if `cuts`.
fn beside(fs: Arc<dyn FileSystem>, beside: Beside, cuts: bool) -> Result<usize, &'static str> {
    let vfs = Vfs::new(fs, Arc::new(dev::Devices));
    let file = create_in(&vfs, b"")?;
    file.truncate((PAGES * PAGE) as i64)
        .map_err(|_| "sizing a file failed")?;
    for index in 0..PAGES {
        file.pwrite(&first(index).to_le_bytes(), (index * PAGE) as i64)
            .map_err(|_| "writing a file failed")?;
    }
    let inode = file.path().ok_or("a file has no path")?.inode().clone();
    inode.fsync(false).map_err(|_| "fsync failed")?;

    let (join, is_over) = (Join::new(), Arc::new(AtomicBool::new(false)));
    let (begun, rounds) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let readers = percpu::online().len().max(2) - 1;
    for _ in 0..readers {
        let program = Program::new(&file, &rounds)?;
        let (begun, is_over) = (begun.clone(), is_over.clone());
        join.spawn(move || {
            let load_all = || {
                (0..PAGES).try_for_each(|index| {
                    // Past the end of a file that was cut a load fails.
                    let is_right = match program.load(index) {
                        Some(number) => number == first(index) || cuts && number == 0,
                        None => cuts && index >= CUT,
                    };
                    check(is_right, "a program loads something else than the file has")
                })
            };
            let mut result = load_all();
            begun.fetch_add(1, Ordering::Release);
            while result.is_ok() && !is_over.load(Ordering::Acquire) {
                sched::yield_now();
                result = load_all();
            }
            result
        })?;
    }
    let (program, theirs, ends) = (Program::new(&file, &rounds)?, file.clone(), is_over.clone());
    join.spawn(move || {
        let mut pass = 0;
        while !ends.load(Ordering::Acquire) {
            beside(&program, &theirs, pass)?;
            pass += 1;
            sched::yield_now();
        }
        Ok(())
    })?;
    // Before that no program may have a page, and none would go.
    while begun.load(Ordering::Acquire) < readers {
        sched::yield_now();
    }
    let mut dropped = 0;
    let mut synced = Ok(());
    for _ in 0..rounds_of_race(200) {
        // What was changed may go once the disk has it.
        synced = synced.and(inode.fsync(false));
        dropped += caches::drop_used(&Choice::all(), PAGES as usize);
        rounds.fetch_add(1, Ordering::Release);
        sched::yield_now();
    }
    is_over.store(true, Ordering::Release);
    rounds.store(usize::MAX, Ordering::Release);
    join.wait(readers + 1)?;
    synced.map_err(|_| "fsync failed")?;
    Ok(dropped)
}

/// [`beside`] on each filesystem on a disk.
fn on_disks(with: Beside, cuts: bool) -> TestResult {
    for fs in [storage::writable()?, cairn::writable()?] {
        let dropped = beside(fs, with, cuts)?;
        check(dropped > 0, "no page went")?;
    }
    Ok(())
}

/// Rounds give pages back while programs use all of them at the same time.
fn beside_faults() -> TestResult {
    on_disks(|_, _, _| Ok(()), false)
}

/// What a program stores is there after each round: a page that it changed
/// after a round picked it stays.
fn beside_stores() -> TestResult {
    // The number is at the start of a page, so what changes is put elsewhere.
    fn store(program: &Program, _: &OpenFile, pass: usize) -> TestResult {
        for index in 0..PAGES {
            let at = VirtAddr::new(program.at(index).as_u64() + 64);
            let mut found = [0; 8];
            let next = (pass as u64 + 1).to_le_bytes();
            program
                .mm
                .with_faults(|space| {
                    space.copy_from_user(at, &mut found)?;
                    space.copy_to_user(at, &next)
                })
                .map_err(|_| "a store to a mapping failed")?;
            let is_kept = [pass as u64, pass as u64 + 1].contains(&u64::from_le_bytes(found));
            check(is_kept, "a store to a mapping was lost")?;
        }
        program.rest();
        Ok(())
    }
    on_disks(store, false)
}

/// Pages that `mlock` keeps stay mapped from when they were brought in until
/// `munlock`.
fn beside_mlock() -> TestResult {
    fn lock(program: &Program, _: &OpenFile, pass: usize) -> TestResult {
        let (add, remove) = (Traits::LOCKED, Traits::NONE);
        program.advise(Advice::Keep { add, remove })?;
        for index in 0..PAGES {
            check(program.load(index).is_some(), "a locked page is not there")?;
        }
        for _ in 0..4 {
            sched::yield_now();
            let all = program.mm.with(|space| {
                (0..PAGES).all(|index| {
                    let table = space.root().table();
                    crate::mm::paging::query(table, program.at(index)).is_some()
                })
            });
            check(all, "a page went that mlock keeps")?;
        }
        program.advise(Advice::Keep {
            add: Traits::NONE,
            remove: Traits::LOCKED,
        })?;
        // Most passes begin in the middle of a round.
        if pass % 4 == 3 {
            program.rest();
        }
        Ok(())
    }
    on_disks(lock, false)
}

/// The end of the file goes and comes back empty.
fn beside_a_cut() -> TestResult {
    fn cut(program: &Program, file: &OpenFile, _: usize) -> TestResult {
        let inode = file.path().ok_or("a file has no path")?.inode();
        for pages in [CUT, PAGES] {
            file.truncate((pages * PAGE) as i64)
                .map_err(|_| "sizing a file failed")?;
            process::for_each_mm(|mm| mm.with(|space| space.file_truncated(inode, pages)));
        }
        for index in CUT..PAGES {
            check(
                program.load(index) == Some(0),
                "what was cut off a file came back",
            )?;
            program.store(index, first(index))?;
        }
        for index in CUT..PAGES {
            check(
                program.load(index) == Some(first(index)),
                "a store to a mapping was lost",
            )?;
        }
        Ok(())
    }
    on_disks(cut, true)
}

/// A program lets go of the same pages itself.
fn beside_dontneed() -> TestResult {
    fn let_go(program: &Program, _: &OpenFile, _: usize) -> TestResult {
        program.advise(Advice::Discard { locked: false })?;
        for index in 0..PAGES {
            let is_right = program.load(index) == Some(first(index));
            check(is_right, "a page came back with something else")?;
        }
        Ok(())
    }
    on_disks(let_go, false)
}
