//! Pages of programs that are in swap when the kernel leaves.

use alloc::{sync::Arc, vec, vec::Vec};

use abi::Errno;
use cred::UserNs;
use handover::{
    parts::{Owner, RunMarks},
    Record,
};
use vfs::Vfs;

use super::{
    arrive, check, copy_of, each_request_fails, file_map, frame, left, nothing_open, of_programs,
    page, pages_in, AddressSpace, Advice, Backing, Before, Copied, Mm, Next, PhysAddr, Placement,
    Protection, Sharing, Shows, TestResult, VirtAddr, VmaName, PAGE, PAGE_SIZE,
};
use crate::{
    mm::swap::{self, record::Held},
    test::{net::comes_soon, storage::Spare},
};

/// Those that were written, of [`PAGES`].
const WRITTEN: u64 = 24;
const PAGES: u64 = WRITTEN + 4;
/// The one that the child has written after `fork`.
const APART: u64 = 3;
/// The one that the child has read again from swap, which the parent has not.
const BACK: u64 = 20;

/// A parent and its child, with memory at `start`.
struct Family {
    both: Vec<Arc<Mm>>,
    start: u64,
}

impl Family {
    /// All that they have is in swap, but for what came back with [`BACK`].
    fn new() -> Result<Self, &'static str> {
        let mut space = AddressSpace::new().map_err(|_| "no memory for an address space")?;
        let start = space.map(
            Placement::Anywhere,
            PAGES as usize * PAGE_SIZE,
            Protection::READ.union(Protection::WRITE),
            Sharing::Private,
            Backing::Anonymous,
            VmaName::Anonymous,
        );
        let start = start.map_err(|_| "no memory to map")?.as_u64();
        let parent = Mm::new(space, UserNs::INITIAL);
        let mut family = Self {
            both: vec![parent],
            start,
        };
        for page in 0..WRITTEN {
            family.write(0, page, page)?;
        }
        let child = family.both[0].with(|space| space.fork());
        let child = Mm::new(child.map_err(|_| "no fork")?, UserNs::INITIAL);
        family.both.push(child);
        family.write(1, APART, WRITTEN)?;
        family.push_out()?;
        check(
            family.in_swap() == [WRITTEN; 2],
            "not all pages went to swap",
        )?;
        check(family.read(1, BACK)? == BACK, "another page came back")?;
        check(
            family.in_swap() == [WRITTEN, WRITTEN - 1],
            "more than one page came back",
        )?;
        Ok(family)
    }

    fn at(&self, page: u64) -> VirtAddr {
        VirtAddr::new(self.start + page * PAGE)
    }

    fn write(&self, whose: usize, page: u64, number: u64) -> TestResult {
        let bytes = number.to_le_bytes();
        let write = self.both[whose].with_faults(|space| space.copy_to_user(self.at(page), &bytes));
        write.map_err(|_| "a page cannot be written")
    }

    fn read(&self, whose: usize, page: u64) -> Result<u64, &'static str> {
        self.both[whose].with_faults(|space| {
            let mut bytes = [0; 8];
            let read = space.copy_from_user(self.at(page), &mut bytes);
            read.map_err(|_| "a page cannot be read")?;
            Ok(u64::from_le_bytes(bytes))
        })
    }

    fn push_out(&self) -> TestResult {
        let range = self.start..self.start + PAGES * PAGE;
        let mut both = self.both.iter();
        let result = both.try_for_each(|mm| mm.advise(range.clone(), Advice::PageOut));
        result.map_err(|_| "no page can go to swap")
    }

    fn in_swap(&self) -> Vec<u64> {
        let both = self.both.iter();
        both.map(|mm| mm.with(|space| space.swapped())).collect()
    }
}

/// The frames of the pages that `record` names, which stay while this is there.
struct Frames(Vec<PhysAddr>);

impl Frames {
    fn of(record: &Record) -> Self {
        let runs = record.runs.iter().flat_map(|runs| &runs.runs);
        let runs = runs.filter(|run| !run.marks.contains(RunMarks::GUARD));
        let frames = runs.flat_map(|run| run.frame..run.frame + u64::from(run.count));
        let frames: Vec<_> = frames
            .map(|frame| PhysAddr::from_pfn(frame as usize))
            .collect();
        frames
            .iter()
            .for_each(|frame| frame::page_info(*frame).get());
        Self(frames)
    }
}

impl Drop for Frames {
    fn drop(&mut self) {
        self.0.iter().for_each(|frame| frame::put_frames(*frame));
    }
}

/// How many pages of the address space `space` are in no frame.
fn away(record: &Record, space: u32) -> u64 {
    let runs = record.swapped_of(space).iter().flat_map(|part| &part.runs);
    runs.map(|run| u64::from(run.count)).sum()
}

/// What two programs have in swap is on the disk still when an area is made
/// there again from the record, and what one stores to a page the other does
/// not see.
pub(super) fn pages_in_swap_come_back() -> TestResult {
    let vfs = file_map::tree();
    let spare = Spare::new(&vfs)?;
    spare.on(&vfs, 7)?;
    // Without the programs nothing names a slot any more.
    let result = left_behind(&vfs);
    spare.off(&vfs)?;
    let (record, _frames) = result?;
    let mut next = Next::of(&record).map_err(|_| "no files")?;
    let result = gone_on(&record, &mut next);
    let is_empty = comes_soon(|| {
        let stats = swap::stats();
        stats.free == stats.total
    });
    spare.off(&next.vfs)?;
    result?;
    check(is_empty, "a slot is taken that no program has")
}

type Left = (alloc::boxed::Box<Record>, Frames);

fn left_behind(vfs: &Vfs) -> Result<Left, &'static str> {
    let family = Family::new()?;
    let before = family.in_swap();
    let _held = Held::begin();
    family.push_out()?;
    check(family.in_swap() == before, "a page went that was to stay")?;

    let alone = left(vec![family.both[0].clone()], vfs);
    let is_missed = alone.err() == Some(Errno::EBUSY);
    check(is_missed, "nobody missed the pages of the child")?;
    let leave = || left(family.both.clone(), vfs);
    let holding = leave().map_err(|_| "they cannot be kept")?;
    let record = copy_of(holding.record());
    let frames = Frames::of(&record);
    drop(holding);
    let is_there = |space| away(&record, space) > 0 && away(&record, space) < WRITTEN;
    check(is_there(1) && is_there(2), "not some of the pages are away")?;
    let own = Owner::Space(1);
    let run = super::named(&record, &own, family.at(BACK).as_u64() / PAGE)?;
    let is_copied = run.is_some_and(|run| run.marks == RunMarks::COPIED);
    check(is_copied, "a page that came back is not in the record")?;
    let mut page = page()?;
    // Room that stays goes to the first one.
    drop(leave());
    let at_rest = Before::at_rest()?;
    each_request_fails(&mut page, leave, || at_rest.is_back())?;
    Ok((record, frames))
}

fn gone_on(record: &Record, next: &mut Next) -> TestResult {
    let arrived = swap::record::arrive(record, |place| next.files.path(place));
    arrived.map_err(|_| "the area does not go on")?;
    check(swap::stats().total == 0, "it takes pages at once")?;
    let mut own = |frame: PhysAddr, _| frame::page_info(frame).get();
    let copied = Copied::of(record, &mut own).map_err(|_| "no list of frames")?;
    let left_over = of_programs(record);
    let mut find = next.find();
    let objects = arrive::objects(&left_over, &nothing_open, &mut find, &mut own)
        .map_err(|_| "no objects")?;
    let mut both = Vec::new();
    for space in &record.spaces {
        let space = arrive::space(record, space, Shows::only(&objects), &mut find, &mut own);
        let space = space.map_err(|_| "no address space")?;
        both.push(Mm::new(space, UserNs::INITIAL));
    }
    drop((copied, find, objects));
    swap::record::go_on();
    check(swap::stats().total != 0, "it takes no page")?;

    let again = left(both.clone(), &next.vfs).map_err(|_| "they cannot be kept again")?;
    let found = again.record();
    let same = [
        (found.swap_areas == record.swap_areas, "another area"),
        (
            found.swapped_pages == record.swapped_pages,
            "other pages in swap",
        ),
        (pages_in(found) == pages_in(record), "other pages"),
    ];
    same.into_iter()
        .try_for_each(|(is_so, why)| check(is_so, why))?;
    drop(again);

    let start = record.spaces[0].mappings[0].start;
    let family = Family { both, start };
    for page in 0..PAGES {
        let wanted = if page < WRITTEN { page } else { 0 };
        check(family.read(0, page)? == wanted, "the parent has another")?;
        family.write(0, page, 100 + page)?;
        let wanted = if page == APART { WRITTEN } else { wanted };
        check(family.read(1, page)? == wanted, "the child has another")?;
    }
    family.push_out()?;
    check(family.in_swap() != [0; 2], "no page goes there any more")?;
    let is_same = family.read(0, 0)? == 100 && family.read(1, 1)? == 1;
    check(is_same, "a page came back as another one")
}
