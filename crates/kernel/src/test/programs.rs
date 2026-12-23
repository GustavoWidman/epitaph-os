//! What a kernel leaves to the next one of its programs, read again in the
//! same kernel.

use alloc::vec::Vec;
use core::ops::Range;

use abi::Errno;
use epitaph_boot::UEFI_MEMORY_TYPE_CONVENTIONAL;

use super::{check, memory::Memory as Before, Test, TestResult};
use crate::{
    kexec::{
        memory::{scarce, Memory, Supply},
        programs::{Holding, Programs},
    },
    mm::{self, left::Left, PhysAddr, PAGE_SIZE},
    namespace::UtsNs,
    process,
};

pub(super) const TESTS: &[Test] = &[
    ("marks_what_somebody_owns", marks_what_somebody_owns),
    ("damage_is_seen", damage_is_seen),
    (
        "no_memory_leaves_all_as_it_was",
        no_memory_leaves_all_as_it_was,
    ),
];

fn holding() -> Holding {
    Holding::new(process::leave::record(&UtsNs::initial()))
}

fn page() -> Result<Memory, &'static str> {
    let mut anywhere = Supply::new(0..0);
    let page = Memory::new(
        UEFI_MEMORY_TYPE_CONVENTIONAL,
        PAGE_SIZE as u64,
        &mut anywhere,
    );
    page.ok_or("no memory for a page")
}

fn leave(page: &mut Memory) -> Result<Programs, &'static str> {
    Programs::leave(holding(), page).map_err(|_| "leaving no program failed")
}

fn read(page: &Memory) -> Result<Left<'static>, handover::Error> {
    Left::at(mm::boot_info(), page.pieces()[0].phys)
}

/// `frames` in order, with those next to each other in one. `None` if one is
/// there twice.
fn joined(frames: impl Iterator<Item = Range<u64>>) -> Option<Vec<Range<u64>>> {
    let mut frames: Vec<_> = frames.collect();
    frames.sort_unstable_by_key(|run| run.start);
    let mut all: Vec<Range<u64>> = Vec::new();
    for run in frames {
        match all.last_mut() {
            Some(last) if run.start < last.end => return None,
            Some(last) if run.start == last.end => last.end = run.end,
            _ => all.push(run),
        }
    }
    Some(all)
}

/// The frames that are not free are those that have an owner, and no others.
fn marks_what_somebody_owns() -> TestResult {
    let mut page = page()?;
    let programs = leave(&mut page)?;
    let left = read(&page).map_err(|_| "it cannot be read")?;
    let owned = joined(programs.marked()).ok_or("a frame has two owners")?;
    let mut end = 0;
    let mut marked = Vec::new();
    for free in left.free() {
        let free = free.start as u64..free.end as u64;
        if end != free.start {
            marked.push(end..free.start);
        }
        end = free.end;
    }
    check(end != 0, "nothing is free")?;
    // After the last free frame there may be marks for what is no RAM.
    let inside = owned.iter().filter(|run| run.start < end);
    check(inside.eq(&marked), "the marks are not those of the owners")
}

fn damage_is_seen() -> TestResult {
    let mut page = page()?;
    let programs = leave(&mut page)?;
    let own = page.pieces()[0].phys / PAGE_SIZE as u64;
    let is_whole = || read(&page).and_then(|left| left.record()).is_ok();
    check(is_whole(), "it cannot be read")?;
    for frame in programs.marked().flatten().chain([own]) {
        let first = PhysAddr::from_pfn(frame as usize).to_virt().as_ptr::<u8>();
        // SAFETY: the page belongs to `programs` or is `page`, and nothing
        // reads it before the byte is as it was.
        let flip = || unsafe { first.write_volatile(first.read_volatile() ^ 0x10) };
        flip();
        let is_seen = !is_whole();
        flip();
        check(is_seen, "a wrong bit is not seen")?;
    }
    check(is_whole(), "it cannot be read any more")
}

/// Every request for memory on the way fails once, and each one after it.
fn no_memory_leaves_all_as_it_was() -> TestResult {
    let mut page = page()?;
    drop(leave(&mut page)?);
    let before = Before::now();
    for granted in 0..1000 {
        scarce::after(granted);
        let result = Programs::leave(holding(), &mut page);
        scarce::after(usize::MAX);
        match result {
            Err(Errno::ENOMEM) => before.is_back()?,
            Err(_) => return Err("another error than ENOMEM"),
            Ok(programs) => {
                drop(programs);
                before.is_back()?;
                return check(granted > 4, "memory was asked for too rarely");
            }
        }
    }
    Err("it never has enough memory")
}
