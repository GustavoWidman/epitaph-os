//! What this kernel leaves to the next one of its programs, in memory that is
//! this value's own: the record, a bitmap of the frames that the next kernel
//! must not touch before it has read the record, and the page that leads to
//! both.
//!
//! A frame has its bit because an owner here names it: the record its
//! programs' pages, and this value the pages that itself is in. What this
//! kernel has besides is nothing to the next one. **So it does not matter
//! what the allocator does between now and the start of the next kernel**:
//! each frame with a bit has a reference that keeps it.

use alloc::vec::Vec;
use core::ops::Range;

use abi::Errno;
use epitaph_boot::{
    elf::Machine, map, memory_type_is_loaded, UEFI_MEMORY_TYPE_CONVENTIONAL as ANY,
};
use handover::{
    bitmap,
    page::{self, Handover, Piece, Place, LISTED},
    parts::{RunMarks, Runs},
    section::{Sink, Sum},
    Record, Why,
};

use super::memory::{list_of, Memory, Supply};
use crate::{
    log,
    mm::{self, frame, left, PhysAddr, PAGE_SIZE},
    sched::reschedule_if_needed,
};

const PAGE: u64 = PAGE_SIZE as u64;
const WORD: usize = size_of::<u64>();

/// A record that has a reference to each frame that it names.
pub struct Holding(Record);

impl Holding {
    /// `record` has no pages yet.
    pub fn new(record: Record) -> Self {
        assert!(record.runs.is_empty(), "a record with frames of others");
        Self(record)
    }

    pub fn record(&self) -> &Record {
        &self.0
    }

    /// The frames of all runs, by number.
    fn frames(&self) -> impl Iterator<Item = Range<u64>> + '_ {
        self.0.runs.iter().flat_map(frames_of)
    }
}

impl Drop for Holding {
    fn drop(&mut self) {
        for frame in self.frames().flatten() {
            frame::put_frames(PhysAddr::from_pfn(frame as usize));
        }
    }
}

fn frames_of(runs: &Runs) -> impl Iterator<Item = Range<u64>> + '_ {
    let with_frames = |run: &&handover::parts::Run| !run.marks.contains(RunMarks::GUARD);
    let runs = runs.runs.iter().filter(with_frames);
    runs.map(|run| run.frame..run.frame + u64::from(run.count))
}

/// Everything that the next kernel reads. It gives all of it back when it is
/// dropped, and then all is as if it had not been.
pub struct Programs {
    holding: Holding,
    /// Those of the record, those of the bitmap, and the lists of each.
    #[cfg_attr(not(feature = "ktest"), expect(dead_code, reason = "it keeps them"))]
    parts: [Memory; 4],
}

impl Programs {
    /// Writes `holding` and what leads to it, and `page` last. Reads all of it
    /// again as the next kernel will.
    pub fn leave(holding: Holding, page: &mut Memory) -> Result<Self, Errno> {
        let (record, record_sum) = write_record(holding.record())?;
        let mut bitmap = Bitmap::new(frames_end())?;
        let lists = [list(&record)?, list(&bitmap.memory)?];
        let own = [&record, &lists[0], &lists[1]];
        let own = own.into_iter().flat_map(frames_in);
        let own: Vec<Range<u64>> = {
            let mut frames = list_of(own.clone().count() + bitmap.memory.pieces().len())?;
            frames.extend(own.chain(frames_in(&bitmap.memory)));
            frames
        };
        for frames in holding.frames().chain(own) {
            bitmap.mark(frames)?;
        }
        let Bitmap { memory: bitmap, .. } = bitmap;
        let place = |list: &Memory, sum| Place {
            sum,
            list: list.pieces()[0].phys,
        };
        let handover = Handover {
            machine: Machine::THIS.number(),
            record: place(&lists[0], record_sum),
            bitmap: place(&lists[1], sum_of(&bitmap)),
        };
        handover.write(page.page(0));
        let [of_record, of_bitmap] = lists;
        let programs = Self {
            holding,
            parts: [record, bitmap, of_record, of_bitmap],
        };
        programs.check(page)?;
        Ok(programs)
    }

    fn check(&self, page: &Memory) -> Result<(), Errno> {
        let again = left::Left::at(mm::boot_info(), page.pieces()[0].phys)
            .and_then(|left| left.record())
            .map_err(|why| refused(&why))?;
        match again == *self.holding.record() {
            true => Ok(()),
            false => Err(refused(&"the record reads as another one")),
        }
    }

    /// The frames that have a bit in the bitmap.
    #[cfg(feature = "ktest")]
    pub fn marked(&self) -> impl Iterator<Item = Range<u64>> + '_ {
        let own = self.parts.iter().flat_map(frames_in);
        self.holding.frames().chain(own)
    }
}

/// Says why, and gives what the program gets.
fn refused(why: &dyn core::fmt::Display) -> Errno {
    log!(Error, "Epitaph cannot leave its programs: {why}");
    Errno::EIO
}

fn errno_of(why: handover::Error) -> Errno {
    match why.why {
        Why::NoMemory => Errno::ENOMEM,
        _ => refused(&why),
    }
}

/// The end of the frames that the next kernel may hand out, by number.
fn frames_end() -> usize {
    let ram = map::in_reach(mm::firmware_map(mm::boot_info()));
    let free = ram.filter(|range| range.is_usable() || memory_type_is_loaded(range.memory_type));
    free.map(|range| (range.end() / PAGE) as usize)
        .max()
        .unwrap_or(0)
}

fn frames_in(memory: &Memory) -> impl Iterator<Item = Range<u64>> + Clone + '_ {
    let pieces = memory.pieces().iter();
    pieces.map(|piece| piece.phys / PAGE..(piece.phys + piece.len) / PAGE)
}

/// What the length of a record is found with.
struct Length(u64);

impl Sink for Length {
    fn add(&mut self, bytes: &[u8]) -> Result<(), Why> {
        self.0 += bytes.len() as u64;
        Ok(())
    }
}

struct Filling<'a> {
    memory: &'a mut Memory,
    at: u64,
}

impl Sink for Filling<'_> {
    fn add(&mut self, bytes: &[u8]) -> Result<(), Why> {
        self.memory.write(self.at, bytes);
        self.at += bytes.len() as u64;
        Ok(())
    }
}

fn write_record(record: &Record) -> Result<(Memory, Sum), Errno> {
    let (Length(len), _) = record.write(Length(0)).map_err(errno_of)?;
    let mut memory = anywhere(len)?;
    let filling = Filling {
        memory: &mut memory,
        at: 0,
    };
    let (_, sum) = record.write(filling).map_err(errno_of)?;
    Ok((memory, sum))
}

fn anywhere(len: u64) -> Result<Memory, Errno> {
    Memory::new(ANY, len, &mut Supply::new(0..0)).ok_or(Errno::ENOMEM)
}

struct Bitmap {
    memory: Memory,
    /// Where each page of it is, as frames come in no order.
    pages: Vec<u64>,
}

impl Bitmap {
    /// One without a mark but on what lies past the end.
    fn new(end: usize) -> Result<Self, Errno> {
        let len = bitmap::bytes_for(end).next_multiple_of(PAGE_SIZE) as u64;
        let mut memory = anywhere(len)?;
        memory.fill(0..len, |bytes| {
            bytes.fill(0);
            Ok(())
        })?;
        let mut pages = list_of((len / PAGE) as usize)?;
        pages.extend(frames_in(&memory).flatten().map(|frame| frame * PAGE));
        let mut bitmap = Self { memory, pages };
        bitmap.mark(end as u64..len * u64::from(u8::BITS))?;
        Ok(bitmap)
    }

    /// Fails if one of the frames has a mark already: it would have two
    /// owners.
    fn mark(&mut self, frames: Range<u64>) -> Result<(), Errno> {
        for (index, bits) in bitmap::bits_of(frames) {
            let Some(page) = self.pages.get(index * WORD / PAGE_SIZE) else {
                return Err(refused(&"a page that is not in RAM"));
            };
            let words = PhysAddr::new(*page).to_virt().as_ptr::<u64>();
            // SAFETY: the page is `memory`'s, and `self` has that alone.
            let word = unsafe { &mut *words.add(index % (PAGE_SIZE / WORD)) };
            if *word & bits != 0 {
                return Err(refused(&"a page that two have"));
            }
            *word |= bits;
        }
        Ok(())
    }
}

fn sum_of(memory: &Memory) -> Sum {
    let mut sum = Sum::default();
    for frame in frames_in(memory).flatten() {
        sum.add(memory.bytes(frame * PAGE));
        reschedule_if_needed();
    }
    sum
}

/// The pages that list the pieces of `memory`, the first one first.
fn list(memory: &Memory) -> Result<Memory, Errno> {
    let mut pieces = list_of(memory.pieces().len())?;
    pieces.extend(memory.pieces().iter().map(|piece| Piece {
        start: piece.phys,
        len: piece.len,
    }));
    let count = pieces.len().div_ceil(LISTED);
    let mut lists = anywhere(count as u64 * PAGE)?;
    let mut places = list_of(count + 1)?;
    places.extend(frames_in(&lists).flatten().map(|frame| frame * PAGE));
    places.push(0);
    for (index, pieces) in pieces.chunks(LISTED).enumerate() {
        page::write_list(pieces, places[index + 1], lists.page(index as u64));
    }
    Ok(lists)
}
