//! What the last kernel left of its programs, which this one goes on with. It
//! is read before there is an allocator, through the direct map: what is not
//! free has to be known before the first page is handed out or written to.

use alloc::{boxed::Box, vec::Vec};
use core::{ops::Range, slice};

use epitaph_boot::{elf::Machine, map, BootInfo, EfiMemoryDescriptor, MEMORY_TYPE_HANDOVER};
use handover::{
    bitmap::free_runs,
    page::{self, Handover, Page, Piece, Pieces, Place},
    section::Sum,
    Error, Record, Surroundings, Why,
};

use super::{frame, memory_map, PhysAddr, PAGE_SIZE, USER_END};
use crate::{fatal, kexec::steps, sync::IrqSpinLock};

const WORD: usize = size_of::<u64>();

/// What the last kernel left, until somebody goes on with it. It is some
/// kilobytes, too much to pass from one stack frame to the next.
static RECORD: IrqSpinLock<Option<Box<Record>>> = IrqSpinLock::new(None);

/// The record of the last kernel, for the first who asks.
pub fn take() -> Option<Box<Record>> {
    RECORD.lock().take()
}

/// The page that leads to the rest, and what it says where the bitmap is has
/// been checked.
pub struct Left<'a> {
    boot_info: &'a BootInfo,
    handover: Handover,
}

impl<'a> Left<'a> {
    /// Fails if the last kernel left something that this one cannot read.
    pub fn find(boot_info: &'a BootInfo) -> Result<Option<Self>, Error> {
        let mut ranges = memory_map(boot_info);
        let Some(range) = ranges.find(|range| range.memory_type == MEMORY_TYPE_HANDOVER) else {
            return Ok(None);
        };
        fatal::takes_over();
        let left = Self::at(boot_info, range.physical_start)?;
        // SAFETY: as in `at`.
        steps::go_on_from(unsafe { page_at(range.physical_start) });
        steps::end("bitmap checked");
        Ok(Some(left))
    }

    /// What the page at `address` leads to, which is RAM that nobody changes.
    pub fn at(boot_info: &'a BootInfo, address: u64) -> Result<Self, Error> {
        // SAFETY: the caller says so.
        let page = unsafe { page_at(address) };
        let left = Self {
            boot_info,
            handover: Handover::read(page, Machine::THIS.number())?,
        };
        left.check_bitmap()?;
        Ok(left)
    }

    /// Reads the record. Only once there is a heap.
    pub fn record(&self) -> Result<Record, Error> {
        let place = self.handover.record;
        Record::read(self.bytes_in("record", place)?, place.sum)
    }

    /// Whether it reads as this one.
    pub fn has(&self, record: &Record) -> Result<bool, Error> {
        let place = self.handover.record;
        record.is_in(self.bytes_in("record", place)?, place.sum)
    }

    /// Reads the record, checks it, and makes free memory of the pages that it
    /// and the bitmap are in. The frames of its programs have one owner each,
    /// which is whoever goes on with them. Only once there is a heap, and
    /// before anyone but this kernel's start takes memory.
    pub fn take_over(self) -> Result<(), Error> {
        let fail = |why| Error {
            part: "record",
            why: Why::Value(why),
        };
        let record = self.record()?;
        steps::end("record read");
        let take = &mut self.programs_frames();
        match record.processes.is_empty() {
            true => record.check_without_programs(take)?,
            false => record.check(Surroundings {
                user_end: USER_END,
                take,
            })?,
        }
        steps::end("frames of programs taken");
        // The lists are read to the end before the first page of them is free.
        let [mut of_record, mut of_bitmap] = [Vec::new(), Vec::new()];
        self.add_pages_of(&self.handover.record, &mut of_record)?;
        self.add_pages_of(&self.handover.bitmap, &mut of_bitmap)?;
        for (all, has_secrets) in [(of_record, true), (of_bitmap, false)] {
            for pages in all {
                if !frame::take_back(pages, has_secrets) {
                    return Err(fail("a page that something else is in"));
                }
            }
        }
        steps::end("pages of the record wiped");
        *RECORD.lock() = Some(Box::new(record));
        Ok(())
    }

    /// Takes a frame for a program, by its number.
    fn programs_frames(&self) -> impl FnMut(u64) -> bool + '_ {
        // The next one is mostly in the same range of the map.
        let mut last = 0..0;
        move |frame| {
            let frame = frame as usize;
            if !last.contains(&frame) {
                let mut usable = map::usable(self.memory_map());
                let Some(range) = usable.find(|range| range.contains(&frame)) else {
                    return false;
                };
                last = range;
            }
            frame::go_on_with(frame)
        }
    }

    /// Adds the pages of `place` and those that list them to `own`, by number.
    fn add_pages_of(&self, place: &Place, own: &mut Vec<Range<usize>>) -> Result<(), Error> {
        let mut add = |start: u64, len: u64| -> Result<(), Error> {
            own.try_reserve(1).map_err(|_| Error {
                part: "record",
                why: Why::NoMemory,
            })?;
            let page = |address: u64| address as usize / PAGE_SIZE;
            own.push(page(start)..page(start + len));
            Ok(())
        };
        let mut count = 0;
        for piece in self.pieces(place) {
            let Piece { start, len } = piece?;
            add(start, len)?;
            count += 1;
        }
        page::lists(place, count, |address| self.page(address))
            .try_for_each(|list| add(list, PAGE_SIZE as u64))
    }

    fn check_bitmap(&self) -> Result<(), Error> {
        let fail = |why| Error {
            part: "bitmap",
            why,
        };
        let place = self.handover.bitmap;
        let mut sum = Sum::default();
        for bytes in self.bytes_in("bitmap", place)? {
            sum.add(bytes);
        }
        if sum != place.sum {
            return Err(fail(Why::Checksum));
        }
        let end = map::usable(self.memory_map()).map(|range| range.end).max();
        let frames = place.sum.len * u64::from(u8::BITS);
        if !place.sum.len.is_multiple_of(WORD as u64) || frames < end.unwrap_or(0) as u64 {
            return Err(fail(Why::Value("it does not have all RAM")));
        }
        Ok(())
    }

    /// The frames that the last kernel had free, by number. Those that this
    /// kernel is in are among them.
    pub fn free(&self) -> impl Iterator<Item = Range<usize>> + Clone + '_ {
        let place = self.handover.bitmap;
        let words = self
            .pieces(&place)
            // There is no error after `check_bitmap`.
            .filter_map(Result::ok)
            .flat_map(|piece| bytes_of(&piece).as_chunks::<WORD>().0)
            .map(|word| u64::from_le_bytes(*word))
            .take(place.sum.len as usize / WORD);
        free_runs(words)
    }

    /// The bytes at `place`, piece by piece and no more than its sum is of.
    /// Fails if one of them is not in RAM.
    fn bytes_in(
        &self,
        part: &'static str,
        place: Place,
    ) -> Result<impl Iterator<Item = &'static [u8]> + Clone + '_, Error> {
        for piece in self.pieces(&place) {
            let piece = piece?;
            if !self.is_ram(piece.start, piece.len) {
                let why = Why::Value("a piece that is not in RAM");
                return Err(Error { part, why });
            }
        }
        let mut left = place.sum.len;
        let pieces = self.pieces(&place).filter_map(Result::ok);
        Ok(pieces.map(move |piece| {
            let len = left.min(piece.len);
            left -= len;
            &bytes_of(&piece)[..len as usize]
        }))
    }

    fn pieces(
        &self,
        place: &Place,
    ) -> Pieces<'static, impl Fn(u64) -> Option<&'static Page> + Clone + '_> {
        Pieces::of(place, |address| self.page(address))
    }

    fn page(&self, address: u64) -> Option<&'static Page> {
        // SAFETY: it is RAM, and nothing changes it.
        self.is_ram(address, PAGE_SIZE as u64)
            .then(|| unsafe { page_at(address) })
    }

    fn is_ram(&self, address: u64, len: u64) -> bool {
        map::is_ram(self.memory_map(), address, len)
    }

    fn memory_map(&self) -> impl Iterator<Item = EfiMemoryDescriptor> + Clone + 'a {
        map::in_reach(memory_map(self.boot_info))
    }
}

/// # Safety
///
/// The page at `address` is RAM that nothing changes.
unsafe fn page_at(address: u64) -> &'static Page {
    // SAFETY: the direct map has it.
    unsafe { &*PhysAddr::new(address).to_virt().as_ptr() }
}

/// The bytes of a piece that is in RAM.
fn bytes_of(piece: &Piece) -> &'static [u8] {
    let start = PhysAddr::new(piece.start).to_virt().as_ptr();
    // SAFETY: the direct map has it, and it stays as the last kernel left it.
    unsafe { slice::from_raw_parts(start, piece.len as usize) }
}
