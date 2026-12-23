//! Where a kernel puts what it needs before it can allocate memory. Who
//! starts one can ask the same of the memory map that it is about to pass on.

use core::ops::Range;

use ram::Runs;

use crate::{
    memory_type_is_ram, EfiMemoryDescriptor, MEMORY_TYPE_BOOT_DATA, MEMORY_TYPE_FRAME_NOTES,
    PAGE_SIZE, RAM_END,
};

/// The kernel's notes on a frame, in bytes.
pub const FRAME_NOTE_SIZE: usize = 16;

/// How many pages a kernel keeps behind its notes on frames, for what it tells
/// a next kernel that takes over its programs: by then no other memory is sure
/// to be free in one piece.
pub const BOOT_INFO_ROOM: usize = (1 << 20) / PAGE_SIZE as usize;

/// Pages below 1 MiB that the kernel keeps for code that a CPU runs in real
/// mode.
pub const LOW_PAGES: usize = 4;
const LOW_END: usize = 0x10_0000 / PAGE_SIZE as usize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    NoRam,
    /// No range is long enough for the notes on all frames.
    NoRoomForNotes,
    /// The last kernel does not say where its notes were, with the room behind
    /// them.
    NoPlace,
}

/// Whether all of the `len` bytes at `address` are memory of the type
/// `memory_type` in `memory_map`, which is in the order of the addresses.
pub fn is_all(
    memory_map: impl Iterator<Item = EfiMemoryDescriptor>,
    memory_type: u32,
    address: u64,
    len: u64,
) -> bool {
    let of_type = memory_map.filter(|range| range.memory_type == memory_type);
    are_in(of_type, address, len)
}

/// Whether all of the `len` bytes at `address` are RAM, by a `memory_map` in
/// the order of the addresses.
pub fn is_ram(
    memory_map: impl Iterator<Item = EfiMemoryDescriptor>,
    address: u64,
    len: u64,
) -> bool {
    let ram = memory_map.filter(|range| memory_type_is_ram(range.memory_type));
    are_in(ram, address, len)
}

fn are_in(ranges: impl Iterator<Item = EfiMemoryDescriptor>, address: u64, len: u64) -> bool {
    let Some(end) = address.checked_add(len) else {
        return false;
    };
    let mut at = address;
    for range in ranges {
        if (range.physical_start..range.end()).contains(&at) {
            at = range.end();
        }
    }
    at > address && at >= end
}

/// What a kernel takes of the memory in a map, by page number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    /// The RAM that it uses.
    pub frames: Runs,
    /// Where the notes on each of their pages go.
    pub notes: Range<usize>,
    /// [`BOOT_INFO_ROOM`] right behind them, or none if no range is long
    /// enough for both.
    pub room: Range<usize>,
    /// [`LOW_PAGES`] below 1 MiB, if the firmware left any.
    pub low: Option<Range<usize>>,
}

impl Layout {
    pub fn of(
        memory_map: impl Iterator<Item = EfiMemoryDescriptor> + Clone,
    ) -> Result<Self, Error> {
        let memory_map = in_reach(memory_map);
        let frames = frames(memory_map.clone());
        if frames.frames() == 0 {
            return Err(Error::NoRam);
        }
        let mut usable = usable(memory_map);
        let place = |behind| {
            let place = first_long_enough(usable.clone(), &frames, FRAME_NOTE_SIZE, behind)?;
            let end = place.end - behind;
            Some((place.start..end, end..place.end))
        };
        let (notes, room) = place(BOOT_INFO_ROOM)
            .or_else(|| place(0))
            .ok_or(Error::NoRoomForNotes)?;
        let low = usable.find_map(|range| {
            // The page at address 0 is no use to code that tells it from none.
            let range = range.start.max(1)..range.end.min(LOW_END);
            [range.start, room.end]
                .map(|start| start..start + LOW_PAGES)
                .into_iter()
                .find(|run| {
                    run.start >= range.start
                        && run.end <= range.end
                        && (run.end <= notes.start || run.start >= room.end)
                })
        });
        Ok(Self {
            frames,
            notes,
            room,
            low,
        })
    }

    /// The same for a kernel that goes on with the programs of the last one,
    /// which left the frames in `free` empty. The notes take the place of the
    /// last kernel's and all of it, so that it is as long for the next one.
    pub fn after(
        memory_map: impl Iterator<Item = EfiMemoryDescriptor> + Clone,
        free: impl Iterator<Item = Range<usize>> + Clone,
    ) -> Result<Self, Error> {
        let memory_map = in_reach(memory_map);
        let frames = frames(memory_map.clone());
        let notes = first_of(memory_map.clone(), MEMORY_TYPE_FRAME_NOTES).ok_or(Error::NoPlace)?;
        if notes.len() < pages_for_notes(&frames, FRAME_NOTE_SIZE) {
            return Err(Error::NoRoomForNotes);
        }
        let room = notes.end..notes.end + BOOT_INFO_ROOM;
        let [start, len] = [room.start, BOOT_INFO_ROOM].map(|pages| pages as u64 * PAGE_SIZE);
        if !is_all(memory_map.clone(), MEMORY_TYPE_BOOT_DATA, start, len) {
            return Err(Error::NoPlace);
        }
        let low = both(usable(memory_map), free).find_map(|range| {
            let start = range.start.max(1);
            (start + LOW_PAGES <= range.end.min(LOW_END)).then_some(start..start + LOW_PAGES)
        });
        Ok(Self {
            frames,
            notes,
            room,
            low,
        })
    }
}

/// The first pages of the type `memory_type`, as far as they are next to each
/// other.
fn first_of(
    memory_map: impl Iterator<Item = EfiMemoryDescriptor>,
    memory_type: u32,
) -> Option<Range<usize>> {
    let mut ranges = memory_map
        .filter(|range| range.memory_type == memory_type)
        .map(|range| pages(&range));
    let first = ranges.next()?;
    Some(ranges.fold(first, |all, next| match all.end == next.start {
        true => all.start..next.end,
        false => all,
    }))
}

/// What is in one of the ranges in `some` and in one of those in `others`.
/// Both are in order and no two of the same overlap.
pub fn both(
    some: impl Iterator<Item = Range<usize>> + Clone,
    others: impl Iterator<Item = Range<usize>> + Clone,
) -> impl Iterator<Item = Range<usize>> + Clone {
    let (mut some, mut others) = (some.peekable(), others.peekable());
    core::iter::from_fn(move || loop {
        let (one, other) = (some.peek()?.clone(), others.peek()?.clone());
        // The one that goes on may be in the next of the others, too.
        match one.end <= other.end {
            true => some.next(),
            false => others.next(),
        };
        let shared = one.start.max(other.start)..one.end.min(other.end);
        if !shared.is_empty() {
            return Some(shared);
        }
    })
}

/// Where a kernel that has `note_size` bytes to note on a frame puts its
/// notes with `behind` pages behind them, by page number, if there is a place
/// for them.
pub fn place_for_notes(
    memory_map: impl Iterator<Item = EfiMemoryDescriptor> + Clone,
    note_size: usize,
    behind: usize,
) -> Option<Range<usize>> {
    let memory_map = in_reach(memory_map);
    let frames = frames(memory_map.clone());
    first_long_enough(usable(memory_map), &frames, note_size, behind)
}

fn first_long_enough(
    mut usable: impl Iterator<Item = Range<usize>>,
    frames: &Runs,
    note_size: usize,
    behind: usize,
) -> Option<Range<usize>> {
    let wanted = pages_for_notes(frames, note_size) + behind;
    let range = usable.find(|range| range.len() >= wanted)?;
    Some(range.start..range.start + wanted)
}

fn pages_for_notes(frames: &Runs, note_size: usize) -> usize {
    (frames.frames() * note_size).div_ceil(PAGE_SIZE as usize)
}

fn frames(memory_map: impl Iterator<Item = EfiMemoryDescriptor> + Clone) -> Runs {
    let ram = memory_map.filter(|range| memory_type_is_ram(range.memory_type));
    Runs::of(ram.map(|range| pages(&range)))
}

/// The pages of `memory_map` that a kernel may use, by number.
pub fn usable(
    memory_map: impl Iterator<Item = EfiMemoryDescriptor> + Clone,
) -> impl Iterator<Item = Range<usize>> + Clone {
    memory_map
        .filter(EfiMemoryDescriptor::is_usable)
        .map(|range| pages(&range))
}

/// The ranges of `memory_map` as far as they lie below [`RAM_END`].
pub fn in_reach(
    memory_map: impl Iterator<Item = EfiMemoryDescriptor> + Clone,
) -> impl Iterator<Item = EfiMemoryDescriptor> + Clone {
    memory_map.filter_map(|mut range| {
        let len = range.end().min(RAM_END).checked_sub(range.physical_start)?;
        range.page_count = len / PAGE_SIZE;
        Some(range)
    })
}

fn pages(range: &EfiMemoryDescriptor) -> Range<usize> {
    let page = |address: u64| (address / PAGE_SIZE) as usize;
    page(range.physical_start)..page(range.end())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        MEMORY_TYPE_INTERRUPT_TABLES, MEMORY_TYPE_KERNEL_IMAGE,
        UEFI_MEMORY_TYPE_CONVENTIONAL as FREE, UEFI_MEMORY_TYPE_RESERVED as RESERVED,
    };

    fn map(ranges: &[(u32, Range<u64>)]) -> impl Iterator<Item = EfiMemoryDescriptor> + Clone + '_ {
        ranges
            .iter()
            .map(|(memory_type, pages)| EfiMemoryDescriptor {
                memory_type: *memory_type,
                physical_start: pages.start * PAGE_SIZE,
                page_count: pages.end - pages.start,
                ..Default::default()
            })
    }

    fn layout(ranges: &[(u32, Range<u64>)]) -> Result<Layout, Error> {
        Layout::of(map(ranges))
    }

    #[test]
    fn takes_the_first_range_that_is_long_enough() {
        // 0x8000 frames take 0x80 pages, with 0x100 behind them.
        let found = layout(&[
            (RESERVED, 0..1),
            (FREE, 0x1000..0x117f),
            (MEMORY_TYPE_KERNEL_IMAGE, 0x117f..0x2000),
            (FREE, 0x2000..0x9000),
        ]);
        assert_eq!(
            found,
            Ok(Layout {
                frames: Runs::of(core::iter::once(0x1000..0x9000)),
                notes: 0x2000..0x2080,
                room: 0x2080..0x2180,
                low: None,
            })
        );
    }

    #[test]
    fn does_without_the_room_behind_the_notes() {
        let found = layout(&[
            (FREE, 0x1000..0x107f),
            (MEMORY_TYPE_KERNEL_IMAGE, 0x107f..0x8000),
            (FREE, 0x8000..0x8171),
        ]);
        let found = found.unwrap();
        assert_eq!(found.notes, 0x1000..0x1072);
        assert!(found.room.is_empty());
    }

    #[test]
    fn notes_neither_wide_holes_nor_what_is_out_of_reach() {
        const TIB: u64 = 1 << 28;
        let end = RAM_END / PAGE_SIZE;
        // A page of notes for each of the two pieces in reach.
        let found = layout(&[
            (FREE, 8 * TIB..8 * TIB + 0x100),
            (FREE, end - 0x100..end + 0x9000),
            (FREE, end + TIB..end + 2 * TIB),
        ]);
        assert_eq!(
            found,
            Ok(Layout {
                frames: Runs::of(
                    [8 * TIB..8 * TIB + 0x100, end - 0x100..end]
                        .map(|run| run.start as usize..run.end as usize)
                        .into_iter()
                ),
                notes: 8 * TIB as usize..8 * TIB as usize + 2,
                room: 8 * TIB as usize + 2..8 * TIB as usize + 2,
                low: None,
            })
        );
    }

    #[test]
    fn tells_whether_a_piece_is_of_one_type() {
        const TABLES: u32 = MEMORY_TYPE_INTERRUPT_TABLES;
        let pages = [(TABLES, 1..3), (FREE, 3..4), (TABLES, 4..5), (TABLES, 5..6)];
        let is_table = |address, len| is_all(map(&pages), TABLES, address, len);
        assert!(is_table(0x1000, 0x2000));
        assert!(is_table(0x1800, 0x1800));
        assert!(!is_table(0x1000, 0x2001));
        assert!(!is_table(0x0, 0x1000));
        assert!(!is_table(0x0, 0x2000));
        assert!(!is_table(0x3000, 0x1000));
        // Two ranges, one after the other.
        assert!(is_table(0x4800, 0x1800));
        assert!(!is_table(0x4800, 0x1801));
        assert!(!is_table(0x6000, 1));
        assert!(!is_table(0x1000, u64::MAX));

        let is_ram = |address, len| is_ram(map(&pages), address, len);
        assert!(is_ram(0x1000, 0x5000));
        assert!(!is_ram(0x1000, 0x5001));
        assert!(!is_ram(0, 0x1000));
    }

    /// A machine of 0x8000 frames that was another kernel's, whose notes end at
    /// the page `end`, with room for boot information in the 0x100 up to
    /// `room_end`.
    fn left(end: u64, room_end: u64) -> [(u32, Range<u64>); 6] {
        [
            (FREE, 0..0x90),
            (RESERVED, 0x90..0x100),
            (FREE, 0x100..0x1000),
            (MEMORY_TYPE_FRAME_NOTES, 0x1000..end),
            (MEMORY_TYPE_BOOT_DATA, end..room_end),
            (FREE, room_end..0x8000),
        ]
    }

    #[test]
    fn goes_on_in_the_place_of_the_last_kernel() {
        let after =
            |ranges: &[_], free: &[Range<usize>]| Layout::after(map(ranges), free.iter().cloned());
        let free = [0..3, 5..8, 0x8b..0x101, 0x2000..0x8000];
        // All of the place, though 0x80 pages would do.
        let found = after(&left(0x1090, 0x1190), &free).unwrap();
        assert_eq!(found.notes, 0x1000..0x1090);
        assert_eq!(found.room, 0x1090..0x1190);
        assert_eq!(found.low, Some(0x8b..0x8f));
        assert_eq!(found.frames.frames(), 0x8000);
        // In two lines of the map.
        let mut split = left(0x1090, 0x1190).to_vec();
        split[3].1.end = 0x1040;
        split.insert(4, (MEMORY_TYPE_FRAME_NOTES, 0x1040..0x1090));
        assert_eq!(after(&split, &free), Ok(found));

        let low = |free: &[_]| after(&left(0x1080, 0x1180), free).unwrap().low;
        assert_eq!(low(&[0..4, 0x8d..0x100]), None);
        assert_eq!(low(&[0..5, 9..12]), Some(1..5));

        let why = |end, room_end| after(&left(end, room_end), &free).unwrap_err();
        assert_eq!(why(0x107f, 0x117f), Error::NoRoomForNotes);
        assert_eq!(why(0x1080, 0x117f), Error::NoPlace);
        assert_eq!(after(&[(FREE, 0..0x8000)], &free), Err(Error::NoPlace));
    }

    #[test]
    fn finds_what_two_lists_share() {
        let shared = |some: &[Range<usize>], others: &[Range<usize>]| {
            let found: std::vec::Vec<_> =
                both(some.iter().cloned(), others.iter().cloned()).collect();
            found
        };
        let some = [0..4, 4..8, 10..20];
        let others = [2..5, 7..11, 12..13, 19..30];
        let wanted = [2..4, 4..5, 7..8, 10..11, 12..13, 19..20];
        assert_eq!(shared(&some, &others), wanted);
        assert_eq!(shared(&others, &some), wanted);
        assert_eq!(shared(&some, &[]), []);
    }

    #[test]
    fn fails_without_room() {
        assert_eq!(layout(&[(RESERVED, 0..9)]), Err(Error::NoRam));
        let pieces = [(FREE, 0..0x7f), (FREE, 0x7f81..0x8000)];
        assert_eq!(layout(&pieces), Err(Error::NoRoomForNotes));
    }

    #[test]
    fn keeps_low_pages_beside_the_notes() {
        let low = |ranges: &[(u32, Range<u64>)]| layout(ranges).unwrap().low;
        // Not the first page, and not where the notes are.
        assert_eq!(low(&[(FREE, 0..0x9f)]), Some(1..5));
        assert_eq!(low(&[(FREE, 0x10..0x9f)]), Some(0x11..0x15));
        assert_eq!(low(&[(FREE, 0..4), (FREE, 0x50..0x9f)]), Some(0x50..0x54));
        // Nor where the room behind them is, which is longer than all of it.
        assert_eq!(low(&[(FREE, 0..0x200)]), None);
        assert_eq!(low(&[(FREE, 0..8), (FREE, 0x10..0x200)]), Some(1..5));
        assert_eq!(low(&[(FREE, 0x9e..0xa0), (FREE, 0x100..0x200)]), None);
    }
}
