//! Where a kernel puts what it needs before it can allocate memory. Who
//! starts one can ask the same of the memory map that it is about to pass on.

use core::ops::Range;

use ram::Runs;

use crate::{memory_type_is_ram, EfiMemoryDescriptor, PAGE_SIZE, RAM_END};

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
}

/// Whether all of the `len` bytes at `address` are memory of the type
/// `memory_type` in `memory_map`, which is in the order of the addresses.
pub fn is_all(
    memory_map: impl Iterator<Item = EfiMemoryDescriptor>,
    memory_type: u32,
    address: u64,
    len: u64,
) -> bool {
    let Some(end) = address.checked_add(len) else {
        return false;
    };
    let mut at = address;
    for range in memory_map.filter(|range| range.memory_type == memory_type) {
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
    let wanted = (frames.frames() * note_size).div_ceil(PAGE_SIZE as usize) + behind;
    let range = usable.find(|range| range.len() >= wanted)?;
    Some(range.start..range.start + wanted)
}

fn frames(memory_map: impl Iterator<Item = EfiMemoryDescriptor> + Clone) -> Runs {
    let ram = memory_map.filter(|range| memory_type_is_ram(range.memory_type));
    Runs::of(ram.map(|range| pages(&range)))
}

fn usable(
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

    fn layout(ranges: &[(u32, Range<u64>)]) -> Result<Layout, Error> {
        Layout::of(
            ranges
                .iter()
                .map(|(memory_type, pages)| EfiMemoryDescriptor {
                    memory_type: *memory_type,
                    physical_start: pages.start * PAGE_SIZE,
                    page_count: pages.end - pages.start,
                    ..Default::default()
                }),
        )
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
        let is_table = |address, len| {
            let ranges = pages
                .iter()
                .map(|(memory_type, pages)| EfiMemoryDescriptor {
                    memory_type: *memory_type,
                    physical_start: pages.start * PAGE_SIZE,
                    page_count: pages.end - pages.start,
                    ..Default::default()
                });
            is_all(ranges, TABLES, address, len)
        };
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
