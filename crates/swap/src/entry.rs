//! What stands for a page that is out: its area and its slot there.

/// How many areas there can be. The entry has room for 32 kinds; the two
/// above these are left for pages that go elsewhere than a disk.
pub const AREAS: usize = 30;
/// How many slots an area can have: 512 GiB of pages.
pub const SLOTS: u32 = 1 << 27;

const AREA_SHIFT: u32 = 27;
const SLOT_MASK: u32 = SLOTS - 1;

/// A page's place in swap: an area and a slot of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Entry {
    raw: u32,
}

/// In a last-level page table entry: not present to the CPU on either
/// architecture, as bit 0 is clear, and not empty.
const PTE_MARK: u64 = 1 << 1;
/// The slot sits where a frame's address would, clear of the bits that
/// mark a page as present, or as `PROT_NONE` on `x86_64` (bit 9).
const PTE_SLOT_SHIFT: u32 = 12;
/// The area sits above the address, in bits that no CPU of either
/// architecture looks at in an entry that is not present.
const PTE_AREA_SHIFT: u32 = 52;
const PTE_AREA_MASK: u64 = 0x1f << PTE_AREA_SHIFT;
/// The accessed and dirty bits of `x86_64`, which some CPUs set in an entry
/// that is not present, as Linux knows of Xeon Phi: an entry holds nothing
/// there, and they mean nothing in one.
const PTE_SET_BY_CPU: u64 = 1 << 5 | 1 << 6;
const PTE_KNOWN: u64 = PTE_MARK | PTE_AREA_MASK | ((SLOT_MASK as u64) << PTE_SLOT_SHIFT);

impl Entry {
    pub const fn new(area: usize, slot: u32) -> Entry {
        assert!(area < AREAS && slot < SLOTS);
        Entry {
            raw: (area as u32) << AREA_SHIFT | slot,
        }
    }

    pub const fn area(self) -> usize {
        (self.raw >> AREA_SHIFT) as usize
    }

    pub const fn slot(self) -> u32 {
        self.raw & SLOT_MASK
    }

    /// The entry and the one after it, if that is in the same area.
    pub const fn next(self) -> Option<Entry> {
        match self.slot() + 1 {
            SLOTS => None,
            slot => Some(Entry::new(self.area(), slot)),
        }
    }

    /// What a frame notes of the slot it has: never 0.
    pub const fn note(self) -> u32 {
        self.raw + 1
    }

    /// The entry a frame noted, or `None` for 0.
    pub const fn from_note(note: u32) -> Option<Entry> {
        match note {
            0 => None,
            note => Some(Entry { raw: note - 1 }),
        }
    }

    /// The page table entry that stands for it.
    pub const fn pte(self) -> u64 {
        PTE_MARK | (self.area() as u64) << PTE_AREA_SHIFT | (self.slot() as u64) << PTE_SLOT_SHIFT
    }

    /// The entry a page table entry stands for, if it is one: not present
    /// and marked so.
    pub const fn from_pte(pte: u64) -> Option<Entry> {
        let pte = pte & !PTE_SET_BY_CPU;
        if pte & 1 != 0 || pte & PTE_MARK == 0 || pte & !PTE_KNOWN != 0 {
            return None;
        }
        let area = ((pte & PTE_AREA_MASK) >> PTE_AREA_SHIFT) as usize;
        if area >= AREAS {
            return None;
        }
        Some(Entry::new(area, (pte >> PTE_SLOT_SHIFT) as u32 & SLOT_MASK))
    }
}
