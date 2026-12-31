//! From an address that a program in the guest uses to one of the guest's
//! memory, through the guest's own page tables. The CPU does so by itself, but
//! when the kernel stands in for an instruction it has to go the same way.

use crate::control::{Control, CR0_PG, CR0_WP, CR4_PAE, CR4_PSE, CR4_SMAP, CR4_SMEP, EFER_NXE};

const PRESENT: u64 = 1 << 0;
const WRITABLE: u64 = 1 << 1;
const USER: u64 = 1 << 2;
const ACCESSED: u64 = 1 << 5;
const DIRTY: u64 = 1 << 6;
/// The entry leads to a page and not to another table.
const IS_PAGE: u64 = 1 << 7;
const NO_CODE: u64 = 1 << 63;
/// Where the next table or the page is.
const TABLE: u64 = 0x000f_ffff_ffff_f000;

/// The error code of a page fault.
const OF_PROTECTION: u32 = 1 << 0;
const OF_WRITE: u32 = 1 << 1;
const OF_PROGRAM: u32 = 1 << 2;
const OF_RESERVED: u32 = 1 << 3;
const OF_CODE: u32 = 1 << 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Read,
    Write,
    /// The bytes of an instruction.
    Code,
}

/// Who wants to do what.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Access {
    pub kind: Kind,
    /// Of a program of the guest, at the last privilege level.
    pub is_program: bool,
    /// `RFLAGS.AC`, with which the guest's kernel reads its programs' memory
    /// despite `CR4.SMAP`.
    pub reaches_programs: bool,
}

/// The memory of the guest, where the tables are.
pub trait Tables {
    /// The tables are where the guest has no memory, or its owner lost it.
    type Error;

    /// The entry at `at`, of eight bytes if `is_wide` and otherwise of four.
    fn read(&mut self, at: u64, is_wide: bool) -> Result<u64, Self::Error>;

    /// Makes `old` there `new`, in one step. `false` if another is there.
    fn replace(&mut self, at: u64, is_wide: bool, old: u64, new: u64) -> Result<bool, Self::Error>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found {
    /// The address in the guest's memory.
    At(u64),
    /// A page fault with this error code.
    Fault(u32),
    /// Another CPU of the guest changed a table meanwhile. The guest tries
    /// again.
    Changed,
}

/// One level of the tables.
#[derive(Clone, Copy)]
struct Level {
    /// The bits of an address below those that this level looks at.
    shift: u32,
    /// How many it looks at.
    bits: u32,
    can_be_page: bool,
    /// Its entries have no rights and no marks.
    is_bare: bool,
}

const fn level(shift: u32, bits: u32, can_be_page: bool) -> Level {
    Level {
        shift,
        bits,
        can_be_page,
        is_bare: bits == 2,
    }
}

const LONG: [Level; 4] = [
    level(39, 9, false),
    level(30, 9, true),
    level(21, 9, true),
    level(12, 9, true),
];
/// The first is four entries, which the CPU loads with `CR3`.
const EXTENDED: [Level; 3] = [level(30, 2, false), level(21, 9, true), level(12, 9, true)];
const SHORT: [Level; 2] = [level(22, 10, true), level(12, 10, true)];

/// Where `address` is. `address_bits` are those of an address of the guest's
/// memory.
pub fn walk<T: Tables>(
    control: &Control,
    address_bits: u32,
    address: u64,
    access: Access,
    tables: &mut T,
) -> Result<Found, T::Error> {
    if control.cr0 & CR0_PG == 0 {
        return Ok(Found::At(address as u32 as u64));
    }
    let format = Format::new(control, address_bits);
    let (levels, mut table, address): (&[Level], u64, u64) = match (format.is_long, format.is_wide)
    {
        (true, _) => (&LONG, control.cr3 & TABLE, address),
        (false, true) => (&EXTENDED, control.cr3 & 0xffff_ffe0, address as u32 as u64),
        (false, false) => (&SHORT, control.cr3 & 0xffff_f000, address as u32 as u64),
    };
    let error = format.error(access);
    // Where each entry was and what was in it, to mark them in the end.
    let mut seen = [(0, 0); LONG.len()];
    let mut rights = Rights {
        bits: WRITABLE | USER,
        is_code: true,
    };
    for (depth, level) in levels.iter().enumerate() {
        let index = address >> level.shift & ((1 << level.bits) - 1);
        let at = table + index * if format.is_wide { 8 } else { 4 };
        let entry = tables.read(at, format.is_wide)?;
        seen[depth] = (at, entry);
        if entry & PRESENT == 0 {
            return Ok(Found::Fault(error));
        }
        if entry & format.reserved(level, entry) != 0 {
            return Ok(Found::Fault(error | OF_PROTECTION | OF_RESERVED));
        }
        if !level.is_bare {
            rights.bits &= entry;
            rights.is_code &= entry & NO_CODE == 0;
        }
        if !format.is_page(level, entry) {
            table = entry & TABLE;
            continue;
        }
        if !rights.allow(control, access) {
            return Ok(Found::Fault(error | OF_PROTECTION));
        }
        for (at_depth, (at, old)) in seen[..=depth].iter().enumerate() {
            let is_dirty = at_depth == depth && access.kind == Kind::Write;
            let new = match levels[at_depth].is_bare {
                true => *old,
                false => old | ACCESSED | if is_dirty { DIRTY } else { 0 },
            };
            if new != *old && !tables.replace(*at, format.is_wide, *old, new)? {
                return Ok(Found::Changed);
            }
        }
        let offset = (1 << level.shift) - 1;
        let mut start = entry & TABLE & !offset;
        if !format.is_wide && level.shift > 12 {
            // Pages of 4 MiB have eight more bits of their address further down.
            start |= (entry >> 13 & 0xff) << 32;
        }
        return Ok(Found::At(start | address & offset));
    }
    unreachable!("the last level has pages")
}

/// What the bits of an entry mean.
struct Format {
    address_bits: u32,
    is_long: bool,
    is_wide: bool,
    has_large_pages: bool,
    has_no_code: bool,
    guards_programs: bool,
}

impl Format {
    fn new(control: &Control, address_bits: u32) -> Format {
        let is_wide = control.cr4 & CR4_PAE != 0;
        Format {
            address_bits,
            is_long: control.has_long_mode(),
            is_wide,
            has_large_pages: is_wide || control.cr4 & CR4_PSE != 0,
            has_no_code: is_wide && control.efer & EFER_NXE != 0,
            guards_programs: control.cr4 & CR4_SMEP != 0,
        }
    }

    fn error(&self, access: Access) -> u32 {
        let program = if access.is_program { OF_PROGRAM } else { 0 };
        program
            | match access.kind {
                Kind::Read => 0,
                Kind::Write => OF_WRITE,
                Kind::Code if self.has_no_code || self.guards_programs => OF_CODE,
                Kind::Code => 0,
            }
    }

    fn is_page(&self, level: &Level, entry: u64) -> bool {
        let is_large = level.can_be_page && self.has_large_pages && entry & IS_PAGE != 0;
        level.shift == 12 || is_large
    }

    /// The bits of `entry` that have to be 0.
    fn reserved(&self, level: &Level, entry: u64) -> u64 {
        let is_large = level.shift > 12 && self.is_page(level, entry);
        if !self.is_wide {
            return if is_large { 1 << 21 } else { 0 };
        }
        let end = if self.is_long { 52 } else { 63 };
        let address = (1 << end) - (1 << self.address_bits);
        let no_code = if self.has_no_code && !level.is_bare {
            0
        } else {
            NO_CODE
        };
        let of_kind = match is_large {
            // Bit 12 is about caches.
            true => (1 << level.shift) - (1 << 13),
            false if level.is_bare => 0b1_1110_0110,
            false if !level.can_be_page => IS_PAGE,
            false => 0,
        };
        address | no_code | of_kind
    }
}

/// What all entries on the way allow.
struct Rights {
    bits: u64,
    is_code: bool,
}

impl Rights {
    fn allow(&self, control: &Control, access: Access) -> bool {
        let is_programs = self.bits & USER != 0;
        let is_writable = self.bits & WRITABLE != 0;
        let is_on = |bit: u64| control.cr4 & bit != 0;
        if access.is_program {
            return is_programs
                && match access.kind {
                    Kind::Read => true,
                    Kind::Write => is_writable,
                    Kind::Code => self.is_code,
                };
        }
        let reaches = !is_programs || !is_on(CR4_SMAP) || access.reaches_programs;
        match access.kind {
            Kind::Read => reaches,
            Kind::Write => reaches && (is_writable || control.cr0 & CR0_WP == 0),
            Kind::Code => self.is_code && !(is_programs && is_on(CR4_SMEP)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::{CR0_PE, EFER_LMA, EFER_LME};
    use std::collections::BTreeMap;

    const BITS: u32 = 40;
    const READ: Access = Access {
        kind: Kind::Read,
        is_program: false,
        reaches_programs: false,
    };
    const WRITE: Access = Access {
        kind: Kind::Write,
        ..READ
    };
    const CODE: Access = Access {
        kind: Kind::Code,
        ..READ
    };
    const ALL: u64 = PRESENT | WRITABLE | USER;

    /// The entries by where they are, and whether another CPU is at them too.
    #[derive(Default)]
    struct Memory {
        entries: BTreeMap<u64, u64>,
        is_busy: bool,
    }

    impl Tables for Memory {
        type Error = u64;

        fn read(&mut self, at: u64, _: bool) -> Result<u64, u64> {
            self.entries.get(&at).copied().ok_or(at)
        }

        fn replace(&mut self, at: u64, is_wide: bool, old: u64, new: u64) -> Result<bool, u64> {
            assert!(is_wide || new >> 32 == 0);
            assert_eq!(self.entries.insert(at, new), Some(old));
            Ok(!self.is_busy)
        }
    }

    fn memory<const N: usize>(entries: [(u64, u64); N]) -> Memory {
        Memory {
            entries: entries.into(),
            is_busy: false,
        }
    }

    fn long() -> Control {
        Control {
            cr0: CR0_PE | CR0_PG | CR0_WP,
            cr3: 0x1000,
            cr4: CR4_PAE,
            efer: EFER_LME | EFER_LMA | EFER_NXE,
        }
    }

    /// The page 0x5000 at 0x8080604000, by one entry in each table.
    const ADDRESS: u64 = 0x80_8060_4000;

    fn four_levels(last: u64) -> Memory {
        memory([
            (0x1008, 0x2000 | ALL),
            (0x2010, 0x3000 | ALL),
            (0x3018, 0x4000 | ALL),
            (0x4020, 0x5000 | last),
        ])
    }

    #[test]
    fn four_levels_lead_to_a_page() {
        let find = |access: Access, tables: &mut Memory| {
            walk(&long(), BITS, ADDRESS + 0x123, access, tables).unwrap()
        };
        let mut tables = four_levels(ALL);
        assert_eq!(find(READ, &mut tables), Found::At(0x5123));
        let marks = |tables: &Memory| -> std::vec::Vec<u64> {
            tables.entries.values().map(|entry| entry & 0xfff).collect()
        };
        assert_eq!(marks(&tables), [ALL | ACCESSED; 4]);
        assert_eq!(find(WRITE, &mut tables), Found::At(0x5123));
        let used = ALL | ACCESSED;
        assert_eq!(marks(&tables), [used, used, used, used | DIRTY]);
        // Nothing to mark, so nobody can be in the way.
        tables.is_busy = true;
        assert_eq!(find(WRITE, &mut tables), Found::At(0x5123));
        let mut busy = four_levels(ALL);
        busy.is_busy = true;
        assert_eq!(find(READ, &mut busy), Found::Changed);
        // The tables are where there is no memory.
        busy.entries.remove(&0x3018);
        assert_eq!(walk(&long(), BITS, ADDRESS, READ, &mut busy), Err(0x3018));
    }

    #[test]
    fn large_pages_end_the_way_early() {
        let large = IS_PAGE | ALL;
        let mut tables = memory([
            (0x1008, 0x2000 | ALL),
            (0x2010, 0x40_0000_0000 | large),
            (0x2018, 0x3000 | ALL),
            (0x3000, 0x20_0000 | 1 << 12 | large),
            (0x3008, 0x20_2000 | large),
        ]);
        let mut find = |address| walk(&long(), BITS, address, READ, &mut tables).unwrap();
        assert_eq!(find(ADDRESS), Found::At(0x40_0060_4000));
        assert_eq!(find(0x80_c001_2345), Found::At(0x21_2345));
        let wrong = Found::Fault(OF_PROTECTION | OF_RESERVED);
        assert_eq!(find(0x80_c020_0000), wrong);
    }

    #[test]
    fn two_and_three_levels() {
        let short = Control {
            cr0: CR0_PE | CR0_PG,
            cr3: 0x1018,
            cr4: 0,
            efer: 0,
        };
        let mut tables = memory([
            (0x1004, 0x2000 | IS_PAGE | ALL),
            (0x2008, 0x7000 | ALL),
            // Above 4 GiB.
            (0x1008, 0x0040_0000 | 3 << 13 | IS_PAGE | ALL),
            (0x100c, 0x0060_0000 | IS_PAGE | ALL),
        ]);
        let mut find = |cr4: u64, address: u64| {
            let control = Control { cr4, ..short };
            walk(&control, BITS, address, READ, &mut tables)
        };
        // Without large pages the bit means nothing. Addresses have 32 bits.
        assert_eq!(find(0, 0x40_2abc), Ok(Found::At(0x7abc)));
        assert_eq!(find(0, 0xffff_0000_0040_2abc), Ok(Found::At(0x7abc)));
        assert_eq!(find(CR4_PSE, 0x81_2345), Ok(Found::At(0x3_0041_2345)));
        let wrong = Found::Fault(OF_PROTECTION | OF_RESERVED);
        assert_eq!(find(CR4_PSE, 0xc0_0000), Ok(wrong));

        let extended = Control {
            cr3: 0x1020,
            cr4: CR4_PAE,
            ..short
        };
        let mut tables = memory([
            (0x1028, 0x2000 | PRESENT),
            (0x1030, 0x2000 | ALL),
            (0x2008, 0x3000 | ALL),
            (0x3010, 0x12_3456_7000 | ALL),
            (0x3018, NO_CODE | ALL),
            (0x3020, 1 << 40 | ALL),
            (0x2010, 0x8000_0000 | IS_PAGE | ALL),
        ]);
        let mut find = |address: u64| walk(&extended, BITS, address, READ, &mut tables).unwrap();
        assert_eq!(find(0x4020_2abc), Found::At(0x12_3456_7abc));
        assert_eq!(find(0x4040_2abc), Found::At(0x8000_2abc));
        // Rights in the first table, no NX in EFER, and too long an address.
        assert_eq!(find(0x8020_2000), wrong);
        assert_eq!(find(0x4020_3000), wrong);
        assert_eq!(find(0x4020_4000), wrong);
        assert_eq!(tables.entries[&0x1028], 0x2000 | PRESENT);

        let real = Control::default();
        let mut none = Memory::default();
        let found = walk(&real, BITS, 0xf_fff0, WRITE, &mut none);
        assert_eq!(found, Ok(Found::At(0xf_fff0)));
    }

    #[test]
    fn faults_say_why() {
        let program = |access: Access| Access {
            is_program: true,
            ..access
        };
        let reaching = Access {
            reaches_programs: true,
            ..WRITE
        };
        let guards = CR4_PAE | CR4_SMEP | CR4_SMAP;
        let kernels = PRESENT | WRITABLE;
        let fine = Found::At(0x5000);
        for (last, cr4, access, wanted) in [
            (0, CR4_PAE, READ, Found::Fault(0)),
            (0, CR4_PAE, program(WRITE), Found::Fault(0b110)),
            (0, CR4_PAE, CODE, Found::Fault(0b1_0000)),
            (PRESENT | USER, CR4_PAE, WRITE, Found::Fault(0b11)),
            (PRESENT | USER, CR4_PAE, program(WRITE), Found::Fault(0b111)),
            (PRESENT | USER, CR4_PAE, program(READ), fine),
            (kernels, CR4_PAE, program(READ), Found::Fault(0b101)),
            (kernels, guards, WRITE, fine),
            (NO_CODE | ALL, CR4_PAE, CODE, Found::Fault(0b1_0001)),
            (
                NO_CODE | ALL,
                CR4_PAE,
                program(CODE),
                Found::Fault(0b1_0101),
            ),
            (NO_CODE | ALL, CR4_PAE, program(READ), fine),
            (ALL, CR4_PAE, CODE, fine),
            (ALL, guards, CODE, Found::Fault(0b1_0001)),
            (ALL, guards, program(CODE), fine),
            (ALL, guards, READ, Found::Fault(0b1)),
            (ALL, guards, WRITE, Found::Fault(0b11)),
            (ALL, guards, reaching, fine),
            (ALL, guards, program(READ), fine),
            // Bits that nobody uses in 64 bits, and one of an address.
            (1 << 55 | ALL, CR4_PAE, READ, fine),
            (1 << 45 | ALL, CR4_PAE, READ, Found::Fault(0b1001)),
        ] {
            let control = Control { cr4, ..long() };
            let found = walk(&control, BITS, ADDRESS, access, &mut four_levels(last));
            assert_eq!(found, Ok(wanted), "{last:#x} {cr4:#x} {access:?}");
        }
        let unguarded = Control {
            cr0: CR0_PE | CR0_PG,
            ..long()
        };
        let tables = &mut four_levels(PRESENT);
        let found = walk(&unguarded, BITS, ADDRESS, WRITE, tables);
        assert_eq!(found, Ok(fine));
        // One entry above without a right is enough.
        let mut tables = four_levels(ALL);
        tables.entries.insert(0x2010, 0x3000 | kernels);
        let found = walk(&long(), BITS, ADDRESS, program(READ), &mut tables);
        assert_eq!(found, Ok(Found::Fault(0b101)));
    }
}
