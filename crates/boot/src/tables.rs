//! Builds the page tables that a kernel starts on: four levels from scratch,
//! whoever hands out the frames for them.

use core::ops::Range;

use crate::{memory_type_is_ram, EfiMemoryDescriptor, PAGE_SIZE};

const ROOT_LEVEL: usize = 4;

#[derive(Clone, Copy)]
pub struct Access {
    pub writable: bool,
    pub executable: bool,
}

impl Access {
    pub const DATA: Self = Self {
        writable: true,
        executable: false,
    };
    /// The identity map only runs the last instructions before the kernel.
    pub const STUB: Self = Self {
        writable: false,
        executable: true,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    OutOfMemory,
    AlreadyMapped,
    Unaligned,
}

/// Where the tables are, by physical address.
pub trait Frames {
    /// A frame of zeros for a table.
    fn allocate(&mut self) -> Option<u64>;
    fn read(&self, table: u64, index: usize) -> u64;
    fn write(&mut self, table: u64, index: usize, entry: u64);
}

/// What the bits of an entry mean to a CPU.
pub trait Format {
    fn table_entry(table: u64) -> u64;
    /// An entry at `level` that maps `phys`, of the kernel's half.
    fn leaf_entry(phys: u64, level: usize, access: Access) -> u64;
    fn is_present(entry: u64) -> bool;
    /// Whether an entry at `level` leads to a table.
    fn is_table(entry: u64, level: usize) -> bool;
    fn address(entry: u64) -> u64;
}

/// The format of the CPU that this is compiled for.
#[cfg(target_arch = "aarch64")]
pub type Native = Aarch64;
#[cfg(target_arch = "x86_64")]
pub type Native = X86_64;

pub struct Aarch64;

/// `MAIR_EL1`: what the attribute indexes of the kernel's tables stand for.
/// The first is normal write-back memory, the second Device-nGnRE and the
/// third normal uncached memory.
pub const AARCH64_MAIR: u64 = 0xff | 0x04 << 8 | 0x44 << 16;

/// `TCR_EL1` for the tables, by `ID_AA64MMFR0_EL1`, which says how many bits
/// physical addresses have: 48-bit halves, 4 KiB granules, and walks through
/// the caches that all CPUs share.
pub const fn aarch64_tcr(mmfr0: u64) -> u64 {
    const T0SZ: u64 = 16;
    const T1SZ: u64 = 16 << 16;
    const IRGN0_WBWA: u64 = 0b01 << 8;
    const ORGN0_WBWA: u64 = 0b01 << 10;
    const SH0_INNER: u64 = 0b11 << 12;
    const TG0_4K: u64 = 0b00 << 14;
    const IRGN1_WBWA: u64 = 0b01 << 24;
    const ORGN1_WBWA: u64 = 0b01 << 26;
    const SH1_INNER: u64 = 0b11 << 28;
    const TG1_4K: u64 = 0b10 << 30;
    const IPS_SHIFT: u64 = 32;
    /// The highest PARange the 48-bit descriptor format can express.
    const PA_RANGE_48_BITS: u64 = 0b101;
    let range = mmfr0 & 0xf;
    let range = match range > PA_RANGE_48_BITS {
        true => PA_RANGE_48_BITS,
        false => range,
    };
    T0SZ | T1SZ
        | IRGN0_WBWA
        | ORGN0_WBWA
        | SH0_INNER
        | TG0_4K
        | IRGN1_WBWA
        | ORGN1_WBWA
        | SH1_INNER
        | TG1_4K
        | range << IPS_SHIFT
}

impl Aarch64 {
    const VALID: u64 = 1 << 0;
    const TABLE_OR_PAGE: u64 = 1 << 1;
    const ATTR_INDEX_NORMAL: u64 = 0 << 2;
    const AP_READ_ONLY: u64 = 1 << 7;
    const SH_INNER: u64 = 0b11 << 8;
    const ACCESS_FLAG: u64 = 1 << 10;
    const PXN: u64 = 1 << 53;
    const UXN: u64 = 1 << 54;
    const ADDRESS_MASK: u64 = 0x0000_ffff_ffff_f000;
}

impl Format for Aarch64 {
    fn table_entry(table: u64) -> u64 {
        table | Self::VALID | Self::TABLE_OR_PAGE
    }

    fn leaf_entry(phys: u64, level: usize, access: Access) -> u64 {
        let mut entry = phys
            | Self::VALID
            | Self::ATTR_INDEX_NORMAL
            | Self::SH_INNER
            | Self::ACCESS_FLAG
            | Self::UXN;
        if level == 1 {
            entry |= Self::TABLE_OR_PAGE;
        }
        if !access.writable {
            entry |= Self::AP_READ_ONLY;
        }
        if !access.executable {
            entry |= Self::PXN;
        }
        entry
    }

    fn is_present(entry: u64) -> bool {
        entry & Self::VALID != 0
    }

    fn is_table(entry: u64, level: usize) -> bool {
        Self::is_present(entry) && level > 1 && entry & Self::TABLE_OR_PAGE != 0
    }

    fn address(entry: u64) -> u64 {
        entry & Self::ADDRESS_MASK
    }
}

pub struct X86_64;

impl X86_64 {
    const PRESENT: u64 = 1 << 0;
    const WRITABLE: u64 = 1 << 1;
    const USER: u64 = 1 << 2;
    const HUGE: u64 = 1 << 7;
    const GLOBAL: u64 = 1 << 8;
    const NO_EXECUTE: u64 = 1 << 63;
    const ADDRESS_MASK: u64 = 0x000f_ffff_ffff_f000;
}

impl Format for X86_64 {
    fn table_entry(table: u64) -> u64 {
        table | Self::PRESENT | Self::WRITABLE | Self::USER
    }

    /// Every leaf is global: the kernel's half stays mapped whatever address
    /// space runs.
    fn leaf_entry(phys: u64, level: usize, access: Access) -> u64 {
        let mut entry = phys | Self::PRESENT | Self::GLOBAL;
        if level > 1 {
            entry |= Self::HUGE;
        }
        if access.writable {
            entry |= Self::WRITABLE;
        }
        if !access.executable {
            entry |= Self::NO_EXECUTE;
        }
        entry
    }

    fn is_present(entry: u64) -> bool {
        entry & Self::PRESENT != 0
    }

    fn is_table(entry: u64, level: usize) -> bool {
        Self::is_present(entry) && level > 1 && entry & Self::HUGE == 0
    }

    fn address(entry: u64) -> u64 {
        entry & Self::ADDRESS_MASK
    }
}

/// A root table and those below it.
pub struct Tables {
    pub root: u64,
    /// Whether an entry of the third level can map 1 GiB.
    gib_blocks: bool,
}

impl Tables {
    pub fn new(root: u64, gib_blocks: bool) -> Self {
        Self { root, gib_blocks }
    }

    /// Maps every range of RAM in `memory_map`, which is in order, at its
    /// physical address plus `offset`, as far as it lies below `limit`.
    pub fn map_ram<F: Format>(
        &self,
        frames: &mut impl Frames,
        memory_map: impl Iterator<Item = EfiMemoryDescriptor>,
        limit: u64,
        offset: u64,
        access: Access,
    ) -> Result<(), Error> {
        let mut map = |run: Range<u64>| {
            self.map_range::<F>(
                frames,
                offset + run.start,
                run.start,
                run.end - run.start,
                access,
            )
        };
        let mut run = 0..0;
        for descriptor in memory_map {
            let start = descriptor.physical_start;
            let end = descriptor.end().min(limit);
            if !memory_type_is_ram(descriptor.memory_type) || start >= end {
                continue;
            }
            if run.end != start {
                map(run)?;
                run = start..start;
            }
            run.end = end;
        }
        map(run)
    }

    /// Maps `[virt, virt + len)` to `[phys, phys + len)` with the largest
    /// blocks that alignment and length allow.
    pub fn map_range<F: Format>(
        &self,
        frames: &mut impl Frames,
        virt: u64,
        phys: u64,
        len: u64,
        access: Access,
    ) -> Result<(), Error> {
        let mut offset = 0;
        while offset < len {
            let (virt, phys, remaining) = (virt + offset, phys + offset, len - offset);
            let level = (1..=3)
                .rev()
                .find(|&level| {
                    let size = level_size(level);
                    (level < 3 || self.gib_blocks)
                        && virt.is_multiple_of(size)
                        && phys.is_multiple_of(size)
                        && remaining >= size
                })
                .ok_or(Error::Unaligned)?;
            self.map_one::<F>(frames, virt, phys, level, access)?;
            offset += level_size(level);
        }
        Ok(())
    }

    fn map_one<F: Format>(
        &self,
        frames: &mut impl Frames,
        virt: u64,
        phys: u64,
        level: usize,
        access: Access,
    ) -> Result<(), Error> {
        let mut current = self.root;
        for table_level in (level + 1..=ROOT_LEVEL).rev() {
            let slot = index(virt, table_level);
            let mut entry = frames.read(current, slot);
            if !F::is_present(entry) {
                entry = F::table_entry(frames.allocate().ok_or(Error::OutOfMemory)?);
                frames.write(current, slot, entry);
            } else if !F::is_table(entry, table_level) {
                return Err(Error::AlreadyMapped);
            }
            current = F::address(entry);
        }
        let slot = index(virt, level);
        if F::is_present(frames.read(current, slot)) {
            return Err(Error::AlreadyMapped);
        }
        frames.write(current, slot, F::leaf_entry(phys, level, access));
        Ok(())
    }
}

const fn level_size(level: usize) -> u64 {
    PAGE_SIZE << (9 * (level - 1))
}

const fn index(virt: u64, level: usize) -> usize {
    ((virt >> (12 + 9 * (level - 1))) & 0x1ff) as usize
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, vec, vec::Vec};

    use super::*;
    use crate::{
        KERNEL_IMAGE_BASE, PHYS_OFFSET, UEFI_MEMORY_TYPE_CONVENTIONAL, UEFI_MEMORY_TYPE_RESERVED,
    };

    const GIB: u64 = 1 << 30;
    const MIB: u64 = 1 << 20;

    /// Frames that lie anywhere, and at most so many.
    struct Pool {
        tables: BTreeMap<u64, Vec<u64>>,
        most: usize,
    }

    impl Pool {
        fn new(most: usize) -> Self {
            Self {
                tables: BTreeMap::new(),
                most,
            }
        }
    }

    impl Frames for Pool {
        fn allocate(&mut self) -> Option<u64> {
            if self.tables.len() == self.most {
                return None;
            }
            let frame = 0x7000_0000 + self.tables.len() as u64 * 5 * PAGE_SIZE;
            self.tables.insert(frame, vec![0; 512]);
            Some(frame)
        }

        fn read(&self, table: u64, index: usize) -> u64 {
            self.tables[&table][index]
        }

        fn write(&mut self, table: u64, index: usize, entry: u64) {
            self.tables.get_mut(&table).unwrap()[index] = entry;
        }
    }

    /// Where `virt` leads and through a block of which level.
    fn walk<F: Format>(pool: &Pool, root: u64, virt: u64) -> Option<(u64, usize)> {
        let mut table = root;
        for level in (1..=ROOT_LEVEL).rev() {
            let entry = pool.read(table, index(virt, level));
            if !F::is_present(entry) {
                return None;
            }
            if !F::is_table(entry, level) {
                let block = F::address(entry) & !(level_size(level) - 1);
                return Some((block + virt % level_size(level), level));
            }
            table = F::address(entry);
        }
        unreachable!("an entry of the last level leads to no table")
    }

    fn ram(memory_type: u32, start: u64, len: u64) -> EfiMemoryDescriptor {
        EfiMemoryDescriptor {
            memory_type,
            physical_start: start,
            page_count: len / PAGE_SIZE,
            ..Default::default()
        }
    }

    fn maps_ram<F: Format>() {
        let map = [
            ram(UEFI_MEMORY_TYPE_CONVENTIONAL, GIB, GIB + MIB),
            ram(UEFI_MEMORY_TYPE_CONVENTIONAL, 2 * GIB + MIB, 3 * MIB),
            ram(UEFI_MEMORY_TYPE_RESERVED, 2 * GIB + 4 * MIB, MIB),
            ram(UEFI_MEMORY_TYPE_CONVENTIONAL, 2 * GIB + 5 * MIB, PAGE_SIZE),
        ];
        let mut pool = Pool::new(usize::MAX);
        let tables = Tables::new(pool.allocate().unwrap(), true);
        tables
            .map_ram::<F>(
                &mut pool,
                map.into_iter(),
                u64::MAX,
                PHYS_OFFSET,
                Access::DATA,
            )
            .unwrap();
        for (phys, level) in [
            (GIB, 3),
            (2 * GIB - 1, 3),
            (2 * GIB, 2),
            (2 * GIB + 4 * MIB - 1, 2),
            (2 * GIB + 5 * MIB, 1),
        ] {
            assert_eq!(
                walk::<F>(&pool, tables.root, PHYS_OFFSET + phys),
                Some((phys, level)),
                "{phys:#x}"
            );
        }
        for phys in [GIB - 1, 2 * GIB + 4 * MIB, 2 * GIB + 5 * MIB + PAGE_SIZE] {
            assert_eq!(walk::<F>(&pool, tables.root, PHYS_OFFSET + phys), None);
        }
    }

    #[test]
    fn ram_gets_the_largest_blocks() {
        maps_ram::<Aarch64>();
        maps_ram::<X86_64>();
    }

    #[test]
    fn without_blocks_of_a_gib() {
        let mut pool = Pool::new(usize::MAX);
        let tables = Tables::new(pool.allocate().unwrap(), false);
        let map = [ram(UEFI_MEMORY_TYPE_CONVENTIONAL, 0, GIB)];
        tables
            .map_ram::<X86_64>(&mut pool, map.into_iter(), u64::MAX, 0, Access::STUB)
            .unwrap();
        assert_eq!(
            walk::<X86_64>(&pool, tables.root, GIB - 1),
            Some((GIB - 1, 2))
        );
    }

    #[test]
    fn ram_past_the_limit_is_left_out() {
        let mut pool = Pool::new(usize::MAX);
        let tables = Tables::new(pool.allocate().unwrap(), true);
        let map = [
            ram(UEFI_MEMORY_TYPE_CONVENTIONAL, GIB, GIB),
            ram(UEFI_MEMORY_TYPE_CONVENTIONAL, 3 * GIB, GIB),
        ];
        tables
            .map_ram::<X86_64>(&mut pool, map.into_iter(), GIB + MIB, 0, Access::DATA)
            .unwrap();
        let at = |phys| walk::<X86_64>(&pool, tables.root, phys).map(|(phys, _)| phys);
        assert_eq!(at(GIB + MIB - 1), Some(GIB + MIB - 1));
        assert_eq!(at(GIB + MIB), None);
        assert_eq!(at(3 * GIB), None);
    }

    #[test]
    fn scattered_pages_lie_side_by_side() {
        let mut pool = Pool::new(usize::MAX);
        let tables = Tables::new(pool.allocate().unwrap(), true);
        let pages = [0x9000, 0x3000, 0x20_0000];
        for (page, phys) in (0..).zip(pages) {
            let virt = KERNEL_IMAGE_BASE + page * PAGE_SIZE;
            tables
                .map_range::<Aarch64>(&mut pool, virt, phys, PAGE_SIZE, Access::DATA)
                .unwrap();
        }
        for (page, phys) in (0..).zip(pages) {
            let virt = KERNEL_IMAGE_BASE + page * PAGE_SIZE + 7;
            assert_eq!(
                walk::<Aarch64>(&pool, tables.root, virt),
                Some((phys + 7, 1))
            );
        }
    }

    #[test]
    fn says_what_is_wrong() {
        let mut pool = Pool::new(4);
        let tables = Tables::new(pool.allocate().unwrap(), true);
        let mut map =
            |virt, phys, len| tables.map_range::<X86_64>(&mut pool, virt, phys, len, Access::DATA);
        assert_eq!(map(0, 0, PAGE_SIZE), Ok(()));
        assert_eq!(map(0, 0x5000, PAGE_SIZE), Err(Error::AlreadyMapped));
        // The page is in the way of a block.
        assert_eq!(map(0, 0, 2 * MIB), Err(Error::AlreadyMapped));
        assert_eq!(map(PAGE_SIZE, 1, PAGE_SIZE), Err(Error::Unaligned));
        assert_eq!(map(4 * GIB, 0, PAGE_SIZE), Err(Error::OutOfMemory));
    }
}
