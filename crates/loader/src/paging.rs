use core::{ptr, slice};

use epitaph_boot::{memory_type_is_ram, MEMORY_TYPE_PAGE_TABLES, RAM_END};
use uefi::{
    boot::{self, AllocateType, MemoryType},
    mem::memory_map::MemoryMap,
    Status,
};

use crate::arch;

pub(crate) const PAGE_SIZE: u64 = 4096;
/// Where the loader puts what the kernel reads. The firmware would rather take
/// the last RAM there is, which may lie past what the kernel reaches.
pub(crate) const IN_REACH: AllocateType = AllocateType::MaxAddress(RAM_END - 1);
const ENTRIES_PER_TABLE: usize = 512;
const ROOT_LEVEL: usize = 4;

#[derive(Clone, Copy)]
pub(crate) struct Access {
    pub writable: bool,
    pub executable: bool,
}

impl Access {
    pub(crate) const DATA: Self = Self {
        writable: true,
        executable: false,
    };
    /// The identity map only runs the loader's last instructions.
    pub(crate) const LOADER: Self = Self {
        writable: false,
        executable: true,
    };
}

/// Four-level tables built from scratch in frames typed
/// `MEMORY_TYPE_PAGE_TABLES`, so the kernel knows to keep them.
pub(crate) struct PageTables {
    pub root: u64,
    gib_blocks: bool,
}

impl PageTables {
    pub(crate) fn new(gib_blocks: bool) -> Result<Self, Status> {
        Ok(Self::with_root(allocate_table()?, gib_blocks))
    }

    pub(crate) fn with_root(root: u64, gib_blocks: bool) -> Self {
        Self { root, gib_blocks }
    }

    /// Maps every RAM range of the firmware memory map below `limit` at
    /// `phys + offset`.
    pub(crate) fn map_ram(
        &mut self,
        memory_map: &impl MemoryMap,
        limit: u64,
        offset: u64,
        access: Access,
    ) -> Result<(), Status> {
        let mut run: Option<(u64, u64)> = None;
        for descriptor in memory_map.entries() {
            if !memory_type_is_ram(descriptor.ty.0) {
                continue;
            }
            let start = descriptor.phys_start;
            let end = (start + descriptor.page_count * PAGE_SIZE).min(limit);
            if start >= end {
                continue;
            }
            run = match run {
                Some((run_start, run_end)) if run_end == start => Some((run_start, end)),
                Some((run_start, run_end)) => {
                    self.map_range(offset + run_start, run_start, run_end - run_start, access)?;
                    Some((start, end))
                }
                None => Some((start, end)),
            };
        }
        if let Some((run_start, run_end)) = run {
            self.map_range(offset + run_start, run_start, run_end - run_start, access)?;
        }
        Ok(())
    }

    /// Maps `[virt, virt + len)` to `[phys, phys + len)` with the largest
    /// blocks that alignment and length allow.
    pub(crate) fn map_range(
        &mut self,
        virt: u64,
        phys: u64,
        len: u64,
        access: Access,
    ) -> Result<(), Status> {
        let mut offset = 0;
        while offset < len {
            let (virt, phys, remaining) = (virt + offset, phys + offset, len - offset);
            let level = (1..=3)
                .rev()
                .find(|&level| {
                    let size = level_size(level);
                    (level < 3 || self.gib_blocks)
                        && virt % size == 0
                        && phys % size == 0
                        && remaining >= size
                })
                .ok_or(Status::LOAD_ERROR)?;
            self.map_one(virt, phys, level, access)?;
            offset += level_size(level);
        }
        Ok(())
    }

    fn map_one(
        &mut self,
        virt: u64,
        phys: u64,
        level: usize,
        access: Access,
    ) -> Result<(), Status> {
        let mut current = self.root;
        for table_level in (level + 1..=ROOT_LEVEL).rev() {
            let entry = &mut table(current)[index(virt, table_level)];
            if !arch::is_present(*entry) {
                *entry = arch::table_entry(allocate_table()?);
            } else if !arch::is_table(*entry, table_level) {
                return Err(Status::LOAD_ERROR);
            }
            current = arch::entry_address(*entry);
        }
        let entry = &mut table(current)[index(virt, level)];
        if arch::is_present(*entry) {
            return Err(Status::LOAD_ERROR);
        }
        *entry = arch::leaf_entry(phys, level, access);
        Ok(())
    }
}

pub(crate) fn allocate_table() -> Result<u64, Status> {
    let page = boot::allocate_pages(IN_REACH, MemoryType(MEMORY_TYPE_PAGE_TABLES), 1)
        .map_err(|err| err.status())?;
    unsafe { ptr::write_bytes(page.as_ptr(), 0, PAGE_SIZE as usize) };
    Ok(page.as_ptr() as u64)
}

const fn level_size(level: usize) -> u64 {
    PAGE_SIZE << (9 * (level - 1))
}

const fn index(virt: u64, level: usize) -> usize {
    ((virt >> (12 + 9 * (level - 1))) & 0x1ff) as usize
}

fn table(address: u64) -> &'static mut [u64] {
    unsafe { slice::from_raw_parts_mut(address as *mut u64, ENTRIES_PER_TABLE) }
}
