use core::{ptr, slice};

use epitaph_boot::{memory_type_is_ram, MEMORY_TYPE_PAGE_TABLES, PHYS_OFFSET};
use uefi::{
    boot::{self, AllocateType, MemoryType},
    mem::memory_map::MemoryMap,
    Status,
};

use crate::arch;

pub(crate) const PAGE_SIZE: u64 = 4096;
const ENTRIES_PER_TABLE: usize = 512;
const ROOT_LEVEL: usize = 4;
/// Root slots that cover physical memory in the direct map. Slot `256 + n`
/// maps the same physical range as identity slot `n`.
const DIRECT_MAP_FIRST_SLOT: usize = 256;
const SLOT_BYTES: u64 = 1 << 39;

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
}

/// Four-level tables built from scratch in frames typed
/// `MEMORY_TYPE_PAGE_TABLES`, so the kernel knows to keep them.
pub(crate) struct PageTables {
    pub root: u64,
    gib_blocks: bool,
}

impl PageTables {
    pub(crate) fn new(gib_blocks: bool) -> Result<Self, Status> {
        Ok(Self {
            root: allocate_table()?,
            gib_blocks,
        })
    }

    /// Maps every RAM range of the firmware memory map at `PHYS_OFFSET`, and
    /// returns the number of root slots the direct map uses.
    pub(crate) fn map_direct(&mut self, memory_map: &impl MemoryMap) -> Result<usize, Status> {
        let mut run: Option<(u64, u64)> = None;
        let mut max_end = 0;
        for descriptor in memory_map.entries() {
            if !memory_type_is_ram(descriptor.ty.0) {
                continue;
            }
            let start = descriptor.phys_start;
            let end = start + descriptor.page_count * PAGE_SIZE;
            max_end = max_end.max(end);
            run = match run {
                Some((run_start, run_end)) if run_end == start => Some((run_start, end)),
                Some((run_start, run_end)) => {
                    self.map_range(
                        PHYS_OFFSET + run_start,
                        run_start,
                        run_end - run_start,
                        Access::DATA,
                    )?;
                    Some((start, end))
                }
                None => Some((start, end)),
            };
        }
        if let Some((run_start, run_end)) = run {
            self.map_range(
                PHYS_OFFSET + run_start,
                run_start,
                run_end - run_start,
                Access::DATA,
            )?;
        }
        Ok(max_end.div_ceil(SLOT_BYTES) as usize)
    }

    /// Makes `identity_root` map low physical memory at its own address by
    /// sharing the direct map's next-level tables.
    pub(crate) fn share_direct_map_as_identity(&self, identity_root: u64, slots: usize) {
        let source = table(self.root);
        let identity = table(identity_root);
        identity[..slots]
            .copy_from_slice(&source[DIRECT_MAP_FIRST_SLOT..DIRECT_MAP_FIRST_SLOT + slots]);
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
    let page = boot::allocate_pages(
        AllocateType::AnyPages,
        MemoryType(MEMORY_TYPE_PAGE_TABLES),
        1,
    )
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
