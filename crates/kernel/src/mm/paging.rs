//! The page-table mapper: maps and unmaps 4 KiB pages in any four-level
//! root, reaching every table through the direct map.

use core::{
    ops::BitOr,
    slice,
    sync::atomic::{AtomicU64, Ordering},
};

use super::{frame, PhysAddr, VirtAddr, KERNEL_DYNAMIC_END, KERNEL_DYNAMIC_START, PAGE_SIZE};
use crate::arch::{CurrentArch, Paging};

const ENTRIES_PER_TABLE: usize = 512;
const LEVELS: usize = 4;

/// Access rights of a mapping. Every mapping is readable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageFlags(u8);

impl PageFlags {
    pub const READ: Self = Self(0);
    pub const WRITE: Self = Self(1 << 0);
    pub const EXECUTE: Self = Self(1 << 1);
    pub const USER: Self = Self(1 << 2);
    /// Uncached device memory, for MMIO.
    pub const DEVICE: Self = Self(1 << 3);

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl BitOr for PageFlags {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapError {
    OutOfMemory,
    AlreadyMapped,
    /// A larger block already maps the address.
    BlockInTheWay,
    OutOfVirtualSpace,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnmapError {
    NotMapped,
    BlockInTheWay,
}

static KERNEL_ROOT: AtomicU64 = AtomicU64::new(0);
static NEXT_DYNAMIC: AtomicU64 = AtomicU64::new(KERNEL_DYNAMIC_START);

pub(super) fn init() {
    let root = CurrentArch::active_kernel_root();
    KERNEL_ROOT.store(root.as_u64(), Ordering::Relaxed);
}

/// The root holding the kernel half: the boot PML4 on x86_64, the TTBR1
/// table on aarch64.
pub fn kernel_root() -> PhysAddr {
    PhysAddr::new(KERNEL_ROOT.load(Ordering::Relaxed))
}

/// Maps the 4 KiB page at `virt` to `frame` in `root`, allocating missing
/// tables.
pub fn map(
    root: PhysAddr,
    virt: VirtAddr,
    frame: PhysAddr,
    flags: PageFlags,
) -> Result<(), MapError> {
    debug_assert!(virt.is_page_aligned() && frame.as_u64().is_multiple_of(PAGE_SIZE as u64));
    let mut current = root;
    for level in (2..=LEVELS).rev() {
        let entry = &mut table(current)[index(virt, level)];
        if !CurrentArch::is_present(*entry) {
            let next = allocate_table().ok_or(MapError::OutOfMemory)?;
            *entry = CurrentArch::table_entry(next);
        } else if !CurrentArch::is_table(*entry) {
            return Err(MapError::BlockInTheWay);
        }
        current = CurrentArch::entry_address(*entry);
    }
    let entry = &mut table(current)[index(virt, 1)];
    if CurrentArch::is_present(*entry) {
        return Err(MapError::AlreadyMapped);
    }
    *entry = CurrentArch::leaf_entry(frame, flags);
    CurrentArch::publish_entries();
    Ok(())
}

/// Removes the 4 KiB mapping at `virt`, flushes it from this CPU's TLB and
/// returns the frame it mapped. Intermediate tables stay.
pub fn unmap(root: PhysAddr, virt: VirtAddr) -> Result<PhysAddr, UnmapError> {
    let entry = leaf(root, virt)?;
    let frame = CurrentArch::entry_address(*entry);
    *entry = 0;
    CurrentArch::flush_page(virt);
    Ok(frame)
}

pub fn translate(root: PhysAddr, virt: VirtAddr) -> Option<PhysAddr> {
    let entry = leaf(root, virt).ok()?;
    Some(PhysAddr::new(
        CurrentArch::entry_address(*entry).as_u64() + virt.as_u64() % PAGE_SIZE as u64,
    ))
}

/// Reserves `pages` pages of the kernel dynamic region, followed by an
/// unmapped guard page.
pub fn reserve_kernel_pages(pages: usize) -> Result<VirtAddr, MapError> {
    let bytes = ((pages + 1) * PAGE_SIZE) as u64;
    let start = NEXT_DYNAMIC.fetch_add(bytes, Ordering::Relaxed);
    if start + bytes > KERNEL_DYNAMIC_END {
        return Err(MapError::OutOfVirtualSpace);
    }
    Ok(VirtAddr::new(start))
}

/// Maps `len` bytes of device memory at `phys` into the kernel dynamic
/// region and returns the address of `phys`.
pub fn map_mmio(phys: PhysAddr, len: usize) -> Result<VirtAddr, MapError> {
    let offset = phys.as_u64() % PAGE_SIZE as u64;
    let first = phys.as_u64() - offset;
    let pages = (offset as usize + len).div_ceil(PAGE_SIZE);
    let virt = reserve_kernel_pages(pages)?;
    for page in 0..pages as u64 {
        let step = page * PAGE_SIZE as u64;
        map(
            kernel_root(),
            VirtAddr::new(virt.as_u64() + step),
            PhysAddr::new(first + step),
            PageFlags::WRITE | PageFlags::DEVICE,
        )?;
    }
    Ok(VirtAddr::new(virt.as_u64() + offset))
}

/// A zeroed frame for a page table.
pub fn allocate_table() -> Option<PhysAddr> {
    frame::alloc_zeroed_frames(0)
}

/// Releases a loader-built table and every table below it. `level` is 4
/// for a root.
pub fn release_boot_tables(table_frame: PhysAddr, level: usize) {
    if level > 1 {
        for &entry in table(table_frame).iter() {
            if CurrentArch::is_present(entry) && CurrentArch::is_table(entry) {
                release_boot_tables(CurrentArch::entry_address(entry), level - 1);
            }
        }
    }
    frame::release_boot_frame(table_frame);
}

/// The entries of the table at `table`, through the direct map.
pub fn table(table: PhysAddr) -> &'static mut [u64] {
    unsafe { slice::from_raw_parts_mut(table.to_virt().as_ptr(), ENTRIES_PER_TABLE) }
}

fn leaf(root: PhysAddr, virt: VirtAddr) -> Result<&'static mut u64, UnmapError> {
    let mut current = root;
    for level in (2..=LEVELS).rev() {
        let entry = table(current)[index(virt, level)];
        if !CurrentArch::is_present(entry) {
            return Err(UnmapError::NotMapped);
        }
        if !CurrentArch::is_table(entry) {
            return Err(UnmapError::BlockInTheWay);
        }
        current = CurrentArch::entry_address(entry);
    }
    let entry = &mut table(current)[index(virt, 1)];
    if !CurrentArch::is_present(*entry) {
        return Err(UnmapError::NotMapped);
    }
    Ok(entry)
}

const fn index(virt: VirtAddr, level: usize) -> usize {
    ((virt.as_u64() >> (12 + 9 * (level - 1))) & 0x1ff) as usize
}
