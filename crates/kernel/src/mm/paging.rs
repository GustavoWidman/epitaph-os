//! The page-table mapper: maps and unmaps 4 KiB pages in any four-level
//! root, reaching every table through the direct map.

use core::{
    ops::BitOr,
    slice,
    sync::atomic::{AtomicU64, Ordering},
};

use super::{
    frame, PhysAddr, VirtAddr, KERNEL_DYNAMIC_END, KERNEL_DYNAMIC_START, PAGE_SIZE, USER_END,
};
use crate::arch::{CurrentArch, Paging};

const ENTRIES_PER_TABLE: usize = 512;
const LEVELS: usize = 4;
/// Root slots below `USER_END`; the rest belong to the kernel.
const USER_ROOT_SLOTS: usize = (USER_END >> 39) as usize;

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

/// The frame and access rights of the 4 KiB page at `virt`.
pub fn query(root: PhysAddr, virt: VirtAddr) -> Option<(PhysAddr, PageFlags)> {
    let entry = *leaf(root, virt).ok()?;
    Some((
        CurrentArch::entry_address(entry),
        CurrentArch::leaf_flags(entry),
    ))
}

/// Changes the access rights of the page at `virt`, keeping its frame.
pub fn protect(root: PhysAddr, virt: VirtAddr, flags: PageFlags) -> Result<(), UnmapError> {
    let entry = leaf(root, virt)?;
    *entry = CurrentArch::leaf_entry(CurrentArch::entry_address(*entry), flags);
    CurrentArch::flush_page(virt);
    Ok(())
}

/// Points the page at `virt` at another frame and returns the old one. The
/// entry is cleared and flushed before the new one is written, which
/// `aarch64` requires when the output address changes.
pub fn remap(
    root: PhysAddr,
    virt: VirtAddr,
    frame: PhysAddr,
    flags: PageFlags,
) -> Result<PhysAddr, UnmapError> {
    let entry = leaf(root, virt)?;
    let old = CurrentArch::entry_address(*entry);
    *entry = 0;
    CurrentArch::flush_page(virt);
    *entry = CurrentArch::leaf_entry(frame, flags);
    CurrentArch::publish_entries();
    Ok(old)
}

/// A present 4 KiB mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Leaf {
    pub virt: VirtAddr,
    pub frame: PhysAddr,
    pub flags: PageFlags,
}

/// Calls `visit` for every present page in `start..end`, in address order,
/// skipping missing tables. `visit` may change or remove the page it is
/// given.
pub fn leaves(root: PhysAddr, start: VirtAddr, end: VirtAddr, mut visit: impl FnMut(Leaf)) {
    walk(root, LEVELS, 0, start.as_u64()..end.as_u64(), &mut visit);
}

fn walk(
    table_frame: PhysAddr,
    level: usize,
    base: u64,
    range: core::ops::Range<u64>,
    visit: &mut impl FnMut(Leaf),
) {
    let span = 1u64 << (12 + 9 * (level - 1));
    for slot in 0..ENTRIES_PER_TABLE {
        let low = base + slot as u64 * span;
        if low + span <= range.start || low >= range.end {
            continue;
        }
        let entry = table(table_frame)[slot];
        if !CurrentArch::is_present(entry) {
            continue;
        }
        if level == 1 {
            visit(Leaf {
                virt: VirtAddr::new(low),
                frame: CurrentArch::entry_address(entry),
                flags: CurrentArch::leaf_flags(entry),
            });
        } else if CurrentArch::is_table(entry) {
            walk(
                CurrentArch::entry_address(entry),
                level - 1,
                low,
                range.clone(),
                visit,
            );
        }
    }
}

/// A new root for a user address space: an empty user half and the shared
/// kernel half.
pub fn new_user_root() -> Option<PhysAddr> {
    let root = allocate_table()?;
    CurrentArch::init_user_root(root);
    Some(root)
}

/// Frees a user root and every table of its user half. The frames those
/// tables map are the caller's to release first.
pub fn free_user_root(root: PhysAddr) {
    for slot in 0..USER_ROOT_SLOTS {
        let entry = table(root)[slot];
        if CurrentArch::is_present(entry) && CurrentArch::is_table(entry) {
            free_tables(CurrentArch::entry_address(entry), LEVELS - 1);
        }
    }
    frame::free_frames(root, 0);
}

fn free_tables(table_frame: PhysAddr, level: usize) {
    if level > 1 {
        for &entry in table(table_frame).iter() {
            if CurrentArch::is_present(entry) && CurrentArch::is_table(entry) {
                free_tables(CurrentArch::entry_address(entry), level - 1);
            }
        }
    }
    frame::free_frames(table_frame, 0);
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
