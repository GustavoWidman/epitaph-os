//! The page-table mapper: maps and unmaps 4 KiB pages in any four-level
//! root, reaching every table through the direct map.
//!
//! A user root's tables change only under its address space's lock. Faults
//! share that: each adds the tables it misses with one exchange, and changes
//! a last-level table while it holds it ([`LeafTable::hold`]). The kernel half
//! is shared by every CPU, so changes to it take `KERNEL_TABLES`. Removing or
//! narrowing a mapping does not flush any TLB: the caller collects the pages
//! in a `tlb::Batch`, which flushes every CPU that may hold them before the
//! frames are freed.

use alloc::vec::Vec;
use core::{
    ops::{BitOr, Deref, DerefMut, Range},
    slice,
    sync::atomic::{AtomicU64, Ordering},
};

use super::{
    code, frame,
    tally::{self, Use},
    tlb::{self, Scope},
    PhysAddr, VirtAddr, KERNEL_DYNAMIC_END, KERNEL_DYNAMIC_START, PAGE_SIZE, USER_END,
};
use crate::{
    arch::{CurrentArch, Paging},
    sync::IrqSpinLock,
};

const ENTRIES_PER_TABLE: usize = 512;
const LEVELS: usize = 4;
/// Root slots below `USER_END`; the rest belong to the kernel.
const USER_ROOT_SLOTS: usize = USER_END.div_ceil(1 << 39) as usize;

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
    /// A `PROT_NONE` user page: kept for its contents, out of reach of
    /// every access through its user address, the kernel's included.
    pub const NO_ACCESS: Self = Self(1 << 4);
    /// A device's memory, such as a screen's: it is not cached, and the CPU
    /// may put writes to it together and off.
    pub const COMBINE: Self = Self(1 << 5);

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
/// Serializes changes to the kernel half's tables.
static KERNEL_TABLES: IrqSpinLock<()> = IrqSpinLock::new(());
/// Ranges of the kernel dynamic region that were mapped, unmapped and
/// flushed from every CPU: start and size in pages, guard included.
static FREE_DYNAMIC: IrqSpinLock<Vec<(u64, usize)>> = IrqSpinLock::new(Vec::new());

pub(super) fn init() {
    let root = CurrentArch::active_kernel_root();
    KERNEL_ROOT.store(root.as_u64(), Ordering::Relaxed);
}

/// The root holding the kernel half: the boot PML4 on x86_64, the TTBR1
/// table on aarch64.
pub fn kernel_root() -> PhysAddr {
    PhysAddr::new(KERNEL_ROOT.load(Ordering::Relaxed))
}

/// The entry that maps the page in `frame`, which programs find as it is if
/// they may run it.
fn leaf_entry(frame: PhysAddr, flags: PageFlags) -> u64 {
    let is_memory = !flags.contains(PageFlags::DEVICE) && !flags.contains(PageFlags::COMBINE);
    if flags.contains(PageFlags::USER | PageFlags::EXECUTE) && is_memory {
        code::will_run(frame);
    }
    CurrentArch::leaf_entry(frame, flags)
}

/// Maps the 4 KiB page at `virt` to `frame` in `root`, allocating missing
/// tables.
pub fn map(
    root: PhysAddr,
    virt: VirtAddr,
    frame: PhysAddr,
    flags: PageFlags,
) -> Result<(), MapError> {
    let place = |mut table: LeafTable| match table.map(virt, frame, flags) {
        true => Ok(()),
        false => Err(MapError::AlreadyMapped),
    };
    if root != kernel_root() {
        return place(LeafTable::make(root, virt)?);
    }
    // What a reclaim frees may be mapped in the kernel half, whose lock it
    // then takes, so it runs without the lock.
    for _ in 0..frame::RECLAIM_TRIES {
        let mapped = {
            let _kernel = KERNEL_TABLES.lock();
            LeafTable::make_from(root, virt, allocate_table_once).and_then(place)
        };
        if mapped != Err(MapError::OutOfMemory) || !frame::reclaim_for(0) {
            return mapped;
        }
    }
    Err(MapError::OutOfMemory)
}

/// A last-level table, to map several pages close to each other with one
/// walk to it. What it maps is in force once it is dropped.
pub struct LeafTable {
    /// The first address that the table covers.
    base: u64,
    frame: PhysAddr,
}

impl LeafTable {
    /// The table of `root` that covers `virt`, made if it is missing.
    pub fn make(root: PhysAddr, virt: VirtAddr) -> Result<LeafTable, MapError> {
        Self::make_from(root, virt, allocate_table)
    }

    /// [`LeafTable::make`] out of the zeroed frames of `allocate`.
    fn make_from(
        root: PhysAddr,
        virt: VirtAddr,
        allocate: impl Fn() -> Option<PhysAddr>,
    ) -> Result<LeafTable, MapError> {
        let mut current = root;
        for level in (2..=LEVELS).rev() {
            let place = &table(current)[index(virt, level)];
            let mut entry = place.load(Ordering::Acquire);
            if !CurrentArch::is_present(entry) {
                let next = allocate().ok_or(MapError::OutOfMemory)?;
                let made = CurrentArch::table_entry(next);
                entry = match place.compare_exchange(
                    entry,
                    made,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => made,
                    Err(other) => {
                        free_table(next);
                        other
                    }
                };
            }
            if !CurrentArch::is_table(entry) {
                return Err(MapError::BlockInTheWay);
            }
            current = CurrentArch::entry_address(entry);
        }
        Ok(LeafTable {
            base: virt.as_u64() & !(span(2) - 1),
            frame: current,
        })
    }

    /// The table of `root` that covers `virt`, if there is one.
    pub fn find(root: PhysAddr, virt: VirtAddr) -> Option<LeafTable> {
        let mut current = root;
        for level in (2..=LEVELS).rev() {
            let entry = table(current)[index(virt, level)].load(Ordering::Relaxed);
            if !CurrentArch::is_present(entry) || !CurrentArch::is_table(entry) {
                return None;
            }
            current = CurrentArch::entry_address(entry);
        }
        Some(LeafTable {
            base: virt.as_u64() & !(span(2) - 1),
            frame: current,
        })
    }

    /// Keeps other faults in the address space from changing the table, for
    /// one that shares it with them.
    pub fn hold(self) -> HeldTable {
        frame::page_info(self.frame).hold_table();
        HeldTable(self)
    }

    /// The entries of the pages of `range`, which the table covers.
    fn entries(&self, range: Range<u64>) -> impl Iterator<Item = u64> {
        let first = index(VirtAddr::new(range.start), 1);
        let pages = (range.end - range.start) / PAGE_SIZE as u64;
        table(self.frame)[first..first + pages as usize]
            .iter()
            .map(|entry| entry.load(Ordering::Relaxed))
    }

    /// Whether every page of `range`, which the table covers, is mapped.
    pub fn holds(&self, range: Range<u64>) -> bool {
        self.entries(range).all(CurrentArch::is_present)
    }

    /// Whether no page of `range`, which the table covers, is mapped.
    pub fn is_free(&self, range: Range<u64>) -> bool {
        !self.entries(range).any(CurrentArch::is_present)
    }

    pub fn covers(&self, virt: VirtAddr) -> bool {
        virt.as_u64() & !(span(2) - 1) == self.base
    }

    /// Maps the page at `virt`, which the table covers, to `frame`; `false`
    /// if something is mapped there.
    pub fn map(&mut self, virt: VirtAddr, frame: PhysAddr, flags: PageFlags) -> bool {
        debug_assert!(self.covers(virt) && virt.is_page_aligned());
        debug_assert!(frame.as_u64().is_multiple_of(PAGE_SIZE as u64));
        let entry = &table(self.frame)[index(virt, 1)];
        let free = !CurrentArch::is_present(entry.load(Ordering::Relaxed));
        if free {
            // Another thread that gets to the page through the entry finds
            // what was written to it before.
            entry.store(leaf_entry(frame, flags), Ordering::Release);
        }
        free
    }
}

impl Drop for LeafTable {
    fn drop(&mut self) {
        CurrentArch::publish_entries();
    }
}

/// A last-level table that other faults leave alone.
pub struct HeldTable(LeafTable);

impl HeldTable {
    /// Whether the page at `virt`, which the table covers, is mapped as
    /// [`query`] told.
    pub fn still_maps(&self, virt: VirtAddr, (frame, flags): (PhysAddr, PageFlags)) -> bool {
        let entry = table(self.frame)[index(virt, 1)].load(Ordering::Relaxed);
        CurrentArch::is_present(entry)
            && CurrentArch::entry_address(entry) == frame
            && CurrentArch::leaf_flags(entry) == flags
    }
}

impl Deref for HeldTable {
    type Target = LeafTable;

    fn deref(&self) -> &LeafTable {
        &self.0
    }
}

impl DerefMut for HeldTable {
    fn deref_mut(&mut self) -> &mut LeafTable {
        &mut self.0
    }
}

impl Drop for HeldTable {
    fn drop(&mut self) {
        frame::page_info(self.frame).release_table();
    }
}

/// Removes the 4 KiB mapping at `virt` and returns the frame it mapped.
/// Intermediate tables stay. The caller flushes the page.
pub fn unmap(root: PhysAddr, virt: VirtAddr) -> Result<PhysAddr, UnmapError> {
    let _kernel = (root == kernel_root()).then(|| KERNEL_TABLES.lock());
    let (place, entry) = leaf(root, virt)?;
    place.store(0, Ordering::Relaxed);
    Ok(CurrentArch::entry_address(entry))
}

/// The frame and access rights of the 4 KiB page at `virt`.
pub fn query(root: PhysAddr, virt: VirtAddr) -> Option<(PhysAddr, PageFlags)> {
    let (_, entry) = leaf(root, virt).ok()?;
    Some((
        CurrentArch::entry_address(entry),
        CurrentArch::leaf_flags(entry),
    ))
}

/// Changes the access rights of the page at `virt`, keeping its frame. A
/// change that takes a right away needs a flush, which the caller does; a
/// CPU that still uses the old rights after one that grants more faults,
/// finds the new entry and goes on, so only this CPU flushes then, with
/// [`tlb::flush_grant`].
pub fn protect(root: PhysAddr, virt: VirtAddr, flags: PageFlags) -> Result<(), UnmapError> {
    let (place, entry) = leaf(root, virt)?;
    let entry = leaf_entry(CurrentArch::entry_address(entry), flags);
    place.store(entry, Ordering::Relaxed);
    Ok(())
}

/// Points the page at `virt` at another frame and returns the old one. The
/// entry is cleared and flushed from every CPU before the new one is
/// written, which `aarch64` requires when the output address changes, and
/// which keeps another CPU from reading the old frame after the caller
/// writes the new one.
pub fn remap(
    scope: Scope,
    virt: VirtAddr,
    frame: PhysAddr,
    flags: PageFlags,
) -> Result<PhysAddr, UnmapError> {
    let (place, entry) = leaf(scope.table(), virt)?;
    place.store(0, Ordering::Relaxed);
    tlb::flush_page(scope, virt);
    place.store(leaf_entry(frame, flags), Ordering::Release);
    CurrentArch::publish_entries();
    Ok(CurrentArch::entry_address(entry))
}

/// A present 4 KiB page and its entry in the table that maps it.
pub struct Leaf<'a> {
    pub virt: VirtAddr,
    place: &'a AtomicU64,
    entry: u64,
}

impl Leaf<'_> {
    pub fn frame(&self) -> PhysAddr {
        CurrentArch::entry_address(self.entry)
    }

    pub fn flags(&self) -> PageFlags {
        CurrentArch::leaf_flags(self.entry)
    }

    /// Changes the access rights of the page, like [`protect`].
    pub fn protect(&mut self, flags: PageFlags) {
        self.entry = leaf_entry(self.frame(), flags);
        self.place.store(self.entry, Ordering::Relaxed);
    }

    /// Removes the page and returns its frame, like [`unmap`].
    pub fn unmap(self) -> PhysAddr {
        self.place.store(0, Ordering::Relaxed);
        self.frame()
    }
}

/// Calls `visit` for every present page in `start..end`, in address order,
/// skipping missing tables.
pub fn leaves(root: PhysAddr, start: VirtAddr, end: VirtAddr, mut visit: impl FnMut(Leaf)) {
    let range = start.as_u64()..end.as_u64();
    walk(root, LEVELS, 0, &range, false, &mut visit);
}

/// [`leaves`] for who shares the address space with faults: holds each
/// last-level table while it visits the pages there.
pub fn leaves_beside(root: PhysAddr, start: VirtAddr, end: VirtAddr, mut visit: impl FnMut(Leaf)) {
    let range = start.as_u64()..end.as_u64();
    walk(root, LEVELS, 0, &range, true, &mut visit);
}

/// Visits the pages of `range` that the table in `table_frame`, whose first
/// entry is for the address `base`, leads to.
fn walk(
    table_frame: PhysAddr,
    level: usize,
    base: u64,
    range: &Range<u64>,
    holds: bool,
    visit: &mut impl FnMut(Leaf),
) {
    let leaves = || LeafTable {
        base,
        frame: table_frame,
    };
    let _held = (holds && level == 1).then(|| leaves().hold());
    let span = span(level);
    let first = range.start.saturating_sub(base) / span;
    let end = range.end.saturating_sub(base).div_ceil(span);
    for slot in first..end.min(ENTRIES_PER_TABLE as u64) {
        let low = base + slot * span;
        let place = &table(table_frame)[slot as usize];
        let entry = place.load(Ordering::Relaxed);
        if !CurrentArch::is_present(entry) {
            continue;
        }
        if level == 1 {
            visit(Leaf {
                virt: VirtAddr::new(low),
                place,
                entry,
            });
        } else if CurrentArch::is_table(entry) {
            walk(
                CurrentArch::entry_address(entry),
                level - 1,
                low,
                range,
                holds,
                visit,
            );
        }
    }
}

/// The first page of `range` that the table in `table_frame` maps, which is
/// as in [`walk`]. It only looks where there are tables.
fn first_in(table_frame: PhysAddr, level: usize, base: u64, range: &Range<u64>) -> Option<u64> {
    let span = span(level);
    let first = range.start.saturating_sub(base) / span;
    let end = range.end.saturating_sub(base).div_ceil(span);
    (first..end.min(ENTRIES_PER_TABLE as u64)).find_map(|slot| {
        let low = base + slot * span;
        let entry = table(table_frame)[slot as usize].load(Ordering::Relaxed);
        if !CurrentArch::is_present(entry) {
            None
        } else if level > 1 && CurrentArch::is_table(entry) {
            first_in(CurrentArch::entry_address(entry), level - 1, low, range)
        } else {
            Some(low)
        }
    })
}

/// The first page of `range` that is mapped under `root`.
pub fn first_leaf(root: PhysAddr, range: Range<u64>) -> Option<VirtAddr> {
    first_in(root, LEVELS, 0, &range).map(VirtAddr::new)
}

/// A new root for a user address space: an empty user half and the shared
/// kernel half.
pub fn new_user_root() -> Option<PhysAddr> {
    let root = allocate_table()?;
    CurrentArch::init_user_root(root);
    Some(root)
}

/// How many tables, with the root, translate the user half of `root`.
pub fn user_tables(root: PhysAddr) -> u64 {
    let below = tables_in(root, USER_ROOT_SLOTS).map(|table| tables_under(table, LEVELS - 1));
    1 + below.sum::<u64>()
}

/// The table in `frame`, and those it leads to.
fn tables_under(frame: PhysAddr, level: usize) -> u64 {
    if level == 1 {
        return 1;
    }
    let below = tables_in(frame, ENTRIES_PER_TABLE).map(|table| tables_under(table, level - 1));
    1 + below.sum::<u64>()
}

/// The tables that the first `slots` entries of the table in `frame` lead to.
fn tables_in(frame: PhysAddr, slots: usize) -> impl Iterator<Item = PhysAddr> {
    table(frame)[..slots]
        .iter()
        .map(|entry| entry.load(Ordering::Relaxed))
        .filter(|&entry| CurrentArch::is_present(entry) && CurrentArch::is_table(entry))
        .map(CurrentArch::entry_address)
}

/// Frees a user root and every table of its user half. The frames those
/// tables map are the caller's to release first.
pub fn free_user_root(root: PhysAddr) {
    tables_in(root, USER_ROOT_SLOTS).for_each(|table| free_tables(table, LEVELS - 1));
    free_table(root);
}

fn free_tables(table_frame: PhysAddr, level: usize) {
    if level > 1 {
        tables_in(table_frame, ENTRIES_PER_TABLE).for_each(|table| free_tables(table, level - 1));
    }
    free_table(table_frame);
}

pub fn translate(root: PhysAddr, virt: VirtAddr) -> Option<PhysAddr> {
    let (_, entry) = leaf(root, virt).ok()?;
    Some(PhysAddr::new(
        CurrentArch::entry_address(entry).as_u64() + virt.as_u64() % PAGE_SIZE as u64,
    ))
}

/// Whether an access to `virt` finds a page or a block there.
pub fn is_mapped(root: PhysAddr, virt: VirtAddr) -> bool {
    !matches!(leaf(root, virt), Err(UnmapError::NotMapped))
}

/// Reserves `pages` pages of the kernel dynamic region, followed by an
/// unmapped guard page.
pub fn reserve_kernel_pages(pages: usize) -> Result<VirtAddr, MapError> {
    {
        let mut free = FREE_DYNAMIC.lock();
        if let Some(at) = free.iter().position(|&(_, size)| size == pages + 1) {
            return Ok(VirtAddr::new(free.swap_remove(at).0));
        }
    }
    let bytes = ((pages + 1) * PAGE_SIZE) as u64;
    let start = NEXT_DYNAMIC.fetch_add(bytes, Ordering::Relaxed);
    if start + bytes > KERNEL_DYNAMIC_END {
        return Err(MapError::OutOfVirtualSpace);
    }
    Ok(VirtAddr::new(start))
}

/// Returns `pages` pages from `reserve_kernel_pages` for reuse. Nothing
/// may be mapped there any more, and no CPU may still translate it.
pub fn free_kernel_pages(start: VirtAddr, pages: usize) {
    FREE_DYNAMIC.lock().push((start.as_u64(), pages + 1));
}

/// Maps `len` bytes of device memory at `phys` into the kernel dynamic
/// region and returns the address of `phys`.
pub fn map_mmio(phys: PhysAddr, len: usize) -> Result<VirtAddr, MapError> {
    map_device(phys, len, PageFlags::DEVICE)
}

/// [`map_mmio`] with the `kind` of caching that suits the memory: none, as
/// for registers, [`PageFlags::COMBINE`], or with [`PageFlags::READ`] that of
/// ordinary memory.
pub fn map_device(phys: PhysAddr, len: usize, kind: PageFlags) -> Result<VirtAddr, MapError> {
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
            PageFlags::WRITE | kind,
        )?;
    }
    Ok(VirtAddr::new(virt.as_u64() + offset))
}

/// A zeroed frame for a page table, which nobody holds.
pub fn allocate_table() -> Option<PhysAddr> {
    let table = frame::alloc_zeroed_frames(0)?;
    Some(new_table(table))
}

/// [`allocate_table`] without reclaiming.
fn allocate_table_once() -> Option<PhysAddr> {
    let table = frame::alloc_zeroed_frame_once()?;
    Some(new_table(table))
}

fn new_table(table: PhysAddr) -> PhysAddr {
    tally::add(Use::Tables, 1);
    frame::page_info(table).release_table();
    table
}

fn free_table(table: PhysAddr) {
    tally::add(Use::Tables, -1);
    frame::free_frames(table, 0);
}

/// Releases a loader-built table and every table below it. `level` is 4
/// for a root.
pub fn release_boot_tables(table_frame: PhysAddr, level: usize) {
    if level > 1 {
        tables_in(table_frame, ENTRIES_PER_TABLE)
            .for_each(|table| release_boot_tables(table, level - 1));
    }
    frame::release_boot_frame(table_frame);
}

/// The entries of the table at `table`, through the direct map.
pub fn table(table: PhysAddr) -> &'static [AtomicU64] {
    // SAFETY: the direct map reaches every table, and whoever changes one
    // does so through these entries.
    unsafe { slice::from_raw_parts(table.to_virt().as_ptr(), ENTRIES_PER_TABLE) }
}

/// The place of the last-level entry of `virt` and what it holds, if that
/// maps a page.
fn leaf(root: PhysAddr, virt: VirtAddr) -> Result<(&'static AtomicU64, u64), UnmapError> {
    let mut current = root;
    for level in (2..=LEVELS).rev() {
        let entry = table(current)[index(virt, level)].load(Ordering::Relaxed);
        if !CurrentArch::is_present(entry) {
            return Err(UnmapError::NotMapped);
        }
        if !CurrentArch::is_table(entry) {
            return Err(UnmapError::BlockInTheWay);
        }
        current = CurrentArch::entry_address(entry);
    }
    let place = &table(current)[index(virt, 1)];
    match place.load(Ordering::Relaxed) {
        entry if CurrentArch::is_present(entry) => Ok((place, entry)),
        _ => Err(UnmapError::NotMapped),
    }
}

const fn index(virt: VirtAddr, level: usize) -> usize {
    (virt.as_u64() / span(level)) as usize % ENTRIES_PER_TABLE
}

/// How many bytes an entry of a table at `level` covers.
const fn span(level: usize) -> u64 {
    1 << (12 + 9 * (level - 1))
}
