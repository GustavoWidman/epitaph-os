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
//!
//! A last-level entry that is not present may stand for a page that is in
//! swap: [`Entry::Swapped`]. The walks that look at what an address space
//! holds see those too; those that look at frames do not.

use alloc::vec::Vec;
use core::{
    ops::{BitOr, Deref, DerefMut, Range},
    slice,
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
};

use ::swap::Entry as SwapEntry;

use super::{
    code,
    frame::{self, Purpose},
    tally::{self, Use},
    tlb::{self, Root, Scope},
    PhysAddr, VirtAddr, KERNEL_DYNAMIC_END, KERNEL_DYNAMIC_START, PAGE_SIZE, USER_END,
};
use crate::{
    arch::{CurrentArch, Paging},
    cgroup::memory::{self, Charge, Kind},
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
    /// A page that only the kernel reaches, in the user half of a root. No
    /// other root may find it in the TLB.
    pub const PRIVATE: Self = Self(1 << 6);
    /// Mapped ahead of a program that may never use it. A page without this
    /// counts as used, so that the CPU does not have to mark it at the first
    /// use, where that costs time.
    pub const UNUSED: Self = Self(1 << 7);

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

/// Whether there is an allocator to take tables from.
fn has_memory() -> bool {
    kernel_root().as_u64() != 0
}

/// Tables in the kernel's image, one of each level below the root. A kernel
/// that stops before it has memory reaches the serial port through them, to say
/// why, and the registers that reset the machine.
static SPARE_TABLES: [SpareTable; LEVELS - 1] = [const { SpareTable::new() }; LEVELS - 1];
static SPARES_TAKEN: AtomicUsize = AtomicUsize::new(0);

#[repr(C, align(4096))]
struct SpareTable([AtomicU64; ENTRIES_PER_TABLE]);

impl SpareTable {
    const fn new() -> SpareTable {
        SpareTable([const { AtomicU64::new(0) }; ENTRIES_PER_TABLE])
    }
}

fn spare_table() -> Option<PhysAddr> {
    let spare = SPARE_TABLES.get(SPARES_TAKEN.fetch_add(1, Ordering::Relaxed))?;
    let virt = VirtAddr::new(spare.0.as_ptr() as u64);
    translate(CurrentArch::active_kernel_root(), virt)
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
        return LeafTable::make_from(root, virt, allocate_user_table, || {}).and_then(place);
    }
    if !has_memory() {
        let root = CurrentArch::active_kernel_root();
        return LeafTable::make_from(root, virt, spare_table, || {}).and_then(place);
    }
    // What a reclaim frees may be mapped in the kernel half, whose lock it
    // then takes, so it runs without the lock.
    frame::reclaiming(0, Purpose::Kernel, |purpose| {
        let _kernel = KERNEL_TABLES.lock();
        let table = || allocate_table_once(purpose);
        match LeafTable::make_from(root, virt, table, || {}).and_then(place) {
            Err(MapError::OutOfMemory) => None,
            mapped => Some(mapped),
        }
    })
    .unwrap_or(Err(MapError::OutOfMemory))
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
    pub fn make(root: &Root, virt: VirtAddr) -> Result<LeafTable, MapError> {
        Self::make_from(root.table(), virt, allocate_user_table, || {
            root.count_table()
        })
    }

    /// The table that covers `virt` under a root of [`new_nested_root`], made
    /// if it is missing.
    #[cfg(feature = "ktest")]
    pub(super) fn make_nested(root: PhysAddr, virt: VirtAddr) -> Result<LeafTable, MapError> {
        Self::make_from(root, virt, allocate_user_table, || {})
    }

    /// [`LeafTable::make`] out of the zeroed frames of `allocate`. Calls
    /// `count` for each table that comes under the root.
    fn make_from(
        root: PhysAddr,
        virt: VirtAddr,
        allocate: impl Fn() -> Option<PhysAddr>,
        count: impl Fn(),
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
                    Ok(_) => {
                        count();
                        made
                    }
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

    /// Whether every page of `range`, which the table covers, takes stores.
    pub fn takes_stores(&self, range: Range<u64>) -> bool {
        self.entries(range).all(|entry| {
            CurrentArch::is_present(entry)
                && CurrentArch::leaf_flags(entry).contains(PageFlags::WRITE)
        })
    }

    /// Whether no page of `range`, which the table covers, is mapped or in
    /// swap.
    pub fn is_free(&self, range: Range<u64>) -> bool {
        self.entries(range).all(|entry| entry == 0)
    }

    pub fn covers(&self, virt: VirtAddr) -> bool {
        virt.as_u64() & !(span(2) - 1) == self.base
    }

    /// Maps the page at `virt`, which the table covers, to `frame`; `false`
    /// if something is mapped there, or the page is in swap.
    pub fn map(&mut self, virt: VirtAddr, frame: PhysAddr, flags: PageFlags) -> bool {
        debug_assert!(self.covers(virt) && virt.is_page_aligned());
        debug_assert!(frame.as_u64().is_multiple_of(PAGE_SIZE as u64));
        let entry = &table(self.frame)[index(virt, 1)];
        let free = entry.load(Ordering::Relaxed) == 0;
        if free {
            // Another thread that gets to the page through the entry finds
            // what was written to it before.
            entry.store(leaf_entry(frame, flags), Ordering::Release);
        }
        free
    }

    /// Maps the page at `virt`, which the table covers, to `frame`, whatever
    /// was there. The table is a guest's, whose TLBs may hold the old entry:
    /// it has less rights to the same frame.
    #[cfg(feature = "ktest")]
    pub(super) fn replace(&mut self, virt: VirtAddr, frame: PhysAddr, flags: PageFlags) {
        debug_assert!(self.covers(virt) && virt.is_page_aligned());
        let entry = &table(self.frame)[index(virt, 1)];
        entry.store(leaf_entry(frame, flags), Ordering::Release);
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

impl HeldTable {
    /// Lets the page at `virt`, which the table covers, take stores as
    /// `flags` say if it is mapped to `frame` without that. The caller
    /// flushes it as after [`protect`].
    pub fn grant_stores(&mut self, virt: VirtAddr, frame: PhysAddr, flags: PageFlags) -> bool {
        let place = &table(self.frame)[index(virt, 1)];
        let entry = place.load(Ordering::Relaxed);
        let lacks = CurrentArch::is_present(entry)
            && CurrentArch::entry_address(entry) == frame
            && !CurrentArch::leaf_flags(entry).contains(PageFlags::WRITE);
        if lacks {
            place.store(leaf_entry(frame, flags), Ordering::Relaxed);
        }
        lacks
    }
}

impl LeafTable {
    /// Notes that the page at `virt`, which the table covers and where
    /// nothing is, is in swap at `entry`.
    pub fn place_swapped(&mut self, virt: VirtAddr, entry: SwapEntry) {
        let place = &table(self.frame)[index(virt, 1)];
        debug_assert_eq!(place.load(Ordering::Relaxed), 0);
        place.store(entry.pte(), Ordering::Relaxed);
    }
}

impl HeldTable {
    /// Whether the page at `virt`, which the table covers, is still in swap
    /// at `entry`, whatever bits a CPU set in the entry that is not present.
    pub fn still_swapped(&self, virt: VirtAddr, entry: SwapEntry) -> bool {
        let pte = table(self.frame)[index(virt, 1)].load(Ordering::Relaxed);
        SwapEntry::from_pte(pte) == Some(entry)
    }

    /// Maps the page at `virt`, which is in swap, to `frame`, which holds it
    /// again. No CPU has a translation for an entry that is not present, so
    /// none needs a flush.
    pub fn fill(&mut self, virt: VirtAddr, frame: PhysAddr, flags: PageFlags) {
        let place = &table(self.frame)[index(virt, 1)];
        debug_assert!(SwapEntry::from_pte(place.load(Ordering::Relaxed)).is_some());
        place.store(leaf_entry(frame, flags), Ordering::Release);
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

/// What a last-level entry holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mapping {
    /// A frame, with these access rights.
    Page(PhysAddr, PageFlags),
    /// Nothing in memory: the page is in swap.
    Swapped(SwapEntry),
}

/// What the entry of the 4 KiB page at `virt` holds, if anything.
pub fn lookup(root: PhysAddr, virt: VirtAddr) -> Option<Mapping> {
    let place = leaf_place(root, virt)?;
    let entry = place.load(Ordering::Relaxed);
    if CurrentArch::is_present(entry) {
        let (frame, flags) = (
            CurrentArch::entry_address(entry),
            CurrentArch::leaf_flags(entry),
        );
        return Some(Mapping::Page(frame, flags));
    }
    SwapEntry::from_pte(entry).map(Mapping::Swapped)
}

/// Notes that the page at `virt`, which is mapped, was used, where the CPU
/// does not do that itself. An entry without the note is never held in a
/// TLB, so none needs a flush.
pub fn make_young(root: PhysAddr, virt: VirtAddr) {
    if let Ok((place, entry)) = leaf(root, virt) {
        if !CurrentArch::is_young(entry) {
            let _ = place.compare_exchange(
                entry,
                CurrentArch::young(entry),
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
        }
    }
}

/// Takes the note away that the page at `virt` was used, and returns whether
/// it was there. A CPU whose TLB holds the entry may use the page without
/// making the note again, until something else takes the entry's place.
pub fn take_young(root: PhysAddr, virt: VirtAddr) -> bool {
    let Ok((place, entry)) = leaf(root, virt) else {
        return false;
    };
    let is_young = CurrentArch::is_young(entry);
    if is_young {
        // Who changes the entry meanwhile uses the page, too.
        let _ = place.compare_exchange(
            entry,
            CurrentArch::old(entry),
            Ordering::AcqRel,
            Ordering::Relaxed,
        );
    }
    is_young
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

    /// Whether the page was used since its entry was made or last
    /// [`Leaf::make_old`].
    pub fn is_young(&self) -> bool {
        CurrentArch::is_young(self.entry)
    }

    /// Takes the note that the page was used away, so that the next use
    /// sets it again once the caller has flushed the page.
    pub fn make_old(&mut self) {
        let old = CurrentArch::old(self.entry);
        // The CPU may set the note meanwhile, and keeps it then.
        if self
            .place
            .compare_exchange(self.entry, old, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            self.entry = old;
        }
    }

    /// Puts the page's swap entry in place of its frame, which it returns.
    /// The caller flushes the page.
    pub fn swap_out(self, entry: SwapEntry) -> PhysAddr {
        self.place.store(entry.pte(), Ordering::Relaxed);
        self.frame()
    }
}

/// A page in swap, and its entry in the table that would map it.
pub struct Swapped<'a> {
    pub virt: VirtAddr,
    pub entry: SwapEntry,
    place: &'a AtomicU64,
}

impl Swapped<'_> {
    /// Takes the entry out, and returns it.
    pub fn clear(self) -> SwapEntry {
        self.place.store(0, Ordering::Relaxed);
        self.entry
    }

    /// Maps `frame`, which holds the page again, in place of the entry.
    pub fn fill(self, frame: PhysAddr, flags: PageFlags) {
        self.place
            .store(leaf_entry(frame, flags), Ordering::Release);
    }
}

/// What a walk of an address space finds in a last-level table.
pub enum Entry<'a> {
    Page(Leaf<'a>),
    Swapped(Swapped<'a>),
}

/// Calls `visit` for every present page in `start..end`, in address order,
/// skipping missing tables.
pub fn leaves(root: PhysAddr, start: VirtAddr, end: VirtAddr, mut visit: impl FnMut(Leaf)) {
    entries(root, start, end, |entry| {
        if let Entry::Page(leaf) = entry {
            visit(leaf);
        }
    });
}

/// [`leaves`] for who shares the address space with faults: holds each
/// last-level table while it visits the pages there.
pub fn leaves_beside(root: PhysAddr, start: VirtAddr, end: VirtAddr, mut visit: impl FnMut(Leaf)) {
    entries_beside(root, start, end, |entry| {
        if let Entry::Page(leaf) = entry {
            visit(leaf);
        }
    });
}

/// Calls `visit` for every present page and every page in swap in
/// `start..end`, in address order.
pub fn entries(root: PhysAddr, start: VirtAddr, end: VirtAddr, mut visit: impl FnMut(Entry)) {
    let range = start.as_u64()..end.as_u64();
    walk(root, LEVELS, 0, &range, false, &mut visit);
}

/// [`entries`] for who shares the address space with faults, like
/// [`leaves_beside`].
pub fn entries_beside(
    root: PhysAddr,
    start: VirtAddr,
    end: VirtAddr,
    mut visit: impl FnMut(Entry),
) {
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
    visit: &mut impl FnMut(Entry),
) {
    let leaves = || LeafTable {
        base,
        frame: table_frame,
    };
    if level == 1 {
        // A walk may take long, and others wait for this CPU's answer.
        tlb::poll();
    }
    let _held = (holds && level == 1).then(|| leaves().hold());
    let span = span(level);
    let first = range.start.saturating_sub(base) / span;
    let end = range.end.saturating_sub(base).div_ceil(span);
    for slot in first..end.min(ENTRIES_PER_TABLE as u64) {
        let low = base + slot * span;
        let place = &table(table_frame)[slot as usize];
        let entry = place.load(Ordering::Relaxed);
        if !CurrentArch::is_present(entry) {
            if let (1, Some(swapped)) = (level, SwapEntry::from_pte(entry)) {
                visit(Entry::Swapped(Swapped {
                    virt: VirtAddr::new(low),
                    entry: swapped,
                    place,
                }));
            }
            continue;
        }
        if level == 1 {
            visit(Entry::Page(Leaf {
                virt: VirtAddr::new(low),
                place,
                entry,
            }));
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
            (level == 1 && SwapEntry::from_pte(entry).is_some()).then_some(low)
        } else if level > 1 && CurrentArch::is_table(entry) {
            first_in(CurrentArch::entry_address(entry), level - 1, low, range)
        } else {
            Some(low)
        }
    })
}

/// The first page of `range` that is mapped under `root`, or in swap.
pub fn first_leaf(root: PhysAddr, range: Range<u64>) -> Option<VirtAddr> {
    first_in(root, LEVELS, 0, &range).map(VirtAddr::new)
}

/// A new root for a user address space: an empty user half and the shared
/// kernel half.
pub fn new_user_root() -> Option<PhysAddr> {
    let root = allocate_user_table()?;
    CurrentArch::init_user_root(root);
    Some(root)
}

/// A new root for the memory of a virtual machine, without a kernel half.
#[cfg(feature = "ktest")]
pub(super) fn new_nested_root() -> Option<PhysAddr> {
    allocate_user_table()
}

/// The tables that the table in `frame` leads to.
fn tables_in(frame: PhysAddr) -> impl Iterator<Item = PhysAddr> {
    table(frame)
        .iter()
        .map(|entry| entry.load(Ordering::Relaxed))
        .filter(|&entry| CurrentArch::is_present(entry) && CurrentArch::is_table(entry))
        .map(CurrentArch::entry_address)
}

/// Where the first last-level table that covers a page of `range` has the
/// first of them, which `root` need not map.
pub fn first_table(root: PhysAddr, range: Range<u64>) -> Option<VirtAddr> {
    first_table_in(root, LEVELS, 0, &range).map(VirtAddr::new)
}

/// [`first_table`] under the table in `table_frame`, which is as in [`walk`].
fn first_table_in(
    table_frame: PhysAddr,
    level: usize,
    base: u64,
    range: &Range<u64>,
) -> Option<u64> {
    if level == 1 {
        return Some(base.max(range.start));
    }
    let span = span(level);
    let first = range.start.saturating_sub(base) / span;
    let end = range.end.saturating_sub(base).div_ceil(span);
    (first..end.min(ENTRIES_PER_TABLE as u64)).find_map(|slot| {
        let entry = table(table_frame)[slot as usize].load(Ordering::Relaxed);
        if !CurrentArch::is_present(entry) || !CurrentArch::is_table(entry) {
            return None;
        }
        let below = CurrentArch::entry_address(entry);
        first_table_in(below, level - 1, base + slot * span, range)
    })
}

/// How many bytes the pages of a last-level table cover.
pub const TABLE_SPAN: u64 = span(2);

/// Tables that were taken out from under a root with all they lead to, to be
/// freed one by one. The tables of a level are in a list: each has the frame
/// number of the next where it noted whom it is charged to, which `charge`
/// has for all of them.
pub struct Detached {
    /// The first table of each level below the root's, from the last level.
    first: [u32; LEVELS - 1],
    charge: Charge,
}

impl Detached {
    pub fn is_empty(&self) -> bool {
        self.first == [frame::NO_PFN; LEVELS - 1]
    }

    fn push(&mut self, table_frame: PhysAddr, level: usize) {
        self.charge.take_over(table_frame);
        let first = &mut self.first[level - 1];
        frame::page_info(table_frame).set_note(*first);
        *first = table_frame.pfn() as u32;
    }

    /// Takes out what `root` has of `range`: whole tables where the range
    /// covers all that they lead to, and the entries of the others through
    /// `visit`. That is a few thousand steps at most, however long the range.
    /// Before anything of it is freed, the caller flushes all that the TLBs
    /// hold of the root if a table went.
    pub fn take(&mut self, root: PhysAddr, range: Range<u64>, visit: &mut impl FnMut(Entry)) {
        self.take_in(root, LEVELS, 0, &range, visit);
    }

    /// [`Detached::take`] under the table in `table_frame`, which is as in
    /// [`walk`].
    fn take_in(
        &mut self,
        table_frame: PhysAddr,
        level: usize,
        base: u64,
        range: &Range<u64>,
        visit: &mut impl FnMut(Entry),
    ) {
        if level == 1 {
            return walk(table_frame, level, base, range, false, visit);
        }
        let span = span(level);
        let first = range.start.saturating_sub(base) / span;
        let end = range.end.saturating_sub(base).div_ceil(span);
        for slot in first..end.min(ENTRIES_PER_TABLE as u64) {
            let place = &table(table_frame)[slot as usize];
            let entry = place.load(Ordering::Relaxed);
            if !CurrentArch::is_present(entry) || !CurrentArch::is_table(entry) {
                continue;
            }
            let below = CurrentArch::entry_address(entry);
            let low = base + slot * span;
            if range.start <= low && low + span <= range.end {
                place.store(0, Ordering::Relaxed);
                self.push(below, level - 1);
            } else {
                self.take_in(below, level - 1, low, range, visit);
            }
        }
    }

    /// Frees one table, after `visit` saw what it maps. `false` if none is
    /// left. The entries that `visit` gets say nothing of where they were.
    pub fn free_one(&mut self, visit: &mut impl FnMut(Entry)) -> bool {
        let Some(at) = self.first.iter().position(|&pfn| pfn != frame::NO_PFN) else {
            return false;
        };
        let table_frame = PhysAddr::from_pfn(self.first[at] as usize);
        let info = frame::page_info(table_frame);
        self.first[at] = info.note();
        info.set_note(0);
        match at {
            0 => {
                let all = 0..TABLE_SPAN;
                walk(table_frame, 1, 0, &all, false, visit);
            }
            _ => tables_in(table_frame).for_each(|table| self.push(table, at)),
        }
        free_table(table_frame);
        true
    }
}

impl Default for Detached {
    fn default() -> Self {
        Self {
            first: [frame::NO_PFN; LEVELS - 1],
            charge: Charge::default(),
        }
    }
}

impl Drop for Detached {
    fn drop(&mut self) {
        debug_assert!(self.is_empty(), "tables that nobody freed");
    }
}

/// Frees a user root that has no tables left.
pub fn free_user_root(root: PhysAddr) {
    free_table(root);
}

/// The addresses that the user half of a root translates.
pub const USER_HALF: Range<u64> = 0..USER_ROOT_SLOTS as u64 * span(LEVELS);

/// Frees every table of the user half of `root`, which maps nothing there
/// afterwards. The caller released the frames they map, and no CPU
/// translates through the root.
pub fn free_user_tables(root: PhysAddr) {
    let mut tables = Detached::default();
    tables.take(root, USER_HALF, &mut |_| {});
    while tables.free_one(&mut |_| {}) {}
}

/// The physical address of `virt`, which a page or a block maps.
pub fn translate(root: PhysAddr, virt: VirtAddr) -> Option<PhysAddr> {
    let mut current = root;
    for level in (1..=LEVELS).rev() {
        let entry = table(current)[index(virt, level)].load(Ordering::Relaxed);
        if !CurrentArch::is_present(entry) {
            return None;
        }
        let address = CurrentArch::entry_address(entry);
        if level == 1 || !CurrentArch::is_table(entry) {
            // The entry of a block may have flags where that of a page has
            // address bits.
            let start = address.as_u64() & !(span(level) - 1);
            return Some(PhysAddr::new(start + virt.as_u64() % span(level)));
        }
        current = address;
    }
    None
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

/// A zeroed frame for a page table, which nobody holds. A program waits for one
/// when there are few, as it does for its pages.
pub fn allocate_table() -> Option<PhysAddr> {
    #[cfg(feature = "ktest")]
    if !shortage::has_one() {
        return None;
    }
    let table = frame::alloc_zeroed_frame(Purpose::Spare)?;
    Some(new_table(table))
}

/// [`allocate_table`] for a program, whose group pays for it.
fn allocate_user_table() -> Option<PhysAddr> {
    let table = allocate_table()?;
    memory::charge_block(table, Kind::Table, 1);
    Some(table)
}

/// Has the memory for user tables run out, for a test.
#[cfg(feature = "ktest")]
pub(crate) mod shortage {
    use core::sync::atomic::{AtomicU64, Ordering};

    /// How many tables there is memory for.
    pub static LEFT: AtomicU64 = AtomicU64::new(u64::MAX);

    pub(super) fn has_one() -> bool {
        let take = |left: u64| match left {
            u64::MAX => Some(left),
            _ => left.checked_sub(1),
        };
        let taken = LEFT.try_update(Ordering::Relaxed, Ordering::Relaxed, take);
        taken.is_ok()
    }
}

/// [`allocate_table`] for the kernel, without reclaiming.
fn allocate_table_once(purpose: Purpose) -> Option<PhysAddr> {
    let table = frame::alloc_zeroed_frame_once(purpose)?;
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
        tables_in(table_frame).for_each(|table| release_boot_tables(table, level - 1));
    }
    frame::release_boot_frame(table_frame);
}

/// The entries of the table at `table`, through the direct map.
pub fn table(table: PhysAddr) -> &'static [AtomicU64] {
    // SAFETY: the direct map reaches every table, and whoever changes one
    // does so through these entries.
    unsafe { slice::from_raw_parts(table.to_virt().as_ptr(), ENTRIES_PER_TABLE) }
}

/// The place of the last-level entry of `virt`, if there is a table for it.
fn leaf_place(root: PhysAddr, virt: VirtAddr) -> Option<&'static AtomicU64> {
    let mut current = root;
    for level in (2..=LEVELS).rev() {
        let entry = table(current)[index(virt, level)].load(Ordering::Relaxed);
        if !CurrentArch::is_present(entry) || !CurrentArch::is_table(entry) {
            return None;
        }
        current = CurrentArch::entry_address(entry);
    }
    Some(&table(current)[index(virt, 1)])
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
