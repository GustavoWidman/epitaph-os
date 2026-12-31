//! Physical frames: one `PageInfo` per frame and a buddy allocator over
//! every usable frame.

use core::{
    hint::black_box,
    iter,
    ops::Range,
    ptr,
    sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU8, AtomicUsize, Ordering},
    time::Duration,
};

use epitaph_boot::{
    map::{self, Layout, FRAME_NOTE_SIZE, LOW_PAGES},
    memory_type_is_ram, EfiMemoryDescriptor, RAM_END, UEFI_MEMORY_TYPE_BOOT_SERVICES_CODE,
    UEFI_MEMORY_TYPE_LOADER_CODE,
};
use ram::Runs;

use super::{cache, left::Left, InitError, MemoryStats, PhysAddr, PAGE_SIZE};
use crate::{
    arch::{Arch, Cpu, CurrentArch},
    cgroup::memory,
    percpu,
    sched::reschedule_if_needed,
    sync::{relax, IrqSpinLock, IrqSpinLockGuard},
    time,
};

/// Largest block is `2^MAX_ORDER` frames (4 MiB).
pub const MAX_ORDER: usize = 10;

pub(super) const NO_PFN: u32 = u32::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameState {
    /// Not managed by the allocator: a hole, firmware memory, the kernel
    /// image, boot data or a live page table.
    Reserved = 0,
    /// First frame of a block on a free list.
    Free = 1,
    /// First frame of an allocated block.
    Allocated = 2,
    /// Any other frame of a free or allocated block.
    Tail = 3,
    /// An allocated frame that is never freed, whose owners nobody counts.
    Kept = 4,
}

/// What one more [`super::lent::Lent`] of a page adds to `PageInfo::object`.
const LENT: u16 = 1 << 2;

const _: () = assert!(size_of::<PageInfo>() == FRAME_NOTE_SIZE);
// The kernel of another layout has the fields in another order.
const _: () = assert!((core::mem::offset_of!(PageInfo, state) != 4) == cfg!(feature = "handover"));

/// Per-frame metadata, indexed by physical frame number.
///
/// `state`, `order` and the free-list links change only under the allocator
/// lock. `refcount` counts owners of an allocated block and is touched
/// without the lock.
#[cfg_attr(not(feature = "handover"), repr(C))]
pub struct PageInfo {
    refcount: AtomicU32,
    state: AtomicU8,
    order: AtomicU8,
    /// The first free object, while the block is a slab of the heap. While it
    /// is a page that programs can map, what `code` notes of it, below
    /// [`LENT`], and above that how often it is lent. Otherwise 0.
    object: AtomicU16,
    /// The next free block. While the block is allocated, what
    /// `cgroup::memory` notes of it, or 0.
    next: AtomicU32,
    /// The free block before. While the block is a page table, whether a CPU
    /// holds it. While it is a page of a program in the swap cache, the
    /// note of its swap entry; otherwise `NO_PFN`.
    prev: AtomicU32,
}

impl PageInfo {
    const fn new() -> Self {
        Self {
            refcount: AtomicU32::new(0),
            state: AtomicU8::new(FrameState::Reserved as u8),
            order: AtomicU8::new(0),
            object: AtomicU16::new(0),
            next: AtomicU32::new(NO_PFN),
            prev: AtomicU32::new(NO_PFN),
        }
    }

    pub fn state(&self) -> FrameState {
        match self.state.load(Ordering::Relaxed) {
            1 => FrameState::Free,
            2 => FrameState::Allocated,
            3 => FrameState::Tail,
            4 => FrameState::Kept,
            _ => FrameState::Reserved,
        }
    }

    /// The block order; meaningful for the first frame of a block.
    pub fn order(&self) -> usize {
        usize::from(self.order.load(Ordering::Relaxed))
    }

    /// How many owners an allocated block has: a great many if nobody counts
    /// them.
    pub fn refcount(&self) -> u32 {
        self.refcount.load(Ordering::Acquire)
    }

    /// Whether the frame stays for good, with any number of owners.
    #[inline]
    fn is_kept(&self) -> bool {
        self.state.load(Ordering::Relaxed) == FrameState::Kept as u8
    }

    /// Adds an owner to an allocated block.
    pub fn get(&self) {
        if self.is_kept() {
            return;
        }
        let previous = self.refcount.fetch_add(1, Ordering::Relaxed);
        assert!(previous != 0, "reference to a frame nobody owns");
    }

    /// What `cgroup::memory` noted of the allocated block, or 0.
    #[inline]
    pub fn note(&self) -> u32 {
        self.next.load(Ordering::Relaxed)
    }

    /// Notes what the block holds and whom it is charged to, for whoever
    /// has the only reference to it.
    #[inline]
    pub fn set_note(&self, note: u32) {
        self.next.store(note, Ordering::Relaxed);
    }

    /// The swap entry whose page the frame holds, as `mm::swap` notes it,
    /// for a page of a program.
    #[inline]
    pub fn swap_note(&self) -> Option<u32> {
        match self.prev.load(Ordering::Acquire) {
            // A page table's: never a program's page.
            0 | 1 | NO_PFN => None,
            note => Some(note),
        }
    }

    /// Notes the swap entry of the page, or `NO_PFN` for none, under the
    /// lock of the swap area.
    #[inline]
    pub fn set_swap_note(&self, note: u32) {
        self.prev.store(note, Ordering::Release);
    }

    /// Takes away one of exactly `held` references, in one step with seeing
    /// that there are that many: `false`, and nothing changes, if there are
    /// more or fewer, as an owner that the caller does not know of may drop
    /// its own meanwhile.
    pub fn put_if(&self, held: u32) -> bool {
        debug_assert!(held > 1, "the last reference goes through put_frames");
        let dropped =
            self.refcount
                .compare_exchange(held, held - 1, Ordering::AcqRel, Ordering::Acquire);
        dropped.is_ok()
    }

    /// Where the first free object of a slab is, as `heap` counts. A slab's
    /// fields change only under the heap's lock.
    pub(super) fn free_object(&self) -> u16 {
        self.object.load(Ordering::Relaxed)
    }

    /// What `code` notes of a page, which is no slab.
    #[inline]
    pub(super) fn code(&self, order: Ordering) -> u16 {
        self.object.load(order) % LENT
    }

    /// Notes `code`, which is less than [`LENT`].
    pub(super) fn set_code(&self, code: u16, order: Ordering) {
        let noted = |object: u16| object - object % LENT + code;
        self.object.update(order, Ordering::Relaxed, noted);
    }

    /// Adds an owner to a page of a program that reads what the program
    /// stores there from then on. `false`, and no owner, if the page has as
    /// many of those as can be counted.
    pub(super) fn lend(&self) -> bool {
        if self.is_kept() {
            return true;
        }
        let more = |object: u16| object.checked_add(LENT);
        let counted = (self.object).try_update(Ordering::Relaxed, Ordering::Relaxed, more);
        if counted.is_ok() {
            self.get();
        }
        counted.is_ok()
    }

    /// An owner of [`PageInfo::lend`] is about to drop its reference.
    pub(super) fn end_lend(&self) {
        if !self.is_kept() {
            self.object.fetch_sub(LENT, Ordering::Relaxed);
        }
    }

    /// How many of the page's owners are those of [`PageInfo::lend`].
    pub(super) fn lends(&self) -> u32 {
        match self.is_kept() {
            true => 0,
            false => (self.object.load(Ordering::Relaxed) / LENT).into(),
        }
    }

    /// Whether somebody reads the page who has to see what the program stores
    /// there, so that it has to stay the program's.
    pub(super) fn is_lent(&self) -> bool {
        self.lends() != 0
    }

    /// The objects of a slab that are in use, which are its owners.
    pub(super) fn objects(&self) -> u32 {
        self.refcount.load(Ordering::Relaxed)
    }

    pub(super) fn set_slab(&self, free_object: u16, objects: u32) {
        self.object.store(free_object, Ordering::Relaxed);
        self.refcount.store(objects, Ordering::Relaxed);
    }

    /// The slabs before and after a slab in the heap's list of them.
    pub(super) fn neighbours(&self) -> (u32, u32) {
        let (prev, next) = (&self.prev, &self.next);
        (prev.load(Ordering::Relaxed), next.load(Ordering::Relaxed))
    }

    pub(super) fn set_neighbours(&self, prev: u32, next: u32) {
        self.prev.store(prev, Ordering::Relaxed);
        self.next.store(next, Ordering::Relaxed);
    }

    /// Waits until no other CPU holds the page table in the block, and holds
    /// it. Until then `prev` is 0, as [`PageInfo::release_table`] leaves it,
    /// which comes first for every table.
    pub(super) fn hold_table(&self) {
        while self
            .prev
            .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            relax();
        }
    }

    pub(super) fn release_table(&self) {
        self.prev.store(0, Ordering::Release);
    }

    fn set(&self, state: FrameState, order: usize) {
        self.state.store(state as u8, Ordering::Relaxed);
        self.order.store(order as u8, Ordering::Relaxed);
    }
}

struct FreeLists {
    heads: [u32; MAX_ORDER + 1],
    total_pages: usize,
    free_pages: usize,
    /// The machine is short of memory with fewer free pages than this. Half
    /// of them are not for programs, a quarter not for files either, and an
    /// eighth not for packets: the kernel cannot do without what it asks for.
    low: usize,
    /// With fewer free pages the writer of swap begins.
    begins: usize,
    /// With as many it rests.
    rests: usize,
    /// The writer of swap sleeps until free memory runs low ([`watch`]).
    is_watched: bool,
}

/// What a page is for, which says how far it may eat into the last free
/// ones.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// What the kernel has to have. It leaves the last of them to
    /// [`Purpose::Urgent`] for as long as other memory can go instead.
    Kernel,
    /// What the kernel has to have at once: it may not wait, or nothing else
    /// went. A [`Purpose::Kernel`] becomes one on its own.
    Urgent,
    /// What a file, a pipe or a socket holds, and the stack of a program's
    /// thread, so that programs that only start others leave some, too.
    Contents,
    /// What its owner can go on without for a while, such as a packet on its way
    /// ([`super::alloc_if_spare`]). It goes before files, whose pages may have
    /// to get through the network to their disk before others can have them.
    Spare,
    /// Memory of a program, and what it has the kernel take at a size of its
    /// choice ([`super::asked`]).
    Program,
}

static FRAMES: IrqSpinLock<FreeLists> = IrqSpinLock::new(FreeLists {
    heads: [NO_PFN; MAX_ORDER + 1],
    total_pages: 0,
    free_pages: 0,
    low: 0,
    begins: 0,
    rests: 0,
    is_watched: false,
});

/// Whether there are pages for a [`Purpose::Spare`]. It changes under the lock
/// of the lists, and seldom, so it has a cache line of its own.
static HAS_SPARE: Apart = Apart(AtomicBool::new(false));

#[repr(align(128))]
struct Apart(AtomicBool);

/// Whether the machine has pages for a [`Purpose::Spare`]. If not, what the
/// kernel gave back of its last ones is not for that either: neither a page
/// that a CPU keeps nor an object of the heap. Those would go to packets one
/// by one otherwise, and the kernel would take the next page each time.
#[inline]
pub(super) fn has_spare() -> bool {
    HAS_SPARE.0.load(Ordering::Relaxed)
}

/// The first page of those that the allocator never hands out.
static LOW_RUN: AtomicUsize = AtomicUsize::new(0);

/// The first of the [`epitaph_boot::map::LOW_PAGES`] free pages below 1 MiB that the allocator
/// kept back, if the firmware left any.
pub fn low_pages() -> Option<PhysAddr> {
    match LOW_RUN.load(Ordering::Relaxed) {
        0 => None,
        pfn => Some(PhysAddr::from_pfn(pfn)),
    }
}

/// Read-only after `init`, so `page_info` needs no lock. `PAGES` has an entry
/// for each frame of `RUNS`.
static mut PAGES: *const PageInfo = ptr::null();
static mut RUNS: Runs = Runs::NONE;
/// The pages that `PAGES` has for itself, by number.
static mut NOTES: Range<usize> = 0..0;
/// Those behind them for the boot information of the next kernel, if any.
static mut ROOM: Range<usize> = 0..0;

/// Where the notes on all frames are: whole pages, one after the other.
pub fn notes() -> Range<u64> {
    let notes = &raw const NOTES;
    // SAFETY: `init` wrote it before anyone asked.
    addresses(unsafe { (*notes).clone() })
}

/// Where the next kernel's boot information goes if programs go on under it:
/// whole pages right behind [`notes`]. Empty if the machine has none to spare.
pub fn room() -> Range<u64> {
    let room = &raw const ROOM;
    // SAFETY: as above.
    addresses(unsafe { (*room).clone() })
}

fn addresses(pages: Range<usize>) -> Range<u64> {
    PhysAddr::from_pfn(pages.start).as_u64()..PhysAddr::from_pfn(pages.end).as_u64()
}

/// Takes the free memory in `memory_map`, or what is free of it if the last
/// kernel left programs. Returns how many bytes of RAM lie past the end of what
/// the kernel uses.
pub(super) fn init(
    memory_map: impl Iterator<Item = EfiMemoryDescriptor> + Clone,
    left: Option<&Left>,
) -> Result<u64, InitError> {
    let skipped = memory_map
        .clone()
        .filter(|descriptor| memory_type_is_ram(descriptor.memory_type))
        .map(|descriptor| {
            descriptor
                .end()
                .saturating_sub(descriptor.physical_start.max(RAM_END))
        })
        .sum();
    let layout = match left {
        None => Layout::of(memory_map.clone()),
        Some(left) => Layout::after(memory_map.clone(), left.free()),
    };
    let layout = layout.map_err(|err| match err {
        map::Error::NoRam | map::Error::NoPlace => InitError::BadBootInfo,
        map::Error::NoRoomForNotes => InitError::NoMemoryForPageInfo,
    })?;
    let memory_map = map::in_reach(memory_map);
    // Programs may have their memory where the firmware had its code once.
    if left.is_none() {
        for descriptor in memory_map.clone().filter(EfiMemoryDescriptor::is_usable) {
            if matches!(
                descriptor.memory_type,
                UEFI_MEMORY_TYPE_LOADER_CODE | UEFI_MEMORY_TYPE_BOOT_SERVICES_CODE
            ) {
                clear_firmware_code(&descriptor);
            }
        }
    }

    let array = PhysAddr::from_pfn(layout.notes.start)
        .to_virt()
        .as_ptr::<PageInfo>();
    for index in 0..layout.frames.frames() {
        unsafe { ptr::write(array.add(index), PageInfo::new()) };
    }
    // SAFETY: nothing reads them yet, as no other CPU runs.
    unsafe {
        PAGES = array;
        RUNS = layout.frames;
        NOTES = layout.notes.clone();
        ROOM = layout.room.clone();
    }

    // An address of 0 stands for no page, as in the lists for the next kernel,
    // so nobody gets the page there. A program that the last kernel left may
    // have it all the same.
    let none = 0..1;
    let kept = layout.notes.start..layout.room.end;
    let mut holes = [none, kept, layout.low.clone().unwrap_or(0..0)];
    holes.sort_unstable_by_key(|hole| hole.start);

    let mut frames = FRAMES.lock();
    let usable = map::usable(memory_map);
    match left {
        None => usable.for_each(|range| frames.add_around(range, &holes)),
        Some(left) => {
            map::both(usable, left.free()).for_each(|range| frames.add_around(range, &holes));
        }
    }
    // In use from the start, by what the next kernel will need.
    frames.total_pages += layout.room.len();
    frames.set_low();
    if let Some(low) = layout.low {
        LOW_RUN.store(low.start, Ordering::Relaxed);
    }
    Ok(skipped)
}

/// Takes the frames in `range`, by number, that the last kernel had in use. If
/// one of them has an owner under this kernel or is no RAM, it is `false` and
/// takes none. With `has_secrets` it wipes them first.
pub(super) fn take_back(range: Range<usize>, has_secrets: bool) -> bool {
    let is_nobodys = |pfn| {
        let state = entry_of(pfn).map(PageInfo::state);
        state == Some(FrameState::Reserved)
    };
    let are_nobodys = {
        let _frames = FRAMES.lock();
        range.clone().all(is_nobodys)
    };
    if !are_nobodys {
        return false;
    }
    if has_secrets {
        let start = PhysAddr::new((range.start * PAGE_SIZE) as u64).to_virt();
        // SAFETY: the frames are RAM without an owner. Nobody gets them before
        // they are added below, and nobody reads what the last kernel left there
        // any more.
        let bytes =
            unsafe { core::slice::from_raw_parts_mut(start.as_ptr(), range.len() * PAGE_SIZE) };
        ::random::wipe(bytes);
    }
    let mut frames = FRAMES.lock();
    frames.add_range(range.start, range.end);
    frames.set_low();
    true
}

/// Has whoever calls own the frame `pfn`, which is usable RAM and which the
/// last kernel had in use for a program. `false` if it is somebody's already.
pub(super) fn go_on_with(pfn: usize) -> bool {
    let mut frames = FRAMES.lock();
    let first = LOW_RUN.load(Ordering::Relaxed);
    let is_kept_back = first != 0 && (first..first + LOW_PAGES).contains(&pfn);
    let info = entry_of(pfn).filter(|info| info.state() == FrameState::Reserved);
    let Some(info) = info.filter(|_| !is_kept_back) else {
        return false;
    };
    info.set(FrameState::Allocated, 0);
    // Whoever has a program's page says whose it is.
    info.set_note(0);
    info.refcount.store(1, Ordering::Release);
    frames.total_pages += 1;
    frames.set_low();
    true
}

/// Zeroes frames the firmware or the loader ran code from, before they
/// become free. An emulator such as QEMU keeps its translations of the
/// code a frame last held, and while any remain, every store to the page
/// takes its self-modifying-code path: a kernel stack on such a frame runs
/// tens of times slower. Overwriting the whole page drops them all.
fn clear_firmware_code(descriptor: &EfiMemoryDescriptor) {
    let start = PhysAddr::new(descriptor.physical_start).to_virt();
    let len = descriptor.page_count as usize * PAGE_SIZE;
    // SAFETY: the range is RAM the firmware no longer uses, reached
    // through the direct map, and nothing has been placed in it yet.
    unsafe { ptr::write_bytes(start.as_ptr::<u8>(), 0, len) };
}

/// What frees memory when an allocation finds none: drops up to that many
/// clean cache pages and returns how many it dropped. It may only try its
/// locks, never wait for them, since it runs inside the allocation.
pub type Reclaim = fn(usize) -> usize;

static RECLAIM: AtomicUsize = AtomicUsize::new(0);
/// The CPU running a reclaim, plus one, or zero. An allocation the reclaim
/// itself makes, or an interrupt on its CPU makes, fails rather than
/// reclaiming again; one on another CPU waits for it and tries again.
static RECLAIMING: AtomicUsize = AtomicUsize::new(0);

/// Installs what frees memory when an allocation finds none.
pub fn set_reclaim(reclaim: Reclaim) {
    RECLAIM.store(reclaim as usize, Ordering::Release);
}

/// Runs the reclaim hook for an allocation of `2^order` frames that found
/// none; returns whether trying again may succeed. Callers must hold
/// neither the frame lists nor the heap, which freeing takes.
pub(super) fn reclaim_for(order: usize) -> bool {
    let hook = RECLAIM.load(Ordering::Acquire);
    if hook == 0 || !percpu::ready() {
        return false;
    }
    let me = percpu::this().id + 1;
    match RECLAIMING.compare_exchange(0, me, Ordering::Acquire, Ordering::Relaxed) {
        Ok(_) => {}
        Err(owner) if owner == me => return false,
        Err(_) => {
            // Another CPU frees memory; the caller tries what it freed.
            while RECLAIMING.load(Ordering::Acquire) != 0 {
                super::tlb::poll();
                core::hint::spin_loop();
            }
            return true;
        }
    }
    // SAFETY: only `set_reclaim` stores a non-zero value, a `Reclaim`.
    let hook: Reclaim = unsafe { core::mem::transmute::<usize, Reclaim>(hook) };
    // Enough for the request and some slack, so the next allocations do
    // not land here at once.
    let wanted = (1usize << order).max(256);
    let began = time::now();
    let freed = crate::sched::memory_stall(|| hook(wanted));
    if freed < wanted {
        let now = time::now();
        let next = now + now.saturating_duration_since(began) * REST;
        percpu::this()
            .next_reclaim
            .store(next.as_nanos(), Ordering::Relaxed);
    }
    RECLAIMING.store(0, Ordering::Release);
    freed > 0
}

/// 4 MiB and 64 MiB.
const LEAST_LOW: usize = 1 << 10;
const MOST_LOW: usize = 16 << 10;

/// With fewer free pages than this, the machine is short of memory.
pub fn kept() -> usize {
    FRAMES.lock().low
}

/// What somebody set [`kept`] to, or 0.
static KEPT: AtomicUsize = AtomicUsize::new(0);
/// `/proc/sys/vm/watermark_scale_factor`: how many more pages than [`kept`] are
/// free when the writer of swap begins, in parts of 10,000 of the memory, if
/// that is more than without the setting.
static AHEAD: AtomicU32 = AtomicU32::new(10);

/// Has [`kept`] return `pages`, or `false` if that is less than the kernel needs
/// or more than a quarter of the memory.
pub fn keep_free(pages: usize) -> bool {
    let mut frames = FRAMES.lock();
    let is_right = (LEAST_LOW..=frames.most_kept()).contains(&pages);
    if is_right {
        KEPT.store(pages, Ordering::Relaxed);
        frames.set_low();
    }
    is_right
}

pub fn ahead() -> u32 {
    AHEAD.load(Ordering::Relaxed)
}

pub fn set_ahead(part: u32) {
    let mut frames = FRAMES.lock();
    AHEAD.store(part, Ordering::Relaxed);
    frames.set_low();
}

/// How many free pages the machine keeps from programs, and more than from any
/// other [`Purpose`].
pub fn kept_from_programs() -> usize {
    FRAMES.lock().kept_from(Purpose::Program)
}

/// How many free pages the machine keeps from files and the stacks of threads.
#[cfg(feature = "handover")]
pub(super) fn kept_from_files() -> usize {
    FRAMES.lock().kept_from(Purpose::Contents)
}

/// How many more pages would have to be free for the machine not to be
/// short of memory.
pub fn shortage() -> usize {
    missing(1)
}

/// How many more pages would have to be free for `times` as many as those with
/// which the machine is short of memory. Those in the caches of the CPUs do
/// not count.
pub fn missing(times: usize) -> usize {
    let frames = FRAMES.lock();
    (times * frames.low).saturating_sub(frames.free_pages)
}

/// How many more pages would have to be free for the writer of swap to rest.
/// Those in the caches of the CPUs do not count.
pub fn missing_ahead() -> usize {
    let frames = FRAMES.lock();
    frames.rests.saturating_sub(frames.free_pages)
}

/// Whether the writer of swap waits for free memory to run low.
#[cfg(feature = "ktest")]
pub(crate) fn is_watched() -> bool {
    FRAMES.lock().is_watched
}

/// Whether free memory runs low, so that the writer of swap has to make room. If
/// not, whoever takes the frame with which it does calls
/// [`super::swap::runs_low`], once. The lock orders the two: either this sees
/// that the frame is gone, or its taker sees that somebody waits for that.
pub(super) fn watch() -> bool {
    let mut frames = FRAMES.lock();
    let runs_low = frames.runs_low();
    frames.is_watched = !runs_low;
    runs_low
}

/// Allocates `2^order` contiguous frames with a reference count of one.
/// A single frame comes from this CPU's cache when it has one. When there
/// are none, the cache gives clean pages back and the allocation tries
/// once more.
pub fn alloc_frames(order: usize) -> Option<PhysAddr> {
    reclaiming(order, Purpose::Kernel, |purpose| {
        alloc_block_once(order, purpose)
    })
}

/// A single frame like those of [`alloc_frames`], unless only those are left
/// that are not for `purpose`.
pub fn alloc_frame(purpose: Purpose) -> Option<PhysAddr> {
    reclaiming(0, purpose, alloc_frame_once)
}

/// Like [`alloc_frame`], filled with zeroes.
pub fn alloc_zeroed_frame(purpose: Purpose) -> Option<PhysAddr> {
    alloc_frame(purpose).map(|frame| zeroed(frame, 0))
}

/// Whether `pages` more pages leave those that are not for `purpose`, after
/// reclaiming if need be. Those in the caches of the CPUs do not count, but
/// up to [`PROMISED`] go into that of this CPU, for single frames and slabs
/// before the task waits: no other CPU takes them from there, and the task is
/// not preempted.
pub(super) fn set_aside(pages: usize, purpose: Purpose) -> bool {
    let order = pages.next_power_of_two().trailing_zeros() as usize;
    let promised = |purpose| {
        let serves = || FRAMES.lock().serves(purpose, pages);
        let stocked = cache::with_frames(|frames| stock(frames, pages, purpose));
        stocked.unwrap_or_else(serves).then_some(())
    };
    reclaiming(order, purpose, promised).is_some()
}

/// For how many pages a CPU's cache has room when a refill is done.
pub(crate) const PROMISED: usize = cache::FRAMES / 2;

fn stock(
    frames: &mut cache::Stack<u32, { cache::FRAMES }>,
    pages: usize,
    purpose: Purpose,
) -> bool {
    let mut lists = FRAMES.lock();
    if !lists.serves(purpose, pages) {
        return false;
    }
    let wanted = pages.min(PROMISED).saturating_sub(frames.len());
    let added = (0..wanted).take_while(|_| lists.move_to(frames)).count();
    note_shortage(lists);
    cache::count_cached(added as isize);
    added == wanted
}

/// What `alloc` returns for `purpose`, with reclaims in between until that is
/// something.
pub(super) fn reclaiming<T>(
    order: usize,
    purpose: Purpose,
    alloc: impl Fn(Purpose) -> Option<T>,
) -> Option<T> {
    alloc(purpose).or_else(|| after_reclaiming(order, purpose, alloc))
}

/// [`reclaiming`] for an `alloc` that found nothing. What the kernel has to
/// have it gets of the last pages in the end, or at once where it may not wait
/// or a reclaim gives little. What can be done without is not worth a reclaim
/// there.
#[cold]
pub(super) fn after_reclaiming<T>(
    order: usize,
    purpose: Purpose,
    alloc: impl Fn(Purpose) -> Option<T>,
) -> Option<T> {
    let takes_turns = matches!(purpose, Purpose::Kernel | Purpose::Spare);
    let tries = |purpose, is_worth_it: &dyn Fn() -> bool| {
        for _ in 0..RECLAIM_TRIES {
            if !is_worth_it() || !reclaim_for(order) {
                return None;
            }
            if let Some(got) = alloc(purpose) {
                return Some(got);
            }
        }
        None
    };
    let got = tries(purpose, &|| !takes_turns || may_wait() && !reclaims_rest());
    if got.is_some() || purpose != Purpose::Kernel {
        return got;
    }
    alloc(Purpose::Urgent).or_else(|| tries(Purpose::Urgent, &|| true))
}

/// Whether a buffer of `pages` single frames for `purpose` has them, once
/// reclaims have made room if need be, or for the kernel with its last pages.
/// It holds none of them yet: others may take some before the buffer does.
pub fn has_frames(pages: usize, purpose: Purpose) -> bool {
    let takes_turns = matches!(purpose, Purpose::Kernel | Purpose::Spare);
    let is_worth_it = || !takes_turns || may_wait() && !reclaims_rest();
    comes_to(pages, purpose, is_worth_it)
        || purpose == Purpose::Kernel && comes_to(pages, Purpose::Urgent, || true)
}

/// Whether there are `pages` pages for `purpose`, with reclaims for as long as
/// they bring it closer to that.
fn comes_to(pages: usize, purpose: Purpose, is_worth_it: impl Fn() -> bool) -> bool {
    let lacks = || {
        let cached = cache::with_frames(|frames| frames.len()).unwrap_or(0);
        let lists = FRAMES.lock();
        (lists.kept_from(purpose) + pages).saturating_sub(lists.free_pages + cached)
    };
    let mut least = lacks();
    let mut tries = RECLAIM_TRIES;
    while least > 0 {
        if tries == 0 || !is_worth_it() || !reclaim_for(0) {
            return false;
        }
        let left = lacks();
        tries = if left < least {
            RECLAIM_TRIES
        } else {
            tries - 1
        };
        least = least.min(left);
    }
    true
}

/// Whether this CPU came by with little from a reclaim a moment ago.
fn reclaims_rest() -> bool {
    percpu::ready() && time::now().as_nanos() < percpu::this().next_reclaim.load(Ordering::Relaxed)
}

/// For how many times as long as it took a reclaim that gave little is the last
/// one of its CPU.
const REST: u32 = 16;

/// Whether interrupts are let in, which they are not under a lock that a
/// handler may take, nor in a handler.
fn may_wait() -> bool {
    let enabled = CurrentArch::cpu().disable_interrupts();
    CurrentArch::cpu().restore_interrupts(enabled);
    enabled
}

/// How many reclaims that do not help an allocation waits for before it fails.
pub(super) const RECLAIM_TRIES: usize = 4;

/// Like [`alloc_frames`] without reclaiming, for what can be done without, and
/// for the heap, which holds its lock while it asks for a frame. `None` if only
/// those are left that are not for `purpose`.
pub(crate) fn alloc_block_once(order: usize, purpose: Purpose) -> Option<PhysAddr> {
    match order {
        0 => alloc_frame_once(purpose),
        _ => allocate(order, purpose, FreeLists::allocate),
    }
}

fn alloc_frame_once(purpose: Purpose) -> Option<PhysAddr> {
    if purpose == Purpose::Spare && !has_spare() {
        return None;
    }
    let cached = cache::with_frames(|frames| take_cached(frames, purpose));
    let Some(pfn) = cached.flatten() else {
        return allocate(0, purpose, FreeLists::allocate);
    };
    let frame = PhysAddr::from_pfn(pfn as usize);
    page_info(frame).refcount.store(1, Ordering::Release);
    note_taken(1);
    Some(frame)
}

/// A frame from the cache of this CPU as it is.
pub(super) fn take_at_hand() -> Option<PhysAddr> {
    let pfn = cache::with_frames(cache::Stack::pop).flatten()?;
    cache::count_cached(-1);
    let frame = PhysAddr::from_pfn(pfn as usize);
    page_info(frame).refcount.store(1, Ordering::Release);
    note_taken(1);
    Some(frame)
}

/// Has `take` take `2^order` frames off the free lists, if that leaves those
/// that are not for `purpose`.
fn allocate(
    order: usize,
    purpose: Purpose,
    take: fn(&mut FreeLists, usize) -> Option<usize>,
) -> Option<PhysAddr> {
    let mut lists = FRAMES.lock();
    if !lists.serves(purpose, 1 << order) {
        return None;
    }
    let pfn = take(&mut lists, order)?;
    note_shortage(lists);
    note_taken(1 << order);
    Some(PhysAddr::from_pfn(pfn))
}

/// Somebody has `count` more frames, or fewer if it is negative.
#[inline]
fn note_taken(count: isize) {
    #[cfg(feature = "handover")]
    super::taken::note(count);
    #[cfg(not(feature = "handover"))]
    let _ = count;
}

/// Has the thread that took frames see to it that the machine has some left, and
/// wakes the writer of swap if it waits for this.
fn note_shortage(mut lists: IrqSpinLockGuard<'_, FreeLists>) {
    let short = lists.free_pages < lists.low;
    let is_awaited = lists.is_watched && lists.runs_low();
    if is_awaited {
        lists.is_watched = false;
    }
    drop(lists);
    if is_awaited {
        super::swap::runs_low();
    }
    if short {
        memory::owe();
    }
}

/// A frame from the cache, which refills from the free lists when empty.
/// Cached frames are allocated blocks of order 0 that nobody owns. Those that
/// stay in the cache may go to a program, so the last ones that are not for
/// programs do not come along with one for the kernel.
fn take_cached(frames: &mut cache::Stack<u32, { cache::FRAMES }>, purpose: Purpose) -> Option<u32> {
    if let Some(pfn) = frames.pop() {
        cache::count_cached(-1);
        return Some(pfn);
    }
    let wanted = frames.refill_count();
    let mut lists = FRAMES.lock();
    let mut added = 0;
    for at in 0..wanted {
        let purpose = if at == 0 { purpose } else { Purpose::Program };
        if !lists.serves(purpose, 1) || !lists.move_to(frames) {
            break;
        }
        added += 1;
    }
    note_shortage(lists);
    cache::count_cached(added);
    let pfn = frames.pop()?;
    cache::count_cached(-1);
    Some(pfn)
}

/// Allocates `2^order` contiguous frames, aligned to their size, that are a
/// block each: every one has a reference of its own and is freed on its own.
/// Does not reclaim when there are none, as single frames serve as well.
pub(crate) fn alloc_row(order: usize, purpose: Purpose) -> Option<PhysAddr> {
    allocate(order, purpose, FreeLists::allocate_row)
}

/// Gives a frame from a CPU's cache back to the free lists.
pub(super) fn free_cached(pfn: usize) {
    FRAMES.lock().free(pfn, 0);
}

/// Puts a frame nobody owns any more back, into this CPU's cache when it
/// is a single frame, and whoever it was charged to has it no more.
fn release(pfn: usize, order: usize) {
    let info = page_info(PhysAddr::from_pfn(pfn));
    let note = info.note();
    if note != 0 {
        memory::uncharge(note, 1 << order);
        info.set_note(0);
    }
    info.object.store(0, Ordering::Relaxed);
    info.prev.store(NO_PFN, Ordering::Relaxed);
    note_taken(-(1 << order));
    if order == 0 {
        let cached = cache::with_frames(|frames| {
            if !frames.push(pfn as u32) {
                let mut lists = FRAMES.lock();
                frames.drain_half(|pfn| lists.free(pfn as usize, 0));
                drop(lists);
                cache::count_cached(-(cache::FRAMES as isize / 2));
                frames.push(pfn as u32);
            }
            cache::count_cached(1);
        });
        if cached.is_some() {
            return;
        }
    }
    FRAMES.lock().free(pfn, order);
}

/// Like `alloc_frames`, with the frames filled with zeroes.
pub fn alloc_zeroed_frames(order: usize) -> Option<PhysAddr> {
    alloc_frames(order).map(|frames| zeroed(frames, order))
}

/// Like [`alloc_zeroed_frame`], without reclaiming for it.
pub(super) fn alloc_zeroed_frame_once(purpose: Purpose) -> Option<PhysAddr> {
    alloc_frame_once(purpose).map(|frame| zeroed(frame, 0))
}

/// Fills a new block with zeroes.
fn zeroed(frames: PhysAddr, order: usize) -> PhysAddr {
    // SAFETY: the block is the caller's alone.
    unsafe { ptr::write_bytes(frames.to_virt().as_ptr::<u8>(), 0, PAGE_SIZE << order) };
    frames
}

/// Returns a block from `alloc_frames` regardless of its reference count.
pub fn free_frames(frames: PhysAddr, order: usize) {
    let info = page_info(frames);
    assert!(
        info.state() == FrameState::Allocated && info.order() == order,
        "freeing a frame that is not an allocated block of this order"
    );
    info.refcount.store(0, Ordering::Release);
    release(frames.pfn(), order);
}

/// Keeps the single frame at `frame`, of which the caller is the only owner,
/// for good. Its owners are not counted from here on: any number of page table
/// entries may have it, and CPUs that map it do not wait for each other.
pub fn keep(frame: PhysAddr) {
    const MANY: u32 = 1 << 31;
    let info = page_info(frame);
    let _lists = FRAMES.lock();
    assert!(
        info.state() == FrameState::Allocated && info.order() == 0 && info.refcount() == 1,
        "keeping a frame that is somebody else's"
    );
    info.refcount.store(MANY, Ordering::Relaxed);
    info.set(FrameState::Kept, 0);
}

/// Drops one owner of an allocated block and frees it when none remain.
pub fn put_frames(frames: PhysAddr) {
    let info = page_info(frames);
    if info.is_kept() {
        return;
    }
    let previous = info.refcount.fetch_sub(1, Ordering::AcqRel);
    assert!(previous != 0, "reference count underflow");
    if previous == 1 {
        release(frames.pfn(), info.order());
    } else if previous == 2 && info.swap_note().is_some() {
        // Only the swap cache has the page now.
        super::swap::unmapped(frames);
    }
}

/// What [`touch_notes`] did.
pub struct Touched {
    /// The pages that the notes on all frames take.
    pub pages: usize,
    /// Those that it stored to before its time was over.
    pub done: usize,
    /// Those of them that the machine did not have at hand.
    pub late: usize,
    /// How long it waited for these.
    pub waited: Duration,
}

/// Stores to each page of the notes on all frames, but begins with none after
/// `limit`. The notes do not change.
pub fn touch_notes(limit: Duration) -> Touched {
    /// Longer than a page takes that is in memory.
    const LATE: Duration = Duration::from_micros(10);
    const NOTES: usize = PAGE_SIZE / FRAME_NOTE_SIZE;
    // SAFETY: `init` wrote both before anyone asked.
    let (first, notes) = unsafe {
        let runs = &raw const RUNS;
        (PAGES, (&*runs).frames())
    };
    let mut touched = Touched {
        pages: notes.div_ceil(NOTES),
        done: 0,
        late: 0,
        waited: Duration::ZERO,
    };
    let begin = time::now();
    for index in (0..notes).step_by(NOTES) {
        let start = time::now();
        if start.saturating_duration_since(begin) >= limit {
            break;
        }
        // SAFETY: `init` wrote an entry for each of these.
        let info = unsafe { &*first.add(index) };
        // A compiler that knew the 0 could leave the store out.
        info.refcount.fetch_or(black_box(0), Ordering::Relaxed);
        let took = time::now().saturating_duration_since(start);
        if took >= LATE {
            touched.late += 1;
            touched.waited += took;
        }
        touched.done += 1;
        reschedule_if_needed();
    }
    touched
}

/// How many frames are free, with those that CPUs keep.
pub fn free_pages() -> usize {
    FRAMES.lock().free_pages + cache::CACHED_FRAMES.load(Ordering::Relaxed)
}

/// Hands a frame the loader reserved, such as a table of the identity map,
/// to the allocator once nothing uses it.
pub fn release_boot_frame(frame: PhysAddr) {
    let info = page_info(frame);
    assert!(
        info.state() == FrameState::Reserved,
        "releasing a managed frame"
    );
    let pfn = frame.pfn();
    FRAMES.lock().add_range(pfn, pfn + 1);
}

#[inline]
pub fn page_info(frame: PhysAddr) -> &'static PageInfo {
    entry_of(frame.pfn()).expect("a frame outside RAM")
}

/// The entry of the frame with the number `pfn`, if it is RAM or in a narrow
/// hole of it.
#[inline]
fn entry_of(pfn: usize) -> Option<&'static PageInfo> {
    // SAFETY: `init` wrote both before anyone asked, with an entry for every
    // index that `RUNS` gives.
    unsafe {
        let runs = &raw const RUNS;
        (&*runs).index(pfn).map(|index| &*PAGES.add(index))
    }
}

/// What the free lists have.
pub(super) struct FreeBlocks {
    pub pages: usize,
    /// With fewer free pages the machine is short of memory.
    pub low: usize,
    /// How many blocks there are of each order, if the machine is short of
    /// memory. Else there may be too many to count.
    pub blocks: Option<[usize; MAX_ORDER + 1]>,
}

/// What the free lists have, or `None` if somebody changes them.
pub(super) fn free_blocks() -> Option<FreeBlocks> {
    let lists = FRAMES.try_lock()?;
    let count = |head| {
        let next = |pfn: &u32| Some(entry_of(*pfn as usize)?.next.load(Ordering::Relaxed));
        let blocks = iter::successors(Some(head), next);
        blocks
            .take_while(|pfn| *pfn != NO_PFN)
            .take(lists.free_pages)
            .count()
    };
    Some(FreeBlocks {
        pages: lists.free_pages,
        low: lists.low,
        blocks: (lists.free_pages < lists.low).then(|| lists.heads.map(count)),
    })
}

/// Whether the machine is short of memory, or somebody changes the free lists.
pub(crate) fn may_be_short() -> bool {
    FRAMES
        .try_lock()
        .is_none_or(|lists| lists.free_pages < lists.low)
}

pub fn stats() -> MemoryStats {
    let frames = FRAMES.lock();
    let cached = cache::CACHED_FRAMES.load(Ordering::Relaxed);
    MemoryStats {
        total_bytes: (frames.total_pages * PAGE_SIZE) as u64,
        free_bytes: ((frames.free_pages + cached) * PAGE_SIZE) as u64,
    }
}

impl FreeLists {
    /// How many free pages are not for `purpose`.
    fn kept_from(&self, purpose: Purpose) -> usize {
        match purpose {
            Purpose::Urgent => 0,
            Purpose::Kernel => self.low / 8,
            Purpose::Spare => self.low / 16 * 3,
            Purpose::Contents => self.low / 4,
            Purpose::Program => self.low / 2,
        }
    }

    /// Whether `pages` may go to `purpose`.
    fn serves(&self, purpose: Purpose, pages: usize) -> bool {
        self.free_pages >= self.kept_from(purpose) + pages
    }

    /// Moves a free frame to a CPU's cache that has room; `false` if there is
    /// none.
    fn move_to(&mut self, frames: &mut cache::Stack<u32, { cache::FRAMES }>) -> bool {
        let Some(pfn) = self.allocate(0) else {
            return false;
        };
        entry_of(pfn).unwrap().refcount.store(0, Ordering::Relaxed);
        frames.push(pfn as u32)
    }

    fn set_low(&mut self) {
        let usual = (self.total_pages / 64).clamp(LEAST_LOW, MOST_LOW);
        self.low = match KEPT.load(Ordering::Relaxed) {
            0 => usual,
            kept => kept.min(self.most_kept()).max(LEAST_LOW),
        };
        let part = AHEAD.load(Ordering::Relaxed) as usize;
        let ahead = self.total_pages / 10_000 * part;
        // With the most of both settings that is less than the memory, so the
        // writer does come to rest.
        self.begins = self.low + ahead.max(usual);
        self.rests = self.begins + ahead.max(2 * usual);
        self.note_spare();
    }

    /// The most that `low` may be.
    fn most_kept(&self) -> usize {
        self.total_pages / 4
    }

    /// Whether the machine will soon be short of memory if this goes on.
    fn runs_low(&self) -> bool {
        self.free_pages < self.begins
    }

    /// Keeps [`HAS_SPARE`] right after a change.
    fn note_spare(&self) {
        let has = self.serves(Purpose::Spare, 1);
        if has_spare() != has {
            HAS_SPARE.0.store(has, Ordering::Relaxed);
        }
    }

    /// Adds the frames in `range` that are in none of the `holes`, which are in
    /// order.
    fn add_around(&mut self, range: Range<usize>, holes: &[Range<usize>]) {
        let Range { mut start, end } = range;
        for hole in holes {
            self.add_range(start, end.min(hole.start).max(start));
            start = start.max(hole.end).min(end);
        }
        self.add_range(start, end);
    }

    fn add_range(&mut self, mut start: usize, end: usize) {
        while start < end {
            let order = (0..=MAX_ORDER)
                .rev()
                .find(|&order| start.is_multiple_of(1 << order) && start + (1 << order) <= end)
                .unwrap_or(0);
            self.total_pages += 1 << order;
            self.release(start, order);
            start += 1 << order;
        }
    }

    fn allocate(&mut self, order: usize) -> Option<usize> {
        let mut current = (order..=MAX_ORDER).find(|&order| self.heads[order] != NO_PFN)?;
        let pfn = self.heads[current] as usize;
        self.unlink(pfn, current);
        while current > order {
            current -= 1;
            let half = pfn + (1 << current);
            entry_of(half).unwrap().set(FrameState::Free, current);
            self.push(half, current);
        }
        let info = entry_of(pfn).unwrap();
        info.set(FrameState::Allocated, order);
        info.set_note(0);
        info.prev.store(NO_PFN, Ordering::Relaxed);
        info.refcount.store(1, Ordering::Release);
        self.free_pages -= 1 << order;
        self.note_spare();
        Some(pfn)
    }

    /// Like `allocate`, with every frame a block of its own.
    fn allocate_row(&mut self, order: usize) -> Option<usize> {
        let first = self.allocate(order)?;
        for pfn in first..first + (1 << order) {
            let info = entry_of(pfn).unwrap();
            info.set(FrameState::Allocated, 0);
            info.set_note(0);
            info.prev.store(NO_PFN, Ordering::Relaxed);
            info.refcount.store(1, Ordering::Release);
        }
        Some(first)
    }

    fn free(&mut self, pfn: usize, order: usize) {
        let info = entry_of(pfn).expect("freeing a frame outside RAM");
        assert!(
            info.state() == FrameState::Allocated && info.order() == order,
            "freeing a frame that is not an allocated block of this order"
        );
        self.release(pfn, order);
    }

    /// Puts a block on the free lists, merging it with free buddies.
    fn release(&mut self, mut pfn: usize, mut order: usize) {
        self.free_pages += 1 << order;
        self.note_spare();
        while order < MAX_ORDER {
            let buddy = pfn ^ (1 << order);
            match entry_of(buddy) {
                Some(buddy_info)
                    if buddy_info.state() == FrameState::Free && buddy_info.order() == order =>
                {
                    self.unlink(buddy, order);
                    buddy_info.set(FrameState::Tail, 0);
                    entry_of(pfn).unwrap().set(FrameState::Tail, 0);
                    pfn = pfn.min(buddy);
                    order += 1;
                }
                _ => break,
            }
        }
        entry_of(pfn).unwrap().set(FrameState::Free, order);
        self.push(pfn, order);
    }

    fn push(&mut self, pfn: usize, order: usize) {
        let info = entry_of(pfn).unwrap();
        let head = self.heads[order];
        info.prev.store(NO_PFN, Ordering::Relaxed);
        info.next.store(head, Ordering::Relaxed);
        if head != NO_PFN {
            entry_of(head as usize)
                .unwrap()
                .prev
                .store(pfn as u32, Ordering::Relaxed);
        }
        self.heads[order] = pfn as u32;
    }

    fn unlink(&mut self, pfn: usize, order: usize) {
        let info = entry_of(pfn).unwrap();
        let next = info.next.load(Ordering::Relaxed);
        let prev = info.prev.load(Ordering::Relaxed);
        if prev == NO_PFN {
            self.heads[order] = next;
        } else {
            entry_of(prev as usize)
                .unwrap()
                .next
                .store(next, Ordering::Relaxed);
        }
        if next != NO_PFN {
            entry_of(next as usize)
                .unwrap()
                .prev
                .store(prev, Ordering::Relaxed);
        }
    }
}
