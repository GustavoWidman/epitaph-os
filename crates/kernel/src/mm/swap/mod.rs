//! Swap: where pages of programs' private memory go when memory runs short,
//! and come back from on the next touch. `docs/architecture.md` describes
//! the design; the `swap` crate has the formats and the slot maps.
//!
//! A page on its way out or back in is in the swap cache: its slot names
//! the frame, the frame notes its entry, and the cache holds a reference to
//! the frame. A frame in the cache is mapped read-only wherever it is
//! mapped, so it stays what its slot holds once that is written.
//!
//! An area that is a disk in memory gets each page at once, by whoever writes
//! it, and gives it back so. A page has no place there but while it is in swap
//! alone, or memory would hold it twice. The area may decline a page, which then
//! stays in the cache until another reclaim tries it again.
//!
//! Locks, outermost first: an address space, a held last-level table, the
//! table of areas, one area's slots, a part of a disk in memory, the frame
//! lists. No I/O happens under any of them, and nothing frees a frame under an
//! area's lock.

mod area;
pub mod record;
mod writer;

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

use ::swap::{Entry, Swappiness, AREAS as MOST_AREAS};

pub use self::{
    area::{is_left_on, opened, reopens, swapoff, swapon, Area},
    writer::{
        is_full, is_scarce, may_take, reclaim, reclaim_idle, reclaim_rest, wake_writer, was_full,
        was_scarce, write, Hand,
    },
};
use super::{
    frame::{self, Purpose},
    PhysAddr, PAGE_SIZE,
};
use crate::{
    block::zram,
    cgroup::memory::{self, Choice, Looks, Waited},
    mm::user::Fault,
    sched::{reschedule_if_needed, WaitQueue},
    sync::IrqSpinLock,
};
pub(crate) use writer::deliver;
pub(super) use writer::runs_low;
#[cfg(feature = "ktest")]
pub(crate) use writer::{LOOKS, TOLD};

/// The areas in use, by number, and the order in which pages go to them.
struct Table {
    areas: [Option<Arc<Area>>; MOST_AREAS],
    /// The numbers of the areas, by priority from the highest.
    order: [u8; MOST_AREAS],
    len: usize,
}

static TABLE: IrqSpinLock<Table> = IrqSpinLock::new(Table {
    areas: [const { None }; MOST_AREAS],
    order: [0; MOST_AREAS],
    len: 0,
});

/// Pages in the swap cache, and pages read from and written to swap.
static CACHED: AtomicU64 = AtomicU64::new(0);
static PAGES_IN: AtomicU64 = AtomicU64::new(0);
static PAGES_OUT: AtomicU64 = AtomicU64::new(0);
/// Turns over the areas of one priority.
static TURN: AtomicUsize = AtomicUsize::new(0);
/// How often an area came or went.
static CHANGES: AtomicU64 = AtomicU64::new(0);
/// Who waits for a read or a write of a slot to end.
static IO: WaitQueue = WaitQueue::new();

/// How many pages after one that a fault reads go with it, as a power of
/// two: `/proc/sys/vm/page-cluster`.
pub static CLUSTER: AtomicU32 = AtomicU32::new(3);
/// The most `CLUSTER` gives.
const MOST_CLUSTER: usize = 5;

/// `/proc/sys/vm/swappiness`.
pub static SWAPPINESS: AtomicU32 = AtomicU32::new(Swappiness::USUAL);

pub fn swappiness() -> Swappiness {
    Swappiness::new(SWAPPINESS.load(Ordering::Relaxed))
}

/// What `/proc/meminfo` and `/proc/vmstat` say of swap.
#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    pub total: u64,
    pub free: u64,
    pub cached: u64,
    pub pages_in: u64,
    pub pages_out: u64,
}

/// How often an area came or went, for who polls `/proc/swaps`.
pub fn changes() -> u64 {
    CHANGES.load(Ordering::Relaxed)
}

pub fn stats() -> Stats {
    let (mut total, mut used) = (0, 0);
    for_each_area(|area| {
        if area.is_taking() {
            let slots = area.slots.lock();
            total += u64::from(slots.good());
            used += u64::from(slots.used());
        }
    });
    Stats {
        total,
        free: total.saturating_sub(used),
        cached: CACHED.load(Ordering::Relaxed),
        pages_in: PAGES_IN.load(Ordering::Relaxed),
        pages_out: PAGES_OUT.load(Ordering::Relaxed),
    }
}

/// Calls `f` on every area, by priority from the highest.
pub fn for_each_area(f: impl FnMut(&Arc<Area>)) {
    let mut areas: [Option<Arc<Area>>; MOST_AREAS] = [const { None }; MOST_AREAS];
    {
        let table = TABLE.lock();
        for (at, &index) in table.order[..table.len].iter().enumerate() {
            areas[at] = table.areas[usize::from(index)].clone();
        }
    }
    areas.iter().flatten().for_each(f);
}

/// Calls `f` on every area, in the order of their places, which is how
/// `/proc/swaps` lists them.
pub fn for_each_area_in_place(f: impl FnMut(&Arc<Area>)) {
    let areas = TABLE.lock().areas.clone();
    areas.iter().flatten().for_each(f);
}

fn area(index: usize) -> Option<Arc<Area>> {
    TABLE.lock().areas.get(index)?.clone()
}

fn frame_of(pfn: u32) -> PhysAddr {
    PhysAddr::from_pfn(pfn as usize)
}

/// The entry of the swap cache's page at `frame`.
pub fn entry_of(frame: PhysAddr) -> Option<Entry> {
    Entry::from_note(frame::page_info(frame).swap_note()?)
}

/// Takes the page at `frame` out of the swap cache: the caller has its
/// slot's lock and took the frame out of the slot.
fn uncache(frame: PhysAddr) {
    frame::page_info(frame).set_swap_note(frame::NO_PFN);
    CACHED.fetch_sub(1, Ordering::Relaxed);
}

/// What took a slot off the books, given back once no lock is held.
#[derive(Default)]
#[must_use]
struct Gone {
    owner: Option<u32>,
    frame: Option<PhysAddr>,
    /// What a disk in memory had the page in, if nothing else is there.
    kept: Option<zram::Frame>,
}

impl Gone {
    fn finish(self) {
        if let Some(owner) = self.owner {
            memory::uncharge_swap(owner);
        }
        if let Some(frame) = self.frame {
            frame::put_frames(frame);
        }
        drop(self.kept);
    }

    /// Finishes each of `gone` where it is, as a copy of them all would take a
    /// good part of the stack.
    fn finish_all(gone: &mut [Option<Gone>]) {
        let some = gone.iter_mut().filter_map(Option::take);
        some.for_each(Gone::finish);
    }
}

/// A page that [`push_out`] sent to swap.
#[derive(Clone, Copy, Debug)]
pub struct Pushed {
    pub entry: Entry,
    /// The frame that holds it until it is written: a write of the slot
    /// takes this frame or none, as the slot may be another page's by then.
    pub frame: PhysAddr,
    /// Whether the page is not in swap yet, and has to be written. Its slot
    /// is held until the caller [`settle`]s it.
    pub new: bool,
}

/// Gives the page of a program's private memory at `frame`, which a held
/// table maps, an entry in swap that the table names instead once the
/// caller has taken the frame out of it. The page goes to the swap cache,
/// which keeps the frame until it is written. `None` if no area has room,
/// its group may not have more in swap, its slot is in an area that
/// `swapoff` empties, or pages stay [where they are](record::Held). Until the
/// caller flushed the TLBs that may still let CPUs store to the page and
/// [`settle`]d it, a new slot is not written.
pub fn push_out(frame: PhysAddr) -> Option<Pushed> {
    if record::is_held() {
        return None;
    }
    let pfn = frame.pfn() as u32;
    if let Some(entry) = entry_of(frame) {
        let area = area(entry.area())?;
        let mut slots = area.slots.lock();
        // Not back to an area that swapoff empties: it stops taking pages
        // under this lock.
        if !area.is_taking() || slots.get(entry.slot()).frame() != Some(pfn) {
            return None;
        }
        if !slots.add(entry.slot()) {
            return None;
        }
        return Some(Pushed {
            entry,
            frame,
            new: false,
        });
    }
    let owner = memory::charge_swap(frame)?;
    let taken = take_slot(pfn, owner);
    if taken.is_none() {
        memory::uncharge_swap(owner);
    }
    let entry = taken?;
    Some(Pushed {
        entry,
        frame,
        new: true,
    })
}

/// Lets the slots of `pushed` be written: whoever sent their pages to swap
/// flushed the TLBs that let CPUs store to them. Called with the address
/// space's lock still held, so that each slot is still the one given out.
pub fn settle(pushed: &[Pushed]) {
    let mut last: Option<Arc<Area>> = None;
    for pushed in pushed.iter().filter(|pushed| pushed.new) {
        let index = pushed.entry.area();
        if last.as_ref().is_none_or(|area| area.index != index) {
            last = area(index);
        }
        let Some(area) = last.as_ref() else {
            continue;
        };
        let mut slots = area.slots.lock();
        let slot = pushed.entry.slot();
        if slots.get(slot).frame() == Some(pushed.frame.pfn() as u32) {
            slots.flushed(slot);
        }
    }
}

/// A slot for the page at `pfn`, in the area of the highest priority that
/// has room, turning over those of the same priority.
fn take_slot(pfn: u32, owner: u32) -> Option<Entry> {
    let table = TABLE.lock();
    let order = &table.order[..table.len];
    let turn = TURN.fetch_add(1, Ordering::Relaxed);
    let mut start = 0;
    while start < order.len() {
        let priority = |at: usize| {
            table.areas[usize::from(order[at])]
                .as_ref()
                .map(|a| a.priority)
        };
        let end = (start..order.len())
            .find(|&at| priority(at) != priority(start))
            .unwrap_or(order.len());
        let same = end - start;
        for step in 0..same {
            let index = usize::from(order[start + (turn + step) % same]);
            let Some(area) = table.areas[index].as_ref() else {
                continue;
            };
            let mut slots = area.slots.lock();
            // `swapoff` stops an area taking pages under its lock.
            if !area.is_taking() {
                continue;
            }
            let Some(slot) = slots.take(pfn, owner) else {
                continue;
            };
            let added = slots.add(slot);
            debug_assert!(added);
            let entry = Entry::new(index, slot);
            let info = frame::page_info(frame_of(pfn));
            // The swap cache's reference.
            info.get();
            info.set_swap_note(entry.note());
            CACHED.fetch_add(1, Ordering::Relaxed);
            return Some(entry);
        }
        start = end;
    }
    None
}

/// What a fault finds of a page in swap.
pub enum Found {
    /// The frame that holds it, with a reference for the caller's entry,
    /// and whether it is the caller's alone, to store to.
    Page(PhysAddr, bool),
    /// It has to be read.
    Absent,
    /// A read or a write of it has to end first.
    Busy,
    /// Its area is gone, which no entry outlives.
    Lost,
}

/// The page in swap at `entry`, for a fault that holds the table that names
/// it and puts the frame in its place: the entry no longer counts. With
/// `write`, when more than half of the area is used, or when the area is in
/// memory itself, the page is the caller's alone if nothing else has it, and
/// leaves the swap cache.
pub fn take(entry: Entry, write: bool) -> Found {
    let Some(area) = area(entry.area()) else {
        return Found::Lost;
    };
    let slot = entry.slot();
    let mut slots = area.slots.lock();
    let state = slots.get(slot);
    if state.count() == 0 {
        return Found::Lost;
    }
    let Some(pfn) = state.frame() else {
        return Found::Absent;
    };
    if state.is_reading() || write && state.is_writing() {
        return Found::Busy;
    }
    let frame = frame_of(pfn);
    let info = frame::page_info(frame);
    info.get();
    let (state, _) = slots.remove(slot);
    // Past half of the area, a page that comes back alone gives its slot
    // up, as one that is to be written does: Linux does the same. Alone,
    // only the swap cache and the caller have the frame, and the cache's
    // reference goes in the same step as that is seen.
    let release = write || area.is_in_memory() || slots.used() * 2 > slots.good();
    let alone = release && state.is_unnamed() && info.put_if(2);
    if !alone {
        return Found::Page(frame, false);
    }
    let owner = slots.forget(slot);
    uncache(frame);
    let gone = area.gone(slot, owner, None);
    drop(slots);
    gone.finish();
    Found::Page(frame, true)
}

/// What [`claim`] found.
pub enum Claim {
    /// The page left the swap cache: the caller's mapping has it alone.
    Alone,
    /// Others have it too.
    Shared,
    /// A write of it has to end first.
    Busy,
}

/// Has the page at `frame`, which the caller maps read-only and is in the
/// swap cache, leave the cache for a store, if nothing else has it. The
/// caller holds the entry that maps it, so the mapping's reference stays,
/// and the cache's goes only in the same step as there are still two.
pub fn claim(frame: PhysAddr) -> Claim {
    let Some(entry) = entry_of(frame) else {
        return Claim::Shared;
    };
    let Some(area) = area(entry.area()) else {
        return Claim::Shared;
    };
    let mut slots = area.slots.lock();
    let state = slots.get(entry.slot());
    let info = frame::page_info(frame);
    if state.frame() != Some(frame.pfn() as u32) || state.count() != 0 || info.refcount() != 2 {
        return Claim::Shared;
    }
    if state.is_busy() {
        return Claim::Busy;
    }
    if !state.is_unnamed() || !info.put_if(2) {
        return Claim::Shared;
    }
    let owner = slots.forget(entry.slot());
    uncache(frame);
    let gone = area.gone(entry.slot(), owner, None);
    drop(slots);
    gone.finish();
    Claim::Alone
}

/// Has another entry name the page in swap at `entry`, for `fork`: `false`
/// if it is named as often as a slot counts.
pub fn dup(entry: Entry) -> bool {
    area(entry.area()).is_some_and(|area| area.slots.lock().add(entry.slot()))
}

/// Drops an entry that named the page in swap at `entry`, and the slot and
/// the swap cache's frame once nothing names it.
pub fn free(entry: Entry) {
    let Some(area) = area(entry.area()) else {
        return;
    };
    let slot = entry.slot();
    let mut slots = area.slots.lock();
    if slots.get(slot).count() == 0 {
        return;
    }
    let (state, mut owner) = slots.remove(slot);
    let mut dropped = None;
    if let Some(pfn) = state.frame().filter(|_| state.is_unnamed()) {
        let frame = frame_of(pfn);
        if frame::page_info(frame).refcount() == 1 {
            owner = slots.forget(slot);
            uncache(frame);
            dropped = Some(frame);
        }
    }
    let gone = area.gone(slot, owner, dropped);
    drop(slots);
    gone.finish();
}

/// Called once nothing but the swap cache has the page at `frame`: frees
/// it, and its slot, if no entry names it either.
pub fn unmapped(frame: PhysAddr) {
    let Some(entry) = entry_of(frame) else {
        return;
    };
    let Some(area) = area(entry.area()) else {
        return;
    };
    let mut slots = area.slots.lock();
    let state = slots.get(entry.slot());
    let only_cached = state.frame() == Some(frame.pfn() as u32)
        && state.is_unnamed()
        && frame::page_info(frame).refcount() == 1;
    if !only_cached {
        return;
    }
    let owner = slots.forget(entry.slot());
    uncache(frame);
    let gone = area.gone(entry.slot(), owner, Some(frame));
    drop(slots);
    gone.finish();
}

/// How many entries name the page in swap at `entry`, for `SwapPss`.
pub fn count(entry: Entry) -> u32 {
    area(entry.area()).map_or(0, |area| area.slots.lock().get(entry.slot()).count())
}

/// Waits until no read or write of the page at `entry` is on its way.
pub fn wait_idle(entry: Entry) {
    let Some(area) = area(entry.area()) else {
        return;
    };
    IO.wait_until(|| (!area.slots.lock().get(entry.slot()).is_busy()).then_some(()));
}

/// The frames a read takes at most: the page and those after it.
const MOST_READ: usize = 1 << MOST_CLUSTER;

/// Reads the page in swap at `entry` into the swap cache, and as many
/// after it as `/proc/sys/vm/page-cluster` says, of those that are named
/// and not in memory, while the machine is not short of memory: what is
/// read ahead and not used is the first to go again. An area in memory has none
/// after it, as each takes as long as it would later. Waits for memory for
/// the page itself. The caller holds no lock of an address space, but may
/// hold others, as a copy to or from user memory faults under them.
pub fn read(entry: Entry) -> Result<(), Fault> {
    let Some(area) = area(entry.area()) else {
        return Ok(());
    };
    let first = loop {
        match frame::alloc_frame(Purpose::Program) {
            Some(frame) => break frame,
            None => match memory::wait_for_some(memory::Holds::Something) {
                Waited::Enough => {}
                // Its end gives memory back, and may have to let go of a
                // futex that others wait for first.
                Waited::Ends => {
                    break frame::alloc_frame(Purpose::Kernel).ok_or(Fault::OutOfMemory)?;
                }
                Waited::Never => return Err(Fault::OutOfMemory),
            },
        }
    };
    let mut spare = [PhysAddr::new(0); MOST_READ];
    let mut spares = 0;
    let cluster = match area.is_in_memory() {
        true => 1,
        false => 1usize << (CLUSTER.load(Ordering::Relaxed) as usize).min(MOST_CLUSTER),
    };
    let enough = frame::kept() + MOST_READ;
    while spares + 1 < cluster && frame::free_pages() > enough {
        let Some(frame) = frame::alloc_frame(Purpose::Program) else {
            break;
        };
        spare[spares] = frame;
        spares += 1;
    }
    let mut reading = [(0u32, PhysAddr::new(0), 0u32); MOST_READ];
    let mut count = 0;
    {
        let mut slots = area.slots.lock();
        let state = slots.get(entry.slot());
        if state.count() > 0 && state.frame().is_none() {
            let mut wanted = [0u32; MOST_READ];
            let end = entry.slot().saturating_add(1 + spares as u32);
            let mut found = 0;
            for slot in slots.absent(entry.slot(), end) {
                wanted[found] = slot;
                found += 1;
            }
            for &slot in &wanted[..found] {
                let frame = match count {
                    0 => first,
                    at => spare[at - 1],
                };
                slots.start_read(slot, frame.pfn() as u32);
                let note = Entry::new(entry.area(), slot).note();
                frame::page_info(frame).set_swap_note(note);
                reading[count] = (slot, frame, slots.owner(slot));
                count += 1;
            }
        }
    }
    for &frame in spare[..spares].iter().skip(count.saturating_sub(1)) {
        frame::put_frames(frame);
    }
    if count == 0 {
        frame::put_frames(first);
        wait_idle(entry);
        return Ok(());
    }
    let reading = &reading[..count];
    for &(_, frame, owner) in reading {
        memory::charge_back(frame, owner);
    }
    CACHED.fetch_add(count as u64, Ordering::Relaxed);
    let ok = area.read(reading.iter().map(|&(slot, frame, _)| (slot, frame)));
    // A page that fails with those read ahead may fail alone, or not.
    let (first, first_frame, _) = reading[0];
    let first_ok = ok || count > 1 && area.read(core::iter::once((first, first_frame)));
    let read_well = |at: usize| if at == 0 { first_ok } else { ok };
    let mut gone = [const { None }; MOST_READ];
    {
        let mut slots = area.slots.lock();
        for (at, &(slot, frame, _)) in reading.iter().enumerate() {
            let (failed, owner) = slots.end_read(slot, read_well(at));
            if let Some(pfn) = failed {
                uncache(frame_of(pfn));
            }
            if failed.is_some() || owner.is_some() {
                gone[at] = Some(area.gone(slot, owner, failed.map(|_| frame)));
            }
        }
    }
    Gone::finish_all(&mut gone);
    IO.wake_all();
    let come = (0..count).filter(|&at| read_well(at));
    PAGES_IN.fetch_add(come.clone().count() as u64, Ordering::Relaxed);
    for at in come {
        let frame = reading[at].1;
        // A process that ended meanwhile left the page to the cache alone.
        if frame::page_info(frame).refcount() == 1 {
            unmapped(frame);
        }
    }
    match first_ok {
        true => Ok(()),
        false => Err(Fault::Bus),
    }
}

/// The pages one write sends at most.
const WRITE_AT_ONCE: usize = 64;

/// Writes the pages of `pushed`, of one area, that are not in swap yet,
/// waits for the writes, and frees the frames that only the swap cache has
/// of all of them. Returns how many it freed.
fn write_out(area: &Area, pushed: &[Pushed], choice: &Choice) -> u64 {
    if area.is_in_memory() {
        let pages = pushed.iter();
        let pages = pages.map(|pushed| (pushed.entry.slot(), Some(pushed.frame)));
        return write_to_memory(area, pages, choice, Looks::TAKEN);
    }
    for some in pushed.chunks(WRITE_AT_ONCE) {
        let mut writing = [(0u32, PhysAddr::new(0)); WRITE_AT_ONCE];
        let mut count = 0;
        {
            let mut slots = area.slots.lock();
            for pushed in some {
                let slot = pushed.entry.slot();
                if slots.start_write(slot, pushed.frame.pfn() as u32) {
                    writing[count] = (slot, pushed.frame);
                    count += 1;
                }
            }
        }
        if count == 0 {
            continue;
        }
        let writing = &writing[..count];
        let ok = area.write(writing.iter().copied());
        let mut slots = area.slots.lock();
        for &(slot, _) in writing {
            slots.end_write(slot, ok);
        }
        drop(slots);
        IO.wake_all();
        if ok {
            PAGES_OUT.fetch_add(count as u64, Ordering::Relaxed);
        }
    }
    let slots = pushed.iter().map(|pushed| pushed.entry.slot());
    drop_clean(area, slots, choice, Looks::TAKEN)
}

/// Writes `pages` to an area in memory, one after the other, and frees the frame
/// of each before the next, so that it takes hardly any memory at a time. Each is
/// a slot with the frame that it may be written from, or any that it has. Returns
/// how many frames are free of it, which for the whole machine are fewer by those
/// that the area took.
///
/// A page that a program still maps, as a parent and its child may share one,
/// stays unwritten: memory would hold it twice. It goes with the last of them,
/// or when a reclaim comes across it in the cache. Once the area declines a page
/// it gets no other.
fn write_to_memory(
    area: &Area,
    pages: impl Iterator<Item = (u32, Option<PhysAddr>)>,
    choice: &Choice,
    looks: Looks,
) -> u64 {
    let mut stock = zram::Stock::for_swap();
    let (mut freed, mut taken) = (0, 0);
    let mut takes_more = true;
    for (slot, frame) in pages {
        let start = || {
            let mut slots = area.slots.lock();
            let frame = frame.or(slots.get(slot).frame().map(frame_of))?;
            if frame::page_info(frame).refcount() != 1 {
                return None;
            }
            let starts = slots.start_write(slot, frame.pfn() as u32);
            starts.then_some(frame)
        };
        if let Some(frame) = takes_more.then(start).flatten() {
            match area.write_one(slot, frame, &mut stock) {
                Some(more) => taken += more,
                None => takes_more = false,
            }
        }
        freed += drop_clean(area, core::iter::once(slot), choice, looks) as i64;
        reschedule_if_needed();
    }
    if choice.account().is_none() {
        freed -= taken;
    }
    freed.max(0) as u64
}

/// Frees the frames of `slots` that only the swap cache has, of pages that
/// are in swap or that nothing names any longer, and returns how many. Each
/// counts as `looks` for `choice`.
fn drop_clean(
    area: &Area,
    wanted: impl Iterator<Item = u32>,
    choice: &Choice,
    looks: Looks,
) -> u64 {
    let mut freed = 0;
    for slot in wanted {
        let mut slots = area.slots.lock();
        let state = slots.get(slot);
        let droppable = state.is_clean() && area.is_taking() || state.is_unnamed();
        let Some(pfn) = state.frame().filter(|_| droppable) else {
            continue;
        };
        let frame = frame_of(pfn);
        if frame::page_info(frame).refcount() != 1 {
            continue;
        }
        let owner = slots.forget(slot);
        uncache(frame);
        let gone = area.gone(slot, owner, Some(frame));
        drop(slots);
        choice.count(frame, looks);
        gone.finish();
        freed += 1;
    }
    freed
}

/// The bytes of a page, as a slot holds it.
const SLOT_BYTES: u32 = PAGE_SIZE as u32;
