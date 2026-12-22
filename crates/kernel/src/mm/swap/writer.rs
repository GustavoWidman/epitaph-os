//! The writer: a thread that sends pages of programs to swap ahead of the
//! shortage, and the reclaim that a thread short of memory runs itself.

use alloc::{sync::Weak, vec::Vec};
use core::{
    sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
    time::Duration,
};

use ::swap::AREAS as MOST_AREAS;
use order::store_first;

use super::{area, drop_clean, frame_of, write_out, Pushed, TABLE};
use crate::{
    cgroup::memory::{self, Account},
    log,
    mm::frame,
    process::{self, Mm},
    sched::{self, WaitQueue},
    sync::Mutex,
    time,
};

static STARTED: AtomicBool = AtomicBool::new(false);
/// Someone short of memory asked the writer to run.
static ASKED: AtomicBool = AtomicBool::new(false);
static WAKE: WaitQueue = WaitQueue::new();
/// One reclaim at a time looks through the address spaces.
static SCANNING: Mutex<()> = Mutex::new(());
/// The address space the next reclaim starts with.
static NEXT: AtomicUsize = AtomicUsize::new(0);
/// Where the next look for frames that only the swap cache has starts in
/// each area.
static SHRINK_FROM: [AtomicU32; MOST_AREAS] = [const { AtomicU32::new(0) }; MOST_AREAS];
/// The last reclaim for the whole machine found nothing that could go, and
/// no page has gone to swap since. A group's reclaim that finds nothing
/// says nothing of the rest of the machine.
static HOPELESS: AtomicBool = AtomicBool::new(false);

/// How often the writer looks at the free memory while it has nothing to
/// do.
const LOOK: Duration = Duration::from_millis(10);
/// How long the writer waits after it found nothing that could go.
const HOPELESS_WAIT: Duration = Duration::from_millis(100);
/// The pages of addresses a scan goes through with an address space's lock
/// held: one last-level table.
const SCAN: u64 = 512;
/// The most pages one reclaim sends to swap before it writes them.
const WRITE_AT_ONCE: usize = 256;

/// Starts the writer, once.
pub(super) fn start() {
    if STARTED.swap(true, Ordering::AcqRel) {
        return;
    }
    if sched::spawn("kswapd0", run).is_err() {
        STARTED.store(false, Ordering::Release);
        log!(
            Error,
            "Epitaph swap: no writer, pages go only when memory is short"
        );
    }
}

/// Has the writer make room.
pub fn wake_writer() {
    ASKED.store(true, Ordering::Release);
    WAKE.wake_all();
}

/// Forgets that nothing could go, as an area takes pages that did not. Waits
/// for a reclaim that runs, which may not have seen it.
pub(super) fn start_over() {
    let _scanning = SCANNING.lock();
    HOPELESS.store(false, Ordering::Relaxed);
}

/// Whether pages of programs may still go to swap, for `account` if given:
/// an area has room and the group, and every one above it, may have more
/// there.
pub fn may_take(account: Option<&Account>) -> bool {
    let cached = super::CACHED.load(Ordering::Relaxed) > 0;
    if HOPELESS.load(Ordering::Relaxed) || super::stats().free == 0 && !cached {
        return false;
    }
    account.is_none_or(|account| {
        account
            .upward()
            .all(|above| above.swap() < above.swap_max())
    })
}

/// Whether there are areas at all.
fn has_areas() -> bool {
    TABLE.lock().len > 0
}

fn run() {
    loop {
        let wanted = || {
            let short = frame::free_pages() < 2 * frame::kept();
            (has_areas() && (short || ASKED.load(Ordering::Acquire))).then_some(())
        };
        if WAKE
            .wait_until_deadline(Some(time::now() + LOOK), wanted)
            .is_none()
        {
            continue;
        }
        if HOPELESS.load(Ordering::Relaxed) && !ASKED.load(Ordering::Acquire) {
            // Nothing could go the last time: look again a while later.
            sched::sleep(HOPELESS_WAIT);
            HOPELESS.store(false, Ordering::Relaxed);
        }
        store_first(&ASKED, false);
        sched::memory_stall(make_room);
    }
}

/// Frees memory until there is room again, or nothing more can go.
fn make_room() {
    let goal = 4 * frame::kept();
    loop {
        let free = frame::free_pages();
        if free >= goal {
            break;
        }
        let want = (goal - free) as u64;
        if memory::reclaim_files(want) > 0 {
            continue;
        }
        if reclaim(None, want.min(WRITE_AT_ONCE as u64)) == 0 {
            break;
        }
    }
}

/// Sends up to `pages` pages of programs to swap, of `account` if given,
/// and returns how many frames that freed: first those that only the swap
/// cache has, then those that were not used since the last look, going
/// over every address space twice at most. Called with nothing held; waits
/// for the writes, and for another reclaim that runs.
pub fn reclaim(account: Option<&Account>, pages: u64) -> u64 {
    if !has_areas() {
        return 0;
    }
    let _scanning = SCANNING.lock();
    let mut freed = shrink_cache(account, pages);
    if freed >= pages {
        return freed;
    }
    // Weak, and each held only for one scan: an address space that its
    // program let go of meanwhile goes with its slots in swap then, not
    // when this reclaim ends, after it waited for writes.
    let spaces: Vec<Weak<Mm>> = process::spaces();
    if spaces.is_empty() {
        return freed;
    }
    let first = NEXT.fetch_add(1, Ordering::Relaxed) % spaces.len();
    let mut out = Vec::new();
    'spaces: for at in 0..spaces.len() {
        let weak = &spaces[(first + at) % spaces.len()];
        let mut wraps = 0;
        while wraps < 2 {
            let Some(mm) = weak.upgrade() else {
                break;
            };
            let scanned = mm.with(|space| space.scan(SCAN, account, &mut out));
            drop(mm);
            wraps += usize::from(scanned.wrapped);
            if out.len() >= WRITE_AT_ONCE || scanned.full || scanned.wrapped {
                freed += write(core::mem::take(&mut out));
            }
            if freed >= pages {
                break 'spaces;
            }
            sched::reschedule_if_needed();
            if scanned.looked == 0 {
                break;
            }
        }
    }
    freed += write(out);
    if account.is_none() {
        HOPELESS.store(freed == 0, Ordering::Relaxed);
    }
    freed
}

/// Writes the pages of `pushed` that are not in swap yet, and frees the
/// frames that only the swap cache has of all of them. Returns how many it
/// freed. Called with nothing held, once the pushers settled them.
pub fn write(mut pushed: Vec<Pushed>) -> u64 {
    if pushed.is_empty() {
        return 0;
    }
    HOPELESS.store(false, Ordering::Relaxed);
    pushed.sort_unstable_by_key(|pushed| pushed.entry);
    let mut freed = 0;
    for same in pushed.chunk_by(|a, b| a.entry.area() == b.entry.area()) {
        if let Some(area) = area(same[0].entry.area()) {
            freed += write_out(&area, same);
        }
    }
    freed
}

/// Frees up to `pages` frames that only the swap cache has and whose page
/// is in swap or named by nothing, such as those read ahead that nobody
/// used. Each area is looked at from where the last look stopped, for some
/// slots for each page wanted, so that a cache of pages still mapped costs
/// little; an area smaller than one look is looked at whole.
fn shrink_cache(account: Option<&Account>, pages: u64) -> u64 {
    /// The slots one look at an area goes through with its lock held.
    const LOOK_AT: u32 = 4096;
    /// The slots looked at for each page wanted.
    const PER_PAGE: u64 = 16;
    let mut freed = 0;
    super::for_each_area(|area| {
        let len = area.slots.lock().len();
        if len == 0 {
            return;
        }
        let cursor = &SHRINK_FROM[area.index];
        let mut from = cursor.load(Ordering::Relaxed) % len;
        let budget = pages
            .saturating_mul(PER_PAGE)
            .max(LOOK_AT.into())
            .min(len.into());
        let mut left = budget as u32;
        while freed < pages && left > 0 && super::CACHED.load(Ordering::Relaxed) > 0 {
            let mut wanted = [0u32; 64];
            let mut count = 0;
            let end = from.saturating_add(left.min(LOOK_AT)).min(len);
            {
                let slots = area.slots.lock();
                let looked = slots.in_use(from..end);
                let cached = looked.filter(|(_, state)| {
                    state.frame().is_some_and(|pfn| {
                        let frame = frame_of(pfn);
                        (state.is_clean() || state.is_unnamed())
                            && frame::page_info(frame).refcount() == 1
                            && account.is_none_or(|account| memory::is_charged_to(frame, account))
                    })
                });
                for (slot, _) in cached.take(wanted.len()) {
                    wanted[count] = slot;
                    count += 1;
                }
            }
            let next = match count {
                64 => wanted[count - 1] + 1,
                _ => end,
            };
            left = left.saturating_sub(next - from);
            from = if next >= len { 0 } else { next };
            freed += drop_clean(area, wanted[..count].iter().copied());
        }
        cursor.store(from, Ordering::Relaxed);
    });
    freed
}
