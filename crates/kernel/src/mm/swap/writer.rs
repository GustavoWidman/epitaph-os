//! The writer: a thread that sends pages of programs to swap ahead of the
//! shortage, and the reclaim that a thread short of memory runs itself.

use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    time::Duration,
};

use ::swap::AREAS as MOST_AREAS;
use order::store_first;

use super::{
    area, drop_clean, frame_of, record::is_held, swappiness, write_out, write_to_memory, Pushed,
    TABLE,
};
use crate::{
    arch::{CurrentArch, Platform},
    cgroup::memory::{self, Account, Choice, Looks},
    log,
    mm::frame,
    percpu,
    process::{self, signal::caller_is_killed, Mm},
    sched::{self, WaitQueue},
    sync::Mutex,
};

static STARTED: AtomicBool = AtomicBool::new(false);
/// Someone short of memory asked the writer to run.
static ASKED: AtomicBool = AtomicBool::new(false);
/// Free memory runs low, and [`deliver`] is to tell the writer.
static RUNS_LOW: AtomicBool = AtomicBool::new(false);
static WAKE: WaitQueue = WaitQueue::new();
/// One reclaim at a time looks through the address spaces.
static SCANNING: Mutex<()> = Mutex::new(());
static HAND: Hand = Hand::new();
/// Where the next look for frames that only the swap cache has starts in
/// each area.
static SHRINK_FROM: [AtomicU32; MOST_AREAS] = [const { AtomicU32::new(0) }; MOST_AREAS];
/// The last reclaim for the whole machine found nothing that could go, or the
/// writer found swap full, and no page has gone to swap since. A group's
/// reclaim that finds nothing says nothing of the rest of the machine.
static HOPELESS: AtomicBool = AtomicBool::new(false);

/// How often the writer looked whether there is something to do.
#[cfg(feature = "ktest")]
pub(crate) static LOOKS: AtomicU64 = AtomicU64::new(0);
/// How often [`deliver`] told it that free memory runs low.
#[cfg(feature = "ktest")]
pub(crate) static TOLD: AtomicU64 = AtomicU64::new(0);

/// How long the writer waits after it found nothing that could go.
const HOPELESS_WAIT: Duration = Duration::from_millis(100);
/// The pages of addresses a scan goes through with an address space's lock
/// held: one last-level table.
const SCAN: u64 = 512;
/// The most pages one reclaim sends to swap before it writes them.
const WRITE_AT_ONCE: usize = 256;

/// How often a reclaim comes to the end of all address spaces before it gives
/// up: once for the rest of a turn, then a whole one that notes every page as
/// unused, and one that finds those that stayed so.
const TURNS: usize = 2;

/// Where the clock over the pages of programs goes on: the address space, by
/// how many came before it, and the address there. It stays in an address
/// space until it went through it, and then goes to the next, so a page goes
/// only if nobody used it for as long as the hand took to go around.
/// Written with [`SCANNING`] held. The machine has one, and each control
/// group one of its own.
#[derive(Default)]
pub struct Hand {
    place: AtomicU64,
    from: AtomicU64,
}

impl Hand {
    const fn new() -> Hand {
        Hand {
            place: AtomicU64::new(0),
            from: AtomicU64::new(0),
        }
    }

    fn get(&self) -> (u64, u64) {
        let of = |part: &AtomicU64| part.load(Ordering::Relaxed);
        (of(&self.place), of(&self.from))
    }

    fn set(&self, place: u64, from: u64) {
        self.place.store(place, Ordering::Relaxed);
        self.from.store(from, Ordering::Relaxed);
    }

    /// Goes on until `pages` frames are free or it was at the end more than
    /// [`TURNS`] times, and returns how many it freed. Only pages of
    /// `choice` go, and with `users`, which are sorted, it passes every
    /// other address space without a look. It ends after `scans` tables in any
    /// case.
    fn go_on(
        &self,
        choice: &Choice,
        users: Option<&[Weak<Mm>]>,
        pages: u64,
        mut scans: u64,
    ) -> u64 {
        let (mut place, mut from) = self.get();
        let mut out = Vec::new();
        let (mut freed, mut turns) = (0, 0);
        while freed < pages && scans > 0 && !caller_is_killed() && !is_held() {
            // Held only for one scan: an address space that its program let
            // go of meanwhile goes with its slots in swap then, not when this
            // reclaim ends, after it waited for writes.
            let Some((found, mm)) = process::space_from(place) else {
                turns += 1;
                if turns > TURNS {
                    break;
                }
                (place, from) = (0, 0);
                continue;
            };
            if found != place {
                (place, from) = (found, 0);
            }
            let is_foreign = users.is_some_and(|users| {
                let at = users.binary_search_by_key(&Arc::as_ptr(&mm), Weak::as_ptr);
                at.is_err()
            });
            if is_foreign {
                (place, from) = (place + 1, 0);
                continue;
            }
            scans -= 1;
            let scanned = mm.with(|space| space.scan(&mut from, SCAN, choice, &mut out));
            drop(mm);
            if scanned.is_over {
                (place, from) = (place + 1, 0);
            }
            let is_enough = out.len() as u64 >= pages - freed;
            if out.len() >= WRITE_AT_ONCE || scanned.full || is_enough {
                freed += write(core::mem::take(&mut out), choice);
                // More of the same would take long and free as little.
                if has_spent() && choice.account().is_none() {
                    break;
                }
            }
            sched::reschedule_if_needed();
        }
        self.set(place, from);
        freed + write(out, choice)
    }
}

/// Has the writer look after areas, now that there are some.
pub(super) fn start() {
    if STARTED.swap(true, Ordering::AcqRel) {
        WAKE.wake_all();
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

/// Has the writer look at the free memory, which runs low. Whoever took the
/// frame may hold locks that a wakeup takes, so the calling CPU interrupts
/// itself: it serves that once it lets interrupts in, which it does not while it
/// holds one of those.
pub(in crate::mm) fn runs_low() {
    if !RUNS_LOW.swap(true, Ordering::AcqRel) {
        CurrentArch::send_kick(percpu::this().hardware_id);
    }
}

/// The interrupt of [`runs_low`].
pub(crate) fn deliver() {
    if RUNS_LOW.load(Ordering::Relaxed) && RUNS_LOW.swap(false, Ordering::AcqRel) {
        WAKE.wake_all();
        #[cfg(feature = "ktest")]
        TOLD.fetch_add(1, Ordering::Relaxed);
    }
}

/// Forgets that nothing could go, as an area takes pages that did not. Waits
/// for a reclaim that runs, which may not have seen it.
pub(super) fn start_over() {
    let _scanning = SCANNING.lock();
    HOPELESS.store(false, Ordering::Relaxed);
}

/// [`start_over`] without a wait, where no reclaim can have missed an area. One
/// that runs and found nothing says so for [`HOPELESS_WAIT`] at most.
pub(super) fn has_hope_again() {
    HOPELESS.store(false, Ordering::Relaxed);
}

/// Whether pages of programs may still go to swap, for `account` if given:
/// an area has room and the group, and every one above it, may have more
/// there.
pub fn may_take(account: Option<&Account>) -> bool {
    let cached = super::CACHED.load(Ordering::Relaxed) > 0;
    let has_none = account.is_none() && is_full() || super::stats().free == 0;
    if HOPELESS.load(Ordering::Relaxed) || is_held() || has_none && !cached {
        return false;
    }
    account.is_none_or(|account| {
        account
            .upward()
            .all(|above| above.swap() < above.swap_max())
    })
}

static SCARCE: AtomicBool = AtomicBool::new(false);
static FULL: AtomicBool = AtomicBool::new(false);

/// The slots of all areas, and those of them that a page of the machine may go
/// to: none of an area that is spent.
fn room() -> (u64, u64) {
    let (mut total, mut free) = (0, 0);
    super::for_each_area(|area| {
        if area.is_taking() {
            let (good, used) = area.size();
            total += good;
            free += if area.is_spent() { 0 } else { good - used };
        }
    });
    (total, free)
}

/// Whether pages went to an area lately that freed next to nothing.
fn has_spent() -> bool {
    let mut has_spent = false;
    super::for_each_area(|area| has_spent |= area.is_spent());
    has_spent
}

/// Whether at most an eighth of swap is free.
pub fn is_scarce() -> bool {
    let (total, free) = room();
    let is_scarce = total > 0 && free <= total / 8;
    SCARCE.store(is_scarce, Ordering::Relaxed);
    is_scarce
}

/// What [`is_scarce`] said last.
pub fn was_scarce() -> bool {
    SCARCE.load(Ordering::Relaxed)
}

/// Whether swap has no room for pages of the machine, or none where they would
/// free memory. Once it had none, a part of it must be free again: a program
/// that reads a page back frees its slot, and to fill those one by one costs a
/// look at much of the memory for each, while the machine does nothing else.
pub fn is_full() -> bool {
    /// The part of swap that has to be free, as a divisor.
    const AGAIN: u64 = 64;
    let (total, free) = room();
    let is_full = match was_full() {
        true => free <= total / AGAIN,
        false => free == 0,
    };
    let is_full = is_full && total > 0;
    FULL.store(is_full, Ordering::Relaxed);
    is_full
}

/// What [`is_full`] said last.
pub fn was_full() -> bool {
    FULL.load(Ordering::Relaxed)
}

/// Whether there are areas at all.
fn has_areas() -> bool {
    TABLE.lock().len > 0
}

fn run() {
    super::for_each_area(|area| area.forget_free());
    let mut is_stuck = false;
    loop {
        // Without an area it has nothing to look at. With one, whoever takes
        // the frame with which memory runs low wakes it, so that it lets the CPU
        // rest until then.
        WAKE.wait_until(|| {
            #[cfg(feature = "ktest")]
            LOOKS.fetch_add(1, Ordering::Relaxed);
            let is_wanted = has_areas() && (frame::watch() || ASKED.load(Ordering::Acquire));
            is_wanted.then_some(())
        });
        if (is_stuck || HOPELESS.load(Ordering::Relaxed)) && !ASKED.load(Ordering::Acquire) {
            // Nothing could go the last time: look again a while later.
            sched::sleep(HOPELESS_WAIT);
            HOPELESS.store(false, Ordering::Relaxed);
        }
        store_first(&ASKED, false);
        is_stuck = !sched::memory_stall(make_room);
    }
}

/// Frees memory until there is room again, or nothing more can go, which is
/// `false`. What `memory.low` protects stays: a program that waits for memory
/// takes it, after files that others use, which the writer leaves alone.
fn make_room() -> bool {
    /// The pages it looks for at a time, among files first.
    const AT_ONCE: u64 = 1024;
    loop {
        let missing = frame::missing_ahead() as u64;
        if missing == 0 {
            return true;
        }
        let want = missing.min(AT_ONCE);
        sched::reschedule_if_needed();
        let mut is_full = false;
        let take = |choice: &Choice| {
            let idle = reclaim_idle(choice, swappiness().before_files(want));
            let gone = idle + memory::reclaim_files(choice, want.saturating_sub(idle));
            let is_enough = gone >= want || gone > 0 && swappiness().spares_programs();
            is_full = !is_enough && !may_take(None);
            match is_enough || is_full {
                true => gone,
                false => gone + reclaim(choice, want - gone),
            }
        };
        let gone = memory::above_low(take);
        if is_full {
            HOPELESS.store(true, Ordering::Relaxed);
        }
        if is_full || gone == 0 {
            return false;
        }
    }
}

/// Sends up to `pages` pages of programs to swap, of those that `choice`
/// has, and returns how many frames that freed: first those that only the swap
/// cache has, then those that were not used since the clock last came by, for
/// [`TURNS`] of it at most. Called with nothing held; waits for the writes,
/// and for another reclaim that runs, but only until the caller is killed, as
/// it has no use for the memory then.
pub fn reclaim(choice: &Choice, pages: u64) -> u64 {
    take(choice, pages, Extent::Room)
}

/// [`reclaim`] at a bounded cost, of pages that programs did not use since the
/// clock last came by. It may find none though some could go.
pub fn reclaim_idle(choice: &Choice, pages: u64) -> u64 {
    match pages > 0 && may_take(choice.account()) {
        true => take(choice, pages, Extent::Idle),
        false => 0,
    }
}

/// [`reclaim`] for the machine before a process ends: also into what is free
/// of a swap that was full.
pub fn reclaim_rest(choice: &Choice, pages: u64) -> u64 {
    take(choice, pages, Extent::Rest)
}

/// How far a reclaim goes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Extent {
    /// Over some tables for each page.
    Idle,
    /// Until nothing is left, unless swap is full.
    Room,
    /// Also into what is free of a swap that was full.
    Rest,
}

fn take(choice: &Choice, pages: u64, extent: Extent) -> u64 {
    /// The pages of addresses that a bounded reclaim looks at for each that it
    /// wants.
    const VISITS: u64 = 16;
    if !has_areas() {
        return 0;
    }
    let account = choice.account();
    let users = account.map(memory::users_of);
    let Some(_scanning) = SCANNING.lock_unless(caller_is_killed) else {
        return 0;
    };
    let mut freed = shrink_cache(choice, pages);
    if freed >= pages || is_held() {
        return freed;
    }
    let hand = account.map_or(&HAND, |account| &account.owner.hand);
    if extent == Extent::Idle {
        if account.is_none() && is_full() {
            return freed;
        }
        let left = pages - freed;
        let scans = left.saturating_mul(VISITS).div_ceil(SCAN);
        return freed + hand.go_on(choice, users.as_deref(), left, scans);
    }
    if account.is_none() && is_full() && extent != Extent::Rest {
        HOPELESS.store(freed == 0 && !choice.may_deepen(), Ordering::Relaxed);
        return freed;
    }
    if extent == Extent::Rest {
        // A process is about to end for what one more try may find.
        super::for_each_area(|area| area.look_again());
    }
    freed += hand.go_on(choice, users.as_deref(), pages - freed, u64::MAX);
    if caller_is_killed() {
        return freed;
    }
    if account.is_some() && freed == 0 && may_take(account) {
        // What processes that went to other groups left charged here.
        freed = hand.go_on(choice, None, pages, u64::MAX);
    }
    if account.is_none() {
        HOPELESS.store(freed == 0 && !choice.may_deepen(), Ordering::Relaxed);
    }
    freed
}

/// Writes the pages of `pushed` that are not in swap yet, and frees the
/// frames that only the swap cache has of all of them. Returns how many it
/// freed. Called with nothing held, once the pushers settled them. `choice` is
/// the one they were pushed for.
pub fn write(mut pushed: Vec<Pushed>, choice: &Choice) -> u64 {
    if pushed.is_empty() {
        return 0;
    }
    HOPELESS.store(false, Ordering::Relaxed);
    pushed.sort_unstable_by_key(|pushed| pushed.entry);
    let mut freed = 0;
    for same in pushed.chunk_by(|a, b| a.entry.area() == b.entry.area()) {
        if let Some(area) = area(same[0].entry.area()) {
            freed += write_out(&area, same, choice);
        }
    }
    freed
}

/// Frees up to `pages` frames that only the swap cache has and whose page
/// is in swap or named by nothing, such as those read ahead that nobody
/// used, or can go to an area in memory that declined it before. Each area is
/// looked at from where the last look stopped, for some slots for each page
/// wanted, so that a cache of pages still mapped costs little; an area smaller
/// than one look is looked at whole.
fn shrink_cache(choice: &Choice, pages: u64) -> u64 {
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
        let writes = area.is_in_memory() && !area.is_spent();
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
                        (state.is_clean() || state.is_unnamed() || writes && state.is_ready())
                            && frame::page_info(frame).refcount() == 1
                            && choice.takes(frame)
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
            let wanted = wanted[..count].iter().copied();
            let looks = Looks::SCANNED.and(Looks::TAKEN);
            freed += match writes {
                true => write_to_memory(area, wanted.map(|slot| (slot, None)), choice, looks),
                false => drop_clean(area, wanted, choice, looks),
            };
        }
        cursor.store(from, Ordering::Relaxed);
    });
    freed
}
