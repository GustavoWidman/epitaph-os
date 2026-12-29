//! The wall clock: what sets and steers it, and what waits for a time on it.
//!
//! The wall clock is the monotonic one and an offset. Setting it changes
//! the offset. Steering it changes the rate of both, as `clock` decides;
//! only `CLOCK_MONOTONIC_RAW` goes on at the counter's own rate.
//!
//! Everything in the kernel waits for an instant of the monotonic clock.
//! What waits for a time on the wall clock is told when it is set, and
//! works out its instant again.
//!
//! Lock order: the steering, then the scheduler's locks. Nobody is told of
//! anything under the steering.

use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
};
use core::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use abi::{timex::Timex, timex::ADJ_NANO, timex::ADJ_SETOFFSET, Errno};
use clock::{Steering, FRACTION};

use handover::parts;

use super::{
    instant_of, now, params, raw_params, realtime, steering, Instant, Params, CURRENT, NOMINAL,
};
use crate::{
    arch::{CurrentArch, Platform},
    sched::{
        self,
        timer::{self, Expiry, TimerKey},
        Task,
    },
    sync::IrqSpinLock,
    vdso,
};

const NANOS: i128 = 1_000_000_000;
/// The last second the wall clock may be set to: 30 years before the last
/// time there is in nanoseconds.
const LAST_SECOND: u64 = i64::MAX as u64 / 1_000_000_000 - 30 * 365 * 86_400;
/// How much faster the clock may get, a millionth, before every CPU sets
/// its timer anew. A timer that comes early does that by itself.
const REARM: i64 = 1000 << FRACTION;

struct State {
    steering: Steering,
    /// What the clock gains as it runs.
    gain: i64,
    /// What it gained when the CPUs last set their timers.
    armed_gain: i64,
    next: Option<TimerKey>,
    /// The next kernel goes on from the rate as it is.
    is_held: bool,
}

static STATE: IrqSpinLock<State> = IrqSpinLock::new(State {
    steering: Steering::new(),
    gain: 0,
    armed_gain: 0,
    next: None,
    is_held: false,
});

/// How often the clock was set.
static SETS: AtomicU64 = AtomicU64::new(0);
/// The tasks that wait for a time on the clock, by address: there may be
/// thousands, and each comes and goes with interrupts masked.
static SLEEPERS: IrqSpinLock<BTreeMap<usize, Arc<Task>>> = IrqSpinLock::new(BTreeMap::new());
/// How many of them are woken in one go.
const WOKEN_AT_ONCE: usize = 64;
/// How many watchers are looked up in one go.
const TOLD_AT_ONCE: usize = 16;
/// What else does, by address.
static WATCHERS: IrqSpinLock<BTreeMap<usize, Weak<dyn Watcher>>> =
    IrqSpinLock::new(BTreeMap::new());

/// Something with a timer for a time on the wall clock.
pub trait Watcher: Send + Sync {
    /// The clock was set. This may run in an interrupt.
    fn clock_set(self: Arc<Self>);
}

/// Tells `watcher` from now on when the clock is set, until it is gone and
/// has called [`unwatch`].
pub fn watch<T: Watcher + 'static>(watcher: &Arc<T>) {
    let weak: Weak<dyn Watcher> = Arc::downgrade(watcher) as Weak<T>;
    let address = Arc::as_ptr(watcher).addr();
    WATCHERS.lock().entry(address).or_insert(weak);
}

pub fn unwatch<T: Watcher>(watcher: &T) {
    let weak = WATCHERS.lock().remove(&(&raw const *watcher).addr());
    drop(weak);
}

/// Tells whoever waits for a time on the clock that it was set.
fn announce() {
    SETS.fetch_add(1, Ordering::AcqRel);
    let mut next = Some(0);
    while let Some(first) = next {
        let mut some = [const { None }; TOLD_AT_ONCE];
        {
            let watchers = WATCHERS.lock();
            let mut left = watchers.range(first..);
            for (room, (_, watcher)) in some.iter_mut().zip(&mut left) {
                *room = watcher.upgrade();
            }
            // Who comes meanwhile goes by the clock as it was set.
            next = left.next().map(|(&address, _)| address);
        }
        for watcher in some.into_iter().flatten() {
            watcher.clock_set();
        }
    }
    let mut next = Some(0);
    while let Some(first) = next {
        let sleepers = SLEEPERS.lock();
        let mut left = sleepers.range(first..);
        for (_, task) in left.by_ref().take(WOKEN_AT_ONCE) {
            sched::wake(task);
        }
        // Who comes meanwhile knows that the clock was set.
        next = left.next().map(|(&address, _)| address);
    }
}

/// The rate at which a counter of the nominal rate gains `gain`.
fn rate(gain: i64) -> u64 {
    let nominal = i128::from(NOMINAL.load(Ordering::Relaxed));
    (nominal + nominal * i128::from(gain) / (NANOS << FRACTION)) as u64
}

impl State {
    /// Brings the steering to now. Reports whether a leap second set the
    /// clock.
    fn advance(&mut self) -> bool {
        let second = realtime().as_secs() as i64;
        let leap = self.steering.advance(now().as_nanos(), second);
        if leap != 0 {
            let offset = params().wall_offset as i64 + leap * NANOS as i64;
            self.set_offset(offset as u64);
        }
        self.run();
        leap != 0
    }

    fn set_offset(&mut self, wall_offset: u64) {
        CURRENT.write(Params {
            wall_offset,
            ..params()
        });
    }

    /// Has the clock run as the steering says, and the steering go on at the
    /// next second if it has to.
    fn run(&mut self) {
        let gain = self.steering.gain();
        if gain != self.gain {
            self.gain = gain;
            let old = params();
            let base_ticks = CurrentArch::clock_ticks();
            CURRENT.write(Params {
                base_ticks,
                // Rounded up, so that no reading is before an earlier one.
                base_nanos: old.scaled(base_ticks).div_ceil(1 << 32) as u64,
                nanos_per_tick: rate(gain),
                wall_offset: old.wall_offset,
            });
            if gain - self.armed_gain > REARM {
                self.armed_gain = gain;
                sched::rearm_timers();
            }
            self.armed_gain = self.armed_gain.min(gain);
        }
        if self.steering.is_busy() && self.next.is_none() {
            let into = Duration::from_nanos(realtime().subsec_nanos().into());
            let at = now() + (Duration::from_secs(1) - into);
            self.next = Some(timer::arm(at, Arc::new(Second)));
        }
    }

    /// Sets the clock to `wall`, in nanoseconds. `EINVAL` before the boot
    /// would have been in 1970, or for a time in the far future.
    fn set(&mut self, wall: i128) -> Result<(), Errno> {
        self.set_ahead(wall - i128::from(now().as_nanos()))
    }

    /// Sets the clock ahead of the monotonic one by `offset` nanoseconds.
    fn set_ahead(&mut self, offset: i128) -> Result<(), Errno> {
        let wall = i128::from(now().as_nanos()) + offset;
        if wall / NANOS > LAST_SECOND.into() || offset < 0 {
            return Err(Errno::EINVAL);
        }
        self.set_offset(offset as u64);
        self.steering.clear((wall / NANOS) as i64);
        self.run();
        Ok(())
    }
}

/// The start of a second on the wall clock, while the steering wants it.
struct Second;

impl Expiry for Second {
    fn expire(self: Arc<Self>, key: TimerKey) {
        let leapt = {
            let mut state = STATE.lock();
            if state.next != Some(key) {
                return;
            }
            state.next = None;
            // Whoever holds it sees to the rest.
            !state.is_held && state.advance()
        };
        if leapt {
            announce();
        }
    }
}

/// Runs `change` on the steering as it is now, and tells of a leap second
/// or if it reports that it set the clock.
fn change<R>(change: impl FnOnce(&mut State) -> Result<(R, bool), Errno>) -> Result<R, Errno> {
    let (result, set) = {
        let mut state = STATE.lock();
        let leapt = state.advance();
        match change(&mut state) {
            Ok((result, set)) => (Ok(result), set || leapt),
            Err(err) => (Err(err), leapt),
        }
    };
    if set {
        announce();
    }
    result
}

/// Keeps the clocks at the rate that they have. What the steering has left to
/// do waits, and as that knows how long the clock ran, nothing is lost.
pub struct Held(());

pub fn hold() -> Held {
    STATE.lock().is_held = true;
    Held(())
}

impl Drop for Held {
    fn drop(&mut self) {
        STATE.lock().is_held = false;
        go_on();
    }
}

/// Has the steering do what is due by now, and the rest in time.
pub fn go_on() {
    let _ = change(|_| Ok(((), false)));
}

/// The clocks and what steers them, as the next kernel goes on with them. It
/// stays right for as long as they are held.
pub fn recorded() -> parts::Clock {
    let state = STATE.lock();
    let Params {
        base_ticks,
        base_nanos,
        nanos_per_tick,
        wall_offset,
    } = params();
    let (boot_ticks, boot_nanos_per_tick) = raw_params();
    parts::Clock {
        base_ticks,
        base_nanos,
        nanos_per_tick,
        wall_offset,
        boot_ticks,
        boot_nanos_per_tick,
        steering: steering::recorded(&state.steering),
    }
}

/// Has the monotonic clock go on from `next`, unless that has passed or the
/// clocks are held, and returns how many nanoseconds it left out. The wall clock
/// stays with those of the world.
#[cfg(feature = "ktest")]
pub(super) fn go_to(next: Instant) -> u64 {
    let state = STATE.lock();
    if state.is_held {
        return 0;
    }
    let old = params();
    let base_ticks = CurrentArch::clock_ticks();
    let now = old.scaled(base_ticks).div_ceil(1 << 32) as u64;
    let left_out = next.as_nanos().saturating_sub(now);
    CURRENT.write(Params {
        base_ticks,
        base_nanos: now + left_out,
        wall_offset: old.wall_offset.saturating_sub(left_out),
        ..old
    });
    sched::rearm_timers();
    left_out
}

/// Goes on with the steering of the last kernel, which has the clock run as it
/// does. Nothing happens until [`go_on`], as there are no timers yet. Reports
/// whether the steering can be one.
pub(super) fn steer_as(left: &parts::Steering) -> bool {
    let steering = steering::arrived(left);
    if !steering.is_sound() {
        return false;
    }
    let mut state = STATE.lock();
    state.gain = steering.gain();
    state.armed_gain = state.gain;
    state.steering = steering;
    true
}

/// Whether the clock may be set to `wall`, as far as that does not depend
/// on when.
pub fn is_settable(wall: Duration) -> bool {
    wall.as_secs() <= LAST_SECOND
}

/// Has every vDSO compute the time as the kernel does, after there is another
/// one.
pub fn tell_vdso() {
    // Whoever changes the clock holds this.
    let _state = STATE.lock();
    vdso::update(params());
}

/// Sets the clock to `wall`.
pub fn set(wall: Duration) -> Result<(), Errno> {
    change(|state| Ok((state.set(wall.as_nanos() as i128)?, true)))
}

/// Sets the clock ahead by `nanos`.
pub fn step(nanos: i128) -> Result<(), Errno> {
    change(|state| Ok((state.step(nanos)?, true)))
}

impl State {
    fn step(&mut self, nanos: i128) -> Result<(), Errno> {
        // Not from what the clock reads: it goes on until it is set.
        self.set_ahead(i128::from(params().wall_offset) + nanos)
    }
}

/// `adjtimex`: does what `request`, which the steering has checked, asks for
/// and fills it. Returns how the clock stands.
pub fn adjust(request: &mut Timex) -> Result<i32, Errno> {
    change(|state| {
        let sets = request.modes & ADJ_SETOFFSET != 0;
        if sets {
            let unit = if request.modes & ADJ_NANO != 0 {
                1
            } else {
                1000
            };
            let (seconds, part) = (request.time_sec, request.time_usec);
            state.step(i128::from(seconds) * NANOS + i128::from(part) * unit)?;
        }
        let before = state.steering.tai();
        let stands = state.steering.adjust(request);
        state.run();
        let time = realtime();
        request.time_sec = time.as_secs() as i64;
        let nano = state.steering.is_nano();
        let part = time.subsec_nanos() / if nano { 1 } else { 1000 };
        request.time_usec = part.into();
        Ok((stands, sets || state.steering.tai() != before))
    })
}

/// International atomic time, which is ahead of the wall clock by what
/// somebody told the kernel.
pub fn atomic_time() -> Duration {
    realtime() + atomic_offset()
}

pub fn atomic_offset() -> Duration {
    let seconds = STATE.lock().steering.tai();
    Duration::from_secs(u64::try_from(seconds).unwrap_or(0))
}

/// When a wait gives up.
#[derive(Clone, Copy, Debug)]
pub enum Deadline {
    Never,
    At(Instant),
    /// When the wall clock reads this, whatever sets it meanwhile.
    Wall(Duration),
}

impl From<Option<Instant>> for Deadline {
    fn from(deadline: Option<Instant>) -> Deadline {
        deadline.map_or(Deadline::Never, Deadline::At)
    }
}

impl Deadline {
    /// The instant it is, unless the clock is set.
    pub fn instant(self) -> Option<Instant> {
        match self {
            Deadline::Never => None,
            Deadline::At(instant) => Some(instant),
            Deadline::Wall(wall) => Some(instant_of(wall)),
        }
    }
}

/// When a sleep ends: once it is due, and with whatever wakes the CPU within
/// `slack` after that.
#[derive(Clone, Copy)]
pub struct End {
    due: Deadline,
    slack: Duration,
}

impl Deadline {
    pub fn within(self, slack: Duration) -> End {
        End { due: self, slack }
    }
}

impl From<Deadline> for End {
    fn from(due: Deadline) -> End {
        due.within(Duration::ZERO)
    }
}

impl From<Option<Instant>> for End {
    fn from(due: Option<Instant>) -> End {
        Deadline::from(due).into()
    }
}

impl End {
    /// The same with what `change` makes of the instant, unless it is one of
    /// the wall clock.
    pub fn changed(self, change: impl FnOnce(Option<Instant>) -> Option<Instant>) -> End {
        let due = match self.due {
            Deadline::Wall(_) => self.due,
            Deadline::Never => change(None).into(),
            Deadline::At(at) => change(Some(at)).into(),
        };
        End { due, ..self }
    }

    /// The instant from which on it is due, unless the clock is set.
    pub fn instant(self) -> Option<Instant> {
        self.due.instant()
    }
}

/// The calling task among those that wait for a time on the clock.
struct Sleeper(usize);

impl Sleeper {
    fn new() -> Sleeper {
        let task = sched::current();
        let address = Arc::as_ptr(&task).addr();
        SLEEPERS.lock().insert(address, task);
        Sleeper(address)
    }
}

impl Drop for Sleeper {
    fn drop(&mut self) {
        let task = SLEEPERS.lock().remove(&self.0);
        drop(task);
    }
}

/// [`sched::sleep_within`] for any [`End`].
pub fn sleep_until_woken(end: End, mut woken: impl FnMut() -> bool) -> bool {
    let End { due, slack } = end;
    let Deadline::Wall(wall) = due else {
        return sched::sleep_within(due.instant(), slack, woken);
    };
    let _sleeper = Sleeper::new();
    loop {
        let sets = SETS.load(Ordering::Acquire);
        let was_set = || SETS.load(Ordering::Acquire) != sets;
        let mut called = false;
        let ended = sched::sleep_within(Some(instant_of(wall)), slack, || {
            called = woken();
            called || was_set()
        });
        if called || !ended {
            return called;
        }
    }
}
