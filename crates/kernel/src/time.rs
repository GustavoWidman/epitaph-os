//! Monotonic time since boot and the wall clock, from the CPU's counter.
//! What steers and sets them is in [`wall`].

pub mod countdown;
#[cfg(feature = "ktest")]
pub(crate) mod skip;
mod steering;
pub mod wall;

use core::{
    ops::Add,
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    time::Duration,
};

use clock::{Floor, Steering};
use handover::parts::Clock;

use crate::{
    arch::{CurrentArch, Platform},
    vdso,
};

const NANOS_PER_SECOND: u64 = 1_000_000_000;
/// The clock ticks in a second, the unit of `clock_t`.
pub const USER_HZ: u64 = 100;
/// The rate of Linux's `jiffies` in the usual configuration of a kernel
/// for this architecture, for the few files that show them.
pub const HZ: u64 = if cfg!(target_arch = "aarch64") {
    250
} else {
    1000
};

/// How far the coarse clocks go at a time, in nanoseconds. The vDSO has the
/// same number.
const COARSE_STEP: u64 = 1_000_000;

/// A point on the monotonic clock (CLOCK_MONOTONIC), in nanoseconds since
/// `init`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Instant(u64);

impl Instant {
    /// After every other.
    pub const NEVER: Instant = Instant(u64::MAX);

    pub const fn from_nanos(nanos: u64) -> Self {
        Self(nanos)
    }

    pub const fn as_nanos(self) -> u64 {
        self.0
    }

    /// The last step of the coarse clocks up to here.
    fn coarse(self) -> Instant {
        Instant(self.0 - self.0 % COARSE_STEP)
    }

    pub fn saturating_duration_since(self, earlier: Instant) -> Duration {
        Duration::from_nanos(self.0.saturating_sub(earlier.0))
    }
}

impl Add<Duration> for Instant {
    type Output = Instant;

    fn add(self, duration: Duration) -> Instant {
        Instant(self.0.saturating_add(nanos(duration)))
    }
}

/// `duration` in nanoseconds, or the most there are.
pub fn nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

/// What turns the counter into time. `now` and `realtime` compute from
/// these alone, and the vDSO does too.
#[derive(Clone, Copy, Debug)]
pub struct Params {
    /// The counter when the monotonic clock read `base_nanos`.
    pub base_ticks: u64,
    pub base_nanos: u64,
    /// Nanoseconds per tick since then, in 32.32 fixed point.
    pub nanos_per_tick: u64,
    /// What the wall clock is ahead of the monotonic one, in nanoseconds.
    pub wall_offset: u64,
}

impl Params {
    /// The monotonic clock when the counter reads `ticks`, in 32.32 fixed
    /// point.
    fn scaled(&self, ticks: u64) -> u128 {
        let ticks = ticks.saturating_sub(self.base_ticks);
        (u128::from(self.base_nanos) << 32) + u128::from(ticks) * u128::from(self.nanos_per_tick)
    }

    /// The monotonic clock when the counter reads `ticks`.
    fn monotonic(&self, ticks: u64) -> Instant {
        Instant((self.scaled(ticks) >> 32) as u64)
    }
}

/// The [`Params`] in force.
#[repr(C, align(64))]
struct Current {
    /// Odd while the rest changes.
    seq: AtomicU32,
    base_ticks: AtomicU64,
    base_nanos: AtomicU64,
    nanos_per_tick: AtomicU64,
    wall_offset: AtomicU64,
}

static CURRENT: Current = Current {
    seq: AtomicU32::new(0),
    base_ticks: AtomicU64::new(0),
    base_nanos: AtomicU64::new(0),
    nanos_per_tick: AtomicU64::new(0),
    wall_offset: AtomicU64::new(0),
};

/// The counter at boot, and the nanoseconds per tick that the counter
/// claims to have: `CLOCK_MONOTONIC_RAW`, which nothing steers.
static BOOT_TICKS: AtomicU64 = AtomicU64::new(0);
static NOMINAL: AtomicU64 = AtomicU64::new(0);

impl Current {
    /// Reads the parameters, and the counter while they are in force.
    #[inline(always)]
    fn read(&self) -> (Params, u64) {
        self.read_at(CurrentArch::clock_ticks)
    }

    #[inline(always)]
    fn read_at(&self, counter: impl Fn() -> u64) -> (Params, u64) {
        let (_, params, ticks) = self.read_with_seq(counter);
        (params, ticks)
    }

    /// [`Current::read_at`], with the sequence in which the parameters hold.
    #[inline(always)]
    fn read_with_seq(&self, counter: impl Fn() -> u64) -> (u32, Params, u64) {
        loop {
            let seq = self.seq.load(Ordering::Acquire);
            let ticks = counter();
            // Each load keeps the second one of the sequence after it.
            let params = Params {
                base_ticks: self.base_ticks.load(Ordering::Acquire),
                base_nanos: self.base_nanos.load(Ordering::Acquire),
                nanos_per_tick: self.nanos_per_tick.load(Ordering::Acquire),
                wall_offset: self.wall_offset.load(Ordering::Acquire),
            };
            if seq & 1 == 0 && self.seq.load(Ordering::Relaxed) == seq {
                return (seq, params, ticks);
            }
            core::hint::spin_loop();
        }
    }

    /// Puts `params` in force, in the vDSO too. There is one caller at a
    /// time, with interrupts off, as an interrupt reads the clock.
    fn write(&self, params: Params) {
        let seq = self.seq.load(Ordering::Relaxed);
        self.seq.store(seq.wrapping_add(1), Ordering::Relaxed);
        // Each store comes after that one.
        self.base_ticks.store(params.base_ticks, Ordering::Release);
        self.base_nanos.store(params.base_nanos, Ordering::Release);
        let rate = params.nanos_per_tick;
        self.nanos_per_tick.store(rate, Ordering::Release);
        self.wall_offset
            .store(params.wall_offset, Ordering::Release);
        self.seq.store(seq.wrapping_add(2), Ordering::Release);
        vdso::update(params);
    }
}

static HAS_CLOCK: AtomicBool = AtomicBool::new(false);
static GOES_ON: AtomicBool = AtomicBool::new(false);

/// Starts the monotonic clock and reads the wall clock once, or goes on with
/// both as the last kernel `left` them. Runs after `Platform::init_platform`
/// has calibrated the tick rate.
pub fn init(left: Option<&Clock>) {
    let clock = CurrentArch::rtc_unix_seconds();
    HAS_CLOCK.store(clock.is_some(), Ordering::Relaxed);
    let Clock {
        base_ticks,
        base_nanos,
        nanos_per_tick,
        wall_offset,
        boot_ticks,
        boot_nanos_per_tick,
        steering,
    } = match left {
        Some(left) => left.clone(),
        None => from_the_start(clock.unwrap_or(0) * NANOS_PER_SECOND),
    };
    if !wall::steer_as(&steering) {
        crate::fail("cannot go on with what steers the clock");
    }
    GOES_ON.store(left.is_some(), Ordering::Relaxed);
    BOOT_TICKS.store(boot_ticks, Ordering::Relaxed);
    CURRENT.write(Params {
        base_ticks,
        base_nanos,
        nanos_per_tick,
        wall_offset,
    });
    if left.is_some() {
        // Files have times of the last kernel, between two steps too.
        later_timestamp();
    }
    // From here on `runs` says so, and whoever waits for a time gets there.
    NOMINAL.store(boot_nanos_per_tick, Ordering::Release);
}

/// The clocks of a machine that starts now, when the wall clock reads `wall`.
fn from_the_start(wall: u64) -> Clock {
    let hz = CurrentArch::clock_hz();
    let nominal = ((u128::from(NANOS_PER_SECOND) << 32) / u128::from(hz)) as u64;
    let boot = CurrentArch::clock_ticks();
    Clock {
        base_ticks: boot,
        base_nanos: 0,
        nanos_per_tick: nominal,
        wall_offset: wall,
        boot_ticks: boot,
        boot_nanos_per_tick: nominal,
        steering: steering::recorded(&Steering::new()),
    }
}

/// Whether the clocks go on from the last kernel.
pub fn goes_on() -> bool {
    GOES_ON.load(Ordering::Relaxed)
}

/// Whether the wall clock was set by one that the kernel reads itself.
pub fn has_clock() -> bool {
    HAS_CLOCK.load(Ordering::Relaxed)
}

/// The parameters in force.
pub fn params() -> Params {
    CURRENT.read().0
}

/// The counter at boot and its nominal nanoseconds per tick.
pub fn raw_params() -> (u64, u64) {
    let boot = BOOT_TICKS.load(Ordering::Relaxed);
    (boot, NOMINAL.load(Ordering::Relaxed))
}

/// Whether the clock has started. `now` stands still before, and the CPU may
/// not even have the counter it reads.
pub fn runs() -> bool {
    NOMINAL.load(Ordering::Acquire) != 0
}

/// The nanoseconds of [`now`], or 0 if the clock has not started.
pub fn since_boot() -> u64 {
    if runs() {
        now().as_nanos()
    } else {
        0
    }
}

#[inline]
pub fn now() -> Instant {
    let (params, ticks) = CURRENT.read();
    params.monotonic(ticks)
}

/// The last step of the monotonic clock (CLOCK_MONOTONIC_COARSE).
pub fn coarse() -> Instant {
    now().coarse()
}

/// What the wall clock said at that step (CLOCK_REALTIME_COARSE), had it
/// been set by then: the two step together, and setting the clock moves
/// this by as much as [`realtime`].
pub fn coarse_realtime() -> Duration {
    let (params, ticks) = CURRENT.read();
    let step = params.monotonic(ticks).coarse();
    Duration::from_nanos(step.as_nanos() + params.wall_offset)
}

/// Time since boot by the counter alone (CLOCK_MONOTONIC_RAW).
pub fn raw() -> Duration {
    let (boot, _) = raw_params();
    let ticks = CurrentArch::clock_ticks().saturating_sub(boot);
    Duration::from_nanos(ticks_to_nanos(ticks))
}

/// Of the times that files get, by the monotonic clock: setting the wall clock
/// moves all of them.
static FILE_TIMES: Floor = Floor::new();

/// How long [`timestamp`] gives one time: until the step of the clock ends, the
/// clock is set or steered, or a file gets a later time. By default it is over.
#[derive(Clone, Copy, Debug, Default)]
pub struct Step {
    /// The time by the monotonic clock.
    time: u64,
    /// The counter at the end of the step, or a tick before.
    end: u64,
    /// The sequence of the parameters.
    seq: u32,
}

impl Step {
    /// That of `time`, which was given when the counter read `ticks` and the
    /// monotonic clock `now`.
    #[inline(always)]
    fn of(time: u64, now: Instant, (seq, params, ticks): (u32, Params, u64)) -> Step {
        let left = COARSE_STEP - 1 - now.0 % COARSE_STEP;
        // The rate is 0 until the clock starts.
        let left = (left << 32).checked_div(params.nanos_per_tick);
        Step {
            time,
            end: ticks.saturating_add(left.unwrap_or(0)),
            seq,
        }
    }

    /// Whether [`timestamp`] would give that time again.
    #[inline(always)]
    pub fn lasts(&self) -> bool {
        CurrentArch::timing() < self.end
            && CURRENT.seq.load(Ordering::Relaxed) == self.seq
            && FILE_TIMES.at_step(self.time) == self.time
    }
}

/// When something happens to a file, since the Unix epoch. It goes in the steps
/// of [`coarse_realtime`], so that one change after another leaves the inode
/// as it is, and is never before a time that a file already has. The counter is
/// read more cheaply than for [`realtime`], and may be some nanoseconds early.
#[inline]
pub fn timestamp() -> Duration {
    timestamp_in_step().0
}

/// [`timestamp`], and how long it stays that.
#[inline]
pub fn timestamp_in_step() -> (Duration, Step) {
    let read = CURRENT.read_with_seq(CurrentArch::timing);
    let (_, params, ticks) = read;
    let now = params.monotonic(ticks);
    let time = FILE_TIMES.at_step(now.coarse().as_nanos());
    let since_1970 = Duration::from_nanos(time + params.wall_offset);
    (since_1970, Step::of(time, now, read))
}

/// A time for a file after every one that this and [`timestamp`] gave, for a
/// change that a program could miss otherwise. Unless the wall clock is set
/// back, that is. The counter is not read ahead of the instructions before, as
/// the time that the program saw may be from another CPU, a moment ago.
pub fn later_timestamp() -> Duration {
    later_in_step().0
}

/// [`later_timestamp`], and how long [`timestamp`] gives the same: nothing is
/// before it.
pub fn later_in_step() -> (Duration, Step) {
    let read = CURRENT.read_with_seq(CurrentArch::clock_ticks);
    let (_, params, ticks) = read;
    let now = params.monotonic(ticks);
    let time = FILE_TIMES.after_all(now.as_nanos(), now.coarse().as_nanos());
    let since_1970 = Duration::from_nanos(time + params.wall_offset);
    (since_1970, Step::of(time, now, read))
}

/// Whole seconds since the Unix epoch. Every read of a file asks for them to
/// see if its access time is a day old, so the counter is read as cheaply as
/// for [`timestamp`]. A step of that may still be in the second before.
#[inline]
pub fn seconds() -> i64 {
    let (params, ticks) = CURRENT.read_at(CurrentArch::timing);
    wall_time(&params, ticks).as_secs() as i64
}

/// Time since the Unix epoch (CLOCK_REALTIME).
pub fn realtime() -> Duration {
    let (params, ticks) = CURRENT.read();
    wall_time(&params, ticks)
}

fn wall_time(params: &Params, ticks: u64) -> Duration {
    Duration::from_nanos(params.monotonic(ticks).as_nanos() + params.wall_offset)
}

/// When the wall clock reads `wall` unless it is set before, or the start
/// of the monotonic clock if that was earlier.
pub fn instant_of(wall: Duration) -> Instant {
    Instant(nanos(wall).saturating_sub(params().wall_offset))
}

/// How long `ticks` clock ticks last, in nanoseconds.
pub fn ticks_to_nanos(ticks: u64) -> u64 {
    ((u128::from(ticks) * u128::from(NOMINAL.load(Ordering::Relaxed))) >> 32) as u64
}

/// The first clock counter value at which `now` reads `instant` or later.
pub fn ticks_at(instant: Instant) -> u64 {
    let params = params();
    let nanos = instant.as_nanos().saturating_sub(params.base_nanos);
    let ticks = (u128::from(nanos) << 32).div_ceil(u128::from(params.nanos_per_tick));
    let ticks = u64::try_from(ticks).unwrap_or(u64::MAX);
    params.base_ticks.saturating_add(ticks)
}

/// Linux's `jiffies`: ticks of [`HZ`] since boot, counted from where Linux
/// starts them, five minutes before 32 bits of them wrap.
pub fn jiffies() -> u64 {
    let initial = (1 << 32) - 300 * HZ;
    initial + now().as_nanos() / (NANOS_PER_SECOND / HZ)
}

/// `nanos` in ticks of `USER_HZ`.
pub fn user_hz_ticks(nanos: u64) -> u64 {
    nanos / (NANOS_PER_SECOND / USER_HZ)
}
