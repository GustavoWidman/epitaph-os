//! Monotonic time since boot and the wall clock.

use core::{
    ops::Add,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use crate::arch::{CurrentArch, Platform};

const NANOS_PER_SECOND: u64 = 1_000_000_000;
/// The clock ticks in a second, the unit of `clock_t`.
pub const USER_HZ: u64 = 100;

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

    pub fn saturating_duration_since(self, earlier: Instant) -> Duration {
        Duration::from_nanos(self.0.saturating_sub(earlier.0))
    }
}

impl Add<Duration> for Instant {
    type Output = Instant;

    fn add(self, duration: Duration) -> Instant {
        let nanos = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
        Instant(self.0.saturating_add(nanos))
    }
}

static BASE_TICKS: AtomicU64 = AtomicU64::new(0);
/// Nanoseconds per tick in 32.32 fixed point.
static NANOS_PER_TICK: AtomicU64 = AtomicU64::new(0);
static REALTIME_AT_BOOT: AtomicU64 = AtomicU64::new(0);

/// Starts the monotonic clock and reads the wall clock once. Runs after
/// `Platform::init_platform` has calibrated the tick rate.
pub fn init() {
    let hz = CurrentArch::clock_hz();
    NANOS_PER_TICK.store(
        ((u128::from(NANOS_PER_SECOND) << 32) / u128::from(hz)) as u64,
        Ordering::Relaxed,
    );
    BASE_TICKS.store(CurrentArch::clock_ticks(), Ordering::Relaxed);
    REALTIME_AT_BOOT.store(
        CurrentArch::rtc_unix_seconds() * NANOS_PER_SECOND,
        Ordering::Relaxed,
    );
}

/// What turns the clock counter into time: the counter at boot,
/// nanoseconds per tick in 32.32 fixed point, and the realtime clock at
/// boot in nanoseconds. `now` and `realtime` compute from these alone, and
/// the vDSO does too.
pub fn params() -> (u64, u64, u64) {
    (
        BASE_TICKS.load(Ordering::Relaxed),
        NANOS_PER_TICK.load(Ordering::Relaxed),
        REALTIME_AT_BOOT.load(Ordering::Relaxed),
    )
}

/// Whether the clock has started; `now` stands still before.
pub fn runs() -> bool {
    NANOS_PER_TICK.load(Ordering::Relaxed) != 0
}

pub fn now() -> Instant {
    let ticks = CurrentArch::clock_ticks().saturating_sub(BASE_TICKS.load(Ordering::Relaxed));
    let nanos = (u128::from(ticks) * u128::from(NANOS_PER_TICK.load(Ordering::Relaxed))) >> 32;
    Instant(nanos as u64)
}

/// Time since the Unix epoch (CLOCK_REALTIME).
pub fn realtime() -> Duration {
    Duration::from_nanos(REALTIME_AT_BOOT.load(Ordering::Relaxed) + now().as_nanos())
}

/// When the wall clock reads `wall`, or the start of the monotonic clock if
/// that was before.
pub fn instant_of(wall: Duration) -> Instant {
    let nanos = u64::try_from(wall.as_nanos()).unwrap_or(u64::MAX);
    Instant(nanos.saturating_sub(REALTIME_AT_BOOT.load(Ordering::Relaxed)))
}

/// How long `ticks` clock ticks last, in nanoseconds.
pub fn ticks_to_nanos(ticks: u64) -> u64 {
    ((u128::from(ticks) * u128::from(NANOS_PER_TICK.load(Ordering::Relaxed))) >> 32) as u64
}

/// The first clock counter value at which `now` reads `instant` or later.
pub fn ticks_at(instant: Instant) -> u64 {
    let nanos_per_tick = u128::from(NANOS_PER_TICK.load(Ordering::Relaxed));
    let ticks = (u128::from(instant.as_nanos()) << 32).div_ceil(nanos_per_tick);
    BASE_TICKS.load(Ordering::Relaxed) + ticks as u64
}

/// `nanos` in ticks of `USER_HZ`.
pub fn user_hz_ticks(nanos: u64) -> u64 {
    nanos / (NANOS_PER_SECOND / USER_HZ)
}
