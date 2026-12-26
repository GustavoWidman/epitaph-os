//! What each CPU did last, for a report on a test that found one late.

use core::{
    fmt::{self, Write},
    sync::atomic::{AtomicU64, AtomicU8, Ordering::Relaxed},
};

use crate::{
    percpu::{self, PerCpu, MAX_CPUS},
    time,
};

pub(crate) const RUNS: u8 = 0;
pub(crate) const LOOKS: u8 = 1;
pub(crate) const WATCHES: u8 = 2;
pub(crate) const PASSES: u8 = 3;
pub(crate) const HALTS: u8 = 4;

/// Times are in nanoseconds since the boot.
pub(crate) struct Spot {
    place: AtomicU8,
    since: AtomicU64,
    /// Whose lock the CPU waits for as it goes by all of them, and one more.
    passes: AtomicU64,
    /// The lock that the CPU last found taken, and when it last looked.
    lock: AtomicU64,
    looked: AtomicU64,
    pub interrupt: AtomicU64,
    pub timer: AtomicU64,
    pub kick: AtomicU64,
    /// When somebody last told the CPU of something, by an interrupt or as it
    /// watched.
    pub asked: AtomicU64,
    pub told: AtomicU64,
    /// The latest that a timer came, and when.
    pub late: AtomicU64,
    pub late_at: AtomicU64,
}

pub(crate) static SPOTS: [Spot; MAX_CPUS] = [const {
    Spot {
        place: AtomicU8::new(RUNS),
        since: AtomicU64::new(0),
        passes: AtomicU64::new(0),
        lock: AtomicU64::new(0),
        looked: AtomicU64::new(0),
        interrupt: AtomicU64::new(0),
        timer: AtomicU64::new(0),
        kick: AtomicU64::new(0),
        asked: AtomicU64::new(0),
        told: AtomicU64::new(0),
        late: AtomicU64::new(0),
        late_at: AtomicU64::new(0),
    }
}; MAX_CPUS];

pub(crate) fn now() -> u64 {
    match time::runs() {
        true => time::now().as_nanos(),
        false => 0,
    }
}

pub(crate) fn here() -> &'static Spot {
    &SPOTS[percpu::this().id]
}

pub(crate) fn at(place: u8) {
    let spot = here();
    spot.place.store(place, Relaxed);
    spot.since.store(now(), Relaxed);
}

/// The calling CPU goes by all schedulers' locks.
pub(super) fn pass_all() {
    at(PASSES);
    for cpu in percpu::all() {
        here().passes.store(cpu.id as u64 + 1, Relaxed);
        cpu.sched.pass();
    }
    here().passes.store(0, Relaxed);
}

/// The calling CPU found the lock at `address` taken.
pub(crate) fn waits_for(address: usize) {
    if percpu::ready() {
        here().lock.store(address as u64, Relaxed);
        here().looked.store(now(), Relaxed);
    }
}

/// The CPU whose scheduler's lock is at `address`.
fn whose(address: u64) -> Option<usize> {
    let has = |cpu: &&PerCpu| {
        let at = core::ptr::from_ref(&cpu.sched).addr() as u64;
        (at..at + size_of_val(&cpu.sched) as u64).contains(&address)
    };
    percpu::all().find(has).map(|cpu| cpu.id)
}

/// The timer that was to come at `armed` came now.
pub(super) fn timer_came(armed: u64) {
    let (spot, now) = (here(), now());
    spot.timer.store(now, Relaxed);
    let late = now.saturating_sub(armed);
    if late >= spot.late.load(Relaxed) {
        spot.late.store(late, Relaxed);
        spot.late_at.store(now, Relaxed);
    }
}

pub(crate) fn stolen(cpu: usize) -> u64 {
    super::stolen_time::total(cpu)
}

/// Forgets how late timers were.
pub(crate) fn begin() {
    for spot in &SPOTS {
        spot.late.store(0, Relaxed);
    }
}

pub(super) fn write(out: &mut dyn Write, cpu: &PerCpu) -> fmt::Result {
    let (spot, now) = (&SPOTS[cpu.id], now());
    let ago = |at: &AtomicU64| (now as i64 - at.load(Relaxed) as i64) / 1000;
    let place = match spot.place.load(Relaxed) {
        RUNS => "runs",
        LOOKS => "looks",
        WATCHES => "watches",
        PASSES => "passes",
        _ => "halts",
    };
    let lock = spot.lock.load(Relaxed);
    writeln!(
        out,
        "Epitaph probe cpu {} last found lock {lock:#x} taken {} us ago, the scheduler's of cpu {:?}",
        cpu.id,
        ago(&spot.looked),
        whose(lock),
    )?;
    writeln!(
        out,
        "Epitaph probe cpu {}: {place} since {} us, passes {}, watches {}, on the list {}, \
         asks to switch {}, waiting {}; us ago: interrupt {}, timer {}, kick {}, sent {}, told {}; \
         latest timer {} us, {} us ago; stolen {} us, off {}",
        cpu.id,
        ago(&spot.since),
        spot.passes.load(Relaxed) as i64 - 1,
        cpu.idle.watches(),
        super::IDLE.load(Relaxed) >> cpu.id & 1,
        cpu.need_resched.load(Relaxed),
        cpu.waiting.load(Relaxed),
        ago(&spot.interrupt),
        ago(&spot.timer),
        ago(&spot.kick),
        ago(&spot.asked),
        ago(&spot.told),
        spot.late.load(Relaxed) / 1000,
        ago(&spot.late_at),
        super::stolen_time::total(cpu.id) / 1000,
        super::stolen_time::is_off(cpu.id),
    )
}
