//! Linux PSI's per-CPU sample buckets and fixed-point load averages.

use alloc::{collections::TryReserveError, vec, vec::Vec};
use core::fmt;

use super::{Reading, State, States, COUNTS, IOWAIT, MEMSTALL, RUNNING, STATES};

// One jiffy on the corresponding Linux kernels. PSI_FREQ is 2*HZ + 1.
const TICK: u64 = if cfg!(target_arch = "aarch64") {
    4_000_000
} else {
    1_000_000
};
pub const PERIOD: u64 = 2_000_000_000 + TICK;
/// How many states make a line of a file.
pub const STALLS: usize = State::NonIdle as usize;
const ONE: u64 = 1 << 11;
const DECAY: [u64; 3] = [1677, 1981, 2034];

/// A reader's own cursor. Trigger sampling must never shorten the
/// interval used to weight CPUs for the published totals.
pub struct Totals {
    last: Vec<[u64; STATES]>,
    ns: [u64; STALLS],
}

impl Totals {
    pub fn new(cpus: usize) -> Self {
        Self {
            last: vec![[0; STATES]; cpus],
            ns: [0; STALLS],
        }
    }

    /// The same if there is memory for it.
    pub fn try_new(cpus: usize) -> Result<Self, TryReserveError> {
        let mut last = Vec::new();
        last.try_reserve_exact(cpus)?;
        last.resize(cpus, [0; STATES]);
        Ok(Self {
            last,
            ns: [0; STALLS],
        })
    }

    /// Skip counters accrued while accounting was disabled.
    pub fn resume(&mut self, mut read: impl FnMut(usize) -> Reading) {
        for (cpu, last) in self.last.iter_mut().enumerate() {
            *last = read(cpu).times;
        }
    }

    /// The nanoseconds of each [`State`] but [`State::NonIdle`].
    pub fn times(&self) -> [u64; STALLS] {
        self.ns
    }

    /// Goes on from the [`Totals::times`] of another kernel.
    pub fn go_on(&mut self, times: [u64; STALLS], read: impl FnMut(usize) -> Reading) {
        self.ns = times;
        self.resume(read);
    }

    /// Add each CPU's stall time weighted by the whole ticks it was
    /// non-idle. A task contributes on only one CPU at a time, and several
    /// tasks on that CPU still give it only one non-idle interval.
    pub fn collect(&mut self, mut read: impl FnMut(usize) -> Reading) -> States {
        let mut sum = [0u128; STALLS];
        let mut ticks = 0;
        let mut held = States::NONE;
        for (cpu, last) in self.last.iter_mut().enumerate() {
            let current = read(cpu);
            held |= current.states;
            // A state that holds counts up to the reader's clock, and the
            // CPU that ends it reads its own clock before it takes the
            // sequence count: what it records can fall short of what was
            // read. Time past the most that was read counts once.
            let grown = |i: usize| current.times[i].saturating_sub(last[i]);
            let weight = grown(STALLS) / TICK;
            ticks += weight;
            for (i, value) in sum.iter_mut().enumerate() {
                *value += u128::from(grown(i)) * u128::from(weight);
            }
            for (last, time) in last.iter_mut().zip(current.times) {
                *last = (*last).max(time);
            }
        }
        for (total, value) in self.ns.iter_mut().zip(sum) {
            *total += (value / u128::from(ticks.max(1))) as u64;
        }
        held
    }

    pub fn time(&self, state: State) -> u64 {
        self.ns[state as usize]
    }
}

impl Reading {
    /// Whether the averaging clock is needed, excluding its own runnable
    /// thread on the CPU doing the sampling.
    pub fn busy(&self, here: bool) -> bool {
        if here {
            let tasks: &[u32; COUNTS] = &self.tasks;
            tasks[RUNNING] > 1 || tasks[IOWAIT] != 0 || tasks[MEMSTALL] != 0
        } else {
            self.states.contains(State::NonIdle)
        }
    }
}

/// One line of a pressure file, without the resource's some/full label.
#[derive(Clone, Copy, Default)]
pub struct Line {
    avg: [u64; 3],
    total: u64,
}

impl fmt::Display for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (seconds, value) in [10, 60, 300].into_iter().zip(self.avg) {
            write!(
                f,
                "avg{seconds}={}.{:02} ",
                value / ONE,
                value % ONE * 100 / ONE
            )?;
        }
        write!(f, "total={}", self.total / 1000)
    }
}

/// Linux's fixed_power_int rounds after each multiplication.
fn power(mut base: u64, mut periods: u64) -> u64 {
    let mut result = ONE;
    while periods != 0 {
        if periods & 1 != 0 {
            result = (result * base + ONE / 2) / ONE;
        }
        periods >>= 1;
        base = (base * base + ONE / 2) / ONE;
    }
    result
}

/// What a group lost so far, on its way to another kernel, by [`State`] but
/// for [`State::NonIdle`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Kept {
    pub totals: [u64; STALLS],
    /// What the totals were when the averages were last worked out, and those
    /// in parts of 2048.
    pub sampled: [u64; STALLS],
    pub averages: [[u64; 3]; STALLS],
    /// When that was, and when it is to be again.
    pub last: u64,
    pub next: u64,
}

/// Running totals, with a separate cursor for the last average update.
pub struct Averages {
    totals: Totals,
    sampled: [Line; STALLS],
    last: u64,
    next: u64,
}

impl Averages {
    pub fn new(cpus: usize, now: u64) -> Self {
        Self {
            totals: Totals::new(cpus),
            sampled: [Line::default(); STALLS],
            last: now,
            next: now + PERIOD,
        }
    }

    pub fn kept(&self) -> Kept {
        Kept {
            totals: self.totals.ns,
            sampled: self.sampled.map(|line| line.total),
            averages: self.sampled.map(|line| line.avg),
            last: self.last,
            next: self.next,
        }
    }

    /// Goes on from what another kernel `kept`, with nothing lost since then.
    pub fn go_on(&mut self, kept: Kept, read: impl FnMut(usize) -> Reading) {
        let Kept {
            totals,
            sampled,
            averages,
            last,
            next,
        } = kept;
        self.totals.go_on(totals, read);
        for ((line, total), avg) in self.sampled.iter_mut().zip(sampled).zip(averages) {
            *line = Line { avg, total };
        }
        self.last = last;
        self.next = next;
    }

    /// A read also collects the partial period but changes the averages
    /// only when due. The next deadline stays on the original grid.
    pub fn update(&mut self, now: u64, read: impl FnMut(usize) -> Reading) {
        self.totals.collect(read);
        if now < self.next {
            return;
        }
        let missed = (now - self.next) / PERIOD;
        let elapsed = now - self.last - missed * PERIOD;
        self.next += (missed + 1) * PERIOD;
        self.last = now;
        for (line, total) in self.sampled.iter_mut().zip(self.totals.ns) {
            // Carry time that crossed a sampling boundary into the next
            // period instead of reporting more than 100% or losing it.
            let sample = (total - line.total).min(elapsed);
            line.total += sample;
            let pct = sample * 100 / elapsed * ONE;
            for (avg, decay) in line.avg.iter_mut().zip(DECAY) {
                if missed != 0 {
                    *avg = *avg * power(decay, missed) / ONE;
                }
                let round = if pct >= *avg { ONE - 1 } else { 0 };
                *avg = (*avg * decay + pct * (ONE - decay) + round) / ONE;
            }
        }
    }

    pub fn time(&self, state: State) -> u64 {
        self.totals.time(state)
    }

    pub fn resume(&mut self, read: impl FnMut(usize) -> Reading) {
        self.totals.resume(read);
    }

    pub fn line(&self, state: State) -> Line {
        Line {
            total: self.totals.time(state),
            ..self.sampled[state as usize]
        }
    }
}
