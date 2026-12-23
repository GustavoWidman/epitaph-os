//! Whether the host of a virtual machine has other work for its CPUs, by the
//! time that it says it took.
//!
//! An idle CPU that watches for work takes time of the host's CPU. That is no
//! loss while the host has nothing else to run there, and much of one while it
//! has: it takes the time out of what the machine gets. So a rule for a busy
//! host is behind a gate, one for the machine, as what one CPU wastes is missing
//! to the others as well.
//!
//! The host counts what it takes, but a CPU that halted wants nothing, so what
//! counts is the share of the time that the CPUs wanted.

use core::{
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::Duration,
};

/// The gate opens if the host took one part in so many of what the CPUs wanted.
/// A host with nothing else to run took up to a twentieth, for work of its own.
/// One with as many busy threads as CPUs took more than a seventh.
const SHARE: u64 = 8;
/// How much a CPU wants between two looks at all of them. A host with nothing
/// else to run takes a CPU for half a millisecond, now and then for a few, which
/// is far below the share of this.
const LOOK: Duration = Duration::from_millis(50);
/// How long the gate stays open after a look that found the share, which is as
/// long as the longest [`Spell`](crate::Spell). A look while more than half of it is
/// left changes nothing. CPUs that halt instead of watching want less, of which the
/// host takes a greater share. So a host that is busy for a tenth of the time
/// already keeps the gate open, and a share just about there does not have it open
/// and close all the time.
const OPEN: Duration = Duration::from_secs(1);

/// The gate. It changes a few times a second at most, and all CPUs read it.
/// Times are in nanoseconds of any clock that never goes back.
#[repr(align(64))]
pub struct Gate {
    until: AtomicU64,
}

impl Gate {
    pub const fn new() -> Gate {
        Gate {
            until: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn is_open(&self, now: u64) -> bool {
        now < self.until.load(Relaxed)
    }

    fn open(&self, now: u64) {
        // Others read it all the time, so it stays as it is for a while.
        if self.until.load(Relaxed) < now + nanos(OPEN) / 2 {
            self.until.store(now + nanos(OPEN), Relaxed);
        }
    }
}

impl Default for Gate {
    fn default() -> Gate {
        Gate::new()
    }
}

/// What a CPU wanted and what the host took of it, in nanoseconds since the
/// system started. Only the CPU itself changes it, and others seldom read it.
#[repr(align(64))]
pub struct Account {
    wanted: AtomicU64,
    taken: AtomicU64,
    /// When the CPU was here last, and where the counter of the host was.
    since: AtomicU64,
    counter: AtomicU64,
    /// Where `wanted` and the sums of all CPUs were at the last look.
    looked: AtomicU64,
    all_wanted: AtomicU64,
    all_taken: AtomicU64,
}

impl Account {
    pub const fn new() -> Account {
        Account {
            wanted: AtomicU64::new(0),
            taken: AtomicU64::new(0),
            since: AtomicU64::new(0),
            counter: AtomicU64::new(0),
            looked: AtomicU64::new(0),
            all_wanted: AtomicU64::new(0),
            all_taken: AtomicU64::new(0),
        }
    }

    /// The CPU wanted all the time until `now`, when the host had taken as much
    /// of it as `counter` says.
    #[inline]
    pub fn ran(&self, now: u64, counter: u64) {
        let time = now.saturating_sub(self.since.load(Relaxed));
        self.add(now, counter, time);
    }

    /// The CPU halted until `now`. Of that it wanted what the host took, which
    /// it does once there is something to do.
    #[inline]
    pub fn halted(&self, now: u64, counter: u64) {
        let taken = counter.saturating_sub(self.counter.load(Relaxed));
        self.add(now, counter, taken);
    }

    #[inline]
    fn add(&self, now: u64, counter: u64, wanted: u64) {
        let taken = counter.saturating_sub(self.counter.load(Relaxed));
        self.since.store(now, Relaxed);
        self.counter.store(counter, Relaxed);
        self.wanted
            .store(self.wanted.load(Relaxed) + wanted, Relaxed);
        self.taken.store(self.taken.load(Relaxed) + taken, Relaxed);
    }

    /// Whether the CPU wanted enough for another [`Account::look`].
    #[inline]
    pub fn is_due(&self) -> bool {
        self.wanted.load(Relaxed) - self.looked.load(Relaxed) >= nanos(LOOK)
    }

    /// Opens `gate` if the host took much of what `all` CPUs wanted since the
    /// last look of this one.
    pub fn look<'a>(&self, all: impl Iterator<Item = &'a Account>, gate: &Gate, now: u64) {
        let (wanted, taken) = all.fold((0, 0), |(wanted, taken), cpu| {
            (
                wanted + cpu.wanted.load(Relaxed),
                taken + cpu.taken.load(Relaxed),
            )
        });
        self.looked.store(self.wanted.load(Relaxed), Relaxed);
        let last = self.all_wanted.swap(wanted, Relaxed);
        let lately_wanted = wanted.saturating_sub(last);
        let last = self.all_taken.swap(taken, Relaxed);
        let lately_taken = taken.saturating_sub(last);
        if lately_taken * SHARE >= lately_wanted {
            gate.open(now);
        }
    }
}

impl Default for Account {
    fn default() -> Account {
        Account::new()
    }
}

const fn nanos(time: Duration) -> u64 {
    time.as_nanos() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: u64 = 1_000_000;

    /// CPUs that each want `wants` out of 10 ms and lose `loses` of that.
    struct Machine {
        now: u64,
        gate: Gate,
        cpus: [(Account, u64); 4],
    }

    impl Machine {
        fn new() -> Machine {
            Machine {
                now: 0,
                gate: Gate::new(),
                cpus: Default::default(),
            }
        }

        /// Runs for `time` and returns for how much of it the gate was open.
        fn run(&mut self, time: u64, each: [(u64, u64); 4]) -> u64 {
            let mut open = 0;
            for _ in 0..time / (10 * MS) {
                for (at, (wants, loses)) in each.into_iter().enumerate() {
                    let (cpu, counter) = &mut self.cpus[at];
                    cpu.halted(self.now + 10 * MS - wants, *counter);
                    *counter += loses;
                    cpu.ran(self.now + 10 * MS, *counter);
                }
                self.now += 10 * MS;
                for at in 0..4 {
                    let cpu = &self.cpus[at].0;
                    if cpu.is_due() {
                        let all = self.cpus.iter().map(|(cpu, _)| cpu);
                        cpu.look(all, &self.gate, self.now);
                    }
                }
                open += 10 * MS * u64::from(self.gate.is_open(self.now));
            }
            open
        }
    }

    #[test]
    fn it_stays_closed_while_the_host_takes_little() {
        let mut machine = Machine::new();
        assert!(!machine.gate.is_open(0));
        assert_eq!(machine.run(5000 * MS, [(10 * MS, MS); 4]), 0);
        assert_eq!(machine.run(5000 * MS, [(MS, MS / 10); 4]), 0);
    }

    #[test]
    fn it_opens_soon_and_stays_open_while_the_host_takes_much() {
        let mut machine = Machine::new();
        let each = [(10 * MS, 3 * MS); 4];
        assert!(machine.run(1000 * MS, each) >= 940 * MS);
        assert_eq!(machine.run(5000 * MS, each), 5000 * MS);
    }

    #[test]
    fn cpus_that_halt_do_not_hide_what_the_others_lose() {
        let mut machine = Machine::new();
        let each = [(10 * MS, 3 * MS), (0, 0), (0, 0), (0, 0)];
        assert!(machine.run(1000 * MS, each) >= 940 * MS);
    }

    #[test]
    fn it_closes_a_second_after_the_host_took_much() {
        let mut machine = Machine::new();
        machine.run(3000 * MS, [(10 * MS, 5 * MS); 4]);
        let open = machine.run(5000 * MS, [(10 * MS, 0); 4]);
        assert!((500 * MS..=1000 * MS).contains(&open), "{open}");
        assert!(!machine.gate.is_open(machine.now));
    }

    #[test]
    fn a_pause_does_not_open_it() {
        let mut machine = Machine::new();
        for _ in 0..20 {
            assert_eq!(machine.run(200 * MS, [(10 * MS, 0); 4]), 0);
            let one = [(10 * MS, 5 * MS), (10 * MS, 0), (10 * MS, 0), (10 * MS, 0)];
            assert_eq!(machine.run(10 * MS, one), 0);
        }
    }

    #[test]
    fn a_wake_up_that_the_host_delays_counts() {
        let (cpu, gate) = (Account::new(), Gate::new());
        for turn in 0..100 {
            // It wants 1 ms, halts, and is wanted again 3 ms before it is back.
            cpu.ran((10 * turn + 1) * MS, 3 * turn * MS);
            cpu.halted((10 * turn + 10) * MS, 3 * (turn + 1) * MS);
        }
        assert!(cpu.is_due());
        cpu.look([&cpu].into_iter(), &gate, 1000 * MS);
        assert!(gate.is_open(1000 * MS));
    }

    #[test]
    fn an_open_gate_is_seldom_written() {
        let gate = Gate::new();
        gate.open(0);
        gate.open(400 * MS);
        assert!(!gate.is_open(1000 * MS));
        gate.open(600 * MS);
        assert!(gate.is_open(1500 * MS) && !gate.is_open(1600 * MS));
    }
}
