//! Whether a thread finds its own registers in the CPU that it comes back to.
//!
//! The registers that only programs use stay in a CPU until it loads those of
//! another thread. So one that slept while nothing but the kernel ran there
//! need not load them again. Two things have to hold for that: this CPU loaded
//! no other thread's since, and no other CPU ran the thread since, which may
//! have changed them there.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// No thread has this number.
const NOBODY: u64 = 0;
const NOWHERE: usize = usize::MAX;

/// Whose registers a CPU has. Only that CPU touches it.
pub struct Held(AtomicU64);

/// The CPU that a thread left last, and which copied its registers to memory
/// then. It belongs to whom that copy belongs to: the CPU that switches from or
/// to the thread.
pub struct Parked(AtomicUsize);

impl Held {
    pub const fn new() -> Held {
        Held(AtomicU64::new(NOBODY))
    }

    /// CPU `cpu`, which this is of, is about to run `thread`. Returns whether
    /// it has the thread's registers already. The caller loads them if not.
    ///
    /// `thread` is a number that no other thread ever has, not even after this
    /// one is gone, and not 0.
    #[inline]
    #[must_use]
    pub fn take(&self, cpu: usize, thread: u64, parked: &Parked) -> bool {
        let has =
            self.0.load(Ordering::Relaxed) == thread && parked.0.load(Ordering::Relaxed) == cpu;
        self.0.store(thread, Ordering::Relaxed);
        has
    }

    /// Something else than a thread used the registers.
    pub fn forget(&self) {
        self.0.store(NOBODY, Ordering::Relaxed);
    }
}

impl Parked {
    /// Of a thread that has yet to run.
    pub const fn new() -> Parked {
        Parked(AtomicUsize::new(NOWHERE))
    }

    /// CPU `cpu` has copied the registers and runs something else.
    #[inline]
    pub fn leave(&self, cpu: usize) {
        self.0.store(cpu, Ordering::Relaxed);
    }

    /// Whether the thread ran before, and last on another CPU than `cpu`.
    pub fn is_elsewhere(&self, cpu: usize) -> bool {
        ![cpu, NOWHERE].contains(&self.0.load(Ordering::Relaxed))
    }
}

impl Default for Held {
    fn default() -> Held {
        Held::new()
    }
}

impl Default for Parked {
    fn default() -> Parked {
        Parked::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use alloc::vec::Vec;

    const CPUS: usize = 3;

    struct Cpu {
        held: Held,
        /// What is in the registers.
        value: u64,
        runs: Option<usize>,
    }

    struct Thread {
        number: u64,
        parked: Parked,
        copy: u64,
        /// What the program has in its registers.
        own: u64,
    }

    /// A machine that switches the way the kernel does.
    struct Machine {
        cpus: [Cpu; CPUS],
        threads: Vec<Thread>,
        numbers: u64,
        kept: usize,
        loaded: usize,
    }

    impl Machine {
        fn new(threads: usize) -> Machine {
            let mut machine = Machine {
                cpus: [const {
                    Cpu {
                        held: Held::new(),
                        value: 0,
                        runs: None,
                    }
                }; CPUS],
                threads: Vec::new(),
                numbers: 0,
                kept: 0,
                loaded: 0,
            };
            for _ in 0..threads {
                let thread = machine.thread();
                machine.threads.push(thread);
            }
            machine
        }

        fn thread(&mut self) -> Thread {
            self.numbers += 1;
            let value = self.numbers << 32;
            Thread {
                number: self.numbers,
                parked: Parked::new(),
                copy: value,
                own: value,
            }
        }

        /// Has `cpu` run `next`, or only the kernel.
        fn switch(&mut self, cpu: usize, next: Option<usize>) {
            let at = &mut self.cpus[cpu];
            if let Some(prev) = at.runs.take() {
                let prev = &mut self.threads[prev];
                prev.copy = at.value;
                prev.parked.leave(cpu);
            }
            at.runs = next;
            let Some(next) = next else {
                return;
            };
            let next = &self.threads[next];
            if at.held.take(cpu, next.number, &next.parked) {
                self.kept += 1;
            } else {
                at.value = next.copy;
                self.loaded += 1;
            }
            assert_eq!(at.value, next.own, "what thread {} finds", next.number);
        }

        /// The thread on `cpu`, if any, changes its registers.
        fn change(&mut self, cpu: usize) {
            let at = &mut self.cpus[cpu];
            if let Some(thread) = at.runs {
                at.value += 1;
                self.threads[thread].own = at.value;
            }
        }

        /// Another thread takes the place of `thread`, which runs nowhere.
        fn replace(&mut self, thread: usize) {
            self.threads[thread] = self.thread();
        }

        /// The kernel lets the firmware use the registers of `cpu`.
        fn call_firmware(&mut self, cpu: usize) {
            self.switch(cpu, None);
            self.cpus[cpu].value = u64::MAX;
            self.cpus[cpu].held.forget();
        }

        fn is_running(&self, thread: usize) -> bool {
            self.cpus.iter().any(|cpu| cpu.runs == Some(thread))
        }
    }

    #[test]
    fn a_thread_that_slept_finds_its_registers() {
        let mut machine = Machine::new(1);
        machine.switch(1, Some(0));
        machine.change(1);
        for _ in 0..3 {
            machine.switch(1, None);
            machine.switch(1, Some(0));
        }
        assert_eq!((machine.loaded, machine.kept), (1, 3));
    }

    #[test]
    fn another_thread_leaves_its_own() {
        let mut machine = Machine::new(2);
        for thread in [0, 1, 0] {
            machine.switch(0, Some(thread));
            machine.change(0);
            machine.switch(0, None);
        }
        assert_eq!((machine.loaded, machine.kept), (3, 0));
    }

    #[test]
    fn a_thread_that_was_elsewhere_loads_what_it_changed_there() {
        let mut machine = Machine::new(1);
        for cpu in [0, 1, 0] {
            machine.switch(cpu, Some(0));
            machine.change(cpu);
            machine.switch(cpu, None);
        }
        assert_eq!((machine.loaded, machine.kept), (3, 0));
    }

    #[test]
    fn a_new_thread_loads_whatever_was_in_its_place() {
        let mut machine = Machine::new(1);
        for _ in 0..3 {
            machine.switch(0, Some(0));
            machine.change(0);
            machine.switch(0, None);
            machine.replace(0);
        }
        assert_eq!((machine.loaded, machine.kept), (3, 0));
    }

    #[test]
    fn the_firmware_leaves_nothing() {
        let mut machine = Machine::new(1);
        machine.switch(0, Some(0));
        machine.call_firmware(0);
        machine.switch(0, Some(0));
        assert_eq!((machine.loaded, machine.kept), (2, 0));
    }

    /// Every thread always finds its own, whatever happens in between.
    #[test]
    fn in_any_order() {
        let mut machine = Machine::new(4);
        let mut state = 1u64;
        let mut below = |limit: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 32) as usize % limit
        };
        for _ in 0..200_000 {
            let (cpu, thread) = (below(CPUS), below(4));
            match below(16) {
                0 => machine.call_firmware(cpu),
                1 if !machine.is_running(thread) => machine.replace(thread),
                2..6 => machine.change(cpu),
                6..10 => machine.switch(cpu, None),
                _ if !machine.is_running(thread) => machine.switch(cpu, Some(thread)),
                _ => {}
            }
        }
        assert!(machine.kept > 1000 && machine.loaded > 1000);
    }
}
