//! Several CPUs at once: bring-up, a lock under contention from every CPU,
//! TLB shootdown and work stealing. On one CPU the tests that need a
//! second pass without checking anything.

use alloc::{sync::Arc, vec::Vec};
use core::{
    cell::Cell,
    hint::spin_loop,
    ops::RangeInclusive,
    ptr,
    sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};

use ::sched::Policy;
use abi::{Errno, EventFlags, OpenFlags};
use cgroup::cpu::{Limit, Settings};
use order::store_first;
use vfs::{OpenFile, PollEvents, PollHead, SleepyMutex};

use super::{check, sched::Join, Test, TestResult};
use crate::{
    arch::{Arch, Cpu, CurrentArch, Paging, Platform},
    console, irq, kprintln,
    mm::{
        self, frame,
        paging::{self, PageFlags},
        stack::{INTERRUPT_STACK_PAGES, TASK_STACK_PAGES},
        tlb,
        user::{AddressSpace, Backing, Placement, Protection, Sharing, VmaName},
        PhysAddr, VirtAddr, PAGE_SIZE,
    },
    percpu::{self, CpuSet},
    poll::Head,
    profile::Interrupted,
    psi,
    sched::{
        self, pressure as source,
        stolen_time::plant,
        timer::{self, Expiry, Slot, TimerKey},
        Group, Place, WaitQueue,
    },
    smp,
    sync::{relax, IrqSpinLock, Mutex, Own, RwLock, SpinLock, SplitLock},
    time,
    timerfd::{Setting, TimerFd},
    uaccess,
};

/// Threads per CPU that share the counter, and increments by each.
const COUNTERS_PER_CPU: usize = 2;
const INCREMENTS: u64 = 20_000;
/// How long the test thread waits for other CPUs before it fails.
const PATIENCE: Duration = Duration::from_secs(1);
const OLD: u64 = 0x01d_f4a3e;
const NEW: u64 = 0x9e3_f4a3e;

pub(super) const TESTS: &[Test] = &[
    ("every_cpu_up", every_cpu_up),
    ("control_registers", control_registers),
    #[cfg(target_arch = "x86_64")]
    ("guarded_branches", guarded_branches),
    ("late_cpu", late_cpu),
    ("failed_try", failed_try),
    ("locked_counter", locked_counter),
    #[cfg(target_arch = "aarch64")]
    ("waited_lock", waited_lock),
    ("lock_given_up", lock_given_up),
    ("split_lock", split_lock),
    ("store_then_look", store_then_look),
    ("passed_lock", passed_lock),
    ("rearmed_watch", rearmed_watch),
    ("late_task", late_task),
    ("idle_watch", idle_watch),
    ("sampler_waits", sampler_waits),
    ("held_kicks", held_kicks),
    ("wakes_with_held_kicks", wakes_with_held_kicks),
    ("sleepy_mutex", sleepy_mutex),
    ("sleepy_mutex_in_order", sleepy_mutex_in_order),
    ("mutex_in_order", mutex_in_order),
    ("wait_within_a_wait", wait_within_a_wait),
    ("sleepy_mutex_without_memory", sleepy_mutex_without_memory),
    ("mutex_without_memory", mutex_without_memory),
    ("rwlock_without_memory", rwlock_without_memory),
    ("monitor_without_memory", monitor_without_memory),
    ("sleep_without_memory", sleep_without_memory),
    ("arm_without_memory", arm_without_memory),
    ("ready_without_memory", ready_without_memory),
    ("groups_without_memory", groups_without_memory),
    ("pressure_without_memory", pressure_without_memory),
    ("watch_without_memory", watch_without_memory),
    ("end_without_memory", end_without_memory),
    ("tlb_shootdown", tlb_shootdown),
    ("shootdown_in_interrupt", shootdown_in_interrupt),
    ("barrier_waits", barrier_waits),
    ("root_in_use", root_in_use),
    ("root_left_to_halt", root_left_to_halt),
    ("own_value", own_value),
    ("work_stealing", work_stealing),
    ("interrupt_stack", interrupt_stack),
    #[cfg(target_arch = "x86_64")]
    ("nmi_with_any_base", nmi_with_any_base),
];

/// Has every CPU wait with its interrupts masked for a lock that is taken.
pub(super) fn hang() -> ! {
    static LOCK: IrqSpinLock<()> = IrqSpinLock::new(());
    static HELD: AtomicBool = AtomicBool::new(false);
    static WAITING: AtomicUsize = AtomicUsize::new(0);
    let me = percpu::this().id;
    for cpu in percpu::online().iter().filter(|&cpu| cpu != me) {
        let spawned = sched::spawn_on("hang", only(cpu), || {
            CurrentArch::cpu().disable_interrupts();
            // The first to come must not find the lock free.
            while !HELD.load(Ordering::Acquire) {
                spin_loop();
            }
            WAITING.fetch_add(1, Ordering::AcqRel);
            drop(LOCK.lock());
        });
        spawned.expect("no memory for a thread");
    }
    let _held = LOCK.lock();
    HELD.store(true, Ordering::Release);
    let others = percpu::online().0.count_ones() as usize - 1;
    while WAITING.load(Ordering::Acquire) < others {
        spin_loop();
    }
    {
        let _console = console::hold();
        console::print_unlocked(format_args!("every CPU waits for a lock\n"));
    }
    drop(LOCK.lock());
    unreachable!("the lock was free")
}

fn only(cpu: usize) -> CpuSet {
    CpuSet(1 << cpu)
}

/// Spins without blocking until `done` holds or `PATIENCE` runs out, and
/// reports whether it held.
fn spin_until(mut done: impl FnMut() -> bool) -> bool {
    let deadline = time::now() + PATIENCE;
    while !done() {
        if time::now() >= deadline {
            return false;
        }
        spin_loop();
    }
    true
}

/// A CPU that comes only when it was given up and the next one is being
/// started stops, and the others run as if it were not there. It takes an
/// option on the command line, without which every CPU is on time.
fn late_cpu() -> TestResult {
    if !smp::late::is_there() {
        return Ok(());
    }
    let online = percpu::online();
    check(
        online.len() == smp::listed_cpus() - 1,
        "other than one CPU is not online",
    )?;
    let join = Join::new();
    for cpu in online.iter() {
        join.spawn_on(only(cpu), move || {
            check(
                percpu::this().id == cpu
                    && percpu::this().hardware_id == CurrentArch::hardware_id(),
                "a CPU has the number of another",
            )
        })?;
    }
    join.wait(online.len())?;
    locked_counter()?;
    tlb_shootdown()
}

fn every_cpu_up() -> TestResult {
    let online = percpu::online();
    check(
        online.len() == smp::listed_cpus(),
        "a CPU the firmware lists is not online",
    )?;
    let join = Join::new();
    let ran = Arc::new(AtomicU64::new(0));
    for cpu in online.iter() {
        let ran = ran.clone();
        join.spawn_on(only(cpu), move || {
            ran.fetch_or(1 << percpu::this().id, Ordering::AcqRel);
            Ok(())
        })?;
    }
    join.wait(online.len())?;
    check(
        ran.load(Ordering::Acquire) == online.0,
        "a thread pinned to a CPU ran on another",
    )
}

/// No CPU has a bit from its reset, or from the firmware, in the registers
/// that say what programs may do, and each has those that keep it from leaks.
fn control_registers() -> TestResult {
    #[cfg(target_arch = "aarch64")]
    use crate::arch::aarch64::control::unlike_written;
    #[cfg(target_arch = "x86_64")]
    use crate::arch::x86_64::leaks::unlike_written;

    let online = percpu::online();
    let join = Join::new();
    for cpu in online.iter() {
        join.spawn_on(only(cpu), || match unlike_written() {
            None => Ok(()),
            Some(name) => Err(name),
        })?;
    }
    join.wait(online.len())
}

/// A CPU that can forget the targets of branches does so between two address
/// spaces if one asked, and never if neither did.
#[cfg(target_arch = "x86_64")]
fn guarded_branches() -> TestResult {
    use errata::branches::Owner;

    use crate::{
        arch::x86_64::leaks::{has_barrier, BARRIERS},
        process::branches::take,
    };

    // No address space has such numbers.
    let owner = |space, is_guarded| Owner::new(u64::MAX / 2 - space, is_guarded);
    let steps = [
        (owner(0, false), None),
        (owner(1, false), Some(false)),
        (owner(2, true), Some(true)),
        (owner(2, true), Some(false)),
        (owner(3, true), Some(true)),
        (owner(4, false), Some(true)),
        (owner(4, true), Some(true)),
        (owner(4, false), Some(true)),
        (owner(5, false), Some(false)),
    ];
    let interrupts = CurrentArch::cpu().disable_interrupts();
    let is_right = steps.into_iter().all(|(next, forgets)| {
        let before = BARRIERS.load(Ordering::Relaxed);
        take(next);
        let count = BARRIERS.load(Ordering::Relaxed) - before;
        forgets.is_none_or(|forgets| count == u64::from(forgets && has_barrier()))
    });
    CurrentArch::cpu().restore_interrupts(interrupts);
    check(
        is_right,
        "a CPU kept what it guessed, or forgot it for nobody",
    )
}

fn locked_counter() -> TestResult {
    let online = percpu::online();
    let counter = Arc::new(IrqSpinLock::new(0u64));
    let join = Join::new();
    for cpu in online.iter() {
        for _ in 0..COUNTERS_PER_CPU {
            let counter = counter.clone();
            join.spawn_on(only(cpu), move || {
                for _ in 0..INCREMENTS {
                    let mut count = counter.lock();
                    // A read and a separate write, which another CPU's
                    // increment between them would undo.
                    let seen = unsafe { ptr::read_volatile(&*count) };
                    unsafe { ptr::write_volatile(&mut *count, seen + 1) };
                }
                Ok(())
            })?;
        }
    }
    let threads = online.len() * COUNTERS_PER_CPU;
    join.wait(threads)?;
    let total = *counter.lock();
    check(
        total == threads as u64 * INCREMENTS,
        "increments under the lock were lost",
    )
}

/// The first of two that wait for a lock gives up just as the lock is let go
/// of. The other one gets it.
fn lock_given_up() -> TestResult {
    let cpus: Vec<usize> = percpu::online().iter().take(2).collect();
    let &[one, other] = &cpus[..] else {
        return Ok(());
    };
    let lock = Arc::new(Mutex::new(()));
    // The first one waits, the second one comes, and it had the lock.
    let steps = Arc::new([const { AtomicBool::new(false) }; 3]);
    let join = Join::new();
    let shared = (lock.clone(), steps.clone());
    join.spawn_on(only(other), move || {
        let (lock, [waits, comes, had]) = (&shared.0, &*shared.1);
        while !waits.load(Ordering::Acquire) {
            sched::yield_now();
        }
        comes.store(true, Ordering::Release);
        drop(lock.lock());
        had.store(true, Ordering::Release);
        Ok(())
    })?;
    join.spawn_on(only(one), move || {
        let [waits, comes, had] = &*steps;
        let held = Cell::new(Some(lock.lock()));
        let looks = Cell::new(0);
        let gives_up = || {
            // It is among those that wait from the second look on.
            if looks.replace(looks.get() + 1) == 0 {
                return false;
            }
            waits.store(true, Ordering::Release);
            let deadline = time::now() + PATIENCE;
            while !comes.load(Ordering::Acquire) && time::now() < deadline {
                relax();
            }
            // For the other one to wait as well.
            let until = time::now() + Duration::from_millis(1);
            while time::now() < until {
                relax();
            }
            drop(held.take());
            true
        };
        let has_given_up = lock.lock_unless(gives_up).is_none();
        let deadline = time::now() + PATIENCE;
        while !had.load(Ordering::Acquire) && time::now() < deadline {
            sched::yield_now();
        }
        let is_passed_on = had.load(Ordering::Acquire);
        // The other one ends in any case.
        drop(lock.lock());
        check(has_given_up, "a lock was taken that somebody else had")?;
        check(is_passed_on, "a lock that one gave up went to nobody")
    })?;
    join.wait(2)
}

/// A CPU that lets go of a lock and wants it again at once leaves it to one
/// that waited meanwhile. The host may stop the one that waits, so half of the
/// rounds are enough. Without a rule for it, it gets there first in few.
#[cfg(target_arch = "aarch64")]
fn waited_lock() -> TestResult {
    const ROUNDS: usize = 1000;
    /// How long a round has the lock while the other CPU waits for it.
    const HELD: Duration = Duration::from_micros(20);
    let cpus: Vec<usize> = percpu::online().iter().take(2).collect();
    let &[one, other] = &cpus[..] else {
        return Ok(());
    };
    // The last round that the other CPU had the lock in.
    let lock = Arc::new(IrqSpinLock::new(0));
    // The round that has begun, and the last that the other CPU came to.
    let rounds = Arc::new([const { AtomicUsize::new(0) }; 2]);
    let deadline = time::now() + PATIENCE;
    let join = Join::new();
    let shared = (lock.clone(), rounds.clone());
    join.spawn_on(only(other), move || {
        let (lock, [begun, come]) = (&shared.0, &*shared.1);
        for round in 1..=ROUNDS {
            while begun.load(Ordering::Acquire) < round {
                check(time::now() < deadline, "a round did not begin")?;
                relax();
            }
            come.store(round, Ordering::Release);
            *lock.lock() = round;
        }
        Ok(())
    })?;
    let left = Arc::new(AtomicUsize::new(0));
    let count = left.clone();
    join.spawn_on(only(one), move || {
        let [begun, come] = &*rounds;
        for round in 1..=ROUNDS {
            let held = lock.lock();
            begun.store(round, Ordering::Release);
            while come.load(Ordering::Acquire) < round {
                check(time::now() < deadline, "the other CPU did not come")?;
                relax();
            }
            let until = time::now() + HELD;
            while time::now() < until {
                relax();
            }
            drop(held);
            if *lock.lock() == round {
                count.fetch_add(1, Ordering::Relaxed);
            }
            while *lock.lock() < round {
                check(time::now() < deadline, "the other CPU got no lock")?;
                relax();
            }
        }
        Ok(())
    })?;
    join.wait(2)?;
    check(
        left.load(Ordering::Relaxed) >= ROUNDS / 2,
        "a CPU took a lock again that another waited for",
    )
}

/// Threads that sleep for a lock, whose holder gives the CPU away or sleeps
/// now and then, all get it, and none is asleep once it is free for good.
fn sleepy_mutex() -> TestResult {
    const ROUNDS: u64 = 2000;
    let online = percpu::online();
    let counter = Arc::new(SleepyMutex::new(0u64));
    let join = Join::new();
    for cpu in online.iter() {
        for _ in 0..COUNTERS_PER_CPU {
            let counter = counter.clone();
            join.spawn_on(only(cpu), move || {
                for round in 0..ROUNDS {
                    let mut count = counter.lock();
                    let seen = *count;
                    match round % 64 {
                        0 => sched::sleep(Duration::from_micros(50)),
                        1..8 => sched::yield_now(),
                        _ => {}
                    }
                    *count = seen + 1;
                }
                Ok(())
            })?;
        }
    }
    let threads = online.len() * COUNTERS_PER_CPU;
    join.wait(threads)?;
    let total = *counter.lock();
    check(
        total == threads as u64 * ROUNDS,
        "increments under the lock were lost",
    )
}

/// How many threads wait for one lock where there are to be many.
const MANY_WAITERS: usize = 650;

fn sleepy_mutex_in_order() -> TestResult {
    waiters_in_order(SleepyMutex::new, |lock, work| work(&mut lock.lock()))
}

fn mutex_in_order() -> TestResult {
    waiters_in_order(Mutex::new, |lock, work| work(&mut lock.lock()))
}

/// Runs `work` in a thread that stays on this CPU, which it is given. Another
/// thread there runs only while this one waits or yields.
fn on_this_cpu(work: impl FnOnce(CpuSet) -> TestResult + Send + 'static) -> TestResult {
    let here = only(percpu::this().id);
    let join = Join::new();
    join.spawn_on(here, move || work(here))?;
    join.wait(1)
}

/// Many threads that sleep for a lock get it in the order they came, beside
/// others that sleep for another one. `with` has a lock while it runs what it
/// is given.
fn waiters_in_order<L: Send + Sync + 'static>(
    new: fn(Vec<usize>) -> L,
    with: fn(&L, Work),
) -> TestResult {
    on_this_cpu(move |here| {
        let locks = [(); 2].map(|()| Arc::new(new(Vec::new())));
        let join = Join::new();
        let spawn = |number: usize| {
            let lock = locks[number % 2].clone();
            let waiter = join.spawn_on(here, move || {
                with(&lock, &mut |came| came.push(number));
                Ok(())
            })?;
            // It sleeps for nothing else.
            while waiter.state() != sched::State::Blocked {
                sched::yield_now();
            }
            Ok(())
        };
        let mut spawned = Ok(());
        with(&locks[0], &mut |_| {
            with(&locks[1], &mut |_| {
                spawned = (0..MANY_WAITERS).try_for_each(spawn);
            });
        });
        spawned?;
        join.wait(MANY_WAITERS)?;
        for (first, lock) in locks.iter().enumerate() {
            let expected = (first..MANY_WAITERS).step_by(2);
            let mut is_in_order = false;
            with(lock, &mut |came| {
                is_in_order = came.iter().copied().eq(expected.clone());
            });
            check(is_in_order, "out of turn")?;
        }
        Ok(())
    })
}

/// What is done with those that had a lock.
type Work<'a> = &'a mut dyn FnMut(&mut Vec<usize>);

/// A thread whose condition has it wait for a lock is not in the queue
/// meanwhile: one wakeup goes to the thread behind it, which can use it at
/// once. It misses none either, as it comes back to the queue.
fn wait_within_a_wait() -> TestResult {
    #[derive(Default)]
    struct Shared {
        mutex: Mutex<()>,
        sleepy: SleepyMutex<()>,
        queue: WaitQueue,
        /// What the threads wait for, each for one.
        ready: AtomicUsize,
        served: AtomicUsize,
    }

    impl Shared {
        fn take(&self) -> Option<()> {
            let less = |ready: usize| ready.checked_sub(1);
            let taken = self
                .ready
                .try_update(Ordering::AcqRel, Ordering::Acquire, less);
            taken.ok().map(drop)
        }

        /// Wakes one for one that is ready, and says whether that took it.
        fn serve(&self) -> bool {
            let before = self.served.load(Ordering::Acquire);
            self.ready.fetch_add(1, Ordering::AcqRel);
            self.queue.wake_one();
            let end = time::now() + PATIENCE;
            while self.served.load(Ordering::Acquire) == before && time::now() < end {
                sched::yield_now();
            }
            self.served.load(Ordering::Acquire) > before
        }
    }

    fn wait(here: CpuSet, is_sleepy: bool, limit: Option<Duration>) -> TestResult {
        let shared = Arc::new(Shared::default());
        let held = (shared.mutex.lock(), shared.sleepy.lock());
        let join = Join::new();
        // The second thread waits for nothing but the queue.
        let threads = [true, false].map(|waits_twice| {
            let shared = shared.clone();
            let thread = join.spawn_on(here, move || {
                let mut looks = 0;
                let condition = || {
                    looks += 1;
                    // The second time it is in the queue.
                    match (looks, is_sleepy) {
                        (2, false) if waits_twice => drop(shared.mutex.lock()),
                        (2, true) if waits_twice => drop(shared.sleepy.lock()),
                        _ => {}
                    }
                    shared.take()
                };
                let deadline = limit.map(|limit| time::now() + limit);
                let taken = shared.queue.wait_until_deadline(deadline, condition);
                shared.served.fetch_add(1, Ordering::AcqRel);
                check(taken.is_some(), "the wait ended before its deadline")
            })?;
            while thread.state() != sched::State::Blocked {
                sched::yield_now();
            }
            Ok(thread)
        });
        let [first, second] = threads;
        let first = first?;
        second?;
        let goes_to_the_second = shared.serve();
        drop(held);
        let is_back = || first.state() == sched::State::Blocked && shared.queue.any_queued();
        while goes_to_the_second && !is_back() {
            sched::yield_now();
        }
        let goes_to_the_first = shared.serve();
        // Both end, whatever went wrong.
        shared.ready.fetch_add(2, Ordering::AcqRel);
        shared.queue.wake_all();
        join.wait(2)?;
        check(goes_to_the_second, "a wakeup went to who could not use it")?;
        check(goes_to_the_first, "a thread did not come back to the queue")?;
        check(!shared.queue.any_queued(), "a thread is left in the queue")
    }

    let hour = Duration::from_secs(3600);
    on_this_cpu(move |here| {
        for limit in [None, Some(hour)] {
            wait(here, false, limit)?;
            wait(here, true, limit)?;
        }
        Ok(())
    })
}

/// Memory that nobody else gets, as this has it.
pub(super) struct Taken {
    frames: Vec<PhysAddr>,
    objects: Vec<Vec<u8>>,
}

impl Taken {
    fn nothing() -> Self {
        Self {
            frames: Vec::with_capacity(mm::stats().total_bytes as usize / PAGE_SIZE),
            objects: Vec::with_capacity(1 << 16),
        }
    }

    /// Takes all that there is on this CPU, and says whether it had room for
    /// it.
    fn take(&mut self) -> bool {
        while let Some(frame) = frame::alloc_frame(frame::Purpose::Kernel) {
            self.frames.push(frame);
        }
        for size in (16..=1024).rev().step_by(16) {
            while self.objects.len() < self.objects.capacity() {
                let mut object = Vec::new();
                if object.try_reserve_exact(size).is_err() {
                    break;
                }
                self.objects.push(object);
            }
        }
        self.objects.len() < self.objects.capacity()
    }

    /// Gives back an object of each of `sizes` that is a multiple of 16.
    pub(super) fn give_some(&mut self, sizes: RangeInclusive<usize>) {
        for size in sizes.step_by(16) {
            let found = self.objects.iter().position(|one| one.capacity() == size);
            if let Some(found) = found {
                self.objects.swap_remove(found);
            }
        }
    }
}

impl Drop for Taken {
    fn drop(&mut self) {
        self.objects.clear();
        for frame in self.frames.drain(..) {
            frame::free_frames(frame, 0);
        }
    }
}

/// Takes all memory there is on this CPU while `work` runs, which may take
/// what others give back meanwhile.
pub(super) fn without_memory(work: impl FnOnce(&mut Taken)) -> TestResult {
    let mut taken = Taken::nothing();
    let is_all = taken.take();
    work(&mut taken);
    drop(taken);
    check(is_all, "small objects were left")
}

/// Waiting for a lock takes no memory: many threads that begin to when there
/// is none all get it. `hold` has the lock while it runs what it is given, and
/// `take` takes it.
fn wait_without_memory(
    hold: impl FnOnce(&dyn Fn()) + Send + 'static,
    take: impl Fn() + Clone + Send + 'static,
) -> TestResult {
    let here = only(percpu::this().id);
    // The waiters that may start, those at the lock, and those that had it.
    let [begun, waiting, done] = [(); 3].map(|()| Arc::new(AtomicUsize::new(0)));
    let until = |count: &AtomicUsize, least| {
        while count.load(Ordering::Acquire) < least {
            sched::yield_now();
        }
    };
    let join = Join::new();
    for _ in 0..MANY_WAITERS {
        let (take, begun) = (take.clone(), begun.clone());
        let (waiting, done) = (waiting.clone(), done.clone());
        join.spawn_on(here, move || {
            until(&begun, 1);
            waiting.fetch_add(1, Ordering::AcqRel);
            take();
            done.fetch_add(1, Ordering::AcqRel);
            // With memory again it can end.
            until(&begun, 2);
            Ok(())
        })?;
    }
    join.spawn_on(here, move || {
        let result = without_memory(|_| {
            hold(&|| {
                begun.store(1, Ordering::Release);
                until(&waiting, MANY_WAITERS);
                (0..100).for_each(|_| sched::yield_now());
            });
            until(&done, MANY_WAITERS);
        });
        begun.store(2, Ordering::Release);
        result
    })?;
    join.wait(MANY_WAITERS + 1)
}

fn sleepy_mutex_without_memory() -> TestResult {
    let lock = Arc::new(SleepyMutex::new(0));
    let (held, taken) = (lock.clone(), lock.clone());
    let hold = move |work: &dyn Fn()| {
        let _held = held.lock();
        work();
    };
    wait_without_memory(hold, move || *taken.lock() += 1)?;
    let total = *lock.lock();
    check(total == MANY_WAITERS, "a waiter did not get the lock")
}

/// Nor does waiting for a lock that is held across disk I/O.
fn mutex_without_memory() -> TestResult {
    let lock = Arc::new(Mutex::new(0));
    let (held, taken) = (lock.clone(), lock.clone());
    let hold = move |work: &dyn Fn()| {
        let _held = held.lock();
        work();
    };
    wait_without_memory(hold, move || *taken.lock() += 1)?;
    let total = *lock.lock();
    check(total == MANY_WAITERS, "a waiter did not get the lock")
}

/// Nor does it for one that has readers.
fn rwlock_without_memory() -> TestResult {
    let lock = Arc::new(RwLock::new(0));
    let (held, taken) = (lock.clone(), lock.clone());
    let hold = move |work: &dyn Fn()| {
        let _held = held.write();
        work();
    };
    wait_without_memory(hold, move || {
        let _ = *taken.read();
        *taken.write() += 1;
    })?;
    let total = *lock.read();
    check(total == MANY_WAITERS, "a waiter did not get the lock")
}

/// Nor does waiting for what a monitor of pressure knows.
fn monitor_without_memory() -> TestResult {
    let take = || {
        let _ = psi::machine().keep(true);
    };
    wait_without_memory(|work| psi::machine().hold(work), take)
}

/// Sleeping until a time takes no memory: many threads that begin to when there
/// is none all wake.
fn sleep_without_memory() -> TestResult {
    let here = only(percpu::this().id);
    let [begun, woken] = [(); 2].map(|()| Arc::new(AtomicUsize::new(0)));
    let until = |count: &AtomicUsize, least| {
        while count.load(Ordering::Acquire) < least {
            sched::yield_now();
        }
    };
    let join = Join::new();
    for number in 0..MANY_WAITERS {
        let (begun, woken) = (begun.clone(), woken.clone());
        join.spawn_on(here, move || {
            until(&begun, 1);
            let nap = Duration::from_millis(20 + number as u64 % 7);
            let end = time::now() + nap;
            sched::sleep(nap);
            let slept = time::now() >= end;
            woken.fetch_add(1, Ordering::AcqRel);
            // With memory again it can end.
            until(&begun, 2);
            check(slept, "a thread woke too early")
        })?;
    }
    join.spawn_on(here, move || {
        let result = without_memory(|_| {
            begun.store(1, Ordering::Release);
            until(&woken, MANY_WAITERS);
        });
        begun.store(2, Ordering::Release);
        result
    })?;
    join.wait(MANY_WAITERS + 1)
}

/// Arming a timer takes no memory, however many there are, and nor does taking
/// it back.
fn arm_without_memory() -> TestResult {
    const TIMERS: u64 = 5000;
    let clock = 1;
    let timers = (0..TIMERS).map(|_| TimerFd::new(clock).ok_or("no such clock"));
    let timers = timers.collect::<Result<Vec<_>, _>>()?;
    // Another CPU may have memory still.
    let join = Join::new();
    join.spawn_on(only(percpu::this().id), move || {
        let relative = EventFlags(0);
        let mut are_armed = true;
        without_memory(|_| {
            for (at, timer) in timers.iter().enumerate() {
                let minutes = 60 + at as u64 * 7919 % TIMERS;
                let setting = Setting {
                    value: Duration::from_secs(minutes * 60),
                    interval: Duration::ZERO,
                };
                timer.set(setting, relative);
            }
            for timer in &timers {
                let old = timer.set(Setting::default(), relative);
                are_armed &= old.value > Duration::from_secs(59 * 60);
            }
        })?;
        check(are_armed, "a timer was not armed")
    })?;
    join.wait(1)
}

/// A thread takes no memory to come to be in groups that the CPU had nothing of,
/// and those take none to run out of time all at once and to get more.
fn groups_without_memory() -> TestResult {
    const LINES: usize = 40;
    const DEPTH: usize = 3;
    const TRIES: usize = 20;
    const QUOTA: Duration = Duration::from_micros(100);
    const PERIOD: Duration = Duration::from_millis(500);
    let limit = Limit {
        quota: Some(QUOTA.as_micros() as u64),
        period: PERIOD.as_micros() as u64,
    };
    let shares = Settings::DEFAULT.shares;
    let mut groups: Vec<Arc<Group>> = Vec::new();
    for number in 0..LINES * DEPTH {
        let above = match number % DEPTH {
            0 => None,
            _ => groups.last().cloned(),
        };
        let group = Group::new(u64::MAX - 100 - number as u64, above);
        group.configure(Settings { shares, limit });
        groups.push(group);
    }
    let ours = groups.clone();
    let join = Join::new();
    join.spawn_on(only(percpu::this().id), move || {
        let me = sched::current();
        let mut ran_out = 0;
        let result = without_memory(|_| {
            for line in ours.chunks(DEPTH) {
                let group = &line[DEPTH - 1];
                // Others may run here meanwhile, for which the groups do not pay.
                let is_out = (0..TRIES).any(|_| {
                    let (group, weighed) = (group.clone(), Some(group.clone()));
                    sched::set_place(&me, Some(Place { group, weighed }));
                    let end = time::now() + QUOTA * 3 / 2;
                    while time::now() < end {
                        spin_loop();
                    }
                    // What it ran counts for the groups that it leaves.
                    sched::set_place(&me, None);
                    line.iter().all(|group| !group.has_time_here())
                });
                ran_out += usize::from(is_out);
            }
            sched::sleep(PERIOD * 2);
        });
        // One that ran for too long owes that first.
        let gets_time = |group: &Arc<Group>| {
            (0..TRIES).any(|_| {
                let has_time = group.has_time_here();
                if !has_time {
                    sched::sleep(PERIOD);
                }
                has_time
            })
        };
        let has_time = ours.iter().all(gets_time);
        result?;
        check(ran_out == LINES, "a group did not run out of time")?;
        check(has_time, "a group got no more time")
    })?;
    let result = join.wait(1);
    groups.iter().rev().for_each(|group| group.retire());
    result
}

/// Making many threads of one group ready at once takes no memory, whatever
/// their policy.
fn ready_without_memory() -> TestResult {
    let policies = [
        (Policy::Other, 0),
        (Policy::Idle, 0),
        (Policy::RoundRobin, 10),
    ];
    policies.into_iter().try_for_each(|(policy, priority)| {
        let group = Group::new(u64::MAX - 3, None);
        let result = wake_without_memory(&group, policy, priority);
        group.retire();
        result
    })
}

fn wake_without_memory(group: &Arc<Group>, policy: Policy, priority: u8) -> TestResult {
    let here = only(percpu::this().id);
    let bed = Arc::new(WaitQueue::new());
    let may_wake = Arc::new(AtomicBool::new(false));
    // The threads that went to bed, those that got up, and whether they may end.
    let [asleep, awake, over] = [(); 3].map(|()| Arc::new(AtomicUsize::new(0)));
    let until = |count: &AtomicUsize, least| {
        while count.load(Ordering::Acquire) < least {
            sched::sleep(Duration::from_millis(5));
        }
    };
    let join = Join::new();
    for _ in 0..MANY_WAITERS {
        let (group, bed, may_wake) = (group.clone(), bed.clone(), may_wake.clone());
        let (asleep, awake, over) = (asleep.clone(), awake.clone(), over.clone());
        join.spawn_on(here, move || {
            let me = sched::current();
            let weighed = Some(group.clone());
            sched::set_place(&me, Some(Place { group, weighed }));
            super::sched::set_policy(&me, policy, priority);
            asleep.fetch_add(1, Ordering::AcqRel);
            bed.wait_until(|| may_wake.load(Ordering::Acquire).then_some(()));
            awake.fetch_add(1, Ordering::AcqRel);
            // With memory again it can end.
            until(&over, 1);
            sched::set_place(&me, None);
            Ok(())
        })?;
    }
    join.spawn_on(here, move || {
        until(&asleep, MANY_WAITERS);
        let result = without_memory(|_| {
            may_wake.store(true, Ordering::Release);
            // None runs before this thread sleeps.
            bed.wake_all();
            until(&awake, MANY_WAITERS);
        });
        over.store(1, Ordering::Release);
        result
    })?;
    join.wait(MANY_WAITERS + 1)
}

/// The sampler of pressure looks at every group and tells of a stall while
/// there is no memory, which is when programs that set a trigger want to hear
/// of it. Setting one more fails then, and works later.
fn pressure_without_memory() -> TestResult {
    if !source::kept() {
        return Ok(());
    }
    // Another CPU may have memory still.
    let join = Join::new();
    join.spawn_on(only(percpu::this().id), triggers_without_memory)?;
    join.wait(1)
}

fn triggers_without_memory() -> TestResult {
    let open = || {
        let opened = psi::machine()
            .open(
                pressure::Resource::Memory,
                &cred::Cred::root(),
                psi::Interface::Proc,
            )
            .map_err(|_| "cannot open the pressure of memory")?;
        OpenFile::anonymous(opened, OpenFlags::O_RDWR).map_err(|_| "no open file")
    };
    // A look every 10 ms, as less than a tick, 4 ms on aarch64, counts for
    // nothing.
    let set = |file: &OpenFile| file.write(b"some 10000 100000\0");
    let file = open()?;
    check(set(&file).is_ok(), "cannot set a trigger")?;
    // More than the list of triggers has room for.
    let mut others = Vec::new();
    for _ in 0..64 {
        others.push(open()?);
    }
    let mut refused = None;
    let mut is_told = false;
    without_memory(|taken| {
        refused = others.iter().find_map(|file| {
            // The threads of an earlier test may give their stacks back only
            // now, and those would do for all triggers.
            taken.take();
            Some((file, set(file).err()?))
        });
        sched::memory_stall(|| {
            let end = time::now() + PATIENCE;
            while !is_told && time::now() < end {
                sched::yield_now();
                is_told = file.poll().contains(PollEvents::PRI);
            }
        });
    })?;
    check(is_told, "nobody told of the stall")?;
    let (file, error) = refused.ok_or("room for every trigger")?;
    check(error == Errno::ENOMEM, "another error than ENOMEM")?;
    check(set(file).is_ok(), "no trigger after a refusal")
}

/// Waiting for a file takes no memory that a thread cannot do without: many that
/// begin to when there is none all hear of a change. Who asks to be told in
/// another way is refused then, and not later.
fn watch_without_memory() -> TestResult {
    let here = only(percpu::this().id);
    let head = Arc::new(Head::new());
    let is_ready = Arc::new(AtomicBool::new(false));
    let [begun, waiting, done] = [(); 3].map(|()| Arc::new(AtomicUsize::new(0)));
    let until = |count: &AtomicUsize, least| {
        while count.load(Ordering::Acquire) < least {
            sched::yield_now();
        }
    };
    let join = Join::new();
    for _ in 0..MANY_WAITERS {
        let (head, is_ready) = (head.clone(), is_ready.clone());
        let (begun, waiting, done) = (begun.clone(), waiting.clone(), done.clone());
        join.spawn_on(here, move || {
            until(&begun, 1);
            waiting.fetch_add(1, Ordering::AcqRel);
            head.wait_kernel(PollEvents::IN, None, || {
                is_ready.load(Ordering::Acquire).then_some(())
            });
            done.fetch_add(1, Ordering::AcqRel);
            // With memory again it can end.
            until(&begun, 2);
            Ok(())
        })?;
    }
    let watched = head.clone();
    join.spawn_on(here, move || {
        let watcher: Arc<dyn vfs::Watcher> = sched::current();
        let heads: Vec<_> = (0..MANY_WAITERS).map(|_| Head::new()).collect();
        let mut refused = None;
        let result = without_memory(|_| {
            refused = heads.iter().find_map(|head| {
                let error = head.watch(watcher.clone(), PollEvents::IN).err()?;
                Some((head, error))
            });
            begun.store(1, Ordering::Release);
            until(&waiting, MANY_WAITERS);
            (0..100).for_each(|_| sched::yield_now());
            is_ready.store(true, Ordering::Release);
            watched.notify(PollEvents::IN);
            until(&done, MANY_WAITERS);
        });
        begun.store(2, Ordering::Release);
        result?;
        let (head, error) = refused.ok_or("there was memory for every watcher")?;
        check(error == Errno::ENOMEM, "another error than ENOMEM")?;
        check(!head.is_watched(), "a watcher that was refused stayed")?;
        let again = head.watch(watcher.clone(), PollEvents::IN);
        check(
            again.is_ok() && head.is_watched(),
            "no watcher after a refusal",
        )?;
        heads.iter().for_each(|head| head.unwatch(&watcher));
        Ok(())
    })?;
    join.wait(MANY_WAITERS + 1)?;
    check(!head.is_watched(), "a thread still watches")
}

/// Threads that end give their stacks back, which takes no memory.
fn end_without_memory() -> TestResult {
    // A few stacks are kept for the next threads.
    const THREADS: usize = 40;
    const WANTED: usize = THREADS / 2 * TASK_STACK_PAGES;
    // All on this CPU, which then has the pages.
    let here = only(percpu::this().id);
    let may_end = Arc::new(AtomicBool::new(false));
    for _ in 0..THREADS {
        let may_end = may_end.clone();
        let ends = sched::spawn_on("ktest", here, move || {
            while !may_end.load(Ordering::Acquire) {
                sched::yield_now();
            }
        });
        ends.map_err(|_| "cannot spawn a thread")?;
    }
    let join = Join::new();
    join.spawn_on(here, move || {
        let mut came_back = 0;
        without_memory(|taken| {
            let before = taken.frames.len();
            may_end.store(true, Ordering::Release);
            let end = time::now() + PATIENCE;
            while came_back < WANTED && time::now() < end {
                sched::yield_now();
                taken.take();
                came_back = taken.frames.len() - before;
            }
        })?;
        check(came_back >= WANTED, "the stacks do not come back")
    })?;
    join.wait(1)
}

/// CPUs that share a lock never see what one that has it alone is in the
/// middle of, and it finds what each of them noted.
fn split_lock() -> TestResult {
    const ALONE_EVERY: u64 = 16;
    let lock = Arc::new(SplitLock::<(u64, u64), AtomicU64>::new((0, 0)));
    check(lock.share().is_none(), "a lock nobody waited for is split")?;
    let online = percpu::online();
    let join = Join::new();
    // CPUs get in each other's way until the lock is split.
    for cpu in online.iter().filter(|_| online.len() > 1) {
        let lock = lock.clone();
        join.spawn_on(only(cpu), move || {
            let is_split = spin_until(|| {
                let held = lock.lock();
                (0..100).for_each(|_| spin_loop());
                drop(held);
                lock.share().is_some()
            });
            check(is_split, "CPUs waited and the lock was not split")
        })?;
    }
    if online.len() > 1 {
        join.wait(online.len())?;
    }

    let join = Join::new();
    for cpu in online.iter() {
        let lock = lock.clone();
        join.spawn_on(only(cpu), move || {
            for round in 1..=INCREMENTS {
                if let (Some(shared), true) = (lock.share(), round % ALONE_EVERY != 0) {
                    // SAFETY: both are initialized and aligned.
                    let first = unsafe { ptr::read_volatile(&shared.0) };
                    let second = unsafe { ptr::read_volatile(&shared.1) };
                    check(first == second, "a change was seen half done")?;
                    // Only this CPU adds to its note.
                    let noted = shared.note().load(Ordering::Relaxed);
                    shared.note().store(noted + 1, Ordering::Relaxed);
                    continue;
                }
                let mut alone = lock.lock();
                let noted: u64 = alone
                    .notes()
                    .map(|note| note.swap(0, Ordering::Relaxed))
                    .sum();
                let next = alone.0 + noted + 1;
                // SAFETY: as above.
                unsafe { ptr::write_volatile(&mut alone.0, next) };
                (0..10).for_each(|_| spin_loop());
                // SAFETY: as above.
                unsafe { ptr::write_volatile(&mut alone.1, next) };
            }
            Ok(())
        })?;
    }
    join.wait(online.len())?;
    let alone = lock.lock();
    let left: u64 = alone.notes().map(|note| note.load(Ordering::Relaxed)).sum();
    check(
        alone.0 + left == online.len() as u64 * INCREMENTS,
        "what CPUs noted or counted was lost",
    )
}

/// What the two CPUs of [`never_both_miss`] store, each in a cache line of
/// its own, and a lock to store under.
#[derive(Default)]
struct Stored {
    words: [Apart; 2],
    lock: IrqSpinLock<()>,
}

#[derive(Default)]
#[repr(align(128))]
struct Apart(AtomicU32);

/// Two CPUs do `looks` at the same time, again and again. Each stores the
/// number of the round and reports whether it missed what the other stored.
/// Never may both.
fn never_both_miss(looks: [fn(&Stored, u32) -> bool; 2]) -> TestResult {
    const ROUNDS: u32 = 100_000;
    #[derive(Default)]
    struct Side {
        ready: Apart,
        missed: Apart,
        done: Apart,
    }
    let mut online = percpu::online().iter();
    let (Some(one), Some(two)) = (online.next(), online.next()) else {
        return Ok(());
    };
    let shared = Arc::new(([Side::default(), Side::default()], Stored::default()));
    let join = Join::new();
    for (own, cpu) in [one, two].into_iter().enumerate() {
        let shared = shared.clone();
        join.spawn_on(only(cpu), move || {
            let (sides, stored) = &*shared;
            let (look, own, other) = (looks[own], &sides[own], &sides[1 - own]);
            let comes_to = |word: &Apart, round| {
                let is_there = spin_until(|| word.0.load(Ordering::Acquire) >= round);
                check(is_there, "the other CPU does not go on")
            };
            for round in 1..=ROUNDS {
                own.ready.0.store(round, Ordering::Release);
                comes_to(&other.ready, round)?;
                let missed = look(stored, round);
                own.missed.0.store(missed.into(), Ordering::Relaxed);
                own.done.0.store(round, Ordering::Release);
                comes_to(&other.done, round)?;
                let both = missed && other.missed.0.load(Ordering::Relaxed) == 1;
                check(!both, "two CPUs missed what the other stored")?;
            }
            Ok(())
        })?;
    }
    join.wait(2)
}

fn store_then_look() -> TestResult {
    fn look<const OWN: usize>(stored: &Stored, round: u32) -> bool {
        store_first(&stored.words[OWN].0, round);
        stored.words[1 - OWN].0.load(Ordering::Acquire) < round
    }
    never_both_miss([look::<0>, look::<1>])
}

/// Who stores and then passes a lock sees what a holder stored that looked
/// too early once it let go.
fn passed_lock() -> TestResult {
    let holds = |stored: &Stored, round| {
        let held = stored.lock.lock();
        stored.words[0].0.store(round, Ordering::Relaxed);
        drop(held);
        stored.words[1].0.load(Ordering::Acquire) < round
    };
    let passes = |stored: &Stored, round| {
        stored.words[1].0.store(round, Ordering::Relaxed);
        stored.lock.pass();
        stored.words[0].0.load(Ordering::Relaxed) < round
    };
    never_both_miss([holds, passes])
}

/// Who arms a watch sees the state of a CPU that looked for one too early,
/// as `sched::pressure` has it, or that CPU tells.
fn rearmed_watch() -> TestResult {
    static SEQ: pressure::Seq = pressure::Seq::new();
    let changes = |stored: &Stored, round| {
        let _held = stored.lock.lock();
        SEQ.write(|| {
            stored.words[0].0.store(round, Ordering::Relaxed);
            stored.words[1].0.load(Ordering::Relaxed) < round
        })
    };
    let watches = |stored: &Stored, round| {
        stored.words[1].0.store(round, Ordering::Relaxed);
        stored.lock.pass();
        SEQ.read(|| stored.words[0].0.load(Ordering::Relaxed)) < round
    };
    never_both_miss([changes, watches])
}

/// Runs `body` with interrupts masked.
fn masked<R>(body: impl FnOnce() -> R) -> R {
    let interrupts = CurrentArch::cpu().disable_interrupts();
    let result = body();
    CurrentArch::cpu().restore_interrupts(interrupts);
    result
}

/// Whether `done` comes to hold within `limit`.
fn comes_within(limit: Duration, mut done: impl FnMut() -> bool) -> bool {
    let end = time::now() + limit;
    while !done() {
        if time::now() >= end {
            return false;
        }
        spin_loop();
    }
    true
}

/// An idle CPU does not halt beside a task that another one queued without
/// finding it on the list of idle CPUs.
fn late_task() -> TestResult {
    const ROUNDS: usize = 5;
    /// Far less than until something else wakes an idle CPU each time.
    const SOON: Duration = Duration::from_millis(100);
    let mut online = percpu::online().iter();
    let (Some(one), Some(two)) = (online.next(), online.next()) else {
        return Ok(());
    };
    let join = Join::new();
    join.spawn_on(only(one), move || {
        for _ in 0..ROUNDS {
            let ran = Arc::new(AtomicBool::new(false));
            let runs = ran.clone();
            let queue = sched::unheard(two, move || runs.store(true, Ordering::Release))
                .map_err(|_| "no memory for a thread")?;
            // This CPU stays with the test, so only the other can run it.
            let is_run = masked(|| {
                queue();
                comes_within(SOON, || ran.load(Ordering::Acquire))
            });
            // Lets it run here at last.
            sched::sleep(Duration::from_millis(1));
            check(is_run, "a CPU halted while a task waited for one")?;
        }
        Ok(())
    })?;
    join.wait(1)
}

/// An idle CPU that watches for word from others when it is about to nap, and
/// what the first naps teach it. While the host takes much, or does not say how
/// much, it does not watch if its own timer comes first, nor for a spell after
/// it stood still. While the host takes little it watches in spite of both, but
/// for less long after each nap and soon not at all. A halt that ends for no
/// reason has it watch once more, as it takes that for word from others.
fn idle_watch() -> TestResult {
    /// Rounds that count, and all of them, as a busy host spoils some: it takes
    /// too much, or wakes a CPU so late that this never learns to watch.
    const ROUNDS: usize = 10;
    const TRIES: u32 = 100;

    let mut online = percpu::online().iter();
    let (Some(one), Some(two)) = (online.next(), online.next()) else {
        return Ok(());
    };
    let join = Join::new();
    let shared = Arc::new(Sleeper::default());
    let sleeper = shared.clone();
    join.spawn_on(only(two), move || {
        sleeper.serve();
        Ok(())
    })?;
    join.spawn_on(only(one), move || {
        let watcher = Watcher { cpu: two, shared };
        let result = (|| {
            if sched::gate().is_none() {
                watcher.keeps_to_the_rules()?;
                plant::areas();
            }
            let mut seen = Vec::new();
            let has_learnt = |round: &&Round| round.watched & 1 != 0;
            for _ in 0..TRIES {
                if seen.iter().filter(has_learnt).count() == ROUNDS {
                    break;
                }
                let was_closed = sched::gate() == Some(false);
                let round = watcher.round(true)?;
                match was_closed && sched::gate() == Some(false) {
                    true => seen.push(round),
                    false => sched::sleep(Watcher::LONG),
                }
            }
            let quiet = seen.len();
            if quiet < ROUNDS {
                kprintln!(
                    "idle_watch: not judged while the host takes little, as it did so in only \
                     {quiet} of {TRIES} rounds"
                );
            } else {
                let learnt: Vec<&Round> = seen.iter().filter(has_learnt).collect();
                kprintln!(
                    "idle_watch: judged while the host takes little, by {} of {quiet} rounds",
                    learnt.len()
                );
                let watches = !learnt.is_empty();
                check(watches, "a CPU did not watch as its own timer was to come")?;
                stops_watching(&learnt)?;
                let spells = seen.iter().any(|round| round.watched_in_spell);
                check(spells, "a CPU did not watch though the host took nothing")?;
            }
            for _ in 0..TRIES {
                // Else the spells of the rounds before would keep the CPU from
                // watching, whatever it makes of its timer.
                comes_within(2 * PATIENCE, || !sched::is_host_busy());
                watcher.shared.wake(Sleeper::IS_ROBBED);
                let opens = comes_within(PATIENCE, || sched::gate() == Some(true));
                check(opens, "the host took much, and the gate is closed")?;
                let result = watcher.keeps_to_the_rules();
                if sched::gate() == Some(true) {
                    return result;
                }
            }
            check(false, "the gate does not stay open")
        })();
        watcher.shared.wake(Sleeper::ENDS);
        result
    })?;
    join.wait(2)
}

/// A thread that does as another one says.
#[derive(Default)]
struct Sleeper {
    /// How often it was woken, with what it is to do in the lowest bits. In one
    /// word, or one that wakes late would do what the next turn is for twice.
    turn: AtomicU32,
    queue: WaitQueue,
    /// Odd during a nap.
    naps: AtomicU32,
}

impl Sleeper {
    const WAITS: u32 = 0;
    const SLEEPS: u32 = 1;
    /// The host takes its CPU for much of the time.
    const IS_ROBBED: u32 = 2;
    const ENDS: u32 = 3;
    const TASKS: u32 = 4;
    /// Together far more than a CPU wants between two looks at what the host
    /// took.
    const ROBS: u32 = 30;
    const ROBBED: Duration = Duration::from_millis(5);
    /// Less than a CPU watches at least.
    const NAP: Duration = Duration::from_micros(20);
    const NAPS: u32 = 10;

    fn wake(&self, task: u32) {
        let last = self.turn.load(Ordering::Relaxed);
        let next = (last - last % Sleeper::TASKS).wrapping_add(Sleeper::TASKS);
        self.turn.store(next + task, Ordering::Release);
        self.queue.wake_one();
    }

    fn serve(&self) {
        let mut last = 0;
        loop {
            let turn = || Some(self.turn.load(Ordering::Acquire));
            last = self
                .queue
                .wait_until(|| turn().filter(|&turn| turn != last));
            match last % Sleeper::TASKS {
                Sleeper::WAITS => (),
                Sleeper::SLEEPS => {
                    for _ in 0..Sleeper::NAPS {
                        self.naps.fetch_add(1, Ordering::AcqRel);
                        sched::sleep(Sleeper::NAP);
                        self.naps.fetch_add(1, Ordering::AcqRel);
                    }
                }
                Sleeper::IS_ROBBED => {
                    // The first look has all in it that the CPUs wanted since
                    // the one before.
                    for _ in 0..Sleeper::ROBS {
                        if sched::gate() == Some(true) {
                            break;
                        }
                        plant::stolen(Sleeper::ROBBED.as_nanos() as u64);
                        let end = time::now() + Sleeper::ROBBED;
                        while time::now() < end {
                            spin_loop();
                        }
                        sched::sleep(Sleeper::NAP);
                    }
                }
                _ => return,
            }
        }
    }
}

/// What a CPU did during a few naps, after others had woken it often.
struct Round {
    /// A bit for each nap during which it watched.
    watched: u32,
    /// Whether a halt ended before the timer and left it nothing to do.
    has_empty_halt: bool,
    /// Whether it watched in a spell for a busy host.
    watched_in_spell: bool,
}

/// By the later naps of each round a CPU has learnt that its own timer comes
/// first. On a machine that ends halts for no reason in all rounds but one at
/// most, it still does not watch during two naps in a row.
fn stops_watching(rounds: &[&Round]) -> TestResult {
    const GOES_ON: &str = "a CPU went on watching for its own timer";
    const LAST: u32 = Sleeper::NAPS - Watcher::LEARNT;
    let count = |naps: u32| (naps >> Watcher::LEARNT).count_ones();
    let undisturbed = || rounds.iter().filter(|round| !round.has_empty_halt);
    let all = rounds.len() as u32;
    match undisturbed().count() as u32 {
        some if 2 * some >= all => {
            let watched: u32 = undisturbed().map(|round| count(round.watched)).sum();
            check(watched < (some * LAST).div_ceil(4), GOES_ON)
        }
        some @ 0..=1 => {
            kprintln!(
                "idle_watch: halts ended for no reason in {} of {all} rounds, so a CPU may watch \
                 during every second nap",
                all - some
            );
            let in_a_row = |round: &&Round| count(round.watched & round.watched << 1);
            let watched: u32 = rounds.iter().map(in_a_row).sum();
            check(watched < (all * LAST).div_ceil(4), GOES_ON)
        }
        _ => Err("halts ended for no reason in more than half of the rounds"),
    }
}

struct Watcher {
    cpu: usize,
    shared: Arc<Sleeper>,
}

impl Watcher {
    /// By then a CPU that watches half as long after each nap has stopped.
    const LEARNT: u32 = 5;
    /// Long enough for so many short waits that a CPU watches.
    const SHORT_WAITS: Duration = Duration::from_millis(2);
    const LONG: Duration = Duration::from_millis(20);

    fn watches(&self) -> bool {
        percpu::get(self.cpu).is_some_and(|cpu| cpu.idle.watches())
    }

    /// Wakes the other CPU often enough for it to watch, and reports whether
    /// `holds` did once.
    fn wakes(&self, time: Duration, holds: impl Fn() -> bool) -> bool {
        let end = time::now() + time;
        let mut held = false;
        while time::now() < end {
            self.shared.wake(Sleeper::WAITS);
            held |= comes_within(2 * Sleeper::NAP, &holds);
        }
        held
    }

    fn round(&self, with_spell: bool) -> Result<Round, &'static str> {
        let naps = || self.shared.naps.load(Ordering::Acquire);
        self.wakes(Self::SHORT_WAITS, || false);
        let start = naps();
        let mut watched = 0;
        let empty_halts = || sched::EMPTY_HALTS[self.cpu].load(Ordering::Relaxed);
        let empty_before = empty_halts();
        self.shared.wake(Sleeper::SLEEPS);
        let all_nap = comes_within(PATIENCE, || {
            let now = naps();
            if now % 2 == 1 && self.watches() && naps() == now {
                watched |= 1 << ((now - start) / 2);
            }
            now == start + 2 * Sleeper::NAPS
        });
        check(all_nap, "the other CPU does not nap")?;
        let has_empty_halt = empty_halts() != empty_before;
        if with_spell {
            sched::find_host_busy();
            // One that watches already goes on.
            sched::sleep(Duration::from_millis(1));
        }
        let in_spell = || self.watches() && sched::is_host_busy();
        Ok(Round {
            watched,
            has_empty_halt,
            watched_in_spell: with_spell && self.wakes(Self::SHORT_WAITS, in_spell),
        })
    }

    /// The CPU does as it has to with a host that is or may be busy.
    fn keeps_to_the_rules(&self) -> TestResult {
        let round = self.round(true)?;
        check(round.watched == 0, "a CPU watched until its own timer came")?;
        check(!round.watched_in_spell, "a CPU watched on a busy host")
    }
}

/// Has the calling CPU hold the lock that it makes a change under, from before
/// another one arms `watch`, which `start` may have it do, until that one had
/// the time to go on. Returns whether `watch` was armed within `limit`, and
/// whether whoever did went on as `went_on` tells.
fn arms_beside_a_change(
    watch: &pressure::Watch,
    limit: Duration,
    start: impl FnOnce(),
    went_on: impl FnMut() -> bool,
) -> (bool, bool) {
    const TIME_TO_GO_ON: Duration = Duration::from_millis(5);
    masked(|| {
        let _changes = percpu::this().sched.lock();
        // Whoever arms the watch after the look below finds the lock taken.
        fence(Ordering::SeqCst);
        let is_armed = || !watch.states().is_empty();
        if is_armed() {
            return (false, false);
        }
        start();
        if !comes_within(limit, is_armed) {
            return (false, false);
        }
        (true, comes_within(TIME_TO_GO_ON, went_on))
    })
}

/// Whoever arms a watch for pressure looks at no CPU that is in the middle of
/// a change: the sampler for its clock and for a trigger, and a program that
/// sets the trigger.
fn sampler_waits() -> TestResult {
    if percpu::online().len() < 2 || !source::kept() {
        return Ok(());
    }
    let first = percpu::this().id;
    let join = Join::new();
    join.spawn_on(only(first), || {
        clock_waits()?;
        trigger_waits()
    })?;
    join.wait(1)
}

fn clock_waits() -> TestResult {
    const ROUNDS: usize = 4;
    const EARLY: Duration = Duration::from_millis(10);
    /// The host may run the CPU of the sampler late.
    const LATE: Duration = Duration::from_millis(250);
    let watch = source::clock_watch();
    for _ in 0..ROUNDS {
        let now = time::now().as_nanos();
        let next = time::Instant::from_nanos(now + pressure::PERIOD - now % pressure::PERIOD);
        // The timer of a sampler that sleeps on this CPU does not come while
        // the watch is looked at. As this one stays busy, the sampler goes to
        // another when it wakes up, and is there in the round after.
        while time::now() + EARLY < next {
            spin_loop();
        }
        // This CPU is busy, so whoever looks at it lets go of the watch.
        let done = || watch.states().is_empty();
        let (armed, went_on) = arms_beside_a_change(watch, EARLY + LATE, || (), done);
        check(!went_on, "the clock looked at a CPU that made a change")?;
        if armed {
            return Ok(());
        }
    }
    Err("the clock did not arm its watch")
}

fn trigger_waits() -> TestResult {
    const ROUNDS: usize = 100;
    let here = percpu::this().id;
    let watch = source::machine_watch();
    let opened = psi::machine()
        .open(
            pressure::Resource::Memory,
            &cred::Cred::root(),
            psi::Interface::Proc,
        )
        .map_err(|_| "cannot open the pressure of memory")?;

    let flag = || Arc::new(AtomicBool::new(false));
    let (ready, start, set) = (flag(), flag(), flag());
    let join = Join::new();
    let others = CpuSet(percpu::online().0 & !only(here).0);
    let (runs, starts, sets, file) = (ready.clone(), start.clone(), set.clone(), opened.clone());
    join.spawn_on(others, move || {
        runs.store(true, Ordering::Release);
        check(
            spin_until(|| starts.load(Ordering::Acquire)),
            "nobody waits for the trigger",
        )?;
        let written = file.write_at(0, b"some 1000 10000\0");
        sets.store(true, Ordering::Release);
        check(written.is_ok(), "cannot set a trigger")
    })?;
    let is_ready = spin_until(|| ready.load(Ordering::Acquire));
    check(is_ready, "nobody came to set the trigger")?;
    let starts = || start.store(true, Ordering::Release);
    let is_set = || set.load(Ordering::Acquire);
    let (armed, went_on) = arms_beside_a_change(watch, PATIENCE, starts, is_set);
    join.wait(1)?;
    check(armed, "setting a trigger did not arm its watch")?;
    check(
        !went_on,
        "a trigger was set beside a CPU that made a change",
    )?;

    // While a task is stalled the sampler looks again and again, and lets go
    // of the watch as it finds the stall.
    let done = || watch.states().is_empty();
    sched::memory_stall(|| {
        for _ in 0..ROUNDS {
            comes_within(Duration::from_millis(1), done);
            let limit = Duration::from_millis(20);
            let (armed, went_on) = arms_beside_a_change(watch, limit, || (), done);
            check(!went_on, "the sampler looked at a CPU that made a change")?;
            if armed {
                return Ok(());
            }
            sched::sleep(Duration::from_millis(1));
        }
        Err("the sampler did not arm the watch of a trigger")
    })
}

/// A lock that is held stays so, whoever fails to take it.
fn failed_try() -> TestResult {
    let (plain, masking) = (SpinLock::new(()), IrqSpinLock::new(()));
    let held = (plain.lock(), masking.lock());
    let tries = || plain.try_lock().is_some() || masking.try_lock().is_some();
    check(!tries() && !tries(), "a lock was taken twice")?;
    drop(held);
    let taken = plain.try_lock().is_some() && masking.try_lock().is_some();
    check(taken, "a free lock could not be taken")
}

/// IPIs go out once the last of those that hold them back is gone, and those
/// whose sender waits for the answer at once.
fn held_kicks() -> TestResult {
    const TRIES: usize = 20;
    let mut online = percpu::online().iter();
    let (Some(one), Some(two)) = (online.next(), online.next()) else {
        return Ok(());
    };
    let over = Arc::new(AtomicBool::new(false));
    let join = Join::new();
    // A CPU that is idle may watch for word, and takes no interrupt then.
    let ends = over.clone();
    let runs = Arc::new(AtomicBool::new(false));
    let is_up = runs.clone();
    join.spawn_on(only(two), move || {
        is_up.store(true, Ordering::Release);
        while !ends.load(Ordering::Acquire) {
            spin_loop();
        }
        Ok(())
    })?;
    join.spawn_on(only(one), move || {
        let result = (|| {
            check(
                spin_until(|| runs.load(Ordering::Acquire)),
                "the other thread does not run",
            )?;
            let cpu = percpu::get(two).ok_or("a CPU that is up has no block")?;
            let taken = || irq::count::kicks(two);
            let mut waits = false;
            // Something else may send that CPU one meanwhile.
            for _ in 0..TRIES {
                let before = taken();
                let outer = smp::hold_kicks();
                let inner = smp::hold_kicks();
                smp::kick(cpu);
                drop(inner);
                let end = time::now() + Duration::from_millis(2);
                while time::now() < end {
                    spin_loop();
                }
                let early = taken();
                drop(outer);
                check(spin_until(|| taken() > early), "a held IPI never came")?;
                waits |= early == before;
                let _held = smp::hold_kicks();
                let before = taken();
                smp::kick_now(cpu);
                check(spin_until(|| taken() > before), "an urgent IPI was held")?;
            }
            check(waits, "an IPI went out while it was held back")
        })();
        over.store(true, Ordering::Release);
        result
    })?;
    join.wait(2)
}

/// Two CPUs wake each other through a list of watchers, from a thread and from
/// a timer interrupt. The other one runs, watches for word or halts by then,
/// and always hears of it.
fn wakes_with_held_kicks() -> TestResult {
    const ROUNDS: u32 = 10_000;
    /// A CPU that hears of nothing would look again only then.
    const LATE: Duration = Duration::from_secs(5);
    #[derive(Default)]
    struct Game {
        turn: AtomicU32,
        heads: [Head; 2],
    }
    impl Game {
        fn pass(&self, turn: u32) {
            self.turn.store(turn, Ordering::Release);
            self.heads[turn as usize % 2].notify(PollEvents::IN);
        }
    }
    struct Pass {
        game: Arc<Game>,
        next: AtomicU32,
        slot: Slot,
    }
    impl Expiry for Pass {
        fn expire(self: Arc<Self>, _: TimerKey) {
            self.game.pass(self.next.load(Ordering::Acquire));
        }
    }
    let mut online = percpu::online().iter();
    let (Some(one), Some(two)) = (online.next(), online.next()) else {
        return Ok(());
    };
    let game = Arc::new(Game::default());
    let join = Join::new();
    for (side, cpu) in [one, two].into_iter().enumerate() {
        let game = game.clone();
        let pass = Arc::new(Pass {
            game: game.clone(),
            next: AtomicU32::new(0),
            slot: Slot::new(),
        });
        join.spawn_on(only(cpu), move || {
            for turn in (side as u32..ROUNDS).step_by(2) {
                let is_mine = || (game.turn.load(Ordering::Acquire) >= turn).then_some(());
                let began = time::now();
                game.heads[side].wait_kernel(PollEvents::IN, Some(began + LATE), is_mine);
                let is_late = time::now().saturating_duration_since(began) >= LATE;
                check(is_mine().is_some() && !is_late, "a wakeup was lost")?;
                // From none to longer than an idle CPU watches.
                let delay = Duration::from_nanos(u64::from(turn) * 7919 % 256_000);
                let next = time::now() + delay;
                if turn % 4 < 2 {
                    while time::now() < next {
                        spin_loop();
                    }
                    game.pass(turn + 1);
                    continue;
                }
                pass.next.store(turn + 1, Ordering::Release);
                timer::arm_in(next, &pass, |pass| &pass.slot);
                let is_passed = || game.turn.load(Ordering::Acquire) > turn;
                check(spin_until(is_passed), "a timer did not run")?;
            }
            Ok(())
        })?;
    }
    join.wait(2)
}

/// A kernel page that every other CPU reads, then points at another
/// frame: each must read the new frame afterwards, not the one its TLB
/// cached.
fn tlb_shootdown() -> TestResult {
    let me = percpu::this().id;
    let others: Vec<usize> = percpu::online().iter().filter(|&cpu| cpu != me).collect();
    if others.is_empty() {
        return Ok(());
    }
    let old = frame::alloc_frames(0).ok_or("frame allocation failed")?;
    let new = frame::alloc_frames(0).ok_or("frame allocation failed")?;
    unsafe {
        old.to_virt().as_ptr::<u64>().write(OLD);
        new.to_virt().as_ptr::<u64>().write(NEW);
    }
    let root = paging::kernel_root();
    let virt = paging::reserve_kernel_pages(1).map_err(|_| "dynamic region exhausted")?;
    paging::map(root, virt, old, PageFlags::READ | PageFlags::WRITE).map_err(|_| "map failed")?;

    let shared = Arc::new(Shootdown {
        page: virt.as_u64(),
        cached: AtomicUsize::new(0),
        remapped: AtomicBool::new(false),
    });
    let join = Join::new();
    for &cpu in &others {
        let shared = shared.clone();
        join.spawn_on(only(cpu), move || shared.read_twice())?;
    }
    let cached = spin_until(|| shared.cached.load(Ordering::Acquire) == others.len());
    if cached {
        let replaced = paging::remap(
            tlb::Scope::Kernel,
            virt,
            new,
            PageFlags::READ | PageFlags::WRITE,
        );
        check(replaced == Ok(old), "remap replaced another frame")?;
    }
    shared.remapped.store(true, Ordering::Release);
    let result = join.wait(others.len());

    let unmapped = paging::unmap(root, virt).map_err(|_| "unmap failed")?;
    tlb::flush_page(tlb::Scope::Kernel, virt);
    paging::free_kernel_pages(virt, 1);
    frame::free_frames(old, 0);
    frame::free_frames(unmapped, 0);
    if !cached {
        frame::free_frames(new, 0);
    }
    check(cached, "a pinned reader did not start")?;
    result
}

struct Shootdown {
    page: u64,
    cached: AtomicUsize,
    remapped: AtomicBool,
}

impl Shootdown {
    fn read(&self) -> u64 {
        unsafe { VirtAddr::new(self.page).as_ptr::<u64>().read_volatile() }
    }

    fn read_twice(&self) -> TestResult {
        let before = self.read();
        self.cached.fetch_add(1, Ordering::AcqRel);
        check(before == OLD, "the page read wrong before the remap")?;
        if !spin_until(|| self.remapped.load(Ordering::Acquire)) {
            return Err("the page was not remapped");
        }
        check(
            self.read() == NEW,
            "a CPU read the old frame through a stale translation",
        )
    }
}

/// The interrupt that comes while a CPU waits for the answers to a shootdown
/// may send one too, as that of a disk does which frees a large buffer. Both
/// get all of theirs. A third CPU looks on, as the one that waits would never
/// come back.
fn shootdown_in_interrupt() -> TestResult {
    const ROUNDS: usize = 20;
    /// How long a CPU gives no answer, and when the interrupt comes to the one
    /// that waits for it.
    const SILENT: Duration = Duration::from_micros(200);
    const SOON: Duration = Duration::from_micros(50);
    struct Shoot(VirtAddr, Slot);
    impl Expiry for Shoot {
        fn expire(self: Arc<Self>, _: TimerKey) {
            tlb::flush_page(tlb::Scope::Kernel, self.0);
        }
    }
    let me = percpu::this().id;
    let mut others = percpu::online().iter().filter(|&cpu| cpu != me);
    let (Some(asks), Some(answers)) = (others.next(), others.next()) else {
        return Ok(());
    };
    // The rounds in which the one is silent, and those the other is through.
    let silent = Arc::new(AtomicUsize::new(0));
    let through = Arc::new(AtomicUsize::new(0));
    let join = Join::new();
    let (is_silent, is_through) = (silent.clone(), through.clone());
    join.spawn_on(only(answers), move || {
        for round in 1..=ROUNDS {
            let interrupts = CurrentArch::cpu().disable_interrupts();
            is_silent.store(round, Ordering::Release);
            let until = time::now() + SILENT;
            while time::now() < until {
                spin_loop();
            }
            CurrentArch::cpu().restore_interrupts(interrupts);
            let ended = spin_until(|| is_through.load(Ordering::Acquire) == round);
            check(ended, "a shootdown never got its answers")?;
        }
        Ok(())
    })?;
    let rounds = through.clone();
    join.spawn_on(only(asks), move || {
        // Any address of the kernel does.
        let page = VirtAddr::new(Arc::as_ptr(&rounds) as u64);
        let shoot = Arc::new(Shoot(page, Slot::new()));
        for round in 1..=ROUNDS {
            let begun = spin_until(|| silent.load(Ordering::Acquire) == round);
            check(begun, "a pinned thread did not go on")?;
            timer::arm_in(time::now() + SOON, &shoot, |shoot| &shoot.1);
            tlb::flush_page(tlb::Scope::Kernel, page);
            rounds.store(round, Ordering::Release);
        }
        Ok(())
    })?;
    let ended = spin_until(|| through.load(Ordering::Acquire) == ROUNDS);
    check(ended, "a shootdown never got its answers")?;
    join.wait(2)
}

/// A barrier returns once every CPU that runs in its scope has taken part,
/// which one with its interrupts masked cannot, and leaves the others alone.
fn barrier_waits() -> TestResult {
    const BUSY: Duration = Duration::from_millis(2);
    let space = AddressSpace::new().map_err(|_| "no address space")?;
    let root = space.root().clone();
    for (inside, code) in [(true, false), (true, true), (false, false)] {
        // This thread may have moved when it last waited.
        let me = percpu::this().id;
        let others: Vec<usize> = percpu::online().iter().filter(|&cpu| cpu != me).collect();
        let started = Arc::new(AtomicUsize::new(0));
        let masked = Arc::new(AtomicUsize::new(0));
        let left = Arc::new(AtomicUsize::new(0));
        let returned = Arc::new(AtomicBool::new(false));
        let join = Join::new();
        for &cpu in &others {
            let (root, returned) = (root.clone(), returned.clone());
            let (masked, left) = (masked.clone(), left.clone());
            let (started, all) = (started.clone(), others.len());
            join.spawn_on(only(cpu), move || {
                // Starting a thread may take the CPUs that run already.
                started.fetch_add(1, Ordering::AcqRel);
                spin_until(|| started.load(Ordering::Acquire) == all);
                let interrupts = CurrentArch::cpu().disable_interrupts();
                if inside {
                    root.activate();
                }
                masked.fetch_add(1, Ordering::AcqRel);
                let until = time::now() + BUSY;
                let done = match inside {
                    true => spin_until(|| time::now() >= until),
                    false => spin_until(|| returned.load(Ordering::Acquire)),
                };
                left.fetch_add(1, Ordering::AcqRel);
                if inside {
                    tlb::deactivate();
                }
                CurrentArch::cpu().restore_interrupts(interrupts);
                check(done, "a barrier waited for a CPU outside its scope")
            })?;
        }
        let ready = spin_until(|| masked.load(Ordering::Acquire) == others.len());
        tlb::barrier(tlb::Scope::User(&root), code);
        let seen = left.load(Ordering::Acquire);
        returned.store(true, Ordering::Release);
        join.wait(others.len())?;
        check(ready, "a pinned thread did not start")?;
        check(
            !inside || seen == others.len(),
            "a barrier did not wait for a CPU in its scope",
        )?;
    }
    Ok(())
}

/// A root is not let go of while a CPU is on its way from it to another one,
/// or to none.
fn root_in_use() -> TestResult {
    let new_root = || {
        let space = AddressSpace::new().map_err(|_| "no address space")?;
        Ok::<_, &'static str>((space.root().clone(), space))
    };
    for to_none in [false, true] {
        // This thread may have moved when it last waited.
        let me = percpu::this().id;
        let Some(other) = percpu::online().iter().find(|&cpu| cpu != me) else {
            return Ok(());
        };
        let ((old, mut old_space), (new, _new_space)) = (new_root()?, new_root()?);
        let join = Join::new();
        join.spawn_on(only(other), move || {
            let interrupts = CurrentArch::cpu().disable_interrupts();
            old.activate();
            tlb::pause::CPU.store(other + 1, Ordering::SeqCst);
            match to_none {
                true => tlb::deactivate(),
                false => new.activate(),
            }
            tlb::deactivate();
            CurrentArch::cpu().restore_interrupts(interrupts);
            Ok(())
        })?;
        let began = spin_until(|| tlb::pause::IS_HELD.load(Ordering::SeqCst));
        old_space.clear();
        let is_held = tlb::pause::IS_HELD.load(Ordering::SeqCst);
        join.wait(1)?;
        check(began, "the other CPU did not switch")?;
        check(!is_held, "a root was let go of before a CPU had left it")?;
    }
    Ok(())
}

/// Unmapping a page of a program asks nothing of a CPU that has halted since
/// it ran it, where that would take an interrupt. That CPU keeps what its TLB
/// holds until then, and flushes it when the program is back, which reads what
/// is mapped there by then.
fn root_left_to_halt() -> TestResult {
    // Each time the TLB may have lost the old translation by itself, so this
    // also looks at what the root says of each CPU.
    const ROUNDS: usize = 20;
    // Longer than an idle CPU watches for work before it halts.
    const NAP: Duration = Duration::from_millis(1);
    let leaves = !CurrentArch::FLUSH_BROADCASTS && CurrentArch::user_tags() > 1;
    for _ in 0..ROUNDS {
        // This thread may have moved when it last waited.
        let me = percpu::this().id;
        let others: Vec<usize> = percpu::online().iter().filter(|&cpu| cpu != me).collect();
        let mut space = AddressSpace::new().map_err(|_| "no address space")?;
        let root = space.root().clone();
        let page = map_word(&mut space, Placement::Anywhere, OLD)?;
        let space = Arc::new(SpinLock::new(space));
        let cached = Arc::new(AtomicUsize::new(0));
        let remapped = Arc::new(AtomicBool::new(false));
        let join = Join::new();
        for &cpu in &others {
            let (space, root) = (space.clone(), root.clone());
            let (cached, remapped) = (cached.clone(), remapped.clone());
            join.spawn_on(only(cpu), move || {
                let read = || {
                    let mut word = [0; size_of::<u64>()];
                    root.activate();
                    uaccess::copy_from_user_in(&mut space.lock(), page.as_u64(), &mut word);
                    u64::from_ne_bytes(word)
                };
                let before = read();
                cached.fetch_add(1, Ordering::AcqRel);
                let until = time::now() + PATIENCE;
                while !remapped.load(Ordering::Acquire) && time::now() < until {
                    sched::sleep(NAP);
                }
                let after = read();
                tlb::deactivate();
                check(before == OLD, "the page read wrong before it was unmapped")?;
                check(
                    after == NEW,
                    "a program read a page through what its CPU kept",
                )
            })?;
        }
        let ready = spin_until(|| cached.load(Ordering::Acquire) == others.len());
        let rest = !leaves || spin_until(|| tlb::asked(&root).is_empty());
        let keeping = || {
            let cpus = tlb::keeping(&root);
            others.iter().filter(|&&cpu| cpus.contains(cpu)).count()
        };
        let kept = keeping();
        let changed = {
            let mut space = space.lock();
            space
                .unmap(page, PAGE_SIZE)
                .map_err(|_| "munmap failed")
                .and_then(|()| map_word(&mut space, Placement::Fixed(page), NEW))
        };
        let stale = keeping();
        remapped.store(true, Ordering::Release);
        let read = join.wait(others.len());
        check(ready, "a pinned thread did not start")?;
        check(rest, "unmapping would wake a CPU that halted")?;
        changed?;
        check(
            !leaves || kept == others.len(),
            "a CPU that halted would flush what is still true",
        )?;
        check(
            !leaves || stale == 0,
            "a CPU that halted would keep what is no longer true",
        )?;
        read?;
    }
    Ok(())
}

/// Maps a page that starts with `word`.
fn map_word(
    space: &mut AddressSpace,
    placement: Placement,
    word: u64,
) -> Result<VirtAddr, &'static str> {
    let page = space
        .map(
            placement,
            PAGE_SIZE,
            Protection::READ.union(Protection::WRITE),
            Sharing::Private,
            Backing::Anonymous,
            VmaName::Anonymous,
        )
        .map_err(|_| "mmap failed")?;
    space
        .copy_to_user(page, &word.to_ne_bytes())
        .map_err(|_| "writing the page failed")?;
    Ok(page)
}

/// A task queued on a busy CPU, which another CPU becomes allowed to run,
/// moves there while this CPU keeps busy.
fn work_stealing() -> TestResult {
    let me = percpu::this().id;
    if percpu::online().len() < 2 {
        return Ok(());
    }
    let ran_on = Arc::new(AtomicUsize::new(usize::MAX));
    let join = Join::new();
    let task = {
        let ran_on = ran_on.clone();
        join.spawn_on(only(me), move || {
            ran_on.store(percpu::this().id, Ordering::Release);
            Ok(())
        })?
    };
    sched::set_affinity(&task, CpuSet::ALL);
    // This thread does not block, so the task runs only if another CPU
    // takes it.
    let stolen = spin_until(|| ran_on.load(Ordering::Acquire) != usize::MAX);
    join.wait(1)?;
    check(
        stolen && ran_on.load(Ordering::Acquire) != me,
        "a queued task stayed on a busy CPU while others were idle",
    )
}

/// What a thread changes of its own is whole for those who look at it from
/// other CPUs, and the thread itself sees what it made of it.
fn own_value() -> TestResult {
    const CHANGES: u64 = 20_000;
    static VALUE: Own<[u64; 8]> = Own::new([0; 8]);
    let join = Join::new();
    let others = percpu::online().len().max(2) - 1;
    for _ in 0..others {
        join.spawn(|| loop {
            let seen = *VALUE.peek();
            check(seen == [seen[0]; 8], "half a change was seen")?;
            if seen[0] == CHANGES {
                return Ok(());
            }
            sched::yield_now();
        })?;
    }
    join.spawn(|| {
        for change in 1..=CHANGES {
            // SAFETY: only this thread changes or borrows the value.
            let seen = unsafe {
                VALUE.change(|value| value.fill(change));
                VALUE.with(|value| value[0] + VALUE.with(|value| value[7]))
            };
            check(seen == 2 * change, "the thread missed its own change")?;
        }
        Ok(())
    })?;
    join.wait(others + 1)
}

/// An interrupt is served on the CPU's interrupt stack, with nearly all of
/// it free, and the interrupted code goes on with its own.
fn interrupt_stack() -> TestResult {
    let mut ran_at = 0;
    let before = time::now();
    let enabled = CurrentArch::cpu().disable_interrupts();
    irq::on_interrupt_stack(&Interrupted::User, || {
        let here = 0u8;
        ran_at = ptr::from_ref(&here).addr();
    });
    let top = percpu::this().interrupt_stack.top();
    CurrentArch::cpu().restore_interrupts(enabled);
    check(time::now() >= before, "the caller's locals changed")?;
    let room = INTERRUPT_STACK_PAGES * PAGE_SIZE;
    check(
        ran_at < top && ran_at > top - room / 8,
        "an interrupt was served away from the top of its stack",
    )
}

/// An NMI finds the data of its CPU whatever a program made the base of GS:
/// nothing, an address of its own, that of the data of any CPU, others in the
/// upper half.
#[cfg(target_arch = "x86_64")]
fn nmi_with_any_base() -> TestResult {
    use crate::arch::x86_64::nmi::strikes_with;

    let online = percpu::online();
    let join = Join::new();
    for cpu in online.iter() {
        join.spawn_on(only(cpu), move || {
            [0, 0x7000_0000, 0xffff_8000_0000_0000, u64::MAX]
                .into_iter()
                .chain(
                    online
                        .iter()
                        .filter_map(percpu::get)
                        .map(|cpu| ptr::from_ref(cpu) as u64),
                )
                .try_for_each(strikes_with)
        })?;
    }
    join.wait(online.len())
}
