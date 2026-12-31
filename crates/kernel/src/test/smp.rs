//! Several CPUs at once: bring-up, a lock under contention from every CPU,
//! TLB shootdown and work stealing. On one CPU the tests that need a
//! second pass without checking anything.

use alloc::{sync::Arc, vec::Vec};
use core::{
    cell::Cell,
    hint::spin_loop,
    pin::Pin,
    ptr,
    sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};

use ::sched::{Policy, Scheduling};
use abi::{Errno, OpenFlags};
use order::store_first;
use spin::Once;
use vfs::{FileOps, OpenFile, PollEvents, PollHead, SleepyMutex, WatchPlace};

use super::{
    check,
    last_pages::space_with_a_word,
    process::{Gone, Lone},
    sched::Join,
    MostMemory, Test, TestResult,
};
use crate::{
    arch::{Arch, Cpu, CurrentArch, Paging, Platform},
    block::{
        mapper::workers::{self, Shared},
        Completion,
    },
    console,
    eventfd::EventFd,
    futex, irq, kprintln,
    mm::{
        self, frame,
        paging::{self, PageFlags},
        stack::{INTERRUPT_STACK_PAGES, TASK_STACK_PAGES},
        tlb::{self, Also},
        user::{AddressSpace, Backing, Placement, Protection, Sharing, VmaName},
        PhysAddr, VirtAddr, PAGE_SIZE,
    },
    native::{
        queue::Queue,
        served::{Bell, Gate, What},
    },
    percpu::{self, CpuSet, PerCpu},
    poll::Head,
    process::work::{self, By, Work},
    profile::Interrupted,
    psi,
    sched::{
        self, pressure as source,
        stolen_time::plant,
        timer::{self, Expiry, TimerKey},
        Group, Place, State, WaitQueue,
    },
    smp,
    sync::{get_or_make, relax, IrqSpinLock, Mutex, Own, SpinLock, SplitLock},
    time::{self, wall},
    uaccess,
};

/// Threads per CPU that share the counter, and increments by each.
const COUNTERS_PER_CPU: usize = 2;
const INCREMENTS: u64 = 20_000;
/// How long the test thread waits for other CPUs before it fails.
pub(super) const PATIENCE: Duration = Duration::from_secs(1);
const OLD: u64 = 0x01d_f4a3e;
const NEW: u64 = 0x9e3_f4a3e;

pub(super) const TESTS: &[Test] = &[
    ("every_cpu_up", every_cpu_up),
    ("control_registers", control_registers),
    #[cfg(target_arch = "x86_64")]
    ("refused_microcode", refused_microcode),
    #[cfg(target_arch = "x86_64")]
    ("temperature", crate::arch::x86_64::heat::asks_the_bridge),
    ("value_made_twice", value_made_twice),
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
    ("gathered_kicks", gathered_kicks),
    ("wakes_with_held_kicks", wakes_with_held_kicks),
    ("sleepy_mutex", sleepy_mutex),
    ("sleepy_mutex_in_order", sleepy_mutex_in_order),
    ("sleepy_mutex_without_memory", sleepy_mutex_without_memory),
    ("monitor_without_memory", monitor_without_memory),
    ("sleep_without_memory", sleep_without_memory),
    ("ready_without_memory", ready_without_memory),
    ("wait_queue_without_memory", wait_queue_without_memory),
    ("head_without_memory", head_without_memory),
    ("futexes_without_memory", futexes_without_memory),
    ("work_without_memory", work_without_memory),
    ("work_without_end_is_held", work_without_end_is_held),
    ("echoes_without_memory", echoes_without_memory),
    ("echoes_of_one_head", echoes_of_one_head),
    ("bells_without_memory", bells_without_memory),
    ("bells_of_a_closed_queue", bells_of_a_closed_queue),
    ("helpers_without_memory", helpers_without_memory),
    ("clock_set_without_memory", clock_set_without_memory),
    ("completion_in_few_pages", completion_in_few_pages),
    ("pressure_without_memory", pressure_without_memory),
    ("end_without_memory", end_without_memory),
    ("tlb_shootdown", tlb_shootdown),
    ("shootdown_in_interrupt", shootdown_in_interrupt),
    ("barrier_waits", barrier_waits),
    ("root_in_use", root_in_use),
    ("root_left_to_halt", root_left_to_halt),
    #[cfg(target_arch = "x86_64")]
    ("flush_left_to_host", flush_left_to_host),
    ("own_value", own_value),
    ("work_stealing", work_stealing),
    ("bound_tasks", bound_tasks),
    ("behind_bound_tasks", behind_bound_tasks),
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

/// Has every CPU stand still with its interrupts masked, and none look at the
/// time.
pub(super) fn hang_unseen() -> ! {
    static STANDING: AtomicUsize = AtomicUsize::new(0);
    fn stand() -> ! {
        CurrentArch::cpu().disable_interrupts();
        STANDING.fetch_add(1, Ordering::AcqRel);
        loop {
            spin_loop();
        }
    }
    let me = percpu::this().id;
    for cpu in percpu::online().iter().filter(|&cpu| cpu != me) {
        let spawned = sched::spawn_on("hang", only(cpu), || stand());
        spawned.expect("no memory for a thread");
    }
    let others = percpu::online().0.count_ones() as usize - 1;
    while STANDING.load(Ordering::Acquire) < others {
        spin_loop();
    }
    kprintln!("every CPU stands still");
    console::finish();
    stand()
}

pub(super) fn only(cpu: usize) -> CpuSet {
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

/// An interrupt asks for a value that the CPU is making. It gets one and does
/// not wait, and who was making it gets the same.
fn value_made_twice() -> TestResult {
    #[derive(Default)]
    struct Shared {
        value: Once<u32>,
        got: AtomicU32,
    }
    const BY_TASK: u32 = 1;
    const BY_INTERRUPT: u32 = 2;
    struct Asks(Arc<Shared>);
    impl Expiry for Asks {
        fn expire(self: Arc<Self>, _: TimerKey) {
            let value = get_or_make(&self.0.value, || BY_INTERRUPT);
            self.0.got.store(*value, Ordering::Release);
        }
    }
    let shared = Arc::new(Shared::default());
    let got = || shared.got.load(Ordering::Acquire);
    let value = *get_or_make(&shared.value, || {
        timer::arm(time::now(), Arc::new(Asks(shared.clone())));
        spin_until(|| got() != 0);
        BY_TASK
    });
    check(got() != 0, "the interrupt did not come")?;
    check(
        (value, got()) == (BY_INTERRUPT, BY_INTERRUPT),
        "a value came after the first",
    )?;
    let again = *get_or_make(&shared.value, || BY_TASK);
    check(again == value, "the value changed")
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

/// A CPU that refuses an update of its microcode goes on without, and so does
/// one that does not say what it runs.
#[cfg(target_arch = "x86_64")]
fn refused_microcode() -> TestResult {
    check(
        crate::arch::x86_64::microcode::outlives_refusal(),
        "the CPU has a register that no CPU has",
    )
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
    let join = Join::new();
    let shared = (lock.clone(), rounds.clone());
    join.spawn_on(only(other), move || {
        let (lock, [begun, come]) = (&shared.0, &*shared.1);
        for round in 1..=ROUNDS {
            let deadline = time::now() + PATIENCE;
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
            let deadline = time::now() + PATIENCE;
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

/// Many threads that sleep for a lock get it in the order they came, beside
/// others that sleep for another one.
fn sleepy_mutex_in_order() -> TestResult {
    let here = only(percpu::this().id);
    let locks = [(); 2].map(|()| Arc::new(SleepyMutex::new(Vec::new())));
    let held = locks.each_ref().map(|lock| lock.lock());
    let join = Join::new();
    for number in 0..MANY_WAITERS {
        let lock = locks[number % 2].clone();
        let waiter = join.spawn_on(here, move || {
            lock.lock().push(number);
            Ok(())
        })?;
        // It sleeps for nothing else.
        while waiter.state() != sched::State::Blocked {
            sched::yield_now();
        }
    }
    drop(held);
    join.wait(MANY_WAITERS)?;
    for (first, lock) in locks.iter().enumerate() {
        let came = (first..MANY_WAITERS).step_by(2);
        check(lock.lock().iter().copied().eq(came), "out of turn")?;
    }
    Ok(())
}

/// Memory that nobody else gets, as this has it.
struct Taken {
    most: Option<MostMemory>,
    frames: Vec<PhysAddr>,
    objects: Vec<Vec<u8>>,
}

impl Taken {
    fn nothing() -> Self {
        Self {
            most: None,
            frames: Vec::with_capacity(mm::stats().total_bytes as usize / PAGE_SIZE),
            objects: Vec::with_capacity(1 << 16),
        }
    }

    /// Takes all that there is on this CPU, and says whether it had room for
    /// it.
    fn take(&mut self) -> bool {
        self.most.get_or_insert_with(MostMemory::take);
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
fn without_memory(work: impl FnOnce(&mut Taken)) -> TestResult {
    let mut taken = Taken::nothing();
    let is_all = taken.take();
    work(&mut taken);
    drop(taken);
    check(is_all, "small objects were left")
}

/// Runs `work` while this CPU has no more memory than `pages` pages.
fn with_few_pages(pages: usize, work: impl FnOnce()) -> TestResult {
    let mut taken = Taken::nothing();
    let is_all = taken.take();
    let rest = taken.frames.len().saturating_sub(pages);
    for frame in taken.frames.drain(rest..) {
        frame::free_frames(frame, 0);
    }
    work();
    drop(taken);
    check(is_all, "small objects were left")
}

/// Any number may wait for the end of a transfer, and the pages that it reads
/// into may all be unwanted before that. Both are noted in little more memory
/// than the notes take: a list that moves to twice the room does not fit here.
fn completion_in_few_pages() -> TestResult {
    /// They take 21 pages, and 48 while they move.
    const WATCHERS: usize = 5200;
    const ROOM: usize = 36;
    struct Counts(AtomicUsize);

    impl vfs::Watcher for Counts {
        fn wake(self: Arc<Self>, _: PollEvents) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    let pages: Result<Vec<_>, _> = (0..MANY_WAITERS)
        .map(|_| vfs::Page::new().map(Arc::new))
        .collect();
    let pages = pages.map_err(|_| "no memory")?;
    let counts = Arc::new(Counts(AtomicUsize::new(0)));
    let done = Completion::new();
    let mut all_wait = true;
    with_few_pages(ROOM, || {
        pages.iter().for_each(|page| done.keep(page.clone()));
        all_wait = (0..WATCHERS).all(|_| done.watch(counts.clone()));
    })?;
    check(all_wait, "a transfer was over before its end")?;
    let is_kept = |page: &Arc<vfs::Page>| Arc::strong_count(page) == 2;
    check(pages.iter().all(is_kept), "a page was not kept")?;
    done.complete(true);
    let heard = counts.0.load(Ordering::Relaxed);
    check(heard == WATCHERS, "not every one heard of the end")?;
    check(!done.watch(counts), "a transfer that is over is waited for")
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

/// Nor does becoming ready, also for the first tasks of their groups on a CPU and
/// for real-time ones of every priority.
fn ready_without_memory() -> TestResult {
    const TASKS: usize = 200;
    let here = only(percpu::this().id);
    let gates = Arc::new([(); 2].map(|()| (WaitQueue::new(), AtomicBool::new(false))));
    let open = |(queue, is_open): &(WaitQueue, AtomicBool)| {
        is_open.store(true, Ordering::Release);
        queue.wake_all();
    };
    let woken = Arc::new(AtomicUsize::new(0));
    let join = Join::new();
    let mut tasks = Vec::new();
    for _ in 0..TASKS {
        let (gates, woken) = (gates.clone(), woken.clone());
        tasks.push(join.spawn_on(here, move || {
            let pass = |(queue, is_open): &(WaitQueue, AtomicBool)| {
                queue.wait_until(|| is_open.load(Ordering::Acquire).then_some(()));
            };
            pass(&gates[0]);
            woken.fetch_add(1, Ordering::AcqRel);
            // With memory again it can end.
            pass(&gates[1]);
            sched::set_place(&sched::current(), None);
            Ok(())
        })?);
    }
    while tasks.iter().any(|task| task.state() != State::Blocked) {
        sched::yield_now();
    }
    let mut groups: Vec<Arc<Group>> = Vec::new();
    for (number, task) in tasks.iter().enumerate() {
        let priority = (number % 99 + 1) as u8;
        if number % 2 == 0 {
            let changed = sched::set_scheduling(task, |was| {
                let policy = Policy::Fifo;
                Ok(Scheduling {
                    policy,
                    priority,
                    ..was
                })
            });
            changed.map_err(|_| "a task does not become a real-time one")?;
        }
        // Some are below others.
        let above = groups.last().filter(|_| number % 8 != 0).cloned();
        let group = Group::new(u64::MAX - 100 - number as u64, above);
        let place = Place {
            group: group.clone(),
            weighed: Some(group.clone()),
        };
        sched::set_place(task, Some(place));
        groups.push(group);
    }
    let (all, wakes) = (woken.clone(), gates.clone());
    join.spawn_on(here, move || {
        let result = without_memory(|_| {
            open(&wakes[0]);
            while all.load(Ordering::Acquire) < TASKS {
                sched::yield_now();
            }
        });
        open(&wakes[1]);
        result
    })?;
    let result = join.wait(TASKS + 1);
    groups.iter().rev().for_each(|group| group.retire());
    result
}

/// Nor does it take memory to wait for others to change something.
fn wait_queue_without_memory() -> TestResult {
    let (queue, is_open) = (Arc::new(WaitQueue::new()), Arc::new(AtomicBool::new(false)));
    let (waits, opens) = ((queue.clone(), is_open.clone()), (queue, is_open));
    let open = move |work: &dyn Fn()| {
        work();
        opens.1.store(true, Ordering::Release);
        opens.0.wake_all();
    };
    let is_open = move || waits.1.load(Ordering::Acquire).then_some(());
    let queue = waits.0;
    wait_without_memory(open, move || queue.wait_until(&is_open))
}

/// Nor to wait for a file, which many others watch as well.
fn head_without_memory() -> TestResult {
    let (head, is_open) = (Arc::new(Head::new()), Arc::new(AtomicBool::new(false)));
    let (opened, opens) = (is_open.clone(), head.clone());
    let open = move |work: &dyn Fn()| {
        work();
        opened.store(true, Ordering::Release);
        opens.notify(PollEvents::IN);
    };
    let is_open = move || is_open.load(Ordering::Acquire).then_some(());
    let wait = move || head.wait_kernel(PollEvents::IN, None, &is_open);
    wait_without_memory(open, move || while wait().is_none() {})
}

/// Waiters go from one futex to another, and are all woken there, when there is
/// no memory.
fn futexes_without_memory() -> TestResult {
    let (mm, word) = space_with_a_word()?;
    let (gone, join) = (Arc::new(Gone::default()), Join::new());
    let ends = join.clone();
    let lone = Lone::in_space(&gone, mm, move || ends.end(move_waiters(word)))?;
    sched::set_affinity(&lone.task, only(percpu::this().id));
    sched::wake(&lone.task);
    let result = join.wait(1);
    lone.end();
    result
}

/// Work is left for a thread and for the kernel's when there is no memory, and
/// done in order.
fn work_without_memory() -> TestResult {
    work::start_orphans();
    let (mm, _) = space_with_a_word()?;
    let (gone, join) = (Arc::new(Gone::default()), Join::new());
    let ends = join.clone();
    let lone = Lone::in_space(&gone, mm, move || ends.end(leave_work()))?;
    sched::set_affinity(&lone.task, only(percpu::this().id));
    sched::wake(&lone.task);
    let result = join.wait(1);
    lone.end();
    result
}

fn leave_work() -> TestResult {
    struct Piece {
        number: usize,
        done: Arc<AtomicUsize>,
        place: work::Place,
    }

    impl Work for Piece {
        /// Counts up to the first that comes out of turn.
        fn run(self: Arc<Self>, _: By) {
            let next = self.number + 1;
            let _ =
                self.done
                    .compare_exchange(self.number, next, Ordering::AcqRel, Ordering::Relaxed);
        }

        fn place(&self) -> Pin<&work::Place> {
            // SAFETY: each is made in an `Arc`, which it never leaves.
            unsafe { Pin::new_unchecked(&self.place) }
        }
    }

    let pieces = |done: &Arc<AtomicUsize>| -> Vec<Arc<Piece>> {
        let piece = |number| Piece {
            number,
            done: done.clone(),
            place: work::Place::new(),
        };
        (0..MANY_WAITERS)
            .map(|number| Arc::new(piece(number)))
            .collect()
    };
    let counts = [(); 2].map(|()| Arc::new(AtomicUsize::new(0)));
    let [own, orphaned] = counts.each_ref().map(pieces);
    let me = sched::current();
    without_memory(|_| {
        own.iter().for_each(|piece| work::leave(&me, piece.clone()));
        orphaned
            .iter()
            .for_each(|piece| work::orphan(piece.clone()));
    })?;
    work::run();
    let [own, orphaned] = counts;
    check(
        own.load(Ordering::Acquire) == MANY_WAITERS,
        "a thread did not do all its work in order",
    )?;
    check(
        comes_within(PATIENCE, || {
            sched::yield_now();
            orphaned.load(Ordering::Acquire) == MANY_WAITERS
        }),
        "the kernel did not do all work in order",
    )
}

/// The kernel's thread stops for whoever asks also while there is always more
/// for it to do, and goes on after that.
fn work_without_end_is_held() -> TestResult {
    struct Again {
        runs: AtomicUsize,
        is_over: AtomicBool,
        place: work::Place,
    }

    impl Work for Again {
        fn run(self: Arc<Self>, _: By) {
            self.runs.fetch_add(1, Ordering::AcqRel);
            if !self.is_over.load(Ordering::Acquire) {
                work::orphan(self);
            }
        }

        fn place(&self) -> Pin<&work::Place> {
            // SAFETY: it is made in an `Arc`, which it never leaves.
            unsafe { Pin::new_unchecked(&self.place) }
        }
    }

    work::start_orphans();
    let again = Arc::new(Again {
        runs: AtomicUsize::new(0),
        is_over: AtomicBool::new(false),
        place: work::Place::new(),
    });
    let runs = || again.runs.load(Ordering::Acquire);
    let runs_after = |before| {
        comes_within(PATIENCE, || {
            sched::yield_now();
            runs() > before
        })
    };
    work::orphan(again.clone());
    let begins = runs_after(0);
    let held = work::hold_orphans(time::now() + PATIENCE);
    let is_held = held.is_some();
    let before = runs();
    sched::sleep(Duration::from_millis(2));
    let stands = runs() == before;
    drop(held);
    let goes_on = runs_after(before);
    again.is_over.store(true, Ordering::Release);
    check(begins, "the work does not begin")?;
    check(is_held, "the work does not stop")?;
    check(stands, "work was done while it was held")?;
    check(goes_on, "the work does not go on")
}

/// Hears of a head, and answers by announcing others.
struct Listener {
    heard: AtomicU32,
    answers: Vec<(Arc<Head>, PollEvents)>,
    place: WatchPlace,
}

impl Listener {
    fn at(head: &Head, answers: Vec<(Arc<Head>, PollEvents)>) -> Arc<Listener> {
        let listener = Arc::new(Listener {
            heard: AtomicU32::new(0),
            answers,
            place: WatchPlace::new(),
        });
        head.watch(listener.place(), listener.clone(), PollEvents(0xffff));
        listener
    }

    fn place(&self) -> Pin<&WatchPlace> {
        // SAFETY: `at` makes each in an `Arc`, which it never leaves.
        unsafe { Pin::new_unchecked(&self.place) }
    }
}

impl vfs::Watcher for Listener {
    fn wake(self: Arc<Self>, events: PollEvents) {
        self.heard.fetch_or(events.0, Ordering::AcqRel);
        for (head, events) in &self.answers {
            head.echo(*events);
        }
    }
}

/// What watches one file may announce many others, each of them twice, when
/// there is no memory. Those who watch them hear of both.
fn echoes_without_memory() -> TestResult {
    let heads: Vec<Arc<Head>> = (0..MANY_WAITERS).map(|_| Arc::new(Head::new())).collect();
    let listeners: Vec<_> = heads
        .iter()
        .map(|head| Listener::at(head, Vec::new()))
        .collect();
    let answers = [PollEvents::IN, PollEvents::OUT]
        .into_iter()
        .flat_map(|events| heads.iter().map(move |head| (head.clone(), events)))
        .collect();
    let first = Head::new();
    let answering = Listener::at(&first, answers);
    let result = without_memory(|_| first.notify(PollEvents::IN));
    first.unwatch(answering.place());
    for (head, listener) in heads.iter().zip(&listeners) {
        head.unwatch(listener.place());
    }
    result?;
    let both = PollEvents::IN.0 | PollEvents::OUT.0;
    let heard = |listener: &Arc<Listener>| listener.heard.load(Ordering::Acquire) == both;
    check(listeners.iter().all(heard), "an announcement was lost")
}

/// Every CPU puts off announcements of the same file at the same time. Those
/// who watch it hear of each.
fn echoes_of_one_head() -> TestResult {
    const ROUNDS: usize = 20_000;
    let shared = Arc::new(Head::new());
    let listener = Listener::at(&shared, Vec::new());
    let join = Join::new();
    let mut count = 0;
    for cpu in percpu::online().iter() {
        let own = 1 << count;
        count += 1;
        let (shared, listener) = (shared.clone(), listener.clone());
        join.spawn_on(only(cpu), move || {
            let first = Head::new();
            let answering = Listener::at(&first, alloc::vec![(shared, PollEvents(own))]);
            let is_heard = || listener.heard.fetch_and(!own, Ordering::AcqRel) & own != 0;
            let all = (0..ROUNDS).all(|_| {
                first.notify(PollEvents::IN);
                spin_until(is_heard)
            });
            first.unwatch(answering.place());
            check(all, "an announcement was lost")
        })?;
    }
    let result = join.wait(count);
    shared.unwatch(listener.place());
    result
}

/// All that a queue serves may call when there is no memory. The queue finds
/// each once, and each may call again after that.
fn bells_without_memory() -> TestResult {
    let gate = Gate::new();
    let bells: Vec<_> = (0..MANY_WAITERS as u32)
        .map(|index| Bell::new(index, &gate))
        .collect();
    for _ in 0..2 {
        without_memory(|_| {
            for bell in bells.iter().chain(&bells) {
                bell.clone().ring();
            }
        })?;
        check(gate.has_some(0), "the queue has nothing to look at")?;
        let mut called = gate.take();
        for index in 0..MANY_WAITERS as u32 {
            let bell = called.take_first().ok_or("a call was lost")?;
            check(bell.index == index, "out of turn")?;
            bell.was_heard();
        }
        check(called.is_empty(), "one called twice")?;
    }
    Ok(())
}

/// Requests that are to be encrypted ask for helpers when there is no memory,
/// and each gets as many as it asked for.
fn helpers_without_memory() -> TestResult {
    struct Request {
        helped: AtomicUsize,
        place: workers::Place,
    }

    impl Shared for Request {
        fn help(self: Arc<Self>) {
            self.helped.fetch_add(1, Ordering::AcqRel);
        }

        fn place(&self) -> Pin<&workers::Place> {
            // SAFETY: each is made in an `Arc`, which it never leaves.
            unsafe { Pin::new_unchecked(&self.place) }
        }
    }

    workers::start().map_err(|_| "no thread helps")?;
    let request = |_| {
        Arc::new(Request {
            helped: AtomicUsize::new(0),
            place: workers::Place::new(),
        })
    };
    let requests: Vec<_> = (0..MANY_WAITERS).map(request).collect();
    let wanted = |index: usize| index % 4;
    without_memory(|_| {
        for (index, request) in requests.iter().enumerate() {
            workers::ask(request, wanted(index));
        }
    })?;
    let all_helped = |is: fn(&usize, &usize) -> bool| {
        let mut all = requests.iter().enumerate();
        all.all(|(index, request)| is(&request.helped.load(Ordering::Acquire), &wanted(index)))
    };
    let enough = comes_within(PATIENCE, || {
        sched::yield_now();
        all_helped(usize::ge)
    });
    check(enough, "a request was not helped")?;
    check(all_helped(usize::eq), "a request was helped too often")
}

/// All who have a timer for a time on the wall clock hear once that it was
/// set, when there is no memory.
fn clock_set_without_memory() -> TestResult {
    #[derive(Default)]
    struct Hears(AtomicUsize);

    impl wall::Watcher for Hears {
        fn clock_set(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::AcqRel);
        }
    }

    let all: Vec<Arc<Hears>> = (0..MANY_WAITERS).map(|_| Arc::default()).collect();
    all.iter().for_each(wall::watch);
    let mut result = Ok(());
    let taken = without_memory(|_| result = wall::step(1).and_then(|()| wall::step(-1)));
    all.iter().for_each(|one| wall::unwatch(&**one));
    taken?;
    result.map_err(|_| "the clock was not set")?;
    let heard = |one: &Arc<Hears>| one.0.load(Ordering::Acquire) == 2;
    check(all.iter().all(heard), "one did not hear of it")
}

/// A queue that closes before it hears who called keeps none of them, nor the
/// gate that they called at.
fn bells_of_a_closed_queue() -> TestResult {
    let (gone, join) = (Arc::new(Gone::default()), Join::new());
    let ends = join.clone();
    // How much a queue may serve is a limit of its process.
    let lone = Lone::new(&gone, move || ends.end(close_a_queue()))?;
    sched::wake(&lone.task);
    let result = join.wait(1);
    lone.end();
    result
}

fn close_a_queue() -> TestResult {
    let watched =
        OpenFile::anonymous(EventFd::new(0, false), OpenFlags::O_RDWR).map_err(|_| "no file")?;
    let what = What::Watched {
        head: watched.poll_head().ok_or("nothing to watch")?,
        file: Arc::downgrade(&watched),
    };
    let (queue, gate) = Queue::serving(what).map_err(|_| "no queue")?;
    let has_called = gate.upgrade().is_some_and(|gate| gate.has_some(0));
    check(has_called, "what is new in a queue did not call")?;
    let file = OpenFile::anonymous(queue, OpenFlags::O_RDWR).map_err(|_| "no file")?;
    drop(file);
    check(gate.strong_count() == 0, "the gate of a closed queue stays")
}

fn move_waiters(word: u64) -> TestResult {
    struct Counts(AtomicUsize);
    impl vfs::Watcher for Counts {
        fn wake(self: Arc<Self>, _: PollEvents) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    let all = MANY_WAITERS as u32;
    let key = |address| futex::key(address, true).map_err(|_| "no key");
    let (from, to) = (key(word)?, key(word + 4)?);
    let counts = Arc::new(Counts(AtomicUsize::new(0)));
    for _ in 0..all {
        let queued = futex::enlist(word, from, 0, futex::MATCH_ANY, counts.clone());
        queued.map_err(|_| "a waiter was not queued")?;
    }
    let (mut moved, mut woken) = (Ok(0), Ok(0));
    without_memory(|_| {
        moved = futex::requeue(word, from, to, 1, all, None);
        woken = futex::wake(to, all, futex::MATCH_ANY);
    })?;
    check(moved == Ok(all.into()), "a waiter was not moved")?;
    check(woken == Ok(u64::from(all) - 1), "a waiter was not woken")?;
    let heard = counts.0.load(Ordering::Relaxed);
    check(heard == MANY_WAITERS, "a waiter did not hear of it")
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
                crate::fs::text::Text::new(&cred::Cred::root()),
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
    /// How often CPUs may wait for a lock that is not split, at the very most.
    const OFTEN: u32 = 100;
    let lock = Arc::new(SplitLock::<(u64, u64), AtomicU64>::new((0, 0)));
    check(lock.share().is_none(), "a lock nobody waited for is split")?;
    let online = percpu::online();
    let join = Join::new();
    // CPUs get in each other's way until the lock is split. One host CPU for all
    // of them may hardly let them.
    for cpu in online.iter().filter(|_| online.len() > 1) {
        let lock = lock.clone();
        join.spawn_on(only(cpu), move || {
            spin_until(|| {
                let held = lock.lock();
                (0..100).for_each(|_| spin_loop());
                drop(held);
                lock.share().is_some()
            });
            Ok(())
        })?;
    }
    if online.len() > 1 {
        join.wait(online.len())?;
        let (waits, was_split) = lock.split_now();
        let who = if was_split { "itself" } else { "the test" };
        kprintln!("split_lock: split by {who} after CPUs waited {waits} times");
        check(waits > 0, "no CPU waited for a lock that all of them want")?;
        check(
            was_split || waits < OFTEN,
            "CPUs waited often and the lock was not split",
        )?;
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
pub(super) fn comes_within(limit: Duration, mut done: impl FnMut() -> bool) -> bool {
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
    let join = Join::new();
    let mut online = percpu::online().iter().map(only);
    let (Some(one), Some(two)) = (online.next(), online.next()) else {
        return Ok(());
    };
    // An idle CPU waits for the lock of each other CPU before it halts, with its
    // interrupts masked. While the test has one of those locks, nothing runs there
    // that a timer or another CPU wakes: neither the sampler nor a thread that
    // waited for the sampler to be done with a group. So those whom the test
    // waits for share a CPU with a thread that always has work, and yields to
    // them.
    let over = Arc::new(AtomicBool::new(false));
    let (ends, tells) = (over.clone(), over.clone());
    join.spawn_on(two, move || {
        while !ends.load(Ordering::Acquire) {
            sched::yield_now();
        }
        Ok(())
    })?;
    psi::sample_on(two);
    let spawned = join.spawn_on(one, move || {
        let tested = clock_waits().and_then(|()| trigger_waits(two));
        tells.store(true, Ordering::Release);
        tested
    });
    if spawned.is_err() {
        over.store(true, Ordering::Release);
    }
    let tested = spawned.and_then(|_| join.wait(2));
    psi::sample_on(CpuSet::ALL);
    tested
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

/// `beside` is the CPU of the sampler, which always has work.
fn trigger_waits(beside: CpuSet) -> TestResult {
    const ROUNDS: usize = 100;
    const TRIES: usize = 20;
    let watch = source::machine_watch();
    let done = || watch.states().is_empty();
    // The trigger is there for as long as its file.
    let mut set = None;
    for _ in 0..TRIES {
        set = sets_beside_a_change(watch, beside)?;
        if set.is_some() {
            break;
        }
        // The sampler lets go of the watch of a trigger that is gone.
        psi::sample_on(beside);
        comes_within(PATIENCE, done);
    }
    check(set.is_some(), "nobody set a trigger beside a change")?;

    // While a task is stalled the sampler looks again and again, and lets go
    // of the watch as it finds the stall.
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

/// Has a thread on `cpus` set a trigger while the calling CPU makes a change,
/// and returns its file, or `None` if the thread came too late to that.
fn sets_beside_a_change(
    watch: &pressure::Watch,
    cpus: CpuSet,
) -> Result<Option<Arc<dyn FileOps>>, &'static str> {
    /// The host may run the CPU of the thread late.
    const LATE: Duration = Duration::from_millis(100);
    let opened = psi::machine()
        .open(
            pressure::Resource::Memory,
            &cred::Cred::root(),
            psi::Interface::Proc,
            crate::fs::text::Text::new(&cred::Cred::root()),
        )
        .map_err(|_| "cannot open the pressure of memory")?;

    let flag = || Arc::new(AtomicBool::new(false));
    let (start, set) = (flag(), flag());
    let (starts, sets, file) = (start.clone(), set.clone(), opened.clone());
    let join = Join::new();
    join.spawn_on(cpus, move || {
        while !starts.load(Ordering::Acquire) {
            sched::yield_now();
        }
        let written = file.write_at(0, b"some 1000 10000\0");
        sets.store(true, Ordering::Release);
        check(written.is_ok(), "cannot set a trigger")
    })?;
    let starts = || start.store(true, Ordering::Release);
    let is_set = || set.load(Ordering::Acquire);
    let (armed, went_on) = arms_beside_a_change(watch, LATE, starts, is_set);
    // It may have found the watch armed, and begun nothing.
    starts();
    join.wait(1)?;
    check(
        !went_on,
        "a trigger was set beside a CPU that made a change",
    )?;
    // However late the thread was, nothing takes the watch away again while
    // nobody is stalled.
    check(
        !watch.states().is_empty(),
        "setting a trigger did not arm its watch",
    )?;
    Ok(armed.then_some(opened))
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

/// How often the tests of IPIs look, as something else may send the CPU one too.
const KICKS: usize = 20;

/// Runs `test` on one CPU with the block of another one, where a thread runs
/// meanwhile and takes interrupts. One that is idle may watch for word, and
/// takes none then. Does nothing with one CPU.
pub(super) fn beside_a_busy_cpu(
    test: impl FnOnce(&'static PerCpu) -> TestResult + Send + 'static,
) -> TestResult {
    let mut online = percpu::online().iter();
    let (Some(one), Some(two)) = (online.next(), online.next()) else {
        return Ok(());
    };
    let over = Arc::new(AtomicBool::new(false));
    let join = Join::new();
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
        let result = check(
            spin_until(|| runs.load(Ordering::Acquire)),
            "the other thread does not run",
        )
        .and_then(|()| percpu::get(two).ok_or("a CPU that is up has no block"))
        .and_then(test);
        over.store(true, Ordering::Release);
        result
    })?;
    join.wait(2)
}

/// Lets time pass in which an IPI would come.
fn give_time() {
    let end = time::now() + Duration::from_millis(2);
    while time::now() < end {
        spin_loop();
    }
}

/// IPIs go out once the last of those that hold them back is gone, and those
/// whose sender waits for the answer at once.
fn held_kicks() -> TestResult {
    beside_a_busy_cpu(|cpu| {
        let taken = || irq::count::kicks(cpu.id);
        let mut waits = false;
        for _ in 0..KICKS {
            let before = taken();
            let outer = smp::hold_kicks();
            let inner = smp::hold_kicks();
            smp::kick(cpu);
            drop(inner);
            give_time();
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
    })
}

/// IPIs that are gathered with interrupts on go out as one, at the end or with
/// the next interrupt.
fn gathered_kicks() -> TestResult {
    beside_a_busy_cpu(|cpu| {
        let taken = || irq::count::kicks(cpu.id);
        let mut once = false;
        for _ in 0..KICKS {
            let before = taken();
            let gathered = smp::gather_kicks();
            for _ in 0..8 {
                // As a wakeup does.
                let _held = smp::hold_kicks();
                smp::kick(cpu);
            }
            drop(gathered);
            check(spin_until(|| taken() > before), "gathered IPIs never came")?;
            give_time();
            once |= taken() == before + 1;
            let _gathered = smp::gather_kicks();
            let enabled = CurrentArch::cpu().disable_interrupts();
            smp::kick(cpu);
            let waits = smp::has_waiting_kicks();
            CurrentArch::cpu().restore_interrupts(enabled);
            check(waits, "an IPI was not put off")?;
            // The timer of this CPU comes at each tick.
            check(
                spin_until(|| !smp::has_waiting_kicks()),
                "an interrupt left an IPI waiting",
            )?;
        }
        check(once, "gathered IPIs did not go out as one")
    })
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
    struct Pass(Arc<Game>, u32);
    impl Expiry for Pass {
        fn expire(self: Arc<Self>, _: TimerKey) {
            self.0.pass(self.1);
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
                timer::arm(next, Arc::new(Pass(game.clone(), turn + 1)));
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
    struct Shoot(VirtAddr);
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
        let shoot = Arc::new(Shoot(page));
        for round in 1..=ROUNDS {
            let begun = spin_until(|| silent.load(Ordering::Acquire) == round);
            check(begun, "a pinned thread did not go on")?;
            timer::arm(time::now() + SOON, shoot.clone());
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
    let kinds = [
        (true, Also::Nothing),
        (true, Also::SeeCode),
        (false, Also::Nothing),
    ];
    for (inside, also) in kinds {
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
        tlb::barrier(tlb::Scope::User(&root), also);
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
        tlb::pause::IS_SEEN.store(began, Ordering::SeqCst);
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

/// What [`flush_left_to_host`] does to an address space that another CPU has
/// loaded.
#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy, PartialEq)]
enum Change {
    /// Puts another page in the place of one.
    Remap,
    /// Orders what the CPUs do that run in it.
    Barrier,
    /// Flushes a page of the kernel.
    Kernel,
    /// Has its tables given back.
    Clear,
}

/// Taking a page from a program does not wait for a CPU that the host has off
/// its own, but has the host flush that one's TLB, so that the program reads
/// what is mapped there by then. A CPU that is back is waited for, and so is
/// one that is off if it has to do more than flush the program's pages.
#[cfg(target_arch = "x86_64")]
fn flush_left_to_host() -> TestResult {
    /// In a virtual machine the host may take the CPU while a round says that
    /// it did, or that it did not. That round shows nothing. A host that is busy
    /// may do so for a while, so the rounds after the first ones have a break
    /// between them.
    const TRIES: usize = 1000;
    const AT_ONCE: usize = 20;
    const BREAK: Duration = Duration::from_millis(5);
    plant::areas();
    for (is_off, change) in [
        (true, Change::Remap),
        (false, Change::Remap),
        (true, Change::Barrier),
        (true, Change::Kernel),
        (true, Change::Clear),
    ] {
        let mut shown = false;
        for number in 1..=TRIES {
            shown = change_beside(is_off, change)?;
            if shown {
                break;
            }
            if number >= AT_ONCE {
                sched::sleep(BREAK);
            }
        }
        check(shown, "the host took the other CPU in every round")?;
    }
    Ok(())
}

/// One round of [`flush_left_to_host`], which returns whether it showed
/// anything.
#[cfg(target_arch = "x86_64")]
fn change_beside(is_off: bool, change: Change) -> Result<bool, &'static str> {
    /// How long the other CPU gives no answer.
    const SILENT: Duration = Duration::from_micros(500);
    // This thread may have moved when it last waited.
    let me = percpu::this().id;
    let mut others = percpu::online().iter().filter(|&cpu| cpu != me);
    let Some(other) = others.find(|&cpu| plant::flushes(cpu)) else {
        return Ok(true);
    };
    let is_left = is_off && change == Change::Remap;
    let mut space = AddressSpace::new().map_err(|_| "no address space")?;
    let root = space.root().clone();
    let page = map_word(&mut space, Placement::Anywhere, OLD)?;
    let space = Arc::new(SpinLock::new(space));
    let step = Arc::new(AtomicUsize::new(0));
    const READY: usize = 1;
    const BEGUN: usize = 2;
    const DONE: usize = 3;
    let answers = Arc::new(AtomicBool::new(false));
    let shown = Arc::new(AtomicBool::new(false));
    let join = Join::new();
    let (its_space, its_step) = (space.clone(), step.clone());
    let (its_answers, its_shown) = (answers.clone(), shown.clone());
    let its_root = root.clone();
    join.spawn_on(only(other), move || {
        let read = || {
            let mut word = [0; size_of::<u64>()];
            its_root.activate();
            uaccess::copy_from_user_in(&mut its_space.lock(), page.as_u64(), &mut word);
            u64::from_ne_bytes(word)
        };
        let before = read();
        let interrupts = CurrentArch::cpu().disable_interrupts();
        its_root.activate();
        let stolen = plant::total(other);
        plant::off(is_off);
        its_step.store(READY, Ordering::Release);
        spin_until(|| its_step.load(Ordering::Acquire) >= BEGUN);
        let until = time::now() + SILENT;
        while its_step.load(Ordering::Acquire) != DONE && time::now() < until {
            spin_loop();
        }
        its_answers.store(true, Ordering::Release);
        let was_asked = plant::off(false);
        let is_shown = plant::total(other) == stolen;
        its_shown.store(is_shown, Ordering::Release);
        CurrentArch::cpu().restore_interrupts(interrupts);
        let ended = spin_until(|| its_step.load(Ordering::Acquire) == DONE);
        let after = match change {
            Change::Remap if ended => read(),
            _ => NEW,
        };
        tlb::deactivate();
        check(ended, "a change never got its answers")?;
        check(before == OLD, "the page read wrong before it was unmapped")?;
        check(
            after == NEW,
            "a program read a page through what its CPU kept",
        )?;
        check(
            !is_shown || was_asked == is_left,
            "the host is not asked for a flush just when nobody else is",
        )
    })?;
    let ready = spin_until(|| step.load(Ordering::Acquire) == READY);
    step.store(BEGUN, Ordering::Release);
    let mut changed = Ok(());
    let has_waited = match change {
        Change::Remap => {
            let mut space = space.lock();
            changed = space.unmap(page, PAGE_SIZE).map_err(|_| "munmap failed");
            let has_waited = answers.load(Ordering::Acquire);
            changed = changed
                .and_then(|()| map_word(&mut space, Placement::Fixed(page), NEW).map(|_| ()));
            has_waited
        }
        Change::Barrier => {
            tlb::barrier(tlb::Scope::User(&root), Also::Nothing);
            answers.load(Ordering::Acquire)
        }
        Change::Kernel => {
            tlb::flush_page(tlb::Scope::Kernel, VirtAddr::new(Arc::as_ptr(&step) as u64));
            answers.load(Ordering::Acquire)
        }
        Change::Clear => {
            space.lock().clear();
            answers.load(Ordering::Acquire)
        }
    };
    step.store(DONE, Ordering::Release);
    join.wait(1)?;
    check(ready, "a pinned thread did not start")?;
    changed?;
    if !shown.load(Ordering::Acquire) {
        return Ok(false);
    }
    check(
        !(is_left && has_waited),
        "a change waited for a CPU that is off its host",
    )?;
    check(
        is_left || has_waited,
        "a change did not wait for a CPU that has to answer",
    )?;
    Ok(true)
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

/// Threads on the CPUs `cpus` alone that never sleep, and how to end them.
struct Crowd {
    join: Arc<Join>,
    over: Arc<AtomicBool>,
    count: usize,
}

impl Crowd {
    fn new(count: usize, cpus: CpuSet) -> Result<Crowd, &'static str> {
        let (join, over) = (Join::new(), Arc::new(AtomicBool::new(false)));
        for _ in 0..count {
            let ends = over.clone();
            let spawned = join.spawn_on(cpus, move || {
                while !ends.load(Ordering::Acquire) {
                    sched::yield_now();
                }
                Ok(())
            });
            if let Err(why) = spawned {
                over.store(true, Ordering::Release);
                return Err(why);
            }
        }
        Ok(Crowd { join, over, count })
    }

    fn end(self) -> TestResult {
        self.over.store(true, Ordering::Release);
        self.join.wait(self.count)
    }
}

/// CPUs that switch between threads which may run on them alone wake no idle one
/// for those. Once another CPU may have one of them, it takes that one at its
/// first look, however many wait there that it may not have.
fn bound_tasks() -> TestResult {
    const SWITCHES: u64 = 2000;
    const ROUNDS: usize = 20;
    /// Long enough for emulated CPUs of a busy host, as only counts matter.
    const LONGEST: Duration = Duration::from_secs(10);
    let online: Vec<usize> = percpu::online().iter().collect();
    for (busy, count) in [(1, 50), (2, 300)] {
        let Some((busy, idle)) = online.split_at_checked(busy).filter(|it| !it.1.is_empty()) else {
            continue;
        };
        let cpus = |some: &[usize]| CpuSet(some.iter().fold(0, |all, cpu| all | 1 << cpu));
        let kicks = || {
            let of = |&cpu: &usize| sched::KICKS[cpu].load(Ordering::Relaxed);
            busy.iter().map(of).sum::<u64>()
        };
        let switches = || {
            let of = |&cpu: &usize| percpu::get(cpu).map_or(0, sched::context_switches);
            busy.iter().map(of).sum::<u64>()
        };
        let (first, others) = (busy[0], cpus(idle));
        // The test keeps its CPU while it waits for the busy ones, so it goes to
        // another first.
        sched::set_affinity(&sched::current(), others);
        sched::yield_now();
        let crowd = Crowd::new(count, cpus(busy));
        let join = Join::new();
        let looks = (idle.len() * ROUNDS) as u64;
        let test = || -> TestResult {
            let before = (kicks(), switches());
            check(
                comes_within(LONGEST, || switches() - before.1 >= SWITCHES),
                "the CPUs do not switch",
            )?;
            let (woken, switched) = (kicks() - before.0, switches() - before.1);
            kprintln!("bound_tasks: {switched} switches of {count} threads woke {woken} CPUs");
            // A thread of the kernel that wakes here meanwhile may go elsewhere.
            check(
                woken * 100 <= switched,
                "a CPU woke idle ones for threads that they may not run",
            )?;
            let before = kicks();
            for round in 1..=ROUNDS {
                let task = join.spawn_on(only(first), move || {
                    // Until it is elsewhere.
                    let moved = comes_within(LONGEST, || {
                        sched::yield_now();
                        percpu::this().id != first
                    });
                    check(moved, "a thread that may go elsewhere was left waiting")
                })?;
                sched::set_affinity(&task, others);
                join.wait(round)?;
            }
            // Each idle CPU is woken once at most before the thread has gone. The
            // rest is for those of the kernel.
            let woken = kicks() - before;
            kprintln!("bound_tasks: {ROUNDS} threads left {count} others after {woken} wakeups");
            check(
                woken <= 2 * looks,
                "an idle CPU did not find the thread that it may run",
            )
        };
        let tested = crowd.and_then(|crowd| {
            let tested = test();
            crowd.end()?;
            tested
        });
        sched::set_affinity(&sched::current(), CpuSet::ALL);
        tested?;
    }
    Ok(())
}

/// An idle CPU that is told once of a thread finds it behind many that it may
/// not run, as the CPU that they wait for does not switch and tells it nothing
/// more.
fn behind_bound_tasks() -> TestResult {
    const MANY: usize = 2000;
    let me = percpu::this().id;
    if percpu::online().len() < 2 {
        return Ok(());
    }
    let (join, moved) = (Join::new(), Arc::new(AtomicBool::new(false)));
    // This thread keeps the CPU, so all of them wait. The first one is the next
    // to run, so it is looked at last.
    let runs = moved.clone();
    let first = join.spawn_on(only(me), move || {
        runs.store(percpu::this().id != me, Ordering::Release);
        Ok(())
    })?;
    for _ in 1..MANY {
        join.spawn_on(only(me), || Ok(()))?;
    }
    sched::set_affinity(&first, CpuSet::ALL);
    let found = comes_within(Duration::from_secs(1), || moved.load(Ordering::Acquire));
    join.wait(MANY)?;
    check(
        found,
        "a thread stayed behind others that are bound to a busy CPU",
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
