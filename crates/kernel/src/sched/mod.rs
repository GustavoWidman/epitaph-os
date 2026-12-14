//! Kernel threads and the per-CPU round-robin scheduler.
//!
//! Kernel code is not preempted. The timer only sets `need_resched` when a
//! time slice ends; a task switches when it blocks, yields or exits, and
//! later on its way back to user space. A task runs only on its home CPU,
//! so only that CPU pops its run queue and nothing runs a task while
//! another CPU is still switching off its stack.

mod task;
pub mod timer;
mod wait;

use alloc::{
    boxed::Box,
    collections::{BTreeMap, VecDeque},
    sync::Arc,
};
use core::{ptr, sync::atomic::Ordering, time::Duration};

pub use task::{State, Task, TaskId};
pub use wait::WaitQueue;

use crate::{
    arch::{Arch, Context, Cpu, CurrentArch, Platform, User},
    mm::{paging::MapError, stack::KernelStack},
    percpu::{self, PerCpu},
    process::Thread,
    time::{self, Instant},
};

const TIME_SLICE: Duration = Duration::from_millis(10);
const KERNEL_STACK_PAGES: usize = 8;

/// One CPU's scheduling state, under its lock in the per-CPU block.
pub(crate) struct CpuSched {
    queue: VecDeque<Arc<Task>>,
    sleepers: BTreeMap<(Instant, TaskId), Arc<Task>>,
    timers: timer::Timers,
    /// When the current task's slice ends. It matters only while another
    /// task is waiting in the queue.
    slice_end: Option<Instant>,
    idle: Option<Arc<Task>>,
    /// The task this CPU just switched away from, held until the next one
    /// runs on its own stack.
    previous: Option<Arc<Task>>,
}

impl CpuSched {
    pub(crate) const fn new() -> Self {
        Self {
            queue: VecDeque::new(),
            sleepers: BTreeMap::new(),
            timers: timer::Timers::new(),
            slice_end: None,
            idle: None,
            previous: None,
        }
    }

    fn is_idle(&self, task: *const Task) -> bool {
        self.idle
            .as_ref()
            .is_some_and(|idle| ptr::eq(Arc::as_ptr(idle), task))
    }

    fn next_deadline(&self) -> Option<Instant> {
        let slice = self.slice_end.filter(|_| !self.queue.is_empty());
        let sleeper = self.sleepers.keys().next().map(|&(deadline, _)| deadline);
        slice
            .into_iter()
            .chain(sleeper)
            .chain(self.timers.next())
            .min()
    }
}

/// Makes the thread running this the CPU's idle task. `idle` continues it.
pub fn init_cpu() {
    let cpu = percpu::this();
    let idle = Arc::new(Task::bootstrap("idle", cpu.id));
    cpu.sched.lock().idle = Some(idle.clone());
    cpu.current
        .store(Arc::into_raw(idle).cast_mut(), Ordering::Release);
}

/// The task running on this CPU.
pub fn current() -> Arc<Task> {
    let task = percpu::this().current.load(Ordering::Acquire);
    unsafe {
        Arc::increment_strong_count(task);
        Arc::from_raw(task)
    }
}

/// Starts a kernel thread on this CPU running `body`, then `exit`.
pub fn spawn(
    name: &'static str,
    body: impl FnOnce() + Send + 'static,
) -> Result<Arc<Task>, MapError> {
    spawn_task(name, None, body)
}

/// Starts a task with a user side. `body` runs in the kernel on the new
/// task and is expected to enter user mode.
pub fn spawn_user(
    name: &'static str,
    thread: Thread,
    body: impl FnOnce() + Send + 'static,
) -> Result<Arc<Task>, MapError> {
    spawn_task(name, Some(thread), body)
}

fn spawn_task(
    name: &'static str,
    thread: Option<Thread>,
    body: impl FnOnce() + Send + 'static,
) -> Result<Arc<Task>, MapError> {
    let stack = KernelStack::new(KERNEL_STACK_PAGES)?;
    let body: Box<Box<dyn FnOnce() + Send>> = Box::new(Box::new(body));
    let task = Arc::new(Task::new(
        name,
        percpu::this().id,
        stack,
        kernel_thread_entry,
        Box::into_raw(body) as usize,
        thread,
    ));
    wake(&task);
    Ok(task)
}

extern "C" fn kernel_thread_entry(body: usize) -> ! {
    finish_switch();
    CurrentArch::cpu().enable_interrupts();
    let body = unsafe { Box::from_raw(body as *mut Box<dyn FnOnce() + Send>) };
    body();
    exit()
}

/// Ends the current kernel thread.
pub fn exit() -> ! {
    current().set_state(State::Dead);
    schedule();
    unreachable!("a dead task was switched back in")
}

/// Lets every other runnable task on this CPU run once before this one
/// continues.
pub fn yield_now() {
    schedule();
}

/// Yields if the time slice has run out. The return-to-user path calls it.
pub fn reschedule_if_needed() {
    if percpu::this().need_resched.load(Ordering::Relaxed) {
        schedule();
    }
}

/// Makes a blocked task runnable. A task that is not blocked is left
/// alone, so a wakeup can arrive after the task stopped waiting; every
/// waiter re-checks what it waits for.
pub fn wake(task: &Arc<Task>) {
    let cpu = percpu::get(task.cpu()).expect("task belongs to a CPU that is not up");
    let mut sched = cpu.sched.lock();
    if wake_locked(cpu, &mut sched, task) && ptr::eq(cpu, percpu::this()) {
        // A remote CPU needs an IPI to rearm; nothing wakes remotely yet.
        CurrentArch::arm_timer(sched.next_deadline());
    }
}

/// Reports whether the task went into the run queue.
fn wake_locked(cpu: &PerCpu, sched: &mut CpuSched, task: &Arc<Task>) -> bool {
    if task.state() != State::Blocked {
        return false;
    }
    if ptr::eq(cpu.current.load(Ordering::Relaxed), Arc::as_ptr(task)) {
        // It has not switched away yet, and will not now.
        task.set_state(State::Running);
        false
    } else {
        task.set_state(State::Runnable);
        sched.queue.push_back(task.clone());
        true
    }
}

/// Marks the current task blocked; the next `schedule` switches away
/// unless a `wake` comes first.
fn prepare_to_block(task: &Task) {
    task.set_state(State::Blocked);
}

/// Undoes `prepare_to_block` when the task found its condition after all.
fn cancel_block(task: &Task) {
    let cpu = percpu::get(task.cpu()).expect("task belongs to a CPU that is not up");
    let _sched = cpu.sched.lock();
    if task.state() == State::Blocked {
        task.set_state(State::Running);
    }
}

/// Blocks the current task until `deadline` on the monotonic clock.
pub fn sleep_until(deadline: Instant) {
    let task = current();
    let key = (deadline, task.id());
    while time::now() < deadline {
        let mut sched = percpu::this().sched.lock();
        prepare_to_block(&task);
        sched.sleepers.insert(key, task.clone());
        CurrentArch::arm_timer(sched.next_deadline());
        drop(sched);
        schedule();
    }
    percpu::this().sched.lock().sleepers.remove(&key);
}

pub fn sleep(duration: Duration) {
    sleep_until(time::now() + duration);
}

/// Blocks the current task until `woken` holds, or `deadline` passes, and
/// reports whether `woken` held. A waker changes what `woken` reads, then
/// calls `wake` on the task; `woken` is checked again after the task is
/// marked blocked, so that wakeup is never lost.
pub fn sleep_until_woken(deadline: Option<Instant>, mut woken: impl FnMut() -> bool) -> bool {
    let task = current();
    let key = deadline.map(|deadline| (deadline, task.id()));
    let result = loop {
        if woken() {
            break true;
        }
        if deadline.is_some_and(|deadline| time::now() >= deadline) {
            break false;
        }
        prepare_to_block(&task);
        if let Some(key) = key {
            let mut sched = percpu::this().sched.lock();
            sched.sleepers.insert(key, task.clone());
            CurrentArch::arm_timer(sched.next_deadline());
        }
        if woken() {
            cancel_block(&task);
            break true;
        }
        schedule();
    };
    if let Some(key) = key {
        percpu::this().sched.lock().sleepers.remove(&key);
    }
    result
}

/// The timer interrupt: wakes due sleepers, runs due timers, ends the
/// slice, rearms.
pub(crate) fn on_timer_interrupt() {
    let cpu = percpu::this();
    let now = time::now();
    timer::run_due(now);
    let mut sched = cpu.sched.lock();
    while let Some(entry) = sched.sleepers.first_entry() {
        if entry.key().0 > now {
            break;
        }
        let task = entry.remove();
        wake_locked(cpu, &mut sched, &task);
    }
    if sched.slice_end.is_some_and(|end| end <= now) {
        sched.slice_end = None;
        cpu.need_resched.store(true, Ordering::Relaxed);
    }
    CurrentArch::arm_timer(sched.next_deadline());
}

/// Switches to the next task in the queue, or the idle task. What happens
/// to the current task follows its state: a running one goes to the back
/// of the queue (and keeps the CPU if the queue is empty), a blocked one
/// waits for `wake`, a dead one is reaped.
fn schedule() {
    let interrupts = CurrentArch::cpu().disable_interrupts();
    let cpu = percpu::this();
    let mut sched = cpu.sched.lock();
    cpu.need_resched.store(false, Ordering::Relaxed);

    let prev = cpu.current.load(Ordering::Relaxed);
    let prev_state = unsafe { (*prev).state() };
    if prev_state == State::Running && sched.queue.is_empty() {
        drop(sched);
        CurrentArch::cpu().restore_interrupts(interrupts);
        return;
    }
    debug_assert!(prev_state != State::Runnable);
    debug_assert!(prev_state == State::Running || !sched.is_idle(prev));

    // The CPU's reference to the current task moves to the queue (if it
    // stays runnable) and to `previous`.
    let prev = unsafe { Arc::from_raw(prev) };
    if prev_state == State::Running && !sched.is_idle(Arc::as_ptr(&prev)) {
        prev.set_state(State::Runnable);
        sched.queue.push_back(prev.clone());
    }
    let next = match sched.queue.pop_front() {
        Some(next) => next,
        None => sched.idle.clone().expect("scheduler not initialized"),
    };
    next.set_state(State::Running);
    sched.slice_end = (!sched.is_idle(Arc::as_ptr(&next))).then(|| time::now() + TIME_SLICE);
    cpu.kernel_stack_top
        .store(next.kernel_stack_top(), Ordering::Relaxed);
    CurrentArch::set_kernel_stack(&cpu.arch, next.kernel_stack_top());
    CurrentArch::arm_timer(sched.next_deadline());

    switch_user_state(&prev, &next);

    let save = prev.saved_sp();
    let next = Arc::into_raw(next);
    cpu.current.store(next.cast_mut(), Ordering::Relaxed);
    sched.previous = Some(prev);
    drop(sched);

    unsafe { CurrentArch::switch(save, *(*next).saved_sp()) };

    finish_switch();
    CurrentArch::cpu().restore_interrupts(interrupts);
}

/// Parks the user registers of `prev` and loads those of `next`, and
/// makes the CPU translate `next`'s user addresses. The kernel never
/// touches FPU, SIMD or TLS registers, so they can change before the
/// stack does.
fn switch_user_state(prev: &Task, next: &Task) {
    if let Some(thread) = prev.user() {
        unsafe { CurrentArch::save_user_context(thread.context()) };
    }
    match next.user() {
        Some(thread) => {
            unsafe { CurrentArch::restore_user_context(thread.context()) };
            thread.activate_address_space();
        }
        None => crate::mm::user::deactivate(),
    }
}

/// Runs on the new task's stack right after a switch, with interrupts
/// masked.
fn finish_switch() {
    let previous = percpu::this().sched.lock().previous.take();
    if let Some(task) = previous {
        if task.state() == State::Dead {
            task.release_stack();
        }
    }
}

/// The idle task's loop: run whatever is runnable, else sleep until an
/// interrupt makes something runnable.
pub fn idle() -> ! {
    loop {
        CurrentArch::cpu().disable_interrupts();
        if percpu::this().sched.lock().queue.is_empty() {
            CurrentArch::cpu().wait_for_interrupt();
        } else {
            schedule();
        }
    }
}
