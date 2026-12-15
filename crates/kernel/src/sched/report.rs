//! What every CPU and task is doing, for whoever looks into a kernel that
//! hangs.
//!
//! The report may run in an interrupt on a machine where other CPUs never
//! let go of a lock, so it waits for none of them for long and says which
//! it could not get. A sleeping task shows the calls on its kernel stack as
//! addresses in the kernel's code, which `cargo xtask` names from the
//! kernel's symbols.

use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    fmt::{self, Write},
    ptr,
    sync::atomic::Ordering,
};

use backtrace::Text;

use super::{State, Task};
use crate::{
    arch::{Context, CurrentArch, TrapFrame},
    mm::{stack::TASK_STACK_PAGES, PAGE_SIZE},
    percpu::{self, PerCpu},
    process::{self, Held},
    sync::IrqSpinLock,
    time,
};

/// The most calls shown for one task.
const MAX_CALLS: usize = 48;

/// The kernel threads that have not ended.
static KERNEL_THREADS: IrqSpinLock<Vec<Weak<Task>>> = IrqSpinLock::new(Vec::new());

/// Has reports show the kernel thread `task`, until it ends.
pub(super) fn remember(task: &Arc<Task>) {
    KERNEL_THREADS.lock().push(Arc::downgrade(task));
}

/// Takes `task`, which ends, out of the reports.
pub(super) fn forget(task: &Task) {
    if task.user().is_none() {
        let mut threads = KERNEL_THREADS.lock();
        threads.retain(|thread| !ptr::eq(thread.as_ptr(), task));
    }
}

/// Writes a line for each CPU, then one for each task.
pub(crate) fn write(out: &mut dyn Write) -> fmt::Result {
    let now = time::now().as_nanos() / 1_000_000;
    writeln!(out, "Epitaph tasks at {}.{:03} s:", now / 1000, now % 1000)?;
    for cpu in percpu::all() {
        write_cpu(out, cpu)?;
    }
    match KERNEL_THREADS.lock_patiently() {
        Some(threads) => {
            for task in threads.iter().filter_map(Weak::upgrade) {
                write_task(out, &task)?;
            }
        }
        None => writeln!(out, "Epitaph kernel threads: their list is locked")?,
    }
    let mut pid = 0;
    loop {
        let process = match process::next_after(pid) {
            Ok(Some(process)) => process,
            Ok(None) => break,
            Err(Held) => {
                writeln!(out, "Epitaph processes: their table is locked")?;
                break;
            }
        };
        pid = process.pid();
        // The list's lock keeps every task in it alive.
        let written = process.with_threads_patiently(|threads| {
            if threads.is_empty() {
                writeln!(
                    out,
                    "Epitaph process {pid} has ended and waits for its parent"
                )?;
            }
            threads.iter().try_for_each(|task| write_task(out, task))
        });
        match written {
            Ok(result) => result?,
            Err(Held) => writeln!(out, "Epitaph process {pid}: its threads are locked")?,
        }
    }
    writeln!(out, "Epitaph tasks end")
}

fn write_cpu(out: &mut dyn Write, cpu: &PerCpu) -> fmt::Result {
    let Some(sched) = cpu.sched.lock_patiently() else {
        return writeln!(out, "Epitaph cpu {}: its scheduler is locked", cpu.id);
    };
    // SAFETY: the CPU holds a reference to its current task, which it gives
    // up only under the lock.
    let current = unsafe { &*cpu.current.load(Ordering::Relaxed) };
    writeln!(
        out,
        "Epitaph cpu {} runs task {}, {} queued, {} sleeping",
        cpu.id,
        current.id().as_u64(),
        sched.queue.len(),
        sched.sleepers.len(),
    )
}

fn write_task(out: &mut dyn Write, task: &Task) -> fmt::Result {
    write!(out, "Epitaph task {} ", task.id().as_u64())?;
    match task.user() {
        Some(thread) => write!(
            out,
            "pid {} tid {} \"{}\"",
            thread.process().pid(),
            thread.tid(),
            thread.comm().escape_ascii(),
        )?,
        None => write!(out, "\"{}\"", task.name())?,
    }
    let state = match task.state() {
        State::Running => "running",
        State::Runnable => "runnable",
        State::Blocked => "blocked",
        State::Dead => "dead",
    };
    write!(out, " {state} on cpu {}", task.cpu())?;
    let text = text();
    let mut calls = text.calls(stack(task));
    if let Some(first) = calls.next() {
        write!(out, " in")?;
        for call in core::iter::once(first).chain(calls.take(MAX_CALLS - 1)) {
            write!(out, " {call:#x}")?;
        }
    }
    writeln!(out)
}

/// The kernel's code.
fn text() -> Text<'static> {
    extern "C" {
        static __text_start: u8;
        static __text_end: u8;
    }
    let start = &raw const __text_start;
    let len = (&raw const __text_end).addr() - start.addr();
    Text {
        machine: CurrentArch::MACHINE,
        base: start.addr() as u64,
        // SAFETY: the linker script puts both around the kernel's code,
        // which stays mapped and never changes.
        bytes: unsafe { core::slice::from_raw_parts(start, len) },
    }
}

/// The words on the kernel stack of a task that is switched out, from where
/// its stack pointer was saved up; nothing for one that runs. If the task
/// is switched to meanwhile, they are a mix of old and new.
fn stack(task: &Task) -> impl Iterator<Item = u64> {
    let top = task.kernel_stack_top();
    let end = top.saturating_sub(size_of::<TrapFrame>());
    let bottom = top.saturating_sub(TASK_STACK_PAGES * PAGE_SIZE);
    // SAFETY: another CPU may be storing a new one, which a volatile read
    // takes whole.
    let saved = unsafe { ptr::read_volatile(task.saved_sp()) };
    let asleep = !task.on_cpu.load(Ordering::Acquire) && task.state() != State::Dead;
    let valid = asleep && (bottom..end).contains(&saved) && saved.is_multiple_of(8);
    let words = if valid { saved..end } else { 0..0 };
    words.step_by(8).map(|at| {
        // SAFETY: the stack stays mapped while the caller keeps the task
        // from ending, and any word of it may be read.
        unsafe { ptr::read_volatile(at as *const u64) }
    })
}
