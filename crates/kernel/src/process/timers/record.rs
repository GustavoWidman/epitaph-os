//! Timers in the record of the programs that the next kernel goes on with.
//!
//! They run while the record is made. So that no signal gets lost and none comes
//! twice, a timer is read before the signals that wait: the record has a signal
//! only if its timer waited for that by then, and a timer whose signal is not
//! there sends it anew.

use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{cell::Cell, ops::Bound};

use abi::{Errno, Signal};
use handover::{
    parts::{ProcessTimer, TimerClock, TimerTells},
    sort_by_key,
};

use super::{Armed, Clock, Notify, PosixTimer, Shot, State, Table, Timers};
use crate::{
    kexec::{memory::push, programs::refused},
    process::{cputime::CpuClock, limits::SIGNALS, Pid, Process},
    sched::{timer::Slot, Task},
    sync::IrqSpinLock,
    time::{countdown, wall},
};

/// The signals that timers waited for when they were read, in order.
#[derive(Default)]
pub struct Sent(Vec<One>);

struct One {
    shot: Shot,
    /// The place of its timer among those of the record.
    timer: usize,
    is_found: Cell<bool>,
}

impl Sent {
    /// The timers of `processes`, which are in the order of their ids, and the
    /// signals that these wait for.
    pub fn with_timers(processes: &[Arc<Process>]) -> Result<(Self, Vec<ProcessTimer>), Errno> {
        let (mut sent, mut timers) = (Vec::new(), Vec::new());
        for process in processes {
            let mut last = Bound::Unbounded;
            while let Some(timer) = process.next_timer_after(&mut last) {
                let (recorded, shot) = timer.recorded(process)?;
                if let Some(shot) = shot {
                    let one = One {
                        shot,
                        timer: timers.len(),
                        is_found: Cell::new(false),
                    };
                    push(&mut sent, one)?;
                }
                push(&mut timers, recorded)?;
            }
        }
        sort_by_key(&mut sent, |one| one.shot);
        Ok((Self(sent), timers))
    }

    /// Whether a timer waits for the signal `shot`, which is in the record then.
    pub fn takes(&self, shot: Shot) -> bool {
        let at = self.0.binary_search_by_key(&shot, |one| one.shot);
        let one = at.ok().map(|at| &self.0[at]);
        one.inspect(|one| one.is_found.set(true)).is_some()
    }

    /// Has each of the `timers` whose signal nobody found send it again.
    pub fn send_the_rest_again(&self, timers: &mut [ProcessTimer]) {
        for one in self.0.iter().filter(|one| !one.is_found.get()) {
            timers[one.timer].is_unsent = true;
        }
    }
}

impl Process {
    fn next_timer_after(&self, last: &mut Bound<i32>) -> Option<Arc<PosixTimer>> {
        let table = self.timers.0.lock();
        let (&id, timer) = table.timers.range((*last, Bound::Unbounded)).next()?;
        *last = Bound::Excluded(id);
        Some(timer.clone())
    }

    /// The id from which the next timer looks for a free one.
    pub fn next_timer(&self) -> i32 {
        self.timers.0.lock().next
    }

    /// Whether a timer runs on the time of a process or a thread that is gone.
    pub fn times_the_gone(&self) -> bool {
        let mut last = Bound::Unbounded;
        while let Some(timer) = self.next_timer_after(&mut last) {
            if let Clock::Cpu(clock) = &timer.clock {
                if clock.recorded().is_none() {
                    return true;
                }
            }
        }
        false
    }

    /// Has the timers that it `arrived` with go on, one of which may have run
    /// out by now.
    pub fn go_on_with_timers(&self) {
        let mut last = Bound::Unbounded;
        while let Some(timer) = self.next_timer_after(&mut last) {
            timer.go_on();
        }
    }

    /// The timer `id` waits for the signal `shot`, which waits for the process.
    pub fn wait_for_shot(&self, id: i32, shot: Shot) {
        if let Ok(timer) = self.timer(id) {
            timer.state.lock().shot = Some(shot);
        }
    }
}

impl PosixTimer {
    /// The timer of `owner`, and the signal that it waits for.
    fn recorded(&self, owner: &Process) -> Result<(ProcessTimer, Option<Shot>), Errno> {
        // Without `..`, as whoever adds a field has to see to it here.
        let Self {
            id,
            owner: _,
            clock,
            clock_id,
            notify,
            state,
            // As it is armed anew.
            slot: _,
        } = self;
        let Notify {
            signal: heard,
            thread,
            value,
            kind,
            number,
        } = notify;
        let gone = || refused(&"a timer runs on the time of something that is gone");
        let deleted = || refused(&"a timer is deleted meanwhile");
        let state = state.lock();
        let State {
            timer,
            base,
            // It is armed anew.
            armed: _,
            shot,
            unsent,
            counted,
        } = &*state;
        let counted = counted.as_ref().ok_or_else(deleted)?;
        let recorded = ProcessTimer {
            process: owner.pid(),
            id: *id,
            counts_for: counted.uid(),
            clock: match clock {
                Clock::Realtime => TimerClock::Wall,
                Clock::Atomic => TimerClock::Atomic,
                Clock::Monotonic => TimerClock::Monotonic,
                Clock::Boottime => TimerClock::Boottime,
                Clock::Cpu(clock) => TimerClock::Cpu(clock.recorded().ok_or_else(gone)?),
            },
            named: *clock_id,
            is_relative: clock.is_walled() && !base.is_walled(),
            countdown: countdown::recorded(*timer),
            tells: match (heard, thread) {
                (None, _) => TimerTells::Nobody,
                (Some(_), None) if *kind == Notify::HELPER => TimerTells::Helper,
                (Some(_), None) => TimerTells::Process,
                (Some(_), Some((tid, task))) => match is_there(owner, *tid, task) {
                    true => TimerTells::Thread(*tid),
                    false => TimerTells::Ended(*tid),
                },
            },
            signal: *number,
            value: *value,
            is_unsent: *unsent,
        };
        Ok((recorded, *shot))
    }
}

fn is_there(owner: &Process, tid: Pid, task: &Weak<Task>) -> bool {
    let there = owner.thread(tid);
    there.is_some_and(|there| Arc::downgrade(&there).ptr_eq(task))
}

impl Clock {
    /// Whether setting the wall clock changes it.
    fn is_walled(&self) -> bool {
        matches!(self, Clock::Realtime | Clock::Atomic)
    }
}

impl Timers {
    /// None yet, and the next id is looked for from `next`.
    pub fn arrived(next: i32) -> Self {
        Self(IrqSpinLock::new(Table {
            next,
            ..Table::default()
        }))
    }
}

/// Gives `owner` the timer `left`, which does not run yet. If it runs on CPU
/// time, `time` is its clock, and if it tells a thread, `thread` is that. None
/// if there is no such clock.
pub fn arrive(
    left: &ProcessTimer,
    owner: &Arc<Process>,
    time: Option<CpuClock>,
    thread: Weak<Task>,
) -> Option<()> {
    // Without `..`, as whoever adds a field has to see to it here.
    let ProcessTimer {
        process: _,
        id,
        counts_for,
        ref clock,
        named,
        is_relative,
        ref countdown,
        ref tells,
        signal: number,
        value,
        is_unsent,
    } = *left;
    let clock = match clock {
        TimerClock::Wall => Clock::Realtime,
        TimerClock::Atomic => Clock::Atomic,
        TimerClock::Monotonic => Clock::Monotonic,
        TimerClock::Boottime => Clock::Boottime,
        TimerClock::Cpu(_) => Clock::Cpu(time?),
    };
    let heard = Some(Signal(number as u32));
    let (signal, kind, thread) = match *tells {
        TimerTells::Nobody => (None, Notify::NOBODY, None),
        TimerTells::Process => (heard, Notify::SIGNAL, None),
        TimerTells::Helper => (heard, Notify::HELPER, None),
        TimerTells::Thread(tid) => (heard, Notify::SIGNAL, Some((tid, thread))),
        TimerTells::Ended(tid) => (heard, Notify::SIGNAL, Some((tid, Weak::new()))),
    };
    let base = match is_relative {
        true => Clock::Monotonic,
        false => clock.clone(),
    };
    let is_watched = base.is_walled();
    let state = State {
        timer: countdown::arrived(countdown),
        base,
        armed: Armed::No,
        // If there is one, `wait_for_shot` says so.
        shot: None,
        unsent: is_unsent,
        counted: Some(SIGNALS.count(counts_for, u64::MAX)?),
    };
    let timer = Arc::new(PosixTimer {
        id,
        owner: Arc::downgrade(owner),
        clock,
        clock_id: named,
        notify: Notify {
            signal,
            thread,
            value,
            kind,
            number,
        },
        state: IrqSpinLock::new(state),
        slot: Slot::new(),
    });
    if is_watched {
        wall::watch(&timer);
    }
    owner.timers.0.lock().timers.insert(id, timer);
    Some(())
}
