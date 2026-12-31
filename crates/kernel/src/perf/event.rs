//! One event, and the group that it goes on and off with.

use alloc::{
    boxed::Box,
    sync::{Arc, Weak},
    vec,
    vec::Vec,
};
use core::{
    mem, ptr,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};

use ::perf::{Attr, Flags, Format, Occurs, Reading, Software, Tally, Value};
use abi::Errno;

use super::{watched::Whose, OF_FAULTS, WHOLE};
use crate::{
    mm::asked,
    percpu,
    sched::Task,
    sync::{IrqSpinLock, SpinLock},
    time,
};

/// What an event is for.
pub enum Target {
    /// A thread, wherever it runs or on one CPU.
    Thread(Arc<Task>, Option<usize>),
    /// All that a CPU does.
    Cpu(usize),
}

pub struct Event {
    id: u64,
    pub(super) attr: Attr,
    what: Software,
    /// The only CPU that it counts on.
    cpu: Option<usize>,
    /// It is for all that the CPU does.
    is_whole: bool,
    /// It is on itself.
    is_on: AtomicBool,
    /// So is the first event of its group, without which none counts.
    is_led: AtomicBool,
    starts_with_exec: AtomicBool,
    is_closed: AtomicBool,
    /// What the count was when a program last set it to 0.
    reset_at: AtomicU64,
    /// What each CPU counted. Of an event for a single thread there is one, as
    /// that runs on one CPU at a time.
    tallies: Box<[Counted]>,
    /// The thread it was opened for, until that ends.
    thread: IrqSpinLock<Option<Weak<Task>>>,
    group: SpinLock<Arc<Group>>,
}

/// The tally of one CPU, on a cache line of its own.
#[repr(align(64))]
struct Counted(IrqSpinLock<Tally>);

/// Events that go on together, the first one first. Every other one counts only
/// while that is on.
struct Group(SpinLock<Vec<Weak<Event>>>);

impl Group {
    fn of(event: &Weak<Event>) -> Arc<Group> {
        Arc::new(Group(SpinLock::new(Vec::from([event.clone()]))))
    }

    /// One with room for its first event, which it has to get at once.
    fn empty() -> Arc<Group> {
        Arc::new(Group(SpinLock::new(Vec::with_capacity(1))))
    }
}

impl Event {
    /// Opens the event that `attr` asks for, in the group of `leader` if there is
    /// one.
    pub fn open(
        attr: Attr,
        what: Software,
        target: &Target,
        leader: Option<&Arc<Event>>,
    ) -> Result<Arc<Event>, Errno> {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        let cpu = match *target {
            Target::Thread(_, cpu) => cpu,
            Target::Cpu(cpu) => Some(cpu),
        };
        let cpus = match target {
            Target::Thread(..) if attr.has(Flags::INHERIT) => {
                percpu::online().iter().last().map_or(1, |last| last + 1)
            }
            _ => 1,
        };
        let tallies = (0..cpus).map(|_| Counted(IrqSpinLock::new(Tally::new())));
        let event = Arc::new_cyclic(|own| Event {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            attr,
            what,
            cpu,
            is_whole: matches!(target, Target::Cpu(_)),
            is_on: AtomicBool::new(!attr.has(Flags::DISABLED)),
            is_led: AtomicBool::new(true),
            starts_with_exec: AtomicBool::new(attr.has(Flags::ENABLE_ON_EXEC)),
            is_closed: AtomicBool::new(false),
            reset_at: AtomicU64::new(0),
            tallies: tallies.collect(),
            thread: IrqSpinLock::new(match target {
                Target::Thread(task, _) => Some(Arc::downgrade(task)),
                Target::Cpu(_) => None,
            }),
            group: SpinLock::new(Group::of(own)),
        });
        if what.counts_faults() {
            OF_FAULTS.fetch_add(1, Ordering::Relaxed);
        }
        let joined = leader.map_or(Ok(()), |leader| event.join(leader));
        let added = joined.and_then(|()| match target {
            Target::Thread(task, _) => {
                let thread = task.user().ok_or(Errno::ESRCH)?;
                thread.perf.add(Whose::Thread(task), &event)
            }
            Target::Cpu(cpu) => WHOLE[*cpu].add(Whose::Cpu(*cpu), &event),
        });
        match added {
            Ok(()) => Ok(event),
            Err(err) => {
                event.close();
                Err(err)
            }
        }
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    /// Whether `target` is what the event is for.
    fn is_for(&self, target: &Event) -> bool {
        let thread = |event: &Event| event.thread.lock().as_ref().map(Weak::as_ptr);
        (self.cpu, self.is_whole) == (target.cpu, target.is_whole) && thread(self) == thread(target)
    }

    /// Runs `f` on the events of its group.
    fn with_group<R>(&self, f: impl FnOnce(&mut Vec<Weak<Event>>) -> R) -> R {
        loop {
            let group = self.group.lock().clone();
            let mut events = group.0.lock();
            // The first event may have gone meanwhile, and each other one has a
            // group of its own since.
            if Arc::ptr_eq(&group, &self.group.lock()) {
                return f(&mut events);
            }
        }
    }

    /// Becomes part of the group that `leader` is the first of, which has to be
    /// for the same as this.
    fn join(self: &Arc<Event>, leader: &Arc<Event>) -> Result<(), Errno> {
        let alone = [Flags::PINNED, Flags::EXCLUSIVE];
        if alone.iter().any(|&flag| self.attr.has(flag))
            || self.attr.has(Flags::INHERIT) != leader.attr.has(Flags::INHERIT)
            || self.attr.clock != leader.attr.clock
            || !self.is_for(leader)
        {
            return Err(Errno::EINVAL);
        }
        let format = Format(self.attr.read_format);
        let mut count = leader.with_group(|events| events.len());
        loop {
            // The list that there will be is made without the lock. The one
            // before it goes without it, too.
            let mut list = asked::room(count + 1)?;
            let joined = leader.with_group(|events| {
                let is_first = ptr::eq(events[0].as_ptr(), Arc::as_ptr(leader));
                if !is_first || leader.is_closed() {
                    return Err(Errno::EINVAL);
                }
                count = events.len();
                let reads = [format, Format(leader.attr.read_format)];
                if reads
                    .iter()
                    .any(|format| format.size(count + 1) > Format::MOST)
                {
                    return Err(Errno::E2BIG);
                }
                if list.capacity() <= count {
                    return Ok(None);
                }
                list.append(events);
                list.push(Arc::downgrade(self));
                mem::swap(events, &mut list);
                let group = leader.group.lock().clone();
                let own = mem::replace(&mut *self.group.lock(), group);
                let is_led = leader.is_on.load(Ordering::SeqCst);
                self.is_led.store(is_led, Ordering::SeqCst);
                Ok(Some(own))
            })?;
            if joined.is_some() {
                return Ok(());
            }
        }
    }

    /// Whether what happens counts.
    fn counts(&self) -> bool {
        self.is_on.load(Ordering::SeqCst) && self.is_led.load(Ordering::SeqCst) && !self.is_closed()
    }

    pub(super) fn is_closed(&self) -> bool {
        self.is_closed.load(Ordering::SeqCst)
    }

    fn tally(&self, cpu: usize) -> &IrqSpinLock<Tally> {
        &self.tallies.get(cpu).unwrap_or(&self.tallies[0]).0
    }

    /// A thread that it is for runs on `cpu`, the calling one or one that the
    /// thread does not leave meanwhile.
    pub(super) fn arrive(&self, cpu: usize, now: u64) {
        let is_here = self.cpu.is_none_or(|own| own == cpu);
        let mut tally = self.tally(cpu).lock();
        tally.arrive(now, self.counts(), is_here);
    }

    pub(super) fn leave(&self, cpu: usize, now: u64) {
        self.tally(cpu).lock().leave(now);
    }

    /// Counts `what`, which happens on `cpu`, if it is what the event is about.
    pub(super) fn count(&self, cpu: usize, what: Occurs, in_kernel: bool) {
        if self.what.counts(what) && self.attr.counts(in_kernel) {
            self.tally(cpu).lock().add(1);
        }
    }

    /// Has every CPU go by [`Event::counts`]. One that a thread comes to at the
    /// same time looks at that with the tally locked, so either before this or
    /// at what changed.
    fn turn(&self) {
        let now = time::now().as_nanos();
        for tally in &self.tallies {
            let mut tally = tally.0.lock();
            tally.turn(now, self.counts());
        }
    }

    /// Turns the event on or off, and with the first of a group what the others
    /// count.
    pub fn set_on(&self, is_on: bool) {
        self.with_group(|events| self.set_on_in(events, is_on));
    }

    fn set_on_in(&self, events: &[Weak<Event>], is_on: bool) {
        self.is_on.store(is_on, Ordering::SeqCst);
        self.turn();
        if ptr::eq(events[0].as_ptr(), self) {
            for event in events[1..].iter().filter_map(Weak::upgrade) {
                event.is_led.store(is_on, Ordering::SeqCst);
                event.turn();
            }
        }
    }

    /// [`Event::set_on`] for every event of the group, the first one first.
    pub fn set_group_on(&self, is_on: bool) {
        self.with_group(|events| {
            for event in events.iter().filter_map(Weak::upgrade) {
                event.set_on_in(events, is_on);
            }
        });
    }

    /// Turns the event on if it was to wait for the program that its thread now
    /// runs. That happens once.
    pub(super) fn start_with_exec(&self) {
        if self.starts_with_exec.swap(false, Ordering::Relaxed) {
            self.set_on(true);
        }
    }

    /// The count starts again at 0. The times go on.
    pub fn reset(&self) {
        let count = self.sum().count;
        self.reset_at.store(count, Ordering::Relaxed);
    }

    pub fn reset_group(&self) {
        self.with_group(|events| {
            let events = events.iter().filter_map(Weak::upgrade);
            events.for_each(|event| event.reset());
        });
    }

    /// What all CPUs counted, since the event was opened.
    fn sum(&self) -> Reading {
        let now = time::now().as_nanos();
        let mut sum = Reading::default();
        for tally in &self.tallies {
            sum += tally.0.lock().read(now);
        }
        if self.what.is_clock() {
            sum.count = sum.running;
        }
        sum
    }

    fn value(&self) -> (Value, Reading) {
        let sum = self.sum();
        let value = Value {
            count: sum
                .count
                .wrapping_sub(self.reset_at.load(Ordering::Relaxed)),
            id: self.id,
            lost: 0,
        };
        (value, sum)
    }

    /// What a program that reads the event gets, in at most `room` bytes.
    pub fn read(&self, room: usize) -> Result<Vec<u8>, Errno> {
        let format = Format(self.attr.read_format);
        let (mut values, mut times) = (Vec::new(), Reading::default());
        if format.is_of_group() {
            let mut count = self.with_group(|events| events.len());
            // Nothing makes room while the group is locked.
            loop {
                values = asked::room(count)?;
                count = self.with_group(|events| {
                    if events.len() <= values.capacity() {
                        for event in events.iter().filter_map(Weak::upgrade) {
                            let (value, sum) = event.value();
                            if values.is_empty() {
                                times = sum;
                            }
                            values.push(value);
                        }
                    }
                    events.len()
                });
                if count <= values.capacity() {
                    break;
                }
            }
        } else {
            let (value, sum) = self.value();
            values.push(value);
            times = sum;
        }
        let mut out = vec![0; format.size(values.len()).min(room)];
        format.write(times, &values, &mut out)?;
        Ok(out)
    }

    /// Whether a thread that is made, one more of the same process if
    /// `is_thread`, has the event too.
    pub(super) fn is_inherited(&self, is_thread: bool) -> bool {
        self.attr.has(Flags::INHERIT)
            && (is_thread || !self.attr.has(Flags::INHERIT_THREAD))
            && !self.is_closed()
    }

    /// `task` ends. Nothing keeps it if the event was opened for it.
    pub(super) fn forget_target(&self, task: &Task) {
        let mut thread = self.thread.lock();
        let is_own = thread
            .as_ref()
            .is_some_and(|own| ptr::eq(own.as_ptr(), task));
        let gone = if is_own { thread.take() } else { None };
        drop(thread);
        drop(gone);
    }

    /// Nobody can read the event any more. It counts nothing from here on. The
    /// others of a group that it was the first of go on, each by itself.
    pub(super) fn close(self: &Arc<Event>) {
        self.is_closed.store(true, Ordering::SeqCst);
        self.turn();
        if self.what.counts_faults() {
            OF_FAULTS.fetch_sub(1, Ordering::Relaxed);
        }
        let own = Arc::as_ptr(self);
        // Each of the others gets a group of its own. No more come to one whose
        // first event is closed.
        let others = self.with_group(|events| match ptr::eq(events[0].as_ptr(), own) {
            true => events.len() - 1,
            false => 0,
        });
        let groups: Vec<_> = (0..others).map(|_| Group::empty()).collect();
        self.with_group(|events| {
            if !ptr::eq(events[0].as_ptr(), own) {
                events.retain(|event| !ptr::eq(event.as_ptr(), own));
                return;
            }
            for (weak, group) in events.drain(1..).zip(groups) {
                let Some(event) = weak.upgrade() else {
                    continue;
                };
                group.0.lock().push(weak);
                *event.group.lock() = group;
                event.is_led.store(true, Ordering::SeqCst);
                event.turn();
            }
        });
        let keeps = |event: &Arc<Event>| !Arc::ptr_eq(event, self);
        let task = self.thread.lock().as_ref().and_then(Weak::upgrade);
        match (task, self.cpu) {
            (Some(task), _) => {
                let thread = task.user().expect("an event for a user thread");
                thread.perf.retain(Whose::Thread(&task), keeps);
            }
            (None, Some(cpu)) if self.is_whole => WHOLE[cpu].retain(Whose::Cpu(cpu), keeps),
            _ => {}
        }
    }
}
