//! One event, and the group that it goes on and off with.

use alloc::{
    boxed::Box,
    sync::{Arc, Weak},
    vec,
    vec::Vec,
};
use core::{
    mem, ptr,
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
};

use ::perf::{
    record::{field, Origin, Sample},
    Attr, Flags, Format, Occurs, Pace, Reading, Software, Tally, Value, Wakeup,
};
use abi::Errno;
use vfs::PollEvents;

use super::{
    output::{Output, Writer},
    sample::{Calls, Moment, DEEPEST},
    watched::Whose,
    OF_FAULTS, OF_RECORDS, SHARES, WHOLE,
};
use crate::{
    arch::{TrapFrame, UserFrame as _},
    mm::asked,
    namespace::PidNs,
    percpu,
    poll::Head,
    process::work::DropInTask,
    sched::{
        self,
        timer::{self, Expiry, TimerKey},
        Task,
    },
    sync::{IrqSpinLock, SpinLock},
    time::{self, Instant},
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
    /// Where its records go.
    output: IrqSpinLock<Option<Arc<Output>>>,
    /// The records that found no room there.
    lost: AtomicU64,
    /// The samples until the event goes off, or 0 if it does not.
    limit: AtomicU32,
    /// The samples since whoever waits was last told, if that goes by samples.
    untold: AtomicU32,
    /// How many threads it is for.
    threads: AtomicUsize,
    /// It is for a thread, and there is none any more.
    is_over: AtomicBool,
    /// Of what a timer is about to tell, the bits of [`news`].
    news: AtomicU32,
    /// Who waits for records, and who gets a signal for each sample.
    pub(super) readers: Arc<Head>,
    pub(super) signals: Arc<Head>,
    /// Numbers threads as whoever opened it does.
    pids: DropInTask<PidNs>,
    me: Weak<Event>,
}

/// What one CPU counted, and when it takes a sample, on a cache line of its own.
#[repr(align(64))]
struct Counted(IrqSpinLock<Counter>);

struct Counter {
    tally: Tally,
    /// The CPU that it counts on.
    cpu: usize,
    /// When a sample is due, if the event takes any.
    pace: Option<Pace>,
    /// Of an event that samples a clock.
    beat: Option<Arc<Beat>>,
    /// The timer by which the next sample of a clock comes.
    timer: Option<TimerKey>,
}

impl Counter {
    /// Has the next sample of a clock come if the event counts here and now, on
    /// `cpu`.
    fn start(&mut self, now: u64) {
        if let (Some(pace), Some(beat), None, true) =
            (&self.pace, &self.beat, self.timer, self.tally.counts())
        {
            let at = Instant::from_nanos(now.saturating_add(pace.left()));
            self.timer = Some(timer::arm_on(self.cpu, at, beat.clone()));
        }
    }

    /// Keeps what is left of the time to the next sample.
    fn stop(&mut self, now: u64) {
        if let (Some(pace), Some(key)) = (&mut self.pace, self.timer.take()) {
            timer::cancel(key);
            pace.rest(key.deadline().as_nanos().saturating_sub(now));
        }
    }
}

/// The timer of a clock that is sampled, on one CPU.
struct Beat {
    event: Weak<Event>,
    /// Which tally it is for.
    index: usize,
}

impl Expiry for Beat {
    fn expire(self: Arc<Self>, key: TimerKey) {
        if let Some(event) = self.event.upgrade() {
            event.beat(self.index, key);
        }
    }
}

/// What there may be to tell.
mod news {
    /// There are records to read.
    pub const RECORDS: u32 = 1 << 0;
    /// There was a sample.
    pub const SAMPLE: u32 = 1 << 1;
    /// That was the last one before the event went off.
    pub const LAST: u32 = 1 << 2;
    /// No thread is left.
    pub const OVER: u32 = 1 << 3;
}

/// Tells of what happened. An event may take a sample in the middle of a task
/// switch, where nothing can be woken, so a timer does it as soon as the CPU
/// takes interrupts.
impl Expiry for Event {
    fn expire(self: Arc<Self>, key: TimerKey) {
        let from = time::now().as_nanos();
        let news = self.news.swap(0, Ordering::SeqCst);
        if news & news::RECORDS != 0 {
            let output = self.output.lock().clone();
            let events = output.map(|output| output.events()).unwrap_or_default();
            for event in events.iter().filter_map(Weak::upgrade) {
                event.readers.notify(PollEvents::IN | PollEvents::RDNORM);
            }
        }
        if news & news::OVER != 0 {
            self.readers.notify(PollEvents::HUP);
        }
        if news & news::LAST != 0 {
            self.signals.notify(PollEvents::HUP);
        } else if news & news::SAMPLE != 0 {
            self.signals.notify(PollEvents::IN);
        }
        // Many events may write to one ring, and each of them is told.
        let mut share = SHARES[percpu::this().id].0.lock();
        share.come(key.deadline().as_nanos(), from);
        share.spend(from, time::now().as_nanos());
    }
}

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
        pids: PidNs,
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
        let pace = Pace::of(&attr, what.is_clock());
        let counted = |own: &Weak<Event>, index| {
            let beat = Beat {
                event: own.clone(),
                index,
            };
            Counted(IrqSpinLock::new(Counter {
                tally: Tally::new(),
                cpu: 0,
                pace,
                beat: (pace.is_some() && what.is_clock()).then(|| Arc::new(beat)),
                timer: None,
            }))
        };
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
            tallies: (0..cpus).map(|index| counted(own, index)).collect(),
            thread: IrqSpinLock::new(match target {
                Target::Thread(task, _) => Some(Arc::downgrade(task)),
                Target::Cpu(_) => None,
            }),
            group: SpinLock::new(Group::of(own)),
            output: IrqSpinLock::new(None),
            lost: AtomicU64::new(0),
            limit: AtomicU32::new(0),
            untold: AtomicU32::new(0),
            threads: AtomicUsize::new(0),
            is_over: AtomicBool::new(false),
            news: AtomicU32::new(0),
            readers: Arc::new(Head::new()),
            signals: Arc::new(Head::new()),
            pids: pids.into(),
            me: own.clone(),
        });
        if what.counts_faults() {
            OF_FAULTS.fetch_add(1, Ordering::Relaxed);
        }
        if attr.wants_records() {
            OF_RECORDS.fetch_add(1, Ordering::Relaxed);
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

    pub(super) fn is_whole(&self) -> bool {
        self.is_whole
    }

    pub(super) fn pids(&self) -> &PidNs {
        &self.pids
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
    pub(super) fn counts(&self) -> bool {
        self.is_on.load(Ordering::SeqCst) && self.is_led.load(Ordering::SeqCst) && !self.is_closed()
    }

    pub(super) fn is_closed(&self) -> bool {
        self.is_closed.load(Ordering::SeqCst)
    }

    fn counter(&self, cpu: usize) -> &IrqSpinLock<Counter> {
        &self.tallies.get(cpu).unwrap_or(&self.tallies[0]).0
    }

    /// A thread that it is for runs on `cpu`, the calling one or one that the
    /// thread does not leave meanwhile.
    pub(super) fn arrive(&self, cpu: usize, now: u64) {
        let mut counter = self.counter(cpu).lock();
        counter.cpu = cpu;
        counter
            .tally
            .arrive(now, self.counts(), self.is_for_cpu(cpu));
        counter.start(now);
    }

    pub(super) fn leave(&self, cpu: usize, now: u64) {
        let mut counter = self.counter(cpu).lock();
        counter.tally.leave(now);
        counter.stop(now);
    }

    /// Whether it is about what happens on `cpu`.
    pub(super) fn is_for_cpu(&self, cpu: usize) -> bool {
        self.cpu.is_none_or(|own| own == cpu)
    }

    /// Counts `what`, which happens at `moment`, if it is what the event is
    /// about.
    pub(super) fn count(&self, what: Occurs, moment: &Moment<'_>) {
        if !self.what.counts(what) || !self.attr.counts(moment.is_in_kernel()) {
            return;
        }
        let due = {
            let mut counter = self.counter(moment.cpu).lock();
            let counts = counter.tally.add(1);
            let pace = counter.pace.as_mut().filter(|_| counts);
            pace.and_then(|pace| pace.pass(1, moment.now))
        };
        if let Some(period) = due {
            self.sample(moment, period);
        }
    }

    /// The timer of a clock is due, on the CPU of the tally `index`.
    fn beat(&self, index: usize, key: TimerKey) {
        let now = time::now().as_nanos();
        let cpu = percpu::this();
        let full_until = {
            let mut share = SHARES[cpu.id].0.lock();
            share.come(key.deadline().as_nanos(), now);
            share.full_until(now)
        };
        let period = {
            let mut counter = self.tallies[index].0.lock();
            if counter.timer != Some(key) {
                return;
            }
            counter.timer = None;
            if !counter.tally.counts() {
                return;
            }
            let pace = counter.pace.as_mut().expect("a clock that is sampled");
            let period = pace.pass(pace.left(), now);
            // Not later by what the interrupt took to come.
            let late = now.saturating_sub(key.deadline().as_nanos());
            let left = pace.left().saturating_sub(late);
            // Nor before there may be one.
            let least = full_until.map_or(0, |until| until.saturating_sub(now));
            pace.rest(left.max(least));
            counter.start(now);
            period
        };
        // A sample counts by itself.
        let share = &SHARES[cpu.id].0;
        share.lock().spend(now, time::now().as_nanos());
        sched::with_current(|task| {
            let moment = Moment::interrupted(cpu, task, now);
            let is_idle = self.attr.has(Flags::EXCLUDE_IDLE) && cpu.is_idle();
            if self.attr.counts(moment.is_in_kernel()) && !is_idle {
                self.sample(&moment, period.expect("a whole period went by"));
            }
        });
    }

    /// Takes the sample that is due after `period`, unless samples have had their
    /// share of the CPU.
    fn sample(&self, moment: &Moment<'_>, period: u64) {
        let share = &SHARES[moment.cpu].0;
        let from = time::now().as_nanos();
        if share.lock().full_until(from).is_some() {
            self.lost.fetch_add(1, Ordering::Relaxed);
            if let Some(output) = self.output() {
                output.lose();
            }
            return;
        }
        self.take_sample(moment, period);
        share.lock().spend(from, time::now().as_nanos());
    }

    fn take_sample(&self, moment: &Moment<'_>, period: u64) {
        let mut news = news::SAMPLE;
        let left = |left: u32| left.checked_sub(1);
        let limit = self
            .limit
            .try_update(Ordering::Relaxed, Ordering::Relaxed, left);
        if limit == Ok(1) {
            // Whoever set the limit turns it on again. The others of a group go
            // on.
            self.is_on.store(false, Ordering::SeqCst);
            self.turn();
            news |= news::LAST;
        }
        let output = self.output.lock().clone();
        if let Some(output) = output {
            if self.write_sample(&output, moment, period) {
                news |= news::RECORDS;
            }
        }
        if news != news::SAMPLE || self.signals.is_watched() {
            self.tell(news);
        }
    }

    /// Writes a record of `len` bytes that is no sample.
    pub(super) fn write_record(
        &self,
        len: usize,
        origin: &Origin,
        write: impl FnOnce(&mut Writer<'_>),
    ) {
        let Some(output) = self.output() else {
            return;
        };
        let has_trailer = self.attr.has(Flags::SAMPLE_ID_ALL);
        let lost = (origin, self.attr.sample_type, has_trailer);
        match output.write(len, lost, None, write) {
            None => {
                self.lost.fetch_add(1, Ordering::Relaxed);
            }
            Some(true) => self.tell(news::RECORDS),
            Some(false) => {}
        }
    }

    /// Returns whether whoever reads is to be told.
    fn write_sample(&self, output: &Output, moment: &Moment<'_>, period: u64) -> bool {
        let fields = self.attr.sample_type;
        let mut calls: Calls = [0; DEEPEST + 2];
        let depth = moment.chain(&self.attr, &mut calls);
        let registers = moment.registers();
        let mut taken = [0; u64::BITS as usize];
        let asked = (0..u64::BITS).filter(|number| self.attr.registers >> number & 1 != 0);
        let taken = registers
            .filter(|_| self.attr.has_field(field::REGS_USER))
            .map(|registers| {
                let count = asked
                    .zip(&mut taken)
                    .map(|(number, to)| *to = registers.sampled(number))
                    .count();
                &taken[..count]
            });
        let origin = moment.origin(&self.attr, self.id, &self.pids);
        let stack = registers.filter(|_| moment.has_memory).map(TrapFrame::sp);
        let sample = Sample {
            origin,
            misc: moment.misc(),
            ip: moment.instruction(),
            address: moment.address,
            period,
            values: &[],
            chain: &calls[..depth],
            registers: taken,
            stack: stack.map_or(0, |_| self.attr.stack as usize),
        };
        let has_trailer = self.attr.has(Flags::SAMPLE_ID_ALL);
        let len = sample.len(fields);
        let written = output.write(len, (&origin, fields, has_trailer), stack, |out| {
            sample.write(fields, out);
        });
        match (written, self.attr.wakeup) {
            (None, _) => {
                self.lost.fetch_add(1, Ordering::Relaxed);
                false
            }
            (Some(is_due), Wakeup::Bytes(_) | Wakeup::Samples(0)) => is_due,
            (Some(is_due), Wakeup::Samples(count)) => {
                let is_enough = self.untold.fetch_add(1, Ordering::Relaxed) + 1 >= count;
                if is_enough {
                    self.untold.store(0, Ordering::Relaxed);
                    output.show_all();
                }
                is_due || is_enough
            }
        }
    }

    /// Has a timer tell of `news`.
    fn tell(&self, news: u32) {
        let is_told = self.news.fetch_or(news, Ordering::SeqCst) != 0;
        if let (false, Some(event)) = (is_told, self.me.upgrade()) {
            timer::arm(time::now(), event);
        }
    }

    /// Has every CPU go by [`Event::counts`]. One that a thread comes to at the
    /// same time looks at that with the tally locked, so either before this or
    /// at what changed.
    fn turn(&self) {
        let now = time::now().as_nanos();
        for counter in &self.tallies {
            let mut counter = counter.0.lock();
            counter.tally.turn(now, self.counts());
            // The timer of one that goes off finds that out by itself.
            counter.start(now);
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
        for counter in &self.tallies {
            sum += counter.0.lock().tally.read(now);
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
            lost: self.lost.load(Ordering::Relaxed),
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

    /// One more thread has it.
    pub(super) fn gain_thread(&self) {
        self.threads.fetch_add(1, Ordering::Relaxed);
    }

    /// One less has. Whoever waits for records hears of it when that was the
    /// last one.
    pub(super) fn lose_thread(&self) {
        if self.threads.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.is_over.store(true, Ordering::SeqCst);
            self.tell(news::OVER);
        }
    }

    pub(super) fn output(&self) -> Option<Arc<Output>> {
        self.output.lock().clone()
    }

    /// Has the records go to `output` from here on.
    fn set_output(&self, output: Option<Arc<Output>>) -> Result<(), Errno> {
        let place = |output: &Option<Arc<Output>>| output.as_ref().map(Arc::as_ptr);
        if place(&output) == place(&self.output()) {
            return Ok(());
        }
        let me = self.me.upgrade();
        if let (Some(output), Some(me)) = (&output, &me) {
            output.add(me)?;
        }
        let before = mem::replace(&mut *self.output.lock(), output);
        if let Some(before) = before {
            before.remove(self);
        }
        Ok(())
    }

    /// Has the records go where those of `other` go, or nowhere.
    pub fn follow_output(&self, other: Option<&Event>) -> Result<(), Errno> {
        let Some(other) = other else {
            return self.set_output(None);
        };
        let has_same = self.attr.clock == other.attr.clock
            && self.cpu == other.cpu
            && (self.cpu.is_some() || self.is_for(other));
        let is_own = ptr::eq(self, other);
        let output = other.output().filter(|_| has_same && !is_own);
        let output = output.ok_or(Errno::EINVAL)?;
        let is_mapped = |own: Arc<Output>| own.is_made_for(self) && own.is_mapped();
        if self.output().is_some_and(is_mapped) {
            return Err(Errno::EINVAL);
        }
        self.set_output(Some(output))
    }

    /// The ring with `pages` pages for records, made if there is none.
    pub fn ring(&self, pages: usize, is_written: bool) -> Result<Arc<Output>, Errno> {
        // One for all CPUs would have several write to it at a time.
        if self.attr.has(Flags::INHERIT) && self.cpu.is_none() {
            return Err(Errno::EINVAL);
        }
        if let Some(output) = self.output().filter(|output| output.is_mapped()) {
            let is_same = output.pages().len() == 1 + pages;
            return is_same.then_some(output).ok_or(Errno::EINVAL);
        }
        let watermark = match self.attr.wakeup {
            Wakeup::Bytes(bytes) => bytes.into(),
            Wakeup::Samples(_) => 0,
        };
        let output = Arc::new(Output::new(self.id, pages, !is_written, watermark)?);
        self.set_output(Some(output.clone()))?;
        Ok(output)
    }

    /// Lets the event take `count` samples more, and turns it on.
    pub fn refresh(&self, count: u32) -> Result<(), Errno> {
        if self.attr.has(Flags::INHERIT) || !self.attr.samples() {
            return Err(Errno::EINVAL);
        }
        self.limit.fetch_add(count, Ordering::Relaxed);
        self.set_on(true);
        Ok(())
    }

    /// Takes a sample after each `rate` from here on, or `rate` in a second if
    /// the event goes by that.
    pub fn set_period(&self, rate: u64) -> Result<(), Errno> {
        let is_frequency = self.attr.has(Flags::FREQ);
        if !self.attr.samples() || rate == 0 || !is_frequency && rate >> 63 != 0 {
            return Err(Errno::EINVAL);
        }
        if is_frequency {
            super::check_rate(rate)?;
        }
        let pace = Pace::new(rate, is_frequency, self.what.is_clock());
        let now = time::now().as_nanos();
        for counter in &self.tallies {
            let mut counter = counter.0.lock();
            counter.stop(now);
            counter.pace = Some(pace);
            counter.start(now);
        }
        Ok(())
    }

    /// What there is for whoever waits.
    pub fn ready(&self) -> PollEvents {
        let Some(output) = self.output() else {
            return PollEvents::HUP;
        };
        let mut ready = PollEvents(0);
        if output.is_ready() {
            ready = ready | PollEvents::IN | PollEvents::RDNORM;
        }
        if self.is_over.load(Ordering::SeqCst) {
            ready = ready | PollEvents::HUP;
        }
        ready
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
        self.lose_thread();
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
        if self.attr.wants_records() {
            OF_RECORDS.fetch_sub(1, Ordering::Relaxed);
        }
        let _ = self.set_output(None);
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
