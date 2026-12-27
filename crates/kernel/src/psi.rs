//! Pressure files share one set of averages per group. The sampling thread
//! sleeps between ticks and while idle. Scheduler watches and changes to
//! the set of open triggers can both bring its deadline forward.

use alloc::{
    collections::BTreeMap,
    format,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    mem,
    ops::Bound,
    ptr,
    sync::atomic::{AtomicBool, Ordering},
};

use abi::Errno;
use cgroup::{cpu::Group as _, Id, ROOT};
use cred::{Capability, Cred};
use handover::{
    parts::{GroupPressure, PressureTrigger},
    Record, Why,
};
use pressure::{
    Averages, Kept, Line, Resource, State, States, Threshold, Totals, Trigger, Watch, PERIOD,
    STALLS,
};
use spin::Once;
use vfs::{FileOps, OpenFile, PollEvents, PollHead, Result, SleepyMutex};

use crate::{
    fs::{
        text::Text,
        written::{Left, OfGroup, Written},
    },
    mm::asked,
    percpu,
    poll::Head,
    sched::{self, pressure as source, Group, WaitQueue},
    sync::IrqSpinLock,
    time::{self, Instant},
};

static GROUPS: IrqSpinLock<BTreeMap<Id, Weak<Monitor>>> = IrqSpinLock::new(BTreeMap::new());
static CHANGED: AtomicBool = AtomicBool::new(false);
static SAMPLER: WaitQueue = WaitQueue::new();

fn changed() {
    CHANGED.store(true, Ordering::Release);
    SAMPLER.wake_one();
}

fn now() -> u64 {
    time::now().as_nanos()
}

pub fn start() {
    if !source::kept() {
        return;
    }
    machine();
    // Only this waiter consumes the scheduler latch. Registration can
    // also wake the sampler, e.g. for a stall already in progress.
    sched::spawn("psi-watch", || loop {
        source::wait(None);
        changed();
    })
    .expect("start pressure watcher");
    let sampler = sched::spawn("psi", sample).expect("start pressure sampler");
    #[cfg(feature = "ktest")]
    SAMPLES.call_once(|| sampler);
    #[cfg(not(feature = "ktest"))]
    drop(sampler);
}

#[cfg(feature = "ktest")]
static SAMPLES: Once<Arc<sched::Task>> = Once::new();

/// Has the sampler run, and wait for its next tick, on one of `cpus`.
#[cfg(feature = "ktest")]
pub fn sample_on(cpus: percpu::CpuSet) {
    if let Some(sampler) = SAMPLES.get() {
        sched::set_affinity(sampler, cpus);
        changed();
    }
}

fn sample() {
    let clock = source::clock_watch();
    let mut tick = 0;
    let mut nonidle = alloc::vec![0; percpu::all().count()];
    loop {
        let at = now();
        let due = at >= tick;
        // Arm before looking. A task arriving after the snapshot will
        // wake us, even if it has finished by the time we go to sleep.
        if due {
            clock.set(States::of(State::NonIdle));
            source::rearm(clock);
            let here = percpu::this().id;
            let mut busy = false;
            for cpu in percpu::all() {
                let current = source::read(None, cpu.id, at);
                let time = current.time(State::NonIdle);
                // Other CPUs may have finished their work between ticks.
                // On this CPU the sampler itself makes time advance.
                busy |= current.busy(cpu.id == here) || (cpu.id != here && time != nonidle[cpu.id]);
                nonidle[cpu.id] = time;
            }
            tick = if busy {
                clock.set(States::NONE);
                at + PERIOD - at % PERIOD
            } else {
                u64::MAX
            };
        } else if tick == u64::MAX {
            clock.set(States::NONE);
            tick = at + PERIOD - at % PERIOD;
        }
        let mut deadline = tick;
        let mut last = Bound::Unbounded;
        while let Some((id, group)) = group_after(last) {
            group.sample(due, &mut deadline);
            last = Bound::Excluded(id);
        }
        let until = (deadline != u64::MAX).then(|| Instant::from_nanos(deadline));
        SAMPLER.wait_until_deadline(until, || {
            CHANGED.swap(false, Ordering::Acquire).then_some(())
        });
    }
}

/// The group that comes after another by its id. The sampler goes from one to
/// the next because it takes no memory: it runs when there is none, too.
fn group_after(last: Bound<Id>) -> Option<(Id, Arc<Monitor>)> {
    let groups = GROUPS.lock();
    let mut rest = groups.range((last, Bound::Unbounded));
    rest.find_map(|(id, group)| Some((*id, group.upgrade()?)))
}

pub fn machine() -> &'static Arc<Monitor> {
    static MACHINE: Once<Arc<Monitor>> = Once::new();
    MACHINE.call_once(|| Monitor::new(ROOT, None))
}

/// Root cgroup and procfs share counters but accept different writes.
pub enum Interface {
    Proc,
    Cgroup { delegated: bool },
}

pub struct Monitor {
    group: Option<Arc<Group>>,
    enabled: AtomicBool,
    gone: AtomicBool,
    // A wait for it takes no memory.
    data: SleepyMutex<Data>,
}

struct Data {
    avg: Averages,
    // A separate cursor for privileged, high-frequency samples.
    fast: Option<Totals>,
    // Zero on registration, a deadline while stalled, or MAX while
    // waiting for this group's scheduler watch.
    next: u64,
    triggers: Vec<Registration>,
    // Where the sampler puts the signals it is about to give. It has room
    // for one of each trigger, since the sampler takes no memory.
    raised: Vec<Arc<Signal>>,
}

struct Registration {
    signal: Weak<Signal>,
    trigger: Trigger,
    fast: bool,
}

struct Signal {
    head: Arc<Head>,
    ready: AtomicBool,
}

impl Monitor {
    pub fn new(id: Id, group: Option<Arc<Group>>) -> Arc<Self> {
        let monitor = Arc::new(Self {
            group,
            enabled: AtomicBool::new(true),
            gone: AtomicBool::new(false),
            data: SleepyMutex::new(Data {
                avg: Averages::new(percpu::all().count(), now()),
                fast: None,
                next: 0,
                triggers: Vec::new(),
                raised: Vec::new(),
            }),
        });
        GROUPS.lock().insert(id, Arc::downgrade(&monitor));
        monitor
    }

    fn watch(&self) -> &Watch {
        match &self.group {
            Some(group) => group.pressure_watch(),
            None => source::machine_watch(),
        }
    }

    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    fn live(&self) -> Result<()> {
        if self.gone.load(Ordering::Acquire) || (self.group.is_some() && !self.enabled()) {
            return Err(Errno::ENODEV);
        }
        Ok(())
    }

    fn update(&self, data: &mut Data, at: u64) {
        // The machine's /proc files remain readable when the root
        // cgroup disables accounting. Leave their totals frozen too.
        if self.enabled() {
            data.avg
                .update(at, |cpu| source::read(self.group.as_deref(), cpu, at));
        }
    }

    /// Runs `work` with the data locked.
    #[cfg(feature = "ktest")]
    pub fn hold(&self, work: impl FnOnce()) {
        let _data = self.data.lock();
        work();
    }

    pub fn keep(&self, enabled: bool) -> Result<()> {
        let mut data = self.data.lock();
        if self.gone.load(Ordering::Acquire) {
            return Err(Errno::ENOENT);
        }
        if self.enabled() == enabled {
            return Ok(());
        }
        if let Some(group) = &self.group {
            source::keep(group, enabled);
        }
        if enabled {
            // The machine has no scheduler group to turn off. Skip
            // everything the machine counters accrued while disabled.
            let at = now();
            let read = |cpu| source::read(self.group.as_deref(), cpu, at);
            data.avg.resume(read);
            if let Some(fast) = &mut data.fast {
                fast.resume(read);
            }
            data.next = 0;
        } else {
            self.update(&mut data, now());
            self.watch().set(States::NONE);
        }
        self.enabled.store(enabled, Ordering::Release);
        let signals = data.signals();
        drop(data);
        if enabled {
            changed();
        } else {
            notify(signals, PollEvents::ERR | PollEvents::PRI);
        }
        Ok(())
    }

    /// What the group lost so far, for the next kernel.
    pub fn recorded(&self) -> GroupPressure {
        let mut data = self.data.lock();
        let at = now();
        self.update(&mut data, at);
        let is_measured = self.enabled();
        if let Some(fast) = data.fast.as_mut().filter(|_| is_measured) {
            fast.collect(|cpu| source::read(self.group.as_deref(), cpu, at));
        }
        let Kept {
            totals,
            sampled,
            averages,
            last,
            next,
        } = data.avg.kept();
        GroupPressure {
            is_measured,
            times: totals,
            sampled,
            averages,
            last,
            next,
            fast_times: data.fast.as_ref().map(Totals::times),
        }
    }

    /// Goes on from what the group lost under the last kernel. No task is in it
    /// and nobody has set a trigger yet.
    pub fn go_on_as(&self, left: &GroupPressure) {
        // Without `..`, as whoever adds a field has to see to it here.
        let GroupPressure {
            is_measured,
            times,
            sampled,
            averages,
            last,
            next,
            // The first trigger that needs them sees to it.
            fast_times: _,
        } = *left;
        let kept = Kept {
            totals: times,
            sampled,
            averages,
            last,
            next,
        };
        let at = now();
        let read = |cpu| source::read(self.group.as_deref(), cpu, at);
        self.data.lock().avg.go_on(kept, read);
        if let Some(group) = self.group.as_ref().filter(|_| !is_measured) {
            source::keep(group, false);
        }
        self.enabled.store(is_measured, Ordering::Release);
    }

    pub fn remove(&self, id: Id) {
        GROUPS.lock().remove(&id);
        let data = self.data.lock();
        self.gone.store(true, Ordering::Release);
        self.watch().set(States::NONE);
        let signals = data.signals();
        drop(data);
        notify(signals, PollEvents::ERR | PollEvents::PRI);
    }

    fn sample(&self, due: bool, deadline: &mut u64) {
        let mut data = self.data.lock();
        if !self.enabled() || self.gone.load(Ordering::Acquire) {
            return;
        }
        let at = now();
        if due {
            self.update(&mut data, at);
        }
        if data.triggers.is_empty() {
            return;
        }
        data.triggers.retain(|t| t.signal.strong_count() != 0);
        let mut states = States::NONE;
        let mut interval = u64::MAX;
        for t in data.triggers.iter().filter(|t| t.fast) {
            states |= States::of(t.trigger.limit.state);
            // Accept even a 1 µs window. Floor the wakeup interval at
            // 1 ms so a sub-microsecond deadline cannot spin the sampler.
            interval = interval.min(t.trigger.limit.interval().max(1_000_000));
        }
        let watch = self.watch();
        let poll =
            !states.is_empty() && (at >= data.next || (data.next == u64::MAX && watch.told()));
        if states.is_empty() {
            watch.set(States::NONE);
            data.fast = None;
            data.next = 0;
        } else if poll {
            watch.set(states);
            source::rearm(watch);
            let fast = data.fast.as_mut().expect("fast trigger");
            let held = fast.collect(|cpu| source::read(self.group.as_deref(), cpu, at));
            data.next = if held.intersects(states) {
                // While pressure persists only the timer is needed.
                watch.set(States::NONE);
                at + interval
            } else {
                u64::MAX
            };
        }
        if data.next != 0 {
            *deadline = (*deadline).min(data.next);
        }
        let mut signals = mem::take(&mut data.raised);
        let Data {
            avg,
            fast,
            triggers,
            ..
        } = &mut *data;
        for t in triggers {
            let state = t.trigger.limit.state;
            let value = if t.fast {
                fast.as_ref().expect("fast trigger").time(state)
            } else {
                avg.time(state)
            };
            let update = if t.fast { poll } else { due };
            let pending = t.trigger.pending().is_some_and(|when| at >= when);
            if (update || pending) && t.trigger.update(at, value) {
                let Some(signal) = t.signal.upgrade() else {
                    continue;
                };
                if !signal.ready.swap(true, Ordering::Release) {
                    signals.push(signal);
                }
            }
            if let Some(when) = t.trigger.pending() {
                *deadline = (*deadline).min(when);
            }
        }
        drop(data);
        for signal in signals.drain(..) {
            signal.head.notify(PollEvents::PRI);
        }
        // Who set a trigger since then made room for all of them.
        let mut data = self.data.lock();
        if data.raised.capacity() < signals.capacity() {
            data.raised = signals;
        }
    }

    pub fn open(
        self: &Arc<Self>,
        resource: Resource,
        cred: &Cred,
        interface: Interface,
        text: Text,
    ) -> Result<Arc<dyn FileOps>> {
        self.live()?;
        Ok(Arc::new(Opened {
            monitor: self.clone(),
            resource,
            text,
            interface,
            fast: cred.capable(Capability::SysResource),
            installed: AtomicBool::new(false),
            signal: Arc::new(Signal {
                head: Arc::new(Head::new()),
                ready: AtomicBool::new(false),
            }),
        }))
    }
}

impl Data {
    fn signals(&self) -> Vec<Arc<Signal>> {
        self.triggers
            .iter()
            .filter_map(|t| t.signal.upgrade())
            .collect()
    }
}

fn notify(signals: Vec<Arc<Signal>>, events: PollEvents) {
    for signal in signals {
        signal.head.notify(events);
    }
}

struct Opened {
    monitor: Arc<Monitor>,
    resource: Resource,
    text: Text,
    fast: bool,
    interface: Interface,
    installed: AtomicBool,
    signal: Arc<Signal>,
}

/// What `file` is an opening of, if it is about pressure.
pub fn written(file: &OpenFile) -> Option<Arc<dyn Written>> {
    file.ops_as::<Opened>().map(|it| it as _)
}

/// Has `file` go on with its trigger. `record` has what the triggers of the
/// group look at.
pub fn go_on_with(
    file: &OpenFile,
    left: &PressureTrigger,
    record: &Record,
) -> core::result::Result<(), Why> {
    let opened = file.ops_as::<Opened>();
    let opened = opened.ok_or(Why::Value("a file without a trigger"))?;
    let id = opened
        .monitor
        .group
        .as_ref()
        .map_or(ROOT, |group| group.id());
    let groups = &record.control_groups;
    let at = groups.binary_search_by_key(&id, |group| group.number);
    let times = at
        .ok()
        .and_then(|at| groups[at].pressure.as_ref()?.fast_times);
    opened.go_on_with(left, times)
}

impl Opened {
    /// The one that somebody set through it.
    fn trigger(&self) -> Option<PressureTrigger> {
        if !self.installed.load(Ordering::Acquire) {
            return None;
        }
        let data = self.monitor.data.lock();
        let is_own = |of: &&Registration| ptr::eq(of.signal.as_ptr(), Arc::as_ptr(&self.signal));
        let Registration { trigger, fast, .. } = data.triggers.iter().find(is_own)?;
        let Trigger {
            limit:
                Threshold {
                    state,
                    threshold,
                    window,
                },
            start,
            initial,
            previous,
            seen,
            last_growth,
            allowed,
            pending,
        } = *trigger;
        Some(PressureTrigger {
            state: state as u32,
            threshold,
            window,
            is_fast: *fast,
            start,
            initial,
            previous,
            seen,
            grown_at: last_growth,
            allowed,
            is_pending: pending,
            has_news: self.signal.ready.load(Ordering::Acquire),
        })
    }

    /// Goes on with the trigger `left`, which looks at `times` if it is one that
    /// looks often. Nobody has set one through this since.
    fn go_on_with(
        &self,
        left: &PressureTrigger,
        times: Option<[u64; STALLS]>,
    ) -> core::result::Result<(), Why> {
        // Without `..`, as whoever adds a field has to see to it here.
        let PressureTrigger {
            state,
            threshold,
            window,
            is_fast,
            start,
            initial,
            previous,
            seen,
            grown_at,
            allowed,
            is_pending,
            has_news,
        } = *left;
        let states = self.resource.states().into_iter();
        let state = states.clone().find(|own| *own as u32 == state);
        let limit = Threshold {
            state: state.ok_or(Why::Value("a trigger for something else"))?,
            threshold,
            window,
        };
        let no_memory = |_| Why::NoMemory;
        let mut data = self.monitor.data.lock();
        let room = data.triggers.len() + 1;
        asked::grow(&mut data.triggers, 1).map_err(no_memory)?;
        asked::grow(&mut data.raised, room).map_err(no_memory)?;
        if is_fast && data.fast.is_none() {
            let times = times.ok_or(Why::Value("a trigger without the times of its group"))?;
            let totals = Totals::try_new(percpu::all().count());
            let mut totals = totals.map_err(|_| Why::NoMemory)?;
            let at = now();
            let read = |cpu| source::read(self.monitor.group.as_deref(), cpu, at);
            totals.go_on(times, read);
            data.fast = Some(totals);
        }
        let lost = match &data.fast {
            Some(fast) if is_fast => fast.time(limit.state),
            _ => data.avg.time(limit.state),
        };
        data.triggers.push(Registration {
            signal: Arc::downgrade(&self.signal),
            trigger: Trigger {
                limit,
                start,
                // The last kernel may have looked once more after it wrote down
                // what the group had lost.
                initial: initial.min(lost),
                previous,
                seen: seen.min(lost),
                last_growth: grown_at,
                allowed,
                pending: is_pending,
            },
            fast: is_fast,
        });
        self.signal.ready.store(has_news, Ordering::Release);
        self.installed.store(true, Ordering::Release);
        // The sampler looks at once, which rearms the watch.
        data.next = 0;
        drop(data);
        changed();
        Ok(())
    }
}

impl Written for Opened {
    fn why_not_left(&self) -> Option<&'static str> {
        None
    }

    fn leave(&self) -> Result<Left> {
        let of_group = OfGroup {
            // All that follows from it is whether it takes a trigger.
            opener: None,
            peak: None,
            trigger: self.trigger(),
            takes_none: matches!(self.interface, Interface::Cgroup { delegated: true }),
        };
        Ok(Left {
            reading: self.text.leave()?,
            of_group: (of_group.takes_none || of_group.trigger.is_some()).then_some(of_group),
            ..Left::default()
        })
    }
}

impl FileOps for Opened {
    fn read(&self, _file: &OpenFile, buf: &mut [u8]) -> Result<usize> {
        self.read_at(0, buf)
    }

    fn write(&self, _file: &OpenFile, buf: &[u8]) -> Result<usize> {
        self.write_at(0, buf)
    }

    fn size(&self) -> Option<u64> {
        Some(0)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        self.text.read_at(offset, buf, || {
            let mut data = self.monitor.data.lock();
            self.monitor.live()?;
            self.monitor.update(&mut data, now());
            let [some, full] = self.resource.states();
            let some = data.avg.line(some);
            let full = if full == State::CpuFull && self.monitor.group.is_none() {
                Line::default()
            } else {
                data.avg.line(full)
            };
            Ok(format!("some {some}\nfull {full}\n").into_bytes())
        })
    }

    fn write_at(&self, _offset: u64, buf: &[u8]) -> Result<usize> {
        let mut data = self.monitor.data.lock();
        self.monitor.live()?;
        let input = match self.interface {
            Interface::Cgroup { delegated: true } => return Err(Errno::EPERM),
            Interface::Cgroup { delegated: false } => buf,
            // Linux psi_write copies at most 32 bytes and replaces the
            // last byte copied with NUL, even without a line terminator.
            Interface::Proc => &buf[..buf.len().min(32).saturating_sub(1)],
        };
        if self.installed.load(Ordering::Relaxed) {
            return Err(Errno::EBUSY);
        }
        let limit = Threshold::parse(self.resource, input, self.fast).ok_or(Errno::EINVAL)?;
        let room = data.triggers.len() + 1;
        asked::grow(&mut data.triggers, 1)?;
        asked::grow(&mut data.raised, room)?;
        if self.fast && data.fast.is_none() {
            let totals = Totals::try_new(percpu::all().count());
            data.fast = Some(totals.map_err(|_| Errno::ENOMEM)?);
        }
        let at = now();
        let value = if self.fast {
            if self.monitor.enabled() {
                let watch = self.monitor.watch();
                watch.set(watch.states() | States::of(limit.state));
                source::rearm(watch);
            }
            let fast = data.fast.as_mut().expect("made above");
            fast.collect(|cpu| source::read(self.monitor.group.as_deref(), cpu, at));
            fast.time(limit.state)
        } else {
            self.monitor.update(&mut data, at);
            data.avg.time(limit.state)
        };
        data.triggers.push(Registration {
            signal: Arc::downgrade(&self.signal),
            trigger: Trigger::new(limit, at, value),
            fast: self.fast,
        });
        self.installed.store(true, Ordering::Release);
        data.next = 0;
        drop(data);
        changed();
        Ok(buf.len())
    }

    fn poll(&self, _file: &OpenFile) -> PollEvents {
        let ready = PollEvents::IN | PollEvents::OUT | PollEvents::RDNORM | PollEvents::WRNORM;
        if !self.installed.load(Ordering::Acquire) || self.monitor.live().is_err() {
            ready | PollEvents::PRI | PollEvents::ERR
        } else if self.signal.ready.swap(false, Ordering::AcqRel) {
            ready | PollEvents::PRI
        } else {
            ready
        }
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(self.signal.head.clone())
    }
}
