//! What processes and threads used, which `getrusage`, `wait4` and
//! `/proc/<pid>` tell.

use core::sync::atomic::{AtomicU64, Ordering};

use abi::Errno;

use super::{Mm, Process, Thread};
use crate::{
    cgroup::Id,
    sched::{self, Split, Switches, Task},
};

/// What a process, or several, used.
#[derive(Clone, Copy, Debug, Default)]
pub struct Usage {
    pub time: Split,
    pub events: Events,
    /// The most pages that one of the processes ever had in memory.
    pub most_resident: u64,
}

impl Usage {
    /// Adds what another process used.
    pub(super) fn add(&mut self, other: Usage) {
        self.time.add(other.time);
        self.events.add(other.events);
        self.most_resident = self.most_resident.max(other.most_resident);
    }
}

/// What happened to a thread, or to several.
#[derive(Clone, Copy, Debug, Default)]
pub struct Events {
    pub faults: Faults,
    pub switches: Switches,
    pub io: Io,
}

impl Events {
    pub(super) fn add(&mut self, other: Events) {
        self.faults.minor += other.faults.minor;
        self.faults.major += other.faults.major;
        self.switches.voluntary += other.switches.voluntary;
        self.switches.involuntary += other.switches.involuntary;
        self.io.disk_read += other.io.disk_read;
        self.io.disk_written += other.io.disk_written;
        self.io.cancelled += other.io.cancelled;
        self.io.read += other.io.read;
        self.io.written += other.io.written;
        self.io.reads += other.io.reads;
        self.io.writes += other.io.writes;
    }
}

/// What went through the calls that read and write files.
#[derive(Clone, Copy, Debug, Default)]
pub struct Io {
    /// Bytes requested from block devices, including reads ahead.
    pub disk_read: u64,
    /// Pages dirtied for the first time and bytes sent by direct writes.
    pub disk_written: u64,
    /// Dirty bytes discarded by truncation or hole punching.
    pub cancelled: u64,
    /// The bytes that calls read, from whatever file.
    pub read: u64,
    pub written: u64,
    /// The calls that read.
    pub reads: u64,
    pub writes: u64,
}

/// [`Io`] of a thread, which nobody else counts.
pub(super) struct IoCounter {
    disk_read: AtomicU64,
    disk_written: AtomicU64,
    cancelled: AtomicU64,
    read: AtomicU64,
    written: AtomicU64,
    reads: AtomicU64,
    writes: AtomicU64,
}

impl IoCounter {
    pub const fn new() -> IoCounter {
        IoCounter {
            disk_read: AtomicU64::new(0),
            disk_written: AtomicU64::new(0),
            cancelled: AtomicU64::new(0),
            read: AtomicU64::new(0),
            written: AtomicU64::new(0),
            reads: AtomicU64::new(0),
            writes: AtomicU64::new(0),
        }
    }

    pub fn of(io: Io) -> IoCounter {
        // Without `..`, as whoever adds a field has to see to it here.
        let Io {
            disk_read,
            disk_written,
            cancelled,
            read,
            written,
            reads,
            writes,
        } = io;
        IoCounter {
            disk_read: AtomicU64::new(disk_read),
            disk_written: AtomicU64::new(disk_written),
            cancelled: AtomicU64::new(cancelled),
            read: AtomicU64::new(read),
            written: AtomicU64::new(written),
            reads: AtomicU64::new(reads),
            writes: AtomicU64::new(writes),
        }
    }

    fn get(&self) -> Io {
        Io {
            disk_read: self.disk_read.load(Ordering::Relaxed),
            disk_written: self.disk_written.load(Ordering::Relaxed),
            cancelled: self.cancelled.load(Ordering::Relaxed),
            read: self.read.load(Ordering::Relaxed),
            written: self.written.load(Ordering::Relaxed),
            reads: self.reads.load(Ordering::Relaxed),
            writes: self.writes.load(Ordering::Relaxed),
        }
    }
}

/// Charges disk reads to the thread submitting the batch.
pub fn count_disk_read(bytes: u64) {
    sched::with_current(|task| {
        if let Some(thread) = task.user() {
            thread.io.disk_read.fetch_add(bytes, Ordering::Relaxed);
        }
    });
}

/// The control group that a request of the calling thread counts for, or 0.
pub fn io_group() -> Id {
    sched::with_current(|task| match task.user() {
        Some(thread) => thread.process.membership().io_group(),
        None => task.io_group.load(Ordering::Relaxed),
    })
}

/// Runs `call`, in which the requests of the calling thread, one of the
/// kernel's, count for the control group `group`, or for none if that is 0.
pub fn count_io_for<R>(group: Id, call: impl FnOnce() -> R) -> R {
    let set = |group| sched::with_current(|task| task.io_group.swap(group, Ordering::Relaxed));
    let before = set(group);
    let result = call();
    set(before);
    result
}

/// Charge the writer when it creates the work, before a flusher takes it.
pub fn count_disk_write(bytes: u64, cancelled: bool) {
    if bytes != 0 {
        sched::with_current(|task| {
            if let Some(thread) = task.user() {
                let io = &thread.io;
                let counter = if cancelled {
                    &io.cancelled
                } else {
                    &io.disk_written
                };
                counter.fetch_add(bytes, Ordering::Relaxed);
            }
        });
    }
}

/// Counts a call of the calling thread and the bytes it moved.
fn count(bytes: &AtomicU64, calls: &AtomicU64, moved: &Result<u64, Errno>) {
    let add = |counter: &AtomicU64, more: u64| {
        counter.store(counter.load(Ordering::Relaxed) + more, Ordering::Relaxed);
    };
    add(bytes, moved.unwrap_or(0));
    add(calls, 1);
}

/// Counts a call of the calling thread that read, and returns its result.
pub fn count_read(result: Result<u64, Errno>) -> Result<u64, Errno> {
    sched::with_current(|task| {
        let io = &task.user().expect("a user task").io;
        count(&io.read, &io.reads, &result);
    });
    result
}

/// Counts a call of the calling thread that wrote, and returns its result.
pub fn count_write(result: Result<u64, Errno>) -> Result<u64, Errno> {
    sched::with_current(|task| {
        let io = &task.user().expect("a user task").io;
        count(&io.written, &io.writes, &result);
    });
    result
}

/// Page faults that got their page.
#[derive(Clone, Copy, Debug, Default)]
pub struct Faults {
    pub minor: u64,
    /// Those that had to wait for a page to be read.
    pub major: u64,
}

/// Lifetime totals survive the last wait for a process. Each CPU updates
/// its own pair where the same fault goes into the thread's rusage.
#[repr(align(64))]
struct CpuFaults(FaultCounter);

static FAULTS: [CpuFaults; crate::percpu::MAX_CPUS] =
    [const { CpuFaults(FaultCounter::new()) }; crate::percpu::MAX_CPUS];

pub fn faults() -> Faults {
    let mut all = Faults::default();
    for cpu in crate::percpu::all() {
        let part = FAULTS[cpu.id].0.get();
        all.minor += part.minor;
        all.major += part.major;
    }
    all
}

/// The faults of a thread, which nobody else counts.
pub(super) struct FaultCounter {
    minor: AtomicU64,
    major: AtomicU64,
}

impl FaultCounter {
    pub const fn new() -> FaultCounter {
        FaultCounter {
            minor: AtomicU64::new(0),
            major: AtomicU64::new(0),
        }
    }

    pub fn of(faults: Faults) -> FaultCounter {
        let Faults { minor, major } = faults;
        FaultCounter {
            minor: AtomicU64::new(minor),
            major: AtomicU64::new(major),
        }
    }

    pub fn count(&self, major: bool) {
        FAULTS[crate::percpu::this().id].0.record(major);
        self.record(major);
    }

    fn record(&self, major: bool) {
        let counter = match major {
            true => &self.major,
            false => &self.minor,
        };
        counter.store(counter.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
    }

    fn get(&self) -> Faults {
        Faults {
            minor: self.minor.load(Ordering::Relaxed),
            major: self.major.load(Ordering::Relaxed),
        }
    }
}

/// What happened to the thread that is `task`.
pub fn events_of(task: &Task) -> Events {
    Events {
        faults: task
            .user()
            .map(|thread| thread.faults.get())
            .unwrap_or_default(),
        switches: task.switches(),
        io: task
            .user()
            .map(|thread| thread.io.get())
            .unwrap_or_default(),
    }
}

impl Process {
    /// What the process used, without its children.
    pub fn usage(&self) -> Usage {
        let (events, mm) = self.with_threads(|threads| {
            let mut sum = self.account.ended_events();
            threads.iter().for_each(|task| sum.add(events_of(task)));
            let mut users = threads.iter().filter_map(|task| task.user());
            (sum, users.find_map(Thread::live_mm))
        });
        let resident = mm.map_or(0, |mm| mm.with(|space| space.most_resident()));
        Usage {
            time: self.cpu_time(),
            events,
            most_resident: resident.max(self.account.most_resident()),
        }
    }

    pub(super) fn usage_with_children(&self) -> Usage {
        let mut usage = self.usage();
        usage.add(self.children_usage());
        usage
    }

    /// Notes how large `mm` got, which a thread of the process lets go of.
    pub(super) fn leave_memory(&self, mm: &Mm) {
        let resident = mm.with(|space| space.most_resident());
        self.account.note_resident(resident);
    }
}

impl Thread {
    /// What the thread used, which is the one of `task`.
    pub fn usage(&self, task: &Task) -> Usage {
        Usage {
            time: self.cpu_time(task),
            events: events_of(task),
            most_resident: self.process().usage().most_resident,
        }
    }
}
