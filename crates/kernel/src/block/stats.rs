//! Request accounting shared by the hardware queues and loop workers.

use alloc::{boxed::Box, string::String, sync::Arc};
use core::{
    fmt::Write,
    iter::successors,
    mem,
    ops::Deref,
    sync::atomic::{
        AtomicBool, AtomicU64,
        Ordering::{Acquire, Relaxed, Release},
    },
};

use ::cgroup::{
    io::{Counts, Full, Room, Table},
    Id,
};

use super::{BlockDevice, Completion, Op, PAGE_SECTORS, SECTOR_SIZE};
use crate::{cgroup::ROOT, mm, percpu, sync::IrqSpinLock, time};

/// The sectors that one CPU sent for reads and for writes, including those of
/// a loop device after detach. Discards, cache flushes and write-zeroes carry
/// no user data.
#[derive(Default)]
pub struct Paged([AtomicU64; 2]);

/// The KiB that all CPUs sent for reads and for writes.
pub fn paging() -> [u64; 2] {
    let sent = |way: usize| percpu::all().map(move |cpu| cpu.paged.0[way].load(Relaxed));
    [0, 1].map(|way| sent(way).sum::<u64>() / 2)
}

const NS_PER_MS: u64 = 1_000_000;

/// The requests of one kind that a CPU completed.
#[derive(Default)]
struct Operations {
    completed: AtomicU64,
    sectors: AtomicU64,
    nanos: AtomicU64,
    /// Counted where they are sent.
    merged: AtomicU64,
}

/// What one CPU counted. A read touches the first cache line only.
#[derive(Default)]
#[repr(C, align(64))]
struct Part {
    reads: Operations,
    /// The requests that the CPU sent: reads, and all others.
    sent: [AtomicU64; 2],
    /// Milliseconds in which the disk had requests.
    busy: AtomicU64,
    writes: Operations,
    discards: Operations,
    flushes: Operations,
    /// What each control group sent from this CPU to the whole disk. No other
    /// CPU takes the lock but to read, and when a group goes.
    groups: IrqSpinLock<Table>,
}

impl Part {
    fn operations(&self, op: Op) -> &Operations {
        match op {
            Op::Read => &self.reads,
            Op::Write | Op::WriteZeroes => &self.writes,
            Op::Discard => &self.discards,
            Op::Flush => &self.flushes,
        }
    }
}

/// The requests of a disk or a partition. Each CPU counts what it sends and
/// what it completes on lines of its own, and a reader adds them up.
///
/// A request may be sent on one CPU and complete on another, so only the sums
/// mean something. A reader stops nobody: each of its sums has all that was
/// counted before it began and nothing counted after it ended, so a sum never
/// goes back and is exact while the disk rests.
pub struct IoStats {
    parts: Box<[Part]>,
    /// The millisecond up to which `busy` says whether the disk had requests.
    stamp: AtomicU64,
    /// How many requests may have changed its first page, and how many of those
    /// have yet to end.
    starts: AtomicU64,
    starting: AtomicU64,
    /// Whether its disk or partition is gone, so that the next may have it.
    unused: AtomicBool,
    /// The one that was made before it, see [`ALL`].
    before: Option<&'static IoStats>,
}

/// The [`IoStats`] of a disk or a partition, for as long as it is there. Their
/// memory stays for the next one, so that a request may name them without
/// counting a reference on a line that all CPUs share.
pub struct Counted(&'static IoStats);

/// The last one that was made, from which `before` leads to all others.
static ALL: IrqSpinLock<Option<&'static IoStats>> = IrqSpinLock::new(None);

impl Default for Counted {
    fn default() -> Self {
        let last = *ALL.lock();
        if let Some(stats) = successors(last, |stats| stats.before).find(|stats| stats.take()) {
            stats.clear();
            return Self(stats);
        }
        let cpus = percpu::all().count();
        let stats = Box::leak(Box::new(IoStats {
            parts: (0..cpus).map(|_| Part::default()).collect(),
            stamp: AtomicU64::new(0),
            starts: AtomicU64::new(0),
            starting: AtomicU64::new(0),
            unused: AtomicBool::new(false),
            before: None,
        }));
        let mut last = ALL.lock();
        stats.before = *last;
        let stats: &'static IoStats = stats;
        *last = Some(stats);
        Self(stats)
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.unused.store(true, Release);
    }
}

impl Deref for Counted {
    type Target = IoStats;

    fn deref(&self) -> &IoStats {
        self.0
    }
}

impl IoStats {
    /// Takes it for another disk if nobody has it. Nobody sends requests to a
    /// disk that is gone, but it may have some to complete.
    fn take(&self) -> bool {
        if !self.unused.swap(false, Acquire) {
            return false;
        }
        let rests = self.inflight() == [0, 0];
        self.unused.store(!rests, Release);
        rests
    }

    fn clear(&self) {
        for part in &self.parts {
            for of in [&part.reads, &part.writes, &part.discards, &part.flushes] {
                for count in [&of.completed, &of.sectors, &of.nanos, &of.merged] {
                    count.store(0, Relaxed);
                }
            }
            for count in [&part.sent[0], &part.sent[1], &part.busy] {
                count.store(0, Relaxed);
            }
            let table = mem::take(&mut *part.groups.lock());
            drop(table);
        }
        for count in [&self.stamp, &self.starts, &self.starting] {
            count.store(0, Relaxed);
        }
    }

    /// The calling CPU's.
    fn part(&self) -> &Part {
        &self.parts[percpu::this().id]
    }

    fn sum(&self, count: impl Fn(&Part) -> u64) -> u64 {
        self.parts.iter().map(count).fold(0, u64::wrapping_add)
    }

    /// Counts what `group` `sent` to the disk, unless that is 0 for none. The
    /// first request of a group from a CPU needs memory for its line, and goes
    /// uncounted if there is none to spare. Where interrupts are off, nobody
    /// reclaims any for it.
    pub(crate) fn count(&self, group: Id, sent: Counts) {
        if group == 0 || sent.requests == [0; 3] {
            return;
        }
        let groups = &self.part().groups;
        let Err(Full(places)) = groups.lock().add(group, sent) else {
            return;
        };
        let Some(memory) = mm::room_if_spare(places) else {
            return;
        };
        let room = Room::of(memory);
        let mut table = groups.lock();
        let left = table.grow(room);
        // If others took all of it meanwhile, this one is not counted either.
        let _ = table.add(group, sent);
        drop(table);
        drop(left);
    }

    /// What `groups`, which are in order, sent to the disk.
    pub fn sent_by(&self, groups: &[Id]) -> Counts {
        let mut sum = Counts::default();
        for part in &self.parts {
            sum.add(part.groups.lock().sum(groups));
        }
        sum
    }

    /// Gives what `group` sent to `above`, unless that is the root, whose sums
    /// are those of the disk.
    pub fn fold(&self, group: Id, above: Id) {
        for part in &self.parts {
            let mut table = part.groups.lock();
            match above {
                ROOT => drop(table.take(group)),
                above => table.fold(group, above),
            }
        }
    }

    /// For how many groups the CPU that has the most of them has a line.
    pub fn most_groups(&self) -> usize {
        let lines = self.parts.iter().map(|part| part.groups.lock().len());
        lines.max().unwrap_or(0)
    }

    /// Drops the lines of all groups but those that `are_there`, in their order.
    /// A request may still make one for a group that goes at that moment.
    pub fn keep_groups(&self, are_there: &[Id]) {
        for part in &self.parts {
            let mut table = part.groups.lock();
            table.forget(|group| are_there.binary_search(&group).is_err());
        }
    }

    /// What the disk completed for all that sent to it.
    pub fn done(&self) -> Counts {
        let kinds = [Op::Read, Op::Write, Op::Discard];
        let total = |count: fn(&Operations) -> &AtomicU64| {
            kinds.map(|op| self.sum(|part| count(part.operations(op)).load(Relaxed)))
        };
        Counts {
            bytes: total(|of| &of.sectors).map(|sectors| sectors * SECTOR_SIZE),
            requests: total(|of| &of.completed),
        }
    }

    /// How many requests the disk is done with, whatever came of them.
    pub fn completed(&self) -> u64 {
        let done = |of: &Operations| of.completed.load(Relaxed);
        self.sum(|part| {
            let kinds = [&part.reads, &part.writes, &part.discards, &part.flushes];
            kinds.map(done).iter().sum()
        })
    }

    /// How many of them were reads and writes.
    pub fn finished(&self) -> [u64; 2] {
        [Op::Read, Op::Write].map(|op| self.sum(|part| part.operations(op).completed.load(Relaxed)))
    }

    /// How many requests were sent that may have changed its first page. `None`
    /// while one of them is under way.
    pub(super) fn starts(&self) -> Option<u64> {
        // Whoever sends one counts it here last.
        let starts = self.starts.load(Acquire);
        (self.starting.load(Acquire) == 0).then_some(starts)
    }

    /// The reads that the disk has to complete, and the other requests: no
    /// fewer than there are, and more by at most those that are sent meanwhile.
    pub fn inflight(&self) -> [u64; 2] {
        // Whoever sees that a request completed sees that it was sent.
        let completed = |of: &Operations| of.completed.load(Acquire);
        let ended = [
            self.sum(|part| completed(&part.reads)),
            self.sum(|part| {
                [&part.writes, &part.discards, &part.flushes]
                    .map(completed)
                    .into_iter()
                    .fold(0, u64::wrapping_add)
            }),
        ];
        let sent = [0, 1].map(|way| self.sum(|part| part.sent[way].load(Acquire)));
        [0, 1].map(|way| sent[way].wrapping_sub(ended[way]))
    }

    /// Counts the time up to `now` as busy if a request `ended` just now or
    /// others are under way. Those that come after the first in a millisecond
    /// do not look, so the line of the stamp and those of the other CPUs are
    /// rarely asked for.
    fn advance(&self, now: u64, ended: bool) {
        let now = now / NS_PER_MS;
        let last = self.stamp.load(Relaxed);
        if last >= now {
            return;
        }
        // Whoever sends a request moves the stamp before it counts it. If one
        // that is seen here was sent after `last`, the exchange fails, and the
        // time that the disk was idle until then is nobody's.
        let is_busy = ended || self.inflight() != [0, 0];
        let moved = self.stamp.compare_exchange(last, now, Relaxed, Relaxed);
        if moved.is_ok() && is_busy {
            self.part().busy.fetch_add(now - last, Relaxed);
        }
    }

    /// Linux's 17 fields, in 512-byte sectors and milliseconds. Weighted
    /// time includes every completed request's full duration.
    pub fn line(&self) -> String {
        self.advance(time::now().as_nanos(), false);
        let [reads, writes] = self.inflight();
        let busy = self.sum(|part| part.busy.load(Relaxed));
        let kinds = [Op::Read, Op::Write, Op::Discard, Op::Flush];
        let total = |op: Op, count: fn(&Operations) -> &AtomicU64| {
            self.sum(|part| count(part.operations(op)).load(Relaxed))
        };
        let durations = kinds.map(|op| total(op, |of| &of.nanos));
        let weighted = durations.into_iter().fold(0u64, u64::wrapping_add) / NS_PER_MS;
        let mut line = String::new();
        for (i, op) in kinds.into_iter().enumerate() {
            if i == 2 {
                let _ = write!(line, "{:8} {busy:8} {weighted:8} ", reads + writes);
            }
            let _ = write!(line, "{:8} ", total(op, |of| &of.completed));
            if i != 3 {
                let _ = write!(
                    line,
                    "{:8} {:8} ",
                    total(op, |of| &of.merged),
                    total(op, |of| &of.sectors)
                );
            }
            let _ = write!(line, "{:8}", durations[i] / NS_PER_MS);
            line.push(if i == 3 { '\n' } else { ' ' });
        }
        line
    }
}

/// One request's share of a batch. It travels with the command through
/// retries, including when a driver converts it to another command type.
pub(crate) struct Ticket {
    batch: Arc<Completion>,
    disk: &'static IoStats,
    partition: Option<&'static IoStats>,
    op: Op,
    pub(super) merges: u64,
    start: u64,
    sectors: u64,
    /// The control group that it counts for, 0 for none. Whoever carries it out
    /// with requests of another disk has those count for the same.
    pub(super) payer: Id,
    /// Whether it may change the first page of the disk, and that of the
    /// partition.
    starts: [bool; 2],
}

impl Ticket {
    /// That of a request for the `sector` of the disk and more, through
    /// `device`.
    pub(super) fn new(batch: Arc<Completion>, device: &BlockDevice, op: Op, sector: u64) -> Self {
        let changes = matches!(op, Op::Write | Op::Discard | Op::WriteZeroes);
        let starts = [0, device.start].map(|start| changes && sector < start + PAGE_SECTORS);
        Self {
            batch,
            disk: device.disk.stats.0,
            partition: match &device.stats {
                Some(stats) if op != Op::Flush => Some(stats.0),
                _ => None,
            },
            op,
            merges: 0,
            start: 0,
            sectors: 0,
            payer: 0,
            starts,
        }
    }

    fn accounts(&self) -> impl Iterator<Item = &'static IoStats> {
        core::iter::once(self.disk).chain(self.partition)
    }

    /// The accounts of those whose first page it may change.
    fn changed(&self) -> impl Iterator<Item = &'static IoStats> {
        let accounts = self.accounts().zip(self.starts);
        accounts.filter_map(|(stats, starts)| starts.then_some(stats))
    }

    /// Starts the clock. A request that `counts` is one of the machine's, and
    /// not of a disk above.
    pub(super) fn submit(&mut self, sectors: u64, counts: bool) {
        self.start = time::now().as_nanos();
        self.sectors = sectors;
        if let (Op::Read | Op::Write, true) = (self.op, counts) {
            let way = usize::from(self.op == Op::Write);
            percpu::this().paged.0[way].fetch_add(sectors, Relaxed);
        }
        for stats in self.accounts() {
            stats.advance(self.start, false);
            let part = stats.part();
            part.sent[usize::from(self.op != Op::Read)].fetch_add(1, Release);
            if self.merges != 0 {
                let merged = &part.operations(self.op).merged;
                merged.fetch_add(self.merges, Relaxed);
            }
        }
        for stats in self.changed() {
            stats.starting.fetch_add(1, Relaxed);
            stats.starts.fetch_add(1, Release);
        }
    }

    pub(crate) fn complete(&self, ok: bool) {
        let end = time::now().as_nanos();
        // Before it counts as completed, after which the counters may serve
        // another disk.
        for stats in self.changed() {
            stats.starting.fetch_sub(1, Release);
        }
        for stats in self.accounts() {
            stats.advance(end, true);
            let ops = stats.part().operations(self.op);
            ops.nanos.fetch_add(end.saturating_sub(self.start), Relaxed);
            ops.sectors.fetch_add(self.sectors, Relaxed);
            ops.completed.fetch_add(1, Release);
        }
        self.batch.complete(ok);
    }
}
