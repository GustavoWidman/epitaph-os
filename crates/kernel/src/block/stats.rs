//! Request accounting shared by the hardware queues and loop workers.

use alloc::{string::String, sync::Arc};
use core::{
    fmt::Write,
    sync::atomic::{
        AtomicU64,
        Ordering::{Acquire, Relaxed, Release},
    },
};

use super::{BlockDevice, Completion, Op, PAGE_SECTORS};
use crate::time;

// Paging counts sectors submitted, including a loop device after detach.
// Discards, cache flushes and write-zeroes carry no user data.
static READ: AtomicU64 = AtomicU64::new(0);
static WRITTEN: AtomicU64 = AtomicU64::new(0);

pub fn paging() -> [u64; 2] {
    [&READ, &WRITTEN].map(|sectors| sectors.load(Relaxed) / 2)
}

const NS_PER_MS: u64 = 1_000_000;

#[derive(Default)]
struct Operations {
    completed: AtomicU64,
    merged: AtomicU64,
    sectors: AtomicU64,
    nanos: AtomicU64,
}

#[derive(Default)]
pub struct IoStats {
    reads: Operations,
    writes: Operations,
    discards: Operations,
    flushes: Operations,
    pending: [AtomicU64; 2],
    stamp: AtomicU64,
    busy: AtomicU64,
    /// How many requests may have changed its first page, and how many of those
    /// have yet to end.
    starts: AtomicU64,
    starting: AtomicU64,
}

impl IoStats {
    fn operations(&self, op: Op) -> &Operations {
        match op {
            Op::Read => &self.reads,
            Op::Write | Op::WriteZeroes => &self.writes,
            Op::Discard => &self.discards,
            Op::Flush => &self.flushes,
        }
    }

    pub fn inflight(&self) -> [u64; 2] {
        self.pending.each_ref().map(|n| n.load(Relaxed))
    }

    /// How many requests the disk is done with, whatever came of them.
    pub fn completed(&self) -> u64 {
        let all = [&self.reads, &self.writes, &self.discards, &self.flushes];
        all.map(|op| op.completed.load(Relaxed)).iter().sum()
    }

    /// How many of them were reads and writes.
    pub fn finished(&self) -> [u64; 2] {
        [&self.reads, &self.writes].map(|op| op.completed.load(Relaxed))
    }

    /// How many requests were sent that may have changed its first page. `None`
    /// while one of them is under way.
    pub(super) fn starts(&self) -> Option<u64> {
        // Whoever sends one counts it here last.
        let starts = self.starts.load(Acquire);
        (self.starting.load(Acquire) == 0).then_some(starts)
    }

    /// Charge each interval only once, even when several queues complete
    /// requests together. The first submission after an idle gap skips it.
    fn advance(&self, now: u64) {
        let last = self.stamp.fetch_max(now, Relaxed);
        if last < now && self.inflight() != [0, 0] {
            self.busy.fetch_add(now - last, Relaxed);
        }
    }

    /// Linux's 17 fields, in 512-byte sectors and milliseconds. Weighted
    /// time includes every completed request's full duration.
    pub fn line(&self) -> String {
        self.advance(time::now().as_nanos());
        let [reads, writes] = self.inflight();
        let busy = self.busy.load(Relaxed) / NS_PER_MS;
        let ops = [&self.reads, &self.writes, &self.discards, &self.flushes];
        let durations = ops.map(|op| op.nanos.load(Relaxed));
        let weighted = durations.into_iter().fold(0u64, u64::wrapping_add) / NS_PER_MS;
        let mut line = String::new();
        for (i, op) in ops.into_iter().enumerate() {
            if i == 2 {
                let _ = write!(line, "{:8} {busy:8} {weighted:8} ", reads + writes);
            }
            let _ = write!(line, "{:8} ", op.completed.load(Relaxed));
            if i != 3 {
                let _ = write!(
                    line,
                    "{:8} {:8} ",
                    op.merged.load(Relaxed),
                    op.sectors.load(Relaxed)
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
    disk: Arc<IoStats>,
    partition: Option<Arc<IoStats>>,
    op: Op,
    pub(super) merges: u64,
    start: u64,
    sectors: u64,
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
            disk: device.disk.stats.clone(),
            partition: (!device.is_whole() && op != Op::Flush).then(|| device.stats.clone()),
            op,
            merges: 0,
            start: 0,
            sectors: 0,
            starts,
        }
    }

    fn accounts(&self) -> impl Iterator<Item = &IoStats> {
        core::iter::once(self.disk.as_ref()).chain(self.partition.as_deref())
    }

    /// The accounts of those whose first page it may change.
    fn changed(&self) -> impl Iterator<Item = &IoStats> {
        let accounts = self.accounts().zip(self.starts);
        accounts.filter_map(|(stats, starts)| starts.then_some(stats))
    }

    fn pending<'a>(&self, stats: &'a IoStats) -> &'a AtomicU64 {
        &stats.pending[usize::from(self.op != Op::Read)]
    }

    /// Starts the clock. A request that `counts` is one of the machine's, and
    /// not of a disk above.
    pub(super) fn submit(&mut self, sectors: u64, counts: bool) {
        self.start = time::now().as_nanos();
        self.sectors = sectors;
        match self.op {
            Op::Read if counts => {
                READ.fetch_add(sectors, Relaxed);
            }
            Op::Write if counts => {
                WRITTEN.fetch_add(sectors, Relaxed);
            }
            _ => {}
        }
        for stats in self.accounts() {
            stats.advance(self.start);
            self.pending(stats).fetch_add(1, Relaxed);
            if self.merges != 0 {
                stats
                    .operations(self.op)
                    .merged
                    .fetch_add(self.merges, Relaxed);
            }
        }
        for stats in self.changed() {
            stats.starting.fetch_add(1, Relaxed);
            stats.starts.fetch_add(1, Release);
        }
    }

    pub(crate) fn complete(&self, ok: bool) {
        let end = time::now().as_nanos();
        for stats in self.accounts() {
            stats.advance(end);
            let ops = stats.operations(self.op);
            ops.nanos.fetch_add(end.saturating_sub(self.start), Relaxed);
            ops.completed.fetch_add(1, Relaxed);
            ops.sectors.fetch_add(self.sectors, Relaxed);
            self.pending(stats).fetch_sub(1, Relaxed);
        }
        for stats in self.changed() {
            stats.starting.fetch_sub(1, Release);
        }
        self.batch.complete(ok);
    }
}
