//! What clients have asked for, as `nfsstat` reads it from
//! `/proc/net/rpc/nfsd`.

use alloc::{sync::Arc, vec::Vec};
use core::{
    array,
    fmt::Write,
    sync::atomic::{AtomicU64, Ordering},
};

use nfs::ops::Operation;
use vfs::Result;

use super::{nodes::Content, Nfsd};
use crate::{kexec::memory::list_of, procfs::Lines};

/// Operations have numbers below this. The last one that Linux has, too, is
/// REMOVEXATTR.
const OPERATIONS: usize = 76;

/// A number that only grows.
pub struct Count(AtomicU64);

impl Count {
    const fn new() -> Count {
        Count(AtomicU64::new(0))
    }

    pub fn add(&self, more: usize) {
        self.0.fetch_add(more as u64, Ordering::Relaxed);
    }

    fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// The counts of a network namespace. They stay when the server starts again.
pub struct Counts {
    pub connections: Count,
    /// All that arrived on them.
    pub records: Count,
    /// Calls that ask whether there is anybody.
    pub pings: Count,
    pub requests: Count,
    /// Calls that say nothing which the server knows, or not who makes them.
    pub refused: Count,
    /// Requests of those to whom nothing is exported.
    pub unknown: Count,
    /// Handles of files that are gone.
    pub stale: Count,
    /// Bytes of files.
    pub read: Count,
    pub written: Count,
    operations: [Count; OPERATIONS],
}

impl Counts {
    pub fn new() -> Counts {
        Counts {
            connections: Count::new(),
            records: Count::new(),
            pings: Count::new(),
            requests: Count::new(),
            refused: Count::new(),
            unknown: Count::new(),
            stale: Count::new(),
            read: Count::new(),
            written: Count::new(),
            operations: array::from_fn(|_| Count::new()),
        }
    }

    pub fn asked(&self, operation: Operation) {
        if let Some(count) = self.operations.get(operation.0 as usize) {
            count.add(1);
        }
    }

    /// All but those of operations, in the order of a record.
    fn all_counts(&self) -> [&Count; 9] {
        let Counts {
            connections,
            records,
            pings,
            requests,
            refused,
            unknown,
            stale,
            read,
            written,
            operations: _,
        } = self;
        [
            connections,
            records,
            pings,
            requests,
            refused,
            unknown,
            stale,
            read,
            written,
        ]
    }

    pub fn all(&self) -> [u64; 9] {
        self.all_counts().map(Count::get)
    }

    /// How often each operation was asked for.
    pub fn operations(&self) -> Result<Vec<u64>> {
        let mut all = list_of(OPERATIONS)?;
        all.extend(self.operations.iter().map(Count::get));
        Ok(all)
    }

    /// Goes on from those of another kernel. What that counts and this one does
    /// not is left out.
    pub fn go_on_from(&self, all: &[u64; 9], operations: &[u64]) {
        let own = self.all_counts().into_iter().chain(&self.operations);
        let left = all.iter().chain(operations);
        own.zip(left)
            .for_each(|(own, &left)| own.0.store(left, Ordering::Relaxed));
    }

    /// The lines that Linux has. What it counts and this server has not is 0:
    /// a cache of replies that is not a session's, versions 2 and 3, UDP, and
    /// how busy the threads are.
    fn show(&self, workers: usize) -> Lines {
        let [records, connections] = [&self.records, &self.connections].map(Count::get);
        let [pings, requests] = [&self.pings, &self.requests].map(Count::get);
        let [refused, unknown] = [&self.refused, &self.unknown].map(Count::get);
        let calls = pings + requests + refused;
        let bad = refused + unknown;
        let (stale, read, written) = (self.stale.get(), self.read.get(), self.written.get());
        let mut lines = Lines::default();
        let _ = writeln!(lines, "rc 0 0 {requests}");
        let _ = writeln!(lines, "fh {stale} 0 0 0 0");
        let _ = writeln!(lines, "io {read} {written}");
        let _ = writeln!(lines, "th {workers} 0{}", " 0.000".repeat(10));
        let _ = writeln!(lines, "ra{}", " 0".repeat(12));
        let _ = writeln!(lines, "net {records} 0 {records} {connections}");
        let _ = writeln!(lines, "rpc {calls} {bad} {refused} 0 {unknown}");
        let _ = writeln!(lines, "proc4 2 {pings} {requests}");
        let _ = write!(lines, "proc4ops {OPERATIONS}");
        for count in &self.operations {
            let _ = write!(lines, " {}", count.get());
        }
        let _ = writeln!(lines, "\nwdeleg_getattr 0");
        lines
    }
}

/// The file.
pub struct Shown(pub Arc<Nfsd>);

impl Content for Shown {
    fn text(&self) -> Result<Vec<u8>> {
        let workers = self.0.server().map_or(0, |server| server.workers());
        self.0.counts.show(workers).into_bytes()
    }
}
