//! The servers at rest, for another kernel to go on in the place of this one:
//! no request is under way, and no answer is left that a connection has yet to
//! take.
//!
//! Programs rest already, so nobody would answer what a request waits to hear
//! of them. Its client has to ask again. A server that has nothing to do is at
//! rest at once.

use alloc::{string::String, sync::Arc, vec::Vec};
use core::{
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    time::Duration,
};

use abi::Errno;

use super::server::Server;
use crate::{
    kexec::memory::{list_of, push},
    log,
    namespace::net,
    sched::{self, WaitQueue},
    time::{self, Instant},
};

/// How long the requests may take that are under way.
const WHOLE: Duration = Duration::from_secs(5);
/// How long clients may take to make room for the answers. A connection without
/// any ends, and its client asks again on another one.
const SPARE: Duration = Duration::from_millis(100);
const LOOK: Duration = Duration::from_millis(1);

/// Where the threads of a server stand still, between two things that they do.
#[derive(Default)]
pub struct Halt {
    is_called: AtomicBool,
    /// How many threads are at something.
    busy: AtomicUsize,
    /// Those who wait for all to stand still.
    done: WaitQueue,
    /// Those who stand still.
    over: WaitQueue,
}

/// Something that a thread does.
pub struct Work<'a>(&'a Halt);

impl Halt {
    /// `None` if there is a halt. Whoever calls one sees the work, or it sees
    /// the halt.
    pub fn work(&self) -> Option<Work<'_>> {
        self.busy.fetch_add(1, Ordering::SeqCst);
        let work = Work(self);
        (!self.is_called.load(Ordering::SeqCst)).then_some(work)
    }

    /// Waits for the end of a halt.
    pub fn wait_to_work(&self) -> Work<'_> {
        self.over.wait_until(|| self.work())
    }

    pub(super) fn call(&self) {
        self.is_called.store(true, Ordering::SeqCst);
    }

    /// Whether all stand still by `end`.
    fn is_kept(&self, end: Instant) -> bool {
        let is_done = || (self.busy.load(Ordering::SeqCst) == 0).then_some(());
        self.done.wait_until_deadline(Some(end), is_done).is_some()
    }

    pub(super) fn end(&self) {
        self.is_called.store(false, Ordering::SeqCst);
        self.over.wake_all();
    }
}

impl Drop for Work<'_> {
    fn drop(&mut self) {
        let is_last = self.0.busy.fetch_sub(1, Ordering::SeqCst) == 1;
        if is_last && self.0.is_called.load(Ordering::SeqCst) {
            self.0.done.wake_all();
        }
    }
}

/// All servers at rest. Dropped, it has them go on.
#[derive(Default)]
pub struct Rest(Vec<Arc<Server>>);

impl Rest {
    /// Brings all servers to rest, for programs that stand still. `EBUSY` if one
    /// does not get there, with a line for it `in_the_way`.
    pub fn begin(in_the_way: &mut String) -> Result<Rest, Errno> {
        let start = time::now();
        let all = servers()?;
        let mut rest = Rest(list_of(all.len())?);
        for server in all {
            server.call_halt();
            push(&mut rest.0, server)?;
        }
        if !rest.0.iter().all(|one| one.halt.is_kept(start + WHOLE)) {
            *in_the_way += "files: the NFS server is still at what a client asked for\n";
            return Err(Errno::EBUSY);
        }
        let end = time::now() + SPARE;
        while rest.0.iter().any(|server| server.has_answers_left()) {
            if time::now() >= end {
                rest.0.iter().for_each(|server| server.end_the_slow());
                break;
            }
            sched::sleep(LOOK);
        }
        rest.0.iter().try_for_each(|server| server.settle())?;
        if !rest.0.is_empty() {
            let us = time::now().saturating_duration_since(start).as_micros();
            log!(
                Info,
                "Epitaph has what it serves over NFS at rest after {us} us"
            );
        }
        Ok(rest)
    }
}

impl Drop for Rest {
    fn drop(&mut self) {
        self.0.iter().for_each(|server| server.end_halt());
    }
}

/// Those of all network namespaces.
fn servers() -> Result<Vec<Arc<Server>>, Errno> {
    let nets = net::all()?;
    let mut all = list_of(nets.len())?;
    for server in nets.iter().filter_map(|net| net.nfsd.get()?.server()) {
        push(&mut all, server)?;
    }
    Ok(all)
}

/// Adds a line for each program that the server has asked something and that
/// cannot answer at rest. A filesystem of this machine that is mounted from
/// itself may wait for that.
pub fn name_the_asked(in_the_way: &mut String) {
    for server in servers().into_iter().flatten() {
        for program in server.asks() {
            *in_the_way += "files: the NFS server here waits for an answer of ";
            *in_the_way += program;
            *in_the_way += ", which rests\n";
        }
    }
}
