//! The network at rest, for the next kernel to go on with its sockets: from
//! here on nothing that comes or goes changes one, so what is written down of
//! them stays right.
//!
//! Packets under way inside this machine arrive before it. No other machine
//! knows of them, and both ends of their connections stand still here. Then
//! each link gets a mark, and what still sends finds no way out: the timers of
//! connections, whose segments get lost like any others and go out once more
//! later. The interfaces stay up and keep their addresses and routes, and if
//! this kernel goes on after all, nobody has to make anything of it.

use core::{
    sync::atomic::{fence, Ordering},
    time::Duration,
};

use crate::{
    namespace::Net,
    percpu, sched,
    time::{self, Instant},
};

/// How long the packets inside this machine may take to arrive. No program
/// sends any more, so only a loop of interfaces takes longer.
const ARRIVAL: Duration = Duration::from_millis(20);
/// How long somebody may work with a configuration in which links are open. A
/// packet takes microseconds, and the thread that has it may wait for its turn.
const WORK: Duration = Duration::from_millis(100);
/// How long to sleep between two looks.
const PAUSE: Duration = Duration::from_micros(20);

/// No packet comes in, or goes out for a socket, until it is dropped.
pub struct Quiet {
    since: Instant,
}

impl Quiet {
    /// Has the first namespace come to rest, whose programs all stand still.
    /// Says why if it does not.
    pub fn begin() -> Result<Self, &'static str> {
        const LOOP: &str = "packets keep going round in this machine";
        if !comes_true(ARRIVAL, none_under_way) {
            return Err(LOOP);
        }
        let quiet = Self { since: time::now() };
        let earlier = Net::INITIAL.close();
        if !comes_true(WORK, || earlier.strong_count() == 0) {
            return Err("something does not end its work with the network");
        }
        // What they did comes before what follows, as they let go with
        // `Release`.
        fence(Ordering::Acquire);
        // They may have left something to do at a connection.
        match comes_true(ARRIVAL, none_under_way) {
            true => Ok(quiet),
            false => Err(LOOP),
        }
    }

    pub fn since(&self) -> Instant {
        self.since
    }
}

impl Drop for Quiet {
    fn drop(&mut self) {
        Net::INITIAL.open();
    }
}

fn none_under_way() -> bool {
    let mut cpus = percpu::online().iter().filter_map(percpu::get);
    cpus.all(|cpu| cpu.backlog.is_empty())
}

fn comes_true(limit: Duration, mut it: impl FnMut() -> bool) -> bool {
    let end = time::now() + limit;
    while !it() {
        if time::now() >= end {
            return false;
        }
        sched::sleep(PAUSE);
    }
    true
}
