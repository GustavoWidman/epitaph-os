//! The network at rest, for the next kernel to go on with its sockets: from
//! here on nothing that comes or goes changes one, so what is written down of
//! them stays right.
//!
//! The cards come first, as other machines may send without an end. Then the
//! packets under way inside this machine arrive, once what is sealed for
//! WireGuard is opened. No other machine knows of them, and both ends of their
//! connections stand still here. Then every other link closes as well. Each
//! gets a mark, and what still sends finds no way out: the timers of
//! connections, whose segments get lost like any others and go out once more
//! later. The interfaces stay up and keep their addresses and routes, also
//! those whose time is over: the kernel that goes on ends them, and tells
//! whoever listens. If that is this one after all, its connections ask at once
//! for what may be lost.

use alloc::{sync::Weak, vec::Vec};
use core::{
    sync::atomic::{fence, Ordering},
    time::Duration,
};

use super::{wireguard, Link};
use crate::{
    inet::{netfilter, tcp},
    kexec::memory::list_of,
    namespace::{net, NetNs},
    percpu, sched,
    time::{self, Instant},
};

/// How long the packets inside this machine may take to get fewer. No program
/// sends any more, so only a loop of interfaces keeps as many. A CPU has up to
/// `netdev_max_backlog` of them, and may share its time with a card's thread.
const FEWER: Duration = Duration::from_millis(100);
/// How long somebody may work with a configuration in which links are open. A
/// packet takes microseconds, and the thread that has it may wait for its turn.
const WORK: Duration = Duration::from_millis(100);
/// How long a namespace may take to end that nobody holds any more.
const END: Duration = Duration::from_secs(2);
/// Why the network does not come to rest if they never do.
pub const LOOP: &str = "packets keep going round in this machine";
const NO_MEMORY: &str = "there is no memory for a list of the network namespaces";
/// How long to sleep between two looks.
const PAUSE: Duration = Duration::from_micros(20);

/// No packet comes in, or goes out for a socket, until it is dropped.
pub struct Quiet {
    since: Instant,
    /// All that somebody holds, which stay for as long.
    nets: Vec<NetNs>,
}

impl Quiet {
    /// Has all namespaces come to rest, whose programs all stand still.
    /// Says why if it does not.
    pub fn begin() -> Result<Self, &'static str> {
        // The cards of one that ends come to the first one.
        if !comes_true(END, || !net::is_any_ending()) {
            return Err("a network namespace does not end");
        }
        // Whatever fails from here on opens all links again.
        let mut quiet = Self {
            since: time::now(),
            nets: net::all().map_err(|_| NO_MEMORY)?,
        };
        // The first links that close change the configuration after this.
        for net in &quiet.nets {
            net.hold_expiry();
            net.inet.groups.rest(net);
        }
        quiet.close(Link::is_of_card)?;
        all_arrive()?;
        // By `lo` packets came until now.
        quiet.since = time::now();
        quiet.close(|_| true)?;
        // What they did comes before what follows, as they let go with
        // `Release`.
        fence(Ordering::Acquire);
        // They may have left something to do at a connection.
        all_arrive()?;
        quiet.nets.iter().for_each(|net| netfilter::rest(net));
        Ok(quiet)
    }

    /// Closes the links of each namespace that `which` picks, and waits for
    /// those who may still have something come in by one.
    fn close(&self, which: impl Fn(&Link) -> bool) -> Result<(), &'static str> {
        let mut earlier: Vec<Weak<()>> = list_of(self.nets.len()).map_err(|_| NO_MEMORY)?;
        earlier.extend(self.nets.iter().map(|net| net.close(&which)));
        let are_done = || earlier.iter().all(|all| all.strong_count() == 0);
        match comes_true(WORK, are_done) {
            true => Ok(()),
            false => Err("something does not end its work with the network"),
        }
    }

    pub fn since(&self) -> Instant {
        self.since
    }
}

impl Drop for Quiet {
    fn drop(&mut self) {
        // Before anything can leave by a link.
        wireguard::stay();
        for net in &self.nets {
            net.open();
            net.release_expiry();
            net.inet.groups.go_on(net);
            netfilter::go_on(net);
            // What they sent meanwhile is lost. Their timers alone would wait
            // twice as long after each start that is given up.
            tcp::record::go_on_here(net, ::net::Instant(self.since.as_nanos()));
        }
    }
}

/// Waits until no packet goes on inside this machine, for as long as they get
/// fewer.
fn all_arrive() -> Result<(), &'static str> {
    let mut fewest = usize::MAX;
    let mut end = time::now();
    loop {
        let left = under_way();
        if left == 0 {
            return Ok(());
        }
        let now = time::now();
        if left < fewest {
            (fewest, end) = (left, now + FEWER);
        } else if now >= end {
            return Err(LOOP);
        }
        sched::sleep(PAUSE);
    }
}

/// How many packets go on inside this machine. One that comes in while they
/// are counted may be missed.
pub fn under_way() -> usize {
    let cpus = percpu::online().iter().filter_map(percpu::get);
    let arriving: usize = cpus.map(|cpu| cpu.backlog.under_way()).sum();
    arriving + wireguard::under_way()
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
