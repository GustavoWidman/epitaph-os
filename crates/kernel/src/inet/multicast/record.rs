//! What routers and this machine told each other of multicast groups in the
//! record of the programs that the next kernel goes on with. The groups of a
//! socket are with the socket, and it joins them again.
//!
//! Routers hear once more of each group that somebody is in, which is the
//! answer to their queries as well. So what is written down is what they would
//! not hear by that: that somebody left. It goes out in the version that they
//! speak.

use alloc::vec::Vec;
use core::{net::IpAddr, time::Duration};

use abi::Errno;
use handover::{
    parts::{of_net, GroupReports, MulticastRouters, WantsLess},
    Record,
};
use net::{multicast::Router, Instant};

use super::{
    super::{
        now,
        record::{host, host_again},
    },
    Memberships,
};
use crate::{
    kexec::memory::{list_of, push},
    namespace::Net,
    sched::reschedule_if_needed,
};

/// What the interfaces of a namespace leave.
#[derive(Debug, PartialEq, Eq)]
pub struct Recorded {
    pub routers: Vec<MulticastRouters>,
    pub reports: Vec<GroupReports>,
}

/// What `net`, which has this `number`, has of the interfaces that go on.
pub fn recorded(net: &Net, number: u32) -> Result<Recorded, Errno> {
    let config = net.config();
    let goes_on = |index| config.link(index).is_some_and(|link| link.goes_on());
    let mut all = Recorded {
        routers: Vec::new(),
        reports: Vec::new(),
    };
    let groups = &net.inet.groups;
    let mut last = None;
    loop {
        let next = groups.0.lock().held.router_after(last);
        let Some((place, router)) = next else {
            break;
        };
        last = Some(place);
        if router != Router::default() && goes_on(place.0) {
            push(&mut all.routers, routers(number, place, &router))?;
        }
    }
    let mut last = None;
    loop {
        let next = groups.0.lock().held.told_after(last);
        let Some(key @ (interface, group)) = next else {
            return Ok(all);
        };
        last = Some(key);
        reschedule_if_needed();
        let less = groups.less(key)?;
        let is_last = groups.0.lock().held.is_last(key);
        if (is_last || less.is_some()) && goes_on(interface) {
            let own = GroupReports {
                net: number,
                interface,
                group: host(group),
                is_last,
                less,
            };
            push(&mut all.reports, own)?;
        }
    }
}

fn routers(net: u32, (interface, is_v6): (u32, bool), router: &Router) -> MulticastRouters {
    // Without `..`, as whoever adds a field has to see to it here.
    let Router {
        v1,
        legacy,
        robustness,
        interval,
    } = *router;
    MulticastRouters {
        net,
        interface,
        is_v6,
        oldest_until: v1.nanos(),
        older_until: legacy.nanos(),
        robustness,
        interval: interval.as_nanos() as u64,
    }
}

/// Has what goes out by the interfaces of `net`, which has this `number` in
/// `record`, be in the version of the routers there. It comes before the
/// sockets join their groups.
pub fn hear_again(record: &Record, net: &Net, number: u32) {
    let config = net.config();
    let mut state = net.inet.groups.0.lock();
    for left in of_net(&record.multicast_routers, number) {
        // Without `..`, as whoever adds a field has to see to it here.
        let MulticastRouters {
            net: _,
            interface,
            is_v6,
            oldest_until,
            older_until,
            robustness,
            interval,
        } = *left;
        let router = Router {
            v1: Instant(oldest_until),
            legacy: Instant(older_until),
            robustness,
            interval: Duration::from_nanos(interval),
        };
        // A card may be gone.
        if config.link(interface).is_some() {
            state.held.hear_again((interface, is_v6), router);
        }
    }
}

/// Has routers told of the groups that somebody left, once the sockets are in
/// theirs again.
pub fn tell_again(record: &Record, net: &Net, number: u32) {
    let config = net.config();
    for left in of_net(&record.group_reports, number) {
        // Without `..`, as whoever adds a field has to see to it here.
        let GroupReports {
            net: _,
            interface,
            group,
            is_last,
            less,
        } = left;
        if config.link(*interface).is_none() {
            continue;
        }
        let less = less.as_ref().map(|WantsLess { repeats, sources }| {
            let sources: Vec<IpAddr> = sources.iter().map(host_again).collect();
            (*repeats, sources)
        });
        let (key, at) = ((*interface, host_again(group)), now());
        let mut state = net.inet.groups.0.lock();
        state.held.tell_again(key, *is_last, less, at);
        state.arm(net, at);
        drop(state);
        reschedule_if_needed();
    }
}

impl Memberships {
    /// What routers are still to hear that the interface of `key` wants no more
    /// of the group.
    fn less(&self, key: (u32, IpAddr)) -> Result<Option<WantsLess>, Errno> {
        // Nothing takes memory under the lock, so it is asked for the length
        // first.
        let count = {
            let state = self.0.lock();
            state.held.less(key).map(|(_, sources)| sources.count())
        };
        let Some(count) = count else {
            return Ok(None);
        };
        let mut sources = list_of(count)?;
        let repeats = {
            let state = self.0.lock();
            let (repeats, all) = state.held.less(key).ok_or(Errno::EAGAIN)?;
            sources.extend(all.take(count));
            repeats
        };
        sources.sort_unstable();
        sources.dedup();
        let mut left = list_of(sources.len())?;
        left.extend(sources.into_iter().map(host));
        Ok(Some(WantsLess {
            repeats,
            sources: left,
        }))
    }
}
