//! Group membership belongs to a socket even before it has a port. The
//! interface sees the union of the traffic requested by those sockets, and
//! tells routers of it. [`net::multicast`] has the rules; one timer covers
//! the reports of a namespace.

use abi::Errno;
use alloc::{sync::Arc, vec::Vec};
use core::{
    iter,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ops::Bound,
    sync::atomic::Ordering,
    time::Duration,
};
use net::{
    ip::Datagram,
    multicast::{Limits, Refused, Told},
    route::Flow,
    wire::{
        ethernet::Mac,
        multicast::{self, Record, Version},
    },
};

pub use net::multicast::{Change, Filter};

use super::{kernel_instant, now, settings::Settings};
use crate::{
    namespace::Net,
    netdev::{ethernet, Kind, LOOPBACK},
    procfs::Key,
    random,
    sched::timer::{self, Expiry, TimerKey},
    sync::IrqSpinLock,
};

/// How long the timer leaves the CPU to others when more is due than it does
/// at a time.
const PAUSE: Duration = Duration::from_millis(1);

#[derive(Clone, Copy, Debug)]
pub struct Options {
    pub index: u32,
    pub hops: u8,
    pub looping: bool,
    pub all: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            index: 0,
            hops: 1,
            looping: true,
            all: true,
        }
    }
}

#[derive(Default)]
struct State {
    held: net::multicast::Memberships,
    armed: Option<TimerKey>,
}

#[derive(Default)]
pub struct Memberships(IrqSpinLock<State>);

pub fn limit(settings: &Settings, v6: bool) -> usize {
    let limit = if v6 {
        &settings.mld_max_msf
    } else {
        &settings.igmp_max_msf
    };
    limit.load(Ordering::Relaxed).max(0) as usize
}

/// An explicit index takes precedence over an address. A request with
/// neither uses the route to the group.
pub fn interface(net: &Net, index: u32, address: Ipv4Addr, group: IpAddr) -> Option<u32> {
    let config = net.config();
    if index != 0 {
        return config.link(index).map(|link| link.index());
    }
    if !address.is_unspecified() {
        return config
            .addresses
            .iter()
            .find(|a| a.addr == IpAddr::V4(address))
            .map(|a| a.ifindex);
    }
    config.path(&Flow::to(group)).ok().map(|path| path.oif)
}

fn errno(refused: Refused) -> Errno {
    match refused {
        Refused::Joined => Errno::EADDRINUSE,
        Refused::Unknown | Refused::Known => Errno::EADDRNOTAVAIL,
        Refused::Mode => Errno::EINVAL,
        Refused::Many => Errno::ENOBUFS,
        Refused::Memory => Errno::ENOMEM,
    }
}

fn number() -> u64 {
    let mut bytes = [0; 8];
    random::fill(&mut bytes);
    u64::from_ne_bytes(bytes)
}

impl State {
    /// Sets the timer for what is to be told next, `earliest` at the
    /// earliest.
    fn arm(&mut self, net: &Net, earliest: net::Instant) {
        let Some(next) = self.held.next() else {
            if let Some(key) = self.armed.take() {
                timer::cancel(key);
            }
            return;
        };
        let at = kernel_instant(next.max(earliest));
        if self.armed.is_some_and(|timer| timer.deadline() <= at) {
            return;
        }
        if let Some(key) = self.armed.take() {
            timer::cancel(key);
        }
        self.armed = Some(timer::arm(at, Arc::new(Wake(net.clone()))));
    }
}

impl Memberships {
    pub fn change(
        &self,
        net: &Net,
        socket: u64,
        index: u32,
        group: IpAddr,
        change: Change,
    ) -> Result<(), Errno> {
        let settings = &net.inet.settings;
        let load = |limit: &core::sync::atomic::AtomicI32| {
            usize::try_from(limit.load(Ordering::Relaxed)).unwrap_or(0)
        };
        let limits = Limits {
            groups: load(&settings.igmp_max_memberships),
            sources: limit(settings, group.is_ipv6()),
            memory: load(&settings.optmem_max),
        };
        let at = now();
        let joined = {
            let mut state = self.0.lock();
            let key = (index, group);
            let changed = state
                .held
                .change(socket, key, change, &limits, at)
                .map_err(errno)?;
            state.arm(net, at);
            changed
        };
        if let Some(joined) = joined {
            crate::netdev::netlink::group_changed(net, index, group, joined);
        }
        refresh(net, index);
        Ok(())
    }

    pub fn close(&self, net: &Net, socket: u64) {
        loop {
            let left = {
                let mut state = self.0.lock();
                let left = state.held.leave_any(socket, now());
                state.arm(net, now());
                left
            };
            match left {
                Some(((index, group), true)) => {
                    crate::netdev::netlink::group_changed(net, index, group, false);
                    refresh(net, index);
                }
                Some(_) => {}
                None => return,
            }
        }
    }

    pub fn forget(&self, net: &Net, index: u32) {
        let mut state = self.0.lock();
        state.held.forget(index);
        state.arm(net, now());
    }

    /// Cancels the reports of a namespace that ends. The timer would hold it.
    pub fn end(&self, net: &Net) {
        let mut state = self.0.lock();
        state.held.end();
        state.arm(net, now());
    }

    pub fn querier(&self, index: u32) -> u8 {
        match self.0.lock().held.version(index, false, now()) {
            Version::Igmp1 => 1,
            Version::Legacy => 2,
            Version::Sources => 3,
        }
    }

    pub fn filter(&self, socket: u64, index: u32, group: IpAddr) -> Option<(u32, Filter)> {
        let state = self.0.lock();
        let (index, filter) = state.held.filter(socket, index, group)?;
        Some((index, filter.clone()))
    }

    /// The groups of interface `index`, and how many sockets are in each.
    pub fn list(&self, index: u32) -> impl Iterator<Item = (IpAddr, usize)> + '_ {
        let of = move |six| {
            let mut after = None;
            iter::from_fn(move || {
                let some = self.0.lock().held.list(index, six, after);
                after = Some(some.last()?.0);
                Some(some)
            })
        };
        [false, true].into_iter().flat_map(of).flatten()
    }

    /// Whether interface `index` is in more than `most` groups.
    pub fn exceeds(&self, index: u32, most: usize) -> bool {
        self.0.lock().held.exceeds(index, most)
    }

    /// Some sources of the groups of interface `index` in one family, from a
    /// group and a source on: `most`, or fewer if there are no more. With each
    /// comes how many sockets exclude and how many include it.
    pub fn sources(
        &self,
        index: u32,
        six: bool,
        from: Bound<[IpAddr; 2]>,
        most: usize,
    ) -> Vec<([u128; 2], [usize; 2])> {
        let mut all = Vec::new();
        let mut next = Some(from);
        while let Some(from) = next.filter(|_| all.len() < most) {
            let left = most - all.len();
            let (some, rest) = self.0.lock().held.sources(index, six, from, left);
            all.extend(some.into_iter().map(|(at, counts)| {
                let at = at.map(|addr| Key::halves(addr)[1]);
                (at, counts)
            }));
            next = rest;
        }
        all
    }

    pub fn accepts(
        &self,
        socket: u64,
        index: u32,
        group: IpAddr,
        source: IpAddr,
        all: bool,
    ) -> bool {
        let state = self.0.lock();
        state
            .held
            .wants(socket, (index, group), source)
            .unwrap_or(all)
    }

    pub fn joined(
        &self,
        config: &crate::netdev::Config,
        index: u32,
        group: IpAddr,
        source: IpAddr,
    ) -> bool {
        let builtin = match group {
            IpAddr::V4(v4) => v4 == Ipv4Addr::new(224, 0, 0, 1),
            IpAddr::V6(v6) => ethernet::joined(config, index, v6),
        };
        builtin || self.0.lock().held.accepts((index, group), source)
    }
}

fn refresh(net: &Net, index: u32) {
    if let Some(link) = net.config().link(index) {
        crate::netdev::config::set_receive_mode(&link.interface);
    }
}

/// Takes a query or a report that came to interface `index`.
pub(crate) fn input(net: &Net, index: u32, datagram: &Datagram) {
    if index == LOOPBACK {
        return;
    }
    let Ok(message) = multicast::input(datagram) else {
        return;
    };
    let six = datagram.src.is_ipv6();
    let at = now();
    let mut state = net.inet.groups.0.lock();
    state.held.input(index, six, message, at, &mut number);
    state.arm(net, at + PAUSE);
}

/// The timer of a namespace's reports.
struct Wake(Net);

impl Expiry for Wake {
    fn expire(self: Arc<Self>, key: TimerKey) {
        let net = &self.0;
        let told = {
            let mut state = net.inet.groups.0.lock();
            if state.armed != Some(key) {
                return;
            }
            state.armed = None;
            let at = now();
            let told = state.held.expire(at, &mut number);
            state.arm(net, at + PAUSE);
            told
        };
        for told in &told {
            send(net, told);
        }
    }
}

fn send(net: &Net, told: &Told) {
    let Told {
        key: (index, group),
        version,
        record,
        ref sources,
    } = *told;
    let config = net.config();
    let Some(link) = config.link(index).filter(|link| link.is_up()) else {
        return;
    };
    let src = match group {
        IpAddr::V4(_) => config
            .select_source(index, group)
            .unwrap_or(Ipv4Addr::UNSPECIFIED.into()),
        IpAddr::V6(_) => config
            .addresses_of(index)
            .map(|a| a.addr)
            .find(|a| matches!(a, IpAddr::V6(v6) if v6.is_unicast_link_local()))
            .unwrap_or(Ipv6Addr::UNSPECIFIED.into()),
    };
    let (base, width) = if group.is_ipv6() { (76, 16) } else { (40, 4) };
    let max = link.mtu.min(65535).saturating_sub(base) / width;
    if max == 0 {
        return;
    }
    let mut rest = &sources[..];
    loop {
        let (list, tail) = rest.split_at(max.min(rest.len()));
        let Ok((dst, packet)) = multicast::report(src, group, version, record, list) else {
            return;
        };
        let mac = match dst {
            _ if link.interface.kind == Kind::Bare => Mac::ZERO,
            IpAddr::V4(v4) => Mac::ipv4_multicast(v4),
            IpAddr::V6(v6) => Mac::ipv6_multicast(v6),
        };
        ethernet::send(&link.interface, mac, packet);
        if tail.is_empty()
            || version != Version::Sources
            || matches!(record, Record::Exclude | Record::ToExclude)
        {
            break;
        }
        rest = tail;
    }
}
