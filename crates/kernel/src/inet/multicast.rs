//! Group membership belongs to a socket even before it has a port. The
//! interface sees the union of the traffic requested by those sockets.

pub(super) mod reports;

use abi::Errno;
use alloc::{collections::BTreeMap, vec::Vec};
use core::{
    net::{IpAddr, Ipv4Addr},
    sync::atomic::Ordering,
};
use net::route::Flow;

use super::settings::Settings;
use crate::{namespace::Net, netdev::ethernet, sync::IrqSpinLock};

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

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filter {
    pub include: bool,
    pub sources: Vec<IpAddr>,
}

impl Filter {
    fn accepts(&self, source: IpAddr) -> bool {
        self.sources.contains(&source) == self.include
    }
}

pub enum Change {
    Join,
    Leave,
    Source {
        include: bool,
        add: bool,
        source: IpAddr,
    },
    Replace(Filter),
}

type Members = BTreeMap<u64, Filter>;
type Groups = BTreeMap<(u32, IpAddr), Members>;

#[derive(Default)]
pub struct Memberships {
    groups: IrqSpinLock<Groups>,
    reports: IrqSpinLock<reports::Reports>,
}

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
        let mut groups = self.groups.lock();
        let key = (index, group);
        let joined = groups.contains_key(&key);
        let before = reports::aggregate(groups.get(&key));
        let old = groups.get(&key).and_then(|members| members.get(&socket));
        let next = match change {
            Change::Join if old.is_some() => return Err(Errno::EADDRINUSE),
            Change::Join => Some(Filter::default()),
            Change::Leave => None,
            Change::Replace(filter) if filter.include && filter.sources.is_empty() => None,
            Change::Replace(_) if old.is_none() => return Err(Errno::EINVAL),
            Change::Replace(filter) => Some(filter),
            Change::Source {
                include,
                add,
                source,
            } => {
                if old.is_none() && !(include && add) {
                    return Err(Errno::EINVAL);
                }
                let mut filter = old.cloned().unwrap_or_default();
                if filter.include != include && !filter.sources.is_empty() {
                    return Err(Errno::EINVAL);
                }
                filter.include = include;
                if add {
                    if filter.sources.len() >= limit(settings, group.is_ipv6()) {
                        return Err(Errno::ENOBUFS);
                    }
                    if filter.sources.contains(&source) {
                        return Err(Errno::EADDRNOTAVAIL);
                    }
                    filter.sources.push(source);
                    if group.is_ipv4() {
                        filter.sources.sort_unstable();
                    }
                } else {
                    let pos = filter
                        .sources
                        .iter()
                        .position(|s| *s == source)
                        .ok_or(Errno::EADDRNOTAVAIL)?;
                    filter.sources.remove(pos);
                }
                (!include || !filter.sources.is_empty()).then_some(filter)
            }
        };
        if let Some(filter) = next {
            if old.is_none() && group.is_ipv4() {
                let count = groups
                    .iter()
                    .filter(|((_, g), m)| g.is_ipv4() && m.contains_key(&socket))
                    .count();
                if count >= settings.igmp_max_memberships.load(Ordering::Relaxed).max(0) as usize {
                    return Err(Errno::ENOBUFS);
                }
            }
            groups.entry(key).or_default().insert(socket, filter);
        } else {
            let members = groups.get_mut(&key).ok_or(Errno::EADDRNOTAVAIL)?;
            members.remove(&socket).ok_or(Errno::EADDRNOTAVAIL)?;
            if members.is_empty() {
                groups.remove(&key);
            }
        }
        self.reports
            .lock()
            .change(net, key, before, reports::aggregate(groups.get(&key)));
        let changed = joined != groups.contains_key(&key);
        drop(groups);
        if changed {
            crate::netdev::netlink::group_changed(net, index, group, !joined);
        }
        refresh(net, index);
        Ok(())
    }

    pub fn close(&self, net: &Net, socket: u64) {
        let mut changed = Vec::new();
        self.groups.lock().retain(|&key, members| {
            if members.contains_key(&socket) {
                let before = reports::aggregate(Some(members));
                members.remove(&socket);
                self.reports
                    .lock()
                    .change(net, key, before, reports::aggregate(Some(members)));
                if members.is_empty() {
                    changed.push(key);
                }
            }
            !members.is_empty()
        });
        for (index, group) in changed {
            crate::netdev::netlink::group_changed(net, index, group, false);
            refresh(net, index);
        }
    }

    pub fn forget(&self, index: u32) {
        self.groups.lock().retain(|(i, _), _| *i != index);
        self.reports.lock().forget(index);
    }

    /// Cancels the reports of a namespace that ends.
    pub fn end(&self) {
        self.reports.lock().end();
    }

    pub fn querier(&self, index: u32) -> u8 {
        use net::wire::multicast::Version;
        match self.reports.lock().version(index, false) {
            Version::Igmp1 => 1,
            Version::Legacy => 2,
            Version::Sources => 3,
        }
    }

    pub fn filter(&self, socket: u64, index: u32, group: IpAddr) -> Option<(u32, Filter)> {
        self.groups.lock().iter().find_map(|(&(i, g), members)| {
            if group != g || index != 0 && i != index {
                return None;
            }
            Some((i, members.get(&socket)?.clone()))
        })
    }

    pub fn snapshot(&self, index: u32) -> Vec<(IpAddr, Vec<Filter>)> {
        self.groups
            .lock()
            .iter()
            .filter(|((i, _), _)| *i == index)
            .map(|((_, group), members)| (*group, members.values().cloned().collect()))
            .collect()
    }

    pub fn accepts(
        &self,
        socket: u64,
        index: u32,
        group: IpAddr,
        source: IpAddr,
        all: bool,
    ) -> bool {
        let groups = self.groups.lock();
        groups
            .get(&(index, group))
            .and_then(|members| members.get(&socket))
            .map_or(all, |filter| filter.accepts(source))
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
        builtin
            || self
                .groups
                .lock()
                .get(&(index, group))
                .is_some_and(|members| members.values().any(|filter| filter.accepts(source)))
    }
}

fn refresh(net: &Net, index: u32) {
    if let Some(link) = net.config().link(index) {
        crate::netdev::config::set_receive_mode(&link.interface);
    }
}
