//! What somebody set up in the network: all in which it differs from what the
//! kernel starts with, which is what the next kernel makes anew.
//!
//! The patterns here name every field and have no `..`, so that a new field
//! does not compile until somebody decides what it is.

use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::sync::atomic::Ordering;

use net::{neighbor::State, route};
use spin::Once;

use super::{Address, Config, Interface, Kind, Link, What, LOOPBACK};
use crate::{namespace::Net, netdev::neighbor};

/// The configuration of the first namespace, with `lo` alone.
static START: Once<Config> = Once::new();

/// Keeps the configuration of `net` as the one that the kernel starts with.
pub(in crate::netdev) fn keep(net: &Net) {
    START.call_once(|| Config {
        // It is no configuration that somebody works with.
        era: Arc::default(),
        ..Config::clone(&net.config())
    });
}

/// What somebody set up in the first namespace, a line for each thing.
pub fn changes() -> Vec<String> {
    let net = &Net::INITIAL;
    let config = net.config();
    let mut lines = config.changes();
    for link in config.links.iter() {
        let interface = &link.interface;
        if matches!(interface.what(), What::Card) && has_discipline(interface) {
            let name = interface.name;
            lines.push(format!("the network interface {name} has a queue of tc"));
        }
    }
    let is_set = |state| matches!(state, State::NoArp | State::Permanent);
    if neighbor::entries(net).iter().any(|it| is_set(it.state)) {
        lines.push("there are neighbors that somebody set".into());
    }
    if !net.inet.fou.is_empty() {
        lines.push("there are ports for tunnels in UDP".into());
    }
    lines
}

/// Whether somebody gave `interface` a queueing discipline.
fn has_discipline(interface: &Interface) -> bool {
    let mut is_set = interface.traffic.mq.load(Ordering::Relaxed) != 0;
    for index in 0..interface.tx_queues() {
        interface.discipline(index, |it| is_set |= it.queue.handle != 0);
    }
    is_set
}

impl Config {
    /// [`changes`] of what is in the configuration.
    pub(crate) fn changes(&self) -> Vec<String> {
        let default = Config::default();
        let start = START.get().map_or(&default, |start| start);
        let Config {
            generation: _,
            link_changes: _,
            address_changes: _,
            links,
            last_index: _,
            // Both ways, below.
            addresses: _,
            routes,
            nexthops,
            // They are among the routes as well.
            timed_routes: _,
            proxies,
            conf4,
            conf6,
            default_secret,
            era: _,
        } = self;
        let mut lines = Vec::new();
        let mut cards = 0;
        for link in links.iter() {
            let name = link.interface.name;
            let changed = match link.interface.what() {
                What::Card if link.interface.kind == Kind::Loopback => {
                    start.link(LOOPBACK).map(|lo| link.changed_from(lo))
                }
                What::Card => {
                    cards += 1;
                    let is_named = name.as_bytes() == format!("eth{}", cards - 1).as_bytes();
                    let mut changed = link.changed_from(&link.as_found(start));
                    if !is_named || link.index() != LOOPBACK + cards {
                        changed.push("name or number");
                    }
                    Some(changed)
                }
                What::Veth
                | What::Dummy
                | What::Bridge(_)
                | What::Vlan(_)
                | What::Macvlan(_)
                | What::Tun(_)
                | What::Tunnel(_)
                | What::Wireguard(_) => None,
            };
            match changed {
                None => lines.push(format!("the network interface {name} is no card")),
                Some(changed) if changed.is_empty() => {}
                Some(changed) => {
                    let what = changed.join(", ");
                    lines.push(format!(
                        "somebody set up the network interface {name}: {what}"
                    ));
                }
            }
        }
        // Those of an interface that is gone went with it.
        let more = |some: &Config, than: &Config| -> Vec<Address> {
            let has = |address: &&Address| !than.addresses.iter().any(|it| it == *address);
            some.addresses.iter().filter(has).copied().collect()
        };
        let mut tell = |addresses: Vec<Address>, how: &str| {
            for address in addresses {
                let link = links.iter().find(|link| link.index() == address.ifindex);
                let name = link.map_or(address.label, |link| link.interface.name);
                let (address, len) = (address.addr, address.prefix_len);
                lines.push(format!(
                    "the network interface {name} {how} {address}/{len}"
                ));
            }
        };
        tell(more(self, start), "has the address");
        tell(more(start, self), "lacks the address");
        let mut add_if = |is_there: bool, what: &str| {
            if is_there {
                lines.push(what.into());
            }
        };
        let are_same = routes.has_same_routes(&start.routes);
        add_if(!are_same, "somebody changed the routes of the network");
        let are_of_boot = |v6: bool| routes.rules(v6).iter().eq(route::Rules::new(v6).iter());
        let are_same = are_of_boot(false) && are_of_boot(true);
        add_if(!are_same, "somebody changed the rules for routes");
        add_if(!nexthops.is_empty(), "there are nexthop objects");
        add_if(!proxies.is_empty(), "the machine answers for neighbors");
        let are_same = (conf4, conf6) == (&start.conf4, &start.conf6);
        add_if(
            !are_same || default_secret.is_some(),
            "somebody changed the settings of all network interfaces",
        );
        lines
    }
}

impl Link {
    /// The link of the same card as it was when that was found.
    fn as_found(&self, start: &Config) -> Link {
        let port = &self.interface.port;
        let mut found = Link::new(
            self.interface.clone(),
            port.mtu_found.load(Ordering::Relaxed),
        );
        found.take_settings(start);
        found
    }

    /// What differs from `start`, which is the same link.
    fn changed_from(&self, start: &Link) -> Vec<&'static str> {
        let Link {
            interface,
            flags,
            mtu,
            // Packet sockets and other interfaces ask for these, which get
            // lines of their own, and so do flags.
            promiscuity: _,
            all_multicast: _,
            multicast: _,
            unicast: _,
            global_multicast,
            master,
            group,
            alias,
            queue_len,
            conf4,
            conf6,
            // For temporary addresses, which the interface has if it is up.
            desync: _,
            secret,
        } = self;
        let are_same_settings = (conf4, conf6) == (&start.conf4, &start.conf6);
        let is_same_secret = secret.map(|it| it.0) == start.secret.map(|it| it.0);
        let changes = [
            (*flags != start.flags, "flags"),
            (*mtu != start.mtu, "MTU"),
            (interface.has_chosen_mac(), "hardware address"),
            (!interface.merges(), "offloads"),
            (!global_multicast.is_empty(), "multicast addresses"),
            (*master != start.master, "bridge"),
            (*group != start.group, "group"),
            (*alias != start.alias, "alias"),
            (*queue_len != start.queue_len, "queue length"),
            (!are_same_settings || !is_same_secret, "settings"),
        ];
        let changes = changes.into_iter().filter(|(is_so, _)| *is_so);
        changes.map(|(_, what)| what).collect()
    }
}
