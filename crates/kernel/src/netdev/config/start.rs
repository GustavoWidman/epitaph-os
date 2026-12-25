//! What somebody set up in the network that the [record](super::record) has no
//! place for: all in which it differs from what the kernel starts with, which
//! is what the next kernel makes anew.
//!
//! The patterns here name every field and have no `..`, so that a new field
//! does not compile until somebody decides what it is.

use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::sync::atomic::Ordering;

use net::{neighbor::State, route};
use spin::Once;

use super::{Address, Config, Interface, What};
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
        if !matches!(interface.what(), What::Card) {
            continue;
        }
        let name = interface.name;
        if has_discipline(interface) {
            lines.push(format!("the network interface {name} has a queue of tc"));
        }
        if has_limit(interface) {
            lines.push(format!(
                "somebody set the byte limits of the network interface {name}"
            ));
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

/// Whether somebody set how many bytes the queues of `interface` may have on
/// their way.
fn has_limit(interface: &Interface) -> bool {
    let mut is_set = false;
    let start = queue::ByteLimit::default();
    if let Some(device) = interface.device() {
        for index in 0..interface.tx_queues() {
            device.byte_limit(index, &mut |limit| {
                is_set |= (limit.bounds(), limit.hold) != (start.bounds(), start.hold);
            });
        }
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
            // The record has these.
            last_index: _,
            conf4: _,
            conf6: _,
            default_secret: _,
            // Both ways, below.
            addresses: _,
            routes,
            nexthops,
            // They are among the routes as well.
            timed_routes: _,
            proxies,
            era: _,
        } = self;
        let mut lines = Vec::new();
        for link in links.iter() {
            let name = link.interface.name;
            match link.interface.what() {
                What::Card if link.master != 0 => {
                    lines.push(format!("the network interface {name} is in a bridge"));
                }
                What::Card => {}
                What::Veth
                | What::Dummy
                | What::Bridge(_)
                | What::Vlan(_)
                | What::Macvlan(_)
                | What::Tun(_)
                | What::Tunnel(_)
                | What::Wireguard(_) => {
                    lines.push(format!("the network interface {name} is no card"));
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
        lines
    }
}
