//! What somebody set up in the network that the [record](super::record) has no
//! place for, and that the next kernel would lose.
//!
//! The patterns here name every field and have no `..`, so that a new field
//! does not compile until somebody decides what it is.

use alloc::{format, string::String, vec::Vec};
use core::sync::atomic::Ordering;

use super::{Config, Interface, Link, What};
use crate::{namespace::Net, netdev::qdisc};

/// What somebody set up in `net`, a line for each thing.
pub fn changes(net: &Net) -> Vec<String> {
    let config = net.config();
    let mut lines = config.changes();
    for link in config.links.iter() {
        let interface = &link.interface;
        if !link.goes_on() {
            continue;
        }
        let name = interface.name;
        if matches!(interface.what(), What::Wireguard(own) if own.is_cut_off()) {
            lines.push(format!(
                "the network namespace that the network interface {name} sends from is gone"
            ));
        }
        if has_discipline(interface) {
            lines.push(format!("the network interface {name} has a queue of tc"));
        } else if has_other_queues(link) {
            lines.push(format!(
                "the network interface {name} has other queues than it would get now"
            ));
        }
        if has_limit(interface) {
            lines.push(format!(
                "somebody set the byte limits of the network interface {name}"
            ));
        }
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

/// Whether the queues of `link`, a card that has some, are others than the next
/// kernel would give it.
fn has_other_queues(link: &Link) -> bool {
    let interface = &link.interface;
    let mut is_other = false;
    if interface.is_card() && !interface.awaits_queues(link.is_up()) {
        let next = qdisc::default_queue(link.queue_len.max(1));
        for index in 0..interface.tx_queues() {
            interface.discipline(index, |it| {
                let next = (next.kind.name(), next.limit);
                is_other |= (it.queue.kind.name(), it.queue.limit) != next;
            });
        }
    }
    is_other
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
            addresses: _,
            routes: _,
            nexthops: _,
            timed_routes: _,
            proxies: _,
            era: _,
        } = self;
        let mut lines = Vec::new();
        for link in links.iter() {
            let name = link.interface.name;
            match link.interface.what() {
                What::Card
                | What::Tun(_)
                | What::Wireguard(_)
                | What::Dummy
                | What::Bridge(_)
                | What::Vlan(_)
                | What::Macvlan(_)
                | What::Veth => {}
                What::Tunnel(_) => {
                    lines.push(format!("the network interface {name} is no card"));
                }
            }
        }
        lines
    }
}
