//! What somebody set up in the network that the [record](super::record) has no
//! place for, and that the next kernel would lose.
//!
//! The patterns here name every field and have no `..`, so that a new field
//! does not compile until somebody decides what it is.

use alloc::{format, string::String, vec::Vec};
use core::sync::atomic::Ordering;

use super::{Config, Interface, What};
use crate::namespace::Net;

/// What somebody set up in the first namespace, a line for each thing.
pub fn changes() -> Vec<String> {
    let net = &Net::INITIAL;
    let config = net.config();
    let mut lines = config.changes();
    for link in config.links.iter() {
        let interface = &link.interface;
        if !matches!(interface.what(), What::Card | What::Tun(_)) {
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
                What::Card | What::Tun(_) if link.master != 0 => {
                    lines.push(format!("the network interface {name} is in a bridge"));
                }
                What::Card | What::Tun(_) => {}
                What::Veth
                | What::Dummy
                | What::Bridge(_)
                | What::Vlan(_)
                | What::Macvlan(_)
                | What::Tunnel(_)
                | What::Wireguard(_) => {
                    lines.push(format!("the network interface {name} is no card"));
                }
            }
        }
        lines
    }
}
