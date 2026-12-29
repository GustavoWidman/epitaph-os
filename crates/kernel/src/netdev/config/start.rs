//! What somebody set up in the network that the [record](super::record) has no
//! place for, and that the next kernel would lose.
//!
//! The patterns here name every field and have no `..`, so that a new field
//! does not compile until somebody decides what it is.

use alloc::{format, string::String, vec::Vec};

use super::{Config, What};
use crate::namespace::Net;

/// What somebody set up in `net`, a line for each thing.
pub fn changes(net: &Net) -> Vec<String> {
    let config = net.config();
    let mut lines = config.changes();
    for link in config.links.iter() {
        let interface = &link.interface;
        let name = interface.name;
        if matches!(interface.what(), What::Wireguard(own) if own.is_cut_off()) {
            lines.push(format!(
                "the network namespace that the network interface {name} sends from is gone"
            ));
        }
    }
    if !net.inet.fou.is_empty() {
        lines.push("there are ports for tunnels in UDP".into());
    }
    lines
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
