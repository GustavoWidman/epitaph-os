//! Whether the packet filter in a record fits to the sockets there. What it says
//! is checked by who makes it.

use super::{each, nets::each_net, Checked};
use crate::{
    parts::{of_net, NetlinkSocket, PacketFilter},
    section::Section,
    Error, Record, Why,
};

pub(super) fn check(record: &Record) -> Result<(), Error> {
    each_net(record, &record.packet_filter, |own| {
        if own.iter().skip(1).any(|part| !part.owners.is_empty()) {
            return Err(Why::Value("owners that are not in the first").of(PacketFilter::NAME));
        }
        each(own, |part| check_part(record, part))
    })?;
    each_net(record, &record.legacy_tables, |own| {
        each(own, |part| match part.messages.0.is_empty() {
            true => Err("a part that says nothing"),
            false if of_net(&record.packet_filter, part.net).is_empty() => {
                Err("tables without a filter")
            }
            false => Ok(()),
        })
    })?;
    each_net(record, &record.tracked_connections, |own| {
        each(own, |part| match part.connections.0.is_empty() {
            true => Err("a part that says nothing"),
            false => Ok(()),
        })
    })
}

fn check_part(record: &Record, part: &PacketFilter) -> Checked {
    /// `NETLINK_NETFILTER`
    const NETFILTER: u32 = 12;
    if part.messages.0.is_empty() {
        return Err("one that says nothing");
    }
    if !part.owners.is_sorted_by(|one, next| one < next) {
        return Err("owners out of order");
    }
    part.owners.iter().try_for_each(|&port| {
        let mut sockets = record.netlink_sockets.iter();
        let wanted = (part.net, NETFILTER, port);
        let is_it = |at: &NetlinkSocket| (at.net, at.protocol, at.port) == wanted;
        match port != 0 && sockets.any(is_it) {
            true => Ok(()),
            false => Err("a table of a socket that is not there"),
        }
    })
}
