//! Whether the packet filter in a record fits to the sockets there. What it says
//! is checked by who makes it.

use super::{each, Checked};
use crate::{
    parts::{NetlinkSocket, PacketFilter},
    section::Section,
    Error, Record, Why,
};

pub(super) fn check(record: &Record) -> Result<(), Error> {
    let all = &record.packet_filter;
    if all.iter().skip(1).any(|part| !part.owners.is_empty()) {
        return Err(Why::Value("owners that are not in the first").of(PacketFilter::NAME));
    }
    each(all, |part| check_part(record, part))?;
    each(&record.tracked_connections, |part| {
        match part.connections.0.is_empty() {
            true => Err("a part that says nothing"),
            false => Ok(()),
        }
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
        let is_it = |at: &NetlinkSocket| (at.protocol, at.port) == (NETFILTER, port);
        match port != 0 && sockets.any(is_it) {
            true => Ok(()),
            false => Err("a table of a socket that is not there"),
        }
    })
}
