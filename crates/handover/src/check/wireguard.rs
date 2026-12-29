//! Whether the WireGuard interfaces of a record fit their peers, and these
//! their keys and addresses.

use alloc::vec::Vec;

use super::{
    each, list_of,
    nets::{self, each_net},
    rising,
    routes::check_prefix,
    sort_by_key, Checked,
};
use crate::{
    parts::{
        of_net, Host, WireguardDevice, WireguardEndpoint, WireguardPeer, WireguardPrefixes,
        WireguardSession,
    },
    section::Section,
    Error, Record, Why,
};

/// What the counter of a message is lower than.
const MOST_MESSAGES: u64 = u64::MAX - (1 << 13);

pub(super) fn check(record: &Record) -> Result<(), Error> {
    each_net(record, &record.wireguard_devices, |own| {
        rising(own, |device| device.interface)?;
        each(own, |device| check_device(record, device))
    })?;
    each_net(record, &record.wireguard_peers, |all| {
        let of_one = |one: &WireguardPeer, next: &WireguardPeer| one.interface == next.interface;
        rising(all, |peer| (peer.interface, peer.place))?;
        each(all, |peer| check_peer(record, peer))?;
        for own in all.chunk_by(of_one) {
            check_peers(own).map_err(|why| why.of(WireguardPeer::NAME))?;
        }
        Ok(())
    })?;
    each_net(record, &record.wireguard_prefixes, |all| {
        each(all, |some| check_prefixes(record, some))?;
        let places = all.iter().flat_map(|some| {
            let places = some.prefixes.iter().map(|prefix| prefix.peer);
            places.map(|place| (some.interface, place))
        });
        match places.is_sorted() {
            true => Ok(()),
            false => Err(Why::Value("prefixes out of order").of(WireguardPrefixes::NAME)),
        }
    })
}

fn check_device(record: &Record, device: &WireguardDevice) -> Checked {
    let interface = nets::interface(record, device.net, device.interface);
    if interface.is_none_or(|interface| interface.card.is_some()) {
        return Err("no such interface");
    }
    nets::exists(record, device.origin)
}

/// Whether the interface `number` of the network namespace `net` has peers.
fn is_device(record: &Record, net: u32, number: u32) -> Checked {
    let devices = of_net(&record.wireguard_devices, net);
    super::exists(devices, |at| at.interface, number, "no such device")
}

fn check_peer(record: &Record, peer: &WireguardPeer) -> Checked {
    is_device(record, peer.net, peer.interface)?;
    peer.endpoint.as_ref().map_or(Ok(()), check_endpoint)?;
    let is_used = |session: &WireguardSession| session.sending.is_some();
    if peer.previous.as_ref().is_some_and(is_used) {
        return Err("a key to send with that was replaced");
    }
    let counts =
        |session: &WireguardSession| session.next <= MOST_MESSAGES && session.end <= MOST_MESSAGES;
    match sessions(peer).all(counts) {
        true => Ok(()),
        false => Err("a counter that is too high"),
    }
}

fn check_endpoint(endpoint: &WireguardEndpoint) -> Checked {
    let is_v6 = |host: &Host| matches!(host, Host::V6(_));
    let (address, source) = (&endpoint.address, &endpoint.source);
    let is_other = |source: &Host| is_v6(source) != is_v6(&address.host);
    match source.as_ref().is_some_and(is_other) {
        true => Err("addresses of two families"),
        false => Ok(()),
    }
}

fn sessions(peer: &WireguardPeer) -> impl Iterator<Item = &WireguardSession> {
    let all = [&peer.previous, &peer.current, &peer.next];
    all.into_iter().flatten()
}

/// Whether the peers of an interface, which are `own`, are told apart by their
/// keys and by what messages name. There may be very many.
fn check_peers(own: &[WireguardPeer]) -> Result<(), Why> {
    let mut keys: Vec<&[u8; 32]> = list_of(own.len())?;
    keys.extend(own.iter().map(|peer| &peer.key));
    sort_by_key(&mut keys, |key| *key);
    if !keys.is_sorted_by(|one, next| one < next) {
        return Err(Why::Value("two of one key"));
    }
    let mut names = list_of(own.iter().flat_map(sessions).count())?;
    names.extend(own.iter().flat_map(sessions).map(|session| session.local));
    sort_by_key(&mut names, |name| *name);
    match names.is_sorted_by(|one, next| one < next) {
        true => Ok(()),
        false => Err(Why::Value("two keys of one name")),
    }
}

fn check_prefixes(record: &Record, some: &WireguardPrefixes) -> Checked {
    is_device(record, some.net, some.interface)?;
    if some.prefixes.is_empty() {
        return Err("no prefixes");
    }
    let peers = of_net(&record.wireguard_peers, some.net);
    for prefix in &some.prefixes {
        let place = (some.interface, prefix.peer);
        super::exists(peers, |at| (at.interface, at.place), place, "no such peer")?;
        check_prefix(&prefix.to)?;
    }
    Ok(())
}
