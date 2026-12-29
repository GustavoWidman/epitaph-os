//! The interfaces that the last kernel had. Programs know each by a number and
//! a name, which a card gets again when its driver finds it, with all that
//! somebody set of it: a card is known by where it is and by the address that
//! it was made with. One that is at the place of another is a new card, and
//! gets neither the number nor the name of one that the last kernel had. A TUN
//! device has no driver to wait for, so it is there at once.
//!
//! Drivers find cards before any network namespace but the initial one is
//! there. A card of another is in that one until then, with a number that no
//! other gets.
//!
//! Until the programs are there, each stays down. So no other machine hears
//! of this one while it cannot answer for its connections.

use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::{mem, time::Duration};

use abi::Errno;
use handover::{
    parts::{
        of_net, Card, Interface as Left, InterfaceMarks, Interfaces, KnownNet, TunDevice, INITIAL,
    },
    Record, Why,
};
use net::wire::ethernet::Mac;

use super::{bridge, config, links, tun, wireguard, Interface, Name, LOOPBACK, LOOPBACK_MTU};
use crate::{
    fs::places, inet::netfilter, log, namespace::Net, sched::WaitQueue, sync::Mutex, time,
};

/// How long a card may take to show up, such as one on USB.
const PATIENCE: Duration = Duration::from_secs(10);

static KNOWN: Mutex<Known> = Mutex::new(Known {
    missing: Vec::new(),
    taken: Vec::new(),
    elsewhere: Vec::new(),
});
/// Another card is there.
static FOUND: WaitQueue = WaitQueue::new();

struct Known {
    /// Those that no driver has found.
    missing: Vec<Left>,
    /// The numbers and names of others that are to come in the initial
    /// namespace.
    taken: Vec<(u32, Name)>,
    /// Those that are there, but in another network namespace than they were.
    elsewhere: Vec<(Left, Arc<Interface>)>,
}

/// Has the cards among `left` be known once their drivers find them.
pub fn expect(left: &[Left]) {
    let cards = left.iter().filter(|left| left.card.is_some());
    let mut known = KNOWN.lock();
    known.missing.extend(cards.cloned());
    let others = left.iter().filter(|left| left.card.is_none());
    let others = others.filter(|left| left.net == INITIAL);
    known.taken = others.flat_map(place_and_name).collect();
}

/// All interfaces but the cards that are missing are there: a new one may have
/// any other number and name.
pub fn all_are_made() {
    KNOWN.lock().taken = Vec::new();
}

/// Whether this kernel takes what the interface `left` of `record` has. How
/// long the packets of a card can be only its driver says, once it finds that.
pub fn check(record: &Record, left: &Left) -> Result<(), Why> {
    let tuns = of_net(&record.tun_devices, left.net);
    let tunnels = of_net(&record.wireguard_devices, left.net);
    let is_tunnel = tunnels
        .binary_search_by_key(&left.number, |tunnel| tunnel.interface)
        .is_ok();
    let most = match tuns.binary_search_by_key(&left.number, |tun| tun.interface) {
        _ if left.card.is_some() => usize::MAX,
        Ok(at) => tun::record::most_mtu(&tuns[at]),
        Err(_) if left.number == LOOPBACK => LOOPBACK_MTU,
        Err(_) if is_tunnel => wireguard::record::most_mtu(),
        // Somebody made it. One that stands on another has no larger MTU than
        // that.
        Err(_) => bridge::MAX_MTU,
    };
    config::record::check(left, most)
}

/// Has `net` be as the last kernel had it, but for its cards and its WireGuard
/// interfaces, whose sockets may be in a namespace that is not there yet. Those
/// of `left` that are in `tuns` have a program for a card.
pub fn take_again(
    net: &Net,
    all: &Interfaces,
    left: &[Left],
    tuns: &[TunDevice],
) -> Result<(), Errno> {
    let device = |left: &Left| {
        let at = tuns.binary_search_by_key(&left.number, |tun| tun.interface);
        at.ok().map(|at| &tuns[at])
    };
    let own = left.iter().filter(|left| left.card.is_none());
    // Each other one that is no device stands on what is not there yet.
    for left in own.clone().filter(|left| left.number == LOOPBACK) {
        let config = net.config();
        let lo = &config.link(LOOPBACK).ok_or(Errno::ENODEV)?.interface;
        lo.port.go_on_from(left);
        net.change(|draft| {
            draft.take_all_again(all);
            draft.take_link_again(LOOPBACK, left)
        })?;
    }
    links::add_tuns_again(net, own.filter_map(|left| Some((left, device(left)?))))
}

/// Has the network namespaces of `record` but for the initial one be as the
/// last kernel had them, with their cards, which are down, and their packet
/// filters. They are in `nets`, with nothing in them yet. Then it adds the
/// WireGuard interfaces of all, which are down as well.
pub fn go_on(record: &Record, nets: &places::Arrived) -> Result<(), String> {
    let others = record.all_interfaces.iter();
    for all in others.filter(|all| all.net != INITIAL) {
        let net = nets.net(all.net).map_err(|why| format!("{why}"))?;
        super::add_loopback(&net);
        let left = of_net(&record.interfaces, all.net);
        let made = take_again(&net, all, left, of_net(&record.tun_devices, all.net));
        made.map_err(|why| format!("{why:?}"))?;
        // Before a card is there.
        netfilter::record::go_on(record, &net, all.net)?;
    }
    for own in &record.net_namespaces {
        let net = nets.net(own.net).map_err(|why| format!("{why}"))?;
        for KnownNet { number, net: other } in &own.others {
            let other = nets.net(*other).map_err(|why| format!("{why}"))?;
            let given = net.give_number(&other, Some(*number));
            given.map_err(|_| "a number for two namespaces")?;
        }
    }
    for (left, card) in take_elsewhere() {
        let net = nets.net(left.net).map_err(|why| format!("{why}"))?;
        let moved = links::move_again(&card, &net, &left);
        moved.map_err(|why| format!("{} does not go there: {why:?}", described(&left)))?;
    }
    for device in &record.wireguard_devices {
        let net = nets.net(device.net).map_err(|why| format!("{why}"))?;
        let origin = nets.net(device.origin).map_err(|why| format!("{why}"))?;
        let all = of_net(&record.interfaces, device.net);
        let at = all.binary_search_by_key(&device.interface, |left| left.number);
        let left = &all[at.map_err(|_| "a device without an interface")?];
        let added = links::add_wireguard_again(&net, left, record, device, &origin);
        added.map_err(|why| format!("{} does not go on: {why:?}", described(left)))?;
    }
    Ok(())
}

/// The cards that are there of all network namespaces but the initial one. One
/// that its driver finds later is a new card.
pub fn take_elsewhere() -> Vec<(Left, Arc<Interface>)> {
    // Nobody is in the middle of adding a card.
    let _moving = links::moving();
    let mut known = KNOWN.lock();
    known.missing.retain(|left| left.net == INITIAL);
    mem::take(&mut known.elsewhere)
}

/// The interface that `card` had under the last kernel. It is missing until
/// it has [`arrived`].
pub(super) fn of(card: &Card) -> Option<Left> {
    let known = KNOWN.lock();
    let mut missing = known.missing.iter();
    missing
        .find(|left| left.card.as_ref() == Some(card))
        .cloned()
}

fn place_and_name(left: &Left) -> Option<(u32, Name)> {
    Some((left.number, Name::new(&left.name.0)?))
}

/// The numbers and names that a new card must not get in the initial namespace,
/// in the order of the numbers.
pub(super) fn to_come() -> Vec<(u32, Name)> {
    let known = KNOWN.lock();
    let missing = known.missing.iter().filter(|left| left.net == INITIAL);
    let missing = missing.flat_map(place_and_name);
    let mut all: Vec<_> = missing.chain(known.taken.iter().copied()).collect();
    all.sort_unstable_by_key(|&(number, _)| number);
    all
}

/// The interface is there again as `left` has it, but down.
pub(super) fn arrived(left: &Left) {
    KNOWN.lock().found(left);
    FOUND.wake_all();
}

/// The card of `left` is `interface` until its namespace is there.
pub(super) fn arrived_elsewhere(left: Left, interface: Arc<Interface>) {
    let mut known = KNOWN.lock();
    known.found(&left);
    known.elsewhere.push((left, interface));
    drop(known);
    FOUND.wake_all();
}

impl Known {
    fn found(&mut self, left: &Left) {
        let place = |left: &Left| (left.net, left.number);
        self.missing.retain(|other| place(other) != place(left));
    }
}

/// Waits for all cards. Fails if one does not come that was up: programs have
/// connections by it.
pub fn wait_for_all() -> Result<(), String> {
    let are_there = || KNOWN.lock().missing.is_empty().then_some(());
    let deadline = Some(time::now() + PATIENCE);
    let _ = FOUND.wait_until_deadline(deadline, are_there);
    let known = KNOWN.lock();
    for left in &known.missing {
        let what = described(left);
        if left.marks.contains(InterfaceMarks::UP) {
            return Err(format!("no driver finds {what}"));
        }
        log!(Warning, "Epitaph no longer finds {what}");
    }
    Ok(())
}

fn described(left: &Left) -> String {
    let name = String::from_utf8_lossy(&left.name.0);
    if left.card.is_none() {
        return format!("the network interface {name}");
    }
    let card = left.card.as_ref();
    let place = card.map_or_else(Default::default, |card| {
        String::from_utf8_lossy(&card.place.0)
    });
    let address = card.and_then(|card| card.address);
    let address = address.map_or_else(|| "none".into(), |mac| format!("{}", Mac(mac)));
    format!("the network interface {name}, a card at /sys/{place} with the address {address}")
}
