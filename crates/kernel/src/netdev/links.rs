//! Interfaces that come, go, stand on others and move between network
//! namespaces.

use alloc::{collections::VecDeque, string::String, sync::Arc, vec::Vec};
use core::{mem, sync::atomic::Ordering};

use abi::Errno;
use handover::parts::{self, INITIAL};
use net::wire::ethernet::Mac;

use super::{
    above::{self, MOST_LAYERS},
    config::{record, Draft, Membership, Origin, QUEUE_LEN},
    known,
    macvlan::mode,
    neighbor, tun, veth, wireguard, Device, Interface, Kind, Link, Name, Place, Port, What,
    ETHERNET_MTU, MIN_MTU,
};
use crate::{
    log,
    namespace::Net,
    percpu::{self, MAX_CPUS},
    sched,
    sync::{self, IrqSpinLock, Mutex, MutexGuard},
    time::{self, Instant},
};

/// Held by who makes, moves, joins or deletes an interface, so that nobody
/// comes upon one that is nowhere for the moment, and what stands where
/// changes one step at a time. What follows a change takes it never. A pile
/// of interfaces takes long to take apart, so who waits for this sleeps, and
/// who holds it has interrupts on. [`moving`] takes it.
static MOVING: Mutex<()> = Mutex::new(());

/// Held by the one who gets [`MOVING`] next.
static NEXT: Mutex<()> = Mutex::new(());

/// Takes [`MOVING`]. Who lets it go and takes it again at once finds the one
/// that waited in [`NEXT`], and gets it after that one.
pub(super) fn moving() -> MutexGuard<'static, ()> {
    let _next = NEXT.lock();
    MOVING.lock()
}

/// Held by who gives a card another address, from what the card had to what
/// its interface has in the end, so that of two changes one comes after the
/// other. Nothing else waits for a device that takes its time to answer, as
/// [`MOVING`] is not held meanwhile.
static ADDRESSING: Mutex<()> = Mutex::new(());

/// How many interfaces of a pile go in one part. A change of a configuration
/// has interrupts masked, and copies what is left of the configuration.
pub const TOGETHER: usize = 64;

/// How many of `count` interfaces or sockets to have go on in one change of a
/// namespace as a kernel arrives. A change goes through all that the namespace
/// has, so there are few of them, however many go on.
pub fn arrive_together(count: usize) -> usize {
    const CHANGES: usize = 32;
    count.div_ceil(CHANGES).max(TOGETHER)
}

/// How many parts of a pile go before [`MOVING`] is held for the rest, so that
/// one who puts more on it all the time does not keep it for ever.
const TURNS: usize = 256;

/// The interfaces whose change others are still to follow, with what
/// [`changed`] was told of each.
struct Followed {
    changes: VecDeque<(Arc<Interface>, Option<bool>)>,
    /// Someone empties it, or is about to.
    emptied: bool,
}

static FOLLOWED: [IrqSpinLock<Followed>; MAX_CPUS] = [const {
    IrqSpinLock::new(Followed {
        changes: VecDeque::new(),
        emptied: false,
    })
}; MAX_CPUS];

/// What an interface is to be like.
#[derive(Clone, Copy, Debug)]
pub struct Wanted<'a> {
    /// Its name; with a `%d` in it, for the first number that is free.
    pub name: &'a [u8],
    /// Indices and names that it must not get if it may have any, in the order
    /// of the indices.
    pub not: &'a [(u32, Name)],
    /// Its index, if it must have that one.
    pub index: Option<u32>,
    pub mac: Mac,
    pub mtu: usize,
    pub group: u32,
    pub alias: &'a [u8],
    pub queue_len: u32,
}

impl Default for Wanted<'_> {
    fn default() -> Self {
        Wanted {
            name: b"dev%d",
            not: &[],
            index: None,
            mac: Mac::ZERO,
            mtu: ETHERNET_MTU,
            group: 0,
            alias: &[],
            queue_len: QUEUE_LEN,
        }
    }
}

/// Puts `port` into `net`, down.
fn attach(
    net: &Net,
    port: &Arc<Port>,
    wanted: &Wanted,
    origin: Option<Origin>,
) -> Result<Arc<Interface>, Errno> {
    net.change_from(origin, |draft| {
        let name = draft.config();
        let name = name.free_name_besides(wanted.name, wanted.not)?;
        attach_as(name, net, draft, port, wanted)
    })
}

/// Puts `port` into `net`, which `draft` is a change of, down and with a `name`
/// that is free there.
fn attach_as(
    name: Name,
    net: &Net,
    draft: &mut Draft,
    port: &Arc<Port>,
    wanted: &Wanted,
) -> Result<Arc<Interface>, Errno> {
    if !(port.min_mtu()..=port.max_mtu).contains(&wanted.mtu) {
        return Err(Errno::EINVAL);
    }
    let index = draft.take_index(wanted.index, wanted.not)?;
    let place = Place {
        net: net.clone(),
        index,
    };
    port.place.lock().publish(place);
    let port = port.clone();
    let interface = Arc::new(Interface::new(net.clone(), index, name, wanted.mac, port));
    let mut link = Link::new(interface.clone(), wanted.mtu);
    link.group = wanted.group;
    link.alias = wanted.alias.into();
    link.queue_len = wanted.queue_len;
    draft.add_link(link);
    Ok(interface)
}

/// Adds an Ethernet interface for `device`, named `eth0`, `eth1` and on in
/// the order the cards are found, down until an administrator brings it
/// up, as on Linux. One that the last kernel had is as it was there.
pub fn add_ethernet(
    device: Arc<dyn Device>,
    mac: Mac,
    mtu: usize,
    max_mtu: usize,
) -> Arc<Interface> {
    let port = Port::new(Kind::Ethernet, max_mtu, Some(device));
    let mtu = mtu.clamp(MIN_MTU, max_mtu);
    let _moving = moving();
    let card = record::card_of(&port).ok();
    let left = card.as_ref().and_then(known::of);
    let (here, elsewhere) = match left {
        Some(left) if left.net != INITIAL => (None, Some(left)),
        left => (left, None),
    };
    if let Some(left) = here {
        match add_again(&Net::INITIAL, &port, &left, mac, mtu) {
            Ok(interface) => return interface,
            // Whoever waits for it says that it is missing.
            Err(why) => log!(
                Error,
                "Epitaph cannot have a card be as it was, the network interface {}: {why:?}",
                String::from_utf8_lossy(&left.name.0)
            ),
        }
    }
    let to_come = known::to_come();
    let index = |_: &_| free_from_the_end(&Net::INITIAL, &to_come);
    let wanted = Wanted {
        name: b"eth%d",
        not: &to_come,
        index: elsewhere.as_ref().map(index),
        mac,
        mtu,
        ..Wanted::default()
    };
    let added = attach(&Net::INITIAL, &port, &wanted, None);
    let added = added.expect("the first namespace takes interfaces");
    if let Some(left) = elsewhere {
        known::arrived_elsewhere(left, added.clone());
    }
    added
}

/// Whether one of `not`, which come in the order of their indices, has `index`.
pub(super) fn has_index(not: &[(u32, Name)], index: u32) -> bool {
    not.binary_search_by_key(&index, |&(other, _)| other)
        .is_ok()
}

/// The last number that no interface of `net` has and none that is `to_come`.
/// Whoever takes one that is free gets there last.
fn free_from_the_end(net: &Net, to_come: &[(u32, Name)]) -> u32 {
    let config = net.config();
    let mut all = (1..=i32::MAX as u32).rev();
    let free = all.find(|&index| config.link(index).is_none() && !has_index(to_come, index));
    free.expect("there are not that many interfaces")
}

/// Has `interface`, a card that was found before `net` was there, go to that as
/// the last kernel left it there, but down.
pub(super) fn move_again(
    interface: &Interface,
    net: &Net,
    left: &parts::Interface,
) -> Result<(), Errno> {
    let _moving = moving();
    let link = detach(interface, None)?;
    add_again(net, &interface.port, left, interface.mac, link.mtu).map(drop)
}

/// Adds the card at `port` to `net`, which found it with the address `mac` and
/// with `mtu`, as the last kernel left it, but down.
fn add_again(
    net: &Net,
    port: &Arc<Port>,
    left: &parts::Interface,
    mac: Mac,
    mtu: usize,
) -> Result<Arc<Interface>, Errno> {
    let chosen = left.address.map(Mac);
    if let Some(chosen) = chosen {
        port.device().ok_or(Errno::ENODEV)?.set_mac(chosen)?;
    }
    let wanted = Wanted {
        name: &left.name.0,
        index: Some(left.number),
        mac: chosen.unwrap_or(mac),
        mtu,
        ..Wanted::default()
    };
    let interface = attach(net, port, &wanted, None)?;
    let index = interface.index;
    let changed = net.change(|draft| draft.take_link_again(index, left));
    if let Err(why) = changed {
        let _ = detach(&interface, None);
        return Err(why);
    }
    port.go_on_from(left);
    known::arrived(left);
    Ok(interface)
}

/// Adds the TUN devices of `left`, interfaces without a card, to `net` as they
/// were under the last kernel, but down and without queues. No other interface
/// of `net` has the name of one, as [`Record::check`] says of all in a record.
///
/// [`Record::check`]: handover::Record::check
pub fn add_tuns_again<'a>(
    net: &Net,
    mut left: impl Iterator<Item = (&'a parts::Interface, &'a parts::TunDevice)> + Clone,
) -> Result<(), Errno> {
    let together = arrive_together(left.clone().count());
    loop {
        let some = left.by_ref().take(together).map(|(left, device)| {
            let (port, wanted) = tun::record::arrived(device, left)?;
            port.go_on_from(left);
            Ok((left, port, wanted))
        });
        let some = some.collect::<Result<Vec<_>, Errno>>()?;
        if some.is_empty() {
            return Ok(());
        }
        attach_again(net, &some)?;
    }
}

/// An interface without a card that goes on: what the last kernel left of it,
/// its new port, and what it is to be like.
pub type Arrival<'a> = (&'a parts::Interface, Arc<Port>, Wanted<'a>);

/// Puts all of `some` into `net` in one change, as they were, but down.
fn attach_again(net: &Net, some: &[Arrival]) -> Result<(), Errno> {
    let _moving = moving();
    net.change(|draft| {
        some.iter().try_for_each(|(left, port, wanted)| {
            let name = Name::new(wanted.name).ok_or(Errno::EINVAL)?;
            let index = attach_as(name, net, draft, port, wanted)?.index;
            draft.take_link_again(index, left)
        })
    })
}

/// Adds `all`, interfaces that somebody made, to `net` as they were under the
/// last kernel, but down. What [`Record::check`] says holds for each, so nobody
/// looks here at their names or at what they stand on.
///
/// [`Record::check`]: handover::Record::check
pub fn add_made_again(net: &Net, all: &[Arrival]) -> Result<(), Errno> {
    let mut some = all.chunks(arrive_together(all.len()));
    some.try_for_each(|some| attach_again(net, some))
}

/// A new VLAN or `macvlan`, and the interface that it is to stand on: the number
/// of its namespace in the record, and its own.
pub struct Upper {
    pub net: u32,
    pub lower: u32,
    pub port: Arc<Port>,
}

/// Has `uppers` stand on the interfaces of `net` that they name, in the order of
/// which they come. Each hears once of all that stand on it.
pub fn stand_again(net: &Net, uppers: &[Upper]) -> Result<(), Errno> {
    let _moving = moving();
    let config = net.config();
    let mut asked = Vec::new();
    for some in uppers.chunk_by(|one, next| one.lower == next.lower) {
        let index = some[0].lower;
        let link = config.link(index).ok_or(Errno::ENODEV)?;
        link.interface.port.change_above(|above| {
            for upper in some.iter().map(|upper| &upper.port) {
                match upper.what() {
                    What::Macvlan(_) => above.macvlans.push(upper.clone()),
                    _ => above.vlans.push(upper.clone()),
                }
            }
        });
        let asks = |upper: &&Upper| match upper.port.what() {
            What::Vlan(vlan) => vlan.begins_to_ask(),
            _ => true,
        };
        match some.iter().filter(asks).count() {
            0 => {}
            count => asked.push((index, count as u32)),
        }
    }
    let mut some = asked.chunks(arrive_together(asked.len()));
    some.try_for_each(|some| {
        net.change(|draft| {
            let mut all = some.iter();
            all.try_for_each(|&(index, count)| draft.ask_for_addresses(index, count))
        })
    })
}

/// A port of a bridge that goes on: the numbers of its interface and of the
/// bridge's, the port of that one, and the number that it has there.
pub struct Joined {
    interface: u32,
    bridge: u32,
    master: Arc<Port>,
    number: u16,
}

/// Has the bridge at `index` of `net`, which is new, have those of `ports` as its
/// ports whose interfaces are there, and know `stations`. The interfaces hear of
/// it by [`join_again`], to which what is added to `joined` goes.
pub fn enter_again<'a>(
    net: &Net,
    index: u32,
    left: &parts::Bridge,
    ports: impl Iterator<Item = &'a parts::BridgePort>,
    stations: impl Iterator<Item = &'a parts::BridgeStation>,
    joined: &mut Vec<Joined>,
) -> Result<(), Errno> {
    let config = net.config();
    let master = &config.link(index).ok_or(Errno::ENODEV)?.interface.port;
    let bridge = above::bridge_of(master).ok_or(Errno::EOPNOTSUPP)?;
    let ports = ports.filter_map(|left| {
        let link = config.link(left.interface)?;
        Some((left, link.interface.port.clone()))
    });
    let ports: Vec<_> = ports.collect();
    bridge.enter(left, &ports, stations)?;
    joined.extend(ports.iter().map(|(left, _)| Joined {
        interface: left.interface,
        bridge: index,
        master: master.clone(),
        number: left.number,
    }));
    Ok(())
}

/// Has the interfaces of `net` that are ports of bridges again be that.
pub fn join_again(net: &Net, all: &[Joined]) -> Result<(), Errno> {
    let _moving = moving();
    let mut some = all.chunks(arrive_together(all.len()));
    some.try_for_each(|some| {
        net.change(|draft| {
            some.iter().try_for_each(|joined| {
                let index = joined.interface;
                let link = draft.config().link(index).ok_or(Errno::ENODEV)?;
                let port = link.interface.port.clone();
                port.change_above(|above| {
                    above.bridge = Some((joined.master.clone(), joined.number))
                });
                draft.ask(index, Membership::Promiscuous, true)?;
                draft.set_master(index, joined.bridge)
            })
        })
    })
}

/// How many interfaces are on the longest way down from `interface`, itself
/// included. What stands where must not change meanwhile.
pub(super) fn height(interface: &Interface) -> usize {
    above::under(&interface.port).longest()
}

/// Adds the WireGuard interface of `left` to `net` as it was under the last
/// kernel with its peers in `record`, but down. Its sockets go to `origin`.
pub fn add_wireguard_again(
    net: &Net,
    left: &handover::parts::Interface,
    record: &handover::Record,
    device: &handover::parts::WireguardDevice,
    origin: &Net,
) -> Result<(), Errno> {
    let (port, wanted) = wireguard::record::arrived(record, device, left, origin)?;
    let _moving = moving();
    let index = attach(net, &port, &wanted, None)?.index;
    port.go_on_from(left);
    net.change(|draft| draft.take_link_again(index, left))
}

/// Adds the two ends of a `veth`, each with the namespace it goes to: the
/// second, and then the first, which it returns.
pub fn add_veth(
    one: (&Net, Wanted),
    other: (&Net, Wanted),
    origin: Origin,
) -> Result<Arc<Interface>, Errno> {
    let (port, peer) = veth::pair();
    let _moving = moving();
    let second = attach(other.0, &peer, &other.1, Some(origin))?;
    attach(one.0, &port, &one.1, Some(origin)).inspect_err(|_| {
        let _ = detach(&second, None);
    })
}

/// Adds an interface that is no card, above the one it stands on, if it
/// does: `ENODEV` if that is gone, `EEXIST` for a VLAN that has its
/// interface there or a tunnel with the ends of another, `EBUSY` for a station
/// on the port of a bridge, and `EMLINK` when too many would stand on each
/// other.
pub fn add(
    net: &Net,
    port: &Arc<Port>,
    wanted: &Wanted,
    origin: Option<Origin>,
) -> Result<Arc<Interface>, Errno> {
    let _moving = moving();
    let below = port.below();
    for lower in &below {
        let link = lower.link().ok_or(Errno::ENODEV)?;
        if above::under(port).longest() > MOST_LAYERS {
            return Err(Errno::EMLINK);
        }
        let over = lower.above();
        let over = over.as_deref();
        match port.what() {
            What::Vlan(vlan) => {
                if over.is_some_and(|above| above.vlan(vlan.protocol, vlan.id).is_some()) {
                    return Err(Errno::EEXIST);
                }
                if wanted.mtu > link.mtu {
                    return Err(Errno::EINVAL);
                }
            }
            What::Macvlan(macvlan) => {
                if over.is_some_and(|above| above.bridge.is_some()) {
                    return Err(Errno::EBUSY);
                }
                let mut others = over.iter().flat_map(|above| &above.macvlans);
                let alone = |port: &Arc<Port>| matches!(port.what(), What::Macvlan(m) if m.mode() == mode::PASSTHRU);
                let wants_alone = macvlan.mode() == mode::PASSTHRU;
                if others.clone().any(alone) || wants_alone && others.next().is_some() {
                    return Err(Errno::EINVAL);
                }
                if wanted.mtu > link.mtu {
                    return Err(Errno::EINVAL);
                }
            }
            _ => {}
        }
    }
    let tunnel = match port.what() {
        What::Tunnel(tunnel) => Some(tunnel),
        _ => None,
    };
    if let Some(tunnel) = tunnel {
        tunnel.begin(port)?;
    }
    let interface = attach(net, port, wanted, origin).inspect_err(|_| {
        if let Some(tunnel) = tunnel {
            tunnel.end();
        }
    })?;
    for lower in &below {
        lower.change_above(|above| match port.what() {
            What::Macvlan(_) => above.macvlans.push(port.clone()),
            _ => above.vlans.push(port.clone()),
        });
        ask(port, lower, true);
        port.set_carrier(lower.is_up() && lower.carrier());
    }
    Ok(interface)
}

/// Asks `lower` for the frames `upper`, which stands on it, needs beside
/// those of its own address, or for them no more.
fn ask(upper: &Port, lower: &Port, more: bool) {
    match upper.what() {
        What::Vlan(vlan) => vlan.ask(more),
        What::Macvlan(_) => above::ask_below(lower, Membership::Unicast, more),
        _ => {}
    }
}

/// Makes `interface` a port of the bridge `master`, in the same namespace;
/// it leaves the one it is a port of first.
pub fn enslave(interface: &Interface, master: &Interface) -> Result<(), Errno> {
    let _moving = moving();
    let port = &interface.port;
    let bridge = above::bridge_of(master).ok_or(Errno::EOPNOTSUPP)?;
    if port.interface().is_none() || master.port.interface().is_none() {
        return Err(Errno::ENODEV);
    }
    if let Some((held, number)) = port.bridge() {
        if Arc::ptr_eq(&held, &master.port) {
            return Ok(());
        }
        release_from(&held, &[(port, number)]);
    }
    if interface.kind != Kind::Ethernet {
        return Err(Errno::EINVAL);
    }
    if above::bridge_of(port).is_some() {
        return Err(Errno::ELOOP);
    }
    let under = above::under(port);
    if under.contains(&master.port) {
        return Err(Errno::EBUSY);
    }
    if port.above().is_some_and(|above| !above.macvlans.is_empty()) {
        return Err(Errno::EBUSY);
    }
    if under.longest() + above::over(&master.port).longest() > MOST_LAYERS {
        return Err(Errno::EMLINK);
    }
    let number = bridge.add(port)?;
    port.change_above(|above| above.bridge = Some((master.port.clone(), number)));
    let _ = interface.net.change(|draft| {
        draft.ask(interface.index, Membership::Promiscuous, true)?;
        draft.set_master(interface.index, master.index)
    });
    bridge.refresh();
    Ok(())
}

/// Takes `interface` from the bridge it is a port of; whether it was one.
pub fn release(interface: &Interface) -> bool {
    let _moving = moving();
    release_port(&interface.port)
}

fn release_port(port: &Port) -> bool {
    release_all(&[port])
}

/// Takes those of `ports`, all in one namespace, from the bridges they are
/// ports of; whether any was one.
fn release_all(ports: &[&Port]) -> bool {
    let held = |port: &&Port| port.bridge().map(|(bridge, _)| bridge);
    let mut left = ports.to_vec();
    let mut released = false;
    while let Some(bridge) = left.iter().find_map(held) {
        let mut here = Vec::new();
        left.retain(|port| match port.bridge() {
            Some((held, number)) if Arc::ptr_eq(&held, &bridge) => {
                here.push((*port, number));
                false
            }
            held => held.is_some(),
        });
        release_from(&bridge, &here);
        released = true;
    }
    released
}

/// Takes `ports`, all in one namespace, from `bridge`, where they have these
/// numbers.
fn release_from(bridge: &Port, ports: &[(&Port, u16)]) {
    for (port, _) in ports {
        port.change_above(|above| above.bridge = None);
    }
    if let Some(bridge) = above::bridge_of(bridge) {
        let numbers: Vec<_> = ports.iter().map(|&(_, number)| number).collect();
        bridge.remove(&numbers);
    }
    let interfaces: Vec<_> = ports.iter().filter_map(|(p, _)| p.interface()).collect();
    if let Some(Interface { net, .. }) = interfaces.first().map(|first| &**first) {
        let _ = net.change(|draft| {
            interfaces.iter().try_for_each(|interface| {
                draft.ask(interface.index, Membership::Promiscuous, false)?;
                draft.set_master(interface.index, 0)
            })
        });
    }
}

/// Has those that depend on `interface` follow it, after it came up or
/// went down as `turned` says, or has another address or MTU.
///
/// What follows may have others follow it in turn. Those wait in the CPU's
/// queue for the first caller, so that a pile of interfaces is gone through
/// a step at a time and not by calls within calls.
pub(super) fn changed(interface: Arc<Interface>, turned: Option<bool>) {
    let queue = &FOLLOWED[percpu::this().id];
    {
        let mut queue = queue.lock();
        queue.changes.push_back((interface, turned));
        if mem::replace(&mut queue.emptied, true) {
            return;
        }
    }
    let end = time::now() + above::LONGEST;
    loop {
        let next = {
            let mut queue = queue.lock();
            let next = queue.changes.pop_front();
            queue.emptied = next.is_some();
            next
        };
        let Some((interface, turned)) = next else {
            return;
        };
        have_followed(&interface, turned, end);
    }
}

/// Has those that depend on `interface` see that it is up or down as under the
/// last kernel. Those that stand on it stay as they are.
pub fn went_on(interface: &Interface, is_up: bool) {
    if let What::Bridge(bridge) = interface.what() {
        bridge.went_on();
    }
    // The ends of a `veth` have the carrier that they had. They come up one
    // after the other, before which none may lose it.
    have_noticed(interface, Some(is_up));
    above::follow(&interface.port, false);
}

fn have_followed(interface: &Interface, turned: Option<bool>, end: Instant) {
    if turned.is_some() {
        veth::changed(&interface.port);
    }
    have_noticed(interface, turned);
    above::follow_until(&interface.port, turned.is_some(), end);
}

/// [`have_followed`] for what is not above `interface`.
fn have_noticed(interface: &Interface, turned: Option<bool>) {
    if turned.is_some() {
        if let Some(device) = interface.device() {
            device.state_changed()
        }
    }
    match interface.what() {
        What::Bridge(bridge) => bridge.refresh(),
        What::Vlan(vlan) if interface.port.interface().is_some() => vlan.ask(true),
        What::Tun(tun) if turned == Some(true) => tun.came_up(),
        What::Wireguard(device) => device.changed(interface, turned),
        _ => {}
    }
}

/// Takes `interface` out of its namespace.
fn detach(interface: &Interface, origin: Option<Origin>) -> Result<Link, Errno> {
    let net = &interface.net;
    net.thin_addresses(interface.index, origin, |_| true);
    net.change_from(origin, |draft| draft.remove_link(interface.index))
}

/// A physical device left the bus, possibly after moving namespaces.
pub(crate) fn unplug(port: &Port) {
    let _ = take_apart(port, None);
}

/// [`unplug`] for a test: `wait` runs before the device goes, when nobody else
/// can change an interface any more.
#[cfg(feature = "ktest")]
pub(crate) fn unplug_after(port: &Port, wait: impl FnOnce()) {
    let _moving = moving();
    wait();
    let _ = dismantle(port, None);
}

/// Deletes an interface that is no card, with those that stand on it and the
/// other end of a `veth`: `EOPNOTSUPP` for a card and for `lo`.
pub fn delete(interface: &Interface, origin: Option<Origin>) -> Result<(), Errno> {
    if matches!(interface.what(), What::Card) {
        return Err(Errno::EOPNOTSUPP);
    }
    take_apart(&interface.port, origin)
}

/// Takes `port` out of where it is for good, after those that stand on it:
/// `ENODEV` if it is nowhere. It stays if one of those cannot go. Between two
/// parts of a large pile others may make and move interfaces: they find it as
/// it is after somebody deleted some of it, and what they put on it goes as
/// well.
fn take_apart(port: &Port, origin: Option<Origin>) -> Result<(), Errno> {
    for _ in 0..TURNS {
        let moving = moving();
        if !thin(port)? {
            return dismantle(port, origin);
        }
        drop(moving);
        rest();
    }
    let _moving = moving();
    dismantle(port, origin)
}

/// [`take_apart`] for who has [`MOVING`].
fn dismantle(port: &Port, origin: Option<Origin>) -> Result<(), Errno> {
    while thin(port)? {
        rest();
    }
    release_port(port);
    let interface = port.interface().ok_or(Errno::ENODEV)?;
    detach(&interface, origin)?;
    match port.what() {
        What::Bridge(bridge) => bridge.end(),
        What::Tun(tun) => tun.end(),
        What::Tunnel(tunnel) => tunnel.end(),
        What::Wireguard(device) => device.end(),
        What::Veth => {
            if let Some(peer) = port.peer() {
                let _ = dismantle(&peer, None);
            }
        }
        _ => {
            for lower in port.below() {
                ask(port, &lower, false);
                let others = |upper: &Arc<Port>| !core::ptr::eq(&**upper, port);
                lower.change_above(|above| {
                    above.vlans.retain(others);
                    above.macvlans.retain(others);
                });
            }
        }
    }
    Ok(())
}

/// Takes away some of what goes before `port`: of those that stand on it or
/// on the other end of its `veth`, at any height, up to [`TOGETHER`] that
/// nothing stands on, and then the ports of a bridge. False when nothing is
/// left of that, and an error when none of those it came to can go.
///
/// The interfaces below are not asked for less, as they go too.
fn thin(port: &Port) -> Result<bool, Errno> {
    let mut tops = Vec::new();
    gather(port, &mut tops);
    if let Some(peer) = port.peer() {
        gather(&peer, &mut tops);
    }
    if tops.is_empty() {
        let What::Bridge(bridge) = port.what() else {
            return Ok(false);
        };
        let members = bridge.members();
        let some: Vec<_> = members.iter().take(TOGETHER).map(|m| &**m).collect();
        return Ok(release_all(&some));
    }
    let mut gone = Vec::new();
    let mut result = Ok(true);
    while let Some(first) = tops.first().cloned() {
        let is_here = |top: &Arc<Interface>| top.net == first.net;
        let (here, others) = tops.into_iter().partition(is_here);
        if let Err(error) = take_tops(&first.net, here, &mut gone) {
            result = Err(error);
        }
        tops = others;
        rest();
    }
    if gone.is_empty() {
        return result;
    }
    let mut ports: Vec<_> = gone.iter().map(|top| Arc::as_ptr(&top.port)).collect();
    ports.sort_unstable();
    let mut done: Vec<Arc<Port>> = Vec::new();
    for lower in gone.iter().flat_map(|top| top.port.below()) {
        if done.iter().any(|done| Arc::ptr_eq(done, &lower)) {
            continue;
        }
        lower.change_above(|above| {
            let stays = |upper: &Arc<Port>| ports.binary_search(&Arc::as_ptr(upper)).is_err();
            above.vlans.retain(stays);
            above.macvlans.retain(stays);
        });
        done.push(lower);
    }
    Ok(true)
}

/// Takes `tops`, all in `net`, out of it, one by one if they cannot go in one
/// change, and adds those to `gone` that are not there any more.
fn take_tops(
    net: &Net,
    tops: Vec<Arc<Interface>>,
    gone: &mut Vec<Arc<Interface>>,
) -> Result<(), Errno> {
    let ports: Vec<_> = tops.iter().map(|top| &*top.port).collect();
    release_all(&ports);
    for top in &tops {
        net.thin_addresses(top.index, None, |_| true);
    }
    let change = net.change(|draft| {
        let mut tops = tops.iter();
        tops.try_for_each(|top| draft.remove_link(top.index).map(drop))
    });
    if change.is_ok() {
        gone.extend(tops);
        return Ok(());
    }
    let mut result = Ok(());
    for top in tops {
        match detach(&top, None) {
            Ok(_) | Err(Errno::ENODEV) => gone.push(top),
            Err(error) => result = Err(error),
        }
    }
    result
}

/// Takes the tunnels away whose outer packets are those of `net`, wherever
/// their interfaces are, up to [`TOGETHER`] in one part.
fn dismantle_tunnels(net: &Net) {
    let mut some = Vec::new();
    net.inet.tunnels.for_each(|port| {
        some.push(port);
        if some.len() == TOGETHER {
            take_tunnels(&mem::take(&mut some));
        }
    });
    take_tunnels(&some);
}

/// Takes the tunnels of `ports` away, after what stands on them: those of one
/// namespace in one change of it.
fn take_tunnels(ports: &[Arc<Port>]) {
    let moving = moving();
    let mut left = Vec::new();
    for port in ports {
        while let Ok(true) = thin(port) {
            rest();
        }
        left.extend(port.interface());
    }
    while let Some(first) = left.first().cloned() {
        let is_here = |tunnel: &Arc<Interface>| tunnel.net == first.net;
        let (here, others) = left.into_iter().partition(is_here);
        let _ = take_tops(&first.net, here, &mut Vec::new());
        left = others;
        rest();
    }
    // Until its interface is gone, packets may still go by a tunnel.
    for port in ports {
        if let What::Tunnel(tunnel) = port.what() {
            tunnel.end();
        }
    }
    drop(moving);
    rest();
}

/// Adds to `tops` what stands on `port` and has nothing on itself, up to
/// [`TOGETHER`].
fn gather(port: &Port, tops: &mut Vec<Arc<Interface>>) {
    let Some(above) = port.above() else {
        return;
    };
    for upper in above.vlans.iter().chain(&above.macvlans).rev() {
        if tops.len() == TOGETHER {
            return;
        }
        if upper.above().is_some_and(|above| above.is_lower()) {
            gather(upper, tops);
        } else {
            tops.extend(upper.interface());
        }
    }
}

/// In how many parts all goes that stands on `port`.
#[cfg(feature = "ktest")]
pub fn count_parts(port: &Port) -> Result<usize, Errno> {
    let _moving = moving();
    let mut parts = 0;
    while thin(port)? {
        parts += 1;
    }
    Ok(parts)
}

/// Changes link `index` of `net` as `edit` does, which gives it the address
/// `mac`. The device of a card takes that first. When it refuses, or `edit`
/// fails, both keep the address they had.
///
/// The link may move or go while the device takes its time to answer. The
/// change of the configuration sees that, under its own lock, and fails.
pub fn set_mac<E: From<Errno>>(
    net: &Net,
    index: u32,
    mac: Mac,
    origin: Option<Origin>,
    edit: impl FnOnce(&mut Draft) -> Result<(), E>,
) -> Result<(), E> {
    let is_card = |interface: &Interface| {
        matches!(interface.what(), What::Card) && interface.kind == Kind::Ethernet
    };
    let interface = || {
        let config = net.config();
        let link = config.link(index).ok_or(Errno::ENODEV)?;
        Ok::<_, Errno>(link.interface.clone())
    };
    if !is_card(&*interface()?) {
        return net.change_from(origin, edit);
    }
    if !mac.is_unicast() {
        return Err(Errno::EADDRNOTAVAIL.into());
    }
    let _addressing = ADDRESSING.lock();
    let interface = interface()?;
    let port = &interface.port;
    let card = interface.device().filter(|_| is_card(&interface));
    let card = card.ok_or(Errno::ENODEV)?;
    let old = interface.mac;
    if mac != old {
        card.set_mac(mac)?;
    }
    let changed = net.change_from(origin, |draft| {
        // Another link may have the index by then.
        let link = draft.config().link(index).ok_or(Errno::ENODEV)?;
        if !Arc::ptr_eq(&link.interface.port, port) {
            return Err(Errno::ENODEV.into());
        }
        edit(draft)
    });
    match &changed {
        Ok(()) => port.chosen_mac.store(true, Ordering::Relaxed),
        Err(_) if mac != old => {
            if let Err(err) = card.set_mac(old) {
                let name = interface.name;
                log!(Warning, "Epitaph {name} keeps receiving for {mac}: {err:?}");
            }
        }
        Err(_) => {}
    }
    changed
}

/// Moves `interface` to `net`, where it is down and without addresses. It
/// keeps its index if that is free there, its name, and those that stand on
/// it, but leaves its bridge; when its name is taken, it gets `name`, or it
/// stays with `EEXIST`. `lo` and bridges stay where they are: `EINVAL`.
pub fn relocate(
    interface: &Interface,
    net: &Net,
    name: Option<&[u8]>,
    origin: Origin,
) -> Result<Arc<Interface>, Errno> {
    if interface.kind == Kind::Loopback || above::bridge_of(interface).is_some() {
        return Err(Errno::EINVAL);
    }
    let _moving = moving();
    let own = interface.name.as_bytes();
    let config = net.config();
    let name = match (config.free_name(own), name) {
        (Ok(_), _) => own,
        (Err(error), None) => return Err(error),
        (Err(_), Some(name)) => {
            config.free_name(name)?;
            name
        }
    };
    release_port(&interface.port);
    let link = detach(interface, Some(origin))?;
    let wanted = Wanted {
        name,
        not: &[],
        index: config.link(link.index()).is_none().then(|| link.index()),
        mac: link.interface.mac,
        mtu: link.mtu,
        group: 0,
        alias: &link.alias,
        queue_len: link.queue_len,
    };
    let moved = attach(net, &interface.port, &wanted, Some(origin));
    settle(&interface.port);
    moved
}

/// Has those joined with `port`, which went elsewhere, follow, and asks it
/// again for what those that stand on it need.
fn settle(port: &Port) {
    veth::changed(port);
    if let Some(above) = port.above() {
        for upper in above.vlans.iter().chain(&above.macvlans) {
            if !matches!(upper.what(), What::Vlan(vlan) if !vlan.asks()) {
                above::ask_below(port, Membership::Unicast, true);
            }
        }
    }
    above::follow(port, true);
}

/// Lets others have the CPU between two interfaces of many.
pub(super) fn rest() {
    sync::check_unlocked();
    sched::reschedule_if_needed();
}

/// Takes the interfaces out of `net`, whose last hold went: a card goes back
/// to the first namespace, and the others are gone, with the tunnels elsewhere
/// whose outer packets were those of `net`. It takes a hold to put one there,
/// so none comes. In between others may run and change their interfaces.
pub fn end(net: &Net) {
    wireguard::end(net);
    dismantle_tunnels(net);
    take_bridges(net);
    while let Some(link) = next_to_go(net) {
        let port = &link.interface.port;
        match port.what() {
            What::Card => send_back(&link),
            _ => take_apart(port, None).is_ok(),
        };
        // It is gone also if somebody else was quicker.
        if port.interface().is_some_and(|held| held.net == *net) {
            debug_assert!(false, "an interface stays in a namespace that ends");
            break;
        }
        rest();
    }
    net.stop();
    neighbor::end(net);
    #[cfg(feature = "ktest")]
    crate::test::net::ended(net);
}

/// Takes the bridges of `net` away. Each lets go of many of its ports at once,
/// while a port that goes before its bridge leaves it by a change of its own.
fn take_bridges(net: &Net) {
    let config = net.config();
    let ports = config.links.iter().map(|link| &link.interface.port);
    let bridges = ports.filter(|port| matches!(port.what(), What::Bridge(_)));
    let bridges: Vec<_> = bridges.cloned().collect();
    drop(config);
    for bridge in bridges {
        let _ = take_apart(&bridge, None);
        rest();
    }
}

/// An interface of `net` other than `lo`, the cards last.
fn next_to_go(net: &Net) -> Option<Link> {
    let config = net.config();
    let mut links = config
        .links
        .iter()
        .filter(|link| link.interface.kind != Kind::Loopback);
    let made = |link: &&Link| !matches!(link.interface.what(), What::Card);
    links.clone().find(made).or_else(|| links.next()).cloned()
}

/// Moves the card of `link` to the first namespace; whether it left its own.
fn send_back(link: &Link) -> bool {
    let _moving = moving();
    let interface = &link.interface;
    if detach(interface, None).is_err() {
        return false;
    }
    let initial = &Net::INITIAL;
    let own = interface.name.as_bytes();
    let free = initial.config().free_name(own).is_ok();
    let wanted = Wanted {
        name: if free { own } else { b"dev%d" },
        mac: interface.mac,
        mtu: link.mtu.max(MIN_MTU),
        ..Wanted::default()
    };
    let _ = attach(initial, &interface.port, &wanted, None);
    settle(&interface.port);
    true
}
