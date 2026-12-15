//! Interfaces that come, go and move between network namespaces.

use alloc::{sync::Arc, vec::Vec};

use abi::Errno;
use net::wire::ethernet::Mac;

use super::{
    config::Origin, neighbor, veth, Device, Interface, Kind, Link, Place, Port, ETHERNET_MTU,
    MIN_MTU,
};
use crate::{namespace::Net, sync::IrqSpinLock};

/// Held by who makes, moves or deletes an interface, so that nobody comes
/// upon one that is nowhere for the moment.
static MOVING: IrqSpinLock<()> = IrqSpinLock::new(());

/// What an interface is to be like.
#[derive(Clone, Copy, Debug)]
pub struct Wanted<'a> {
    /// Its name; with a `%d` in it, for the first number that is free.
    pub name: &'a [u8],
    /// Its index, if it must have that one.
    pub index: Option<u32>,
    pub mac: Mac,
    pub mtu: usize,
}

/// Puts `port` into `net`, down.
fn attach(
    net: &Net,
    port: &Arc<Port>,
    wanted: &Wanted,
    origin: Option<Origin>,
) -> Result<Arc<Interface>, Errno> {
    if !(MIN_MTU..=port.max_mtu).contains(&wanted.mtu) {
        return Err(Errno::EINVAL);
    }
    net.change_from(origin, |draft| {
        let name = draft.config().free_name(wanted.name)?;
        let index = draft.take_index(wanted.index)?;
        let place = Place {
            net: net.clone(),
            index,
        };
        port.place.lock().publish(place);
        let interface = Arc::new(Interface {
            net: net.clone(),
            index,
            name,
            mac: wanted.mac,
            port: port.clone(),
        });
        draft.add_link(Link::new(interface.clone(), wanted.mtu));
        Ok(interface)
    })
}

/// Adds an Ethernet interface for `device`, named `eth0`, `eth1` and on in
/// the order the cards are found, down until an administrator brings it
/// up, as on Linux.
pub fn add_ethernet(
    device: Arc<dyn Device>,
    mac: Mac,
    mtu: usize,
    max_mtu: usize,
) -> Arc<Interface> {
    let port = Arc::new(Port::new(Kind::Ethernet, max_mtu, Some(device)));
    let wanted = Wanted {
        name: b"eth%d",
        index: None,
        mac,
        mtu: mtu.clamp(MIN_MTU, max_mtu),
    };
    let _moving = MOVING.lock();
    let added = attach(&Net::INITIAL, &port, &wanted, None);
    added.expect("the first namespace takes interfaces")
}

/// Adds the two ends of a `veth`, each with the namespace it goes to: the
/// second, and then the first, which it returns.
pub fn add_veth(
    one: (&Net, Wanted),
    other: (&Net, Wanted),
    origin: Origin,
) -> Result<Arc<Interface>, Errno> {
    let (port, peer) = veth::pair();
    let _moving = MOVING.lock();
    let second = attach(other.0, &peer, &other.1, Some(origin))?;
    attach(one.0, &port, &one.1, Some(origin)).inspect_err(|_| {
        let _ = detach(&second, None);
    })
}

/// Takes `interface` out of its namespace.
fn detach(interface: &Interface, origin: Option<Origin>) -> Result<Link, Errno> {
    let net = &interface.net;
    net.change_from(origin, |draft| draft.remove_link(interface.index))
}

/// Deletes a `veth` with its other end. Only those are made, so only those
/// go: `EOPNOTSUPP` for another interface.
pub fn delete(interface: &Interface, origin: Origin) -> Result<(), Errno> {
    let peer = interface.peer().ok_or(Errno::EOPNOTSUPP)?;
    let _moving = MOVING.lock();
    detach(interface, Some(origin))?;
    remove(&peer);
    Ok(())
}

/// Takes `port` out of where it is.
fn remove(port: &Port) {
    if let Some(interface) = port.interface() {
        let _ = detach(&interface, None);
    }
}

/// Moves `interface` to `net`, where it is down and without addresses. It
/// keeps its index if that is free there, and its name; when that is taken,
/// it gets `name`, or it stays with `EEXIST`.
pub fn relocate(
    interface: &Interface,
    net: &Net,
    name: Option<&[u8]>,
    origin: Origin,
) -> Result<Arc<Interface>, Errno> {
    if interface.kind == Kind::Loopback {
        return Err(Errno::EINVAL);
    }
    let _moving = MOVING.lock();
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
    let link = detach(interface, Some(origin))?;
    let wanted = Wanted {
        name,
        index: config.link(link.index()).is_none().then(|| link.index()),
        mac: link.interface.mac,
        mtu: link.mtu,
    };
    let moved = attach(net, &interface.port, &wanted, Some(origin));
    veth::changed(&interface.port);
    moved
}

/// Takes the interfaces out of `net`, whose last hold went: a `veth` is
/// gone with its other end, and a card goes back to the first namespace.
pub fn end(net: &Net) {
    let _moving = MOVING.lock();
    let links: Vec<Link> = net.config().links.clone();
    for link in links {
        let interface = &link.interface;
        if interface.kind == Kind::Loopback || detach(interface, None).is_err() {
            continue;
        }
        match interface.peer() {
            Some(peer) => remove(&peer),
            None => {
                let initial = &Net::INITIAL;
                let own = interface.name.as_bytes();
                let free = initial.config().free_name(own).is_ok();
                let wanted = Wanted {
                    name: if free { own } else { b"dev%d" },
                    index: None,
                    mac: interface.mac,
                    mtu: link.mtu.max(MIN_MTU),
                };
                let _ = attach(initial, &interface.port, &wanted, None);
            }
        }
    }
    net.stop();
    neighbor::end(net);
}

/// What a `veth` is to be like for who said nothing.
pub fn unspecified() -> Wanted<'static> {
    Wanted {
        name: b"veth%d",
        index: None,
        mac: veth::random_mac(),
        mtu: ETHERNET_MTU,
    }
}
