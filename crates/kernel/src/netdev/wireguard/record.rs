//! WireGuard interfaces in the record of the programs that the next kernel
//! goes on with: what somebody set of them, their peers, and the
//! [keys](super::peer) that they share with those, so that no other machine
//! notices which kernel seals and opens.
//!
//! The indexes and the turns at the threads are new ones. So is the secret of
//! the cookies: under a flood a peer has to ask for another.
//!
//! The patterns here name every field and have no `..`: whoever adds one has
//! to say whether it goes on or stands in the way.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::Ordering;

use abi::Errno;
use handover::{
    parts::{
        self, of_net, RoutePrefix, SecretKey, WireguardDevice, WireguardPeer, WireguardPrefix,
        WireguardPrefixes,
    },
    Record, Why,
};
use wireguard::{allowed::Prefix, Secret};

use super::{of, peer::Peer, port, Wireguard, MAX_MTU};
use crate::{
    inet::record::{host, host_again},
    kexec::memory::push,
    namespace::Net,
    netdev::{links::Wanted, Port, What},
    sched::reschedule_if_needed,
};

/// What a network namespace has of them.
#[derive(Default)]
pub struct Left {
    pub devices: Vec<WireguardDevice>,
    pub peers: Vec<WireguardPeer>,
    pub prefixes: Vec<WireguardPrefixes>,
    /// How many packets wait for a key at each interface that has any, by the
    /// numbers of these. They do not go on.
    pub waiting: Vec<(u32, u64)>,
}

/// What `net`, which has this `number`, has of WireGuard interfaces.
/// `number_of` says the number of each network namespace. From here on nothing
/// is sealed with the keys of their peers before they [stay](super::stay).
pub fn recorded(
    net: &Net,
    number: u32,
    number_of: impl Fn(&Net) -> Result<u32, Errno>,
) -> Result<Left, Errno> {
    let mut left = Left::default();
    for link in net.config().links.iter() {
        if let What::Wireguard(device) = link.interface.what() {
            device.recorded((number, link.index()), &number_of, &mut left)?;
        }
    }
    Ok(left)
}

impl Wireguard {
    /// Adds the interface to `left`, which has this place.
    fn recorded(
        &self,
        (net, interface): (u32, u32),
        number_of: impl Fn(&Net) -> Result<u32, Errno>,
        left: &mut Left,
    ) -> Result<(), Errno> {
        // All that is to happen to its peers has happened to them then.
        let held = self.hold()?;
        let Self {
            me: _,
            port: _,
            origin,
            user: _,
            seats: _,
            // Those are held.
            settings: _,
            missed: _,
            ended: _,
            identity,
            checker: _,
            peers: _,
            table: _,
            indexes: _,
            sockets,
            mark,
            // That of the interface.
            mtu: _,
            _number: _,
        } = self;
        let private = match &*identity.read() {
            Some(identity) => Some(secret_left(identity.private())?),
            None => None,
        };
        let own = WireguardDevice {
            net,
            interface,
            origin: number_of(origin)?,
            private,
            port: sockets.lock().port,
            mark: mark.load(Ordering::Relaxed),
        };
        push(&mut left.devices, own)?;
        let mut waiting = 0;
        for (place, peer) in (0..).zip(held.peers(0)) {
            let (own, waits) = peer.recorded((net, interface), place)?;
            push(&mut left.peers, own)?;
            waiting += waits;
            for (_, prefix) in held.allowed(peer, 0) {
                let to = RoutePrefix {
                    host: host(prefix.address()),
                    len: prefix.bits(),
                };
                left.add((net, interface), WireguardPrefix { peer: place, to })?;
            }
            reschedule_if_needed();
        }
        if waiting != 0 {
            push(&mut left.waiting, (interface, waiting))?;
        }
        Ok(())
    }
}

impl Left {
    /// Adds a prefix of a peer of the interface at this place.
    fn add(&mut self, (net, interface): (u32, u32), one: WireguardPrefix) -> Result<(), Errno> {
        let has_room = |some: &WireguardPrefixes| {
            (some.net, some.interface) == (net, interface)
                && some.prefixes.len() < WireguardPrefixes::MOST
        };
        if !self.prefixes.last().is_some_and(has_room) {
            let some = WireguardPrefixes {
                net,
                interface,
                prefixes: Vec::new(),
            };
            push(&mut self.prefixes, some)?;
        }
        let last = self.prefixes.last_mut().ok_or(Errno::ENOMEM)?;
        push(&mut last.prefixes, one)
    }
}

pub(super) fn secret_left(secret: &Secret<32>) -> Result<SecretKey, Errno> {
    let mut left = SecretKey::zeroes().map_err(|_| Errno::ENOMEM)?;
    random::copy_key(left.bytes_mut(), &secret[..]);
    Ok(left)
}

pub(super) fn secret_again(left: &SecretKey) -> Secret<32> {
    Secret::copy(left.bytes())
}

/// The highest MTU of such an interface.
pub const fn most_mtu() -> usize {
    MAX_MTU
}

/// Whether this kernel can have the private key of `left`.
pub fn check(left: &WireguardDevice) -> Result<(), Why> {
    let is_zero = |key: &SecretKey| secret_again(key).is_zero();
    match left.private.as_ref().is_some_and(is_zero) {
        true => Err(Why::Value("a key that nobody has")),
        false => Ok(()),
    }
}

/// The device `left` of `record` with its peers, which has its sockets in
/// `origin` once it comes up, but is in no namespace yet, and what its
/// interface begins with that has to be `own` again.
pub fn arrived<'a>(
    record: &Record,
    left: &WireguardDevice,
    own: &'a parts::Interface,
    origin: &Net,
) -> Result<(Arc<Port>, Wanted<'a>), Errno> {
    let WireguardDevice {
        net,
        interface,
        origin: _,
        private,
        port: own_port,
        mark,
    } = left;
    let port = port(origin)?;
    let device = of(&port).ok_or(Errno::ENODEV)?;
    let mut held = device.hold()?;
    if let Some(private) = private {
        held.set_private(&secret_again(private));
        device.identity.read().as_ref().ok_or(Errno::EINVAL)?;
    }
    held.set_mark(*mark);
    held.set_port(*own_port)?;
    let peers = of_net(&record.wireguard_peers, *net);
    let peers = of_interface(peers, *interface, |peer| peer.interface);
    for left in peers {
        held.arrive(&Peer::arrived(device.arc(), left)?)?;
        reschedule_if_needed();
    }
    let prefixes = of_net(&record.wireguard_prefixes, *net);
    let prefixes = of_interface(prefixes, *interface, |some| some.interface);
    for WireguardPrefix { peer, to } in prefixes.iter().flat_map(|some| &some.prefixes) {
        let prefix = Prefix::new(host_again(&to.host), to.len).ok_or(Errno::EINVAL)?;
        held.allow_again((*peer).into(), prefix)?;
        reschedule_if_needed();
    }
    drop(held);
    let wanted = Wanted {
        name: &own.name.0,
        index: Some(*interface),
        ..Wanted::default()
    };
    Ok((port, wanted))
}

/// Those of `all` that are of `interface`, by which they are in order.
fn of_interface<T>(all: &[T], interface: u32, number: impl Fn(&T) -> u32) -> &[T] {
    let from = all.partition_point(|at| number(at) < interface);
    let end = all.partition_point(|at| number(at) <= interface);
    &all[from..end]
}
