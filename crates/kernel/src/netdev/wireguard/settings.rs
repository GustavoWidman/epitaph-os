//! What programs set of an interface and read of it. [`Changing`] is the
//! right to change it, and [`Shown`] what it was at one moment.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::{net::SocketAddr, sync::atomic::Ordering, time::Duration};

use abi::Errno;
use cred::Capability;
use wireguard::{
    allowed::{Allowed, Prefix},
    cookie::Checker,
    handshake::Identity,
    PublicKey, Secret,
};

use super::{
    peer::{Endpoint, Peer},
    Wireguard,
};
use crate::{inet, random, sched, sync::MutexGuard};

/// The most peers of an interface, as on Linux.
const MOST_PEERS: usize = 1 << 20;

#[derive(Default)]
pub struct Settings {
    /// The peers in the order they came.
    peers: BTreeMap<u64, Arc<Peer>>,
    allowed: Allowed<Arc<Peer>>,
    next: u64,
    /// The peers know that the interface is up, and how often it went down
    /// before.
    up: bool,
    downs: u64,
    /// The interface is gone.
    ended: bool,
}

impl Settings {
    /// The peers in turn. There may be very many, so others get the CPU
    /// between two of them.
    fn each_peer(&self) -> impl Iterator<Item = &Arc<Peer>> {
        let peers = self.peers.values();
        peers.inspect(|_| sched::reschedule_if_needed())
    }
}

/// What an interface was like.
pub struct Shown {
    pub port: u16,
    pub mark: u32,
    pub keys: Option<(Secret<32>, PublicKey)>,
    pub peers: Vec<ShownPeer>,
}

pub struct ShownPeer {
    pub key: PublicKey,
    pub preshared: Secret<32>,
    pub endpoint: Option<SocketAddr>,
    /// How often it gets a sign of life, in seconds, or zero.
    pub interval: u16,
    pub last_handshake: Duration,
    pub received: u64,
    pub sent: u64,
    pub allowed: Vec<Prefix>,
}

/// The settings, while the caller alone changes them. What it did to the
/// addresses counts for packets when this is dropped.
pub struct Changing<'a> {
    device: &'a Wireguard,
    settings: MutexGuard<'a, Settings>,
    rerouted: bool,
}

impl Drop for Changing<'_> {
    fn drop(&mut self) {
        if self.rerouted {
            let table = self.settings.allowed.table().clone();
            self.device.table.lock().publish(table);
        }
    }
}

impl Wireguard {
    /// Waits for others to be done with the settings: `ENODEV` if the
    /// interface is gone then.
    pub fn change(&self) -> Result<Changing<'_>, Errno> {
        let mut settings = self.settings.lock();
        if settings.ended {
            return Err(Errno::ENODEV);
        }
        self.settle(&mut settings);
        Ok(Changing {
            device: self,
            settings,
            rerouted: false,
        })
    }

    /// Tells the peers whether the interface is up.
    fn settle(&self, settings: &mut Settings) {
        let (up, downs) = {
            let sockets = self.sockets.lock();
            (sockets.up, sockets.downs)
        };
        if core::mem::replace(&mut settings.downs, downs) != downs {
            settings.up = false;
            settings.each_peer().for_each(|peer| peer.stop());
        }
        if up && !core::mem::replace(&mut settings.up, up) {
            settings.each_peer().for_each(Peer::start);
        }
    }

    /// Does what follows after the interface came up or went down, or lost
    /// its sockets.
    pub(super) fn follow_state(&self) {
        let Ok(changing) = self.change() else {
            return;
        };
        if self.sockets.lock().ended {
            changing.forget_sources();
        }
    }

    /// Lets go of all peers and wipes the keys: the interface is gone.
    pub(super) fn finish(&self) {
        if let Ok(mut changing) = self.change() {
            changing.remove_peers();
            changing.settings.ended = true;
        }
        *self.checker.lock() = None;
        *self.identity.write() = None;
    }

    pub fn shown(&self) -> Result<Shown, Errno> {
        let changing = self.change()?;
        let settings = &changing.settings;
        let peers = settings.each_peer().map(|peer| {
            let told = peer.told();
            ShownPeer {
                key: peer.key,
                preshared: peer.shaking.lock().handshake.preshared().clone(),
                endpoint: told.endpoint,
                interval: told
                    .interval
                    .map_or(0, |interval| interval.as_secs() as u16),
                last_handshake: told.last_handshake,
                received: told.received,
                sent: told.sent,
                allowed: settings
                    .allowed
                    .of(peer.id, 0)
                    .map(|(_, prefix)| prefix)
                    .collect(),
            }
        });
        let keys = |identity: &Identity| (identity.private().clone(), *identity.public());
        Ok(Shown {
            port: self.sockets.lock().port,
            mark: self.mark.load(Ordering::Relaxed),
            keys: self.identity.read().as_ref().map(keys),
            peers: peers.collect(),
        })
    }
}

impl Changing<'_> {
    /// `EPERM` unless the caller may do things in the namespace that has the
    /// sockets, which other packets there feel.
    pub fn require_origin(&self) -> Result<(), Errno> {
        if self.device.sockets.lock().ended {
            return Err(Errno::EPERM);
        }
        self.device.origin.require(Capability::NetAdmin)
    }

    fn forget_sources(&self) {
        let peers = self.settings.each_peer();
        peers.for_each(|peer| peer.forget_source());
    }

    /// Sets the mark that rules see on the outer packets.
    pub fn set_mark(&mut self, mark: u32) {
        self.device.mark.store(mark, Ordering::Relaxed);
        self.forget_sources();
    }

    /// Has the sockets on another port, zero for any.
    pub fn set_port(&mut self, port: u16) -> Result<(), Errno> {
        let up = {
            let mut sockets = self.device.sockets.lock();
            if sockets.port == port {
                return Ok(());
            }
            if !sockets.up {
                sockets.port = port;
            }
            sockets.up
        };
        self.forget_sources();
        match up {
            true => self.device.bind(port, false),
            false => Ok(()),
        }
    }

    pub fn remove_peers(&mut self) {
        while let Some((_, peer)) = self.settings.peers.pop_first() {
            self.forget(&peer);
            sched::reschedule_if_needed();
        }
    }

    pub fn remove(&mut self, peer: &Arc<Peer>) {
        self.settings.peers.remove(&peer.id);
        self.forget(peer);
    }

    fn forget(&mut self, peer: &Arc<Peer>) {
        self.settings.allowed.remove_all(peer.id);
        self.rerouted = true;
        self.device.peers.lock().remove(&peer.key);
        peer.end();
    }

    /// Makes the interface the owner of `private`, or of no key for zeroes. A
    /// peer that has the same key goes.
    pub fn set_private(&mut self, private: &Secret<32>) {
        let device = self.device;
        let same = |identity: &Identity| identity.private() == private;
        let held = device.identity.read().as_ref().map(same);
        if held.unwrap_or(private.is_zero()) {
            return;
        }
        let new = Identity::new(private);
        let twin = new.as_ref().and_then(|new| device.peer(new.public()));
        if let Some(twin) = twin {
            self.remove(&twin);
        }
        let mut identity = device.identity.write();
        let first = identity.is_none() && new.is_some();
        *identity = new;
        *device.checker.lock() = identity.as_ref().map(|identity| {
            let random = Secret::with(|bytes| random::fill(bytes));
            Checker::new(identity.public(), random, inet::now())
        });
        for peer in self.settings.each_peer() {
            peer.identify(identity.as_ref());
            if first && self.settings.up {
                peer.send_staged();
            }
        }
    }

    pub fn peer(&self, key: &PublicKey) -> Option<Arc<Peer>> {
        self.device.peer(key)
    }

    /// Adds the peer with `key`. `None` for the interface's own key, which no
    /// other has.
    pub fn add(&mut self, key: &PublicKey) -> Result<Option<Arc<Peer>>, Errno> {
        let device = self.device;
        let identity = device.identity.read();
        let identity = identity.as_ref();
        if identity.is_some_and(|identity| identity.public() == key) {
            return Ok(None);
        }
        if self.settings.peers.len() >= MOST_PEERS {
            return Err(Errno::ENOMEM);
        }
        let id = self.settings.next;
        self.settings.next += 1;
        let peer = Peer::new(device.arc(), id, *key, identity);
        self.settings.peers.insert(id, peer.clone());
        device.peers.lock().insert(*key, peer.clone());
        if self.settings.up {
            peer.start();
        }
        Ok(Some(peer))
    }

    pub fn preshare(&self, peer: &Peer, key: Secret<32>) {
        peer.preshare(key);
    }

    pub fn set_endpoint(&self, peer: &Peer, address: SocketAddr) {
        peer.set_endpoint(Endpoint {
            address,
            source: None,
            interface: 0,
        });
    }

    /// Gives `prefix` to `peer`, whoever had it.
    pub fn allow(&mut self, peer: &Arc<Peer>, prefix: Prefix) {
        self.settings.allowed.insert(prefix, peer.id, peer);
        self.rerouted = true;
    }

    /// Takes `prefix` from `peer`, or all it has.
    pub fn disallow(&mut self, peer: &Peer, prefix: Option<Prefix>) {
        match prefix {
            Some(prefix) => self.settings.allowed.remove(prefix, peer.id),
            None => self.settings.allowed.remove_all(peer.id),
        }
        self.rerouted = true;
    }

    /// Gives `peer` a sign of life every so many seconds, or never for zero.
    pub fn set_interval(&self, peer: &Arc<Peer>, seconds: u16) {
        peer.set_interval(seconds, self.settings.up);
    }

    /// Sends what waits for `peer`, after all else about it is set.
    pub fn send_staged(&self, peer: &Arc<Peer>) {
        if self.settings.up {
            peer.send_staged();
        }
    }
}
