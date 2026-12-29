//! What programs set of an interface and read of it. [`Held`] is the right to
//! do either.
//!
//! An interface may have a million peers. What is done for all of them
//! because it came up, went down or is gone happens in steps, each a turn of
//! the [`workers`](super::workers), and who holds the settings meanwhile does
//! not keep them waiting.

use alloc::{collections::BTreeMap, sync::Arc};
use core::{
    net::SocketAddr,
    sync::atomic::{fence, Ordering},
};

use abi::Errno;
use cred::Capability;
use order::store_first;
use wireguard::{
    allowed::{Allowed, Prefix},
    cookie::Checker,
    handshake::Identity,
    PublicKey, Secret,
};

use super::{
    forget,
    peer::{Endpoint, Peer},
    Wireguard,
};
use crate::{
    cgroup::memory::{self, Holds, Waited},
    inet,
    process::signal,
    random, sched,
    sync::MutexGuard,
};

/// The most peers of an interface, as on Linux.
const MOST_PEERS: usize = 1 << 20;
/// How many peers one step does something for, and how many prefixes it takes
/// from them.
const STEP: usize = 64;
const PREFIXES: usize = 256;
/// After how many changed prefixes packets see them. What they saw before is
/// let go of at once then, which must not take long.
const REROUTE: usize = 1024;

/// `ENOMEM` if there is no memory for one more of the things that a program
/// may have any number of.
pub fn asked() -> Result<(), Errno> {
    memory::check()?;
    match memory::wait_for_some(Holds::Something) {
        Waited::Enough => Ok(()),
        Waited::Ends => Err(Errno::EINTR),
        Waited::Never => Err(Errno::ENOMEM),
    }
}

#[derive(Default)]
pub struct Settings {
    /// The peers in the order they came.
    peers: BTreeMap<u64, Arc<Peer>>,
    allowed: Allowed<Arc<Peer>>,
    next: u64,
    /// The peers were told that the interface is up, and how often it went
    /// down before.
    up: bool,
    downs: u64,
    /// How many peers are still to be told of the last change, and the id
    /// that they begin from. After the last peer comes the first.
    untold: usize,
    from: u64,
    /// How many prefixes changed that packets do not see yet.
    rerouted: usize,
    /// How often a program changed something.
    changes: u32,
}

impl Settings {
    /// The peers in turn. There may be very many, so others get the CPU
    /// between two of them.
    pub(super) fn each_peer(&self) -> impl Iterator<Item = &Arc<Peer>> {
        let peers = self.peers.values();
        peers.inspect(|_| sched::reschedule_if_needed())
    }
}

/// What an interface is like, but for its peers.
pub struct Shown {
    pub port: u16,
    pub mark: u32,
    pub keys: Option<(Secret<32>, PublicKey)>,
}

/// The settings, while the caller alone reads and changes them.
pub struct Held<'a> {
    device: &'a Wireguard,
    settings: MutexGuard<'a, Settings>,
    // Dropped after the settings are free.
    _after: After<'a>,
}

/// Has done what somebody could not do meanwhile.
struct After<'a>(&'a Wireguard);

impl Drop for After<'_> {
    fn drop(&mut self) {
        // Whoever found the lock taken had stored `missed` before. This
        // looks only after the lock is free for everybody.
        fence(Ordering::SeqCst);
        if self.0.missed.swap(false, Ordering::AcqRel) {
            self.0.seats.walk(self.0.arc());
        }
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.reroute(1);
    }
}

impl Wireguard {
    /// What `each` makes of all peers together.
    pub(super) fn sum_of_peers(&self, each: impl FnMut(&Arc<Peer>) -> usize) -> usize {
        self.settings.lock().each_peer().map(each).sum()
    }

    /// Waits for others to be done with the settings, and has the peers
    /// know whether the interface is up: `ENODEV` if it is gone.
    pub fn hold(&self) -> Result<Held<'_>, Errno> {
        let mut held = self.held(self.settings.lock());
        if self.ended.load(Ordering::Acquire) {
            return Err(Errno::ENODEV);
        }
        // The interface may have gone down and come up again, for which each
        // peer has two turns. Who goes on changing it keeps nobody here.
        let steps = 2 * held.settings.peers.len().div_ceil(STEP) + 1;
        for _ in 0..steps {
            if held.tell_some() {
                break;
            }
            let task = sched::current();
            if task.user().is_some_and(signal::is_killed) {
                return Err(Errno::EINTR);
            }
            sched::reschedule_if_needed();
        }
        Ok(held)
    }

    fn held<'a>(&'a self, settings: MutexGuard<'a, Settings>) -> Held<'a> {
        Held {
            device: self,
            settings,
            _after: After(self),
        }
    }

    /// Goes a step on with what the peers are to follow: the interface came
    /// up, went down or is gone.
    pub(super) fn walk(&self) {
        store_first(&self.missed, true);
        let Some(settings) = self.settings.try_lock() else {
            // Who has them sees that this did not happen.
            return;
        };
        self.missed.store(false, Ordering::Relaxed);
        let mut held = self.held(settings);
        let done = match self.ended.load(Ordering::Acquire) {
            true => held.end_some(),
            false => held.tell_some(),
        };
        drop(held);
        if !done {
            self.seats.walk(self.arc());
        }
    }
}

impl Held<'_> {
    /// Tells some of the peers whether the interface is up, and returns
    /// whether all know.
    fn tell_some(&mut self) -> bool {
        let (up, downs) = {
            let sockets = self.device.sockets.lock();
            (sockets.up, sockets.downs)
        };
        let settings = &mut *self.settings;
        if core::mem::replace(&mut settings.downs, downs) != downs {
            settings.up = false;
            settings.untold = settings.peers.len();
        }
        if settings.untold == 0 && up && !settings.up {
            settings.up = true;
            settings.untold = settings.peers.len();
        }
        // Some may be gone since.
        let peers = &settings.peers;
        settings.untold = settings.untold.min(peers.len());
        let from = settings.from;
        let round = peers.range(from..).chain(peers.range(..from));
        for (id, peer) in round.take(settings.untold.min(STEP)) {
            match settings.up {
                true => peer.start(),
                false => peer.stop(),
            }
            settings.from = id + 1;
            settings.untold -= 1;
            sched::reschedule_if_needed();
        }
        settings.untold == 0 && settings.up == up
    }

    /// Lets go of some of the peers, and at last of the keys: the interface
    /// is gone. Returns whether nothing is left.
    fn end_some(&mut self) -> bool {
        for _ in 0..STEP {
            let first = self.settings.peers.first_key_value();
            let Some(peer) = first.map(|(_, peer)| peer.clone()) else {
                *self.device.checker.lock() = None;
                *self.device.identity.write() = None;
                return true;
            };
            if !self.forget_some(&peer) {
                break;
            }
            sched::reschedule_if_needed();
        }
        false
    }

    /// Has packets see the changed prefixes if there are `least`.
    fn reroute(&mut self, least: usize) {
        if self.settings.rerouted >= least {
            self.settings.rerouted = 0;
            let table = self.settings.allowed.table().clone();
            self.device.table.lock().publish(table);
        }
    }

    fn changed_prefixes(&mut self, count: usize) {
        self.settings.rerouted += count;
        self.reroute(REROUTE);
    }

    /// Notes that a program is about to change something.
    pub fn change(&mut self) {
        self.settings.changes = self.settings.changes.wrapping_add(1);
    }

    /// A number that is another one after each change.
    pub fn changes(&self) -> u32 {
        self.settings.changes
    }

    pub fn shown(&self) -> Shown {
        let device = self.device;
        let keys = |identity: &Identity| (identity.private().clone(), *identity.public());
        Shown {
            port: device.sockets.lock().port,
            mark: device.mark.load(Ordering::Relaxed),
            keys: device.identity.read().as_ref().map(keys),
        }
    }

    /// The peers from the one with the id `from` on.
    pub fn peers(&self, from: u64) -> impl Iterator<Item = &Arc<Peer>> {
        self.settings.peers.range(from..).map(|(_, peer)| peer)
    }

    /// The prefixes of `peer` from the place `from` on, each with its place.
    pub fn allowed(&self, peer: &Peer, from: u64) -> impl Iterator<Item = (u64, Prefix)> + '_ {
        self.settings.allowed.of(peer.id, from)
    }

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
        while let Some((_, peer)) = self.settings.peers.first_key_value() {
            let peer = peer.clone();
            self.remove(&peer);
        }
    }

    pub fn remove(&mut self, peer: &Arc<Peer>) {
        while !self.forget_some(peer) {
            sched::reschedule_if_needed();
        }
        sched::reschedule_if_needed();
    }

    /// Takes some prefixes from `peer`, and if it has no more, the peer out
    /// of use. Returns whether it is gone.
    fn forget_some(&mut self, peer: &Arc<Peer>) -> bool {
        if self.disallow_some(peer) {
            return false;
        }
        self.settings.peers.remove(&peer.id);
        self.device.peers.lock().remove(&peer.key);
        peer.end();
        true
    }

    /// Takes some prefixes from `peer`. Returns whether it may have more.
    fn disallow_some(&mut self, peer: &Peer) -> bool {
        let count = self.settings.allowed.remove_some(peer.id, PREFIXES);
        self.changed_prefixes(count);
        count == PREFIXES
    }

    /// Makes the interface the owner of `private`, or of no key for zeroes. A
    /// peer that has the same key goes.
    pub fn set_private(&mut self, private: &Secret<32>) {
        if forget::is_time() {
            return;
        }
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
        let checker = new.as_ref().map(|identity| {
            let random = Secret::with(|bytes| random::fill(bytes));
            Checker::new(identity.public(), random, inet::now())
        });
        let is_some = new.is_some();
        let old = core::mem::replace(&mut *device.identity.write(), new);
        *device.checker.lock() = checker;
        let first = old.is_none() && is_some;
        for peer in self.settings.each_peer() {
            peer.stop_sealing();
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
        let own = |identity: &Identity| identity.public() == key;
        if device.identity.read().as_ref().is_some_and(own) {
            return Ok(None);
        }
        if self.settings.peers.len() >= MOST_PEERS {
            return Err(Errno::ENOMEM);
        }
        asked()?;
        let peer = Peer::new(device.arc(), self.settings.next, *key);
        self.insert(&peer);
        if self.settings.untold != 0 {
            self.settings.untold += 1;
        } else if self.settings.up {
            peer.start();
        }
        Ok(Some(peer))
    }

    fn insert(&mut self, peer: &Arc<Peer>) {
        self.settings.next = peer.id + 1;
        self.settings.peers.insert(peer.id, peer.clone());
        self.device.peers.lock().insert(peer.key, peer.clone());
    }

    /// Adds `peer`, which another kernel had, after those with lower ids. The
    /// interface is down.
    pub fn arrive(&mut self, peer: &Arc<Peer>) -> Result<(), Errno> {
        let own = |identity: &Identity| *identity.public() == peer.key;
        if self.device.identity.read().as_ref().is_some_and(own) {
            return Err(Errno::EINVAL);
        }
        self.insert(peer);
        Ok(())
    }

    pub fn preshare(&self, peer: &Peer, key: Secret<32>) {
        if !forget::is_time() {
            peer.preshare(key);
        }
    }

    pub fn set_endpoint(&self, peer: &Peer, address: SocketAddr) {
        peer.set_endpoint(Endpoint {
            address,
            source: None,
            interface: 0,
        });
    }

    /// Gives `prefix` to `peer`, whoever had it.
    pub fn allow(&mut self, peer: &Arc<Peer>, prefix: Prefix) -> Result<(), Errno> {
        asked()?;
        self.settings.allowed.insert(prefix, peer.id, peer);
        self.changed_prefixes(1);
        Ok(())
    }

    /// Gives `prefix` to the peer `id`, as another kernel had it.
    pub fn allow_again(&mut self, id: u64, prefix: Prefix) -> Result<(), Errno> {
        let settings = &mut *self.settings;
        let peer = settings.peers.get(&id).ok_or(Errno::EINVAL)?;
        settings.allowed.insert(prefix, id, peer);
        self.changed_prefixes(1);
        Ok(())
    }

    /// Takes `prefix` from `peer`.
    pub fn disallow(&mut self, peer: &Peer, prefix: Prefix) {
        self.settings.allowed.remove(prefix, peer.id);
        self.changed_prefixes(1);
    }

    /// Takes all it has from `peer`.
    pub fn disallow_all(&mut self, peer: &Peer) {
        while self.disallow_some(peer) {
            sched::reschedule_if_needed();
        }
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
