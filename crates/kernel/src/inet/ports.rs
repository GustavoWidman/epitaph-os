//! Port tables: which sockets hold which local ports, for `bind`, for
//! picking ephemeral ports, and for finding the socket a packet is for.
//!
//! A table is split into shards by port, each under its own lock, so
//! binding or looking up one port never waits for another.

use alloc::{
    boxed::Box,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicU16, AtomicU32, Ordering},
};

use abi::Errno;
use net::ports::{bind, connect, datagram, Order, UsedUp};

use super::{flow_hash, now, sent_hash, Family, Sent, Table};
use crate::{mm::asked, sync::IrqSpinLock};

pub const SHARDS: usize = 64;

/// The ephemeral range, Linux's `ip_local_port_range`: low in the high
/// half, high in the low half.
pub struct Range {
    bounds: AtomicU32,
    width: AtomicU32,
}

impl Default for Range {
    fn default() -> Range {
        Range {
            bounds: AtomicU32::new((32768 << 16) | 60999),
            width: AtomicU32::new(0),
        }
    }
}

impl Range {
    pub fn width(&self) -> u32 {
        self.width.load(Ordering::Relaxed)
    }

    pub fn set_width(&self, width: u32) {
        self.width.store(width, Ordering::Relaxed);
    }

    pub fn get(&self) -> (u16, u16) {
        let packed = self.bounds.load(Ordering::Relaxed);
        ((packed >> 16) as u16, packed as u16)
    }

    /// Sets it, as writing `ip_local_port_range` does.
    pub fn set(&self, low: u16, high: u16) -> Result<(), Errno> {
        if low == 0 || low > high {
            return Err(Errno::EINVAL);
        }
        let packed = (u32::from(low) << 16) | u32::from(high);
        self.bounds.store(packed, Ordering::Relaxed);
        Ok(())
    }
}

/// The first port that anyone may bind, Linux's
/// `ip_unprivileged_port_start`.
pub struct Unprivileged(AtomicU16);

impl Default for Unprivileged {
    fn default() -> Unprivileged {
        Unprivileged(AtomicU16::new(1024))
    }
}

impl Unprivileged {
    pub fn start(&self) -> u16 {
        self.0.load(Ordering::Relaxed)
    }

    pub fn set_start(&self, port: u16) {
        self.0.store(port, Ordering::Relaxed);
    }
}

/// What identifies a `SO_REUSEPORT` listener group, matching Linux's
/// `inet_reuseport_add_sock`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReuseportGroup {
    pub addr: IpAddr,
    pub port: u16,
    pub family: Family,
    pub v6only: bool,
    pub device: u32,
    pub uid: u32,
}

/// One socket's hold on a port.
pub struct Entry<S> {
    /// `IP_LOCAL_PORT_RANGE`, as the socket's options have it.
    pub port_range: u32,
    /// The bound address: a wildcard, or an address of `lo`. An IPv6
    /// socket bound to an IPv4-mapped address holds the IPv4 address.
    pub addr: IpAddr,
    pub port: u16,
    pub family: Family,
    pub v6only: bool,
    pub reuseaddr: bool,
    pub reuseport: bool,
    pub listening: bool,
    pub uid: u32,
    /// The only interface the socket takes traffic from, or zero.
    pub device: u32,
    /// The peer of a connected socket.
    pub remote: Option<SocketAddr>,
    /// None for closed connections, all of which with the same rights to the
    /// port share an entry.
    pub socket: Weak<S>,
    /// How many of those there are.
    pub closed: u32,
}

/// What closed connections hold of a port. The entry with the same is theirs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Closed {
    pub family: Family,
    pub v6only: bool,
    pub reuseaddr: bool,
    pub reuseport: bool,
    pub device: u32,
}

impl<S> Entry<S> {
    /// Whether the entry takes traffic to `dst`, and how closely: 2 for
    /// its own address, 1 for a wildcard.
    fn takes(&self, dst: IpAddr) -> Option<u32> {
        match self.addr {
            IpAddr::V4(v4) if v4.is_unspecified() => dst.is_ipv4().then_some(1),
            IpAddr::V6(v6) if v6.is_unspecified() => (dst.is_ipv6() || !self.v6only).then_some(1),
            addr => (addr == dst).then_some(2),
        }
    }

    /// Whether two entries' addresses can take the same traffic.
    fn overlaps(&self, other: &Entry<S>) -> bool {
        let wild = |entry: &Entry<S>| entry.addr.is_unspecified();
        match (self.addr, other.addr) {
            (IpAddr::V4(a), IpAddr::V4(b)) => a == b || wild(self) || wild(other),
            (IpAddr::V6(a), IpAddr::V6(b)) => a == b || wild(self) || wild(other),
            (IpAddr::V4(_), IpAddr::V6(_)) => wild(other) && !other.v6only,
            (IpAddr::V6(_), IpAddr::V4(_)) => wild(self) && !self.v6only,
        }
    }

    /// Whether both can get the same traffic on one port.
    fn meets(&self, held: &Entry<S>) -> bool {
        let apart = self.device != 0 && held.device != 0 && self.device != held.device;
        !apart && self.overlaps(held)
    }

    /// Whether `self`, being bound, may not share the port with `held`,
    /// as Linux's `inet_bind_conflict` rules.
    fn conflicts(&self, held: &Entry<S>) -> bool {
        if !self.meets(held) {
            return false;
        }
        if self.reuseaddr && held.reuseaddr && !held.listening && !self.listening {
            return false;
        }
        // Whose a closed connection was does not count.
        let same_user = held.closed != 0 || self.uid == held.uid;
        !(self.reuseport && held.reuseport && same_user)
    }

    /// Whether it is the entry of closed connections with these rights.
    fn is_of(&self, port: u16, addr: IpAddr, closed: Closed) -> bool {
        self.closed != 0 && self.port == port && self.addr == addr && self.rights() == closed
    }

    fn rights(&self) -> Closed {
        Closed {
            family: self.family,
            v6only: self.v6only,
            reuseaddr: self.reuseaddr,
            reuseport: self.reuseport,
            device: self.device,
        }
    }

    fn is(&self, socket: *const S) -> bool {
        Weak::as_ptr(&self.socket) == socket
    }
}

/// Who takes a port, which decides the ephemeral ones it gets.
pub enum Taker<'a, S> {
    /// `connect` of a stream socket. The new connection takes a port only
    /// when this says that it may share it with every entry that holds it.
    Connect(&'a dyn Fn(&Entry<S>) -> bool),
    /// `bind` or `listen` of a stream socket.
    Stream,
    Datagram,
}

/// How far the ports that connections took have come, on the whole machine.
/// Peers whose hashes choose the same count share it, and each can tell from
/// its ports how many connections the others got, so there are as many counts as
/// Linux has: they take 256 KiB.
static TAKEN: [AtomicU32; 1 << 16] = [const { AtomicU32::new(0) }; 1 << 16];

pub struct Ports<S> {
    shards: Box<[IrqSpinLock<Vec<Entry<S>>>]>,
    used_up: UsedUp,
}

impl<S> Default for Ports<S> {
    fn default() -> Ports<S> {
        Ports {
            shards: (0..SHARDS).map(|_| IrqSpinLock::default()).collect(),
            used_up: UsedUp::default(),
        }
    }
}

impl<S> Ports<S> {
    fn shard(&self, port: u16) -> &IrqSpinLock<Vec<Entry<S>>> {
        // Most connections have ports of one parity.
        &self.shards[usize::from(port / 2) % SHARDS]
    }

    /// Takes `entry.port`, or with port 0 an ephemeral port of `range`, for
    /// the entry. A port that the system picks is shared with no entry that
    /// can get the same traffic, whatever `SO_REUSEADDR` and `SO_REUSEPORT`
    /// say.
    pub fn bind(&self, entry: Entry<S>, range: &Range, taker: Taker<'_, S>) -> Result<u16, Errno> {
        if entry.port != 0 {
            let mut shard = self.shard(entry.port).lock();
            let port = entry.port;
            if shard
                .iter()
                .any(|held| held.port == port && entry.conflicts(held))
            {
                return Err(Errno::EADDRINUSE);
            }
            asked::grow(&mut shard, 1)?;
            shard.push(entry);
            return Ok(port);
        }
        let (mut low, mut high) = range.get();
        // IP_LOCAL_PORT_RANGE can narrow either end of the namespace range.
        let own = entry.port_range != 0;
        let first = entry.port_range as u16;
        let last = (entry.port_range >> 16) as u16;
        if (low..=high).contains(&first) {
            low = first;
        }
        if (low..=high).contains(&last) {
            high = last;
        }
        let mut random = [0; 8];
        crate::random::fill(&mut random);
        let random = u64::from_ne_bytes(random);
        let taken = match taker {
            Taker::Connect(shares) => {
                // As in Linux, the ports of a peer start at a secret place,
                // and go on by a random distance past those tried.
                let step = if own { 1 } else { 2 };
                let local = SocketAddr::new(entry.addr, 0);
                let hash = sent_hash(local, entry.remote.unwrap_or(local), Sent::Ports);
                // The ports show the lower bits.
                let peer = hash as u32;
                let count = &TAKEN[(hash >> 32) as usize % TAKEN.len()];
                let start = peer.wrapping_add(count.fetch_add(step, Ordering::Relaxed));
                let order = match own {
                    true => Order::Turn,
                    false if self.used_up.holds(peer, now) => Order::Swapped,
                    false => Order::Halves,
                };
                let ports = connect(low..=high, order, start, range.width(), random as u32);
                self.take_first(entry, ports, |_, held| shares(held))?
                    .inspect(|&(port, tried)| {
                        let further = (tried as u32).max((random >> 32) as u32 % 8);
                        count.fetch_add(further * step, Ordering::Relaxed);
                        if order == Order::Halves && (port - low) % 2 != 0 {
                            self.used_up.note(peer, now());
                        }
                    })
            }
            Taker::Stream => {
                let ports = bind(low..=high, entry.reuseaddr, random);
                self.take_first(entry, ports, |entry, held| !entry.meets(held))?
            }
            Taker::Datagram => {
                let ports = datagram(low..=high, random as u32);
                self.take_first(entry, ports, |entry, held| !entry.meets(held))?
            }
        };
        taken.map(|(port, _)| port).ok_or(Errno::EADDRINUSE)
    }

    /// Gives the entry the first of `ports` that it `shares` with all its
    /// holders, and tells how many it tried before. `ENOMEM` if there is no
    /// memory for one more in the list of that port.
    fn take_first(
        &self,
        mut entry: Entry<S>,
        ports: impl Iterator<Item = u16>,
        shares: impl Fn(&Entry<S>, &Entry<S>) -> bool,
    ) -> Result<Option<(u16, usize)>, Errno> {
        for (tried, port) in ports.enumerate() {
            let mut shard = self.shard(port).lock();
            let mut held = shard.iter().filter(|held| held.port == port);
            if held.all(|held| shares(&entry, held)) {
                entry.port = port;
                asked::grow(&mut shard, 1)?;
                shard.push(entry);
                return Ok(Some((port, tried)));
            }
        }
        Ok(None)
    }

    /// Adds an entry without checking for conflicts: a connection a
    /// listener accepted shares the listener's port. `ENOMEM` if there is no
    /// memory for it.
    pub fn add(&self, entry: Entry<S>) -> Result<(), Errno> {
        let mut shard = self.shard(entry.port).lock();
        asked::grow(&mut shard, 1)?;
        shard.push(entry);
        Ok(())
    }

    pub fn remove(&self, port: u16, socket: *const S) {
        let mut shard = self.shard(port).lock();
        if let Some(at) = shard.iter().position(|held| held.is(socket)) {
            shard.swap_remove(at);
        }
    }

    /// The connection of `socket`, which has the address `addr`, holds `port`
    /// without its socket from here on, until [`Ports::let_go`]. The socket
    /// `keeps` its own hold if a program picked the port and has it open. None
    /// if there is no memory for the connection's.
    pub fn close(&self, port: u16, socket: *const S, addr: IpAddr, keeps: bool) -> Option<Closed> {
        let mut shard = self.shard(port).lock();
        let at = shard.iter().position(|held| held.is(socket))?;
        let held = &shard[at];
        let (rights, uid, port_range) = (held.rights(), held.uid, held.port_range);
        if !keeps {
            shard.swap_remove(at);
        }
        let others = shard.iter_mut().find(|held| held.is_of(port, addr, rights));
        if let Some(others) = others {
            others.closed += 1;
            return Some(rights);
        }
        asked::grow(&mut shard, 1).ok()?;
        shard.push(Entry {
            port_range,
            addr,
            port,
            family: rights.family,
            v6only: rights.v6only,
            reuseaddr: rights.reuseaddr,
            reuseport: rights.reuseport,
            listening: false,
            uid,
            device: rights.device,
            remote: None,
            socket: Weak::new(),
            closed: 1,
        });
        Some(rights)
    }

    /// One closed connection fewer holds `port`.
    pub fn let_go(&self, port: u16, addr: IpAddr, rights: Closed) {
        let mut shard = self.shard(port).lock();
        let theirs = |held: &Entry<S>| held.is_of(port, addr, rights);
        if let Some(at) = shard.iter().position(theirs) {
            shard[at].closed -= 1;
            if shard[at].closed == 0 {
                shard.swap_remove(at);
            }
        }
    }

    /// Forgets who holds the ports of one shard, for a network namespace that
    /// ends: how many entries there were.
    pub fn clear(&self, shard: usize) -> usize {
        let held = core::mem::take(&mut *self.shards[shard].lock());
        held.len()
    }

    /// Changes the entry of `socket`; fails with `EADDRINUSE` when the
    /// changed entry would conflict with another.
    pub fn update(
        &self,
        port: u16,
        socket: *const S,
        change: impl FnOnce(&mut Entry<S>),
    ) -> Result<(), Errno> {
        let mut shard = self.shard(port).lock();
        let Some(index) = shard.iter().position(|held| held.is(socket)) else {
            return Ok(());
        };
        let mut entry = shard.swap_remove(index);
        let old = (entry.listening, entry.remote);
        change(&mut entry);
        if entry.listening
            && !old.0
            && shard
                .iter()
                .any(|held| held.port == port && held.listening && entry.conflicts(held))
        {
            entry.listening = old.0;
            entry.remote = old.1;
            shard.push(entry);
            return Err(Errno::EADDRINUSE);
        }
        shard.push(entry);
        Ok(())
    }

    /// The socket on `port` that takes traffic from `src` to `dst` best,
    /// among the entries `eligible` accepts. Traffic that came in by
    /// `index` goes past the sockets bound to another interface. Sockets that share the port
    /// through `SO_REUSEPORT` take turns by a hash of the addresses.
    pub fn lookup(
        &self,
        port: u16,
        dst: IpAddr,
        src: SocketAddr,
        index: Option<u32>,
        eligible: impl Fn(&Entry<S>) -> bool,
    ) -> Option<Arc<S>> {
        let shard = self.shard(port).lock();
        let mut best = 0;
        let mut group = 0u64;
        let score = |held: &Entry<S>| -> Option<u32> {
            if held.port != port || !eligible(held) {
                return None;
            }
            let mut score = held.takes(dst)?;
            match held.remote {
                Some(remote) if remote != src => return None,
                Some(_) => score += 8,
                None => {}
            }
            match index {
                _ if held.device == 0 => {}
                Some(index) if held.device != index => return None,
                _ => score += 4,
            }
            Some(score)
        };
        for held in shard.iter() {
            match score(held) {
                Some(score) if score > best => {
                    best = score;
                    group = 1;
                }
                Some(score) if score == best => group += 1,
                _ => {}
            }
        }
        if best == 0 {
            return None;
        }
        let pick = flow_hash(SocketAddr::new(dst, port), src, Table::Groups) % group;
        let mut index = 0;
        for held in shard.iter() {
            if score(held) != Some(best) {
                continue;
            }
            if index == pick || !held.reuseport {
                if let Some(socket) = held.socket.upgrade() {
                    return Some(socket);
                }
            }
            index += 1;
        }
        None
    }

    /// Picks a live listener in `group`, other than `exclude`, by a hash of the
    /// connection's addresses, as Linux's `reuseport_migrate_sock` does without
    /// a BPF program.
    pub fn migrate(
        &self,
        group: ReuseportGroup,
        local: SocketAddr,
        remote: SocketAddr,
        exclude: *const S,
    ) -> Option<Arc<S>> {
        let shard = self.shard(group.port).lock();
        let matches = |held: &Entry<S>| {
            held.port == group.port
                && held.listening
                && held.reuseport
                && held.family == group.family
                && held.v6only == group.v6only
                && held.device == group.device
                && held.uid == group.uid
                && held.addr == group.addr
                && !held.is(exclude)
        };
        let count = shard.iter().filter(|held| matches(held)).count() as u64;
        if count == 0 {
            return None;
        }
        let pick = flow_hash(local, remote, Table::Groups) % count;
        let candidates = shard.iter().filter(|held| matches(held));
        candidates
            .clone()
            .skip(pick as usize)
            .chain(candidates.take(pick as usize))
            .find_map(|held| held.socket.upgrade())
    }

    /// Broadcast and multicast go to every match. Release the shard
    /// before visiting any socket, as a bind takes these in reverse order.
    pub fn recipients(&self, port: u16, dst: IpAddr, src: SocketAddr, index: u32) -> Vec<Arc<S>> {
        self.shard(port)
            .lock()
            .iter()
            .filter(|entry| {
                entry.port == port
                    && entry.takes(dst).is_some()
                    && (entry.device == 0 || entry.device == index)
                    && entry.remote.is_none_or(|peer| peer == src)
            })
            .filter_map(|entry| entry.socket.upgrade())
            .collect()
    }

    /// The sockets in `shard` from place `from` on, at most `most`.
    pub fn sockets_from(&self, shard: usize, from: usize, most: usize) -> Vec<Option<Arc<S>>> {
        let shard = self.shards[shard].lock();
        let held = shard.iter().skip(from).take(most);
        held.map(|held| held.socket.upgrade()).collect()
    }
}
