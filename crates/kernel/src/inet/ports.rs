//! Port tables: which sockets hold which local ports, for `bind`, for
//! picking ephemeral ports, and for finding the socket a packet is for.
//!
//! A table is split into shards by port, each under its own lock, so
//! binding or looking up one port never waits for another. Datagram sockets with
//! a peer are in shards by the port and the peer in place of that, as a server
//! can have one for each of its clients.

use alloc::{
    boxed::Box,
    collections::{btree_map::Entry, BTreeMap},
    sync::{Arc, Weak},
    vec::Vec,
};
use core::{
    marker::PhantomData,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    ops::RangeInclusive,
    sync::atomic::{AtomicU16, AtomicU32, AtomicUsize, Ordering},
};

use abi::Errno;
pub use net::ports::held::Hold;
use net::ports::{
    bind, connect, datagram,
    held::{self as holders, Holders},
    peers::Peers,
    Order, UsedUp,
};
use spin::Once;

use super::{flow_hash, now, sent_hash, Family, Sent, Table};
use crate::{
    kexec::memory::list_of,
    mm::asked,
    sched,
    sync::{get_or_make, IrqSpinLock},
};

pub const SHARDS: usize = 64;
const PEER_SHARDS: usize = 256;
/// How many lists of sockets there are with those by peer.
pub const LISTS: usize = SHARDS + PEER_SHARDS;
/// How many counts the ports share that tell whether one has sockets with a peer.
const COUNTS: usize = 1024;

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
    /// Every number but zero.
    pub fn whole() -> Range {
        Range {
            bounds: AtomicU32::new((1 << 16) | u32::from(u16::MAX)),
            width: AtomicU32::new(0),
        }
    }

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

    /// The range that a socket's `IP_LOCAL_PORT_RANGE` leaves, which can narrow
    /// either end.
    fn narrowed(&self, own: u32) -> RangeInclusive<u16> {
        let (mut low, mut high) = self.get();
        let (first, last) = (own as u16, (own >> 16) as u16);
        if (low..=high).contains(&first) {
            low = first;
        }
        if (low..=high).contains(&last) {
            high = last;
        }
        low..=high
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

/// A socket that holds a port.
pub type Holder<S> = holders::Holder<Weak<S>>;

/// What a connection has of its port besides the address, which it knows, and
/// whose it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rights {
    pub family: Family,
    pub v6only: bool,
    pub reuseaddr: bool,
    pub reuseport: bool,
    pub device: u32,
}

impl Rights {
    /// `uid` is none for a closed connection.
    pub fn hold(self, addr: IpAddr, uid: Option<u32>) -> Hold {
        Hold {
            addr,
            device: self.device,
            uid,
            v6: self.family == Family::V6,
            v6only: self.v6only,
            reuseaddr: self.reuseaddr,
            reuseport: self.reuseport,
            listening: false,
        }
    }
}

/// How a stream socket holds its port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Held {
    /// With a place of its own, as a program bound it or it listens.
    Own,
    /// As one of the connections that are counted, for a user.
    Counted(Rights, u32),
}

/// Who takes a port, which decides the ephemeral ones it gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Taker {
    /// `bind` or `listen` of a stream socket.
    Stream,
    Datagram,
    /// A datagram socket of the kernel's own. A tunnel opens it as it comes up,
    /// under the lock of the configuration and with interrupts masked, where
    /// nothing may give way.
    Kernel,
}

/// How many ports are tried before others may have the CPU.
const TURN: usize = 256;

/// How far the ports that connections took have come, on the whole machine.
/// Peers whose hashes choose the same count share it, and each can tell from
/// its ports how many connections the others got, so there are as many counts as
/// Linux has: they take 256 KiB.
static TAKEN: [AtomicU32; 1 << 16] = [const { AtomicU32::new(0) }; 1 << 16];

/// How a socket has its port.
pub struct Place {
    /// Counted among those that have it, in the order in which they came.
    pub number: u32,
    pub port: u16,
    pub hold: Hold,
    /// Whether it has a peer.
    pub is_connected: bool,
}

/// The places of all sockets that hold a port, by the address of each.
pub struct Places<S>(Vec<(usize, Place)>, PhantomData<fn(&S)>);

impl<S> Places<S> {
    pub fn of(&self, socket: *const S) -> Option<&Place> {
        let at = self.0.binary_search_by_key(&socket.addr(), |(own, _)| *own);
        Some(&self.0[at.ok()?].1)
    }
}

type Shard<S> = IrqSpinLock<BTreeMap<u16, Holders<Weak<S>>>>;

/// The sockets with a peer.
struct Connected<S> {
    shards: Box<[IrqSpinLock<Peers<Weak<S>>>]>,
    /// How many of them the ports with each remainder have, so that a datagram
    /// for a port without any does not look here.
    counts: Box<[AtomicUsize]>,
}

impl<S> Default for Connected<S> {
    fn default() -> Connected<S> {
        Connected {
            shards: (0..PEER_SHARDS).map(|_| IrqSpinLock::default()).collect(),
            counts: (0..COUNTS).map(|_| AtomicUsize::new(0)).collect(),
        }
    }
}

impl<S> Connected<S> {
    fn count(&self, port: u16) -> &AtomicUsize {
        &self.counts[usize::from(port) % COUNTS]
    }

    fn shard(&self, hash: u64) -> &IrqSpinLock<Peers<Weak<S>>> {
        &self.shards[hash as usize % PEER_SHARDS]
    }

    fn add(&self, port: u16, peer: SocketAddr, holder: Holder<S>) -> Result<(), Errno> {
        let hash = peer_hash(port, peer);
        let room = |list: &mut Vec<_>| asked::grow(list, 1);
        self.shard(hash).lock().add(hash, (port, holder), room)?;
        self.count(port).fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn remove(&self, port: u16, peer: SocketAddr, socket: *const S) -> Option<Holder<S>> {
        let hash = peer_hash(port, peer);
        let gone = self.shard(hash).lock().remove(hash, is(socket))?;
        self.count(port).fetch_sub(1, Ordering::Relaxed);
        Some(gone)
    }
}

/// Where a socket on `port` with the peer `peer` is.
fn peer_hash(port: u16, peer: SocketAddr) -> u64 {
    let any = match peer {
        SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    flow_hash(SocketAddr::new(any, port), peer, Table::Datagrams)
}

pub struct Ports<S> {
    shards: Box<[Shard<S>]>,
    /// Once a socket has a peer.
    connected: Once<Connected<S>>,
    used_up: UsedUp,
}

impl<S> Default for Ports<S> {
    fn default() -> Ports<S> {
        Ports {
            shards: (0..SHARDS).map(|_| IrqSpinLock::default()).collect(),
            connected: Once::new(),
            used_up: UsedUp::default(),
        }
    }
}

fn random() -> u64 {
    let mut random = [0; 8];
    crate::random::fill(&mut random);
    u64::from_ne_bytes(random)
}

fn is<S>(socket: *const S) -> impl Fn(&Weak<S>) -> bool {
    move |held| Weak::as_ptr(held) == socket
}

/// Takes out what `socket` `held` with the address `addr`. Nothing is dropped, as
/// the port is locked.
fn give_back<S>(
    holders: &mut Holders<Weak<S>>,
    socket: *const S,
    held: Held,
    addr: IpAddr,
) -> Option<Holder<S>> {
    match held {
        Held::Own => holders.remove(is(socket)),
        Held::Counted(rights, uid) => {
            holders.discount(&rights.hold(addr, Some(uid)));
            None
        }
    }
}

impl<S> Ports<S> {
    fn shard(&self, port: u16) -> &Shard<S> {
        // Most connections have ports of one parity.
        &self.shards[usize::from(port / 2) % SHARDS]
    }

    /// Changes who holds `port`.
    fn change<R>(&self, port: u16, change: impl FnOnce(&mut Holders<Weak<S>>) -> R) -> R {
        let mut shard = self.shard(port).lock();
        match shard.entry(port) {
            Entry::Vacant(vacant) => {
                let mut holders = Holders::default();
                let result = change(&mut holders);
                if !holders.is_empty() {
                    vacant.insert(holders);
                }
                result
            }
            Entry::Occupied(mut occupied) => {
                let result = change(occupied.get_mut());
                if occupied.get().is_empty() {
                    occupied.remove();
                }
                result
            }
        }
    }

    /// Takes `port` for a socket, or with port 0 an ephemeral port of `range`,
    /// which `own`, its `IP_LOCAL_PORT_RANGE`, can narrow. For that the caller
    /// has no lock, as a search can take long and gives way to others, but for
    /// [`Taker::Kernel`]. `ENOMEM` if there is no memory for one more in the
    /// list of the port.
    pub fn bind(
        &self,
        port: u16,
        holder: Holder<S>,
        own: u32,
        range: &Range,
        taker: Taker,
    ) -> Result<u16, Errno> {
        if port != 0 {
            return self.change(port, |holders| {
                let socket = Weak::as_ptr(&holder.socket);
                if holders
                    .sockets()
                    .iter()
                    .any(|held| is(socket)(&held.socket))
                {
                    // A search of another thread just took it for the socket.
                    return Err(Errno::EINVAL);
                }
                if !holders.admits(&holder.hold) {
                    return Err(Errno::EADDRINUSE);
                }
                asked::grow(holders.list(), 1)?;
                holders.add(holder);
                Ok(port)
            });
        }
        let (range, random) = (range.narrowed(own), random());
        let reuseaddr = holder.hold.reuseaddr;
        let mut holder = Some(holder);
        let take = |port| {
            self.change(port, |holders| {
                let free = |holder: &mut Holder<S>| holders.is_free_for(&holder.hold);
                let holder = holder.take_if(free)?;
                let room = asked::grow(holders.list(), 1);
                Some(room.map(|()| {
                    holders.add(holder);
                    port
                }))
            })
        };
        let taken = match taker {
            Taker::Stream => first(bind(range, reuseaddr, random), take),
            Taker::Datagram => first(datagram(range, random as u32), take),
            Taker::Kernel => {
                let taken = datagram(range, random as u32).find_map(take);
                taken.map(|port| (port, 0))
            }
        };
        taken.map_or(Err(Errno::EADDRINUSE), |(port, _)| port)
    }

    /// Takes a port of `range` for a connection to `remote` with `hold` and
    /// counts it. Of the ports that other connections hold it takes one only if
    /// the addresses are free with it, which `is_free` tells. The rest is as for
    /// [`Ports::bind`].
    pub fn connect(
        &self,
        hold: Hold,
        remote: SocketAddr,
        own: u32,
        range: &Range,
        is_free: impl Fn(u16) -> bool,
    ) -> Option<u16> {
        let width = range.width();
        let (range, random) = (range.narrowed(own), random());
        let low = *range.start();
        // As in Linux, the ports of a peer start at a secret place, and go on by
        // a random distance past those tried.
        let step = if own != 0 { 1 } else { 2 };
        let hash = sent_hash(SocketAddr::new(hold.addr, 0), remote, Sent::Ports);
        // The ports show the lower bits.
        let peer = hash as u32;
        let count = &TAKEN[(hash >> 32) as usize % TAKEN.len()];
        let start = peer.wrapping_add(count.fetch_add(step, Ordering::Relaxed));
        let order = match own != 0 {
            true => Order::Turn,
            false if self.used_up.holds(peer, now) => Order::Swapped,
            false => Order::Halves,
        };
        let ports = connect(range, order, start, width, random as u32);
        let (port, tried) = first(ports, |port| {
            self.change(port, |holders| {
                let shares = holders.is_empty() || holders.is_for_connections() && is_free(port);
                shares.then(|| {
                    holders.count(hold);
                    port
                })
            })
        })?;
        let further = (tried as u32).max((random >> 32) as u32 % 8);
        count.fetch_add(further * step, Ordering::Relaxed);
        if order == Order::Halves && (port - low) % 2 != 0 {
            self.used_up.note(peer, now());
        }
        Some(port)
    }

    /// The sockets that hold a port. `EAGAIN` if some come meanwhile.
    pub fn places(&self) -> Result<Places<S>, Errno> {
        let each = |shard: &Shard<S>| {
            let shard = shard.lock();
            let counts = shard.values().map(|holders| holders.sockets().len());
            counts.sum::<usize>()
        };
        let connected = self.connected.get().into_iter().flat_map(|c| &c.shards);
        let connected = connected.map(|shard| shard.lock().iter().count());
        let own = self.shards.iter().map(each);
        let mut all = list_of(own.chain(connected).sum())?;
        for shard in &self.shards {
            for (&port, holders) in shard.lock().iter() {
                for (number, holder) in (0..).zip(holders.sockets()) {
                    if all.len() == all.capacity() {
                        return Err(Errno::EAGAIN);
                    }
                    let place = Place {
                        number,
                        port,
                        hold: holder.hold,
                        is_connected: holder.remote.is_some(),
                    };
                    all.push((Weak::as_ptr(&holder.socket).addr(), place));
                }
            }
            sched::reschedule_if_needed();
        }
        // They are behind the others of their port, in the order of their list.
        let mut number = 1 << 31;
        for shard in self.connected.get().into_iter().flat_map(|c| &c.shards) {
            for (port, holder) in shard.lock().iter() {
                if all.len() == all.capacity() {
                    return Err(Errno::EAGAIN);
                }
                let place = Place {
                    number,
                    port: *port,
                    hold: holder.hold,
                    is_connected: true,
                };
                all.push((Weak::as_ptr(&holder.socket).addr(), place));
                number += 1;
            }
            sched::reschedule_if_needed();
        }
        handover::sort_by_key(&mut all, |(socket, _)| *socket);
        Ok(Places(all, PhantomData))
    }

    /// Has the socket of `holder` have `port` behind those that came before, as
    /// it did under the last kernel. Nobody asks whether it may.
    pub fn add_as_before(&self, port: u16, holder: Holder<S>) -> Result<(), Errno> {
        self.change(port, |holders| {
            asked::grow(holders.list(), 1)?;
            holders.add(holder);
            Ok(())
        })
    }

    /// The same for one that [`Ports::reconnect`] gave the peer `peer`.
    pub fn add_connected_as_before(
        &self,
        port: u16,
        peer: SocketAddr,
        holder: Holder<S>,
    ) -> Result<(), Errno> {
        let hold = holder.hold;
        self.connected().add(port, peer, holder)?;
        self.count(port, hold);
        Ok(())
    }

    /// Counts a connection that a listener accepted, which shares its port.
    pub fn count(&self, port: u16, hold: Hold) {
        self.change(port, |holders| holders.count(hold));
    }

    /// A connection that has `port` with the hold `old` has it with `new` from
    /// here on, and there is no moment without it.
    pub fn recount(&self, port: u16, old: &Hold, new: Hold) {
        self.change(port, |holders| {
            holders.count(new);
            holders.discount(old);
        });
    }

    /// One connection with `hold` fewer has `port`.
    pub fn discount(&self, port: u16, hold: &Hold) {
        self.change(port, |holders| holders.discount(hold));
    }

    /// `socket` has the port of `local` no more, which it `held` so.
    pub fn remove(&self, local: SocketAddr, socket: *const S, held: Held) {
        let gone = self.change(local.port(), |holders| {
            give_back(holders, socket, held, local.ip())
        });
        drop(gone);
    }

    /// The connection of `socket` holds the port of `local` without it from here
    /// on, until [`Ports::let_go`]. The socket gives back what it `held`, if it
    /// does not keep that.
    pub fn close(&self, local: SocketAddr, socket: *const S, held: Option<Held>, rights: Rights) {
        let gone = self.change(local.port(), |holders| {
            let gone = held.and_then(|held| give_back(holders, socket, held, local.ip()));
            holders.count(rights.hold(local.ip(), None));
            gone
        });
        drop(gone);
    }

    /// One closed connection fewer holds the port of `local`.
    pub fn let_go(&self, local: SocketAddr, rights: Rights) {
        self.discount(local.port(), &rights.hold(local.ip(), None));
    }

    /// Forgets who holds the ports of one shard, for a network namespace that
    /// ends: how many entries there were.
    pub fn clear(&self, shard: usize) -> usize {
        let held = core::mem::take(&mut *self.shards[shard].lock());
        held.len()
    }

    /// Changes what `socket` has of `port`; fails with `EADDRINUSE` if it would
    /// listen where another does that does not share.
    pub fn update(
        &self,
        port: u16,
        socket: *const S,
        change: impl FnOnce(&mut Holder<S>),
    ) -> Result<(), Errno> {
        match self.change(port, |holders| holders.update(is(socket), change)) {
            true => Ok(()),
            false => Err(Errno::EADDRINUSE),
        }
    }

    fn connected(&self) -> &Connected<S> {
        get_or_make(&self.connected, Connected::default)
    }

    /// Gives `socket` on `port` the peer `new` in place of `old`, either of which
    /// can be nobody, and has `change` change its hold. A datagram for it finds
    /// it at any time. `ENOMEM` if there is no memory for that, and it is as it
    /// was.
    pub fn reconnect(
        &self,
        port: u16,
        socket: *const S,
        (old, new): (Option<SocketAddr>, Option<SocketAddr>),
        change: impl FnOnce(&mut Hold),
    ) -> Result<(), Errno> {
        if (old, new) == (None, None) {
            return self.update(port, socket, |held| change(&mut held.hold));
        }
        let held = match old {
            Some(peer) => {
                let hash = peer_hash(port, peer);
                let shard = self.connected().shard(hash).lock();
                shard.get(hash, is(socket)).cloned()
            }
            None => self.change(port, |holders| {
                let mut sockets = holders.sockets().iter();
                sockets.find(|held| is(socket)(&held.socket)).cloned()
            }),
        };
        let Some(mut holder) = held else {
            return Ok(());
        };
        let before = holder.hold;
        change(&mut holder.hold);
        let hold = holder.hold;
        holder.remote = new;
        let mut holder = Some(holder);
        if let Some(peer) = new {
            let holder = holder.take().expect("a holder");
            self.connected().add(port, peer, holder)?;
        }
        let gone = self.change(port, |holders| {
            if let Some(holder) = holder {
                asked::grow(holders.list(), 1)?;
                holders.add(holder);
            } else {
                holders.count(hold);
            }
            Ok(match old {
                Some(_) => {
                    holders.discount(&before);
                    None
                }
                None => holders.remove(is(socket)),
            })
        })?;
        drop(gone);
        if let Some(peer) = old {
            drop(self.connected().remove(port, peer, socket));
        }
        Ok(())
    }

    /// `socket`, whose peer is `peer`, has `port` no more.
    pub fn remove_connected(&self, port: u16, socket: *const S, peer: SocketAddr) {
        if let Some(gone) = self.connected().remove(port, peer, socket) {
            self.discount(port, &gone.hold);
        }
    }

    /// The socket on `port` that takes traffic from `src` to `dst` that came in
    /// by the interface `index` best, among those that are `eligible`. Sockets
    /// that share the port through `SO_REUSEPORT` take turns by a hash of the
    /// addresses.
    pub fn lookup(
        &self,
        port: u16,
        dst: IpAddr,
        src: SocketAddr,
        index: Option<u32>,
        eligible: impl Fn(&Hold) -> bool,
    ) -> Option<Arc<S>> {
        if let Some(connected) = self.with_peers(port) {
            let hash = peer_hash(port, src);
            let shard = connected.shard(hash).lock();
            let found = shard.find(hash, (port, dst, src), index, &eligible);
            if let Some(found) = found.and_then(Weak::upgrade) {
                return Some(found);
            }
        }
        let shard = self.shard(port).lock();
        let turn = || flow_hash(SocketAddr::new(dst, port), src, Table::Groups);
        shard
            .get(&port)?
            .find(dst, src, index, turn, eligible)?
            .upgrade()
    }

    /// The last socket on `port` that `takes` what came for it, whatever it holds.
    /// The shard is free while `takes` looks at one.
    pub fn last_on(&self, port: u16, takes: impl Fn(&S) -> bool) -> Option<Arc<S>> {
        let held = |behind| {
            let shard = self.shard(port).lock();
            let held = shard.get(&port)?.sockets().iter().rev().nth(behind)?;
            Some(held.socket.upgrade())
        };
        let mut sockets = (0..).map_while(held).flatten();
        sockets.find(|socket| takes(socket))
    }

    /// The sockets with a peer, if there may be some on `port`.
    #[inline]
    fn with_peers(&self, port: u16) -> Option<&Connected<S>> {
        let connected = self.connected.get()?;
        (connected.count(port).load(Ordering::Relaxed) != 0).then_some(connected)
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
        let wanted = Hold {
            addr: group.addr,
            device: group.device,
            uid: Some(group.uid),
            v6: group.family == Family::V6,
            v6only: group.v6only,
            reuseaddr: false,
            reuseport: true,
            listening: true,
        };
        let matches = |held: &&Holder<S>| {
            let hold = Hold {
                reuseaddr: false,
                ..held.hold
            };
            hold == wanted && !is(exclude)(&held.socket)
        };
        let shard = self.shard(group.port).lock();
        let sockets = shard.get(&group.port)?.sockets();
        let candidates = sockets.iter().filter(matches);
        let count = candidates.clone().count() as u64;
        let pick = flow_hash(local, remote, Table::Groups).checked_rem(count)? as usize;
        candidates
            .clone()
            .skip(pick)
            .chain(candidates.take(pick))
            .find_map(|held| held.socket.upgrade())
    }

    /// Broadcast and multicast go to every match. Release the shard
    /// before visiting any socket, as a bind takes these in reverse order.
    pub fn recipients(&self, port: u16, dst: IpAddr, src: SocketAddr, index: u32) -> Vec<Arc<S>> {
        let mut all = Vec::new();
        if let Some(connected) = self.with_peers(port) {
            let hash = peer_hash(port, src);
            let shard = connected.shard(hash).lock();
            let connected = shard.recipients(hash, (port, dst, src), index);
            all.extend(connected.filter_map(Weak::upgrade));
        }
        let shard = self.shard(port).lock();
        let others = shard.get(&port).into_iter();
        let others = others.flat_map(|holders| holders.recipients(dst, src, index));
        all.extend(others.filter_map(Weak::upgrade));
        all
    }

    /// The sockets in list `shard` of [`LISTS`] from place `from` on, at most
    /// `most`.
    pub fn sockets_from(&self, shard: usize, from: usize, most: usize) -> Vec<Option<Arc<S>>> {
        if let Some(shard) = shard.checked_sub(SHARDS) {
            let Some(connected) = self.connected.get() else {
                return Vec::new();
            };
            let shard = connected.shards[shard].lock();
            let some = shard.iter().skip(from).take(most);
            return some.map(|(_, held)| held.socket.upgrade()).collect();
        }
        let shard = self.shards[shard].lock();
        let held = shard.values().flat_map(Holders::sockets);
        let some = held.skip(from).take(most);
        some.map(|held| held.socket.upgrade()).collect()
    }
}

/// What `take` makes of the first of `ports` that it takes, and how many it
/// tried before.
fn first<T>(
    ports: impl Iterator<Item = u16>,
    mut take: impl FnMut(u16) -> Option<T>,
) -> Option<(T, usize)> {
    for (tried, port) in ports.enumerate() {
        if tried % TURN == TURN - 1 {
            sched::reschedule_if_needed();
        }
        if let Some(taken) = take(port) {
            return Some((taken, tried));
        }
    }
    None
}
