//! The neighbor cache ARP and Neighbor Discovery resolve next hops
//! through: `net::neighbor::Cache` in shards with a lock each, keyed by
//! interface and address, and in front of them a few resolved next hops
//! per CPU.
//!
//! A CPU's next hop stays good for a second and while no update has
//! touched any shard since it was taken, which a generation counter tells.
//! So a steady stream of packets to one neighbor takes only the sending
//! CPU's own lock, and the shard learns once a second that the neighbor
//! is in use, which is what keeps a reachable neighbor confirmed before
//! it goes stale.
//!
//! Each shard has one kernel timer, armed at its earliest deadline, which
//! sends the probes and drops what waited for a neighbor that never
//! answered, from the timer interrupt.

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{
    mem,
    net::IpAddr,
    ops::Bound,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use net::{
    neighbor::{Action, Cache, Config as CacheConfig, Key, Neighbor, Resolve, State, Update},
    wire::ethernet::Mac,
    Packet,
};

use super::{Count, Interface};
use crate::{
    inet, irq,
    namespace::Net,
    percpu::{self, MAX_CPUS},
    sched::timer::{self, Expiry, TimerKey},
    sync::{get_or_make, IrqSpinLock},
};

pub const SHARDS: usize = 16;
/// The next hops each CPU keeps.
const NEXT_HOPS: usize = 8;
/// How long a CPU sends to a next hop before it asks its shard again.
const FRESH_FOR: Duration = Duration::from_secs(1);
/// The most bytes of packets one shard holds for neighbors that are
/// resolving, so that all of them together hold at most 4 MiB, whatever
/// each one may hold.
const SHARD_HELD_BYTES: usize = 256 * 1024;

struct Shard {
    cache: Cache<Pending>,
    armed: Option<TimerKey>,
}

/// The timer of shard `.1` of a namespace.
struct ShardTimer(Net, usize);

/// How many marks the failed neighbors share. All that have one are of the same
/// shard.
const MARKS: usize = 64;
const _: () = assert!(MARKS.is_multiple_of(SHARDS));

fn shard_of(key: Key) -> usize {
    hash(key) % SHARDS
}

/// The bit of `key` in [`Neighbors::failed`].
fn mark_of(key: Key) -> u64 {
    1 << (hash(key) % MARKS)
}

fn hash(key: Key) -> usize {
    let octets = net::checksum::ip_octets(key.addr);
    let mut hash = 0xcbf2_9ce4_8422_2325u64 ^ u64::from(key.ifindex);
    for byte in octets {
        hash = (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
    }
    (hash ^ (hash >> 29)) as usize
}

#[derive(Clone, Copy)]
struct NextHop {
    key: Key,
    mac: Mac,
    generation: u64,
    until: net::Instant,
}

#[derive(Clone, Copy, Default)]
struct NextHops {
    hops: [Option<NextHop>; NEXT_HOPS],
    /// The slot the next new hop replaces.
    victim: usize,
}

/// The neighbors of a network namespace.
pub struct Neighbors {
    shards: Box<[IrqSpinLock<Shard>]>,
    /// Bumped by every update a CPU's next hops may not have seen.
    generation: AtomicU64,
    /// The marks of the IPv6 neighbors that gave no answer, and maybe of some
    /// that do again. The shard of a mark guards its bit.
    failed: AtomicU64,
    /// Each CPU's next hops.
    next: Box<[IrqSpinLock<NextHops>]>,
}

impl Default for Neighbors {
    fn default() -> Neighbors {
        let defaults = CacheConfig::default();
        let config = CacheConfig {
            capacity: defaults.capacity / SHARDS,
            held_bytes: SHARD_HELD_BYTES,
            ..defaults
        };
        let shard = || Shard {
            cache: Cache::new(config),
            armed: None,
        };
        Neighbors {
            shards: (0..SHARDS).map(|_| IrqSpinLock::new(shard())).collect(),
            generation: AtomicU64::new(1),
            failed: AtomicU64::new(0),
            next: (0..MAX_CPUS).map(|_| IrqSpinLock::default()).collect(),
        }
    }
}

impl Neighbors {
    /// Makes every CPU ask its shard again.
    fn changed(&self) {
        self.generation.fetch_add(1, Ordering::Release);
    }

    /// Notes that `key`, whose shard the caller holds, gave no answer.
    fn mark_failed(&self, key: Key) {
        if key.addr.is_ipv6() {
            self.failed.fetch_or(mark_of(key), Ordering::Relaxed);
        }
    }
}

impl Net {
    fn neighbors(&self) -> &Neighbors {
        get_or_make(&self.neighbors, Neighbors::default)
    }
}

fn remember(neighbors: &Neighbors, hop: NextHop) {
    let mut next = neighbors.next[percpu::this().id].lock();
    let slot = match next
        .hops
        .iter()
        .position(|held| held.is_some_and(|held| held.key == hop.key))
    {
        Some(slot) => slot,
        None => {
            let slot = next.victim;
            next.victim = (slot + 1) % NEXT_HOPS;
            slot
        }
    };
    next.hops[slot] = Some(hop);
}

/// Arms the shard's timer for its earliest deadline, if that comes before
/// the one it is armed for.
fn rearm(net: &Net, index: usize, shard: &mut Shard) {
    let Some(next) = shard.cache.next_deadline() else {
        return;
    };
    let at = inet::kernel_instant(next);
    if shard.armed.is_some_and(|key| key.deadline() <= at) {
        return;
    }
    if let Some(old) = shard.armed.take() {
        timer::cancel(old);
    }
    let timer = Arc::new(ShardTimer(net.clone(), index));
    shard.armed = Some(timer::arm(at, timer));
}

/// A packet waiting for resolution. After bridge DNAT, forwarding resumes
/// at the bridge, with the same port, source MAC and connection.
struct Pending {
    packet: Packet,
    /// What rules and packet sockets know it by, unless it is for a bridge.
    mark: u32,
    bridge: Option<(net::wire::ethernet::Header, Box<filter::context::Meta>)>,
}

impl Pending {
    /// Sends it to the neighbor, which has `mac`; `None` if it cannot.
    fn go_on(mut self, interface: &Interface, mac: Mac) -> Option<()> {
        let Some((mut header, meta)) = self.bridge else {
            super::ethernet::send_marked(interface, mac, &mut self.packet, self.mark);
            return Some(());
        };
        let config = interface.net.config();
        let input = config.link(meta.physical_in)?;
        let (master, number) = input.interface.bridge()?;
        let bridge = super::above::bridge_of(&master)?;
        if interface.index != meta.bridge_input
            || master.link()?.index() != meta.bridge_index
            || !input.is_up()
        {
            return None;
        }
        header.dst = mac;
        bridge.input(
            number,
            super::Frame {
                header,
                packet: self.packet,
                hooks: interface.net.netfilter.active_hooks(),
                filter: Some(meta),
            },
        );
        Some(())
    }
}

/// Resolves a destination translated to one on the same bridge.
pub fn resolve_bridge(interface: &Interface, addr: IpAddr, frame: super::Frame) -> Option<Mac> {
    let pending = Pending {
        packet: frame.packet,
        mark: 0,
        bridge: Some((frame.header, frame.filter?)),
    };
    let key = Key {
        ifindex: interface.index,
        addr,
    };
    next_hop(interface, key).or_else(|| ask(interface, key, pending).map(|(mac, _)| mac))
}

/// The MAC of the neighbor `addr` on `interface`, to send `packet` to. When
/// that is not known, takes the packet and holds it, with its `mark`, while the
/// neighbor resolves.
pub fn resolve(interface: &Interface, addr: IpAddr, packet: &mut Packet, mark: u32) -> Option<Mac> {
    let key = Key {
        ifindex: interface.index,
        addr,
    };
    next_hop(interface, key).or_else(|| resolve_slowly(interface, key, packet, mark))
}

/// [`resolve`] for a neighbor that is no [`next_hop`]. It is never inlined, so
/// that whoever sends the packet has no second one on its stack.
#[inline(never)]
fn resolve_slowly(interface: &Interface, key: Key, packet: &mut Packet, mark: u32) -> Option<Mac> {
    let pending = Pending {
        packet: mem::take(packet),
        mark,
        bridge: None,
    };
    let (mac, pending) = ask(interface, key, pending)?;
    *packet = pending.packet;
    Some(mac)
}

/// The MAC of a neighbor that this CPU sent to a moment ago.
fn next_hop(interface: &Interface, key: Key) -> Option<Mac> {
    let neighbors = interface.net.neighbors();
    let generation = neighbors.generation.load(Ordering::Acquire);
    let next = neighbors.next[percpu::this().id].lock();
    let hit = next.hops.iter().flatten().find(|hop| hop.key == key);
    let hit = hit.filter(|hop| hop.generation == generation && inet::now() < hop.until);
    hit.map(|hop| hop.mac)
}

/// Asks the cache for the MAC of a neighbor and gives `packet` back with it, or
/// leaves the packet there while the neighbor resolves.
fn ask(interface: &Interface, key: Key, packet: Pending) -> Option<(Mac, Pending)> {
    let now = inet::now();
    let neighbors = interface.net.neighbors();
    let generation = neighbors.generation.load(Ordering::Acquire);
    let index = shard_of(key);
    let bytes = packet.packet.len();
    let result = {
        let mut shard = neighbors.shards[index].lock();
        let result = shard.cache.resolve(now, key, packet, bytes);
        rearm(&interface.net, index, &mut shard);
        result
    };
    match result {
        Resolve::Send(mac, packet) => {
            let until = now + FRESH_FOR;
            let hop = NextHop {
                key,
                mac,
                generation,
                until,
            };
            remember(neighbors, hop);
            Some((mac, packet))
        }
        Resolve::Held { dropped } => {
            for _ in 0..dropped {
                interface.count(Count::SendDropped);
            }
            None
        }
        Resolve::Solicit { dropped } => {
            for _ in 0..dropped {
                interface.count(Count::SendDropped);
            }
            // The question is a send within the one that waits for the answer,
            // which is more than a task deep in a system call has room for.
            irq::with_room(|| super::ethernet::solicit(interface, key.addr, None));
            None
        }
        Resolve::Dropped(_) => {
            interface.count(Count::SendDropped);
            None
        }
    }
}

/// Whether `addr` on `interface` is known and said last that it is no router.
pub fn is_host(interface: &Interface, addr: IpAddr) -> bool {
    let key = Key {
        ifindex: interface.index,
        addr,
    };
    let shard = interface.net.neighbors().shards[shard_of(key)].lock();
    let neighbor = shard.cache.get(key);
    neighbor.is_some_and(|neighbor| neighbor.mac.is_some() && !neighbor.router)
}

/// Whether the IPv6 router `addr` on `interface` gave no answer, so that a
/// packet goes by another that leads there too. While they ask for it here, it
/// is solicited now and then.
#[inline]
pub fn has_failed(interface: &Interface, addr: IpAddr) -> bool {
    let neighbors = interface.net.neighbors.get();
    neighbors.is_some_and(|neighbors| {
        neighbors.failed.load(Ordering::Relaxed) != 0 && look_for_failed(interface, neighbors, addr)
    })
}

#[cold]
fn look_for_failed(interface: &Interface, neighbors: &Neighbors, addr: IpAddr) -> bool {
    let key = Key {
        ifindex: interface.index,
        addr,
    };
    let mark = mark_of(key);
    if neighbors.failed.load(Ordering::Relaxed) & mark == 0 {
        return false;
    }
    let index = shard_of(key);
    let mut shard = neighbors.shards[index].lock();
    if shard.cache.has_failed(inet::now(), key) {
        rearm(&interface.net, index, &mut shard);
        return true;
    }
    let is_marked = |entry: Neighbor| entry.state == State::Failed && mark_of(entry.key) == mark;
    if !shard.cache.iter().any(is_marked) {
        neighbors.failed.fetch_and(!mark, Ordering::Relaxed);
    }
    false
}

/// Takes what an ARP or Neighbor Discovery message says about neighbor
/// `addr` on `interface`, and sends the packets that waited for its MAC.
pub fn update(interface: &Interface, addr: IpAddr, mac: Option<Mac>, update: Update) {
    let key = Key {
        ifindex: interface.index,
        addr,
    };
    let index = shard_of(key);
    let neighbors = interface.net.neighbors();
    let waiting = {
        let mut shard = neighbors.shards[index].lock();
        let waiting = shard.cache.update(inet::now(), key, mac, update);
        rearm(&interface.net, index, &mut shard);
        waiting
    };
    neighbors.changed();
    for (mac, pending) in waiting {
        pending.go_on(interface, mac);
    }
}

/// The MAC of neighbor `addr` on interface `index` of `net`, if it is known.
pub fn known(net: &Net, index: u32, addr: IpAddr) -> Option<Mac> {
    entry(net, index, addr)?.mac
}

/// How many neighbors are forgotten at a time.
const MOST_FORGOTTEN: usize = 256;

/// Forgets every neighbor of interface `index` of `net`.
pub fn flush(net: &Net, index: u32) {
    let Some(neighbors) = net.neighbors.get() else {
        return;
    };
    for shard in neighbors.shards.iter() {
        // Packets need the shard between two steps.
        let mut last = None;
        loop {
            last = shard.lock().cache.flush(index, last, MOST_FORGOTTEN);
            if last.is_none() {
                break;
            }
        }
    }
    neighbors.changed();
}

/// Stops the timers of `net`, whose last hold went.
pub fn end(net: &Net) {
    let shards = net
        .neighbors
        .get()
        .into_iter()
        .flat_map(|n| n.shards.iter());
    for shard in shards {
        if let Some(armed) = shard.lock().armed.take() {
            timer::cancel(armed);
        }
    }
}

/// Forgets neighbor `addr` of interface `index` of `net`, and what waits for
/// it; false when there is none.
pub fn remove(net: &Net, index: u32, addr: IpAddr) -> bool {
    let key = Key {
        ifindex: index,
        addr,
    };
    let neighbors = net.neighbors();
    let removed = neighbors.shards[shard_of(key)].lock().cache.remove(key);
    neighbors.changed();
    removed
}

/// Makes neighbor `addr` on `interface` what an administrator says it is,
/// and sends what waited for that.
pub fn set(interface: &Interface, addr: IpAddr, mac: Mac, state: State) {
    let key = Key {
        ifindex: interface.index,
        addr,
    };
    let index = shard_of(key);
    let neighbors = interface.net.neighbors();
    let waiting = {
        let mut shard = neighbors.shards[index].lock();
        let (waiting, _) = shard.cache.set(inet::now(), key, mac, state);
        if matches!(state, State::Incomplete | State::Failed) {
            neighbors.mark_failed(key);
        }
        rearm(&interface.net, index, &mut shard);
        waiting
    };
    neighbors.changed();
    for (mac, pending) in waiting {
        pending.go_on(interface, mac);
    }
}

/// Asks neighbor `addr` on `interface` for its MAC.
pub fn probe(interface: &Interface, addr: IpAddr) {
    super::ethernet::solicit(interface, addr, None);
}

/// Neighbor `addr` of interface `index` of `net`, if it is known of.
pub fn entry(net: &Net, index: u32, addr: IpAddr) -> Option<Neighbor> {
    let key = Key {
        ifindex: index,
        addr,
    };
    let shard = net.neighbors().shards[shard_of(key)].lock();
    shard.cache.get(key)
}

/// Every neighbor in `net`, by interface and address.
pub fn entries(net: &Net) -> Vec<Neighbor> {
    let mut all: Vec<Neighbor> = net
        .neighbors()
        .shards
        .iter()
        .flat_map(|shard| shard.lock().cache.iter().collect::<Vec<_>>())
        .collect();
    all.sort_unstable_by_key(|neighbor| neighbor.key);
    all
}

/// Offers `take` every neighbor in `net`, in no order, and takes no memory. The
/// lock that it holds is one that interrupts wait for.
pub fn each(net: &Net, mut take: impl FnMut(&Neighbor)) {
    for shard in &net.neighbors().shards {
        shard.lock().cache.iter().for_each(|entry| take(&entry));
    }
}

/// Some of the neighbors of one shard of `net`: `most` at most, from one on.
pub fn some(net: &Net, shard: usize, from: Bound<Key>, most: usize) -> Vec<(Key, Neighbor)> {
    let shard = net.neighbors().shards[shard].lock();
    let rest = shard.cache.from(from).take(most);
    rest.map(|neighbor| (neighbor.key, neighbor)).collect()
}

/// The neighbors held in `net`, and the packets and bytes waiting for them.
pub fn held(net: &Net) -> (usize, usize, usize) {
    net.neighbors()
        .shards
        .iter()
        .fold((0, 0, 0), |(entries, packets, bytes), shard| {
            let shard = shard.lock();
            let (held, held_bytes) = shard.cache.held();
            (
                entries + shard.cache.len(),
                packets + held,
                bytes + held_bytes,
            )
        })
}

impl Expiry for ShardTimer {
    fn expire(self: Arc<Self>, key: TimerKey) {
        let ShardTimer(net, index) = &*self;
        let neighbors = net.neighbors();
        let actions = {
            let mut shard = neighbors.shards[*index].lock();
            if shard.armed == Some(key) {
                shard.armed = None;
            }
            let actions = shard.cache.poll(inet::now());
            for action in &actions {
                if let Action::Failed { key, .. } = action {
                    neighbors.mark_failed(*key);
                }
            }
            rearm(net, *index, &mut shard);
            actions
        };
        if actions.is_empty() {
            return;
        }
        let config = net.config();
        for action in actions {
            match action {
                Action::Solicit { key, to } => {
                    if let Some(link) = config.link(key.ifindex) {
                        super::ethernet::solicit(&link.interface, key.addr, to);
                    }
                }
                Action::Failed { key, held } => {
                    neighbors.changed();
                    let link = config.link(key.ifindex);
                    for packet in held {
                        if let Some(link) = link {
                            link.interface.count(Count::SendDropped);
                        }
                        inet::forward::no_neighbor(net, packet.packet);
                    }
                }
            }
        }
    }
}
