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

use alloc::{sync::Arc, vec::Vec};
use core::{
    net::IpAddr,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use net::{
    neighbor::{Action, Cache, Config as CacheConfig, Key, Neighbor, Resolve, Update},
    wire::ethernet::Mac,
    Packet,
};
use spin::Once;

use super::{config, Count, Interface};
use crate::{
    inet,
    percpu::{self, MAX_CPUS},
    sched::timer::{self, Expiry, TimerKey},
    sync::IrqSpinLock,
};

const SHARDS: usize = 16;
/// The next hops each CPU keeps.
const NEXT_HOPS: usize = 8;
/// How long a CPU sends to a next hop before it asks its shard again.
const FRESH_FOR: Duration = Duration::from_secs(1);
/// The most bytes of packets one shard holds for neighbors that are
/// resolving, so that all of them together hold at most 4 MiB, whatever
/// each one may hold.
const SHARD_HELD_BYTES: usize = 256 * 1024;

struct Shard {
    cache: Cache<Packet>,
    armed: Option<TimerKey>,
}

/// The timer of shard `.0`.
struct ShardTimer(usize);

struct Shards {
    shards: Vec<IrqSpinLock<Shard>>,
    timers: Vec<Arc<ShardTimer>>,
}

fn shards() -> &'static Shards {
    static SHARDS_: Once<Shards> = Once::new();
    SHARDS_.call_once(|| {
        let defaults = CacheConfig::default();
        let config = CacheConfig {
            capacity: defaults.capacity / SHARDS,
            ..defaults
        };
        Shards {
            shards: (0..SHARDS)
                .map(|_| {
                    IrqSpinLock::new(Shard {
                        cache: Cache::new(config),
                        armed: None,
                    })
                })
                .collect(),
            timers: (0..SHARDS)
                .map(|index| Arc::new(ShardTimer(index)))
                .collect(),
        }
    })
}

fn shard_of(key: Key) -> usize {
    let octets = net::checksum::ip_octets(key.addr);
    let mut hash = 0xcbf2_9ce4_8422_2325u64 ^ u64::from(key.ifindex);
    for byte in octets {
        hash = (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
    }
    (hash ^ (hash >> 29)) as usize % SHARDS
}

/// Bumped by every update a CPU's next hops may not have seen.
static GENERATION: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy)]
struct NextHop {
    key: Key,
    mac: Mac,
    generation: u64,
    until: net::Instant,
}

#[derive(Clone, Copy)]
struct NextHops {
    hops: [Option<NextHop>; NEXT_HOPS],
    /// The slot the next new hop replaces.
    victim: usize,
}

static NEXT: [IrqSpinLock<NextHops>; MAX_CPUS] = [const {
    IrqSpinLock::new(NextHops {
        hops: [None; NEXT_HOPS],
        victim: 0,
    })
}; MAX_CPUS];

fn remember(hop: NextHop) {
    let mut next = NEXT[percpu::this().id].lock();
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
fn rearm(index: usize, shard: &mut Shard) {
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
    shard.armed = Some(timer::arm(at, shards().timers[index].clone()));
}

/// Sends `packet` to the neighbor `addr` on `interface`: gives it back with
/// the neighbor's MAC when that is known, else holds it while the neighbor
/// resolves.
pub fn resolve(interface: &Interface, addr: IpAddr, packet: Packet) -> Option<(Mac, Packet)> {
    let key = Key {
        ifindex: interface.index,
        addr,
    };
    let now = inet::now();
    let generation = GENERATION.load(Ordering::Acquire);
    {
        let next = NEXT[percpu::this().id].lock();
        let hit = next.hops.iter().flatten().find(|hop| hop.key == key);
        if let Some(hop) = hit.filter(|hop| hop.generation == generation && now < hop.until) {
            return Some((hop.mac, packet));
        }
    }
    let index = shard_of(key);
    let bytes = packet.len();
    let result = {
        let mut shard = shards().shards[index].lock();
        let resolved = shard
            .cache
            .get(key)
            .is_some_and(|known| known.mac.is_some());
        if !resolved && shard.cache.held().1 + bytes > SHARD_HELD_BYTES {
            drop(shard);
            interface.count(Count::SendDropped);
            return None;
        }
        let result = shard.cache.resolve(now, key, packet, bytes);
        rearm(index, &mut shard);
        result
    };
    match result {
        Resolve::Send(mac, packet) => {
            remember(NextHop {
                key,
                mac,
                generation,
                until: now + FRESH_FOR,
            });
            Some((mac, packet))
        }
        Resolve::Held { dropped } => {
            for _ in 0..dropped {
                interface.count(Count::SendDropped);
            }
            None
        }
        Resolve::Solicit => {
            super::ethernet::solicit(interface, addr, None);
            None
        }
        Resolve::Dropped(_) => {
            interface.count(Count::SendDropped);
            None
        }
    }
}

/// Takes what an ARP or Neighbor Discovery message says about neighbor
/// `addr` on `interface`, and returns the packets that waited for its MAC.
pub fn update(
    interface: &Interface,
    addr: IpAddr,
    mac: Option<Mac>,
    update: Update,
) -> Vec<(Mac, Packet)> {
    let key = Key {
        ifindex: interface.index,
        addr,
    };
    let index = shard_of(key);
    let released = {
        let mut shard = shards().shards[index].lock();
        let released = shard.cache.update(inet::now(), key, mac, update);
        rearm(index, &mut shard);
        released
    };
    GENERATION.fetch_add(1, Ordering::Release);
    released
}

/// Forgets every neighbor of interface `index`.
pub fn flush(index: u32) {
    for shard in &shards().shards {
        shard.lock().cache.flush(index);
    }
    GENERATION.fetch_add(1, Ordering::Release);
}

/// Forgets neighbor `addr` of interface `index`, and what waits for it;
/// false when there is none.
pub fn remove(index: u32, addr: IpAddr) -> bool {
    let key = Key {
        ifindex: index,
        addr,
    };
    let removed = shards().shards[shard_of(key)].lock().cache.remove(key);
    GENERATION.fetch_add(1, Ordering::Release);
    removed
}

/// Every neighbor, by interface and address.
pub fn entries() -> Vec<Neighbor> {
    let mut all: Vec<Neighbor> = shards()
        .shards
        .iter()
        .flat_map(|shard| shard.lock().cache.iter().collect::<Vec<_>>())
        .collect();
    all.sort_by_key(|neighbor| neighbor.key);
    all
}

/// The neighbors held, and the packets and bytes waiting for them.
pub fn held() -> (usize, usize, usize) {
    shards()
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
        let actions = {
            let mut shard = shards().shards[self.0].lock();
            if shard.armed == Some(key) {
                shard.armed = None;
            }
            let actions = shard.cache.poll(inet::now());
            rearm(self.0, &mut shard);
            actions
        };
        if actions.is_empty() {
            return;
        }
        let config = config();
        for action in actions {
            match action {
                Action::Solicit { key, to } => {
                    if let Some(link) = config.link(key.ifindex) {
                        super::ethernet::solicit(&link.interface, key.addr, to);
                    }
                }
                Action::Failed { key, held } => {
                    GENERATION.fetch_add(1, Ordering::Release);
                    if let Some(link) = config.link(key.ifindex) {
                        for _ in held {
                            link.interface.count(Count::SendDropped);
                        }
                    }
                }
            }
        }
    }
}
