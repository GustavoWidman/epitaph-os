//! Transmit queues. The caller owns synchronization, the clock (monotonic
//! nanoseconds) and the timer that wakes a throttled queue.
#![no_std]
#![deny(missing_docs)]
#![forbid(unsafe_code)]

extern crate alloc;
mod bql;
mod codel;
mod flows;
use alloc::vec::Vec;
pub use bql::ByteLimit;
pub use codel::{control_law, Codel, Control};
use flows::Flows;

/// Metadata read by the discipline while it owns a packet.
pub trait Packet {
    /// Frame length in bytes, including link headers.
    fn bytes(&self) -> u32;
    /// Stable flow hash.
    fn flow(&self) -> u32;
    /// Socket or firewall priority, optionally a class handle.
    fn priority(&self) -> u32 {
        0
    }
    /// Earliest departure in monotonic ns, or zero for immediate service.
    fn departure(&self) -> u64 {
        0
    }
    /// Socket pacing ceiling in bytes/s, or u64::MAX for unlimited.
    fn rate(&self) -> u64 {
        u64::MAX
    }
    /// Memory charged to the queue in bytes.
    fn memory(&self) -> u32 {
        self.bytes()
    }
    /// Two ECN bits from the IP header, zero for a frame that cannot be marked.
    fn ecn(&self) -> u8 {
        0
    }
    /// Set Congestion Experienced and repair the header checksum.
    fn mark_ce(&mut self) {}
}

/// Linux priority to zero-based band mapping.
pub const PRIOMAP: [u8; 16] = [1, 2, 2, 2, 1, 2, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1];

/// Deficit round robin with CoDel per hash bucket.
#[derive(Clone, Copy, Debug)]
pub struct Fair {
    /// Number of flow hash buckets.
    pub flows: u32,
    /// Credit granted per round in bytes.
    pub quantum: u32,
    /// Maximum queue memory in bytes.
    pub memory: u32,
    /// Maximum packets dropped from a single flow per overflow pass.
    pub batch: u32,
    /// Delay controller settings for each bucket.
    pub codel: Codel,
}
impl Fair {
    /// Parameters for an Ethernet link with a 1500-byte MTU.
    pub const DEFAULT: Self = Self {
        flows: 1024,
        quantum: 1514,
        memory: 32 << 20,
        batch: 64,
        codel: Codel {
            ecn: true,
            ..Codel::DEFAULT
        },
    };
    /// Packet limit used when no limit was supplied.
    pub const LIMIT: u32 = 10240;
}
impl Default for Fair {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Fair queue parameters for rate control and timed departures.
#[derive(Clone, Copy, Debug)]
pub struct Pacing {
    /// Credit granted per round in bytes.
    pub quantum: u32,
    /// Starting credit of a new flow in bytes.
    pub initial: u32,
    /// Maximum packets per flow.
    pub flow_limit: u32,
    /// Apply socket and discipline rate ceilings.
    pub enabled: bool,
    /// Per-flow ceiling in bytes/s, or u64::MAX for unlimited.
    pub max_rate: u64,
    /// Furthest permitted departure relative to arrival, in ns.
    pub horizon: u64,
    /// Drop departures beyond the horizon instead of capping them.
    pub drop_late: bool,
    /// Zero-based band for each of the 16 priorities.
    pub map: [u8; 16],
    /// Byte budget per round of each band.
    pub weights: [u32; 3],
    /// Mark ECN-capable packets delayed by more than this many ns.
    pub ce_threshold: u64,
    /// Reported timer slack in ns. Timers use exact deadlines.
    pub timer_slack: u32,
    /// Idle time in ns after which a flow regains at least one quantum.
    pub refill_delay: u64,
    /// Rates at or below this many bytes/s end a turn after one packet.
    pub low_rate: u32,
    /// Reported base-two logarithm of the flow table size.
    pub buckets_log: u32,
    /// Reported mask for hashes of packets without a socket.
    pub orphan_mask: u32,
}
impl Pacing {
    /// Packet limit used when no limit was supplied.
    pub const LIMIT: u32 = 10000;
    /// Defaults for a maximum frame size of `mtu` bytes.
    pub fn for_mtu(mtu: u32) -> Self {
        Self {
            quantum: mtu * 2,
            initial: mtu * 10,
            flow_limit: 100,
            enabled: true,
            max_rate: u64::MAX,
            horizon: 10_000_000_000,
            drop_late: true,
            map: PRIOMAP,
            weights: [9 << 16, 3 << 16, 1 << 16],
            ce_threshold: u64::MAX,
            timer_slack: 10000,
            refill_delay: 40_000_000,
            low_rate: 550000 / 8,
            buckets_log: 10,
            orphan_mask: 1023,
        }
    }
}
impl Default for Pacing {
    fn default() -> Self {
        Self::for_mtu(Codel::DEFAULT.mtu)
    }
}

/// Transmit discipline and its parameters.
#[derive(Clone, Copy, Debug)]
pub enum Kind {
    /// Direct transmission only.
    Noqueue,
    /// FIFO limited by packet count.
    Pfifo,
    /// FIFO limited by bytes.
    Bfifo,
    /// Three strict priority bands with packet FIFOs.
    PfifoFast,
    /// Strict priority classes selected by priority or class handle.
    Prio {
        /// Number of classes, from two to sixteen.
        bands: u8,
        /// Zero-based class for each priority.
        map: [u8; 16],
    },
    /// The root of a card with this many transmit rings. Each ring has a
    /// queue of its own, so this one never holds a packet.
    Mq(u16),
    /// Single FIFO with controlled delay.
    Codel(Codel),
    /// Fair queue with per-flow CoDel.
    FqCodel(Fair),
    /// Fair queue with pacing and three weighted bands.
    Fq(Pacing),
    /// Token bucket with a single child queue.
    Tbf {
        /// Replenishment rate in bytes/s.
        rate: u64,
        /// Bucket capacity in bytes.
        burst: u32,
    },
}
impl Kind {
    /// Discipline name used by tc.
    pub fn name(self) -> &'static str {
        match self {
            Self::Noqueue => "noqueue",
            Self::Pfifo => "pfifo",
            Self::Bfifo => "bfifo",
            Self::PfifoFast => "pfifo_fast",
            Self::Prio { .. } => "prio",
            Self::Mq(_) => "mq",
            Self::Codel(_) => "codel",
            Self::FqCodel(_) => "fq_codel",
            Self::Fq(_) => "fq",
            Self::Tbf { .. } => "tbf",
        }
    }

    /// How many classes a queue of this kind has.
    pub fn classes(self) -> usize {
        match self {
            Self::Tbf { .. } => 1,
            Self::Prio { bands, .. } => usize::from(bands.clamp(2, 16)),
            Self::PfifoFast => 3,
            _ => 0,
        }
    }
}

/// Cumulative counters and current occupancy of one discipline or flow.
#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    /// Packets sent.
    pub packets: u64,
    /// Bytes sent.
    pub bytes: u64,
    /// Packets discarded.
    pub drops: u32,
    /// Times transmission had to wait for tokens.
    pub overlimits: u32,
    /// Packets waiting.
    pub queued: u32,
    /// Bytes waiting.
    pub backlog: u64,
    /// Memory held by waiting packets in bytes.
    pub memory: u64,
    /// Packets marked instead of dropped by CoDel.
    pub marks: u32,
    /// Packets marked for exceeding the CE delay threshold.
    pub ce_marks: u32,
    /// Largest frame admitted in bytes.
    pub max_packet: u32,
    /// Packets discarded while over the memory budget.
    pub overmemory: u32,
    /// Admissions to the new flow list.
    pub new_flows: u32,
    /// Packets dropped beyond the pacing horizon.
    pub horizon_drops: u32,
    /// Departure times capped at the horizon.
    pub horizon_caps: u32,
    /// Packets discarded at the per-flow limit.
    pub flow_drops: u32,
    /// Times a flow entered the pacing timer list.
    pub throttled: u64,
    /// Packets waiting in each band.
    pub band_packets: [u32; 3],
    /// Packets refused in each band.
    pub band_drops: [u64; 3],
    /// Packets discarded at a queue limit.
    pub overlimit_drops: u32,
}
impl Stats {
    /// Charge one transmitted frame of the given byte length.
    pub fn sent(&mut self, bytes: u32) {
        self.packets += 1;
        self.bytes += u64::from(bytes);
    }
    /// What is left once all that waits is gone, which counts as discarded.
    pub fn without_waiting(self) -> Self {
        Self {
            drops: self.drops.wrapping_add(self.queued),
            queued: 0,
            backlog: 0,
            memory: 0,
            band_packets: [0; 3],
            ..self
        }
    }
    fn add(&mut self, p: &impl Packet) {
        self.queued += 1;
        self.backlog += u64::from(p.bytes());
        self.memory += u64::from(p.memory());
        self.max_packet = self.max_packet.max(p.bytes());
    }
    fn remove(&mut self, p: &impl Packet) {
        self.queued -= 1;
        self.backlog -= u64::from(p.bytes());
        self.memory -= u64::from(p.memory());
    }
}

/// A class or root. A token bucket has a byte FIFO until another queue
/// takes its place. Priority bands and device queues have packet FIFOs.
pub struct Queue<P> {
    /// Active discipline and its parameters.
    pub kind: Kind,
    /// Packet limit, or byte limit for bfifo and the default tbf child.
    pub limit: u32,
    /// Traffic control handle, zero for an implicit discipline.
    pub handle: u32,
    /// Counters since attachment and current queue occupancy.
    pub stats: Stats,
    children: Vec<Queue<P>>,
    flows: Flows<P>,
    selected: Option<usize>,
    tokens: u128,
    updated: u64,
    wake: Option<u64>,
}

const SECOND: u128 = 1_000_000_000;
impl<P: Packet> Queue<P> {
    /// Empty queue with a limit in packets, or bytes for bfifo and tbf.
    pub fn new(kind: Kind, limit: u32) -> Self {
        let leaf = match kind {
            Kind::Tbf { .. } => Kind::Bfifo,
            _ => Kind::Pfifo,
        };
        let tokens = if let Kind::Tbf { burst, .. } = kind {
            u128::from(burst) * SECOND
        } else {
            0
        };
        Self {
            kind,
            limit,
            handle: 0,
            stats: Stats::default(),
            children: (0..kind.classes())
                .map(|_| Self::new(leaf, limit))
                .collect(),
            flows: Flows::new(),
            selected: None,
            tokens,
            updated: 0,
            wake: None,
        }
    }

    /// An empty queue that goes on at monotonic time `now` in ns from what
    /// another one had, with `children` for its classes. `tokens` are those
    /// that [`Queue::tokens`] told of, or more for a full bucket.
    pub fn again(
        (kind, limit, handle): (Kind, u32, u32),
        stats: Stats,
        tokens: u64,
        now: u64,
        children: Vec<Self>,
    ) -> Self {
        assert_eq!(children.len(), kind.classes(), "classes of {}", kind.name());
        let most = match kind {
            Kind::Tbf { burst, .. } => u128::from(burst) * SECOND,
            _ => 0,
        };
        Self {
            kind,
            limit,
            handle,
            stats: stats.without_waiting(),
            children,
            flows: Flows::new(),
            selected: None,
            tokens: u128::from(tokens).min(most),
            updated: now,
            wake: None,
        }
    }

    /// What a token bucket may send at once, in billionths of a byte.
    pub fn tokens(&self) -> u64 {
        // No more than a burst, of fewer than 2^32 bytes.
        self.tokens as u64
    }

    /// Drops what waits and what is known of flows. The kinds, limits, handles
    /// and counters of the discipline and its classes stay.
    pub fn reset(&mut self) {
        let mut children = core::mem::take(&mut self.children);
        children.iter_mut().for_each(Self::reset);
        let stats = Stats {
            drops: self.stats.drops,
            ..self.stats.without_waiting()
        };
        *self = Self {
            handle: self.handle,
            stats,
            ..Self::new(self.kind, self.limit)
        };
        self.children = children;
    }

    /// Change a running discipline of the same kind at monotonic time `now`
    /// in ns. Keep its classes, counters and backlog up to the new limit.
    pub fn change(&mut self, kind: Kind, limit: u32, now: u64) {
        assert_eq!(kind.name(), self.kind.name());
        self.kind = kind;
        self.limit = limit;
        self.wake = None;
        self.selected = None;
        match kind {
            Kind::Prio { .. } => {
                let count = kind.classes();
                for removed in self.children.iter().skip(count) {
                    self.stats.drops += removed.stats.queued;
                }
                self.children
                    .resize_with(count, || Self::new(Kind::Pfifo, limit));
                self.aggregate();
            }
            Kind::Tbf { burst, .. } => {
                self.tokens = self.tokens.min(u128::from(burst) * SECOND);
                self.updated = now;
                if self.children[0].handle == 0 {
                    self.change_child(0, Kind::Bfifo, limit, now);
                }
            }
            _ => self.flows.trim(now, kind, limit, &mut self.stats, false),
        }
    }

    /// Change class `index` (zero based) and charge drops to its parent.
    /// The clock is monotonic ns and the limit is in the child's units.
    pub fn change_child(&mut self, index: usize, kind: Kind, limit: u32, now: u64) {
        let child = &mut self.children[index];
        let before = child.stats.drops;
        child.change(kind, limit, now);
        self.stats.drops += child.stats.drops - before;
        self.wake = None;
        self.selected = None;
        self.aggregate();
    }

    /// Child disciplines in class order.
    pub fn children(&self) -> &[Self] {
        &self.children
    }
    /// Graft a new child at zero-based index and return the displaced queue.
    pub fn replace(&mut self, index: usize, child: Self) -> Option<Self> {
        let old = core::mem::replace(self.children.get_mut(index)?, child);
        self.selected = None;
        self.wake = None;
        self.aggregate();
        Some(old)
    }
    /// Backlogged flow IDs, counters, CoDel state and signed byte credit.
    pub fn classes(&self) -> impl Iterator<Item = (u32, Stats, Control, i64)> + '_ {
        self.flows.classes()
    }
    /// Number of empty flows whose history is retained.
    pub fn inactive(&self) -> u32 {
        self.flows.inactive()
    }
    /// Number of flows waiting for a departure time.
    pub fn delayed(&self) -> u32 {
        self.flows.delayed()
    }
    /// Counts of ready new and old flows.
    pub fn active(&self) -> (u32, u32) {
        self.flows.active()
    }
    /// State of the standalone CoDel controller.
    pub fn control(&self) -> Control {
        self.flows.control()
    }
    /// Earliest retry in monotonic ns after a blocked peek.
    pub fn deadline(&self) -> Option<u64> {
        self.wake
    }
    /// Whether no packet is waiting.
    pub fn empty(&self) -> bool {
        self.stats.queued == 0
    }
    /// A work-conserving discipline need not see a frame that can leave
    /// immediately. A paced flow may have used its credit on an earlier send.
    pub fn bypass(&self, p: &impl Packet) -> bool {
        self.empty()
            && match self.kind {
                Kind::Tbf { .. } => false,
                Kind::Fq(f) => {
                    p.departure() == 0 && (!f.enabled || p.rate().min(f.max_rate) == u64::MAX)
                }
                Kind::Prio { .. } => self.children[self.band(p)].bypass(p),
                _ => true,
            }
    }

    /// Account for a direct send in each class it traversed.
    pub fn sent_direct(&mut self, p: &impl Packet) {
        self.stats.sent(p.bytes());
        if !self.children.is_empty() {
            let index = self.band(p);
            self.children[index].sent_direct(p);
        }
    }

    fn band(&self, p: &impl Packet) -> usize {
        let prio = p.priority();
        let i = match self.kind {
            Kind::Prio { .. } if self.handle != 0 && prio & 0xffff0000 == self.handle => {
                (prio as usize & 0xffff).wrapping_sub(1)
            }
            Kind::Prio { map, .. } => usize::from(map[prio as usize & 15]),
            Kind::PfifoFast => usize::from(PRIOMAP[prio as usize & 15]),
            _ => 0,
        };
        if i < self.children.len() {
            i
        } else {
            0
        }
    }
    fn aggregate(&mut self) {
        self.stats.queued = 0;
        self.stats.backlog = 0;
        self.stats.memory = 0;
        for q in &self.children {
            self.stats.queued += q.stats.queued;
            self.stats.backlog += q.stats.backlog;
            self.stats.memory += q.stats.memory;
        }
    }

    /// Admit or discard a packet at monotonic time `now` in ns.
    pub fn enqueue(&mut self, p: P, now: u64) {
        self.wake = None;
        match self.kind {
            Kind::Noqueue => {
                self.stats.drops += 1;
                return;
            }
            Kind::Tbf { rate, burst } if p.bytes() > burst || rate == 0 => {
                self.stats.drops += 1;
                return;
            }
            _ => {}
        }
        if self.children.is_empty() {
            self.flows
                .push(p, now, self.kind, self.limit, &mut self.stats);
        } else {
            let index = self.band(&p);
            let child = &mut self.children[index];
            let before = child.stats.drops;
            child.enqueue(p, now);
            self.stats.drops += child.stats.drops - before;
            self.aggregate();
        }
    }

    /// Reserve the head at monotonic time `now` in ns without charging it.
    /// CoDel can discard frames while looking for this head.
    pub fn peek(&mut self, now: u64) -> Option<&P> {
        if self.empty() {
            return None;
        }
        if self.children.is_empty() {
            return self
                .flows
                .peek(now, self.kind, &mut self.stats, &mut self.wake);
        }
        let (index, wake) = self.ready_child(now);
        self.aggregate();
        self.selected = index;
        self.wake = wake;
        self.children.get_mut(self.selected?)?.peek(now)
    }

    fn ready_child(&mut self, now: u64) -> (Option<usize>, Option<u64>) {
        let mut wake = None;
        for (index, child) in self.children.iter_mut().enumerate() {
            if self.selected.is_some_and(|i| i != index) {
                continue;
            }
            let before = child.stats.drops;
            let len = loop {
                let len = child.peek(now).map(Packet::bytes);
                // A change can shrink the bucket below a frame admitted
                // under the old burst. No amount of waiting will fit it.
                if let (Kind::Tbf { burst, .. }, Some(bytes)) = (self.kind, len) {
                    if bytes > burst {
                        child.discard(now);
                        continue;
                    }
                }
                break len;
            };
            self.stats.drops += child.stats.drops - before;
            if let Some(bytes) = len {
                if let Kind::Tbf { rate, burst } = self.kind {
                    let added = u128::from(now.saturating_sub(self.updated)) * u128::from(rate);
                    self.updated = now;
                    self.tokens = self
                        .tokens
                        .saturating_add(added)
                        .min(u128::from(burst) * SECOND);
                    let cost = u128::from(bytes) * SECOND;
                    if cost > self.tokens {
                        let wait = (cost - self.tokens).div_ceil(u128::from(rate.max(1)));
                        let at = now.saturating_add(wait as u64);
                        if Some(at) != self.wake {
                            self.stats.overlimits += 1;
                        }
                        return (None, Some(at));
                    }
                }
                return (Some(index), None);
            }
            if let Some(at) = child.deadline() {
                wake = Some(wake.unwrap_or(at).min(at));
            }
        }
        (None, wake)
    }

    fn discard(&mut self, now: u64) {
        if let Some(index) = self.selected.take() {
            self.children[index].discard(now);
            self.aggregate();
        } else {
            self.flows.discard(now, self.kind, &mut self.stats);
        }
        self.stats.drops += 1;
        self.wake = None;
    }

    /// Take and charge the next eligible packet at monotonic time `now` in ns.
    pub fn dequeue(&mut self, now: u64) -> Option<P> {
        self.peek(now)?;
        let p = if let Some(index) = self.selected.take() {
            let p = self.children[index].dequeue(now)?;
            if let Kind::Tbf { .. } = self.kind {
                self.tokens -= u128::from(p.bytes()) * SECOND;
            }
            self.aggregate();
            p
        } else {
            self.flows.pop(now, self.kind, &mut self.stats)?
        };
        self.stats.sent(p.bytes());
        self.wake = None;
        Some(p)
    }
}
