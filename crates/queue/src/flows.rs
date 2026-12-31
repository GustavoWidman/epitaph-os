//! Only backlogged flows own packet buffers, and one that is kept for the
//! next. A flow that empties keeps its place in the old round, CoDel history
//! and pacing debt for reuse.
use super::{Control, Fair, Kind, Pacing, Packet, Stats, SECOND};
use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet, VecDeque},
};
use core::mem;

const IDLE_LIMIT: usize = 4096;
/// For how many packets a flow that emptied keeps room for the next one.
const SPARE_ROOM: usize = 64;

struct Entry<P> {
    packet: P,
    arrival: u64,
    departure: u64,
}

// Round zero is the new list. A large packet can spend several rounds'
// worth of credit. Skip those rounds without visiting the flow in each.
type Turn = (u64, u64, u32);

#[derive(Default)]
struct Band {
    ready: BTreeSet<Turn>,
    delayed: BTreeSet<(u64, u32)>,
    current: Turn,
    new: u32,
}

impl Band {
    fn insert(&mut self, turn: Turn) {
        self.new += u32::from(turn.0 == 0);
        self.ready.insert(turn);
    }

    fn remove(&mut self, turn: Turn) {
        self.new -= u32::from(turn.0 == 0);
        self.ready.remove(&turn);
    }
}

#[derive(Default)]
struct History {
    control: Control,
    credit: i64,
    next: u64,
    idle_since: u64,
    turn: Turn,
}

struct Flow<P> {
    packets: VecDeque<Entry<P>>,
    stats: Stats,
    state: History,
    band: usize,
    delayed: Option<u64>,
}

impl<P> Default for Flow<P> {
    fn default() -> Self {
        Self {
            packets: VecDeque::new(),
            stats: Stats::default(),
            state: History::default(),
            band: 0,
            delayed: None,
        }
    }
}

impl<P: Packet> Flow<P> {
    fn insert(&mut self, entry: Entry<P>, reserved: bool) {
        self.stats.add(&entry.packet);
        if self
            .packets
            .back()
            .is_some_and(|tail| tail.departure > entry.departure)
        {
            let at = self
                .packets
                .partition_point(|p| p.departure <= entry.departure);
            self.packets.insert(at.max(usize::from(reserved)), entry);
        } else {
            self.packets.push_back(entry);
        }
    }

    fn pace(&mut self, f: Pacing) {
        let head = &self.packets[0];
        let rate = if head.departure == 0 {
            f.max_rate.min(head.packet.rate())
        } else {
            f.max_rate
        };
        if f.enabled && rate != u64::MAX {
            if rate <= u64::from(f.low_rate) {
                self.state.credit = self.state.credit.min(0);
            }
            let cost = (u128::from(head.packet.bytes()) * SECOND).div_ceil(u128::from(rate.max(1)));
            // Keep the train on its clock across late timer interrupts.
            let start = self.state.next.max(head.arrival).max(head.departure);
            self.state.next = start.saturating_add(cost as u64);
        }
    }

    fn signal(&mut self, now: u64, kind: Kind, stats: &mut Stats) -> bool {
        let head = &mut self.packets[0];
        let delay = now.saturating_sub(head.arrival);
        let (signal, mark) = match kind {
            Kind::Codel(c) | Kind::FqCodel(Fair { codel: c, .. }) => {
                let remaining = stats.backlog - u64::from(head.packet.bytes());
                let signal = self.state.control.signal(c, now, delay, remaining);
                if signal && (!c.ecn || head.packet.ecn() == 0) {
                    self.stats.drops += 1;
                    return true;
                }
                (signal, delay > c.ce_threshold)
            }
            Kind::Fq(f) => {
                let at = head.departure.max(head.arrival).max(self.state.next);
                (false, now.saturating_sub(at) > f.ce_threshold)
            }
            _ => return false,
        };
        if (signal || mark) && head.packet.ecn() != 0 {
            head.packet.mark_ce();
            if signal {
                stats.marks += 1;
            } else {
                stats.ce_marks += 1;
            }
        }
        false
    }
}

#[derive(Default)]
struct Idle {
    saved: BTreeMap<u32, History>,
    by_time: BTreeSet<(u64, u32)>,
}

impl Idle {
    fn take(&mut self, key: u32) -> Option<History> {
        let state = self.saved.remove(&key)?;
        self.by_time.remove(&(state.idle_since, key));
        Some(state)
    }

    fn save(&mut self, key: u32, mut state: History, now: u64) {
        if self.saved.len() == IDLE_LIMIT {
            let (_, oldest) = self.by_time.pop_first().expect("full idle store");
            self.saved.remove(&oldest);
        }
        state.control.empty();
        state.idle_since = now;
        self.by_time.insert((now, key));
        self.saved.insert(key, state);
    }
}

pub(super) struct Flows<P> {
    /// Boxed, so that the nodes of the tree are small: it moves whole ones on
    /// the stack when it joins two.
    map: BTreeMap<u32, Box<Flow<P>>>,
    /// The flow that emptied last, whose memory the next one takes.
    spare: Option<Box<Flow<P>>>,
    bands: [Band; 3],
    // Only fq_codel needs to find the longest queue on overflow.
    backlog: BTreeSet<(u64, u32)>,
    selected: Option<u32>,
    idle: Idle,
    serial: u64,
    band: usize,
    credit: i64,
}

impl<P: Packet> Flows<P> {
    pub(super) fn new() -> Self {
        Self {
            map: BTreeMap::new(),
            spare: None,
            bands: Default::default(),
            backlog: BTreeSet::new(),
            selected: None,
            idle: Idle::default(),
            serial: 0,
            band: 0,
            credit: 0,
        }
    }

    pub(super) fn classes(&self) -> impl Iterator<Item = (u32, Stats, Control, i64)> + '_ {
        self.map.iter().map(|(&key, f)| {
            (
                key.wrapping_add(1),
                f.stats,
                f.state.control,
                f.state.credit,
            )
        })
    }

    pub(super) fn control(&self) -> Control {
        self.map
            .get(&0)
            .map(|f| &f.state)
            .or_else(|| self.idle.saved.get(&0))
            .map_or_else(Control::default, |s| s.control)
    }

    pub(super) fn inactive(&self) -> u32 {
        self.idle.saved.len() as u32
    }

    pub(super) fn delayed(&self) -> u32 {
        self.bands.iter().map(|b| b.delayed.len() as u32).sum()
    }

    pub(super) fn active(&self) -> (u32, u32) {
        let new = self.bands.iter().map(|b| b.new).sum();
        (new, self.map.len() as u32 - new - self.delayed())
    }

    fn activate(&mut self, key: u32, band: usize, kind: Kind, now: u64, stats: &mut Stats) {
        let round = &mut self.bands[band];
        let mut state = self.idle.take(key).unwrap_or_default();
        let fresh = state.turn.1 == 0;
        // RFC 8290 section 4.2. A sender that immediately refills an
        // empty queue must still wait for its turn among the old flows.
        let waiting = !fresh && !round.ready.is_empty() && round.current <= state.turn;
        match kind {
            Kind::Fq(f) if fresh => state.credit = i64::from(f.initial.max(1)),
            Kind::Fq(f) if now.saturating_sub(state.idle_since) >= f.refill_delay => {
                state.credit = state.credit.max(i64::from(f.quantum.max(1)));
            }
            Kind::FqCodel(f) if !waiting => state.credit = i64::from(f.quantum.max(1)),
            Kind::Fq(_) | Kind::FqCodel(_) => {}
            _ => state.credit = i64::from(u32::MAX),
        }
        if !waiting {
            self.serial += 1;
            stats.new_flows += 1;
            state.turn = (0, self.serial, key);
        }
        round.insert(state.turn);
        let mut flow = self.spare.take().unwrap_or_default();
        flow.stats = Stats::default();
        flow.state = state;
        flow.band = band;
        flow.delayed = None;
        self.map.insert(key, flow);
    }

    fn departure(&self, key: u32, p: &P, f: Pacing, now: u64, stats: &mut Stats) -> Option<u64> {
        if self.map.get(&key).map_or(0, |q| q.stats.queued) >= f.flow_limit {
            stats.flow_drops += 1;
            return None;
        }
        let end = now.saturating_add(f.horizon);
        if p.departure() <= end {
            Some(p.departure())
        } else if f.drop_late {
            stats.horizon_drops += 1;
            None
        } else {
            stats.horizon_caps += 1;
            Some(end)
        }
    }

    pub(super) fn push(&mut self, p: P, now: u64, kind: Kind, limit: u32, stats: &mut Stats) {
        let (key, band) = match kind {
            Kind::FqCodel(f) => (p.flow() % f.flows.max(1), 0),
            Kind::Fq(f) => (
                p.flow(),
                usize::from(f.map[p.priority() as usize & 15].min(2)),
            ),
            _ => (0, 0),
        };
        let full = match kind {
            Kind::Bfifo => stats.backlog + u64::from(p.bytes()) > u64::from(limit),
            Kind::FqCodel(_) => false,
            _ => stats.queued >= limit,
        };
        if full {
            stats.drops += 1;
            stats.overlimit_drops += 1;
            stats.band_drops[band] += 1;
            return;
        }
        let mut departure = 0;
        if let Kind::Fq(f) = kind {
            let Some(at) = self.departure(key, &p, f, now, stats) else {
                stats.drops += 1;
                stats.band_drops[band] += 1;
                return;
            };
            departure = at;
        }
        if !self.map.contains_key(&key) {
            self.activate(key, band, kind, now, stats);
        }
        let flow = self.map.get_mut(&key).expect("active flow");
        let before = flow.stats.backlog;
        stats.band_packets[flow.band] += 1;
        stats.add(&p);
        flow.insert(
            Entry {
                packet: p,
                arrival: now,
                departure,
            },
            self.selected == Some(key),
        );
        match kind {
            Kind::FqCodel(_) => {
                self.backlog.remove(&(before, key));
                self.backlog.insert((flow.stats.backlog, key));
                self.trim(now, kind, limit, stats, true);
            }
            Kind::Fq(_) => self.schedule(key, now, stats),
            _ => {}
        }
    }

    pub(super) fn trim(
        &mut self,
        now: u64,
        kind: Kind,
        limit: u32,
        stats: &mut Stats,
        batch_drop: bool,
    ) {
        while stats.queued != 0 && over_limit(stats, kind, limit) {
            let (key, half, batch, memory) = if let Kind::FqCodel(f) = kind {
                let &(bytes, key) = self.backlog.last().expect("nonempty queue");
                (
                    key,
                    bytes / 2,
                    if batch_drop { f.batch.max(1) } else { 1 },
                    stats.memory > u64::from(f.memory),
                )
            } else {
                let key = self
                    .choose(now, kind)
                    .or_else(|| self.map.keys().next().copied());
                (key.expect("nonempty queue"), 0, 1, false)
            };
            for _ in 0..batch {
                self.remove(key, now, kind, stats);
                stats.drops += 1;
                stats.overlimit_drops += 1;
                stats.overmemory += u32::from(memory);
                if self.map.get(&key).is_none_or(|q| q.stats.backlog <= half) {
                    break;
                }
            }
        }
    }

    // Reindex a changed head, including an earlier out-of-order SCM_TXTIME.
    fn schedule(&mut self, key: u32, now: u64, stats: &mut Stats) {
        let q = self.map.get_mut(&key).expect("active flow");
        let band = &mut self.bands[q.band];
        let at = q.state.next.max(q.packets[0].departure);
        let deadline = (at > now).then_some(at);
        if deadline == q.delayed {
            return;
        }
        if let Some(old) = q.delayed {
            band.delayed.remove(&(old, key));
        } else {
            band.remove(q.state.turn);
            stats.throttled += 1;
        }
        q.delayed = deadline;
        if let Some(at) = deadline {
            band.delayed.insert((at, key));
        } else {
            band.insert(q.state.turn);
        }
    }

    fn remove(&mut self, key: u32, now: u64, kind: Kind, stats: &mut Stats) -> Entry<P> {
        let q = self.map.get_mut(&key).expect("active flow");
        let entry = q.packets.pop_front().expect("active queue");
        stats.band_packets[q.band] -= 1;
        stats.remove(&entry.packet);
        if self.selected == Some(key) {
            self.selected = None;
        }
        let before = q.stats.backlog;
        q.stats.remove(&entry.packet);
        if matches!(kind, Kind::FqCodel(_)) {
            self.backlog.remove(&(before, key));
            if !q.packets.is_empty() {
                self.backlog.insert((q.stats.backlog, key));
            }
        }
        let band = &mut self.bands[q.band];
        if q.packets.is_empty() || q.state.credit <= 0 {
            if let Some(at) = q.delayed.take() {
                band.delayed.remove(&(at, key));
            } else {
                band.remove(q.state.turn);
            }
            // A returning old flow can spend the rest of its turn. A
            // returning new flow must first go to the back of the round.
            if q.state.turn.0 == 0 || q.state.credit <= 0 {
                self.serial += 1;
                let rounds = refill(&mut q.state.credit, kind);
                q.state.turn = (band.current.0 + rounds.max(1), self.serial, key);
            }
            if q.packets.is_empty() {
                let mut q = self.map.remove(&key).expect("empty flow");
                self.idle.save(key, mem::take(&mut q.state), now);
                if q.packets.capacity() <= SPARE_ROOM {
                    self.spare = Some(q);
                }
                return entry;
            }
            band.insert(q.state.turn);
        }
        if matches!(kind, Kind::Fq(_)) {
            self.schedule(key, now, stats);
        }
        entry
    }

    // Promote at most one due flow per band per packet. A simultaneous
    // expiry of thousands of timers costs no more than a single expiry.
    fn choose(&mut self, now: u64, kind: Kind) -> Option<u32> {
        if let Kind::Fq(f) = kind {
            for band in &mut self.bands {
                if let Some(&(at, key)) = band.delayed.first() {
                    if at <= now {
                        band.delayed.pop_first();
                        let q = self.map.get_mut(&key).expect("delayed flow");
                        q.delayed = None;
                        band.insert(q.state.turn);
                    }
                }
            }
            if self.credit <= 0 || self.bands[self.band].ready.is_empty() {
                self.band = (1..=3)
                    .map(|i| (self.band + i) % 3)
                    .find(|&i| !self.bands[i].ready.is_empty())?;
                self.credit = i64::from(f.weights[self.band].max(1));
            }
        }
        let band = &mut self.bands[self.band];
        let &turn = band.ready.first()?;
        band.current = band.current.max(turn);
        Some(turn.2)
    }

    pub(super) fn peek(
        &mut self,
        now: u64,
        kind: Kind,
        stats: &mut Stats,
        wake: &mut Option<u64>,
    ) -> Option<&P> {
        while self.selected.is_none() {
            let Some(key) = self.choose(now, kind) else {
                *wake = self
                    .bands
                    .iter()
                    .filter_map(|b| b.delayed.first().map(|t| t.0))
                    .min();
                return None;
            };
            *wake = None;
            if self.map.get_mut(&key)?.signal(now, kind, stats) {
                stats.drops += 1;
                self.remove(key, now, kind, stats);
            } else {
                self.selected = Some(key);
            }
        }
        Some(&self.map.get(&self.selected?)?.packets.front()?.packet)
    }

    pub(super) fn discard(&mut self, now: u64, kind: Kind, stats: &mut Stats) {
        let key = self.selected.expect("reserved head");
        self.remove(key, now, kind, stats);
    }

    pub(super) fn pop(&mut self, now: u64, kind: Kind, stats: &mut Stats) -> Option<P> {
        let key = self.selected?;
        let flow = self.map.get_mut(&key)?;
        let bytes = flow.packets[0].packet.bytes();
        flow.stats.sent(bytes);
        flow.state.credit -= i64::from(bytes);
        if let Kind::Fq(f) = kind {
            self.credit -= i64::from(bytes);
            flow.pace(f);
        }
        Some(self.remove(key, now, kind, stats).packet)
    }
}

fn refill(credit: &mut i64, kind: Kind) -> u64 {
    if *credit > 0 {
        return 0;
    }
    let quantum = i64::from(
        match kind {
            Kind::FqCodel(f) => f.quantum,
            Kind::Fq(f) => f.quantum,
            _ => u32::MAX,
        }
        .max(1),
    );
    let rounds = 1 + (-*credit / quantum);
    *credit += rounds * quantum;
    rounds as u64
}

fn over_limit(stats: &Stats, kind: Kind, limit: u32) -> bool {
    match kind {
        Kind::Bfifo => stats.backlog > u64::from(limit),
        Kind::FqCodel(f) => stats.queued > limit || stats.memory > u64::from(f.memory),
        _ => stats.queued > limit,
    }
}
