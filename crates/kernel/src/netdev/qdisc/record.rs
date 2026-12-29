//! What interfaces send by in the record of the programs that the next kernel
//! goes on with: the disciplines that somebody chose with `tc`, those that a
//! card would get no more, and the limits of the bytes that it has on their way.
//!
//! The packets that wait are lost, and count as dropped. So is what a
//! discipline knows of flows: how long the packets of each waited, and how much
//! it may still send in its turn. A token bucket keeps its tokens, and gets
//! none for the time without a kernel.

use alloc::vec::Vec;
use core::{slice, sync::atomic::Ordering};

use abi::Errno;
use handover::parts::{
    ByteLimits, ControlledDelay, Discipline as Left, DisciplineCounts, DisciplineKind, FairFlows,
    PacedFlows, PriorityBands, TokenBucket, TransmitQueue,
};
use queue::{ByteLimit, Codel, Fair, Kind, Pacing, Queue, Stats};

use super::{default_queue, Pending};
use crate::{
    kexec::memory::list_of,
    log,
    namespace::Net,
    netdev::{netlink, Interface, Link},
    time,
};

/// What the interfaces of a namespace leave.
pub struct Recorded {
    pub queues: Vec<TransmitQueue>,
    /// The numbers of the interfaces with packets that wait, and how many.
    pub waiting: Vec<(u32, u64)>,
}

/// What `net`, which has this `number`, has of queues that go on.
pub fn recorded(net: &Net, number: u32) -> Result<Recorded, Errno> {
    let config = net.config();
    let goes_on = |link: &&Link| {
        let awaits = link.interface.awaits_queues(link.is_up());
        link.goes_on() && !awaits
    };
    let links = || config.links.iter().filter(goes_on);
    let is_chosen = |link: &&Link| is_chosen(link);
    let rings = links().filter(is_chosen);
    let mut all = Recorded {
        queues: list_of(rings.map(|link| link.interface.rings()).sum())?,
        waiting: list_of(links().count())?,
    };
    for link in links() {
        let interface = &link.interface;
        let mut waiting = 0;
        for ring in 0..interface.rings() {
            interface.discipline(ring, |it| waiting += u64::from(it.queue.stats.queued));
        }
        if waiting != 0 {
            all.waiting.push((interface.index, waiting));
        }
    }
    for link in links().filter(is_chosen) {
        let interface = &link.interface;
        for ring in 0..interface.rings() {
            all.queues.push(TransmitQueue {
                net: number,
                interface: interface.index,
                ring: ring as u32,
                root: interface.traffic.mq.load(Ordering::Relaxed),
                bytes: interface.byte_limits(ring),
                disciplines: disciplines(interface, ring)?,
            });
        }
    }
    Ok(all)
}

/// Whether the next kernel would not give `link`, which has queues, the same
/// ones.
fn is_chosen(link: &Link) -> bool {
    let interface = &link.interface;
    let next = interface
        .is_card()
        .then(|| default_queue(link.queue_len.max(1)));
    let mut is_chosen = interface.traffic.mq.load(Ordering::Relaxed) != 0;
    let start = ByteLimit::default();
    for ring in 0..interface.rings() {
        interface.discipline(ring, |it| {
            let queue = &it.queue;
            let is_other = |next: &Queue<Pending>| {
                (queue.kind.name(), queue.limit) != (next.kind.name(), next.limit)
            };
            is_chosen |= queue.handle != 0 || next.as_ref().is_some_and(is_other);
        });
        interface.byte_limit(ring, |limit| {
            is_chosen |= (limit.bounds(), limit.hold) != (start.bounds(), start.hold);
        });
    }
    is_chosen
}

/// Those of `ring`, each before the ones of its classes.
fn disciplines(interface: &Interface, ring: usize) -> Result<Vec<Left>, Errno> {
    let mut count = 0;
    interface.discipline(ring, |it| count = count_of(&it.queue));
    // Not while the ring is locked.
    let mut all = list_of(count)?;
    let mut is_whole = false;
    interface.discipline(ring, |it| {
        is_whole = count_of(&it.queue) == count;
        if is_whole {
            add(&it.queue, &mut all);
        }
    });
    is_whole.then_some(all).ok_or(Errno::EAGAIN)
}

fn count_of(queue: &Queue<Pending>) -> usize {
    1 + queue.children().iter().map(count_of).sum::<usize>()
}

fn add(queue: &Queue<Pending>, all: &mut Vec<Left>) {
    all.push(Left {
        kind: kind_of(queue),
        limit: queue.limit,
        handle: queue.handle,
        counts: counts_of(queue.stats.without_waiting()),
    });
    queue.children().iter().for_each(|class| add(class, all));
}

/// Has `interface`, whose queues nobody uses yet, go on with those of `left`,
/// which is not empty and has been checked. The next kernel may drive a card by
/// another number of rings: those that `left` lacks get what its last one had,
/// and those that the card lacks are gone.
pub fn take_again(interface: &Interface, left: &[TransmitQueue]) -> Result<(), Errno> {
    let rings = interface.rings();
    if left.len() != rings {
        log!(
            Warning,
            "The network interface {} has {rings} rings to send by, and had {}",
            interface.name,
            left.len()
        );
    }
    let now = time::now().as_nanos();
    let last = left.last().ok_or(Errno::EINVAL)?;
    let mut queues = list_of(rings)?;
    for ring in 0..rings {
        let own = left.get(ring);
        let from = &own.unwrap_or(last).disciplines;
        queues.push(made(&mut from.iter(), now, own.is_none())?);
    }
    // One ring has no discipline around it.
    let root = match interface.multiqueue() {
        true => left[0].root,
        false => 0,
    };
    let handles = left.iter().flat_map(|ring| &ring.disciplines);
    let handles = handles.map(|it| it.handle).chain([root]);
    handles.for_each(netlink::keep_handle);
    let mut attached = interface.traffic.attached.lock();
    interface.traffic.mq.store(root, Ordering::Relaxed);
    interface.put_queues(&mut queues);
    *attached = true;
    drop(attached);
    for ring in 0..rings {
        let own = left.get(ring).unwrap_or(last);
        let Some(ByteLimits { least, most, hold }) = own.bytes else {
            continue;
        };
        interface.byte_limit(ring, |limit| {
            limit.hold = hold;
            limit.bound(least as usize, most as usize);
        });
    }
    Ok(())
}

/// The first of `left`, with its classes from those behind it. There are few
/// in one another. Those that are `new` have the kinds and options alone.
fn made(left: &mut slice::Iter<'_, Left>, now: u64, new: bool) -> Result<Queue<Pending>, Errno> {
    let own = left.next().ok_or(Errno::EINVAL)?;
    let (kind, tokens) = kind_again(&own.kind);
    let mut classes = list_of(kind.classes())?;
    for _ in 0..kind.classes() {
        classes.push(made(left, now, new)?);
    }
    let (handle, stats, tokens) = match new {
        true => (0, Stats::default(), u64::MAX),
        false => (own.handle, stats_again(&own.counts), tokens),
    };
    Ok(Queue::again(
        (kind, own.limit, handle),
        stats,
        tokens,
        now,
        classes,
    ))
}

impl Interface {
    /// How many rings there are with a discipline each.
    fn rings(&self) -> usize {
        match self.is_card() {
            true => self.tx_queues(),
            false => 1,
        }
    }

    fn byte_limit(&self, ring: usize, mut visit: impl FnMut(&mut ByteLimit)) {
        if let Some(device) = self.device() {
            device.byte_limit(ring, &mut visit);
        }
    }

    fn byte_limits(&self, ring: usize) -> Option<ByteLimits> {
        let mut limits = None;
        self.byte_limit(ring, |limit| {
            let (least, most) = limit.bounds();
            limits = Some(ByteLimits {
                least: least as u64,
                most: most as u64,
                hold: limit.hold,
            });
        });
        limits
    }
}

fn kind_of(queue: &Queue<Pending>) -> DisciplineKind {
    match queue.kind {
        // The one around all rings is that of none.
        Kind::Noqueue | Kind::Mq(_) => DisciplineKind::Nothing,
        Kind::Pfifo => DisciplineKind::Packets,
        Kind::Bfifo => DisciplineKind::Bytes,
        Kind::PfifoFast => DisciplineKind::FastBands,
        Kind::Prio { bands, map } => DisciplineKind::Priorities(PriorityBands { bands, map }),
        Kind::Codel(delay) => DisciplineKind::Delay(delay_of(delay)),
        Kind::FqCodel(Fair {
            flows,
            quantum,
            memory,
            batch,
            codel,
        }) => DisciplineKind::Fair(FairFlows {
            flows,
            quantum,
            memory,
            batch,
            delay: delay_of(codel),
        }),
        Kind::Fq(Pacing {
            quantum,
            initial,
            flow_limit,
            enabled,
            max_rate,
            horizon,
            drop_late,
            map,
            weights,
            ce_threshold,
            timer_slack,
            refill_delay,
            low_rate,
            buckets_log,
            orphan_mask,
        }) => DisciplineKind::Paced(PacedFlows {
            quantum,
            initial,
            flow_limit,
            paces: enabled,
            most_rate: max_rate,
            horizon,
            drops_late: drop_late,
            map,
            weights,
            threshold: ce_threshold,
            slack: timer_slack,
            refill: refill_delay,
            low_rate,
            buckets: buckets_log,
            orphans: orphan_mask,
        }),
        Kind::Tbf { rate, burst } => DisciplineKind::Bucket(TokenBucket {
            rate,
            burst,
            tokens: queue.tokens(),
        }),
    }
}

/// With the tokens of a bucket.
fn kind_again(left: &DisciplineKind) -> (Kind, u64) {
    let kind = match left {
        DisciplineKind::Nothing => Kind::Noqueue,
        DisciplineKind::Packets => Kind::Pfifo,
        DisciplineKind::Bytes => Kind::Bfifo,
        DisciplineKind::FastBands => Kind::PfifoFast,
        DisciplineKind::Priorities(PriorityBands { bands, map }) => Kind::Prio {
            bands: *bands,
            map: *map,
        },
        DisciplineKind::Delay(delay) => Kind::Codel(delay_again(delay)),
        DisciplineKind::Fair(FairFlows {
            flows,
            quantum,
            memory,
            batch,
            delay,
        }) => Kind::FqCodel(Fair {
            flows: *flows,
            quantum: *quantum,
            memory: *memory,
            batch: *batch,
            codel: delay_again(delay),
        }),
        DisciplineKind::Paced(PacedFlows {
            quantum,
            initial,
            flow_limit,
            paces,
            most_rate,
            horizon,
            drops_late,
            map,
            weights,
            threshold,
            slack,
            refill,
            low_rate,
            buckets,
            orphans,
        }) => Kind::Fq(Pacing {
            quantum: *quantum,
            initial: *initial,
            flow_limit: *flow_limit,
            enabled: *paces,
            max_rate: *most_rate,
            horizon: *horizon,
            drop_late: *drops_late,
            map: *map,
            weights: *weights,
            ce_threshold: *threshold,
            timer_slack: *slack,
            refill_delay: *refill,
            low_rate: *low_rate,
            buckets_log: *buckets,
            orphan_mask: *orphans,
        }),
        DisciplineKind::Bucket(TokenBucket {
            rate,
            burst,
            tokens,
        }) => {
            let (rate, burst) = (*rate, *burst);
            return (Kind::Tbf { rate, burst }, *tokens);
        }
    };
    (kind, 0)
}

fn delay_of(delay: Codel) -> ControlledDelay {
    let Codel {
        target,
        interval,
        mtu,
        ecn,
        ce_threshold,
    } = delay;
    ControlledDelay {
        target,
        interval,
        mtu,
        marks: ecn,
        threshold: ce_threshold,
    }
}

fn delay_again(left: &ControlledDelay) -> Codel {
    let ControlledDelay {
        target,
        interval,
        mtu,
        marks,
        threshold,
    } = *left;
    Codel {
        target,
        interval,
        mtu,
        ecn: marks,
        ce_threshold: threshold,
    }
}

fn counts_of(stats: Stats) -> DisciplineCounts {
    let Stats {
        packets,
        bytes,
        drops,
        overlimits,
        // Of what waits.
        queued: _,
        backlog: _,
        memory: _,
        band_packets: _,
        marks,
        ce_marks,
        max_packet,
        overmemory,
        new_flows,
        horizon_drops,
        horizon_caps,
        flow_drops,
        throttled,
        band_drops,
        overlimit_drops,
    } = stats;
    DisciplineCounts {
        packets,
        bytes,
        dropped: drops,
        over_limits: overlimits,
        marked: marks,
        marked_late: ce_marks,
        largest_packet: max_packet,
        over_memory: overmemory,
        new_flows,
        beyond_horizon: horizon_drops,
        capped_at_horizon: horizon_caps,
        over_flow_limit: flow_drops,
        throttled,
        dropped_of_bands: band_drops,
        over_limit: overlimit_drops,
    }
}

fn stats_again(left: &DisciplineCounts) -> Stats {
    let DisciplineCounts {
        packets,
        bytes,
        dropped,
        over_limits,
        marked,
        marked_late,
        largest_packet,
        over_memory,
        new_flows,
        beyond_horizon,
        capped_at_horizon,
        over_flow_limit,
        throttled,
        dropped_of_bands,
        over_limit,
    } = *left;
    Stats {
        packets,
        bytes,
        drops: dropped,
        overlimits: over_limits,
        marks: marked,
        ce_marks: marked_late,
        max_packet: largest_packet,
        overmemory: over_memory,
        new_flows,
        horizon_drops: beyond_horizon,
        horizon_caps: capped_at_horizon,
        flow_drops: over_flow_limit,
        throttled,
        band_drops: dropped_of_bands,
        overlimit_drops: over_limit,
        ..Stats::default()
    }
}
