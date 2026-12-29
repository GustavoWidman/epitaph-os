//! Whether the queues of a record are those of its interfaces, and as `tc` can
//! make them.

use super::{
    each,
    nets::{self, each_net},
    rising, Checked,
};
use crate::{
    parts::{
        ControlledDelay, Discipline, DisciplineKind, FairFlows, InterfaceMarks, PacedFlows,
        PriorityBands, TokenBucket, TransmitQueue,
    },
    section::Section,
    Error, Record, Why,
};

/// How many disciplines may be around another. The classes of the first one get
/// others, whose classes keep the ones that they begin with.
const DEEPEST: usize = 2;
/// The longest time that `tc` says, which is in microseconds.
const LONGEST: u64 = u32::MAX as u64 * 1000;
/// The bits of a handle that name a class.
const CLASS: u32 = 0xffff;

pub(super) fn check(record: &Record) -> Result<(), Error> {
    each_net(record, &record.transmit_queues, |all| {
        rising(all, |queue| (queue.interface, queue.ring))?;
        each(all, check_disciplines)?;
        let of_one = |one: &TransmitQueue, next: &TransmitQueue| one.interface == next.interface;
        all.chunk_by(of_one).try_for_each(|own| {
            let checked = check_rings(record, own);
            checked.map_err(|why| Why::Value(why).of(TransmitQueue::NAME))
        })
    })
}

/// Whether `own` are the rings of an interface.
fn check_rings(record: &Record, own: &[TransmitQueue]) -> Checked {
    let first = &own[0];
    let interface = nets::interface(record, first.net, first.interface);
    let interface = interface.ok_or("no such interface")?;
    if interface.marks.contains(InterfaceMarks::AWAITS_QUEUES) {
        return Err("queues of a card that has none yet");
    }
    let is_card = interface.card.is_some();
    if !is_card && (own.len() > 1 || first.root != 0 || first.bytes.is_some()) {
        return Err("rings of what is no card");
    }
    if own
        .last()
        .is_some_and(|last| last.ring as usize >= own.len())
    {
        return Err("a ring is missing");
    }
    match own.iter().all(|queue| queue.root == first.root) {
        true => Ok(()),
        false => Err("two disciplines around the rings"),
    }
}

fn check_disciplines(queue: &TransmitQueue) -> Checked {
    if queue.root & CLASS != 0 {
        return Err("a handle that names a class");
    }
    match after_one(&queue.disciplines, 0)? {
        [] => Ok(()),
        _ => Err("a discipline of no class"),
    }
}

/// What of `all` is behind the first one, which `depth` others are around, and
/// those of its classes.
fn after_one(all: &[Discipline], depth: usize) -> Result<&[Discipline], &'static str> {
    let (own, mut rest) = all.split_first().ok_or("a class without a discipline")?;
    if own.handle & CLASS != 0 {
        return Err("a handle that names a class");
    }
    check_kind(&own.kind)?;
    let classes = own.kind.classes();
    if classes != 0 && depth == DEEPEST {
        return Err("disciplines too deep in one another");
    }
    for _ in 0..classes {
        rest = after_one(rest, depth + 1)?;
    }
    Ok(rest)
}

fn check_kind(kind: &DisciplineKind) -> Checked {
    let fits = match kind {
        DisciplineKind::Nothing
        | DisciplineKind::Packets
        | DisciplineKind::Bytes
        | DisciplineKind::FastBands => true,
        DisciplineKind::Priorities(PriorityBands { bands, map }) => {
            (2..=16).contains(bands) && map.iter().all(|band| band < bands)
        }
        DisciplineKind::Delay(delay) => is_delay(delay),
        DisciplineKind::Fair(FairFlows {
            flows,
            quantum,
            memory: _,
            batch,
            delay,
        }) => {
            (1..=1 << 16).contains(flows)
                && (256..=1 << 20).contains(quantum)
                && *batch != 0
                && is_delay(delay)
        }
        DisciplineKind::Paced(PacedFlows {
            quantum,
            initial: _,
            flow_limit: _,
            paces: _,
            most_rate: _,
            horizon,
            drops_late: _,
            map,
            weights,
            threshold,
            slack: _,
            refill,
            low_rate: _,
            buckets,
            orphans: _,
        }) => {
            (1..=1 << 20).contains(quantum)
                && (1..=18).contains(buckets)
                && map.iter().all(|band| *band < 3)
                && (weights.iter()).all(|weight| (1 << 14..1 << 31).contains(weight))
                && [horizon, refill].iter().all(|time| **time <= LONGEST)
                && is_threshold(*threshold)
        }
        DisciplineKind::Bucket(TokenBucket {
            rate,
            burst,
            tokens,
        }) => *rate != 0 && *burst != 0 && *tokens <= u64::from(*burst) * 1_000_000_000,
    };
    match fits {
        true => Ok(()),
        false => Err("a discipline that nobody can make"),
    }
}

fn is_delay(delay: &ControlledDelay) -> bool {
    let ControlledDelay {
        target,
        interval,
        mtu: _,
        marks: _,
        threshold,
    } = delay;
    [target, interval].iter().all(|time| **time <= LONGEST) && is_threshold(*threshold)
}

fn is_threshold(time: u64) -> bool {
    time <= LONGEST || time == u64::MAX
}
