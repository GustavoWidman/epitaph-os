//! What interfaces send by for the samples, and what the checks say of other
//! queues.

use alloc::{
    string::{String, ToString},
    vec,
    vec::Vec,
};

use super::sample;
use crate::{parts::*, Record};

/// The numbers of the interfaces, of which the second is a card.
const LOOPBACK: u32 = 1;
const CARD: u32 = 3;
const TUN: u32 = 5;

/// What is wrong with it.
type Damage = fn(&mut Record);

const NONE: DisciplineCounts = DisciplineCounts {
    packets: 0,
    bytes: 0,
    dropped: 0,
    over_limits: 0,
    marked: 0,
    marked_late: 0,
    largest_packet: 0,
    over_memory: 0,
    new_flows: 0,
    beyond_horizon: 0,
    capped_at_horizon: 0,
    over_flow_limit: 0,
    throttled: 0,
    dropped_of_bands: [0; 3],
    over_limit: 0,
};

const DELAY: ControlledDelay = ControlledDelay {
    target: 5_000_000,
    interval: 100_000_000,
    mtu: 1514,
    marks: true,
    threshold: u64::MAX,
};

fn class(kind: DisciplineKind) -> Discipline {
    Discipline {
        kind,
        limit: 1000,
        handle: 0,
        counts: NONE,
    }
}

fn queue(interface: u32, ring: u32, disciplines: Vec<Discipline>) -> TransmitQueue {
    TransmitQueue {
        net: INITIAL,
        interface,
        ring,
        root: 0,
        bytes: None,
        disciplines,
    }
}

/// Gives `record` a card with two rings, and other interfaces with one, that
/// have a discipline of each kind.
pub fn add(record: &mut Record) {
    use DisciplineKind::*;
    let named = |handle: u32, kind| Discipline {
        handle: handle << 16,
        ..class(kind)
    };
    let counts = DisciplineCounts {
        packets: 1 << 33,
        bytes: 1 << 43,
        dropped: 1,
        over_limits: 2,
        marked: 3,
        marked_late: 4,
        largest_packet: 1514,
        over_memory: 5,
        new_flows: 6,
        beyond_horizon: 7,
        capped_at_horizon: 8,
        over_flow_limit: 9,
        throttled: 10,
        dropped_of_bands: [11, 12, 13],
        over_limit: 14,
    };
    let paced = PacedFlows {
        quantum: 3028,
        initial: 15140,
        flow_limit: 100,
        paces: true,
        most_rate: 125_000_000,
        horizon: 10_000_000_000,
        drops_late: true,
        map: [1, 2, 2, 2, 1, 2, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1],
        weights: [9 << 16, 3 << 16, 1 << 16],
        threshold: 20_000_000,
        slack: 10_000,
        refill: 40_000_000,
        low_rate: 68_750,
        buckets: 10,
        orphans: 1023,
    };
    let bands = |bands, map| Priorities(PriorityBands { bands, map });
    let first = vec![
        Discipline {
            counts,
            ..named(
                0x8001,
                Bucket(TokenBucket {
                    rate: 1 << 33,
                    burst: 32_000,
                    tokens: 31_999_000_000_001,
                }),
            )
        },
        named(2, bands(2, [1; 16])),
        class(Packets),
        class(Bytes),
    ];
    let fair = FairFlows {
        flows: 1024,
        quantum: 1514,
        memory: 32 << 20,
        batch: 64,
        delay: DELAY,
    };
    let mut second = vec![
        named(
            3,
            bands(3, [0, 1, 2, 0, 1, 2, 0, 1, 2, 0, 1, 2, 0, 1, 2, 0]),
        ),
        named(4, Delay(DELAY)),
        named(5, Fair(fair)),
        named(6, FastBands),
    ];
    second.extend((0..3).map(|_| class(Packets)));
    let ring = |ring, disciplines| TransmitQueue {
        root: 1 << 16,
        bytes: Some(ByteLimits {
            least: 1 << 16,
            most: 1 << 20,
            hold: 1_000_000_000,
        }),
        ..queue(CARD, ring, disciplines)
    };
    record.transmit_queues = vec![
        queue(LOOPBACK, 0, vec![named(1, Paced(paced))]),
        ring(0, first),
        ring(1, second),
        queue(TUN, 0, vec![named(1, Nothing)]),
    ];
}

fn after(change: impl FnOnce(&mut Record)) -> String {
    let mut record = sample::x86();
    change(&mut record);
    match sample::check(&record) {
        Ok(()) => "fits".to_string(),
        Err(error) => error.to_string(),
    }
}

fn look(cases: &[(&str, Damage)]) {
    for (at, (wanted, change)) in cases.iter().enumerate() {
        assert_eq!(after(change), *wanted, "case {at}");
    }
}

#[test]
fn rings_are_those_of_an_interface() {
    look(&[
        ("fits", |_| {}),
        ("transmit queue: no such interface", |record| {
            record.transmit_queues[3].interface = 99
        }),
        ("transmit queue: numbers out of order", |record| {
            record.transmit_queues.swap(1, 2)
        }),
        ("transmit queue: a ring is missing", |record| {
            record.transmit_queues.remove(1);
        }),
        ("transmit queue: a ring is missing", |record| {
            record.transmit_queues[2].ring = 2
        }),
        ("fits", |record| {
            record.transmit_queues.remove(2);
        }),
        (
            "transmit queue: two disciplines around the rings",
            |record| record.transmit_queues[2].root = 2 << 16,
        ),
        ("transmit queue: rings of what is no card", |record| {
            let mut other = record.transmit_queues[0].clone();
            other.ring = 1;
            record.transmit_queues.insert(1, other)
        }),
        ("transmit queue: rings of what is no card", |record| {
            record.transmit_queues[0].root = 1 << 16
        }),
        ("transmit queue: rings of what is no card", |record| {
            record.transmit_queues[3].bytes = record.transmit_queues[1].bytes.clone()
        }),
        (
            "transmit queue: queues of a card that has none yet",
            |record| {
                let is_it = |at: &&mut Interface| at.net == INITIAL && at.number == CARD;
                let card = record.interfaces.iter_mut().find(is_it).unwrap();
                card.marks = InterfaceMarks::AWAITS_QUEUES
            },
        ),
    ]);
}

#[test]
fn classes_have_a_discipline_each() {
    look(&[
        ("transmit queue: a class without a discipline", |record| {
            record.transmit_queues[0].disciplines.clear()
        }),
        ("transmit queue: a class without a discipline", |record| {
            record.transmit_queues[1].disciplines.pop();
        }),
        ("transmit queue: a discipline of no class", |record| {
            record.transmit_queues[1]
                .disciplines
                .push(class(DisciplineKind::Packets))
        }),
        (
            "transmit queue: disciplines too deep in one another",
            |record| {
                let own = &mut record.transmit_queues[1].disciplines;
                own[3].kind = DisciplineKind::FastBands;
                own.extend((0..3).map(|_| class(DisciplineKind::Packets)))
            },
        ),
        ("transmit queue: a handle that names a class", |record| {
            record.transmit_queues[1].root = 1
        }),
        ("transmit queue: a handle that names a class", |record| {
            record.transmit_queues[1].disciplines[2].handle = 1 << 16 | 1
        }),
    ]);
}

/// Each would divide by nothing, turn in a circle or look past a list.
#[test]
fn a_kind_is_one_that_tc_makes() {
    const WRONG: &str = "transmit queue: a discipline that nobody can make";
    fn paced(record: &mut Record) -> &mut PacedFlows {
        match &mut record.transmit_queues[0].disciplines[0].kind {
            DisciplineKind::Paced(own) => own,
            _ => panic!("another kind"),
        }
    }
    fn fair(record: &mut Record) -> &mut FairFlows {
        match &mut record.transmit_queues[2].disciplines[2].kind {
            DisciplineKind::Fair(own) => own,
            _ => panic!("another kind"),
        }
    }
    fn bucket(record: &mut Record) -> &mut TokenBucket {
        match &mut record.transmit_queues[1].disciplines[0].kind {
            DisciplineKind::Bucket(own) => own,
            _ => panic!("another kind"),
        }
    }
    fn bands(record: &mut Record) -> &mut PriorityBands {
        match &mut record.transmit_queues[1].disciplines[1].kind {
            DisciplineKind::Priorities(own) => own,
            _ => panic!("another kind"),
        }
    }
    look(&[
        (WRONG, |record| paced(record).quantum = 0),
        (WRONG, |record| paced(record).buckets = 19),
        (WRONG, |record| paced(record).map[15] = 3),
        (WRONG, |record| paced(record).weights[2] = 0),
        (WRONG, |record| paced(record).horizon = u64::MAX),
        ("fits", |record| {
            paced(record).horizon = u32::MAX as u64 * 1000
        }),
        (WRONG, |record| paced(record).refill = u64::MAX),
        (WRONG, |record| paced(record).threshold = u64::MAX - 1),
        ("fits", |record| paced(record).threshold = u64::MAX),
        (WRONG, |record| fair(record).flows = 0),
        (WRONG, |record| fair(record).quantum = 255),
        (WRONG, |record| fair(record).batch = 0),
        (WRONG, |record| fair(record).delay.interval = u64::MAX),
        (WRONG, |record| bucket(record).rate = 0),
        (WRONG, |record| bucket(record).burst = 0),
        ("fits", |record| bucket(record).tokens = 32_000_000_000_000),
        (WRONG, |record| bucket(record).tokens = 32_000_000_000_001),
        (WRONG, |record| bands(record).map[3] = 2),
        (WRONG, |record| bands(record).bands = 1),
        (WRONG, |record| bands(record).bands = 17),
    ]);
}
