//! What routers and hosts said of multicast groups for the samples, and what the
//! checks say of other records.

use alloc::{
    string::{String, ToString},
    vec,
};

use super::sample;
use crate::{parts::*, Record};

/// The numbers of the interfaces, of which the first is a card.
const CARD: u32 = 3;
const TUN: u32 = 5;

/// What is wrong with it.
type Damage = fn(&mut Record);

pub fn add(record: &mut Record) {
    let routers = |interface, is_v6| MulticastRouters {
        net: INITIAL,
        interface,
        is_v6,
        oldest_until: 0,
        older_until: 7_000_000_000,
        robustness: 0,
        interval: 0,
    };
    record.multicast_routers = vec![
        routers(CARD, false),
        MulticastRouters {
            oldest_until: 1,
            older_until: 0,
            robustness: 3,
            interval: 125_000_000_000,
            ..routers(CARD, true)
        },
        routers(TUN, false),
    ];
    let of_v6 = |last| {
        let mut host = [0; 16];
        (host[0], host[1], host[15]) = (0xff, 0x15, last);
        Host::V6(host)
    };
    let reports = |interface, group, is_last, less| GroupReports {
        net: INITIAL,
        interface,
        group,
        is_last,
        less,
    };
    let left = WantsLess {
        repeats: 2,
        sources: vec![],
    };
    let blocked = WantsLess {
        repeats: 1,
        sources: vec![Host::V6([1; 16]), Host::V6([2; 16])],
    };
    record.group_reports = vec![
        reports(CARD, Host::V4([239, 1, 2, 3]), true, None),
        reports(CARD, Host::V4([239, 1, 2, 4]), false, Some(left)),
        reports(CARD, of_v6(1), true, Some(blocked)),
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
fn routers_are_those_of_an_interface() {
    look(&[
        ("fits", |record| record.multicast_routers.clear()),
        ("multicast routers: no such interface", |record| {
            record.multicast_routers[2].interface = 99
        }),
        ("multicast routers: numbers out of order", |record| {
            record.multicast_routers[1].is_v6 = false
        }),
        ("multicast routers: namespaces out of order", |record| {
            record.multicast_routers[0].net = 99
        }),
        ("fits", |record| {
            record.multicast_routers[1].interval = MulticastRouters::LONGEST
        }),
        (
            "multicast routers: queries that are too far apart",
            |record| record.multicast_routers[1].interval = MulticastRouters::LONGEST + 1,
        ),
    ]);
}

#[test]
fn reports_are_of_a_group() {
    look(&[
        ("fits", |record| record.group_reports.clear()),
        ("reports of a group: no such interface", |record| {
            record.group_reports[2].interface = 99
        }),
        ("reports of a group: numbers out of order", |record| {
            record.group_reports.swap(0, 1)
        }),
        ("reports of a group: a group that is none", |record| {
            record.group_reports[0].group = Host::V4([223, 0, 0, 1])
        }),
        ("reports of a group: a group that is none", |record| {
            record.group_reports[2].group = Host::V6([0xfe; 16])
        }),
        ("reports of a group: one with nothing to tell", |record| {
            record.group_reports[0].is_last = false
        }),
        (
            "reports of a group: something that nobody is told",
            |record| record.group_reports[1].less.as_mut().unwrap().repeats = 0,
        ),
        (
            "reports of a group: a source of the other family",
            |record| {
                let less = record.group_reports[1].less.as_mut().unwrap();
                less.sources.push(Host::V6([1; 16]))
            },
        ),
    ]);
}
