//! Whether what a record has of multicast groups is that of its interfaces.

use super::{
    each,
    nets::{self, each_net},
    rising, Checked,
};
use crate::{
    parts::{GroupReports, Host, MulticastRouters},
    Error, Record,
};

pub(super) fn check(record: &Record) -> Result<(), Error> {
    each_net(record, &record.multicast_routers, |all| {
        rising(all, |own| (own.interface, own.is_v6))?;
        each(all, |own| check_routers(record, own))
    })?;
    each_net(record, &record.group_reports, |all| {
        rising(all, |own| (own.interface, place(&own.group)))?;
        each(all, |own| check_reports(record, own))
    })
}

fn place(host: &Host) -> (bool, u128) {
    match *host {
        Host::V4(host) => (false, u32::from_be_bytes(host).into()),
        Host::V6(host) => (true, u128::from_be_bytes(host)),
    }
}

fn check_routers(record: &Record, own: &MulticastRouters) -> Checked {
    nets::interface(record, own.net, own.interface).ok_or("no such interface")?;
    match own.interval <= MulticastRouters::LONGEST {
        true => Ok(()),
        false => Err("queries that are too far apart"),
    }
}

fn check_reports(record: &Record, own: &GroupReports) -> Checked {
    nets::interface(record, own.net, own.interface).ok_or("no such interface")?;
    let is_group = match own.group {
        Host::V4([first, ..]) => first & 0xf0 == 0xe0,
        Host::V6([first, ..]) => first == 0xff,
    };
    if !is_group {
        return Err("a group that is none");
    }
    let Some(less) = &own.less else {
        return match own.is_last {
            true => Ok(()),
            false => Err("one with nothing to tell"),
        };
    };
    if less.repeats == 0 {
        return Err("something that nobody is told");
    }
    let is_v6 = place(&own.group).0;
    match less.sources.iter().all(|source| place(source).0 == is_v6) {
        true => Ok(()),
        false => Err("a source of the other family"),
    }
}
