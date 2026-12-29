//! Many of a kind that go on. Programs rest until all of them are there, and a
//! change of a namespace goes through all that it has, so interfaces are to go
//! on in few of them. That tells more than their time, which is much the same
//! either way for as many as a test can wait for.

use alloc::format;

use cred::Cred;
use handover::{
    parts::{Interface, TunDevice, INITIAL},
    Bytes as Name, Record,
};

use super::{machine, tuns};
use crate::{
    log,
    namespace::{Net, NetNs},
    netdev::{config::record, known},
    process::work,
    test::{check, net::wait_for_work, TestResult},
};

const MANY: u32 = 2_000;
/// How many changes of their namespace many may take.
const CHANGES: u64 = 100;
/// The number of the first interface.
const FIRST: u32 = 10;

/// Fails if `work` takes many changes of `net`.
fn in_few_changes(net: &Net, work: impl FnOnce() -> TestResult) -> TestResult {
    let before = net.generation();
    work()?;
    let changes = net.generation() - before;
    if changes > CHANGES {
        log!(Error, "ktest: {changes} changes of a namespace");
    }
    check(changes <= CHANGES, "each goes on in a change of its own")
}

/// `count` TUN devices.
fn devices(count: u32) -> Result<Record, &'static str> {
    let mut record = *machine();
    let (all, interfaces) =
        record::recorded(&Net::INITIAL, INITIAL).map_err(|_| "no interfaces")?;
    let lo = interfaces.first().ok_or("no lo")?;
    let [_, tun] = &tuns::devices()[..] else {
        return Err("no device");
    };
    record.all_interfaces.push(all);
    for number in FIRST..FIRST + count {
        record.interfaces.push(Interface {
            number,
            name: Name(format!("tun{number}").into()),
            mtu: 1300,
            ..lo.clone()
        });
        record.tun_devices.push(TunDevice {
            interface: number,
            ..tun.clone()
        });
    }
    Ok(record)
}

pub fn many_devices_go_on() -> TestResult {
    work::start_orphans();
    let record = devices(MANY)?;
    let net = NetNs::new(&Cred::root()).map_err(|_| "no new namespace")?;
    in_few_changes(&net, || {
        let all = &record.all_interfaces[0];
        let made = known::take_again(&net, all, &record.interfaces, &record.tun_devices);
        made.map_err(|_| "no such devices")
    })?;
    let there = net.config().links.len();
    drop(net);
    // They have to give their memory back before other tests.
    wait_for_work()?;
    check(there == MANY as usize + 1, "a device is not there")
}
