//! What routers and this machine told each other of multicast groups, which goes
//! on.

use alloc::vec;
use core::net::IpAddr;

use handover::{
    parts::{
        GroupReports, Host, Interface as Left, InterfaceMarks, MadeInterface, MadeOf,
        MulticastRouters, WantsLess, INITIAL,
    },
    Bytes as Name, Record,
};

use super::{machine, network::with_each_refused};
use crate::{
    inet::{
        self,
        multicast::{
            record::{hear_again, recorded, tell_again, Recorded},
            Change, Filter,
        },
    },
    namespace::{Net, NetNs},
    netdev::{config::record, links, made},
    test::{check, TestResult},
};

/// The number of a `dummy`.
const LINK: u32 = 7201;
/// One that is not there.
const GONE: u32 = 7202;
/// The number of no socket.
const SOCKET: u64 = u64::MAX;
/// A group that the socket is in, and one that it left.
const HELD: [u8; 4] = [239, 1, 2, 3];
const LEFT: [u8; 4] = [239, 1, 2, 4];
const LEFT6: [u8; 16] = [0xff, 0x15, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

fn add(record: &mut Record, lo: &Left) {
    let mut own = lo.clone();
    own.number = LINK;
    own.name = Name(b"grouped".as_slice().into());
    own.marks = InterfaceMarks::MULTICAST;
    own.mtu = 1400;
    record.interfaces.push(own);
    record.made_interfaces = vec![MadeInterface {
        net: INITIAL,
        interface: LINK,
        address: [2, 0, 0, 1, 0, 1],
        has_carrier: true,
        is: MadeOf::Nothing,
    }];
    let later = inet::now().nanos() + 1_000_000_000_000;
    let routers = |interface, is_v6| MulticastRouters {
        net: INITIAL,
        interface,
        is_v6,
        oldest_until: 0,
        older_until: later,
        robustness: 0,
        interval: 0,
    };
    let of_v6 = MulticastRouters {
        older_until: 0,
        robustness: 3,
        interval: 20_000_000_000,
        ..routers(LINK, true)
    };
    record.multicast_routers = vec![routers(LINK, false), of_v6, routers(GONE, false)];
    let reports = |interface, group, repeats| GroupReports {
        net: INITIAL,
        interface,
        group,
        is_last: false,
        less: Some(WantsLess {
            repeats,
            sources: vec![],
        }),
    };
    let held = GroupReports {
        is_last: true,
        less: None,
        ..reports(LINK, Host::V4(HELD), 1)
    };
    record.group_reports = vec![
        held,
        reports(LINK, Host::V4(LEFT), 1),
        reports(LINK, Host::V6(LEFT6), 2),
        reports(GONE, Host::V4(LEFT), 1),
    ];
}

/// An interface has the versions of its routers again and is still to tell them
/// of the groups that somebody left. One that is gone has nothing to say.
pub fn routers_are_known_again() -> TestResult {
    let mut record = machine();
    let (_, interfaces) = record::recorded(&Net::INITIAL, INITIAL).map_err(|_| "no interfaces")?;
    add(&mut record, interfaces.first().ok_or("no lo")?);
    let made = made::go_on(&record, |_| Ok(NetNs::INITIAL));
    // Nobody is told before the look.
    let net = &Net::INITIAL;
    net.inet.groups.rest(net);
    let result = made
        .map_err(|_| "no such interface")
        .and_then(|()| are_the_same(net, &record));
    net.inet.groups.close(net, SOCKET);
    net.inet.groups.go_on(net);
    if let Some(link) = net.config().link(LINK) {
        let gone = links::delete(&link.interface, None);
        gone.map_err(|_| "an interface does not go")?;
    }
    result
}

fn are_the_same(net: &Net, record: &Record) -> TestResult {
    hear_again(record, net, INITIAL);
    let join = Change::Join(Filter::default());
    let joined = &net.inet.groups;
    let joined = joined.change(net, SOCKET, LINK, IpAddr::from(HELD), join);
    joined.map_err(|_| "a group that nobody can join")?;
    tell_again(record, net, INITIAL);
    // The routers, the groups, and nothing for those without sources.
    let own = with_each_refused(2, || recorded(net, INITIAL))?;
    let mut wanted = Recorded {
        routers: record.multicast_routers.clone(),
        reports: record.group_reports.clone(),
    };
    wanted.routers.pop();
    wanted.reports.pop();
    check(own.routers == wanted.routers, "other routers")?;
    check(own.reports == wanted.reports, "other reports of groups")
}
