//! What somebody set up in the network stands in the way of the next kernel,
//! and what this one started with does not.

use alloc::{string::String, sync::Arc, vec, vec::Vec};
use core::{
    cell::Cell,
    iter,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use abi::Errno;
use handover::{
    parts::{
        self, Address as Place, Host, Neighbor, NeighborIs, RouteHop, RoutePrefix, RouteWay,
        Routing, TcpAgreed, TcpAnswers, TcpChoices, TcpClock, TcpClosed, TcpConnection, TcpCounts,
        TcpEnds, TcpError, TcpFlight, TcpMarks, TcpNewest, TcpPace, TcpPiece, TcpProbe,
        TcpReceiving, TcpRepeat, TcpSample, TcpSending, TcpSent, TcpSettings, TcpStage, TcpState,
        TcpStretch, TcpTimers, TcpUndo, INITIAL,
    },
    section::Sink,
    Record, Why,
};
use net::{
    conf::{Whose, V4, V6},
    neighbor::State,
    nexthop::{self, Member, Nexthop, Way},
    route::{
        protocol, scope, table, Action, Hop, Insert, Interface as Named, Kind as RouteKind,
        Preference, Prefix, Route, Rule,
    },
    wire::{
        ethernet::Mac,
        ndp::{self, RouterAdvert},
    },
};

use crate::{
    device::lasting_place,
    inet::{
        fou, now,
        tcp::{
            self,
            record::connection::{parts_again, recorded, Around, Queues},
            Connections,
        },
        udp::tunnel::Bound,
        Family,
    },
    kexec::{memory::scarce, programs::pages_to_read},
    log,
    mm::{self, PAGE_SIZE},
    namespace::Net,
    netdev::{
        self,
        config::{
            record::{
                self,
                routes::{self, Paths},
            },
            start, Address, Draft,
        },
        flags, known, links, neighbor, Count, Device, Frame, Interface, Name, Offloads,
        ETHERNET_MTU, LOOPBACK,
    },
    test::{check, TestResult},
};

pub fn what_somebody_set_up_is_named() -> TestResult {
    check_lines("nobody set up", &start::changes(&Net::INITIAL), &[])?;
    let setting = fou::Setting {
        family: Family::V4,
        bound: Bound {
            local: SocketAddr::from(([0; 4], 5555)),
            remote: None,
            device: 0,
        },
        protocol: 4,
        no_partial: false,
    };
    let ports = &Net::INITIAL.inet.fou;
    let added = ports.add(&Net::INITIAL, setting);
    added.map_err(|_| "a port cannot be opened")?;
    let lines = start::changes(&Net::INITIAL);
    let removed = ports.remove(setting.family, &setting.bound);
    removed.map_err(|_| "a port cannot be closed")?;
    let port = "there are ports for tunnels in UDP";
    check_lines("a port", &lines, &[port])?;
    check_lines(
        "nobody set up any more",
        &start::changes(&Net::INITIAL),
        &[],
    )
}

/// Addresses, routes, rules, nexthops and proxies of every sort get to their
/// place in a record and back. The configuration that has them is never
/// published.
pub fn paths_are_the_same_again() -> TestResult {
    let net = &Net::INITIAL;
    let card = netdev::add_ethernet(Arc::new(Nowhere), MAC, ETHERNET_MTU, ETHERNET_MTU);
    let index = card.index;
    let far = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88));
    neighbor::set(&card, far, OTHER_MAC, State::Permanent);
    let paths = with_each_refused(8, || routes::recorded(net, INITIAL));
    let mut result = Err("the network does not change");
    let _ = net.change(|draft| {
        result = match set_paths(draft, index) {
            Ok(()) => have_paths_go_and_come_back(draft),
            Err(_) => Err("cannot set up addresses and routes"),
        };
        Err::<(), _>(Errno::ECANCELED)
    });
    links::unplug(&card.port);
    result?;
    let set = Neighbor {
        net: INITIAL,
        interface: index,
        host: Host::V4([198, 51, 100, 88]),
        is: NeighborIs::Permanent(OTHER_MAC.0),
    };
    check(paths?.neighbors.contains(&set), "a neighbor is lost")?;
    let is_gone = Net::INITIAL.config().link(card.index).is_none();
    check(is_gone, "the card does not go")
}

fn have_paths_go_and_come_back(draft: &mut Draft) -> TestResult {
    let routes = |draft: &Draft| {
        let mut routes = Vec::new();
        let tables = &draft.config().routes;
        for (id, v6) in tables.ids(0).flat_map(|id| [(id, false), (id, true)]) {
            tables.each(id, v6, None, |_, route| {
                routes.push(route.clone());
                true
            });
        }
        routes
    };
    // Of all lists, of the names of addresses and rules, of the hops of the
    // routes and of the members of a group.
    let left = with_each_refused(20, || draft.config().recorded_paths(INITIAL))?;
    let before = routes(draft);
    let record = |paths: Paths| {
        let mut record = super::machine();
        paths.add_to(&mut record).map(|()| record)
    };
    let nothing = Paths {
        addresses: Vec::new(),
        routing: Routing {
            net: INITIAL,
            last_nexthop: 0,
        },
        nexthops: Vec::new(),
        routes: Vec::new(),
        timed_routes: Vec::new(),
        rules: Vec::new(),
        neighbors: Vec::new(),
    };
    for (paths, what) in [
        (&nothing, "something stays of the network"),
        (&left, "the network is not as it was"),
    ] {
        let record = record(paths.clone()).map_err(|_| "no memory for a record")?;
        let taken = draft.take_paths_again(&record, INITIAL);
        taken.map_err(|_| "a record of addresses and routes is refused")?;
        let found = draft.config().recorded_paths(INITIAL);
        let found = found.map_err(|_| "no memory for a record")?;
        if found != *paths {
            log!(Error, "ktest: {found:?} and not {paths:?}");
            return Err(what);
        }
    }
    check(routes(draft) == before, "the routes lead elsewhere")
}

/// What a kernel takes to read many routes and to have them in its tables is no
/// more than the last one counts for that.
pub fn many_routes_are_counted() -> TestResult {
    /// Just more than a list has room for that grew to twice its length.
    const ROUTES: u32 = 4200;
    struct Written(Vec<u8>);
    impl Sink for Written {
        fn add(&mut self, bytes: &[u8]) -> Result<(), Why> {
            self.0.extend_from_slice(bytes);
            Ok(())
        }
    }

    let mut left = super::machine();
    left.routes = (0..ROUTES).map(route_somewhere).collect();
    let (written, sum) = left
        .write(Written(Vec::new()))
        .map_err(|_| "the record cannot be written")?;
    let counted = pages_to_read(&left, sum.len) * PAGE_SIZE as u64;
    drop(left);

    let before = mm::settled_stats().free_bytes;
    let read = Record::read(iter::once(&written.0[..]), sum);
    let read = read.map_err(|_| "the record cannot be read")?;
    let mut result = Err("the network does not change");
    let _ = Net::INITIAL.change(|draft| {
        result = match draft.take_paths_again(&read, INITIAL) {
            Ok(()) => Ok(before.saturating_sub(mm::stats().free_bytes)),
            Err(_) => Err("a record of many routes is refused"),
        };
        Err::<(), _>(Errno::ECANCELED)
    });
    let taken = result?;
    if taken > counted {
        log!(
            Error,
            "ktest: {ROUTES} routes take {taken} bytes of {counted}"
        );
    }
    check(taken <= counted, "more memory than is counted")?;
    check(taken > counted / 8, "nothing is measured")
}

/// Route `number` of many. Their prefixes have little in common, and one of ten
/// has four ways.
fn route_somewhere(number: u32) -> handover::parts::Route {
    let hops = if number.is_multiple_of(10) {
        1..5
    } else {
        1..2
    };
    let hops = hops.map(|last| RouteHop {
        gateway: Some(Host::V4([198, 51, 100, last])),
        interface: LOOPBACK,
        is_on_link: true,
        weight: 1,
    });
    let to = number.wrapping_mul(0x9e37_79b1) & !0xff;
    handover::parts::Route {
        net: INITIAL,
        table: table::MAIN,
        to: RoutePrefix {
            host: Host::V4(to.to_be_bytes()),
            len: 24,
        },
        kind: RouteKind::Unicast.rtm(),
        type_of_service: 0,
        way: RouteWay::Hops(hops.collect()),
        source: None,
        metric: 0,
        protocol: protocol::STATIC,
        scope: scope::UNIVERSE,
        preference: 0,
        metrics: None,
    }
}

/// Sets up one of each sort by the card `index`, which comes up for that.
fn set_paths(draft: &mut Draft, index: u32) -> Result<(), Errno> {
    let v4 = |last| IpAddr::V4(Ipv4Addr::new(198, 51, 100, last));
    let v6 = |last| IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 1, last));
    let far = |last| {
        let host = IpAddr::V4(Ipv4Addr::new(203, 0, 113, last));
        Prefix::new(host, 32).ok_or(Errno::EINVAL)
    };
    let far6 = |group| {
        let host = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, group, 0, 0, 0, 0, 0));
        Prefix::new(host, 48).ok_or(Errno::EINVAL)
    };
    let hop = |gateway, weight| Hop {
        gateway: Some(gateway),
        oif: index,
        onlink: weight == 2,
        weight,
    };
    let route = |to, kind| Route {
        oif: index,
        protocol: protocol::STATIC,
        ..Route::new(table::MAIN, to, kind)
    };

    draft.configure_v6(Whose::Interface(index), V6::UseTempaddr, 2)?;
    draft.set_flags(index, flags::MULTICAST | flags::UP)?;
    let label = Name::new(b"card:1").ok_or(Errno::EINVAL)?;
    let first = Address::permanent(index, label, v4(1), 24);
    let mut add = |set: fn(&mut Address)| {
        let mut address = first;
        set(&mut address);
        draft.add_address(address)
    };
    add(|address| {
        address.broadcast = Some(Ipv4Addr::new(198, 51, 100, 255));
        address.metric = 7;
    })?;
    add(|address| {
        address.addr = Ipv4Addr::new(198, 51, 100, 2).into();
        address.flags = 0;
        address.valid_until = Some(now() + Duration::from_secs(1000));
        address.preferred_until = Some(now() + Duration::from_secs(500));
    })?;
    add(|address| {
        address.addr = Ipv4Addr::new(198, 51, 100, 130).into();
        address.peer = Some(Ipv4Addr::new(203, 0, 113, 1).into());
        address.prefix_len = 32;
    })?;
    // It brings an address for good and one for some time, and two routes.
    let advert = RouterAdvert {
        hop_limit: 64,
        managed: false,
        other: false,
        preference: Preference::High,
        lifetime: 1800,
        reachable_time: 0,
        retrans_timer: 0,
        source: Some(OTHER_MAC),
        mtu: None,
        prefixes: vec![ndp::Prefix {
            prefix: Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 0),
            len: 64,
            on_link: true,
            autonomous: true,
            valid: 86_400,
            preferred: 14_400,
        }],
    };
    draft.router_advert(index, Ipv6Addr::LOCALHOST, &advert, now());

    let nexthop = |id, v6, way| Nexthop {
        id,
        v6,
        protocol: protocol::STATIC,
        way,
    };
    let member = |id, weight| Member { id, weight };
    let group = Way::Group([member(20, 3), member(10, 1)].into());
    for nexthop in [
        nexthop(10, false, Way::Hop(hop(v4(9), 1))),
        nexthop(20, true, Way::Hop(hop(v6(9), 1))),
        nexthop(30, false, Way::Blackhole),
        nexthop(40, false, group),
    ] {
        draft
            .add_nexthop(nexthop, true, false, |_, _| Ok::<_, nexthop::Error>(()))
            .map_err(|_| Errno::EINVAL)?;
    }
    draft.take_nexthop_id();

    let mut several = route(far(2)?, RouteKind::Unicast);
    several.set_hops(&[hop(v4(7), 5), hop(v4(8), 2)]);
    several.set_metrics(core::array::from_fn(|at| at as u32));
    several.prefsrc = Some(v4(2));
    let mut routes = vec![several];
    for (last, id) in [(3, 30), (4, 40)] {
        let mut by = route(far(last)?, RouteKind::Unicast);
        let leads = draft.config().nexthops.leads(id).ok_or(Errno::ENOENT)?;
        by.follow(id, leads, LOOPBACK);
        routes.push(by);
    }
    for (last, kind) in [(5, RouteKind::Unreachable), (6, RouteKind::Throw)] {
        routes.push(Route {
            oif: 0,
            tos: 0x10,
            table: 1000,
            scope: scope::LINK,
            ..route(far(last)?, kind)
        });
    }
    // The last two of these become one.
    for (gateway, metric) in [(1, 9), (2, 5), (3, 5)] {
        routes.push(Route {
            gateway: Some(v6(gateway)),
            metric,
            ..route(far6(1)?, RouteKind::Unicast)
        });
    }
    for (gateway, preference) in [(None, Preference::Low), (Some(v6(1)), Preference::High)] {
        let mut ranks = route(far6(3)?, RouteKind::Unicast);
        ranks.gateway = gateway;
        ranks.set_preference(preference);
        routes.push(ranks);
    }
    let ends = route(far6(2)?, RouteKind::Unicast);
    routes.push(ends.clone());
    for route in routes {
        draft.add_route(route, Insert::APPEND)?;
    }
    draft.set_route_end(ends, Some(600), now());

    let named = |name: &[u8]| -> Result<Named, Errno> {
        let name = Name::new(name).ok_or(Errno::EINVAL)?.padded();
        Ok(Named { name, index: 0 })
    };
    let rule = Rule {
        src: Some(far(0)?),
        dst: Some(far(9)?),
        iif: Some(named(b"lo")?),
        oif: Some(named(b"gone")?),
        tos: 8,
        mark: 1,
        mask: 3,
        uids: Some((1000, 1999)),
        ip_protocol: 6,
        sports: Some((1024, 2048)),
        dports: Some((80, 443)),
        invert: true,
        suppress_prefix: Some(0),
        protocol: protocol::STATIC,
        ..Rule::new(100, Action::Lookup(1000))
    };
    draft.add_rule(false, rule);
    for action in [
        Action::Goto(32766),
        Action::Nop,
        Action::Blackhole,
        Action::Unreachable,
        Action::Prohibit,
    ] {
        draft.add_rule(true, Rule::new(200, action));
    }
    draft.add_proxy(index, v4(77))?;
    draft.add_proxy(index, v6(77))
}

/// All that somebody set of a card is there when another kernel finds it, and
/// a card that nobody had gets another name and number, which no interface has
/// that is still to be made.
pub fn a_card_is_known_again() -> TestResult {
    let net = &Net::INITIAL;
    let first = netdev::add_ethernet(Arc::new(Nowhere), MAC, ETHERNET_MTU, ETHERNET_MTU);
    let index = first.index;
    let set = net.change(|draft| {
        draft.set_mtu(index, 1400)?;
        draft.set_flags(index, flags::MULTICAST | flags::NOARP | flags::PROMISC)?;
        draft.set_group(index, 7)?;
        draft.set_alias(index, b"to the router")?;
        draft.set_queue_len(index, 500)?;
        draft.global_multicast(index, Mac([1, 0, 0x5e, 0, 0, 9]), true)?;
        draft.configure_v4(Whose::Interface(index), V4::RpFilter, 2)?;
        draft.configure_v6(Whose::Interface(index), V6::HopLimit, 7)?;
        draft.set_secret(Whose::Interface(index), Ipv6Addr::LOCALHOST)
    });
    set.map_err(|_: Errno| "cannot set up a card")?;
    links::set_mac(net, index, OTHER_MAC, None, |draft| {
        draft.set_mac(index, OTHER_MAC)
    })
    .map_err(|_: Errno| "cannot give a card another address")?;
    first.set_merges(false);
    first.set_carrier(true);
    first.count(Count::Received(100));
    first.count(Count::SendDropped);
    let of_card = || -> Result<_, &'static str> {
        // The list, two names, the alias and the groups.
        let (all, mut each) = with_each_refused(5, || record::recorded(net, INITIAL))?;
        each.retain(|left| left.number == index);
        Ok((all, each))
    };
    let (all, left) = of_card()?;
    // A new card would get it if nobody kept it for this one.
    let name = first.name;
    let goes = |card: &Interface| {
        links::unplug(&card.port);
        net.config().link(card.index).is_none()
    };
    check(goes(&first), "a card does not go")?;
    drop(first);

    // One that somebody made with the number that would come next.
    let mut expected = left.clone();
    let mut made = left[0].clone();
    (made.number, made.card) = (index + 1, None);
    made.name = handover::Bytes(b"made".as_slice().into());
    expected.push(made);
    known::expect(&expected);
    known::take_again(net, &all, &left, &[]).map_err(|_| "cannot wait for a card")?;
    let other = netdev::add_ethernet(Arc::new(At), MAC, ETHERNET_MTU, ETHERNET_MTU);
    let again = netdev::add_ethernet(Arc::new(Nowhere), MAC, ETHERNET_MTU, ETHERNET_MTU);
    known::all_are_made();
    let found = of_card();
    let places = (other.index, other.name, again.index, again.name);
    let gone = [&other, &again].map(|card| goes(card));
    let (_, found) = found?;
    if found != left {
        log!(Error, "ktest: {found:?} and not {left:?}");
    }
    check(found == left, "the card is not as it was")?;
    check(
        ![index, index + 1].contains(&places.0)
            && places.1 != name
            && (places.2, places.3) == (index, name),
        "another card is taken for it",
    )?;
    check(gone == [true; 2], "the cards do not go")?;
    let of_another = [parts::Interface {
        net: 1,
        ..left[0].clone()
    }];
    goes_elsewhere(&of_another)
}

/// A card of another network namespace waits for that with a number that nobody
/// else gets, and is a new one once those that were there have gone to theirs.
fn goes_elsewhere(left: &[parts::Interface]) -> TestResult {
    let find = || netdev::add_ethernet(Arc::new(Nowhere), MAC, ETHERNET_MTU, ETHERNET_MTU);
    known::expect(left);
    let first = find();
    let waits = known::take_elsewhere();
    links::unplug(&first.port);
    known::expect(left);
    let none = known::take_elsewhere();
    let late = find();
    let stays = known::take_elsewhere();
    links::unplug(&late.port);
    check(
        waits.len() == 1 && first.index > i32::MAX as u32 / 2,
        "a card does not wait for its namespace",
    )?;
    check(
        none.is_empty() && stays.is_empty() && late.index < i32::MAX as u32 / 2,
        "a late card waits for its namespace",
    )
}

/// What `record` returns once it has all the memory that it asks for. Before
/// that each of its requests is refused once, which are `least` or more.
pub(super) fn with_each_refused<T>(
    least: usize,
    record: impl Fn() -> Result<T, Errno>,
) -> Result<T, &'static str> {
    for granted in 0..1000 {
        scarce::after(granted);
        let result = record();
        scarce::after(usize::MAX);
        match result {
            Err(Errno::ENOMEM) => {}
            Err(_) => return Err("another error than ENOMEM"),
            Ok(record) => {
                check(granted >= least, "memory was asked for too rarely")?;
                return Ok(record);
            }
        }
    }
    Err("it never has enough memory")
}

const MAC: Mac = Mac([0x02, 0, 0, 0, 0, 0x31]);
const OTHER_MAC: Mac = Mac([0x02, 0, 0, 0, 0, 0x32]);

/// A card at no place, which has no address of its own.
struct Nowhere;

/// Another one, which has.
struct At;

impl Device for Nowhere {
    fn transmit(&self, _frame: Frame) {}

    fn offloads(&self) -> Offloads {
        Offloads::default()
    }

    fn set_mac(&self, _mac: Mac) -> Result<(), Errno> {
        Ok(())
    }

    fn set_receive_mode(&self, _promiscuous: bool, _all_multicast: bool) {}
}

impl Device for At {
    fn transmit(&self, _frame: Frame) {}

    fn offloads(&self) -> Offloads {
        Offloads::default()
    }

    fn permanent_mac(&self) -> Option<Mac> {
        Some(MAC)
    }

    fn set_receive_mode(&self, _promiscuous: bool, _all_multicast: bool) {}
}

/// The place of a card or a disk is the same whatever was found before it.
pub fn a_place_has_no_number_of_its_turn() -> TestResult {
    let places = [
        (
            "devices/pci0000:00/0000:00:03.0/virtio4",
            "devices/pci0000:00/0000:00:03.0/virtio",
        ),
        (
            "devices/pci0000:00/0000:00:14.0/usb2/2-1/2-1.4/2-1.4:1.0",
            "devices/pci0000:00/0000:00:14.0/usb/-1/-1.4/-1.4:1.0",
        ),
        (
            "devices/pci0000:00/0000:01:00.1",
            "devices/pci0000:00/0000:01:00.1",
        ),
        (
            "devices/pci0000:00/0000:00:14.0/usb1/1-2/1-2:1.0/host7/target7:0:0/7:0:0:1",
            "devices/pci0000:00/0000:00:14.0/usb/-2/-2:1.0/host/target:0:0/:0:0:1",
        ),
        (
            "devices/pci0000:00/0000:00:1f.2/ata2/host12/target12:0:0/12:0:0:0",
            "devices/pci0000:00/0000:00:1f.2/ata2/host/target:0:0/:0:0:0",
        ),
        (
            "devices/pci0000:00/0000:02:00.0/nvme/nvme10",
            "devices/pci0000:00/0000:02:00.0/nvme/nvme",
        ),
        ("", ""),
    ];
    let is_so = |&(path, place): &(&str, &str)| {
        lasting_place(path).is_ok_and(|found| found == place.as_bytes())
    };
    check(places.iter().all(is_so), "a place with another path")
}

fn check_lines(what: &'static str, lines: &Vec<String>, wanted: &[&str]) -> TestResult {
    if lines != wanted {
        crate::log!(Error, "ktest: {what}: {lines:?}");
    }
    check(lines == wanted, what)
}

/// All that a connection consists of gets to its place in a record and back.
/// Each has a value of its own, as far as there are enough.
pub fn connections_are_the_same_again() -> TestResult {
    let marks = [
        TcpMarks::IS_LEFT,
        TcpMarks::SENDS_FIN,
        TcpMarks::HAS_FIN,
        TcpMarks::IS_HELD,
        TcpMarks::IS_URGENT_READ,
        TcpMarks::HAS_DROPPED,
        TcpMarks::IS_SEEN,
        TcpMarks::IS_TIMED_OUT,
        TcpMarks::REPEATS_NOW,
        TcpMarks::PROBES_THEN,
        TcpMarks::ANSWERS_NOW,
        TcpMarks::OWES_ANSWER,
        TcpMarks::TAKES_TURNS,
    ];
    let choices = [
        TcpChoices::NO_DELAY,
        TcpChoices::CORK,
        TcpChoices::KEEP_ALIVE,
        TcpChoices::QUICK_ACK,
        TcpChoices::OFFLOAD,
    ];
    let first = connection_of(marks[0], choices[0]);
    let others = marks.iter().map(|mark| connection_of(*mark, choices[0]));
    let more = choices
        .iter()
        .map(|choice| connection_of(marks[0], *choice));
    let mut bare = first.clone();
    bare.error = None;
    bare.settings.max_segment = None;
    bare.pace.threshold = None;
    bare.receiving.ahead.clear();
    bare.flight.newest = None;
    for left in others.chain(more).chain([bare, first]) {
        let pieces = |lens: &[u32]| -> Vec<net::Bytes> {
            let zeros = |len: &u32| net::Bytes::from_vec(vec![0; *len as usize]);
            lens.iter().map(zeros).collect()
        };
        let ahead = left.receiving.ahead.iter().map(|piece| piece.len);
        let queues = Queues {
            to_send: pieces(&[left.sending.queued - 1, 1]),
            to_read: pieces(&[left.receiving.ready]),
            ahead: pieces(&ahead.collect::<Vec<_>>()),
        };
        let parts = parts_again(&left, queues).map_err(|_| "no memory for a connection")?;
        let around = Around {
            socket: left.socket,
            stage: left.stage.clone(),
            marks: TcpMarks::default(),
            found_at: left.found_at.clone(),
        };
        let mut again = Vec::new();
        recorded(&mut vec![parts], around, &mut again).map_err(|_| "no memory for a record")?;
        if again[..] != [left.clone()] {
            log!(Error, "ktest: {again:?} and not {left:?}");
            return Err("another connection");
        }
    }
    Ok(())
}

/// Closed connections go on by whatever interface they are.
pub fn closed_ones_go_on() -> TestResult {
    const CARD: u32 = LOOPBACK + 1;
    let all = [
        closed_one(1, 0, 0),
        closed_one(2, LOOPBACK, LOOPBACK),
        closed_one(3, CARD, 0),
        closed_one(4, 0, CARD),
    ];
    let connections = Connections::default();
    for closed in &all {
        let put = connections.close_again(&Net::INITIAL, closed);
        put.map_err(|_| "a closed connection does not come back")?;
    }
    let left = connections.recorded_closed(INITIAL);
    let left = left.map_err(|_| "cannot record the closed connections")?;
    let mut ports: Vec<u16> = left.iter().map(|it| it.found_at.local.port).collect();
    ports.sort_unstable();
    check(ports == [1, 2, 3, 4], "not all closed connections go on")
}

/// A closed connection that the next kernel could not make keeps it from
/// starting.
pub fn a_wrong_closed_one_is_found() -> TestResult {
    let mut record = super::machine();
    record.tcp_closed = vec![closed_one(1, 0, 0)];
    let checked = tcp::record::check(&record);
    checked.map_err(|_| "a closed connection is refused")?;
    // No shift of a window goes that far.
    record.tcp_closed[0].window_scale = 15;
    let checked = tcp::record::check(&record);
    check(checked.is_err(), "a wrong one is not found")
}

/// A connection at the port `port` that both ends closed. Its socket was bound
/// to the interface `device`, and its peer is on the interface `scope`.
fn closed_one(port: u16, device: u32, scope: u32) -> TcpClosed {
    let end = |port, scope| Place {
        host: Host::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1).octets()),
        port,
        flow: 0,
        scope,
    };
    let at = now().nanos();
    TcpClosed {
        net: INITIAL,
        found_at: TcpEnds {
            local: end(port, 0),
            remote: end(5, scope),
        },
        is_v6: true,
        at,
        port: None,
        device,
        mark: 0,
        priority: 0,
        hops: 64,
        type_of_service: 0,
        is_transparent: false,
        next: 1,
        next_of_peer: 2,
        window: 3,
        window_scale: 4,
        is_half_open: false,
        has_timestamps: false,
        timestamp_offset: 0,
        peer_clock: TcpClock {
            recent: 0,
            taken_at: 0,
        },
        since: at,
        until: at + 60_000_000_000,
        objected_at: None,
    }
}

fn connection_of(marks: TcpMarks, choices: TcpChoices) -> TcpConnection {
    let next = Cell::new(0);
    let small = || {
        next.set(next.get() + 1);
        next.get() as u8
    };
    let word = || 1000 + u32::from(small());
    let short = || word() as u16;
    let long = || u64::from(word()) << 33;
    let address = || Place {
        host: Host::V4([198, 51, 100, small()]),
        port: short(),
        flow: 0,
        scope: 0,
    };
    let ends = || TcpEnds {
        local: address(),
        remote: address(),
    };
    let stretch = || TcpStretch {
        start: word(),
        end: word(),
    };
    TcpConnection {
        socket: word(),
        stage: TcpStage::Orphan,
        marks,
        found_at: Some(ends()),
        ends: ends(),
        at: long(),
        state: TcpState::LastAck,
        ended: TcpState::FinWait2,
        error: Some(TcpError::NoHost),
        settings: TcpSettings {
            mtu: word(),
            offered_size: word(),
            max_segment: Some(word()),
            buffers: [word(), word()],
            marks: choices,
            keep_times: [long(), long()],
            keep_count: word(),
            syn_retries: word(),
            orphan_retries: word(),
            user_timeout: long(),
            linger2: Some(long()),
            low_water: word(),
            hops: small(),
            type_of_service: small(),
            most_in_packet: word(),
        },
        sending: TcpSending {
            first: word(),
            acknowledged: word(),
            next: word(),
            sent: word(),
            end: word(),
            queued: word(),
            urgent: Some(word()),
            window: word(),
            widest_window: word(),
            window_from: word(),
            window_scale: small(),
            short_end: word(),
        },
        receiving: TcpReceiving {
            first: word(),
            next: word(),
            acknowledged: word(),
            window_end: word(),
            window_scale: small(),
            urgent: Some(word()),
            fin_ahead: Some(word()),
            ready: word(),
            ahead: [(); 2]
                .map(|()| TcpPiece {
                    start: word(),
                    len: word(),
                })
                .into(),
            latest: Some(word()),
            came_again: Some(stretch()),
        },
        agreed: TcpAgreed {
            segment_size: word(),
            offered_size: word(),
            largest_size: word(),
            has_selective: true,
            has_timestamps: false,
            timestamp_offset: word(),
            peer_clock: TcpClock {
                recent: word(),
                taken_at: long(),
            },
        },
        flight: TcpFlight {
            first: word(),
            end: word(),
            sent: [(true, false), (false, true)]
                .map(|(is_repeat, is_shared)| TcpSent {
                    end: word(),
                    at: long(),
                    is_repeat,
                    is_shared,
                })
                .into(),
            last_begins: word(),
            arrived: [stretch(), stretch()].into(),
            lost: [stretch()].into(),
            repeats: [TcpRepeat {
                start: word(),
                end: word(),
                at: long(),
            }]
            .into(),
            judged: word(),
            newest: Some(TcpNewest {
                end: word(),
                at: long(),
                acknowledged_at: long(),
                is_repeat: true,
            }),
            least_round_trip: Some([long(), long()]),
            look_at: Some(long()),
            is_reordered: true,
            lateness: small(),
            lateness_until: word(),
            careful: small(),
            repeated: long(),
        },
        pace: TcpPace {
            window: long(),
            threshold: Some(long()),
            recovery: Some(word()),
            undo: TcpUndo {
                window: word(),
                threshold: word(),
                first: word(),
                repeated: word(),
            },
            duplicates: word(),
            round_trip: Some(long()),
            spread: word(),
            sample: Some(TcpSample {
                end: word(),
                at: long(),
            }),
        },
        timers: TcpTimers {
            repeat_at: Some(long()),
            backoff: small(),
            retries: small(),
            retries_since: long(),
            probe: TcpProbe::Repeat,
            probe_end: word(),
            waits_since: Some(long()),
            answer_at: Some(long()),
            window_probe_at: Some(long()),
            window_probes: small(),
            unanswered_probes: small(),
            keep_alive_at: Some(long()),
            keep_alive_probes: small(),
            close_at: Some(long()),
            uncork_at: Some(long()),
            objected_at: Some(long()),
            heard_at: long(),
        },
        answers: TcpAnswers {
            patience: word(),
            came_at: long(),
            quick: small(),
            ends: small(),
            gap: word(),
            times_at_gap: small(),
            held_back: small(),
            held_until: long(),
        },
        counts: TcpCounts {
            segments: [word(), word()],
            data_segments: [word(), word()],
            bytes: [long(), long()],
            acknowledged_bytes: long(),
            repeated: [word(), word()],
            repeated_bytes: long(),
            last: [long(), long(), long()],
        },
    }
}
