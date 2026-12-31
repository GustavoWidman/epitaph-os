//! What a second network namespace has in the samples, and what the checks say
//! of others.

use alloc::{
    string::{String, ToString},
    vec,
};

use super::sample;
use crate::{parts::*, wire::Bytes, Record};

/// The number of the second one.
pub const OTHER: u32 = 7;

/// What is wrong with it.
type Damage = fn(&mut Record);

/// Gives the second network namespace of `record` `lo` with an address, a
/// route, a rule and a nexthop, which have the numbers of others in the first
/// one.
pub fn add(record: &mut Record) {
    let known = |number, net| KnownNet { number, net };
    let setting = |path: &[u8], value: &[u8]| Setting {
        path: Bytes(path.into()),
        value: Bytes(value.into()),
    };
    record.net_namespaces = vec![
        NetNamespace {
            net: INITIAL,
            others: vec![known(3, OTHER)],
            settings: vec![],
        },
        NetNamespace {
            net: OTHER,
            others: vec![known(0, INITIAL), known(1, OTHER)],
            settings: vec![
                setting(b"net/core/somaxconn", b"128\n"),
                setting(b"net/ipv4/ip_default_ttl", b"40\n"),
            ],
        },
    ];
    record.all_interfaces.push(Interfaces {
        net: OTHER,
        last_number: 1,
        ..record.all_interfaces[0].clone()
    });
    record.interfaces.push(Interface {
        net: OTHER,
        ..record.interfaces[0].clone()
    });
    let of_lo = |address: &&InterfaceAddress| address.interface == 1;
    let address = record.addresses.iter().find(of_lo).unwrap().clone();
    record.addresses.push(InterfaceAddress {
        net: OTHER,
        ..address
    });
    record.routing.push(Routing {
        net: OTHER,
        last_nexthop: 0,
    });
    record.nexthops.push(Nexthop {
        net: OTHER,
        number: 10,
        is_v6: false,
        protocol: 4,
        way: NexthopWay::Nowhere,
    });
    record.routes.push(Route {
        net: OTHER,
        way: RouteWay::Nexthop(10),
        ..record.routes[0].clone()
    });
    record.rules.push(RouteRule {
        net: OTHER,
        ..record.rules[0].clone()
    });
    super::made::add_elsewhere(record);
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

fn file(record: &mut Record, to: To) {
    record.files.push(File {
        number: record.files.len() as u32 + 1,
        flags: 0o2,
        notice: None,
        to,
    });
}

/// Adds to the namespace `net` what has the same address, port, place or number
/// as something in the first one.
fn add_twins(record: &mut Record, net: u32) {
    super::nfsd::take_away(record);
    let device = record.tun_devices[1].clone();
    let is_it = |at: &&Interface| (at.net, at.number) == (INITIAL, device.interface);
    let interface = record.interfaces.iter().find(is_it).unwrap().clone();
    record.interfaces.push(Interface { net, ..interface });
    record.tun_devices.push(TunDevice { net, ..device });

    let number = record.tcp_sockets.len() as u32 + 1;
    let listener = TcpSocket {
        number,
        net,
        life: TcpLife::Listens(TcpListener {
            backlog: 1,
            queue: vec![number + 1],
        }),
        ..record.tcp_sockets[0].clone()
    };
    let waiting = TcpSocket {
        number: number + 1,
        net,
        ..record.tcp_sockets[3].clone()
    };
    record.tcp_sockets.extend([listener, waiting]);
    record.tcp_connections.push(TcpConnection {
        socket: number + 1,
        ..record.tcp_connections[1].clone()
    });
    file(record, To::TcpSocket(number));
    record.tcp_closed.push(TcpClosed {
        net,
        ..record.tcp_closed[0].clone()
    });

    let number = record.udp_sockets.len() as u32 + 1;
    record.udp_sockets.push(UdpSocket {
        number,
        net,
        joined: vec![],
        waiting: 0,
        ..record.udp_sockets[0].clone()
    });
    file(record, To::UdpSocket(number));

    let number = record.raw_sockets.len() as u32 + 1;
    record.raw_sockets.push(RawSocket {
        number,
        net,
        waiting: 0,
        ..record.raw_sockets[0].clone()
    });
    file(record, To::RawSocket(number));

    let number = record.netlink_sockets.len() as u32 + 1;
    let owner = record.netlink_sockets.last().unwrap().clone();
    record.netlink_sockets.push(NetlinkSocket {
        number,
        net,
        ..owner
    });
    file(record, To::NetlinkSocket(number));
    let filter = record.packet_filter[0].clone();
    record.packet_filter.push(PacketFilter { net, ..filter });
    let tables = record.legacy_tables[0].clone();
    record.legacy_tables.push(LegacyTables { net, ..tables });
    let connections = record.tracked_connections[0].clone();
    let twin = TrackedConnections { net, ..connections };
    record.tracked_connections.push(twin);
}

#[test]
fn a_namespace_knows_others_and_has_its_own_settings() {
    look(&[
        ("network namespace: no such network namespace", |record| {
            record.net_namespaces[0].others[0].net = OTHER + 1
        }),
        ("network namespace: numbers out of order", |record| {
            record.net_namespaces[1].others[1].number = 0
        }),
        (
            "network namespace: a namespace with two numbers",
            |record| record.net_namespaces[1].others[1].net = INITIAL,
        ),
        ("network namespace: a namespace with nothing", |record| {
            record.net_namespaces[0].others.clear()
        }),
        ("network namespace: paths out of order", |record| {
            record.net_namespaces[1].settings.reverse()
        }),
        ("network namespace: a setting of no namespace", |record| {
            let settings = record.net_namespaces[1].settings.clone();
            record.net_namespaces[0].settings = settings
        }),
        ("network namespace: a setting of no namespace", |record| {
            record.net_namespaces[1].settings[1].path = Bytes(b"vm/swappiness".into())
        }),
        ("network namespace: two of one namespace", |record| {
            record.net_namespaces[0].net = OTHER
        }),
        ("network namespace: namespaces out of order", |record| {
            record.net_namespaces.reverse()
        }),
        (
            "namespace: a network namespace without interfaces",
            |record| {
                let is_other = |own: &&Namespace| own.number == OTHER;
                let other = record.namespaces.iter().find(is_other).unwrap().clone();
                let last = record.namespaces.last().unwrap().number;
                record.namespaces.push(Namespace {
                    number: last + 1,
                    inode: other.inode - 100,
                    ..other
                });
            },
        ),
    ]);
}

#[test]
fn each_namespace_has_its_own_ports_and_numbers() {
    assert_eq!(after(|record| add_twins(record, OTHER)), "fits");
    let twins = |change: Damage| {
        after(|record| {
            add_twins(record, OTHER);
            change(record)
        })
    };
    let cases: [(&str, Damage); 12] = [
        ("tun device: numbers out of order", |record| {
            let last = record.tun_devices.last().unwrap().clone();
            record.tun_devices.push(last)
        }),
        ("tcp socket: two at one place of a port", |record| {
            record.tcp_sockets[4].net = INITIAL
        }),
        // Its listener is in the other one.
        (
            "tcp socket: a queue of others than those that wait",
            |record| {
                let last = record.tcp_sockets.last_mut().unwrap();
                last.net = INITIAL;
            },
        ),
        ("tcp connection: two with the same addresses", |record| {
            record.tcp_closed[1].net = INITIAL
        }),
        ("udp socket: two at one place of a port", |record| {
            record.udp_sockets.last_mut().unwrap().net = INITIAL
        }),
        ("raw socket: two at one place", |record| {
            record.raw_sockets.last_mut().unwrap().net = INITIAL
        }),
        ("netlink socket: two at one port", |record| {
            record.netlink_sockets.last_mut().unwrap().net = INITIAL
        }),
        // A table of it belongs to that socket.
        (
            "packet filter: a table of a socket that is not there",
            |record| {
                let last = record.netlink_sockets.last_mut().unwrap();
                last.port += 1;
            },
        ),
        (
            "packet filter: owners that are not in the first",
            |record| {
                let last = record.packet_filter.last_mut().unwrap();
                last.net = INITIAL
            },
        ),
        ("udp socket: a group on no interface", |record| {
            let joined = record.udp_sockets[0].joined.clone();
            record.udp_sockets.last_mut().unwrap().joined = joined
        }),
        ("packet socket: up on no interface", |record| {
            record.packet_sockets[0].net = OTHER
        }),
        ("tun queue: no such device", |record| {
            let device = record.tun_queues[0].device.as_mut();
            device.unwrap().net = OTHER
        }),
    ];
    for (at, (wanted, change)) in cases.into_iter().enumerate() {
        assert_eq!(twins(change), wanted, "case {at}");
    }
}

#[test]
fn a_handshake_is_in_the_namespace_of_its_listener() {
    let with = |listener| {
        after(|record| {
            add_twins(record, OTHER);
            let TcpLife::Listens(own) = &mut record.tcp_sockets[4].life else {
                unreachable!()
            };
            own.queue.clear();
            let last = record.tcp_connections.last_mut().unwrap();
            last.stage = TcpStage::Begins(TcpHandshake {
                listener,
                deferred_until: None,
                deferrals: 0,
            })
        })
    };
    assert_eq!(with(5), "fits");
    assert_eq!(with(1), "tcp connection: one that nobody listens for");
}

#[test]
fn interfaces_and_paths_are_of_a_namespace() {
    look(&[
        ("interface: no such network namespace", |record| {
            let own = record.interfaces.iter_mut().filter(|at| at.net == OTHER);
            own.for_each(|at| at.net = 6);
            record.all_interfaces[1].net = 6
        }),
        ("interface: namespaces out of order", |record| {
            record.interfaces.rotate_right(1)
        }),
        ("interfaces: no lo", |record| {
            record
                .interfaces
                .retain(|at| (at.net, at.number) != (OTHER, 1))
        }),
        ("route: no such nexthop", |record| {
            record.routes.last_mut().unwrap().way = RouteWay::Nexthop(11)
        }),
        ("route: no such interface", |record| {
            let way = record.routes[0].way.clone();
            record.routes.last_mut().unwrap().way = way
        }),
        ("interface address: no such interface", |record| {
            record.addresses.last_mut().unwrap().interface = 3
        }),
        ("rule for routes: namespaces out of order", |record| {
            record.rules.swap(1, 2)
        }),
        ("neighbor: no such network namespace", |record| {
            record.neighbors.last_mut().unwrap().net = 8
        }),
        ("udp socket: no such network namespace", |record| {
            record.udp_sockets[1].net = 8
        }),
        ("interface: two at one place", |record| {
            let card = record.interfaces[1].card.clone();
            let other = Interface {
                number: 3,
                name: Bytes(b"lan0".as_slice().into()),
                card,
                ..record.interfaces.last().unwrap().clone()
            };
            record.interfaces.push(other)
        }),
    ]);
}

#[test]
fn what_is_of_a_namespace_is_found() {
    let record = sample::x86();
    let numbers = |net| {
        let own = of_net(&record.interfaces, net).iter();
        own.map(|at| at.number).collect::<vec::Vec<_>>()
    };
    assert_eq!(numbers(INITIAL), [1, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    assert_eq!(numbers(OTHER), [1, 2]);
    assert_eq!(numbers(6), []);
    assert_eq!(numbers(8), []);
}
