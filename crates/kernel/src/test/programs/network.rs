//! What somebody set up in the network stands in the way of the next kernel,
//! and what this one started with does not.

use alloc::{string::String, vec, vec::Vec};
use core::{
    cell::Cell,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use handover::parts::{
    Address as Place, Host, TcpAgreed, TcpAnswers, TcpChoices, TcpClock, TcpClosed, TcpConnection,
    TcpCounts, TcpEnds, TcpError, TcpFlight, TcpMarks, TcpNewest, TcpPace, TcpPiece, TcpProbe,
    TcpReceiving, TcpRepeat, TcpSample, TcpSending, TcpSent, TcpSettings, TcpStage, TcpState,
    TcpStretch, TcpTimers, TcpUndo,
};
use net::{
    conf::V6,
    nexthop::{Nexthop, Way},
    route::{table, Action, Insert, Kind, Prefix, Route, Rule},
};

use crate::{
    inet::{
        now,
        tcp::{
            record::connection::{parts_again, recorded, Around, Queues},
            Connections,
        },
    },
    log,
    namespace::Net,
    netdev::{config::start, Address, Config, LOOPBACK},
    test::{check, TestResult},
};

const FAR: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));

type Change = fn(&mut Config);

/// Each changes one thing, and gets one line.
const CHANGES: &[(&str, Change)] = &[
    (
        "the network interface lo has the address 198.51.100.7/24",
        |config| {
            let name = config.links[0].interface.name;
            let address = Address::permanent(LOOPBACK, name, FAR, 24);
            config.addresses.push(address);
        },
    ),
    (
        "the network interface lo lacks the address 127.0.0.1/8",
        |config| {
            config.addresses.retain(|it| !it.addr.is_ipv4());
        },
    ),
    (
        "somebody set up the network interface lo: flags",
        |config| {
            config.links[0].flags = 0;
        },
    ),
    (
        "somebody set up the network interface lo: MTU, group",
        |config| {
            config.links[0].mtu -= 1;
            config.links[0].group = 1;
        },
    ),
    (
        "somebody set up the network interface lo: alias",
        |config| {
            config.links[0].alias = (*b"home").into();
        },
    ),
    (
        "somebody set up the network interface lo: queue length",
        |config| {
            config.links[0].queue_len += 1;
        },
    ),
    (
        "somebody set up the network interface lo: settings",
        |config| {
            config.links[0].conf6.set(V6::HopLimit, 7);
        },
    ),
    ("somebody changed the routes of the network", |config| {
        let _ = config.routes.insert(to_far(), Insert::ADD);
    }),
    ("somebody changed the rules for routes", |config| {
        let rule = Rule::new(100, Action::Lookup(table::MAIN));
        config.routes.rules_mut(true).add(rule);
    }),
    ("somebody changed the rules for routes", |config| {
        let _ = config.routes.rules_mut(false).remove(|_| true);
    }),
    ("there are nexthop objects", |config| {
        let nexthop = Nexthop {
            id: 1,
            v6: false,
            protocol: 0,
            way: Way::Blackhole,
        };
        let _ = config.nexthops.insert(nexthop, true, false);
    }),
    ("the machine answers for neighbors", |config| {
        config.proxies.push((LOOPBACK, FAR));
    }),
    (
        "somebody changed the settings of all network interfaces",
        |config| {
            config.conf6.default.set(V6::HopLimit, 7);
        },
    ),
];

fn to_far() -> Route {
    let to = Prefix::masked(FAR, 24).expect("a prefix");
    Route {
        oif: LOOPBACK,
        ..Route::new(table::MAIN, to, Kind::Unicast)
    }
}

pub fn what_somebody_set_up_is_named() -> TestResult {
    check_lines("nobody set up", &start::changes(), &[])?;
    for &(line, change) in CHANGES {
        let mut config = (*Net::INITIAL.config()).clone();
        change(&mut config);
        check_lines(line, &config.changes(), &[line])?;
    }

    let lo = Net::INITIAL.config();
    let lo = &lo.links[0].interface;
    let set_handle = |handle| lo.discipline(0, |it| it.queue.handle = handle);
    set_handle(1 << 16);
    let lines = start::changes();
    set_handle(0);
    let queue = "the network interface lo has a queue of tc";
    check_lines("tc", &lines, &[queue])?;
    check_lines("nobody set up any more", &start::changes(), &[])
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
        recorded(&mut vec![(parts, around)], &mut again).map_err(|_| "no memory for a record")?;
        if again[..] != [left.clone()] {
            log!(Error, "ktest: {again:?} and not {left:?}");
            return Err("another connection");
        }
    }
    Ok(())
}

/// The next kernel may give a card another number, and the answers of a closed
/// connection would leave by the wrong one.
pub fn closed_ones_of_a_card_do_not_go_on() -> TestResult {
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
    let left = connections.recorded_closed();
    let left = left.map_err(|_| "cannot record the closed connections")?;
    let mut ports: Vec<u16> = left.iter().map(|it| it.found_at.local.port).collect();
    ports.sort_unstable();
    check(
        ports == [1, 2],
        "other closed connections go on than those by no card",
    )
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
