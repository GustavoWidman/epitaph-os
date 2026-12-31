//! Connections of TCP for the samples, and what the checks say of others.

use alloc::{string::ToString, vec, vec::Vec};

use super::sample;
use crate::{parts::*, waiting::Writer, Costs, Record};

fn address(last: u8, port: u16) -> Address {
    Address {
        host: Host::V4([127, 0, 0, last]),
        port,
        flow: 0,
        scope: 0,
    }
}

fn ends(port: u16) -> TcpEnds {
    TcpEnds {
        local: address(1, port),
        remote: address(2, 443),
    }
}

/// A connection with a gap in what came, and more on its way than the peer
/// acknowledged.
pub fn connection(socket: u32) -> TcpConnection {
    let stretch = |start, end| TcpStretch { start, end };
    let sent = |end, at, is_repeat| TcpSent {
        end,
        at,
        is_repeat,
        is_shared: !is_repeat,
    };
    TcpConnection {
        socket,
        stage: TcpStage::Open,
        marks: TcpMarks::IS_LOCAL.with(TcpMarks::IS_SEEN),
        found_at: Some(ends(1000 + socket as u16)),
        ends: ends(1000 + socket as u16),
        at: 6_896_000_000,
        state: TcpState::Established,
        ended: TcpState::Closed,
        error: Some(TcpError::NoHost),
        settings: TcpSettings {
            mtu: 1500,
            offered_size: 1400,
            max_segment: Some(1300),
            buffers: [87_380, 131_072],
            marks: TcpChoices::NO_DELAY.with(TcpChoices::OFFLOAD),
            keep_times: [7_200_000_000_000, 75_000_000_000],
            keep_count: 9,
            syn_retries: 6,
            orphan_retries: 8,
            user_timeout: 5_000_000_000,
            linger2: Some(60_000_000_000),
            low_water: 1,
            hops: 64,
            type_of_service: 0x10,
            most_in_packet: 0xffff,
        },
        sending: TcpSending {
            first: 100,
            acknowledged: 101,
            next: 104,
            sent: 104,
            end: 105,
            queued: 4,
            urgent: Some(103),
            window: 5000,
            widest_window: 6000,
            window_from: 200,
            window_scale: 7,
            short_end: 102,
        },
        receiving: TcpReceiving {
            first: 200,
            next: 204,
            acknowledged: 203,
            window_end: 9000,
            window_scale: 8,
            urgent: Some(202),
            fin_ahead: Some(212),
            ready: 3,
            ahead: vec![
                TcpPiece { start: 206, len: 2 },
                TcpPiece { start: 209, len: 3 },
            ],
            latest: Some(209),
            came_again: Some(stretch(201, 202)),
        },
        agreed: TcpAgreed {
            segment_size: 1288,
            offered_size: 1300,
            largest_size: 1200,
            has_selective: true,
            has_timestamps: true,
            timestamp_offset: 77,
            peer_clock: TcpClock {
                recent: 88,
                taken_at: 6_895_000_000,
            },
        },
        flight: TcpFlight {
            first: 101,
            end: 104,
            sent: vec![
                sent(102, 6_894_000_000, false),
                sent(104, 6_894_100_000, true),
            ],
            last_begins: 102,
            arrived: vec![stretch(103, 104)],
            lost: vec![stretch(101, 102)],
            repeats: vec![TcpRepeat {
                start: 102,
                end: 103,
                at: 6_894_100_000,
            }],
            judged: 102,
            newest: Some(TcpNewest {
                end: 104,
                at: 6_894_100_000,
                acknowledged_at: 6_894_200_000,
                is_repeat: true,
            }),
            least_round_trip: Some([100_000, 6_894_200_000]),
            look_at: Some(6_897_000_000),
            is_reordered: true,
            lateness: 2,
            lateness_until: 103,
            careful: 3,
            repeated: 2,
        },
        pace: TcpPace {
            window: 12_880,
            threshold: Some(6440),
            recovery: Some(104),
            undo: TcpUndo {
                window: 25_760,
                threshold: 12_880,
                first: 101,
                repeated: 2,
            },
            duplicates: 1,
            round_trip: Some(120_000),
            spread: 15,
            sample: Some(TcpSample {
                end: 104,
                at: 6_894_000_000,
            }),
        },
        timers: TcpTimers {
            repeat_at: Some(6_900_000_000),
            backoff: 1,
            retries: 2,
            retries_since: 6_894_300_000,
            probe: TcpProbe::Repeat,
            probe_end: 104,
            waits_since: Some(6_894_000_000),
            answer_at: Some(6_896_500_000),
            window_probe_at: Some(6_896_600_000),
            window_probes: 3,
            unanswered_probes: 4,
            keep_alive_at: Some(6_896_700_000),
            keep_alive_probes: 5,
            close_at: None,
            uncork_at: Some(6_896_800_000),
            objected_at: Some(6_895_100_000),
            heard_at: 6_895_200_000,
        },
        answers: TcpAnswers {
            patience: 40_000,
            came_at: 6_895_200_000,
            quick: 6,
            ends: 1,
            gap: 204,
            times_at_gap: 2,
            held_back: 1,
            held_until: 6_896_100_000,
        },
        counts: TcpCounts {
            segments: [10, 11],
            data_segments: [12, 13],
            bytes: [14, 15],
            acknowledged_bytes: 16,
            repeated: [17, 18],
            repeated_bytes: 19,
            last: [6_894_100_000, 6_895_200_000, 6_895_300_000],
        },
    }
}

/// Has `connection` say that there are no bytes in its queues.
pub fn empty(connection: &mut TcpConnection) {
    connection.sending.queued = 0;
    connection.receiving.ready = 0;
    connection.receiving.ahead.clear();
}

fn waiting(socket: u32) -> TcpConnection {
    let mut connection = connection(socket);
    connection.stage = TcpStage::Waits;
    empty(&mut connection);
    connection
}

fn closed() -> TcpClosed {
    TcpClosed {
        net: INITIAL,
        found_at: ends(999),
        is_v6: true,
        at: 6_896_000_000,
        port: Some(rights()),
        device: 1,
        mark: 2,
        priority: 3,
        hops: 64,
        type_of_service: 4,
        is_transparent: true,
        next: 5,
        next_of_peer: 6,
        window: 7,
        window_scale: 8,
        is_half_open: false,
        has_timestamps: true,
        timestamp_offset: 9,
        peer_clock: TcpClock {
            recent: 10,
            taken_at: 6_895_000_000,
        },
        since: 6_895_000_000,
        until: 66_895_000_000,
        objected_at: Some(6_895_500_000),
    }
}

pub fn rights() -> PortRights {
    PortRights {
        user: 4,
        device: 1,
        marks: HoldMarks::V6_ONLY.with(HoldMarks::REUSE_PORT),
    }
}

/// Gives `record` an open connection with bytes in all its queues, one that
/// waits for `accept` at its first socket, and one that is closed.
pub fn add(record: &mut Record) {
    let [listener, new] = &mut record.tcp_sockets[..] else {
        panic!("sockets that are not known here");
    };
    let connected = |number: u32| TcpSocket {
        number,
        local: Some(address(1, 1000 + number as u16)),
        hold: Some(PortShare::Counted(rights())),
        life: TcpLife::Connected,
        ..new.clone()
    };
    let more = [connected(3), connected(4)];
    listener.life = TcpLife::Listens(TcpListener {
        backlog: 128,
        queue: vec![4],
    });
    record.tcp_sockets.extend(more);
    record.tcp_connections = vec![connection(3), waiting(4)];
    record.tcp_closed = vec![closed()];
    record.files.push(File {
        number: record.files.len() as u32 + 1,
        flags: 0o2,
        notice: None,
        to: To::TcpSocket(3),
    });
    let mut writer = Writer::new(&mut record.waiting, Holder::connection(3));
    writer.add(b"sentreadpast").unwrap();
    record.sort_waiting();
}

/// What the checks say of a record after `change`.
fn after(change: impl FnOnce(&mut Record)) -> alloc::string::String {
    let mut record = sample::x86();
    change(&mut record);
    match sample::check(&record) {
        Ok(()) => "fits".to_string(),
        Err(error) => error.to_string(),
    }
}

#[test]
fn a_connection_is_that_of_a_socket() {
    let wanted = "tcp connection: not one for each socket that has one";
    let gone = after(|record| drop(record.tcp_connections.pop()));
    assert_eq!(gone, wanted);
    let of_other = after(|record| record.tcp_connections.last_mut().unwrap().socket = 9);
    assert_eq!(of_other, wanted);
    let unsaid = after(|record| {
        let socket = &mut record.tcp_sockets[3];
        (socket.life, socket.hold, socket.local) = (TcpLife::New, None, None);
    });
    assert_eq!(unsaid, wanted);
}

#[test]
fn whoever_waits_is_in_one_queue() {
    let wanted = "tcp socket: a queue of others than those that wait";
    let queue = |numbers: &'static [u32]| {
        after(move |record| {
            record.tcp_sockets[0].life = TcpLife::Listens(TcpListener {
                backlog: 1,
                queue: numbers.to_vec(),
            });
        })
    };
    assert_eq!(queue(&[4]), "fits");
    for numbers in [&[][..], &[3], &[4, 4], &[3, 4], &[1], &[9]] {
        assert_eq!(queue(numbers), wanted, "{numbers:?}");
    }
}

/// One that no program has needs no file, and may have none.
#[test]
fn only_an_open_connection_has_a_file() {
    let wanted = "file: not one file for each socket";
    let orphan = after(|record| record.tcp_connections[0].stage = TcpStage::Orphan);
    assert_eq!(orphan, wanted);
    let orphan = after(|record| {
        record.tcp_connections[0].stage = TcpStage::Orphan;
        record.files.retain(|file| file.to != To::TcpSocket(3));
        record.handles.clear();
        record.queue_events.clear();
    });
    assert_eq!(orphan, "fits");
}

#[test]
fn a_handshake_has_somebody_who_listens() {
    let begins = |listener| {
        after(move |record| {
            record.tcp_connections[1].stage = TcpStage::Begins(TcpHandshake {
                listener,
                deferred_until: None,
                deferrals: 0,
            });
            record.tcp_sockets[0].life = TcpLife::Listens(TcpListener {
                backlog: 1,
                queue: Vec::new(),
            });
        })
    };
    assert_eq!(begins(1), "fits");
    for listener in [2, 9] {
        let wanted = "tcp connection: one that nobody listens for";
        assert_eq!(begins(listener), wanted);
    }
}

#[test]
fn a_segment_finds_one_connection() {
    let wanted = "tcp connection: two with the same addresses";
    let twice = after(|record| {
        record.tcp_connections[0].found_at = record.tcp_connections[1].found_at.clone();
    });
    assert_eq!(twice, wanted);
    let closed = after(|record| {
        record.tcp_closed[0].found_at = record.tcp_connections[0].found_at.clone().unwrap();
    });
    assert_eq!(closed, wanted);
    let over = after(|record| {
        record
            .tcp_connections
            .iter_mut()
            .for_each(|connection| connection.found_at = None);
    });
    assert_eq!(over, "fits");
    // The interface of a link tells two peers apart.
    let scoped = after(|record| {
        let mut other = record.tcp_closed[0].clone();
        other.found_at.remote.scope = 1;
        record.tcp_closed.push(other);
    });
    assert_eq!(scoped, "fits");
}

#[test]
fn a_connection_shares_its_port() {
    let wanted = "tcp socket: a port that it does not have";
    let counted = after(|record| {
        record.tcp_sockets[0].hold = Some(PortShare::Counted(rights()));
    });
    assert_eq!(counted, wanted);
    let nowhere = after(|record| record.tcp_sockets[2].local = None);
    assert_eq!(nowhere, wanted);
    let over = after(|record| record.tcp_sockets[2].hold = None);
    assert_eq!(over, "fits");
}

#[test]
fn a_connection_has_the_bytes_that_it_says() {
    let short = after(|record| record.tcp_connections[0].receiving.ahead[1].len = 4);
    assert_eq!(short, "waiting bytes: a part out of place");
    let nobodys = after(|record| record.tcp_connections[0].receiving.ahead.clear());
    assert_eq!(nobodys, "waiting bytes: a part out of place");
}

#[test]
fn what_connections_need_counts() {
    let mut record = sample::x86();
    super::nfsd::take_away(&mut record);
    // Their names count by themselves.
    record.heard.clear();
    record.tcp_connections[0].sending.queued = (3 << 16) + 5000;
    let count = |change: fn(&mut Costs)| record.bytes_to_go_on(&Costs::of(change));
    assert_eq!(count(|costs| costs.connection = 1), 2);
    assert_eq!(count(|costs| costs.closed_connection = 1), 1);
    // What is sent, arrived, lost and repeated of both.
    assert_eq!(count(|costs| costs.sent = 1), 2 * 5);
    assert_eq!(count(|costs| costs.buffer = 1), 4 + 3);
    // The last buffer of each queue has room for a power of two.
    let bytes = (3 << 16) + 8192 + 4 + 2 + 4;
    assert_eq!(count(|costs| costs.buffer_byte = 1), bytes);
}
