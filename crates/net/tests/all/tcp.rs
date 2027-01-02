//! Two TCP stacks against each other through simulated links.

use crate::sim;

use std::cell::Cell;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::Duration;

use net::tcp::{Config, Error, Events, Seq, State};
use net::Bytes;
use sim::{parts_of, pattern, v4, v6, Faults, Key, Net, Rng};

const SERVER_PORT: u16 = 80;
const CLIENT_PORT: u16 = 40000;

fn config() -> Config {
    Config {
        mtu: 1500,
        send_buffer: 256 << 10,
        receive_buffer: 256 << 10,
        ..Config::default()
    }
}

/// Connects a to b's listener; returns the client's and the server's key.
fn handshake(net: &mut Net) -> (Key, Key) {
    net.b.listen(SERVER_PORT, 16);
    let server = SocketAddr::new(net.b.addr, SERVER_PORT);
    let client = net.act(true, |host, now, out| {
        host.connect(now, CLIENT_PORT, server, out)
    });
    let mut accepted = None;
    let done = net.run(Duration::from_secs(120), |net| {
        if accepted.is_none() {
            accepted = net.b.accept(SERVER_PORT);
        }
        accepted.is_some() && net.a.conn(client).state() == State::Established
    });
    assert!(done, "the handshake did not complete");
    (client, accepted.unwrap())
}

struct Side {
    data: Vec<u8>,
    written: usize,
    received: Vec<u8>,
    shut: bool,
}

/// Moves `to_b` from a to b and `to_a` back at once, each side shutting
/// down writing when it has written all, until both read the other's FIN.
fn exchange(
    net: &mut Net,
    client: Key,
    server: Key,
    to_b: Vec<u8>,
    to_a: Vec<u8>,
    limit: Duration,
) {
    let mut sides = [
        Side {
            data: to_b,
            written: 0,
            received: Vec::new(),
            shut: false,
        },
        Side {
            data: to_a,
            written: 0,
            received: Vec::new(),
            shut: false,
        },
    ];
    let done = net.run(limit, |net| {
        for (index, a) in [true, false].into_iter().enumerate() {
            let key = if a { client } else { server };
            let side = &mut sides[index];
            net.act(a, |host, now, out| {
                host.write(now, key, &side.data, &mut side.written, out);
                if side.written == side.data.len() && !side.shut {
                    side.shut = true;
                    host.conn(key).shutdown();
                    host.conn(key).output(now, out);
                }
                host.read(now, key, &mut side.received, out);
            });
        }
        let finished = |host: &mut net_host::Host, key| {
            host.connections
                .get(&key)
                .is_none_or(|c| c.fin_received() && c.readable() == 0)
        };
        sides[0].shut
            && sides[1].shut
            && finished(&mut net.a, client)
            && finished(&mut net.b, server)
    });
    let [a, b] = sides;
    assert!(
        done,
        "the exchange stalled: a sent {}/{} and got {}/{}, states {:?} {:?}",
        a.written,
        a.data.len(),
        a.received.len(),
        b.data.len(),
        net.a.connections.get(&client).map(|c| c.state()),
        net.b.connections.get(&server).map(|c| c.state()),
    );
    assert!(a.received == b.data, "b's stream reached a damaged");
    assert!(b.received == a.data, "a's stream reached b damaged");
}

mod net_host {
    pub use super::sim::Host;
}

/// Runs until both connections are gone, TIME_WAIT included.
fn settle(net: &mut Net) {
    let done = net.run(Duration::from_secs(300), |net| {
        net.a.reap();
        net.b.reap();
        net.a.connections.is_empty() && net.b.connections.is_empty()
    });
    assert!(
        done,
        "connections were left: {:?} {:?}",
        states(&net.a),
        states(&net.b)
    );
}

fn states(host: &net_host::Host) -> Vec<State> {
    host.connections.values().map(|c| c.state()).collect()
}

#[test]
fn handshake_transfer_and_teardown() {
    for (a, b) in [(v4(1), v4(2)), (v6(1), v6(2))] {
        let mut net = Net::new(a, b, config(), Faults::default(), 1);
        let (client, server) = handshake(&mut net);
        exchange(
            &mut net,
            client,
            server,
            pattern(300_000, 1),
            pattern(100_000, 2),
            Duration::from_secs(60),
        );
        // The side whose FIN went first waits in TIME_WAIT.
        let waiting = [net.a.conn(client).state(), net.b.conn(server).state()];
        assert!(waiting.contains(&State::TimeWait), "{waiting:?}");
        settle(&mut net);
    }
}

#[test]
fn teardown_in_every_order() {
    // Client first, server first, and both at once.
    for order in 0..3 {
        let mut net = Net::new(v4(1), v4(2), config(), Faults::default(), 7);
        let (client, server) = handshake(&mut net);
        let now = net.now;
        let mut out = Vec::new();
        if order != 1 {
            net.a.conn(client).close(now, &mut out);
        }
        net.send(true, out);
        let mut out = Vec::new();
        if order != 0 {
            net.b.conn(server).close(now, &mut out);
        }
        net.send(false, out);
        let done = net.run(Duration::from_secs(10), |net| {
            let mut out = Vec::new();
            let now = net.now;
            for (host, key) in [(&mut net.a, client), (&mut net.b, server)] {
                if let Some(c) = host.connections.get_mut(&key) {
                    if c.state() == State::CloseWait {
                        c.close(now, &mut out);
                    }
                }
            }
            net.send(true, out);
            let a = net.a.conn(client).state();
            let b = net.b.conn(server).state();
            matches!(a, State::TimeWait | State::Closed)
                && matches!(b, State::TimeWait | State::Closed)
        });
        assert!(
            done,
            "order {order}: {:?} {:?}",
            states(&net.a),
            states(&net.b)
        );
        let a = net.a.conn(client).state();
        let b = net.b.conn(server).state();
        match order {
            0 => assert_eq!((a, b), (State::TimeWait, State::Closed)),
            1 => assert_eq!((a, b), (State::Closed, State::TimeWait)),
            _ => assert_eq!((a, b), (State::TimeWait, State::TimeWait)),
        }
        settle(&mut net);
    }
}

#[test]
fn half_close_keeps_the_other_direction() {
    let mut net = Net::new(v4(1), v4(2), config(), Faults::default(), 3);
    let (client, server) = handshake(&mut net);
    net.act(true, |host, now, out| {
        host.conn(client).write(b"request", false);
        host.conn(client).shutdown();
        host.conn(client).output(now, out);
    });
    let mut got = Vec::new();
    net.run(Duration::from_secs(1), |net| {
        net.act(false, |host, now, out| {
            host.read(now, server, &mut got, out)
        });
        net.b.conn(server).fin_received() && net.a.conn(client).state() == State::FinWait2
    });
    assert_eq!(got, b"request");
    assert_eq!(net.b.conn(server).state(), State::CloseWait);
    assert_eq!(net.a.conn(client).state(), State::FinWait2);
    // The server still writes after the client's FIN.
    let reply = pattern(50_000, 4);
    exchange(
        &mut net,
        client,
        server,
        Vec::new(),
        reply,
        Duration::from_secs(10),
    );
}

#[test]
fn simultaneous_open_and_close() {
    let mut net = Net::new(v4(1), v4(2), config(), Faults::default(), 5);
    let a_addr = SocketAddr::new(net.a.addr, 5000);
    let b_addr = SocketAddr::new(net.b.addr, 6000);
    let a = net.act(true, |host, now, out| host.connect(now, 5000, b_addr, out));
    let b = net.act(false, |host, now, out| host.connect(now, 6000, a_addr, out));
    let done = net.run(Duration::from_secs(10), |net| {
        net.a.conn(a).state() == State::Established && net.b.conn(b).state() == State::Established
    });
    assert!(done, "{:?} {:?}", states(&net.a), states(&net.b));
    let now = net.now;
    let mut out = Vec::new();
    net.a.conn(a).close(now, &mut out);
    net.send(true, out);
    let mut out = Vec::new();
    net.b.conn(b).close(now, &mut out);
    net.send(false, out);
    assert_eq!(net.a.conn(a).state(), State::FinWait1);
    let mut saw_closing = false;
    let done = net.run(Duration::from_secs(10), |net| {
        saw_closing |= net.a.conn(a).state() == State::Closing;
        net.a.conn(a).state() == State::TimeWait && net.b.conn(b).state() == State::TimeWait
    });
    assert!(
        done && saw_closing,
        "{:?} {:?}",
        states(&net.a),
        states(&net.b)
    );
}

#[test]
fn intact_streams_through_a_bad_link() {
    for (rate, seed) in [(0.01, 11), (0.05, 12), (0.1, 13), (0.2, 14)] {
        for (a, b) in [(v4(1), v4(2)), (v6(1), v6(2))] {
            let faults = Faults {
                loss: rate,
                duplicate: rate,
                corrupt: rate / 2.0,
                jitter: Duration::from_millis(20),
            };
            let mut net = Net::new(a, b, config(), faults, seed);
            let (client, server) = handshake(&mut net);
            exchange(
                &mut net,
                client,
                server,
                pattern(400_000, seed),
                pattern(150_000, seed + 100),
                Duration::from_secs(3600),
            );
            assert!(net.dropped > 0);
        }
    }
}

/// Full segments that also say what arrived past a gap fit the MTU, and one
/// of `lo` fits IPv4's length field: streams that lose packets both ways at
/// once go on.
#[test]
fn losses_both_ways_at_loopback_sizes() {
    let config = Config {
        mtu: 65536,
        ..Config::default()
    };
    let faults = Faults {
        loss: 0.1,
        ..Faults::default()
    };
    for seed in 60..70 {
        let mut net = Net::new(v4(1), v4(2), config, faults, seed);
        let (client, server) = handshake(&mut net);
        exchange(
            &mut net,
            client,
            server,
            pattern(8 << 20, seed),
            pattern(8 << 20, seed + 100),
            Duration::from_secs(600),
        );
    }
}

#[test]
fn retransmission_timeout_backs_off_then_gives_up() {
    let mut net = Net::new(v4(1), v4(2), config(), Faults::default(), 21);
    let (client, _server) = handshake(&mut net);
    net.cut = true;
    let start = net.now;
    let sent_before = net.trace.len();
    net.act(true, |host, now, out| {
        host.conn(client).write(b"lost", false);
        host.conn(client).output(now, out);
    });
    let mut error = None;
    net.run(Duration::from_secs(3600), |net| {
        error = net.a.connections.get(&client).and_then(|c| c.error());
        error.is_some()
    });
    assert_eq!(error, Some(Error::TimedOut));
    let sends: Vec<_> = net.trace[sent_before..]
        .iter()
        .filter(|(to_b, _, len, ..)| *to_b && *len == 4)
        .map(|entry| entry.4)
        .collect();
    // The first send, the probe of a lost tail, which does not count as a try,
    // and fifteen retransmissions, each gap twice the last until the 120 s
    // ceiling.
    assert_eq!(sends.len(), 17, "{sends:?}");
    let gaps: Vec<u64> = sends
        .windows(2)
        .map(|w| w[1].since(w[0]).as_millis() as u64)
        .collect();
    // The first timeout is as long after the probe as that was after the first
    // send, which it would not be after a try.
    let (probe, gaps) = (gaps[0], &gaps[1..]);
    assert!(probe.abs_diff(gaps[0]) <= 2, "{probe} {gaps:?}");
    for pair in gaps.windows(2) {
        let (first, second) = (pair[0], pair[1]);
        assert!(
            second == 120_000 || (second >= first * 2 - 2 && second <= first * 2 + 2),
            "{gaps:?}"
        );
    }
    assert!(gaps[0] >= 200, "{gaps:?}");
    assert!(net.now.since(start) > Duration::from_secs(600));
}

#[test]
fn sack_retransmits_only_the_hole() {
    let mut net = Net::new(v4(1), v4(2), config(), Faults::default(), 31);
    let (client, server) = handshake(&mut net);
    // Drop the fifth full segment a sends, once.
    let mut full_segments = 0;
    let mut dropped_seq = None;
    net.filter = Some(Box::new(move |to_b, seen| {
        if to_b && seen.len == 1448 {
            full_segments += 1;
            if full_segments == 5 {
                return true;
            }
        }
        false
    }));
    let data = pattern(100 * 1448, 32);
    let start = net.now;
    let mut written = 0;
    let mut got = Vec::new();
    let done = net.run(Duration::from_secs(30), |net| {
        net.act(true, |host, now, out| {
            host.write(now, client, &data, &mut written, out)
        });
        net.act(false, |host, now, out| {
            host.read(now, server, &mut got, out)
        });
        got.len() == data.len()
    });
    assert!(done && got == data);
    let sent: Vec<_> = net.trace.iter().filter(|e| e.0 && e.2 > 0).collect();
    let mut seqs: Vec<u32> = sent.iter().map(|e| e.1).collect();
    seqs.sort_unstable();
    let repeats: Vec<u32> = seqs
        .windows(2)
        .filter(|w| w[0] == w[1])
        .map(|w| w[0])
        .collect();
    if let Some(seq) = repeats.first() {
        dropped_seq = Some(*seq);
    }
    assert_eq!(
        repeats.len(),
        1,
        "retransmitted more than the hole: {repeats:?}"
    );
    assert!(dropped_seq.is_some());
    // Fast retransmit, well before a timeout would have fired.
    assert!(
        net.now.since(start) < Duration::from_millis(200),
        "{:?}",
        net.now.since(start)
    );
    let info = net.a.conn(client).info(net.now);
    assert_eq!(info.options & 2, 2);
    assert_eq!(info.total_retrans, 1);
}

/// A router drops what is too big for its next link and says so, as ICMP
/// does: the stream goes on in smaller segments at once.
#[test]
fn a_path_that_takes_smaller_packets() {
    for limit in [0, 60_000] {
        let config = Config {
            segment_limit: limit,
            ..config()
        };
        let mut net = Net::new(v4(1), v4(2), config, Faults::default(), 41);
        let (client, server) = handshake(&mut net);
        let lost = Rc::new(Cell::new(None));
        let seen_by_router = lost.clone();
        net.filter = Some(Box::new(move |to_b, seen| {
            let drop = to_b && seen.len > 948;
            if drop {
                seen_by_router.set(Some(seen.seq));
            }
            drop
        }));
        let data = pattern(200_000, 42);
        let start = net.now;
        let (mut written, mut got) = (0, Vec::new());
        let done = net.run(Duration::from_secs(30), |net| {
            net.act(true, |host, now, out| {
                host.write(now, client, &data, &mut written, out)
            });
            // What went out may be lost by now.
            net.act(true, |host, now, out| {
                if let Some(seq) = lost.take() {
                    let connection = host.conn(client);
                    assert!(!connection.path_mtu(Seq(seq.wrapping_sub(1 << 30)), 900));
                    connection.path_mtu(Seq(seq), 1000);
                    connection.output(now, out);
                }
            });
            net.act(false, |host, now, out| {
                host.read(now, server, &mut got, out)
            });
            got.len() == data.len()
        });
        assert!(done && got == data);
        assert_eq!(net.a.conn(client).mss(), 948);
        // No timeout was waited for.
        assert!(net.now.since(start) < Duration::from_millis(200));
    }
}

#[test]
fn window_scaling_past_64k() {
    let config = Config {
        mtu: 65536,
        ..config()
    };
    let mut net = Net::new(v4(1), v4(2), config, Faults::default(), 41);
    let (client, server) = handshake(&mut net);
    let data = pattern(4 << 20, 42);
    let mut written = 0;
    let mut got = Vec::new();
    let mut widest = 0;
    let mut flight = 0;
    let done = net.run(Duration::from_secs(30), |net| {
        net.act(true, |host, now, out| {
            host.write(now, client, &data, &mut written, out)
        });
        let info = net.a.conn(client).info(net.now);
        widest = widest.max(info.snd_wnd);
        flight = flight.max(info.unacked as usize * info.snd_mss as usize);
        net.act(false, |host, now, out| {
            host.read(now, server, &mut got, out)
        });
        got.len() == data.len()
    });
    assert!(done && got == data);
    assert!(widest > 65535, "the window stayed at {widest}");
    assert!(flight > 65535, "at most {flight} bytes were in flight");
    let info = net.a.conn(client).info(net.now);
    assert_eq!(info.snd_wscale, 7);
    assert_eq!(info.snd_mss, 65535 - 40 - 12);
}

#[test]
fn time_wait_takes_a_newer_syn() {
    let mut net = Net::new(v4(1), v4(2), config(), Faults::default(), 51);
    let (client, server) = handshake(&mut net);
    // The server closes first and waits in TIME_WAIT.
    let now = net.now;
    let mut out = Vec::new();
    net.b.conn(server).close(now, &mut out);
    net.send(false, out);
    net.run(Duration::from_secs(5), |net| {
        let now = net.now;
        let mut out = Vec::new();
        if net.a.conn(client).state() == State::CloseWait {
            net.a.conn(client).close(now, &mut out);
        }
        net.send(true, out);
        net.b.conn(server).state() == State::TimeWait
    });
    net.run(Duration::from_secs(5), |net| net.a.reap_done());
    assert_eq!(net.b.conn(server).state(), State::TimeWait);
    // The same client port connects again before TIME_WAIT ends.
    net.a.connections.clear();
    let server_addr = SocketAddr::new(net.b.addr, SERVER_PORT);
    let again = net.act(true, |host, now, out| {
        host.connect(now, CLIENT_PORT, server_addr, out)
    });
    let mut accepted = None;
    let done = net.run(Duration::from_secs(5), |net| {
        accepted = accepted.or_else(|| net.b.accept(SERVER_PORT));
        accepted.is_some() && net.a.conn(again).state() == State::Established
    });
    assert!(done, "{:?} {:?}", states(&net.a), states(&net.b));
}

trait ReapDone {
    fn reap_done(&mut self) -> bool;
}

impl ReapDone for net_host::Host {
    fn reap_done(&mut self) -> bool {
        self.reap();
        self.connections.is_empty()
    }
}

#[test]
fn reset_from_a_closed_port() {
    let mut net = Net::new(v4(1), v4(2), config(), Faults::default(), 61);
    let server = SocketAddr::new(net.b.addr, 9);
    let client = net.act(true, |host, now, out| {
        host.connect(now, CLIENT_PORT, server, out)
    });
    let mut error = None;
    net.run(Duration::from_secs(5), |net| {
        error = net.a.conn(client).error();
        error.is_some()
    });
    assert_eq!(error, Some(Error::Refused));
    assert_eq!(net.a.conn(client).state(), State::Closed);
    assert_eq!(net.b.resets_sent, 1);
}

#[test]
fn reset_aborts_an_established_connection() {
    let mut net = Net::new(v4(1), v4(2), config(), Faults::default(), 62);
    let (client, server) = handshake(&mut net);
    net.act(false, |host, _, out| host.conn(server).abort(out));
    let mut error = None;
    net.run(Duration::from_secs(5), |net| {
        error = net.a.conn(client).error();
        error.is_some()
    });
    assert_eq!(error, Some(Error::Reset));
    // Unread data on close resets the connection too.
    let (client, server) = {
        let mut net2 = Net::new(v4(1), v4(2), config(), Faults::default(), 63);
        let keys = handshake(&mut net2);
        net = net2;
        keys
    };
    net.act(true, |host, now, out| {
        host.conn(client).write(b"unread", false);
        host.conn(client).output(now, out);
    });
    net.run(Duration::from_secs(1), |net| {
        net.b.conn(server).readable() == 6
    });
    net.act(false, |host, now, out| host.conn(server).close(now, out));
    let mut error = None;
    net.run(Duration::from_secs(5), |net| {
        error = net.a.conn(client).error();
        error.is_some()
    });
    assert_eq!(error, Some(Error::Reset));
}

#[test]
fn zero_window_probes_until_the_reader_reads() {
    let config = Config {
        receive_buffer: 16 << 10,
        ..config()
    };
    let mut net = Net::new(v4(1), v4(2), config, Faults::default(), 71);
    let (client, server) = handshake(&mut net);
    let data = pattern(64 << 10, 72);
    let mut written = 0;
    // Nobody reads: the window closes and a waits, probing.
    net.run(Duration::from_secs(20), |net| {
        net.act(true, |host, now, out| {
            host.write(now, client, &data, &mut written, out)
        });
        false
    });
    let info = net.a.conn(client).info(net.now);
    assert_eq!(info.snd_wnd, 0);
    assert!(info.probes > 0, "no zero window probes");
    // Full, short of less than one window scale unit.
    assert!(net.b.conn(server).readable() > (16 << 10) - 128);
    // The update that reading the window open sends is lost: only a probe
    // learns that the window opened.
    let mut lost = false;
    net.filter = Some(Box::new(move |from_a, seen| {
        let drop = !from_a && !lost && seen.len == 0;
        lost |= drop;
        drop
    }));
    let mut got = Vec::new();
    net.act(false, |host, now, out| {
        host.read(now, server, &mut got, out)
    });
    let done = net.run(Duration::from_secs(120), |net| {
        net.act(true, |host, now, out| {
            host.write(now, client, &data, &mut written, out)
        });
        net.act(false, |host, now, out| {
            host.read(now, server, &mut got, out)
        });
        got.len() == data.len()
    });
    assert!(done && got == data, "got {} of {}", got.len(), data.len());
}

/// The client of a connection whose server took no more than its buffer holds.
fn shut_window(seed: u64) -> (Net, Key, Key) {
    let config = Config {
        receive_buffer: 16 << 10,
        ..config()
    };
    let mut net = Net::new(v4(1), v4(2), config, Faults::default(), seed);
    let (client, server) = handshake(&mut net);
    let data = pattern(64 << 10, seed);
    let mut written = 0;
    net.run(Duration::from_secs(20), |net| {
        net.act(true, |host, now, out| {
            host.write(now, client, &data, &mut written, out)
        });
        false
    });
    assert_eq!(net.a.conn(client).info(net.now).snd_wnd, 0);
    (net, client, server)
}

/// Why the client's connection ended within `time`, and after how long.
fn ends(net: &mut Net, client: Key, time: Duration) -> Option<(Option<Error>, Duration)> {
    let start = net.now;
    let mut end = None;
    net.run(time, |net| {
        let connection = net.a.connections.get(&client);
        let error = connection.and_then(|connection| connection.error());
        if connection.is_none_or(|connection| connection.state() == State::Closed) {
            end = Some((error, net.now.since(start)));
        }
        end.is_some()
    });
    end
}

#[test]
fn a_shut_window_is_waited_for_while_the_peer_answers() {
    let (mut net, client, _server) = shut_window(73);
    let hours = Duration::from_secs(4 * 3600);
    assert_eq!(ends(&mut net, client, hours), None);
    net.cut = true;
    let (error, after) = ends(&mut net, client, hours).expect("probed for ever");
    assert_eq!(error, Some(Error::TimedOut));
    assert!(after > Duration::from_secs(600), "{after:?}");
}

#[test]
fn an_orphan_does_not_wait_for_a_shut_window() {
    for silent in [false, true] {
        let (mut net, client, _server) = shut_window(74);
        net.cut = silent;
        net.act(true, |host, now, out| {
            host.conn(client).close(now, out);
        });
        let end = ends(&mut net, client, Duration::from_secs(3600));
        let (_, after) = end.expect("an orphan stayed");
        assert!(after < Duration::from_secs(400), "{after:?}");
    }
}

/// What is left of a window below its scale reads as none, and the data that
/// was to fill it got lost.
#[test]
fn a_window_that_shut_over_lost_data() {
    // A multiple of the scale, which goes out before anything is acknowledged.
    let (whole, tail) = (9, 24);
    let mss = 1448;
    let config = Config {
        receive_buffer: whole * mss + tail,
        nodelay: true,
        ..config()
    };
    let mut net = Net::new(v4(1), v4(2), config, Faults::default(), 75);
    let (client, server) = handshake(&mut net);
    // The probe that asks for it gets lost as well.
    let mut lost = 0;
    net.filter = Some(Box::new(move |from_a, seen| {
        let drop = from_a && lost < 2 && seen.len == tail;
        lost += usize::from(drop);
        drop
    }));
    let data = pattern(whole * mss + tail, 76);
    let mut written = 0;
    net.act(true, |host, now, out| {
        host.write(now, client, &data, &mut written, out)
    });
    net.run(Duration::from_millis(100), |_| false);
    let info = net.a.conn(client).info(net.now);
    assert_eq!(
        (info.snd_wnd, info.unacked),
        (0, 1),
        "the case did not come up"
    );
    let mut got = Vec::new();
    let done = net.run(Duration::from_secs(3600), |net| {
        net.b.conn(server).readable() == data.len()
    });
    net.act(false, |host, now, out| {
        host.read(now, server, &mut got, out)
    });
    assert!(done && got == data, "got {} of {}", got.len(), data.len());
}

/// Both ends have more to say than the other has room for, and one of them
/// said more than that. Each refuses what the other sends and says so, but not
/// for ever.
#[test]
fn two_full_ends_do_not_answer_each_other_for_ever() {
    const LEFT: usize = 63;
    let config = Config {
        receive_buffer: 64 << 10,
        ..config()
    };
    let mut net = Net::new(v4(1), v4(2), config, Faults::default(), 91);
    net.delay = Duration::from_micros(10);
    let (client, server) = handshake(&mut net);
    let now = net.now;
    let held = Bytes::copy_from(&pattern(config.receive_buffer - LEFT, 92));
    net.a.conn(client).handed_over(now, held.len());
    net.b.conn(server).take_over(now, held);
    let answer = pattern(config.send_buffer, 93);
    let mut answered = 0;
    // Until the first end waits with an acknowledgment, which then comes with
    // the bytes that there is no room for.
    const STEP: Duration = Duration::from_millis(5);
    while net.b.conn(server).info(net.now).unacked == 0 {
        let (start, end) = (net.now, answered + 100);
        net.act(false, |host, now, out| {
            host.write(now, server, &answer[..end], &mut answered, out)
        });
        net.run(STEP, |_| false);
        net.now = start + STEP;
    }
    net.a.conn(client).saw_window(LEFT);
    let rest = pattern(1000, 94);
    let mut written = 0;
    net.act(true, |host, now, out| {
        host.write(now, client, &rest, &mut written, out)
    });
    net.act(false, |host, now, out| {
        host.write(now, server, &answer, &mut answered, out)
    });
    let segments = |net: &mut Net| {
        let now = net.now;
        let ends = [net.a.conn(client).info(now), net.b.conn(server).info(now)];
        ends.map(|info| info.segs_out).iter().sum::<u32>()
    };
    net.run(Duration::from_millis(100), |_| false);
    let before = segments(&mut net);
    net.run(Duration::from_secs(60), |_| false);
    let idle = segments(&mut net) - before;
    assert!(idle < 100, "{idle} segments while nobody reads");
    let (mut to_a, mut to_b) = (Vec::new(), Vec::new());
    let done = net.run(Duration::from_secs(120), |net| {
        net.act(false, |host, now, out| {
            host.write(now, server, &answer, &mut answered, out);
            host.read(now, server, &mut to_b, out);
        });
        net.act(true, |host, now, out| {
            host.read(now, client, &mut to_a, out)
        });
        to_a.len() == answer.len() && to_b.len() == config.receive_buffer - LEFT + rest.len()
    });
    assert!(done, "{} and {} bytes arrived", to_a.len(), to_b.len());
    assert!(to_a == answer && to_b.ends_with(&rest));
}

#[test]
fn user_timeout_bounds_unacknowledged_data() {
    let mut net = Net::new(v4(1), v4(2), config(), Faults::default(), 82);
    let (client, _server) = handshake(&mut net);
    let limit = Duration::from_millis(600);
    net.a.conn(client).config.user_timeout = limit;
    net.cut = true;
    let sent = net.now;
    net.act(true, |host, now, out| {
        host.conn(client).write(b"lost", false);
        host.conn(client).output(now, out);
    });
    net.run(Duration::from_secs(5), |net| {
        net.a.conn(client).error().is_some()
    });
    assert_eq!(net.a.conn(client).error(), Some(Error::TimedOut));
    assert_eq!(net.now.since(sent), limit);
}

#[test]
fn keepalive_gives_up_on_a_silent_peer() {
    let mut net = Net::new(v4(1), v4(2), config(), Faults::default(), 81);
    let (client, _server) = handshake(&mut net);
    let now = net.now;
    {
        let connection = net.a.conn(client);
        connection.config.keepalive = true;
        connection.config.keep_idle = Duration::from_secs(10);
        connection.config.keep_interval = Duration::from_secs(2);
        connection.config.keep_count = 3;
        connection.keepalive_changed(now);
    }
    // While the peer answers, probes keep the connection up.
    net.run(Duration::from_secs(60), |_| false);
    assert_eq!(net.a.conn(client).state(), State::Established);
    net.cut = true;
    let cut_at = net.now;
    let mut error = None;
    net.run(Duration::from_secs(120), |net| {
        error = net.a.conn(client).error();
        error.is_some()
    });
    assert_eq!(error, Some(Error::TimedOut));
    let took = net.now.since(cut_at);
    assert!(took <= Duration::from_secs(10 + 3 * 2 + 2), "{took:?}");
}

/// Who has to take all that a program says queues it even without room.
#[test]
fn what_found_no_room_arrives() {
    let mut net = Net::new(v4(1), v4(2), config(), Faults::default(), 17);
    let (client, server) = handshake(&mut net);
    let data = pattern(3 * config().send_buffer, 17);
    net.act(true, |host, now, out| {
        let connection = host.conn(client);
        let mut rest = &data[..];
        for length in [31, 5000, 1, 4096].into_iter().cycle() {
            let (piece, others) = rest.split_at(length.min(rest.len()));
            match length {
                5000 => connection.write_bytes(Bytes::copy_from(piece), false),
                _ => connection.write_copy(piece, false),
            }
            rest = others;
            if rest.is_empty() {
                break;
            }
        }
        assert_eq!(
            (connection.queued(), connection.send_space()),
            (data.len(), 0)
        );
        connection.output(now, out);
    });
    let mut got = Vec::new();
    net.run(Duration::from_secs(60), |net| {
        net.act(false, |host, now, out| {
            host.read(now, server, &mut got, out)
        });
        got.len() >= data.len()
    });
    assert!(got == data, "{} of {} bytes", got.len(), data.len());
}

#[test]
fn nagle_coalesces_and_nodelay_does_not() {
    for nodelay in [false, true] {
        let mut net = Net::new(
            v4(1),
            v4(2),
            Config {
                nodelay,
                ..config()
            },
            Faults::default(),
            91,
        );
        let (client, server) = handshake(&mut net);
        let before = net.trace.len();
        net.act(true, |host, now, out| {
            for _ in 0..10 {
                host.conn(client).write(b"x", false);
                host.conn(client).output(now, out);
            }
        });
        let mut got = Vec::new();
        net.run(Duration::from_secs(5), |net| {
            net.act(false, |host, now, out| {
                host.read(now, server, &mut got, out)
            });
            got.len() == 10
        });
        let data_segments = net.trace[before..]
            .iter()
            .filter(|e| e.0 && e.2 > 0)
            .count();
        if nodelay {
            assert_eq!(data_segments, 10);
        } else {
            assert_eq!(
                data_segments, 2,
                "the first byte, then the rest once it is acknowledged"
            );
        }
    }
}

#[test]
fn delayed_ack_waits_then_fires() {
    let mut net = Net::new(v4(1), v4(2), config(), Faults::default(), 95);
    let (client, server) = handshake(&mut net);
    // Spend the quick acknowledgments of the connection's start.
    let warm = pattern(40 * 1448, 96);
    let mut written = 0;
    let mut got = Vec::new();
    net.run(Duration::from_secs(5), |net| {
        net.act(true, |host, now, out| {
            host.write(now, client, &warm, &mut written, out)
        });
        net.act(false, |host, now, out| {
            host.read(now, server, &mut got, out)
        });
        got.len() == warm.len()
    });
    net.run(Duration::from_secs(1), |_| false);
    let before = net.trace.len();
    let sent_at = net.now;
    net.act(true, |host, now, out| {
        host.conn(client).write(b"one", false);
        host.conn(client).output(now, out);
    });
    net.run(Duration::from_secs(1), |_| false);
    let acks: Vec<_> = net.trace[before..].iter().filter(|e| !e.0).collect();
    assert_eq!(acks.len(), 1);
    let delay = acks[0].4.since(sent_at);
    assert!(
        delay >= Duration::from_millis(45) && delay < Duration::from_millis(60),
        "{delay:?}"
    );
}

#[test]
fn listen_backlog_bounds_half_open_connections() {
    let mut net = Net::new(v4(1), v4(2), config(), Faults::default(), 99);
    net.b.listen(SERVER_PORT, 4);
    let server = SocketAddr::new(net.b.addr, SERVER_PORT);
    // The SYN-ACKs never come back, so every connection stays half open.
    net.filter = Some(Box::new(|to_b, _| !to_b));
    for port in 0..32 {
        net.act(true, |host, now, out| {
            host.connect(now, 30000 + port, server, out)
        });
    }
    net.run(Duration::from_millis(500), |_| false);
    assert_eq!(net.b.connections.len(), 4);
    assert_eq!(net.b.listeners[&SERVER_PORT].pending, 4);
    // Half-open connections give up after their SYN-ACK retries.
    net.run(Duration::from_secs(300), |net| {
        net.b.reap();
        net.b.connections.is_empty()
    });
    assert_eq!(net.b.listeners[&SERVER_PORT].pending, 0);
    let _ = Events::NONE;
}

#[test]
fn many_seeds_through_a_hostile_link() {
    for seed in 0..64 {
        let faults = Faults {
            loss: 0.3,
            duplicate: 0.2,
            corrupt: 0.1,
            jitter: Duration::from_millis(50),
        };
        let (a, b) = if seed % 2 == 0 {
            (v4(1), v4(2))
        } else {
            (v6(1), v6(2))
        };
        // Six tries are not always enough for a handshake through this.
        let mut net = Net::new(a, b, config(), Faults::default(), 1000 + seed);
        let (client, server) = handshake(&mut net);
        net.faults = faults;
        exchange(
            &mut net,
            client,
            server,
            pattern(60_000, seed),
            pattern(20_000, seed + 1),
            Duration::from_secs(36_000),
        );
    }
}

/// A sender that hands its output path super-segments of up to 64 KiB,
/// split before a lossy link: the stream arrives whole, each super-segment
/// carries whole segments but at the end of a write, and none on the wire
/// carries more than the MSS.
#[test]
fn super_segments_through_a_lossy_link() {
    let config = Config {
        segment_limit: 64 << 10,
        ..config()
    };
    for (a, b, mss) in [(v4(1), v4(2), 1448), (v6(1), v6(2), 1428)] {
        let faults = Faults {
            loss: 0.01,
            jitter: Duration::from_millis(2),
            ..Faults::default()
        };
        let mut net = Net::new(a, b, config, faults, 31);
        let (client, server) = handshake(&mut net);
        exchange(
            &mut net,
            client,
            server,
            pattern(4 << 20, 32),
            pattern(100_000, 33),
            Duration::from_secs(3600),
        );
        assert!(net.super_segments.len() > 100);
        for &(length, segment) in &net.super_segments {
            // Up to three SACK blocks take room from the data.
            assert!([0, 12, 20, 28].contains(&(mss - segment)), "{segment}");
            assert!(length > segment && length <= 64 << 10);
        }
        let is_whole = |&&(length, segment): &&(usize, usize)| length % segment == 0;
        let whole = net.super_segments.iter().filter(is_whole).count();
        assert!(whole > net.super_segments.len() / 2);
        assert!(net.dropped > 0);
        let largest = net.trace.iter().map(|&(_, _, len, _, _)| len).max();
        assert_eq!(largest, Some(mss));
    }
}

/// One acknowledgment answers a whole super-segment, and the window grows by
/// what it covers: twofold every round trip at first, and after a loss by a
/// segment.
#[test]
fn the_window_grows_by_what_is_acknowledged() {
    let config = Config {
        segment_limit: 64 << 10,
        send_buffer: 1 << 20,
        receive_buffer: 1 << 20,
        ..config()
    };
    let mut net = Net::new(v4(1), v4(2), config, Faults::default(), 51);
    net.whole = true;
    let round_trip = net.delay * 2;
    let (client, server) = handshake(&mut net);
    let data = pattern(64 << 20, 52);
    let (mut written, mut got) = (0, Vec::new());
    let mut run = |net: &mut Net, trips: u32| {
        let until = net.now + round_trip * trips;
        net.run(round_trip * trips, |net| {
            net.act(true, |host, now, out| {
                host.write(now, client, &data, &mut written, out)
            });
            net.act(false, |host, now, out| {
                host.read(now, server, &mut got, out)
            });
            net.now >= until
        });
        assert!(written < data.len());
        net.a.conn(client).info(net.now).snd_cwnd
    };
    let start = run(&mut net, 1);
    let grown = run(&mut net, 3);
    assert!(grown >= 6 * start, "from {start} to {grown} in three trips");
    let mut dropped = false;
    net.filter = Some(Box::new(move |to_b, seen| {
        to_b && seen.len > 0 && !core::mem::replace(&mut dropped, true)
    }));
    // Enough for the loss to be mended.
    let before = run(&mut net, 10);
    let after = run(&mut net, 20);
    assert!((15..=25).contains(&(after - before)), "{before} to {after}");
}

/// Loopback's sizes: a 64 KiB MTU, 1 MiB buffers, and a reader that takes
/// 64 KiB at a time while the writer keeps its queue full. The stream must
/// move without a timer ever firing.
#[test]
fn bulk_at_loopback_sizes() {
    let config = Config {
        mtu: 65536,
        ..Config::default()
    };
    let mut net = Net::new(v4(1), v4(2), config, Faults::default(), 5);
    net.delay = Duration::from_micros(1);
    let (client, server) = handshake(&mut net);
    let data = pattern(32 << 20, 9);
    let mut written = 0;
    let mut got: Vec<u8> = Vec::new();
    let start = net.now;
    let done = net.run(Duration::from_secs(60), |net| {
        net.act(true, |host, now, out| {
            let connection = host.conn(client);
            while written < data.len() {
                let end = (written + (64 << 10)).min(data.len());
                let taken = connection.write(&data[written..end], false);
                written += taken;
                connection.output(now, out);
                if taken == 0 {
                    break;
                }
            }
        });
        net.act(false, |host, now, out| {
            let connection = host.conn(server);
            while let Some(bytes) = connection.read(64 << 10) {
                got.extend_from_slice(bytes.as_slice());
                connection.output(now, out);
            }
        });
        got.len() == data.len()
    });
    assert!(done && got == data, "got {} of {}", got.len(), data.len());
    let took = net.now.since(start);
    assert!(took < Duration::from_millis(1), "took {took:?}");
    assert_eq!(net.a.conn(client).info(net.now).total_retrans, 0);
}

/// Two ends on one machine hand each other data without segments whenever
/// everything before it arrived, and go back to segments at any time. The
/// streams stay whole, and both ends agree on what went by.
#[test]
fn data_handed_over_between_segments() {
    const LENGTH: usize = 3 << 20;
    const STEP: Duration = Duration::from_millis(1);
    let faults = Faults {
        loss: 0.01,
        duplicate: 0.01,
        jitter: Duration::from_micros(300),
        ..Faults::default()
    };
    let config = Config {
        segment_limit: 64 << 10,
        ..config()
    };
    for seed in 80..90 {
        let mut net = Net::new(v4(1), v4(2), config, faults, seed);
        net.delay = Duration::from_micros(100);
        let mut rng = Rng::new(seed + 1000);
        let (client, server) = handshake(&mut net);
        let sent = [pattern(LENGTH, seed), pattern(LENGTH, seed + 100)];
        let (mut written, mut got) = ([0; 2], [Vec::new(), Vec::new()]);
        let (mut handed, mut goes_straight) = (0, false);
        for _ in 0..200_000 {
            if rng.chance(0.01) {
                goes_straight = !goes_straight;
            }
            for (index, a) in [true, false].into_iter().enumerate() {
                let (from, to) = if a {
                    (client, server)
                } else {
                    (server, client)
                };
                let now = net.now;
                let rest = &sent[index][written[index]..];
                let piece = &rest[..rest.len().min(1 + rng.below(30_000) as usize)];
                let unread = net.host(!a).conn(to).readable();
                let room = config.receive_buffer.saturating_sub(unread);
                let is_up_to_date = net.host(a).conn(from).is_up_to_date();
                if goes_straight && is_up_to_date && room > 0 && !piece.is_empty() {
                    net.host(a).conn(from).handed_over(now, piece.len());
                    let bytes = net::Bytes::copy_from(piece);
                    net.host(!a).conn(to).take_over(now, bytes);
                    written[index] += piece.len();
                    handed += 1;
                } else if !goes_straight && rng.chance(0.2) {
                    if is_up_to_date {
                        net.host(a).conn(from).saw_window(room);
                        net.host(!a).conn(to).show_window();
                    }
                    net.act(a, |host, now, out| {
                        written[index] += host.conn(from).write(piece, false);
                        host.conn(from).output(now, out);
                    });
                }
                if rng.chance(0.2) {
                    net.act(!a, |host, now, out| {
                        host.read(now, to, &mut got[index], out)
                    });
                }
            }
            let end = net.now + STEP;
            net.run(STEP, |_| false);
            net.now = net.now.max(end);
            if got.iter().all(|got| got.len() == LENGTH) {
                break;
            }
        }
        assert!(got == sent, "{written:?} written");
        assert!(handed > 20, "{handed} pieces handed over");
        net.run(Duration::from_secs(5), |_| false);
        let now = net.now;
        for (a, key) in [(true, client), (false, server)] {
            let info = net.host(a).conn(key).info(now);
            assert_eq!((info.unacked, info.send_queue), (0, 0));
            assert_eq!(info.bytes_acked, LENGTH as u64);
            assert_eq!(info.bytes_received, LENGTH as u64);
        }
    }
}

/// A stream from a to b and one back, both ended by their program, while one
/// host or the other restarts now and then.
#[test]
fn streams_are_whole_whenever_a_host_restarts() {
    for seed in 0..400 {
        let mut rng = Rng::new(seed);
        let faults = Faults {
            loss: [0.0, 0.01, 0.05][rng.below(3) as usize],
            duplicate: [0.0, 0.02][rng.below(2) as usize],
            jitter: Duration::from_millis([0, 3][rng.below(2) as usize]),
            ..Faults::default()
        };
        let config = Config {
            receive_buffer: 16 << (10 + rng.below(5)),
            nodelay: rng.chance(0.5),
            segment_limit: [0, 60_000][rng.below(2) as usize],
            ..config()
        };
        let mut net = Net::new(v4(1), v4(2), config, faults, seed);
        let (client, server) = handshake(&mut net);
        let data = [seed, seed + 1].map(|seed| pattern(rng.below(400_000) as usize, seed));
        let mut written = [0; 2];
        let mut got = [Vec::new(), Vec::new()];
        let mut step = |net: &mut Net, absent: Option<bool>| {
            for (index, a, key) in [(0, true, client), (1, false, server)] {
                if absent == Some(a) {
                    continue;
                }
                net.act(a, |host, now, out| {
                    if host.connections.contains_key(&key) {
                        host.write(now, key, &data[index], &mut written[index], out);
                        if written[index] == data[index].len() {
                            host.conn(key).shutdown();
                            host.conn(key).output(now, out);
                        }
                        host.read(now, key, &mut got[index], out);
                    }
                });
            }
            got[0].len() == data[1].len() && got[1].len() == data[0].len()
        };
        for _ in 0..1 + rng.below(4) {
            let mut left = rng.below(300);
            net.run(Duration::from_secs(100), |net| {
                step(net, None);
                left = left.saturating_sub(1);
                left == 0
            });
            let (a, pause) = (rng.chance(0.5), Duration::from_millis(1 + rng.below(3000)));
            net.restart(a, pause, |net| {
                step(net, Some(a));
            });
        }
        let done = net.run(Duration::from_secs(200), |net| step(net, None));
        assert!(
            done,
            "seed {seed}: {:?} {:?}",
            states(&net.a),
            states(&net.b)
        );
        assert!(got[0] == data[1] && got[1] == data[0], "seed {seed}");
        assert_eq!(
            (net.a.resets_sent, net.b.resets_sent),
            (0, 0),
            "seed {seed}"
        );
    }
}

/// No loss is seen in what the peer had acknowledged while nobody listened, so
/// the stream goes on as fast as before.
#[test]
fn a_restart_does_not_narrow_the_congestion_window() {
    for events in 0..150 {
        let mut net = Net::new(v4(1), v4(2), config(), Faults::default(), 3);
        let (client, server) = handshake(&mut net);
        let data = pattern(3_000_000, 4);
        let (mut written, mut got) = (0, Vec::new());
        let mut step = |net: &mut Net, listens: bool| {
            if listens {
                net.act(true, |host, now, out| {
                    host.write(now, client, &data, &mut written, out)
                });
            }
            net.act(false, |host, now, out| {
                host.read(now, server, &mut got, out)
            });
            got.len() == data.len()
        };
        let mut left = events;
        net.run(Duration::from_secs(1), |net| {
            step(net, true);
            left -= 1;
            left <= 0
        });
        let before = net.a.conn(client).info(net.now);
        net.restart(true, Duration::from_millis(1300), |net| {
            step(net, false);
        });
        let start = net.now;
        net.run(Duration::from_millis(100), |net| step(net, true));
        let after = net.a.conn(client).info(net.now);
        assert!(
            after.snd_cwnd >= before.snd_cwnd,
            "{events}: {before:?} {after:?}"
        );
        assert_eq!(after.ca_state, 0);
        assert!(after.total_retrans <= before.total_retrans + 1);
        assert!(after.rtt_us < 30_000, "{events}: {after:?}");
        let done = net.run(Duration::from_secs(20), |net| step(net, true));
        assert!(done);
        assert!(net.now.since(start) < Duration::from_secs(2));
    }
}

/// One that only waits for an echo has nothing to ask for after a restart, and
/// the other host repeats the echo ever later. Still it comes soon, though the
/// link loses some of it.
#[test]
fn echoes_go_on_soon_after_a_restart() {
    const SOON: Duration = Duration::from_secs(5);
    let faults = Faults {
        loss: 0.02,
        ..Faults::default()
    };
    for seed in 0..100 {
        let mut rng = Rng::new(seed);
        let mut net = Net::new(v4(1), v4(2), config(), faults, seed);
        net.delay = Duration::from_micros(100);
        let (client, server) = handshake(&mut net);
        let (mut sent, mut written, mut got) = (Vec::new(), 0, Vec::new());
        let (mut echo, mut echoed) = (Vec::new(), 0);
        let mut rounds = 0;
        let mut step = |net: &mut Net, listens: bool| {
            net.act(false, |host, now, out| {
                host.read(now, server, &mut echo, out);
                host.write(now, server, &echo, &mut echoed, out);
            });
            if !listens {
                return rounds;
            }
            net.act(true, |host, now, out| {
                host.read(now, client, &mut got, out);
                if got.len() == sent.len() {
                    assert!(got == sent, "seed {seed}");
                    rounds += 1;
                    sent.extend(pattern(1 + rng.below(20_000) as usize, rounds));
                }
                host.write(now, client, &sent, &mut written, out);
            });
            rounds
        };
        for restart in 0..6 {
            let time = Duration::from_micros(1000 + net.rng.below(50_000));
            net.run(time, |net| {
                step(net, true);
                false
            });
            let pause = Duration::from_millis(700 + net.rng.below(200));
            net.restart(true, pause, |net| {
                step(net, false);
            });
            let (start, before) = (net.now, step(&mut net, true));
            let done = net.run(SOON, |net| step(net, true) >= before + 2);
            let took = net.now.since(start);
            let ends = [
                net.a.conn(client).info(net.now),
                net.b.conn(server).info(net.now),
            ];
            assert!(done, "seed {seed}, restart {restart}: {took:?}, {ends:#?}");
        }
    }
}

/// What measures how long the peer is silent does not count the time in which
/// it was this end that did not listen.
#[test]
fn a_long_restart_is_not_the_silence_of_the_peer() {
    let second = Duration::from_secs(1);
    let config = Config {
        user_timeout: 2 * second,
        keepalive: true,
        keep_idle: second,
        keep_interval: second,
        keep_count: 2,
        ..config()
    };
    for is_idle in [true, false] {
        let mut net = Net::new(v4(1), v4(2), config, Faults::default(), 5);
        let (client, server) = handshake(&mut net);
        // The other end asks as well, and would give up.
        net.b.conn(server).config.keepalive = false;
        let now = net.now;
        net.b.conn(server).keepalive_changed(now);
        net.run(Duration::from_millis(500), |_| false);
        if !is_idle {
            net.act(true, |host, now, out| {
                host.write(now, client, &[7; 5000], &mut 0, out)
            });
        }
        let sent = net.trace.len();
        net.restart(true, 60 * second, |_| {});
        // One segment asks for what is on its way, and nothing goes for nothing.
        let from_a = net.trace[sent..].iter().filter(|segment| segment.0);
        assert_eq!(from_a.count(), usize::from(!is_idle));
        assert!(!net.run(10 * second, |net| {
            net.a.conn(client).state() != State::Established
        }));
        assert!(!net.a.conn(client).is_under_way());
    }
}

/// The peer says once that its window opened. If nobody listened then, a probe
/// finds out at once.
#[test]
fn a_window_that_opened_during_a_restart() {
    let (mut net, client, server) = shut_window(6);
    // The next probe is due in a long time.
    net.run(Duration::from_secs(300), |_| false);
    net.restart(true, Duration::from_secs(1), |net| {
        net.act(false, |host, now, out| {
            host.read(now, server, &mut Vec::new(), out)
        });
    });
    let start = net.now;
    let done = net.run(Duration::from_secs(100), |net| {
        net.act(false, |host, now, out| {
            host.read(now, server, &mut Vec::new(), out)
        });
        net.a.conn(client).queued() == 0
    });
    assert!(done);
    assert!(net.now.since(start) < Duration::from_millis(300));
}

/// A path that swallows large packets says so once. The connection goes on with
/// what it learned then, though nobody tells it again.
#[test]
fn a_restart_keeps_the_size_of_packets() {
    let mut net = Net::new(v4(1), v4(2), config(), Faults::default(), 7);
    let (client, server) = handshake(&mut net);
    let data = pattern(300_000, 8);
    let (mut written, mut got) = (0, Vec::new());
    net.act(true, |host, now, out| {
        host.write(now, client, &data, &mut written, out);
        let una = parts_of(host.conn(client), now).snd_una;
        assert!(host.conn(client).path_mtu(una, 1000));
        host.conn(client).output(now, out);
    });
    net.filter = Some(Box::new(|to_b, seen| to_b && seen.len > 948));
    net.restart(true, Duration::from_secs(1), |_| {});
    let start = net.now;
    let done = net.run(Duration::from_secs(30), |net| {
        net.act(true, |host, now, out| {
            host.write(now, client, &data, &mut written, out)
        });
        net.act(false, |host, now, out| {
            host.read(now, server, &mut got, out)
        });
        got.len() == data.len()
    });
    assert!(done && got == data);
    assert_eq!(net.a.conn(client).mss(), 948);
    assert!(net.now.since(start) < Duration::from_millis(500));
}

/// A handshake goes on wherever it was, on either side.
#[test]
fn a_restart_during_the_handshake() {
    for (a, delay) in [true, false]
        .into_iter()
        .flat_map(|a| (0..16).map(move |ms| (a, ms)))
    {
        let mut net = Net::new(v4(1), v4(2), config(), Faults::default(), 9);
        net.b.listen(SERVER_PORT, 16);
        let server = SocketAddr::new(net.b.addr, SERVER_PORT);
        let client = net.act(true, |host, now, out| {
            host.connect(now, CLIENT_PORT, server, out)
        });
        net.run(Duration::from_millis(delay), |_| false);
        net.now = net
            .now
            .max(net::Instant(1_000_000_000) + Duration::from_millis(delay));
        // The listener is there all the time, and drops what comes.
        net.restart(a, Duration::from_millis(1500), |_| {});
        let done = net.run(Duration::from_secs(10), |net| {
            net.a.conn(client).state() == State::Established && net.b.accept(SERVER_PORT).is_some()
        });
        assert!(done, "{a} {delay}");
        assert_eq!((net.a.resets_sent, net.b.resets_sent), (0, 0));
    }
}
