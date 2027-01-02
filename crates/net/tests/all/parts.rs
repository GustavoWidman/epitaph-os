//! Connections that are taken apart and put together again: whatever a peer
//! did to one, that works, and whatever is wrong with the parts, what comes of
//! them neither panics nor hangs.

use crate::sim;

use std::{
    collections::BTreeMap,
    net::SocketAddr,
    num::Wrapping,
    sync::atomic::{AtomicUsize, Ordering},
    thread,
    time::Duration,
};

use net::{
    tcp::{
        parts::{
            Acks, FlightParts, Newest, Parts, PeerClock, Probe, ReceiveParts, Record, Repeat,
            Stats, Undo, Waiting,
        },
        Config, Connection, Error, Output, Segment, Seq, State,
    },
    wire::tcp::{Flags, Header, Options},
    Bytes, Instant, Packet, Payload,
};
use sim::{parts_of, Rng};

const LOCAL: &str = "192.0.2.1:80";
const REMOTE: &str = "192.0.2.2:5678";

/// A connection, and a peer that sends and a program that does anything that
/// comes to mind.
struct Wild {
    rng: Rng,
    now: Instant,
    connection: Connection,
}

impl Wild {
    fn new(seed: u64) -> Self {
        let mut rng = Rng::new(seed);
        let now = Instant::from_nanos(1_000_000_000_000);
        let config = Config {
            send_buffer: 5000 << rng.below(7),
            receive_buffer: 3000 << rng.below(7),
            nodelay: rng.chance(0.5),
            keepalive: rng.chance(0.3),
            keep_idle: Duration::from_secs(1 + rng.below(100)),
            user_timeout: Duration::from_secs(rng.below(3) * 20),
            linger2: rng.chance(0.8).then_some(Duration::from_secs(60)),
            segment_limit: [0, 1 << 16][rng.below(2) as usize],
            ..Config::default()
        };
        let (local, remote) = (LOCAL.parse().unwrap(), REMOTE.parse().unwrap());
        let (iss, offset) = (Seq(rng.next() as u32), rng.next() as u32);
        let connection = match rng.chance(0.3) {
            true => Connection::connect(config, local, remote, iss, offset, now),
            false => {
                let options = Options {
                    mss: rng.chance(0.8).then(|| 200 + rng.below(9000) as u16),
                    window_scale: rng.chance(0.8).then(|| rng.below(15) as u8),
                    sack_permitted: rng.chance(0.8),
                    timestamp: rng.chance(0.8).then(|| (rng.next() as u32, 0)),
                    ..Options::default()
                };
                let header = Header {
                    seq: rng.next() as u32,
                    flags: Flags::SYN,
                    window: 65535,
                    options,
                    ..Header::default()
                };
                let syn = segment(header, 0);
                Connection::accept(config, local, remote, &syn, iss, offset, now)
            }
        };
        let mut wild = Self {
            rng,
            now,
            connection,
        };
        wild.connection.output(now, &mut Vec::new());
        wild
    }

    fn pick<T: Copy>(&mut self, of: &[T]) -> T {
        of[self.rng.below(of.len() as u64) as usize]
    }

    /// A segment that is about right, but in some way.
    fn segment(&mut self) -> Segment {
        let parts = parts_of(&self.connection, self.now);
        let near = |rng: &mut Rng| match rng.below(4) {
            0 => rng.below(5000) as u32,
            1 => (rng.below(5000) as u32).wrapping_neg(),
            _ => 0,
        };
        let seq = parts.rcv_nxt.0.wrapping_add(near(&mut self.rng));
        let flight = parts.snd_max.since(parts.snd_una) as u64;
        let part = |rng: &mut Rng| parts.snd_una + rng.below(flight + 1) as usize;
        let ack = match self.rng.below(5) {
            0 => parts.snd_una,
            1 => part(&mut self.rng),
            2 => parts.snd_max + self.rng.below(3) as usize,
            _ => parts.snd_max,
        };
        let mut options = Options::default();
        if parts.timestamps {
            let age = self.pick(&[0, 0, 0, 1, 100, u32::MAX]);
            let echo = self.now.millis() as u32;
            let echo = echo.wrapping_add(parts.ts_offset).wrapping_sub(age);
            let value = parts
                .peer_clock
                .recent
                .wrapping_add(self.rng.below(3) as u32);
            options.timestamp = Some((value.wrapping_sub(age / 100), echo));
        }
        if parts.sack && self.rng.chance(0.5) {
            options.sack_count = 1 + self.rng.below(3) as usize;
            for block in &mut options.sack {
                let start = part(&mut self.rng);
                let length = self.rng.below(4000) as usize;
                *block = (start.0, (start + length).min(parts.snd_max + 1).0);
            }
        }
        let mut flags = Flags::ACK;
        let is_handshake = parts.state == State::SynSent;
        for (flag, chance) in [
            (Flags::SYN, if is_handshake { 0.8 } else { 0.01 }),
            (Flags::FIN, 0.04),
            (Flags::RST, 0.004),
            (Flags::PSH, 0.3),
            (Flags::URG, 0.05),
        ] {
            if self.rng.chance(chance) {
                flags = flags | flag;
            }
        }
        if is_handshake && self.rng.chance(0.2) {
            flags = Flags::SYN;
        }
        let header = Header {
            seq,
            ack: ack.0,
            flags,
            window: self.pick(&[0, 1, 500, 5000, 65535, 65535]),
            urgent: self.rng.below(3000) as u16,
            options,
            ..Header::default()
        };
        let length = self.pick(&[0, 0, 0, 1, 100, 1400, 5000]);
        segment(header, length)
    }

    /// Something happens.
    fn step(&mut self) {
        let now = self.now;
        let out = &mut Wire {
            is_full: self.rng.chance(0.1),
        };
        let connection = &mut self.connection;
        match self.rng.below(25) {
            0..=9 => {
                let segment = self.segment();
                self.connection.input(now, &segment, out);
            }
            10..=12 => self.now = now + Duration::from_micros(self.rng.below(50_000)),
            13..=15 => {
                // The time of one that is damaged may be near the end of the clock,
                // after which nothing comes.
                let soon = |at: &Instant| at.nanos() < 1 << 62;
                if let Some(at) = connection.deadline().filter(soon) {
                    self.now = now.max(at);
                    // What goes out once a cork's time is up can have the timeout
                    // of older data be due as well. No timer goes off for ever.
                    for _ in 0..2 {
                        connection.on_timer(self.now, out);
                    }
                    let left = connection.deadline().filter(|&at| at <= self.now);
                    assert_eq!(left, None, "a timer that is still due");
                }
            }
            16..=18 if connection.can_send() => {
                let data = vec![7; self.rng.below(20_000) as usize];
                let taken = connection.write(&data, self.rng.chance(0.2));
                if taken > 0 && self.rng.chance(0.1) {
                    connection.mark_urgent();
                }
                connection.output(now, out);
            }
            19 | 20 => {
                while connection.read(3000).is_some() {}
                if connection.answer_read() {
                    connection.output(now, out);
                }
            }
            21 => match self.rng.below(12) {
                0 => {
                    connection.close(now, out);
                }
                1 => {
                    connection.shutdown();
                    connection.output(now, out);
                }
                2 => {
                    let una = parts_of(connection, now).snd_una;
                    connection.path_mtu(una, 600 + self.rng.below(900) as usize);
                    connection.output(now, out);
                }
                3 => connection.config.receive_buffer = 2304 << self.rng.below(8),
                4 => connection.config.cork ^= true,
                5 => connection.quick_ack(self.rng.chance(0.5)),
                6 => {
                    connection.config.keepalive ^= true;
                    connection.keepalive_changed(now);
                }
                7 => connection.is_short ^= true,
                _ => {}
            },
            22 if connection.is_up_to_date() => {
                connection.handed_over(now, 1 + self.rng.below(9000) as usize);
            }
            23 if connection.state() == State::Established => {
                let parts = parts_of(connection, now);
                if parts.receive.ahead.is_empty() {
                    let bytes = vec![7; 1 + self.rng.below(9000) as usize];
                    connection.take_over(now, Bytes::from_vec(bytes));
                }
            }
            24 if self.rng.chance(0.2) => {
                self.now = now + Duration::from_micros(self.rng.below(20_000_000));
                connection.resume(now, self.now, out);
            }
            _ => {}
        }
    }
}

/// Takes packets, and has no room for more behind them at times.
struct Wire {
    is_full: bool,
}

impl Output for Wire {
    fn send(&mut self, _: Packet) {}

    fn has_room(&mut self, _: impl FnOnce() -> usize) -> bool {
        !self.is_full
    }
}

fn segment(header: Header, length: usize) -> Segment {
    Segment {
        header,
        payload: Payload::from_bytes(Bytes::from_vec(vec![7; length])),
        size: None,
    }
}

#[test]
fn whatever_a_peer_does() {
    let mut seen = BTreeMap::new();
    for seed in 0..4000 {
        let mut wild = Wild::new(seed);
        for step in 0..150 {
            wild.step();
            let parts = parts_of(&wild.connection, wild.now);
            let state = parts.state;
            for (what, is_so) in oddities(&parts) {
                *seen.entry(what).or_insert(0) += usize::from(is_so);
            }
            *seen.entry(format!("{state:?}")).or_insert(0) += 1;
            let made = Connection::from_parts(&mut parts.clone())
                .unwrap_or_else(|wrong| panic!("seed {seed}, step {step}: {wrong}: {parts:#?}"));
            assert_eq!(parts_of(&made, wild.now), parts);
            wild.connection = made;
            if wild.connection.is_over() {
                let waiting = wild.connection.waiting(wild.now).parts(wild.now);
                let made = Waiting::from_parts(waiting.clone())
                    .unwrap_or_else(|wrong| panic!("seed {seed}, step {step}: {wrong}"));
                assert_eq!(made.parts(wild.now), waiting);
            }
            if state == State::Closed {
                break;
            }
        }
    }
    assert!(seen.values().all(|&times| times > 0), "{seen:?}");
    assert_eq!(seen.len(), 10 + 16);
}

/// What a connection rarely is, and whether this one is it.
fn oddities(parts: &Parts) -> [(String, bool); 16] {
    let Parts {
        flight, receive, ..
    } = parts;
    let is_open = parts.state.synchronized();
    [
        ("sacked", !flight.sacked.is_empty()),
        ("lost", !flight.lost.is_empty()),
        ("sent again", !flight.repeats.is_empty()),
        ("looks for losses", flight.look_at.is_some()),
        ("recovery", parts.recovery.is_some()),
        ("timeout", parts.loss),
        ("probe", parts.probe != Probe::None),
        ("shut window over data", parts.persist_at.is_some()),
        ("urgent byte out", parts.urgent_out.is_some()),
        ("urgent byte in", parts.urgent_in.is_some()),
        ("gap", !receive.ahead.is_empty()),
        (
            "data past the FIN",
            parts.fin_received && !receive.ahead.is_empty(),
        ),
        (
            "a FIN before data",
            is_open && parts.fin_ahead.is_some_and(|at| at < parts.rcv_nxt),
        ),
        (
            "more than was offered",
            is_open && parts.rcv_adv < parts.rcv_nxt,
        ),
        ("FIN alone", is_open && parts.snd_una > parts.snd_end),
        ("orphan", is_open && parts.orphaned),
    ]
    .map(|(what, is_so)| (what.into(), is_so))
}

/// A part, or one that consists of others.
trait Part {
    /// Calls `visit` for each number in it with what changes that.
    fn each(&mut self, name: &str, visit: &mut Visit<'_>);
}

/// Takes the name of a number, and what makes another of it for any given one.
type Visit<'a> = dyn FnMut(&str, &mut dyn FnMut(u64)) + 'a;

/// Another number than `old`: near it, at the edge of what fits, a power of
/// two, or any.
fn other(old: u64, given: u64) -> u64 {
    let (style, given) = (given % 5, given / 5);
    match style {
        0 => old.wrapping_add(1 + given % 3),
        1 => old.wrapping_sub(1 + given % 3),
        2 => [0, 1, u64::MAX, u32::MAX.into(), i32::MAX as u64][given as usize % 5],
        3 => 1 << (given % 64),
        _ => given.wrapping_mul(0x9e37_79b9_7f4a_7c15),
    }
}

macro_rules! numbers {
    ($($kind:ty: $old:expr, $new:expr;)*) => {$(
        impl Part for $kind {
            fn each(&mut self, name: &str, visit: &mut Visit<'_>) {
                visit(name, &mut |given| *self = $new(other($old(*self), given)));
            }
        }
    )*};
}

numbers! {
    u8: u64::from, |new| new as u8;
    u32: u64::from, |new| new as u32;
    u64: u64::from, |new| new;
    usize: |old| old as u64, |new| new as usize;
    Wrapping<u32>: |old: Wrapping<u32>| old.0.into(), |new| Wrapping(new as u32);
    Seq: |old: Seq| old.0.into(), |new| Seq(new as u32);
    Instant: Instant::nanos, Instant::from_nanos;
    Duration: |old: Duration| old.as_nanos() as u64, Duration::from_nanos;
    bool: u64::from, |new| new % 2 == 1;
}

macro_rules! one_of {
    ($($kind:ty: $($value:expr),*;)*) => {$(
        impl Part for $kind {
            fn each(&mut self, name: &str, visit: &mut Visit<'_>) {
                let all = [$($value),*];
                visit(name, &mut |given| *self = all[given as usize % all.len()]);
            }
        }
    )*};
}

one_of! {
    State: State::SynSent, State::SynReceived, State::Established, State::FinWait1,
        State::FinWait2, State::CloseWait, State::Closing, State::LastAck, State::TimeWait,
        State::Closed;
    Probe: Probe::None, Probe::New, Probe::Repeat, Probe::Needless;
    Error: Error::Refused, Error::Reset, Error::Broken, Error::TimedOut, Error::NoRoute,
        Error::NoHost, Error::Forbidden;
    SocketAddr: LOCAL.parse().unwrap(), "[2001:db8::1]:80".parse().unwrap(),
        "192.0.2.9:0".parse().unwrap();
}

/// One that is missing or that there is none of.
trait Usual {
    fn usual() -> Self;
}

macro_rules! usual {
    ($($kind:ty: $value:expr;)*) => {$(
        impl Usual for $kind {
            fn usual() -> Self {
                $value
            }
        }
    )*};
}

usual! {
    u32: 1000;
    Seq: Seq(1);
    Instant: Instant::from_nanos(1_000_000_000_000);
    Duration: Duration::from_millis(10);
    Error: Error::Reset;
    Newest: Newest {
        at: Instant(5),
        acked: Instant(7),
        end: Seq(9),
        is_repeat: false,
    };
}

impl<T: Usual, U: Usual> Usual for (T, U) {
    fn usual() -> Self {
        (T::usual(), U::usual())
    }
}

impl<T: Part + Usual> Part for Option<T> {
    fn each(&mut self, name: &str, visit: &mut Visit<'_>) {
        if let Some(part) = self {
            part.each(name, visit);
        }
        visit(name, &mut |_| {
            *self = match self {
                Some(_) => None,
                None => Some(T::usual()),
            }
        });
    }
}

impl<T: Part, U: Part> Part for (T, U) {
    fn each(&mut self, name: &str, visit: &mut Visit<'_>) {
        self.0.each(name, visit);
        self.1.each(name, visit);
    }
}

impl<T: Part + Clone> Part for Vec<T> {
    fn each(&mut self, name: &str, visit: &mut Visit<'_>) {
        for part in self.iter_mut().take(3) {
            part.each(name, visit);
        }
        if !self.is_empty() {
            visit(name, &mut |given| {
                let last = self.len() - 1;
                match given % 4 {
                    0 => self.truncate(last),
                    1 => self.push(self[last].clone()),
                    2 => self.swap(0, last),
                    _ => self.clear(),
                }
            });
        }
    }
}

impl Part for Bytes {
    fn each(&mut self, name: &str, visit: &mut Visit<'_>) {
        visit(name, &mut |given| {
            *self = Bytes::from_vec(vec![7; [0, self.len() + 1][given as usize % 2]])
        });
    }
}

/// Goes through every field, so that none is forgotten.
macro_rules! consists {
    ($($kind:ident { $($field:ident,)* })*) => {$(
        impl Part for $kind {
            fn each(&mut self, name: &str, visit: &mut Visit<'_>) {
                let $kind { $($field,)* } = self;
                $($field.each(&format!("{name}.{}", stringify!($field)), visit);)*
            }
        }
    )*};
}

consists! {
    Parts {
        at, config, local, remote, state, ended, error, iss, snd_una, snd_nxt, snd_max, snd_end,
        urgent_out, urgent_in, urgent_read, snd_wnd, max_snd_wnd, short_end, snd_wl1, snd_wscale,
        fin_wanted, hold, irs, rcv_nxt, rcv_acked, rcv_adv, rcv_wscale, fin_received, fin_ahead,
        mss, adv_mss, rcv_mss, timestamps, peer_clock, ts_offset, sack, came_again, cwnd,
        ssthresh, recovery, loss, undo, repeats_now, dupacks, srtt, rttvar, rtt_sample, backoff,
        retries, repeats_since, rto_at, probes_then, probe, probe_end, unacked_since, ack_at,
        persist_at, keepalive_at, close_at, cork_at, persist_probes, unanswered_probes,
        objected_at, keepalive_probes, last_heard, ack_now, acks, orphaned, is_seen, stats, send,
        receive, flight,
    }
    Config {
        mtu, advmss, max_segment, send_buffer, receive_buffer, nodelay, cork, keepalive,
        keep_idle, keep_interval, keep_count, syn_retries, orphan_retries, user_timeout, linger2,
        quick_ack, low_water, ttl, tos, offload, segment_limit,
    }
    PeerClock { recent, taken_at, }
    Undo { cwnd, ssthresh, una, repeated, }
    Acks { owed, patience, came, quick, takes_turns, ends, gap, held_back, held_until, }
    Stats {
        segs_in, segs_out, data_segs_in, data_segs_out, retransmitted, total_retrans,
        bytes_acked, bytes_received, bytes_sent, bytes_retrans, last_data_sent,
        last_data_received, last_ack_received,
    }
    ReceiveParts { ready, ahead, dropped, latest, }
    FlightParts {
        una, end, last_begins, records, sacked, lost, repeats, judged, newest, min_rtt, look_at,
        is_reordered, lateness, lateness_until, careful, repeated,
    }
    Record { end, is_repeat, is_shared, at, }
    Repeat { start, end, at, }
    Newest { at, acked, end, is_repeat, }
}

/// How many numbers `parts` have.
fn count(parts: &mut Parts) -> usize {
    let mut count = 0;
    parts.each("", &mut |_, _| count += 1);
    count
}

/// Makes the number at `index` another one, and returns its name.
fn change(parts: &mut Parts, index: usize, given: u64) -> String {
    let mut found = String::new();
    let mut at = 0;
    parts.each("", &mut |name, set| {
        if at == index {
            set(given);
            found = name.into();
        }
        at += 1;
    });
    found
}

/// Has a peer and a program go on with a connection that is not as it was, for
/// about a quarter of an hour. That neither panics nor stands still.
fn go_on(parts: &Parts, mut connection: Connection, seed: u64) {
    let mut wild = Rng::new(seed);
    let mut now = parts.at;
    let mut out = Vec::<Packet>::new();
    connection.output(now, &mut out);
    for _ in 0..30 {
        let mut turns = 0;
        while let Some(at) = connection.deadline().filter(|&at| at <= now) {
            connection.on_timer(now, &mut out);
            turns += 1;
            assert!(
                turns < 20,
                "a timer for {at:?} goes off at {now:?} again: {parts:#?}"
            );
        }
        assert!(out.len() < 100_000);
        let mut wanted = Wild {
            rng: Rng::new(wild.next()),
            now,
            connection,
        };
        for _ in 0..3 {
            wanted.step();
        }
        (now, connection) = (wanted.now, wanted.connection);
        out.clear();
        if let Some(at) = connection.deadline() {
            now = now.max(at.min(now + Duration::from_secs(30)));
        }
        let _ = connection.info(now);
    }
}

/// Connections that much happened to.
fn samples(count: usize) -> Vec<Parts> {
    let mut samples = Vec::new();
    for seed in 0.. {
        let mut wild = Wild::new(seed);
        for _ in 0..20 + seed % 60 {
            wild.step();
        }
        let parts = parts_of(&wild.connection, wild.now);
        let is_rare = parts.state != State::Established || !parts.flight.records.is_empty();
        if is_rare {
            samples.push(parts);
        }
        if samples.len() == count {
            break;
        }
    }
    samples
}

/// The parts that may have any value. It cannot be told from the right one, or
/// has the connection be slower, or count wrongly.
const HARMLESS: &str = "
    ack_now acks.owed acks.takes_turns adv_mss backoff came_again
    config.advmss config.cork config.keep_count config.keep_idle
    config.keepalive config.linger2 config.low_water
    config.max_segment config.nodelay config.offload config.orphan_retries
    config.quick_ack config.syn_retries config.tos config.ttl
    config.user_timeout dupacks ended error fin_ahead flight.careful
    flight.is_reordered flight.lateness flight.lateness_until flight.look_at
    flight.newest flight.newest.end flight.newest.is_repeat
    flight.records.is_repeat flight.records.is_shared flight.repeats hold irs
    is_seen keepalive_probes peer_clock.recent persist_probes probe
    probe_end probes_then rcv_acked rcv_adv rcv_mss receive.dropped
    receive.latest repeats_now retries rttvar sack short_end snd_wl1
    stats.data_segs_in stats.data_segs_out stats.retransmitted stats.segs_in
    stats.segs_out stats.total_retrans ts_offset unanswered_probes undo.cwnd
    undo.repeated undo.ssthresh undo.una urgent_in urgent_read
";

/// Runs `test` for each of `all` on a few threads, and returns what it did.
fn on_threads<T: Sync, U: Send>(all: &[T], test: impl Fn(usize, &T) -> U + Sync) -> Vec<U> {
    const THREADS: usize = 6;
    let next = AtomicUsize::new(0);
    let run = || {
        let mut done = Vec::new();
        loop {
            let index = next.fetch_add(1, Ordering::Relaxed);
            let Some(one) = all.get(index) else {
                return done;
            };
            done.push(test(index, one));
        }
    };
    thread::scope(|scope| {
        let threads = [(); THREADS].map(|()| scope.spawn(run));
        let done = threads.map(|thread| thread.join().unwrap());
        done.into_iter().flatten().collect()
    })
}

/// Each number is made wrong in turn. Either it is refused, or it does no harm.
#[test]
fn each_part_wrong() {
    let refused = on_threads(&samples(150), |seed, sample| {
        let mut refused = BTreeMap::new();
        for index in 0..count(&mut sample.clone()) {
            for given in 0..25 {
                let mut parts = sample.clone();
                let name = change(&mut parts, index, given);
                let wrong = match Connection::from_parts(&mut parts.clone()) {
                    Ok(connection) => {
                        go_on(&parts, connection, seed as u64);
                        false
                    }
                    Err(_) => true,
                };
                *refused.entry(name).or_insert(false) |= wrong;
            }
        }
        refused
    });
    let mut all = BTreeMap::new();
    for (name, wrong) in refused.into_iter().flatten() {
        *all.entry(name).or_insert(false) |= wrong;
    }
    let never = all.iter().filter(|(_, &wrong)| !wrong);
    let never: Vec<&str> = never.map(|(name, _)| &name[1..]).collect();
    let harmless: Vec<&str> = HARMLESS.split_whitespace().collect();
    assert_eq!(never, harmless);
}

/// Several numbers are wrong at once.
#[test]
fn damaged_parts() {
    const ROUNDS: usize = 100_000;
    let samples = samples(500);
    let refused = on_threads(&samples, |seed, sample| {
        let mut rng = Rng::new(seed as u64);
        let numbers = count(&mut sample.clone());
        let is_refused = |_: &usize| {
            let mut parts = sample.clone();
            for _ in 0..=rng.below(3) {
                change(&mut parts, rng.below(numbers as u64) as usize, rng.next());
            }
            match Connection::from_parts(&mut parts.clone()) {
                Ok(connection) => {
                    assert_eq!(parts_of(&connection, parts.at), parts);
                    go_on(&parts, connection, rng.next());
                    false
                }
                Err(_) => true,
            }
        };
        (0..ROUNDS / samples.len()).filter(is_refused).count()
    });
    let refused: usize = refused.iter().sum();
    assert!(
        (ROUNDS / 10..ROUNDS * 9 / 10).contains(&refused),
        "{refused}"
    );
}
