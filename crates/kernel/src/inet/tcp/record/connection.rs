//! What the connections of [`net`] consist of, as the record has it, and back.
//!
//! The patterns here name every field and have no `..`: whoever adds one has
//! to say where it is in a record.

use alloc::vec::Vec;
use core::{mem, num::Wrapping, time::Duration};

use handover::{
    parts::{
        TcpAgreed, TcpAnswers, TcpChoices, TcpClock, TcpConnection, TcpCounts, TcpEnds, TcpError,
        TcpFlight, TcpMarks, TcpNewest, TcpPace, TcpPiece, TcpProbe, TcpReceiving, TcpRepeat,
        TcpSample, TcpSending, TcpSent, TcpSettings, TcpStage, TcpState, TcpStretch, TcpTimers,
        TcpUndo,
    },
    waiting::{Reader, PART},
    Why,
};
use net::{
    tcp::{
        parts::{
            Acks, FlightParts, Newest, Parts, PeerClock, Probe, ReceiveParts, Record, Repeat,
            Stats, Undo,
        },
        Config, Error, Seq, State,
    },
    Bytes, Instant,
};

use crate::{
    inet::record::{address, address_again},
    kexec::memory::{buffer_of, list_of, make_room},
    time::nanos,
};

/// What the kernel knows of a connection besides.
pub struct Around {
    pub socket: u32,
    pub stage: TcpStage,
    pub marks: TcpMarks,
    pub found_at: Option<TcpEnds>,
}

/// The bytes of a connection: those to send, those to read, and the pieces past
/// a gap.
pub struct Queues {
    pub to_send: Vec<Bytes>,
    pub to_read: Vec<Bytes>,
    pub ahead: Vec<Bytes>,
}

impl Queues {
    /// In the order in which a record has them.
    pub fn pieces(&self) -> impl Iterator<Item = &Bytes> {
        let read = self.to_read.iter().chain(&self.ahead);
        self.to_send.iter().chain(read)
    }

    /// Those of `left`, which are the next of `bytes`.
    pub fn arrived(left: &TcpConnection, bytes: &mut Reader<'_>) -> Result<Self, Why> {
        let to_send = taken(bytes, left.sending.queued)?;
        let to_read = taken(bytes, left.receiving.ready)?;
        let mut ahead = list(left.receiving.ahead.len())?;
        for piece in &left.receiving.ahead {
            ahead.push(buffer_of(bytes, piece.len as usize)?);
        }
        Ok(Self {
            to_send,
            to_read,
            ahead,
        })
    }
}

/// The next `len` of `bytes`, in pieces of no more than a part.
fn taken(bytes: &mut Reader<'_>, len: u32) -> Result<Vec<Bytes>, Why> {
    let mut left = len as usize;
    let mut pieces = list(left.div_ceil(PART))?;
    while left != 0 {
        let count = left.min(PART);
        pieces.push(buffer_of(bytes, count)?);
        left -= count;
    }
    Ok(pieces)
}

fn list<T>(count: usize) -> Result<Vec<T>, Why> {
    list_of(count).map_err(|_| Why::NoMemory)
}

/// The same choices by their names here and in a record.
macro_rules! named_alike {
    ($($here:ident as $there:ident: $to:ident, $back:ident { $($name:ident),* })*) => {$(
        fn $to(here: $here) -> $there {
            match here {
                $($here::$name => $there::$name,)*
            }
        }

        fn $back(there: &$there) -> $here {
            match there {
                $($there::$name => $here::$name,)*
            }
        }
    )*};
}

named_alike! {
    State as TcpState: state, state_again {
        Established, SynSent, SynReceived, FinWait1, FinWait2, TimeWait, Closed,
        CloseWait, LastAck, Closing
    }
    Error as TcpError: error, error_again {
        Refused, Reset, Broken, TimedOut, NoRoute, NoHost, Forbidden
    }
    Probe as TcpProbe: probe, probe_again { None, New, Repeat, Needless }
}

const TOO_MANY: Why = Why::Value("more than a connection has");

/// `count` as a record has it.
fn short(count: usize) -> Result<u32, Why> {
    u32::try_from(count).map_err(|_| TOO_MANY)
}

fn listed<T, L>(items: Vec<T>, each: impl FnMut(T) -> L) -> Result<Vec<L>, Why> {
    let mut all = list(items.len())?;
    all.extend(items.into_iter().map(each));
    Ok(all)
}

fn time(at: Instant) -> u64 {
    at.nanos()
}

fn stretch((start, end): (Seq, Seq)) -> TcpStretch {
    TcpStretch {
        start: start.0,
        end: end.0,
    }
}

fn stretch_again(left: &TcpStretch) -> (Seq, Seq) {
    let TcpStretch { start, end } = *left;
    (Seq(start), Seq(end))
}

pub fn clock(clock: PeerClock) -> TcpClock {
    let PeerClock { recent, taken_at } = clock;
    TcpClock {
        recent,
        taken_at: time(taken_at),
    }
}

pub fn clock_again(left: &TcpClock) -> PeerClock {
    let TcpClock { recent, taken_at } = *left;
    PeerClock {
        recent,
        taken_at: Instant(taken_at),
    }
}

/// The marks of what is on.
fn marks(all: impl IntoIterator<Item = (bool, TcpMarks)>) -> TcpMarks {
    let on = all.into_iter().filter(|(is_on, _)| *is_on);
    on.fold(TcpMarks::default(), |marks, (_, mark)| marks.with(mark))
}

fn settings(config: Config) -> Result<TcpSettings, Why> {
    let Config {
        mtu,
        advmss,
        max_segment,
        send_buffer,
        receive_buffer,
        nodelay,
        cork,
        keepalive,
        keep_idle,
        keep_interval,
        keep_count,
        syn_retries,
        orphan_retries,
        user_timeout,
        linger2,
        quick_ack,
        low_water,
        ttl,
        tos,
        offload,
        segment_limit,
    } = config;
    let mut marks = TcpChoices::default();
    for (is_on, mark) in [
        (nodelay, TcpChoices::NO_DELAY),
        (cork, TcpChoices::CORK),
        (keepalive, TcpChoices::KEEP_ALIVE),
        (quick_ack, TcpChoices::QUICK_ACK),
        (offload, TcpChoices::OFFLOAD),
    ] {
        if is_on {
            marks = marks.with(mark);
        }
    }
    Ok(TcpSettings {
        mtu: short(mtu)?,
        offered_size: advmss,
        max_segment,
        buffers: [short(send_buffer)?, short(receive_buffer)?],
        marks,
        keep_times: [keep_idle, keep_interval].map(nanos),
        keep_count,
        syn_retries,
        orphan_retries,
        user_timeout: nanos(user_timeout),
        linger2: linger2.map(nanos),
        low_water,
        hops: ttl,
        type_of_service: tos,
        most_in_packet: segment_limit,
    })
}

fn settings_again(left: &TcpSettings) -> Config {
    let TcpSettings {
        mtu,
        offered_size,
        max_segment,
        buffers: [send_buffer, receive_buffer],
        marks,
        keep_times,
        keep_count,
        syn_retries,
        orphan_retries,
        user_timeout,
        linger2,
        low_water,
        hops,
        type_of_service,
        most_in_packet,
    } = *left;
    let [keep_idle, keep_interval] = keep_times.map(Duration::from_nanos);
    Config {
        mtu: mtu as usize,
        advmss: offered_size,
        max_segment,
        send_buffer: send_buffer as usize,
        receive_buffer: receive_buffer as usize,
        nodelay: marks.contains(TcpChoices::NO_DELAY),
        cork: marks.contains(TcpChoices::CORK),
        keepalive: marks.contains(TcpChoices::KEEP_ALIVE),
        keep_idle,
        keep_interval,
        keep_count,
        syn_retries,
        orphan_retries,
        user_timeout: Duration::from_nanos(user_timeout),
        linger2: linger2.map(Duration::from_nanos),
        quick_ack: marks.contains(TcpChoices::QUICK_ACK),
        low_water,
        ttl: hops,
        tos: type_of_service,
        offload: marks.contains(TcpChoices::OFFLOAD),
        segment_limit: most_in_packet,
    }
}

#[inline(never)]
fn flight(parts: FlightParts) -> Result<TcpFlight, Why> {
    let FlightParts {
        una,
        end,
        last_begins,
        records,
        sacked,
        lost,
        repeats,
        judged,
        newest,
        min_rtt,
        look_at,
        is_reordered,
        lateness,
        lateness_until,
        careful,
        repeated,
    } = parts;
    let sent = |record: Record| {
        let Record {
            end,
            is_repeat,
            is_shared,
            at,
        } = record;
        TcpSent {
            end: end.0,
            at: time(at),
            is_repeat,
            is_shared,
        }
    };
    let again = |repeat: Repeat| {
        let Repeat { start, end, at } = repeat;
        TcpRepeat {
            start: start.0,
            end: end.0,
            at: time(at),
        }
    };
    let newest = newest.map(|newest| {
        let Newest {
            at,
            acked,
            end,
            is_repeat,
        } = newest;
        TcpNewest {
            end: end.0,
            at: time(at),
            acknowledged_at: time(acked),
            is_repeat,
        }
    });
    Ok(TcpFlight {
        first: una.0,
        end: end.0,
        sent: listed(records, sent)?,
        last_begins: last_begins.0,
        arrived: listed(sacked, stretch)?,
        lost: listed(lost, stretch)?,
        repeats: listed(repeats, again)?,
        judged: judged.0,
        newest,
        least_round_trip: min_rtt.map(|(rtt, at)| [nanos(rtt), time(at)]),
        look_at: look_at.map(time),
        is_reordered,
        lateness,
        lateness_until: lateness_until.0,
        careful,
        repeated: repeated as u64,
    })
}

fn flight_again(left: &TcpFlight) -> Result<FlightParts, Why> {
    let TcpFlight {
        first,
        end,
        sent,
        last_begins,
        arrived,
        lost,
        repeats,
        judged,
        newest,
        least_round_trip,
        look_at,
        is_reordered,
        lateness,
        lateness_until,
        careful,
        repeated,
    } = left;
    let record = |sent: &TcpSent| {
        let TcpSent {
            end,
            at,
            is_repeat,
            is_shared,
        } = *sent;
        Record {
            end: Seq(end),
            is_repeat,
            is_shared,
            at: Instant(at),
        }
    };
    let repeat = |again: &TcpRepeat| {
        let TcpRepeat { start, end, at } = *again;
        Repeat {
            start: Seq(start),
            end: Seq(end),
            at: Instant(at),
        }
    };
    let newest = newest.as_ref().map(|newest| {
        let TcpNewest {
            end,
            at,
            acknowledged_at,
            is_repeat,
        } = *newest;
        Newest {
            at: Instant(at),
            acked: Instant(acknowledged_at),
            end: Seq(end),
            is_repeat,
        }
    });
    Ok(FlightParts {
        una: Seq(*first),
        end: Seq(*end),
        last_begins: Seq(*last_begins),
        records: again(sent, record)?,
        sacked: again(arrived, stretch_again)?,
        lost: again(lost, stretch_again)?,
        repeats: again(repeats, repeat)?,
        judged: Seq(*judged),
        newest,
        min_rtt: least_round_trip.map(|[rtt, at]| (Duration::from_nanos(rtt), Instant(at))),
        look_at: look_at.map(Instant),
        is_reordered: *is_reordered,
        lateness: *lateness,
        lateness_until: Seq(*lateness_until),
        careful: *careful,
        repeated: *repeated as usize,
    })
}

fn again<L, T>(left: &[L], each: impl FnMut(&L) -> T) -> Result<Vec<T>, Why> {
    let mut all = list(left.len())?;
    all.extend(left.iter().map(each));
    Ok(all)
}

/// Adds the section of the connection in `from`, if there is one, to `all`, and
/// returns its bytes, which go elsewhere. It takes and leaves it where it lies,
/// as a connection is large for the stack of the thread that leaves this kernel.
pub fn recorded(
    from: &mut Vec<Parts>,
    around: Around,
    all: &mut Vec<TcpConnection>,
) -> Result<Option<Queues>, Why> {
    let Some(parts) = from.last_mut() else {
        return Ok(None);
    };
    let flight = flight(mem::take(&mut parts.flight))?;
    let ahead = mem::take(&mut parts.receive.ahead);
    let mut pieces = list(ahead.len())?;
    let mut past_gap = list(ahead.len())?;
    for (start, bytes) in ahead {
        pieces.push(TcpPiece {
            start: start.0,
            len: short(bytes.len())?,
        });
        past_gap.push(bytes);
    }
    make_room(all, 1).map_err(|_| Why::NoMemory)?;
    let queues = Queues {
        to_send: mem::take(&mut parts.send),
        to_read: mem::take(&mut parts.receive.ready),
        ahead: past_gap,
    };
    put(parts, around, (flight, pieces), &queues, all)?;
    from.clear();
    Ok(Some(queues))
}

/// Adds the section of the connection that consists of `parts` to `all`, which
/// has room. The lists of the section come in, and the bytes in `queues`.
///
/// It needs much of the stack itself, so it calls nothing that does as well.
#[inline(never)]
fn put(
    parts: &Parts,
    around: Around,
    (flight, pieces): (TcpFlight, Vec<TcpPiece>),
    queues: &Queues,
    all: &mut Vec<TcpConnection>,
) -> Result<(), Why> {
    let Around {
        socket,
        stage,
        marks: others,
        found_at,
    } = around;
    let Parts {
        at,
        config,
        local,
        remote,
        state: own_state,
        ended,
        error: own_error,
        iss,
        snd_una,
        snd_nxt,
        snd_max,
        snd_end,
        urgent_out,
        urgent_in,
        urgent_read,
        snd_wnd,
        max_snd_wnd,
        short_end,
        snd_wl1,
        snd_wscale,
        fin_wanted,
        hold,
        irs,
        rcv_nxt,
        rcv_acked,
        rcv_adv,
        rcv_wscale,
        fin_received,
        fin_ahead,
        mss,
        adv_mss,
        rcv_mss,
        timestamps,
        peer_clock,
        ts_offset,
        sack,
        came_again,
        cwnd,
        ssthresh,
        recovery,
        loss,
        undo,
        repeats_now,
        dupacks,
        srtt,
        rttvar,
        rtt_sample,
        backoff,
        retries,
        repeats_since,
        rto_at,
        probes_then,
        probe: own_probe,
        probe_end,
        unacked_since,
        ack_at,
        persist_at,
        keepalive_at,
        close_at,
        cork_at,
        persist_probes,
        unanswered_probes,
        objected_at,
        keepalive_probes,
        last_heard,
        ack_now,
        acks,
        orphaned,
        is_seen,
        stats,
        // [`recorded`] took these.
        send: _,
        flight: _,
        receive:
            ReceiveParts {
                ready: _,
                ahead: _,
                dropped,
                latest,
            },
    } = *parts;
    let Undo {
        cwnd: undo_window,
        ssthresh: undo_threshold,
        una: undo_first,
        repeated: undo_repeated,
    } = undo;
    let Acks {
        owed,
        patience,
        came,
        quick,
        takes_turns,
        ends,
        gap: (gap, times_at_gap),
        held_back,
        held_until,
    } = acks;
    let Stats {
        segs_in,
        segs_out,
        data_segs_in,
        data_segs_out,
        retransmitted,
        total_retrans,
        bytes_acked,
        bytes_received,
        bytes_sent,
        bytes_retrans,
        last_data_sent,
        last_data_received,
        last_ack_received,
    } = stats;
    let len = |pieces: &[Bytes]| short(pieces.iter().map(Bytes::len).sum());
    let (queued, to_read) = (len(&queues.to_send)?, len(&queues.to_read)?);
    let marks = marks([
        (true, others),
        (orphaned, TcpMarks::IS_LEFT),
        (fin_wanted, TcpMarks::SENDS_FIN),
        (fin_received, TcpMarks::HAS_FIN),
        (hold, TcpMarks::IS_HELD),
        (urgent_read, TcpMarks::IS_URGENT_READ),
        (dropped, TcpMarks::HAS_DROPPED),
        (is_seen, TcpMarks::IS_SEEN),
        (loss, TcpMarks::IS_TIMED_OUT),
        (repeats_now, TcpMarks::REPEATS_NOW),
        (probes_then, TcpMarks::PROBES_THEN),
        (ack_now, TcpMarks::ANSWERS_NOW),
        (owed, TcpMarks::OWES_ANSWER),
        (takes_turns, TcpMarks::TAKES_TURNS),
    ]);
    all.push(TcpConnection {
        socket,
        stage,
        marks,
        found_at,
        ends: TcpEnds {
            local: address(local),
            remote: address(remote),
        },
        at: time(at),
        state: state(own_state),
        ended: state(ended),
        error: own_error.map(error),
        settings: settings(config)?,
        sending: TcpSending {
            first: iss.0,
            acknowledged: snd_una.0,
            next: snd_nxt.0,
            sent: snd_max.0,
            end: snd_end.0,
            queued,
            urgent: urgent_out.map(|at| at.0),
            window: snd_wnd,
            widest_window: max_snd_wnd,
            window_from: snd_wl1.0,
            window_scale: snd_wscale,
            short_end: short_end.0,
        },
        receiving: TcpReceiving {
            first: irs.0,
            next: rcv_nxt.0,
            acknowledged: rcv_acked.0,
            window_end: rcv_adv.0,
            window_scale: rcv_wscale,
            urgent: urgent_in.map(|at| at.0),
            fin_ahead: fin_ahead.map(|at| at.0),
            ready: to_read,
            ahead: pieces,
            latest: latest.map(|at| at.0),
            came_again: came_again.map(stretch),
        },
        agreed: TcpAgreed {
            segment_size: short(mss)?,
            offered_size: adv_mss,
            largest_size: rcv_mss,
            has_selective: sack,
            has_timestamps: timestamps,
            timestamp_offset: ts_offset,
            peer_clock: clock(peer_clock),
        },
        flight,
        pace: TcpPace {
            window: cwnd as u64,
            threshold: (ssthresh != usize::MAX).then_some(ssthresh as u64),
            recovery: recovery.map(|at| at.0),
            undo: TcpUndo {
                window: undo_window,
                threshold: undo_threshold,
                first: undo_first.0,
                repeated: undo_repeated,
            },
            duplicates: dupacks,
            round_trip: srtt.map(nanos),
            spread: rttvar,
            sample: rtt_sample.map(|(end, at)| TcpSample {
                end: end.0,
                at: time(at),
            }),
        },
        timers: TcpTimers {
            repeat_at: rto_at.map(time),
            backoff,
            retries,
            retries_since: time(repeats_since),
            probe: probe(own_probe),
            probe_end: probe_end.0,
            waits_since: unacked_since.map(time),
            answer_at: ack_at.map(time),
            window_probe_at: persist_at.map(time),
            window_probes: persist_probes,
            unanswered_probes,
            keep_alive_at: keepalive_at.map(time),
            keep_alive_probes: keepalive_probes,
            close_at: close_at.map(time),
            uncork_at: cork_at.map(time),
            objected_at: objected_at.map(time),
            heard_at: time(last_heard),
        },
        answers: TcpAnswers {
            patience,
            came_at: time(came),
            quick,
            ends,
            gap: gap.0,
            times_at_gap,
            held_back,
            held_until: time(held_until),
        },
        counts: TcpCounts {
            segments: [segs_in, segs_out].map(|count| count.0),
            data_segments: [data_segs_in, data_segs_out].map(|count| count.0),
            bytes: [bytes_received, bytes_sent],
            acknowledged_bytes: bytes_acked,
            repeated: [retransmitted, total_retrans].map(|count| count.0),
            repeated_bytes: bytes_retrans,
            last: [last_data_sent, last_data_received, last_ack_received].map(time),
        },
    });
    Ok(())
}

/// What the connection `left` consists of, with the bytes of `queues`.
#[inline(never)]
pub fn parts_again(left: &TcpConnection, queues: Queues) -> Result<Parts, Why> {
    let TcpConnection {
        // The kernel knows of these.
        socket: _,
        stage: _,
        found_at: _,
        marks,
        ends: TcpEnds { local, remote },
        at,
        state: own_state,
        ended,
        error: own_error,
        settings,
        sending,
        receiving,
        agreed,
        flight,
        pace,
        timers,
        answers,
        counts,
    } = left;
    let TcpSending {
        first: iss,
        acknowledged: snd_una,
        next: snd_nxt,
        sent: snd_max,
        end: snd_end,
        // The queue says it.
        queued: _,
        urgent: urgent_out,
        window: snd_wnd,
        widest_window: max_snd_wnd,
        window_from: snd_wl1,
        window_scale: snd_wscale,
        short_end,
    } = *sending;
    let TcpReceiving {
        first: irs,
        next: rcv_nxt,
        acknowledged: rcv_acked,
        window_end: rcv_adv,
        window_scale: rcv_wscale,
        urgent: urgent_in,
        fin_ahead,
        ready: _,
        ahead: pieces,
        latest,
        came_again,
    } = receiving;
    let TcpAgreed {
        segment_size,
        offered_size,
        largest_size,
        has_selective,
        has_timestamps,
        timestamp_offset,
        peer_clock,
    } = agreed;
    let TcpPace {
        window: cwnd,
        threshold,
        recovery,
        undo:
            TcpUndo {
                window: undo_window,
                threshold: undo_threshold,
                first: undo_first,
                repeated: undo_repeated,
            },
        duplicates,
        round_trip,
        spread,
        sample,
    } = pace;
    let TcpTimers {
        repeat_at,
        backoff,
        retries,
        retries_since,
        probe,
        probe_end,
        waits_since,
        answer_at,
        window_probe_at,
        window_probes,
        unanswered_probes,
        keep_alive_at,
        keep_alive_probes,
        close_at,
        uncork_at,
        objected_at,
        heard_at,
    } = timers;
    let TcpAnswers {
        patience,
        came_at,
        quick,
        ends,
        gap,
        times_at_gap,
        held_back,
        held_until,
    } = *answers;
    let TcpCounts {
        segments: [segs_in, segs_out],
        data_segments: [data_segs_in, data_segs_out],
        bytes: [bytes_received, bytes_sent],
        acknowledged_bytes,
        repeated: [retransmitted, total_retrans],
        repeated_bytes,
        last: [last_data_sent, last_data_received, last_ack_received],
    } = *counts;
    let Queues {
        to_send,
        to_read,
        ahead: past_gap,
    } = queues;
    let mut ahead = list(pieces.len())?;
    let starts = pieces.iter().map(|piece| Seq(piece.start));
    ahead.extend(starts.zip(past_gap));
    let is_on = |mark| marks.contains(mark);
    Ok(Parts {
        at: Instant(*at),
        config: settings_again(settings),
        local: address_again(local),
        remote: address_again(remote),
        state: state_again(own_state),
        ended: state_again(ended),
        error: own_error.as_ref().map(error_again),
        iss: Seq(iss),
        snd_una: Seq(snd_una),
        snd_nxt: Seq(snd_nxt),
        snd_max: Seq(snd_max),
        snd_end: Seq(snd_end),
        urgent_out: urgent_out.map(Seq),
        urgent_in: urgent_in.map(Seq),
        urgent_read: is_on(TcpMarks::IS_URGENT_READ),
        snd_wnd,
        max_snd_wnd,
        short_end: Seq(short_end),
        snd_wl1: Seq(snd_wl1),
        snd_wscale,
        fin_wanted: is_on(TcpMarks::SENDS_FIN),
        hold: is_on(TcpMarks::IS_HELD),
        irs: Seq(*irs),
        rcv_nxt: Seq(*rcv_nxt),
        rcv_acked: Seq(*rcv_acked),
        rcv_adv: Seq(*rcv_adv),
        rcv_wscale: *rcv_wscale,
        fin_received: is_on(TcpMarks::HAS_FIN),
        fin_ahead: fin_ahead.map(Seq),
        mss: *segment_size as usize,
        adv_mss: *offered_size,
        rcv_mss: *largest_size,
        timestamps: *has_timestamps,
        peer_clock: clock_again(peer_clock),
        ts_offset: *timestamp_offset,
        sack: *has_selective,
        came_again: came_again.as_ref().map(stretch_again),
        cwnd: *cwnd as usize,
        ssthresh: threshold.map_or(usize::MAX, |bytes| bytes as usize),
        recovery: recovery.map(Seq),
        loss: is_on(TcpMarks::IS_TIMED_OUT),
        undo: Undo {
            cwnd: *undo_window,
            ssthresh: *undo_threshold,
            una: Seq(*undo_first),
            repeated: *undo_repeated,
        },
        repeats_now: is_on(TcpMarks::REPEATS_NOW),
        dupacks: *duplicates,
        srtt: round_trip.map(Duration::from_nanos),
        rttvar: *spread,
        rtt_sample: sample.as_ref().map(|sample| {
            let TcpSample { end, at } = *sample;
            (Seq(end), Instant(at))
        }),
        backoff: *backoff,
        retries: *retries,
        repeats_since: Instant(*retries_since),
        rto_at: repeat_at.map(Instant),
        probes_then: is_on(TcpMarks::PROBES_THEN),
        probe: probe_again(probe),
        probe_end: Seq(*probe_end),
        unacked_since: waits_since.map(Instant),
        ack_at: answer_at.map(Instant),
        persist_at: window_probe_at.map(Instant),
        keepalive_at: keep_alive_at.map(Instant),
        close_at: close_at.map(Instant),
        cork_at: uncork_at.map(Instant),
        persist_probes: *window_probes,
        unanswered_probes: *unanswered_probes,
        objected_at: objected_at.map(Instant),
        keepalive_probes: *keep_alive_probes,
        last_heard: Instant(*heard_at),
        ack_now: is_on(TcpMarks::ANSWERS_NOW),
        acks: Acks {
            owed: is_on(TcpMarks::OWES_ANSWER),
            patience,
            came: Instant(came_at),
            quick,
            takes_turns: is_on(TcpMarks::TAKES_TURNS),
            ends,
            gap: (Seq(gap), times_at_gap),
            held_back,
            held_until: Instant(held_until),
        },
        orphaned: is_on(TcpMarks::IS_LEFT),
        is_seen: is_on(TcpMarks::IS_SEEN),
        stats: Stats {
            segs_in: Wrapping(segs_in),
            segs_out: Wrapping(segs_out),
            data_segs_in: Wrapping(data_segs_in),
            data_segs_out: Wrapping(data_segs_out),
            retransmitted: Wrapping(retransmitted),
            total_retrans: Wrapping(total_retrans),
            bytes_acked: acknowledged_bytes,
            bytes_received,
            bytes_sent,
            bytes_retrans: repeated_bytes,
            last_data_sent: Instant(last_data_sent),
            last_data_received: Instant(last_data_received),
            last_ack_received: Instant(last_ack_received),
        },
        send: to_send,
        receive: ReceiveParts {
            ready: to_read,
            ahead,
            dropped: is_on(TcpMarks::HAS_DROPPED),
            latest: latest.map(Seq),
        },
        flight: flight_again(flight)?,
    })
}
