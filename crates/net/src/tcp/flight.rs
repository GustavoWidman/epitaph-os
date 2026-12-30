//! What is on its way to the peer and what of it is lost, by the time each
//! part was sent: RACK, RFC 8985.
//!
//! Something is lost when what was sent after it arrived and it did not,
//! although it had as long as that took and a little longer for having been
//! overtaken. That holds for what was sent again as well, so a repeated
//! segment that is lost too needs no timeout. What the peer selectively
//! acknowledged tells what arrived.

use alloc::{boxed::Box, collections::VecDeque, vec::Vec};
use core::time::Duration;

use super::{
    parts::{are_in_order, check, is_past, Wrong},
    ranges::Ranges,
    records::{Record, Records},
    room::Room,
    seq::Seq,
};
use crate::time::Instant;

/// The most ranges of selectively acknowledged data that are remembered.
/// Each acknowledgment names those that matter again.
const MAX_SACKED: usize = 512;
/// The most records that a connection keeps room for while nothing is on its way.
const MAX_SPARE: usize = 64;
/// How long the shortest round trip counts, `tcp_min_rtt_wlen` of Linux.
const MIN_RTT_AGE: Duration = Duration::from_secs(300);
/// So many recoveries after a needless one it takes until less time than that
/// one showed is allowed for again, `TCP_RACK_RECOVERY_THRESH` of Linux.
const CAREFUL_RECOVERIES: u8 = 16;
/// What a timer waits at least, `TCP_TIMEOUT_MIN_US` of Linux.
pub const TIMER_SLACK: Duration = Duration::from_millis(2);

/// Data that was sent again.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Repeat {
    pub start: Seq,
    pub end: Seq,
    pub at: Instant,
}

/// The last thing sent of all that arrived.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Newest {
    pub at: Instant,
    /// When its acknowledgment came.
    pub acked: Instant,
    pub end: Seq,
    pub is_repeat: bool,
}

impl Newest {
    fn rtt(&self) -> Duration {
        self.acked.since(self.at)
    }

    /// Where the part of `start..end`, sent at `at`, that went before this
    /// ends, if there is one. What was sent at one time went in order, but
    /// repeats and new data each for themselves.
    fn follows(&self, start: Seq, end: Seq, at: Instant, is_repeat: bool) -> Option<Seq> {
        if at < self.at {
            return Some(end);
        }
        let is_before = at == self.at && is_repeat == self.is_repeat && start < self.end;
        is_before.then(|| end.min(self.end))
    }
}

/// What is known of data past the first that did not arrive.
struct Gaps {
    /// What arrived past `una`.
    sacked: Ranges,
    /// What is to be sent again. Nothing in it is also in `sacked`.
    lost: Ranges,
    /// What was sent again and may be lost once more, in the order it was sent.
    repeats: VecDeque<Repeat>,
}

impl Gaps {
    const fn new() -> Gaps {
        Gaps {
            sacked: Ranges::new(),
            lost: Ranges::new(),
            repeats: VecDeque::new(),
        }
    }
}

static NO_GAPS: Gaps = Gaps::new();

pub struct Flight {
    una: Seq,
    /// The end of what was sent.
    end: Seq,
    /// Where the last of `records` starts, or before that.
    last_begins: Seq,
    /// All from `una` on, in order. Those that are no repeats are in the order
    /// of their times too.
    records: Records,
    /// Most connections never have any, so it takes no room in them.
    gaps: Option<Box<Gaps>>,
    /// Up to where data that was sent once is known to be lost or not.
    judged: Seq,
    newest: Option<Newest>,
    min_rtt: Option<(Duration, Instant)>,
    /// When to look again for what is lost.
    look_at: Option<Instant>,

    /// Segments of this connection were seen to overtake each other.
    is_reordered: bool,
    /// How many quarters of the shortest round trip a segment may be late.
    lateness: u8,
    /// Until this is acknowledged, `lateness` does not grow again.
    lateness_until: Seq,
    careful: u8,
    /// Bytes sent again that the peer did not say it had already.
    repeated: usize,
}

/// What a [`Flight`] has. The meaning of each is there.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FlightParts {
    pub una: Seq,
    pub end: Seq,
    pub last_begins: Seq,
    pub records: Vec<Record>,
    pub sacked: Vec<(Seq, Seq)>,
    pub lost: Vec<(Seq, Seq)>,
    pub repeats: Vec<Repeat>,
    pub judged: Seq,
    pub newest: Option<Newest>,
    pub min_rtt: Option<(Duration, Instant)>,
    pub look_at: Option<Instant>,
    pub is_reordered: bool,
    pub lateness: u8,
    pub lateness_until: Seq,
    pub careful: u8,
    pub repeated: usize,
}

impl Flight {
    pub fn fits(&self, room: &mut Room) -> bool {
        let Gaps {
            sacked,
            lost,
            repeats,
        } = self.gaps();
        let fits = [
            room.records.fits(self.records.len()),
            room.sacked.fits(sacked.as_slice().len()),
            room.lost.fits(lost.as_slice().len()),
            room.repeats.fits(repeats.len()),
        ];
        fits == [true; 4]
    }

    /// What it has, whose lists [fit](Flight::fits).
    pub fn parts(&self, room: &mut Room) -> FlightParts {
        let &Flight {
            una,
            end,
            last_begins,
            ref records,
            gaps: _,
            judged,
            newest,
            min_rtt,
            look_at,
            is_reordered,
            lateness,
            lateness_until,
            careful,
            repeated,
        } = self;
        let Gaps {
            sacked,
            lost,
            repeats,
        } = self.gaps();
        FlightParts {
            una,
            end,
            last_begins,
            records: room.records.take(records.iter().copied()),
            sacked: room.sacked.take(sacked.as_slice().iter().copied()),
            lost: room.lost.take(lost.as_slice().iter().copied()),
            repeats: room.repeats.take(repeats.iter().copied()),
            judged,
            newest,
            min_rtt,
            look_at,
            is_reordered,
            lateness,
            lateness_until,
            careful,
            repeated,
        }
    }

    /// What was on its way at `now`.
    pub fn from_parts(parts: FlightParts, now: Instant) -> Result<Flight, Wrong> {
        /// More than any connection sends again.
        const MOST_REPEATED: usize = 1 << 48;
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
        let is_sent = |seq: Seq| una <= seq && seq <= end;
        check(una <= end, "end of what was sent")?;
        let mut start = una;
        let stretches = records.iter().map(|record| {
            let from = core::mem::replace(&mut start, record.end);
            (from, record.end.since(from))
        });
        let is_right = are_in_order(stretches, (una, end), 0)
            && start == end
            && records.iter().all(|record| is_past(record.at, now))
            && (records.is_empty() || last_begins < end);
        check(is_right, "record of when it was sent")?;
        let ranges = |ranges| Ranges::from_vec(ranges, (una, end));
        let sacked = ranges(sacked).ok_or(Wrong("list of what arrived past a gap"))?;
        let lost = ranges(lost).ok_or(Wrong("list of what is lost"))?;
        let is_apart = |&(from, to): &(Seq, Seq)| sacked.gap(from, to) == Some((from, to));
        check(lost.as_slice().iter().all(is_apart), "list of what is lost")?;
        let is_right = |repeat: &Repeat| {
            repeat.start < repeat.end && repeat.end <= end && is_past(repeat.at, now)
        };
        check(repeats.iter().all(is_right), "list of what was sent again")?;
        // Every round trip was timed by the clock that `now` is of.
        let is_right = is_sent(judged)
            && newest.is_none_or(|newest| newest.at <= newest.acked && is_past(newest.acked, now))
            && min_rtt.is_none_or(|(rtt, at)| rtt <= now.since(Instant(0)) && is_past(at, now))
            && repeated <= MOST_REPEATED;
        check(is_right, "state of its search for losses")?;
        let has_gaps = !(sacked.is_empty() && lost.is_empty() && repeats.is_empty());
        let gaps = has_gaps.then(|| {
            Box::new(Gaps {
                sacked,
                lost,
                repeats: repeats.into(),
            })
        });
        Ok(Flight {
            una,
            end,
            last_begins,
            records: Records::from_vec(records),
            gaps,
            judged,
            newest,
            min_rtt,
            look_at,
            is_reordered,
            lateness,
            lateness_until,
            careful,
            repeated,
        })
    }

    /// The first byte that is not acknowledged, and the end of what was sent.
    pub fn span(&self) -> (Seq, Seq) {
        (self.una, self.end)
    }

    pub fn new(una: Seq) -> Flight {
        Flight {
            una,
            end: una,
            last_begins: una,
            records: Records::default(),
            gaps: None,
            judged: una,
            newest: None,
            min_rtt: None,
            look_at: None,
            is_reordered: false,
            lateness: 1,
            lateness_until: una,
            careful: 0,
            repeated: 0,
        }
    }

    /// Goes on from `una` with nothing on its way.
    pub fn restart(&mut self, una: Seq) {
        debug_assert!(self.records.is_empty());
        self.una = una;
        self.end = una;
        self.judged = una;
        self.lateness_until = una;
    }

    fn gaps(&self) -> &Gaps {
        self.gaps.as_deref().unwrap_or(&NO_GAPS)
    }

    fn gaps_mut(&mut self) -> &mut Gaps {
        self.gaps.get_or_insert_with(|| Box::new(Gaps::new()))
    }

    /// Bytes that are in the network as far as one can tell.
    pub fn in_flight(&self) -> usize {
        let sent = self.end.since(self.una);
        match &self.gaps {
            Some(gaps) => sent - gaps.sacked.bytes() - gaps.lost.bytes(),
            None => sent,
        }
    }

    pub fn sacked(&self) -> usize {
        self.gaps().sacked.bytes()
    }

    pub fn lost(&self) -> usize {
        self.gaps().lost.bytes()
    }

    #[inline]
    pub fn has_lost(&self) -> bool {
        let gaps = self.gaps.as_ref();
        gaps.is_some_and(|gaps| !gaps.lost.is_empty())
    }

    /// The first stretch to send again.
    pub fn next_lost(&self) -> Option<(Seq, Seq)> {
        self.gaps.as_ref()?.lost.first()
    }

    /// Does not look for losses before something more arrives.
    pub fn look_later(&mut self) {
        self.look_at = None;
    }

    pub fn look_at(&self) -> Option<Instant> {
        self.look_at
    }

    #[cfg(test)]
    pub fn is_reordered(&self) -> bool {
        self.is_reordered
    }

    #[cfg(test)]
    pub fn min_rtt(&self) -> Option<Duration> {
        self.min_rtt.map(|(rtt, _)| rtt)
    }

    /// When the first that is not acknowledged was sent.
    pub fn first_sent(&self) -> Option<Instant> {
        self.records.get(0).map(|record| record.at)
    }

    /// Where what was sent last of all data starts.
    pub fn last_start(&self) -> Seq {
        self.start_of(self.records.len().saturating_sub(1))
    }

    /// Bytes past the first that is not acknowledged that were sent again.
    pub fn repeated_ahead(&self) -> usize {
        let mut start = self.una;
        let mut sum = 0;
        for record in (0..).map_while(|index| self.records.get(index)) {
            if record.is_repeat {
                sum += record.end.since(start);
            }
            start = record.end;
        }
        sum
    }

    /// The memory that the records take.
    pub fn memory(&self) -> usize {
        self.records.len() * size_of::<Record>()
    }

    /// Where the record at `index` starts.
    fn start_of(&self, index: usize) -> Seq {
        let before = index.checked_sub(1);
        let before = before.and_then(|before| self.records.get(before));
        before.map_or(self.una, |record| record.end)
    }

    /// Notes that `start..end` was sent, which is new or was lost.
    pub fn sent(&mut self, now: Instant, start: Seq, end: Seq, mss: usize) {
        if start < self.end {
            return self.sent_again(now, start, end);
        }
        self.end = end;
        if let Some(last) = self.records.last_mut() {
            // Many small writes in one tick share a record.
            let is_tick = last.at.millis() == now.millis();
            if is_tick && !last.is_repeat && end.since(self.last_begins) <= mss {
                last.end = end;
                last.at = now;
                last.is_shared = true;
                return;
            }
        }
        self.last_begins = start;
        self.records.push(Record {
            end,
            is_repeat: false,
            is_shared: false,
            at: now,
        });
    }

    fn sent_again(&mut self, now: Instant, start: Seq, end: Seq) {
        let repeat = Record {
            end,
            is_repeat: true,
            is_shared: false,
            at: now,
        };
        let mut first = self.records.count_until(start);
        let begins = self.start_of(first);
        self.records.edit(|records| {
            if begins < start {
                let before = Record {
                    end: start,
                    ..records[first]
                };
                records.insert(first, before);
                first += 1;
            }
            // One that goes on past the end keeps its rest.
            let past = records.partition_point(|record| record.end <= end);
            records.drain(first..past);
            records.insert(first, repeat);
        });
        let gaps = self.gaps_mut();
        gaps.lost.remove(start, end);
        gaps.repeats.push_back(Repeat {
            start,
            end,
            at: now,
        });
        self.repeated += end.since(start);
    }

    /// Takes in an acknowledgment of all before `una` and of `blocks` past it,
    /// which lie within what was sent. What made the peer send it left here at
    /// `echoed` or before, if its timestamp says so.
    pub fn acknowledged(
        &mut self,
        now: Instant,
        una: Seq,
        blocks: impl Iterator<Item = (Seq, Seq)>,
        echoed: Option<Instant>,
    ) {
        let highest = self.gaps.as_ref().and_then(|gaps| gaps.sacked.end());
        for (start, end) in blocks {
            let start = start.max(self.una);
            let sacked = &self.gaps().sacked;
            if end <= start || sacked.len() >= MAX_SACKED && !sacked.joins(start, end) {
                continue;
            }
            // The echo is not of what comes past a gap.
            self.arrived(now, start, end, highest, None);
            let gaps = self.gaps_mut();
            gaps.sacked.add(start, end);
            gaps.lost.remove(start, end);
        }
        if una <= self.una {
            return;
        }
        if self.gaps.as_ref().is_none_or(|gaps| gaps.sacked.is_empty()) {
            // As most do: all of it was still on its way.
            self.arrived_until(now, una, echoed);
        } else {
            self.arrived(now, self.una, una, highest, echoed);
            self.records.drop_until(una);
        }
        if let Some(gaps) = &mut self.gaps {
            gaps.sacked.remove(self.una, una);
            gaps.lost.remove(self.una, una);
        }
        self.una = una;
        self.judged = self.judged.max(una);
        if self.records.is_empty() {
            self.gaps = None;
            if self.records.spare() > MAX_SPARE {
                self.records = Records::default();
            }
        }
    }

    /// Learns from the records up to `una`, of which nothing arrived before, and
    /// forgets them.
    fn arrived_until(&mut self, now: Instant, una: Seq, echoed: Option<Instant>) {
        let mut start = self.una;
        while let Some(record) = self.records.get(0).filter(|_| start < una) {
            self.arrived_part(now, record, start, record.end.min(una), None, echoed);
            if record.end > una {
                break;
            }
            start = record.end;
            self.records.pop();
        }
    }

    /// Learns from what of `start..end` was not known to have arrived.
    /// `highest` is the end of all that was.
    fn arrived(
        &mut self,
        now: Instant,
        mut start: Seq,
        end: Seq,
        highest: Option<Seq>,
        echoed: Option<Instant>,
    ) {
        while let Some((from, to)) = self.gaps().sacked.gap(start, end) {
            let mut from = from;
            let mut index = self.records.count_until(from);
            while let Some(record) = self.records.get(index).filter(|_| from < to) {
                self.arrived_part(now, record, from, record.end.min(to), highest, echoed);
                from = record.end;
                index += 1;
            }
            start = to;
        }
    }

    fn arrived_part(
        &mut self,
        now: Instant,
        record: Record,
        start: Seq,
        end: Seq,
        highest: Option<Seq>,
        echoed: Option<Instant>,
    ) {
        if record.is_shared && end < record.end {
            // It went out before `at`, but nobody knows when.
            return;
        }
        let is_older = |echoed: Instant| echoed.millis() < record.at.millis();
        if record.is_repeat && echoed.is_some_and(is_older) {
            // The first one was late, however long ago the repeat went out.
            return;
        }
        let rtt = now.since(record.at);
        if !record.is_repeat {
            self.is_reordered |= highest.is_some_and(|highest| start < highest);
            self.took(now, rtt);
        } else if self.min_rtt.is_none_or(|(least, _)| rtt < least) {
            // This can only be the first one, which was late.
            return;
        }
        let is_newer = self.newest.is_none_or(|newest| {
            record.at > newest.at || record.at == newest.at && end > newest.end
        });
        if is_newer {
            self.newest = Some(Newest {
                at: record.at,
                acked: now,
                end,
                is_repeat: record.is_repeat,
            });
        }
    }

    /// Notes a round trip of something that was sent once.
    pub fn took(&mut self, now: Instant, rtt: Duration) {
        let is_less =
            |(least, at): (Duration, Instant)| rtt <= least || now.since(at) > MIN_RTT_AGE;
        if self.min_rtt.is_none_or(is_less) {
            self.min_rtt = Some((rtt, now));
        }
    }

    /// The peer had `length` bytes already that came again. A probe is no sign
    /// that segments overtake each other.
    pub fn was_needless(&mut self, length: usize, is_probe: bool) {
        if length > self.repeated {
            // The network made that copy.
            return;
        }
        self.repeated -= length;
        if is_probe {
            return;
        }
        self.is_reordered = true;
        if self.una >= self.lateness_until {
            self.lateness_until = self.end;
            self.lateness = self.lateness.saturating_add(1);
            self.careful = CAREFUL_RECOVERIES;
        }
    }

    /// All that was on its way when a loss was found has arrived.
    pub fn recovered(&mut self) {
        self.careful = self.careful.saturating_sub(1);
        if self.careful == 0 {
            self.lateness = 1;
        }
    }

    /// How much later than one sent after it a segment may arrive.
    fn window(&self, is_recovering: bool, srtt: Option<Duration>, mss: usize) -> Duration {
        if !self.is_reordered && (is_recovering || self.gaps().sacked.bytes() >= 3 * mss) {
            return Duration::ZERO;
        }
        let least = self.min_rtt.map_or(Duration::ZERO, |(rtt, _)| rtt);
        let window = least / 4 * u32::from(self.lateness);
        srtt.map_or(window, |srtt| window.min(srtt))
    }

    /// How long after it was sent something is lost, now that `newest` arrived.
    fn allowed(
        &self,
        newest: &Newest,
        is_recovering: bool,
        srtt: Option<Duration>,
        mss: usize,
    ) -> Duration {
        newest.rtt() + self.window(is_recovering, srtt, mss)
    }

    /// Finds what is lost at `now`. Returns whether there is something new, and
    /// sets when to look again if more may be.
    #[inline]
    pub fn find_lost(
        &mut self,
        now: Instant,
        is_recovering: bool,
        srtt: Option<Duration>,
        mss: usize,
    ) -> bool {
        self.look_at = None;
        match self.newest {
            Some(newest) if !self.records.is_empty() => {
                self.find_lost_before(newest, now, is_recovering, srtt, mss)
            }
            _ => false,
        }
    }

    /// [`Flight::find_lost`] when something arrived and something did not.
    fn find_lost_before(
        &mut self,
        newest: Newest,
        now: Instant,
        is_recovering: bool,
        srtt: Option<Duration>,
        mss: usize,
    ) -> bool {
        let mut allowed = None;
        let mut found = false;
        let mut waits = false;
        while let Some(&Repeat { start, end, at }) = self.gaps().repeats.front() {
            let Some(before) = newest.follows(start, end, at, true) else {
                break;
            };
            let allowed =
                *allowed.get_or_insert_with(|| self.allowed(&newest, is_recovering, srtt, mss));
            if at + allowed > now && self.is_missing(start, before) {
                waits = true;
                break;
            }
            found |= self.lose(start, before);
            if before < end {
                self.gaps_mut().repeats[0].start = before;
                break;
            }
            self.gaps_mut().repeats.pop_front();
        }
        let mut index = self.records.count_until(self.judged);
        while let Some(Record {
            end, is_repeat, at, ..
        }) = self.records.get(index)
        {
            if !is_repeat {
                let Some(before) = newest.follows(self.judged, end, at, false) else {
                    break;
                };
                let allowed =
                    *allowed.get_or_insert_with(|| self.allowed(&newest, is_recovering, srtt, mss));
                if at + allowed > now && self.is_missing(self.judged, before) {
                    waits = true;
                    break;
                }
                found |= self.lose(self.judged, before);
                if before < end {
                    self.judged = before;
                    break;
                }
            }
            self.judged = end;
            index += 1;
        }
        if let Some(allowed) = allowed.filter(|_| waits) {
            self.look_at = Some((newest.at + allowed).max(now) + TIMER_SLACK);
        }
        found
    }

    /// Whether some of `start..end` did not arrive.
    fn is_missing(&self, start: Seq, end: Seq) -> bool {
        self.gaps().sacked.gap(start.max(self.una), end).is_some()
    }

    /// Takes what of `start..end` did not arrive for lost.
    fn lose(&mut self, start: Seq, end: Seq) -> bool {
        let mut start = start.max(self.una);
        let mut found = false;
        while let Some((from, to)) = self.gaps().sacked.gap(start, end) {
            self.gaps_mut().lost.add(from, to);
            found = true;
            start = to;
        }
        found
    }

    /// Takes the first `length` bytes for lost.
    pub fn lose_first(&mut self, length: usize) {
        self.lose(self.una, (self.una + length).min(self.end));
    }

    /// Nothing is lost after all, unless something shows it that arrives later.
    pub fn retract(&mut self) {
        if let Some(gaps) = &mut self.gaps {
            gaps.lost.clear();
        }
        self.judged = self.una;
    }

    /// The round trip of the last thing sent of all that arrived, if it was sent
    /// once.
    pub fn round_trip(&self) -> Option<Duration> {
        let newest = self.newest.filter(|newest| !newest.is_repeat);
        newest.map(|newest| newest.rtt())
    }

    /// Takes everything for lost that did not arrive.
    pub fn lose_all(&mut self) {
        if self
            .gaps()
            .sacked
            .first()
            .is_some_and(|(start, _)| start <= self.una)
        {
            // The peer dropped what it had, as RFC 2018 lets it.
            self.gaps_mut().sacked.clear();
        }
        if let Some(gaps) = &mut self.gaps {
            gaps.repeats.clear();
        }
        self.look_at = None;
        self.judged = self.end;
        self.lose(self.una, self.end);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use core::iter::empty;

    const MSS: usize = 1000;

    fn at(micros: u64) -> Instant {
        Instant::from_nanos(micros * 1000)
    }

    fn seq(segments: usize) -> Seq {
        // Across the wrap.
        Seq(u32::MAX - 2500) + segments * MSS
    }

    fn part(from: usize, to: usize) -> (Seq, Seq) {
        (seq(from), seq(to))
    }

    /// `count` segments, one a microsecond.
    fn flight(count: usize) -> Flight {
        let mut flight = Flight::new(seq(0));
        for index in 0..count {
            flight.sent(at(index as u64), seq(index), seq(index + 1), MSS);
        }
        flight
    }

    fn find(flight: &mut Flight, micros: u64) -> bool {
        flight.find_lost(at(micros), false, None, MSS)
    }

    fn lost(flight: &Flight) -> Vec<(Seq, Seq)> {
        let mut found = vec![];
        let mut start = flight.una;
        while let Some((from, to)) = flight.gaps().lost.first().filter(|_| found.is_empty()) {
            found.push((from, to));
            start = to;
        }
        while let Some(range) = (flight.lost() > 0)
            .then(|| next_after(&flight.gaps().lost, start, flight.end))
            .flatten()
        {
            found.push(range);
            start = range.1;
        }
        found
    }

    fn next_after(ranges: &Ranges, start: Seq, end: Seq) -> Option<(Seq, Seq)> {
        let (_, from) = ranges.gap(start, end)?;
        let to = ranges.gap(from, end).map_or(end, |(to, _)| to);
        (from < to).then_some((from, to))
    }

    #[test]
    fn what_later_segments_overtook_is_lost() {
        let mut flight = flight(10);
        // Two are few, and may have come early.
        flight.acknowledged(at(100), seq(0), [part(4, 6)].into_iter(), None);
        assert!(!find(&mut flight, 100));
        assert!(flight.look_at().is_some());
        flight.acknowledged(at(101), seq(0), [part(4, 7)].into_iter(), None);
        assert!(find(&mut flight, 101));
        assert_eq!(lost(&flight), [part(0, 4)]);
        assert_eq!(flight.in_flight(), 3 * MSS);
        // It is found once.
        assert!(!find(&mut flight, 102));
        assert_eq!(flight.look_at(), None);
    }

    #[test]
    fn two_segments_past_a_loss_make_it_known_a_little_later() {
        let mut flight = flight(3);
        flight.acknowledged(at(100), seq(0), [part(1, 3)].into_iter(), None);
        assert!(!find(&mut flight, 100));
        let time = flight.look_at().unwrap();
        assert!(time > at(2100) && time < at(2200), "{time:?}");
        assert!(flight.find_lost(time, false, None, MSS));
        assert_eq!(lost(&flight), [part(0, 1)]);
    }

    #[test]
    fn a_repeat_that_is_lost_is_found_too() {
        let mut flight = flight(8);
        flight.acknowledged(at(100), seq(0), [part(1, 4)].into_iter(), None);
        assert!(find(&mut flight, 100));
        flight.sent(at(110), seq(0), seq(1), MSS);
        assert_eq!(flight.lost(), 0);
        flight.sent(at(120), seq(8), seq(9), MSS);
        // Those that were on their way before it tell nothing of it.
        flight.acknowledged(at(130), seq(0), [part(1, 8)].into_iter(), None);
        assert!(!find(&mut flight, 130));
        assert_eq!(flight.look_at(), None);
        flight.acknowledged(at(220), seq(0), [part(1, 9)].into_iter(), None);
        assert!(flight.find_lost(at(220), true, None, MSS));
        assert_eq!(lost(&flight), [part(0, 1)]);
    }

    #[test]
    fn the_end_is_lost_when_a_repeat_overtakes_it() {
        let mut flight = flight(8);
        flight.acknowledged(at(100), seq(0), [part(1, 4)].into_iter(), None);
        assert!(find(&mut flight, 100));
        flight.sent(at(101), seq(0), seq(1), MSS);
        flight.acknowledged(at(201), seq(4), empty(), None);
        assert!(flight.find_lost(at(201), true, None, MSS));
        assert_eq!(lost(&flight), [part(4, 8)]);
    }

    #[test]
    fn a_repeat_that_arrives_too_early_was_the_first_one() {
        let mut flight = flight(8);
        flight.acknowledged(at(100), seq(0), [part(1, 4)].into_iter(), None);
        assert!(find(&mut flight, 100));
        flight.sent(at(101), seq(0), seq(1), MSS);
        flight.acknowledged(at(102), seq(4), empty(), None);
        assert!(!flight.find_lost(at(102), true, None, MSS));
        assert_eq!(flight.lost(), 0);
    }

    #[test]
    fn a_repeat_that_is_not_echoed_did_not_arrive() {
        const MS: u64 = 1000;
        // What is lost once an acknowledgment comes after a stall.
        let lost_with = |echoed| {
            let mut flight = flight(8);
            flight.acknowledged(at(MS), seq(0), [part(1, 4)].into_iter(), None);
            assert!(find(&mut flight, MS));
            flight.sent(at(MS), seq(0), seq(1), MSS);
            flight.acknowledged(at(30 * MS), seq(4), empty(), echoed);
            flight.find_lost(at(30 * MS), true, None, MSS);
            lost(&flight)
        };
        assert_eq!(lost_with(Some(at(MS - 1))), []);
        assert_eq!(lost_with(Some(at(MS))), [part(4, 8)]);
        assert_eq!(lost_with(None), [part(4, 8)]);
    }

    #[test]
    fn a_connection_whose_segments_overtake_each_other_waits() {
        let mut flight = flight(10);
        flight.acknowledged(at(100), seq(0), [part(1, 3)].into_iter(), None);
        assert!(!find(&mut flight, 100));
        // The first one comes after all.
        flight.acknowledged(at(101), seq(3), empty(), None);
        assert!(flight.is_reordered);
        // Three past a gap are no proof any more.
        flight.acknowledged(at(104), seq(3), [part(4, 9)].into_iter(), None);
        assert!(!find(&mut flight, 104));
        let time = flight.look_at().unwrap();
        assert!(flight.find_lost(time, false, None, MSS));
        assert_eq!(lost(&flight), [part(3, 4)]);
    }

    #[test]
    fn needless_repeats_make_it_wait_longer() {
        let mut flight = flight(8);
        flight.took(at(0), Duration::from_micros(80));
        let window = |flight: &Flight| flight.window(false, None, MSS).as_micros();
        // Nothing was sent again, so the network copied it.
        flight.was_needless(MSS, false);
        assert!(!flight.is_reordered);
        flight.lose_first(MSS);
        flight.sent(at(100), seq(0), seq(1), MSS);
        flight.was_needless(MSS, false);
        assert!(flight.is_reordered);
        assert_eq!(window(&flight), 40);
        // Once in a round trip.
        flight.lose_first(MSS);
        flight.sent(at(101), seq(0), seq(1), MSS);
        flight.was_needless(MSS, false);
        assert_eq!(window(&flight), 40);
        flight.acknowledged(at(200), seq(8), empty(), None);
        flight.sent(at(201), seq(8), seq(9), MSS);
        flight.lose_first(MSS);
        flight.sent(at(300), seq(8), seq(9), MSS);
        flight.was_needless(MSS, false);
        assert_eq!(window(&flight), 60);
        // A round trip is the most.
        let srtt = Some(Duration::from_micros(50));
        assert_eq!(flight.window(false, srtt, MSS).as_micros(), 50);
        for _ in 0..CAREFUL_RECOVERIES {
            assert_eq!(window(&flight), 60);
            flight.recovered();
        }
        assert_eq!(window(&flight), 20);
    }

    #[test]
    fn a_loss_within_what_was_sent_at_once_is_found() {
        let mut flight = Flight::new(seq(0));
        flight.sent(at(0), seq(0), seq(40), MSS);
        flight.acknowledged(at(100), seq(3), [part(4, 8)].into_iter(), None);
        assert!(find(&mut flight, 100));
        assert_eq!(lost(&flight), [part(3, 4)]);
        flight.sent(at(101), seq(3), seq(4), MSS);
        assert_eq!(flight.in_flight(), 33 * MSS);
        // The rest keeps its time.
        flight.acknowledged(at(110), seq(3), [part(10, 12)].into_iter(), None);
        assert!(find(&mut flight, 110));
        assert_eq!(lost(&flight), [part(8, 10)]);
        assert!(!flight.is_reordered);
    }

    #[test]
    fn an_idle_connection_keeps_little() {
        for count in [1, 4, 1000] {
            let mut flight = Flight::new(seq(0));
            for index in 0..count {
                flight.sent(at(index as u64), seq(index), seq(index + 1), MSS);
            }
            let before = flight.records.spare();
            assert!(before >= count - 1);
            flight.acknowledged(at(count as u64), seq(count), empty(), None);
            let after = flight.records.spare();
            assert_eq!(after, if count <= MAX_SPARE { before } else { 0 });
            assert!(count > 1 || after == 0);
        }
    }

    #[test]
    fn small_writes_of_one_tick_share_a_record() {
        let mut flight = Flight::new(seq(0));
        for index in 0..5 * MSS {
            // Ten thousand a millisecond.
            let time = Instant::from_nanos(index as u64 * 100);
            flight.sent(time, seq(0) + index, seq(0) + index + 1, MSS);
        }
        assert_eq!(flight.records.len(), 5);
        assert_eq!(flight.memory(), 5 * 16);
        // One of the next tick does not.
        flight.sent(at(1000), seq(5), seq(5) + 1, MSS);
        flight.sent(at(2000), seq(5) + 1, seq(5) + 2, MSS);
        assert_eq!(flight.records.len(), 7);
    }

    #[test]
    fn a_part_of_small_writes_tells_no_round_trip() {
        let mut flight = Flight::new(seq(0));
        flight.sent(at(0), seq(0), seq(0) + 10, MSS);
        flight.sent(at(70), seq(0) + 10, seq(0) + 20, MSS);
        assert_eq!(flight.records.len(), 1);
        // The first write took a hundred, not thirty.
        flight.acknowledged(at(100), seq(0) + 10, empty(), None);
        assert!(flight.min_rtt.is_none() && flight.newest.is_none());
        flight.acknowledged(at(170), seq(0) + 20, empty(), None);
        assert_eq!(flight.min_rtt.unwrap().0.as_micros(), 100);
    }

    #[test]
    fn scattered_blocks_have_a_bound() {
        let count = 2048;
        let mut flight = flight(count);
        for index in (1..count).step_by(2) {
            flight.acknowledged(at(5000), seq(0), [part(index, index + 1)].into_iter(), None);
        }
        assert_eq!(flight.gaps().sacked.len(), 512);
        // What makes none more still counts.
        flight.acknowledged(at(5000), seq(0), [part(2, 3)].into_iter(), None);
        assert_eq!(flight.gaps().sacked.len(), 511);
        flight.acknowledged(at(5000), seq(count), empty(), None);
        assert_eq!((flight.in_flight(), flight.memory()), (0, 0));
    }

    #[test]
    fn a_peer_may_forget_what_it_said_it_had() {
        let mut flight = flight(4);
        flight.acknowledged(at(100), seq(0), [part(1, 2)].into_iter(), None);
        flight.lose_all();
        assert_eq!(lost(&flight), [part(0, 1), part(2, 4)]);
        flight.acknowledged(at(101), seq(1), empty(), None);
        assert_eq!(flight.next_lost(), Some(part(2, 4)));
        let mut flight = self::flight(4);
        flight.acknowledged(at(100), seq(0), [part(0, 2)].into_iter(), None);
        flight.lose_all();
        assert_eq!(lost(&flight), [part(0, 4)]);
    }

    /// Whatever is sent, arrives and is lost, the records are the data that is
    /// on its way, and nothing is both lost and there.
    #[test]
    fn the_records_hold_together() {
        let mut random = 1u64;
        let mut next = |below: usize| {
            random = random.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
            (random >> 33) as usize % below
        };
        let mut flight = Flight::new(seq(0));
        let mut time = Instant(0);
        for _ in 0..50_000 {
            time = time + Duration::from_micros(next(300) as u64);
            let (una, end) = (flight.una, flight.end);
            let length = end.since(una);
            match next(5) {
                0 | 1 if length < 60 * MSS => {
                    flight.sent(time, end, end + 1 + next(4 * MSS), MSS);
                }
                0..=2 => {
                    if let Some((from, to)) = flight.next_lost() {
                        let to = to.min(from + 1 + next(2 * MSS));
                        flight.sent(time, from, to, MSS);
                    }
                }
                3 => {
                    let mut block = || {
                        let from = una + next(length + 1);
                        (from, end.min(from + next(3 * MSS)))
                    };
                    let blocks = [block(), block()];
                    let una = una + next(length + 1).min(next(6 * MSS));
                    flight.acknowledged(time, una, blocks.into_iter(), None);
                    flight.find_lost(time, next(2) == 0, None, MSS);
                }
                _ if next(20) == 0 => flight.lose_all(),
                _ => {}
            }
            let mut before = flight.una;
            let mut sent = Instant(0);
            for record in (0..).map_while(|index| flight.records.get(index)) {
                assert!(record.end > before);
                assert!(record.is_repeat || record.at >= sent);
                before = record.end;
                if !record.is_repeat {
                    sent = record.at;
                }
            }
            assert_eq!(flight.end, before);
            if let Some(last) = flight
                .records
                .get(flight.records.len().wrapping_sub(1))
                .filter(|last| !last.is_repeat)
            {
                assert!(last.end > flight.last_begins);
                assert!(flight.last_begins <= flight.start_of(flight.records.len() - 1));
            }
            for (from, to) in lost(&flight) {
                assert!(flight.una <= from && to <= flight.end);
                assert_eq!(flight.gaps().sacked.gap(from, to), Some((from, to)));
            }
            let repeats = &flight.gaps().repeats;
            assert!(repeats.iter().map(|repeat| repeat.at).is_sorted());
            assert!(flight.judged >= flight.una && flight.judged <= flight.end);
        }
    }
}
