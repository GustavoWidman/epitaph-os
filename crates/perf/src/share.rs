//! How much of a CPU samples may take.
//!
//! They are written in interrupts and task switches, which no task pays for. A
//! program that asks for many, or for large ones, would otherwise keep a CPU
//! from all others.

use core::mem;

/// For each nanosecond that samples take there are this many without any.
const REST: u64 = 3;
/// How many nanoseconds may be owed. Samples may come together for as long.
const MOST: u64 = 10_000_000;
/// The most that an interrupt counts for before it does something. If it took
/// longer to come, that was not for its own sake.
const LATEST: u64 = 100_000;

/// What samples took of one CPU, and owe it.
#[derive(Clone, Copy, Debug)]
pub struct Share {
    /// When all that they took is made up for.
    even_at: u64,
    /// They had too much, and nothing more comes before this.
    again_at: Option<u64>,
    /// What was added to `even_at` since then, for all that still had to be told
    /// to wait, and the same of the last time.
    waiting: u64,
    waited: u64,
    /// Up to when what they took is in `even_at`.
    seen: u64,
}

impl Share {
    pub const fn new() -> Share {
        Share {
            even_at: 0,
            again_at: None,
            waiting: 0,
            waited: 0,
            seen: 0,
        }
    }

    /// When there may be a sample again, if not at `now`. It is the same moment
    /// for all who ask until then, so they need one interrupt together.
    ///
    /// There may be so many that it takes a while to tell all of them, which is
    /// to be made up for by then as well. That is known only once it is over, so
    /// what it was the last time counts.
    pub fn full_until(&mut self, now: u64) -> Option<u64> {
        if self.again_at.is_some_and(|again| again <= now) {
            self.again_at = None;
            self.waited = mem::take(&mut self.waiting);
        }
        if self.again_at.is_none() && self.even_at > now.saturating_add(MOST) {
            let again = self.even_at.saturating_add(self.waited);
            self.again_at = Some(again.div_ceil(MOST).saturating_mul(MOST));
        }
        self.again_at
    }

    /// An interrupt that was due at `due` got to work at `now`. What it took to
    /// come is what samples took, too, from the end of what they took before:
    /// the task that the CPU runs had nothing of it.
    pub fn come(&mut self, due: u64, now: u64) {
        let from = due.max(self.seen).max(now.saturating_sub(LATEST));
        self.spend(from, now);
    }

    /// Samples took the time from `from` to `to`.
    pub fn spend(&mut self, from: u64, to: u64) {
        let owed = to.saturating_sub(from).saturating_mul(1 + REST);
        self.even_at = self.even_at.max(from) + owed;
        if self.again_at.is_some() {
            self.waiting += owed;
        }
        self.seen = self.seen.max(to);
    }
}

impl Default for Share {
    fn default() -> Share {
        Share::new()
    }
}

#[cfg(test)]
mod tests {
    use alloc::{collections::BinaryHeap, vec::Vec};
    use core::cmp::Reverse;

    use super::*;
    use crate::Pace;

    const SECOND: u64 = 1_000_000_000;

    #[test]
    fn samples_without_end_take_a_quarter() {
        for took in [300, 7_000, 3_000_000] {
            let mut share = Share::new();
            let (mut now, mut spent) = (5 * MOST, 0);
            let end = now + 1000 * MOST;
            while now < end {
                if let Some(until) = share.full_until(now) {
                    assert!(until > now && until <= now + 2 * MOST + 4 * took);
                    now = until;
                    continue;
                }
                share.spend(now, now + took);
                now += took;
                spent += took;
            }
            let quarter = 1000 * MOST / 4;
            assert!(spent <= quarter + MOST, "{took}: {spent}");
            assert!(spent >= quarter / 2, "{took}: {spent}");
        }
    }

    #[test]
    fn a_few_samples_are_never_too_many() {
        let mut share = Share::new();
        for now in (0..100_000).map(|number| number * 100_000) {
            assert_eq!(share.full_until(now), None);
            share.spend(now, now + 20_000);
        }
    }

    /// Whatever comes while there are too many counts too.
    #[test]
    fn what_is_too_much_is_made_up_for() {
        let mut share = Share::new();
        share.spend(MOST, 2 * MOST);
        assert_eq!(share.full_until(2 * MOST), Some(5 * MOST));
        share.spend(3 * MOST, 4 * MOST);
        assert_eq!(share.full_until(5 * MOST - 1), Some(5 * MOST));
        // Another as long as the last one may come.
        assert_eq!(share.full_until(5 * MOST), Some(13 * MOST));
        assert_eq!(share.full_until(13 * MOST), None);
        // The clocks of two CPUs may be a little apart.
        share.spend(13 * MOST, 13 * MOST - 1);
        assert_eq!(share.full_until(13 * MOST), None);
    }

    #[test]
    fn an_interrupt_counts_from_when_it_was_due() {
        let took = |due, seen, now| {
            let mut share = Share::new();
            share.spend(seen, seen);
            share.come(due, now);
            (share.even_at - now) / REST
        };
        let now = MOST;
        assert_eq!(took(now - 9_000, 0, now), 9_000);
        assert_eq!(took(now - 9_000, now - 5_000, now), 5_000);
        assert_eq!(took(0, 0, now), LATEST);
        assert_eq!(took(now + 1, 0, now), 0);
    }

    /// What a CPU did in a second in which `events` clocks were sampled as often
    /// as they can be, if an interrupt takes `around` nanoseconds beside what it
    /// is for, half of that before and half after. Returns how long the program
    /// ran, and the samples in each tenth.
    fn second(events: usize, around: u64) -> (u64, [u64; 10]) {
        const BEAT: u64 = 300;
        const SAMPLE: u64 = 1_000;
        let mut share = Share::new();
        let mut paces = Vec::new();
        paces.resize(events, Pace::new(1, false, true));
        let timers = (0..events).map(|event| Reverse((Pace::SHORTEST, event)));
        let mut timers: BinaryHeap<_> = timers.collect();
        let (mut now, mut ran, mut samples) = (0, 0, [0; 10]);
        while let Some(&Reverse((due, _))) = timers.peek() {
            ran += due.min(SECOND).saturating_sub(now);
            if due.max(now) >= SECOND {
                break;
            }
            now = due.max(now) + around / 2;
            let came = now;
            while let Some(&Reverse((due, event))) = timers.peek().filter(|next| next.0 .0 <= came)
            {
                timers.pop();
                let from = now;
                share.come(due, from);
                let full_until = share.full_until(from);
                let pace = &mut paces[event];
                pace.pass(pace.left(), from);
                let left = pace.left().saturating_sub(from - due);
                let least = full_until.map_or(0, |until| until - from);
                pace.rest(left.max(least));
                timers.push(Reverse((from + pace.left(), event)));
                now += BEAT;
                share.spend(from, now);
                if share.full_until(now).is_none() {
                    share.spend(now, now + SAMPLE);
                    now += SAMPLE;
                    samples[(now * 10 / SECOND).min(9) as usize] += 1;
                }
            }
            now += around / 2;
        }
        (ran, samples)
    }

    #[test]
    fn a_program_gets_half_of_a_cpu_whoever_samples() {
        for events in [1, 400, 20_000] {
            for around in [300, 10_000, 50_000] {
                let (ran, samples) = second(events, around);
                let case = (events, around, ran, samples);
                assert!(ran >= SECOND / 2, "{case:?}");
                assert!(samples.iter().all(|&count| count != 0), "{case:?}");
            }
        }
    }
}
