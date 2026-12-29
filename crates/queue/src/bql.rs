//! Byte queue limits. A batch may pass the limit by its last frame.
//! Completion of a whole batch while stopped suggests starvation. A busy
//! ring can instead spare the slack it kept throughout a hold interval.
//!
//! The budget stays at or above a floor. A frame over the budget waits for
//! the interrupt that reports the batch before it, and for traffic of small
//! frames that interrupt costs more than the wait it avoids.

/// Adaptive byte budget for one transmit ring.
pub struct ByteLimit {
    /// The least the budget may be, in bytes.
    min: usize,
    /// The most.
    max: usize,
    /// How long slack has to last before the budget gives it up, in ns.
    pub hold: u64,
    limit: usize,
    in_flight: usize,
    previous: usize,
    excess: usize,
    slack: Option<usize>,
    since: u64,
}

impl Default for ByteLimit {
    fn default() -> Self {
        Self {
            min: Self::FLOOR,
            max: Self::CEILING,
            hold: Self::HOLD,
            limit: Self::FLOOR,
            in_flight: 0,
            previous: 0,
            excess: 0,
            slack: None,
            since: 0,
        }
    }
}

impl ByteLimit {
    /// The bytes of one segment as large as IP allows. A link of 1 Gbit/s
    /// sends them in half a millisecond, a tenth of what CoDel lets a
    /// queue stand for.
    const FLOOR: usize = 1 << 16;
    const CEILING: usize = 1 << 20;
    const HOLD: u64 = 1_000_000_000;

    /// Keeps the budget between `min` and `max`.
    pub fn bound(&mut self, min: usize, max: usize) {
        self.max = max;
        self.min = min;
        self.set(self.limit);
    }

    /// The least and the most the budget may be.
    pub fn bounds(&self) -> (usize, usize) {
        (self.min, self.max)
    }

    /// Goes on from a budget of `limit`, as far as the bounds allow.
    pub fn set(&mut self, limit: usize) {
        self.limit = limit.min(self.max).max(self.min);
    }

    /// Begins anew with nothing awaiting completion, within the same bounds.
    pub fn reset(&mut self) {
        *self = Self {
            min: self.min,
            max: self.max,
            hold: self.hold,
            ..Self::default()
        };
        self.set(self.limit);
    }

    /// Current budget in bytes.
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Bytes awaiting completion.
    pub fn inflight(&self) -> usize {
        self.in_flight
    }

    /// Whether another frame can enter the ring.
    pub fn available(&self) -> bool {
        self.in_flight <= self.limit
    }

    /// Charge a frame of the given byte length to the ring.
    pub fn sent(&mut self, bytes: usize) {
        self.in_flight += bytes;
    }

    /// Retire `bytes` at monotonic time `now` in ns and adjust the budget.
    pub fn completed(&mut self, bytes: usize, now: u64) {
        let excess = self.in_flight.saturating_sub(self.limit);
        self.in_flight -= bytes;
        if (excess != 0 && self.in_flight == 0) || (self.excess != 0 && bytes >= self.previous) {
            self.set(self.limit + bytes.saturating_sub(self.previous) + self.excess);
            self.slack = None;
            self.since = now;
        } else if bytes < self.previous {
            let spare = (self.limit + self.excess).saturating_sub(2 * bytes);
            let min = spare.min(self.slack.unwrap_or(spare));
            self.slack = Some(min);
            if now.saturating_sub(self.since) >= self.hold {
                self.set(self.limit.saturating_sub(min));
                self.since = now;
                self.slack = None;
            }
        }
        self.previous = self.in_flight;
        self.excess = excess;
    }
}
