//! Byte queue limits. A batch may pass the limit by its last frame.
//! Completion of a whole batch while stopped suggests starvation. A busy
//! ring can instead spare the slack it kept throughout a hold interval.

/// Adaptive byte budget for one transmit ring.
#[derive(Default)]
pub struct ByteLimit {
    limit: usize,
    in_flight: usize,
    previous: usize,
    excess: usize,
    slack: Option<usize>,
    since: u64,
}

impl ByteLimit {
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
            self.limit =
                (self.limit + bytes.saturating_sub(self.previous) + self.excess).min(1 << 20);
            self.slack = None;
            self.since = now;
        } else if bytes < self.previous {
            let spare = (self.limit + self.excess).saturating_sub(2 * bytes);
            let min = spare.min(self.slack.unwrap_or(spare));
            self.slack = Some(min);
            if now.saturating_sub(self.since) >= 1_000_000_000 {
                self.limit = self.limit.saturating_sub(min);
                self.since = now;
                self.slack = None;
            }
        }
        self.previous = self.in_flight;
        self.excess = excess;
    }
}
