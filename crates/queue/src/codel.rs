//! Controlled delay (RFC 8289). Times are monotonic nanoseconds.

/// Controlled delay settings for one queue.
#[derive(Clone, Copy, Debug)]
pub struct Codel {
    /// Acceptable queue delay in ns.
    pub target: u64,
    /// Observation window in ns.
    pub interval: u64,
    /// Maximum frame size in bytes used to protect a short backlog.
    pub mtu: u32,
    /// Mark ECN-capable packets instead of dropping them.
    pub ecn: bool,
    /// Mark ECN-capable packets delayed by more than this many ns.
    pub ce_threshold: u64,
}

impl Codel {
    /// Packet limit of a standalone CoDel queue.
    pub const LIMIT: u32 = 1000;
    /// Default timers in ns and maximum frame length in bytes.
    pub const DEFAULT: Self = Self {
        target: 5_000_000,
        interval: 100_000_000,
        mtu: 1514,
        ecn: false,
        ce_threshold: u64::MAX,
    };
}
impl Default for Codel {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// The state belongs to one queue, even when all flows use the same settings.
#[derive(Default, Clone, Copy, Debug)]
pub struct Control {
    above_until: Option<u64>,
    /// Whether the controller is scheduling congestion signals.
    pub dropping: bool,
    /// Signals in this episode, including credit from a recent episode.
    pub count: u32,
    /// Initial count of the last episode.
    pub last_count: u32,
    /// Next signal time in monotonic ns.
    pub next: u64,
    /// Last measured queue delay in ns.
    pub delay: u64,
}

/// Add interval / sqrt(count), rounded down to whole nanoseconds.
pub fn control_law(previous: u64, interval: u64, count: u32) -> u64 {
    let square = u128::from(interval).pow(2);
    previous.saturating_add((square / u128::from(count.max(1))).isqrt() as u64)
}

impl Control {
    pub(crate) fn empty(&mut self) {
        self.above_until = None;
        self.dropping = false;
    }

    pub(crate) fn signal(&mut self, config: Codel, now: u64, delay: u64, remaining: u64) -> bool {
        self.delay = delay;
        if delay < config.target || remaining <= u64::from(config.mtu) {
            self.above_until = None;
            self.dropping = false;
            return false;
        }
        let interval = config.interval.max(1);
        if now
            < *self
                .above_until
                .get_or_insert_with(|| now.saturating_add(interval))
        {
            return false;
        }
        if self.dropping {
            if now < self.next {
                return false;
            }
            self.count = self.count.saturating_add(1);
            self.next = control_law(self.next, interval, self.count);
        } else {
            self.dropping = true;
            let recent = now.saturating_sub(self.next) < interval.saturating_mul(16);
            let delta = self.count.saturating_sub(self.last_count);
            self.count = if recent && delta > 1 { delta } else { 1 };
            self.last_count = self.count;
            self.next = control_law(now, interval, self.count);
        }
        true
    }
}
