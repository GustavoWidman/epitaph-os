/// How often a source of messages may speak: `most` in each `period`.
#[derive(Debug, Default)]
pub struct RateLimit {
    /// When the period began, in nanoseconds.
    since: Option<u64>,
    spoke: u32,
    /// How many messages nobody got.
    pub missed: u32,
}

impl RateLimit {
    pub const fn new() -> RateLimit {
        RateLimit {
            since: None,
            spoke: 0,
            missed: 0,
        }
    }

    /// Whether it may speak at `now`. `period` is in nanoseconds; without
    /// one it always may.
    pub fn admits(&mut self, now: u64, period: u64, most: u32) -> bool {
        if period == 0 {
            return true;
        }
        if self.since.is_none_or(|since| now - since >= period) {
            self.since = Some(now);
            self.spoke = 0;
        }
        let admits = self.spoke < most;
        match admits {
            true => self.spoke += 1,
            false => self.missed = self.missed.saturating_add(1),
        }
        admits
    }
}
