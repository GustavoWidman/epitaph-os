//! Per-opening pressure thresholds. All times in the kernel are nanoseconds.

use super::State;

#[derive(Clone, Copy)]
pub enum Resource {
    Cpu,
    Io,
    Memory,
}

impl Resource {
    pub fn states(self) -> [State; 2] {
        match self {
            Self::Cpu => [State::CpuSome, State::CpuFull],
            Self::Io => [State::IoSome, State::IoFull],
            Self::Memory => [State::MemSome, State::MemFull],
        }
    }
}

#[derive(Clone, Copy)]
pub struct Threshold {
    pub state: State,
    threshold: u64,
    window: u64,
}

impl Threshold {
    pub fn parse(resource: Resource, data: &[u8], privileged: bool) -> Option<Self> {
        let [some, full] = resource.states();
        let (state, mut rest) = match data {
            [b's', b'o', b'm', b'e', tail @ ..] => (some, tail),
            [b'f', b'u', b'l', b'l', tail @ ..] => (full, tail),
            _ => return None,
        };
        let mut number = || {
            rest = rest.trim_ascii_start();
            let n = rest.iter().take_while(|b| b.is_ascii_digit()).count();
            let (digits, tail) = rest.split_at(n);
            rest = tail;
            core::str::from_utf8(digits).ok()?.parse::<u32>().ok()
        };
        let threshold = number()?;
        let window = number()?;
        if !(500_000..=10_000_000).contains(&window)
            || !privileged && window % 2_000_000 != 0
            || !(1..=window).contains(&threshold)
        {
            return None;
        }
        Some(Self {
            state,
            threshold: u64::from(threshold) * 1000,
            window: u64::from(window) * 1000,
        })
    }

    pub fn interval(self) -> u64 {
        self.window / 10
    }
}

/// Growth over the current window and the unused fraction of its predecessor.
pub struct Trigger {
    pub limit: Threshold,
    start: u64,
    initial: u64,
    previous: u64,
    seen: u64,
    last_growth: Option<u64>,
    allowed: u64,
    pending: bool,
}

impl Trigger {
    pub fn new(limit: Threshold, now: u64, value: u64) -> Self {
        Self {
            limit,
            start: now,
            initial: value,
            previous: 0,
            seen: value,
            last_growth: None,
            allowed: 0,
            pending: false,
        }
    }

    /// True once per crossing, coalescing further events for one window.
    pub fn update(&mut self, now: u64, value: u64) -> bool {
        if value != self.seen {
            // Watches sleep through quiet windows. A burst before that
            // gap cannot count toward the new burst's threshold.
            if self
                .last_growth
                .is_some_and(|last| now - last > self.limit.window)
            {
                self.start = now;
                self.initial = self.seen;
                self.previous = 0;
            }
            self.last_growth = Some(now);
            self.seen = value;
            let elapsed = now - self.start;
            let mut growth = value - self.initial;
            let window = self.limit.window;
            if elapsed > window {
                self.start = now;
                self.initial = value;
                self.previous = growth;
            } else {
                growth += (u128::from(self.previous) * u128::from(window - elapsed)
                    / u128::from(window)) as u64;
            }
            self.pending |= growth >= self.limit.threshold;
        }
        if self.pending && now >= self.allowed {
            self.allowed = now + self.limit.window;
            self.pending = false;
            return true;
        }
        false
    }

    pub fn pending(&self) -> Option<u64> {
        self.pending.then_some(self.allowed)
    }
}
