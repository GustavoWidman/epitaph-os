//! Whether the last steps of a shutdown still get anywhere. A disk that is
//! slow and has much to write may take all the time it needs, while one that no
//! longer answers must not keep the machine from its end.

use std::time::Duration;

/// How long nothing may get less until a step counts as stuck, as long as
/// systemd gives its last sync.
const PATIENCE: Duration = Duration::from_secs(30);

/// What is left to do, and since when it has been no less.
pub struct Progress {
    least: u64,
    since: Duration,
}

impl Progress {
    /// Begins at `now`, on any clock, with `left` to do.
    pub fn new(left: u64, now: Duration) -> Progress {
        Progress {
            least: left,
            since: now,
        }
    }

    /// Whether to go on waiting at `now`, with `left` to do.
    pub fn goes_on(&mut self, left: u64, now: Duration) -> bool {
        if left < self.least {
            *self = Progress::new(left, now);
        }
        now.saturating_sub(self.since) < PATIENCE
    }
}

/// How many KiB the last steps still have to move, by `/proc/meminfo`: what is
/// to be written to disks, and what `swapoff` has to read back.
pub fn left(meminfo: &str) -> u64 {
    let field = |name: &str| {
        let line = meminfo.lines().find_map(|line| line.strip_prefix(name));
        let value = line.and_then(|line| line.split_whitespace().next());
        value.and_then(|value| value.parse::<u64>().ok())
    };
    let kib = |name| field(name).unwrap_or(0);
    let swapped = kib("SwapTotal:").saturating_sub(kib("SwapFree:"));
    kib("Dirty:") + kib("Writeback:") + swapped
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seconds(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    #[test]
    fn a_step_that_gets_nowhere_ends() {
        let mut progress = Progress::new(100, seconds(5));
        assert!(progress.goes_on(100, seconds(34)));
        assert!(!progress.goes_on(100, seconds(35)));
    }

    #[test]
    fn a_slow_disk_gets_all_the_time_it_needs() {
        let mut progress = Progress::new(1000, seconds(0));
        for turn in 1..=1000 {
            assert!(progress.goes_on(1000 - turn, seconds(turn * 29)));
        }
        assert!(!progress.goes_on(0, seconds(1000 * 29 + 30)));
    }

    #[test]
    fn what_comes_and_goes_is_no_progress() {
        let mut progress = Progress::new(100, seconds(0));
        assert!(progress.goes_on(150, seconds(10)));
        assert!(progress.goes_on(100, seconds(20)));
        assert!(!progress.goes_on(120, seconds(30)));
    }

    #[test]
    fn counts_what_is_to_be_written_and_read_back() {
        let meminfo = "MemTotal: 900 kB\nDirty:   30 kB\nWriteback:  4 kB\n\
                       WritebackTmp: 7 kB\nSwapTotal: 200 kB\nSwapFree: 150 kB\n";
        assert_eq!(left(meminfo), 84);
        assert_eq!(left(""), 0);
    }
}
