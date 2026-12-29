//! Whether the last steps of a shutdown still get anywhere. A disk that is
//! slow and has much to write may take all the time it needs, while one that no
//! longer answers must not keep the machine from its end.

use std::time::Duration;

/// How long nothing may get less until a step counts as stuck, as long as
/// systemd gives its last sync, unless the kernel's command line says otherwise.
const PATIENCE: Duration = Duration::from_secs(30);

/// What a step has got to by the last time that it got anywhere, and when that
/// was.
pub struct Progress {
    seen: State,
    since: Duration,
    patience: Duration,
}

/// How long a step may get nowhere: the seconds of `epitaph.disk-patience=` on
/// `command_line`, after which the kernel gives up the last flush of a disk as
/// well. No time at all would lose what waits to be written, so 0 counts as if
/// it were not there.
pub fn patience(command_line: &str) -> Duration {
    let said = command_line
        .split_whitespace()
        .filter_map(|word| word.strip_prefix("epitaph.disk-patience="))
        .next_back();
    let seconds = said.and_then(|seconds| seconds.parse::<u32>().ok());
    let seconds = seconds.filter(|&seconds| seconds > 0);
    seconds.map_or(PATIENCE, |seconds| Duration::from_secs(seconds.into()))
}

/// What tells whether the last steps get on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// How many KiB they still have to move.
    left: u64,
    /// How many requests disks are done with. A filesystem writes its log and
    /// brings what is in there to its place without a change of `left`.
    requests: u64,
}

impl Progress {
    /// Begins at `now`, on any clock.
    pub fn new(state: State, now: Duration, patience: Duration) -> Progress {
        Progress {
            seen: state,
            since: now,
            patience,
        }
    }

    /// Whether to go on waiting at `now`, when it has got to `state`.
    pub fn goes_on(&mut self, state: State, now: Duration) -> bool {
        if state.left < self.seen.left || state.requests != self.seen.requests {
            self.seen.requests = state.requests;
            self.seen.left = self.seen.left.min(state.left);
            self.since = now;
        }
        now.saturating_sub(self.since) < self.patience
    }
}

impl State {
    /// Reads `/proc/meminfo` for what is to be written to disks and what
    /// `swapoff` has to read back, and `/proc/diskstats`.
    pub fn read(meminfo: &str, diskstats: &str) -> State {
        let field = |name: &str| {
            let line = meminfo.lines().find_map(|line| line.strip_prefix(name));
            let value = line.and_then(|line| line.split_whitespace().next());
            value.and_then(|value| value.parse::<u64>().ok())
        };
        let kib = |name| field(name).unwrap_or(0);
        let swapped = kib("SwapTotal:").saturating_sub(kib("SwapFree:"));
        State {
            left: kib("Dirty:") + kib("Writeback:") + swapped,
            requests: diskstats.lines().map(requests).sum(),
        }
    }
}

/// How many requests the disk of a line of `/proc/diskstats` is done with:
/// reads, writes, discards and flushes.
fn requests(line: &str) -> u64 {
    let fields: Vec<&str> = line.split_whitespace().collect();
    let done = [3, 7, 14, 18].map(|at| fields.get(at)?.parse::<u64>().ok());
    done.into_iter().flatten().sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seconds(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    fn left(left: u64) -> State {
        State { left, requests: 7 }
    }

    #[test]
    fn a_step_that_gets_nowhere_ends() {
        let mut progress = Progress::new(left(100), seconds(5), PATIENCE);
        assert!(progress.goes_on(left(100), seconds(34)));
        assert!(!progress.goes_on(left(100), seconds(35)));
    }

    #[test]
    fn the_command_line_says_how_long() {
        let mut progress = Progress::new(left(100), seconds(5), seconds(2));
        assert!(progress.goes_on(left(100), seconds(6)));
        assert!(!progress.goes_on(left(100), seconds(7)));

        assert_eq!(patience("ro epitaph.disk-patience=2 quiet\n"), seconds(2));
        let twice = "epitaph.disk-patience=2 epitaph.disk-patience=300";
        assert_eq!(patience(twice), seconds(300));
        for none in [
            "",
            "epitaph.disk-patience",
            "epitaph.disk-patience=0",
            "epitaph.disk-patience=soon",
        ] {
            assert_eq!(patience(none), PATIENCE, "{none:?}");
        }
    }

    #[test]
    fn a_slow_disk_gets_all_the_time_it_needs() {
        let mut progress = Progress::new(left(1000), seconds(0), PATIENCE);
        for turn in 1..=1000 {
            assert!(progress.goes_on(left(1000 - turn), seconds(turn * 29)));
        }
        assert!(!progress.goes_on(left(0), seconds(1000 * 29 + 30)));
    }

    #[test]
    fn a_disk_that_answers_gets_somewhere() {
        let mut progress = Progress::new(State::default(), seconds(0), PATIENCE);
        for turn in 1..=1000 {
            let state = State {
                left: 0,
                requests: turn,
            };
            assert!(progress.goes_on(state, seconds(turn * 29)));
        }
    }

    #[test]
    fn what_comes_and_goes_is_no_progress() {
        let mut progress = Progress::new(left(100), seconds(0), PATIENCE);
        assert!(progress.goes_on(left(150), seconds(10)));
        assert!(progress.goes_on(left(100), seconds(20)));
        assert!(!progress.goes_on(left(120), seconds(30)));
    }

    #[test]
    fn counts_what_is_to_be_written_and_read_back() {
        let meminfo = "MemTotal: 900 kB\nDirty:   30 kB\nWriteback:  4 kB\n\
                       WritebackTmp: 7 kB\nSwapTotal: 200 kB\nSwapFree: 150 kB\n";
        assert_eq!(State::read(meminfo, "").left, 84);
        assert_eq!(State::read("", ""), State::default());
    }

    #[test]
    fn counts_what_disks_are_done_with() {
        let diskstats = " 253       0 vda 1 90 90 90 20 90 90 90 90 90 90 300 90 90 90 4000 90\n \
                         253      16 vdb 50000 0 0 0 0 0 0 0 9 9 9 0 0 0 0 0 0\n";
        assert_eq!(State::read("", diskstats).requests, 54321);
    }
}
