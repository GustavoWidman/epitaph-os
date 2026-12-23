//! How the service manager says that it still runs to a kernel that resets the
//! machine once it hears nothing more.

use crate::manager::Clock;
use crate::value::{Usec, SEC};

/// Where the kernel takes the seconds it is to wait, and says how many are
/// left.
pub const FILE: &str = "/proc/sys/kernel/epitaph_watchdog";

/// The last time the kernel was told to wait.
#[derive(Clone, Copy, Debug)]
pub struct Ping {
    /// How long it waits from then on.
    pub seconds: u64,
    pub at: Clock,
}

/// How often it says so before the time is up, as one turn of its loop may
/// take a while.
const TIMES: Usec = 5;

pub struct Watchdog {
    seconds: u32,
    next: Usec,
}

impl Watchdog {
    /// The one that `epitaph.watchdog=SECONDS` on the kernel's command line
    /// asks for. The last such option counts, and 0 is for none.
    pub fn new(command_line: &str) -> Option<Watchdog> {
        let seconds = command_line
            .split_whitespace()
            .filter_map(|word| word.strip_prefix("epitaph.watchdog="))
            .next_back()?;
        let seconds = seconds.parse().ok().filter(|&seconds| seconds > 0)?;
        Some(Watchdog { seconds, next: 0 })
    }

    /// When to call [`Watchdog::renew`] again.
    pub fn next(&self) -> Usec {
        self.next
    }

    /// The seconds that the kernel is to wait from `now`, if it is time to
    /// tell it.
    pub fn renew(&mut self, now: Usec) -> Option<u32> {
        if now < self.next {
            return None;
        }
        self.next = now + Usec::from(self.seconds) * SEC / TIMES;
        Some(self.seconds)
    }

    /// The seconds that the end of the system may take once its units have
    /// stopped. Nothing renews them.
    pub fn end(&self) -> u32 {
        self.seconds.saturating_mul(2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_option_counts() {
        let seconds = |line| Watchdog::new(line).map(|watchdog| watchdog.seconds);
        assert_eq!(seconds("ro epitaph.watchdog=300 panic=5"), Some(300));
        assert_eq!(
            seconds("epitaph.watchdog=300 epitaph.watchdog=60"),
            Some(60)
        );
        assert_eq!(seconds("epitaph.watchdog=300 epitaph.watchdog=0"), None);
        for none in [
            "",
            "epitaph.watchdog",
            "epitaph.watchdog=x",
            "epitaph.watchdog=-1",
        ] {
            assert_eq!(seconds(none), None, "{none:?}");
        }
    }

    #[test]
    fn renewed_well_before_the_time_is_up() {
        let mut watchdog = Watchdog::new("epitaph.watchdog=300").unwrap();
        assert_eq!(watchdog.renew(7 * SEC), Some(300));
        assert_eq!(watchdog.next(), 67 * SEC);
        assert_eq!(watchdog.renew(66 * SEC), None);
        // A machine that was paused goes on from the time it finds.
        assert_eq!(watchdog.renew(5000 * SEC), Some(300));
        assert_eq!(watchdog.next(), 5060 * SEC);
    }
}
