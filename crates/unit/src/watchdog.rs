//! How the service manager says that it still runs to a kernel that resets the
//! machine once it hears nothing more.
//!
//! `epitaph.watchdog=SECONDS` on the kernel's command line asks for it, and
//! `RuntimeWatchdogSec=` of `system.conf` replaces the seconds. Neither does
//! anything with `epitaph.watchdog=0`.

use crate::manager::Clock;
use crate::system_conf::SystemConf;
use crate::value::{self, Usec, SEC};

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

/// How often it says so before the time of the command line is up, as one turn
/// of its loop may take a while.
const TIMES: Usec = 5;
/// The least seconds that `system.conf` gets.
const LEAST: u32 = 10;

#[derive(Default)]
pub struct Watchdog {
    /// The seconds of `epitaph.watchdog=`, 0 to turn it off.
    asked: Option<u32>,
    /// `RuntimeWatchdogSec=`.
    runtime: Option<u32>,
    /// `RebootWatchdogSec=`.
    reboot: Option<u32>,
    next: Usec,
    /// Whether the kernel holds a time of this one.
    armed: bool,
    /// The kernel takes none.
    missing: bool,
}

impl Watchdog {
    /// The one of the kernel's command line. The last option counts.
    pub fn new(command_line: &str) -> Watchdog {
        let mut watchdog = Watchdog::default();
        watchdog.follow(command_line);
        watchdog
    }

    /// Takes the seconds of the command line of another kernel, which began
    /// under the running programs.
    pub fn follow(&mut self, command_line: &str) {
        let asked = command_line
            .split_whitespace()
            .filter_map(|word| word.strip_prefix("epitaph.watchdog="))
            .next_back()
            .and_then(|seconds| seconds.parse().ok());
        if asked != self.asked {
            (self.asked, self.next) = (asked, 0);
        }
    }

    /// Takes the times of `system.conf`, and says what of them does not count
    /// as written.
    pub fn configure(&mut self, settings: &SystemConf) -> Vec<String> {
        let mut problems = Vec::new();
        let runtime = time(settings, &["RuntimeWatchdogSec"], &mut problems);
        // The second is systemd's old name of the first.
        let reboot = ["RebootWatchdogSec", "ShutdownWatchdogSec"];
        let reboot = time(settings, &reboot, &mut problems);
        if runtime != self.runtime {
            self.next = 0;
        }
        (self.runtime, self.reboot) = (runtime, reboot);
        problems
    }

    /// The seconds in force while the system runs.
    pub fn seconds(&self) -> Option<u32> {
        let seconds = self.runtime.or(self.asked)?;
        (!self.off() && seconds > 0).then_some(seconds)
    }

    /// The seconds that the end of the system may take once its units have
    /// stopped, which `RebootWatchdogSec=` says for a restart. Nothing renews
    /// them.
    pub fn end(&self, restart: bool) -> Option<u32> {
        if self.off() {
            return None;
        }
        let said = self.reboot.filter(|_| restart);
        said.or_else(|| Some(self.seconds()?.saturating_mul(2)))
    }

    fn off(&self) -> bool {
        self.asked == Some(0) || self.missing
    }

    /// When to call [`Watchdog::renew`] again, if at all.
    pub fn next(&self) -> Option<Usec> {
        match self.seconds() {
            Some(_) => Some(self.next),
            None => self.armed.then_some(0),
        }
    }

    /// What the kernel is to be told at `now`, if anything: the seconds that
    /// it is to wait from then, or 0 once there is no watchdog any more.
    pub fn renew(&mut self, now: Usec) -> Option<u32> {
        let Some(seconds) = self.seconds() else {
            return std::mem::take(&mut self.armed).then_some(0);
        };
        if now < self.next {
            return None;
        }
        // As systemd does it with its own.
        let times = if self.runtime.is_some() { 2 } else { TIMES };
        self.next = now + Usec::from(seconds) * SEC / times;
        self.armed = true;
        Some(seconds)
    }

    /// Stops asking a kernel that takes no time.
    pub fn give_up(&mut self) {
        (self.missing, self.armed) = (true, false);
    }
}

/// The seconds that the last of `keys` says. `off`, 0 and nothing say none.
fn time(settings: &SystemConf, keys: &[&str], problems: &mut Vec<String>) -> Option<u32> {
    let mut said = None;
    for (path, key, value) in settings.assignments() {
        if !keys.contains(&key) {
            continue;
        }
        said = match value {
            "" | "off" => None,
            // Both stand for the time of a device, which the kernel has not.
            "default" | "infinity" => {
                problems.push(format!("{path}: {key}={value} is not supported"));
                None
            }
            _ => match value::span(value) {
                Some(span) => (span > 0).then_some((span, path, key, value)),
                None => {
                    problems.push(format!("{path}: {key}={value}: not a time span"));
                    continue;
                }
            },
        };
    }
    let (span, path, key, value) = said?;
    let seconds = u32::try_from(span.div_ceil(SEC)).unwrap_or(u32::MAX);
    if seconds < LEAST {
        problems.push(format!("{path}: {key}={value} counts as {LEAST}s"));
    }
    Some(seconds.max(LEAST))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(command_line: &str, settings: &str) -> (Watchdog, Vec<String>) {
        let mut watchdog = Watchdog::new(command_line);
        let problems = watchdog.configure(&conf(settings));
        (watchdog, problems)
    }

    fn conf(settings: &str) -> SystemConf {
        SystemConf::parse([("system.conf", &*format!("[Manager]\n{settings}"))])
    }

    #[test]
    fn the_last_option_counts() {
        let seconds = |line| Watchdog::new(line).seconds();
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
        let mut watchdog = Watchdog::new("epitaph.watchdog=300");
        assert_eq!(watchdog.renew(7 * SEC), Some(300));
        assert_eq!(watchdog.next(), Some(67 * SEC));
        assert_eq!(watchdog.renew(66 * SEC), None);
        // A machine that was paused goes on from the time it finds.
        assert_eq!(watchdog.renew(5000 * SEC), Some(300));
        assert_eq!(watchdog.next(), Some(5060 * SEC));
    }

    #[test]
    fn a_time_of_system_conf_replaces_that_of_the_command_line() {
        let (mut watchdog, problems) = with("epitaph.watchdog=300", "RuntimeWatchdogSec=1min");
        assert_eq!(problems, Vec::<String>::new());
        assert_eq!(watchdog.renew(7 * SEC), Some(60));
        assert_eq!(watchdog.next(), Some(37 * SEC));
        for none in ["", "off", "0"] {
            let (watchdog, problems) = with(
                "epitaph.watchdog=300",
                &format!("RuntimeWatchdogSec=1min\nRuntimeWatchdogSec={none}"),
            );
            assert_eq!(watchdog.seconds(), Some(300), "{none:?}");
            assert_eq!(problems, Vec::<String>::new(), "{none:?}");
        }
        assert_eq!(with("", "RuntimeWatchdogSec=off").0.seconds(), None);
        assert_eq!(with("", "RuntimeWatchdogSec=90500ms").0.seconds(), Some(91));
    }

    #[test]
    fn the_command_line_turns_it_off() {
        let settings = "RuntimeWatchdogSec=30\nRebootWatchdogSec=1min";
        let (mut watchdog, _) = with("epitaph.watchdog=0", settings);
        assert_eq!(watchdog.seconds(), None);
        assert_eq!(watchdog.renew(SEC), None);
        assert_eq!(watchdog.next(), None);
        assert_eq!(watchdog.end(true), None);
    }

    #[test]
    fn another_kernel_has_another_command_line() {
        let (mut watchdog, _) = with("epitaph.watchdog=300", "");
        assert_eq!(watchdog.renew(7 * SEC), Some(300));
        watchdog.follow("ro epitaph.watchdog=300");
        assert_eq!(watchdog.renew(8 * SEC), None);
        watchdog.follow("epitaph.watchdog=60");
        assert_eq!(watchdog.renew(9 * SEC), Some(60));
        watchdog.follow("");
        assert_eq!(watchdog.renew(10 * SEC), Some(0));
    }

    #[test]
    fn says_what_does_not_count_as_written() {
        let (watchdog, problems) = with("", "RuntimeWatchdogSec=5s");
        assert_eq!(watchdog.seconds(), Some(10));
        assert_eq!(
            problems,
            ["system.conf: RuntimeWatchdogSec=5s counts as 10s"]
        );

        let (watchdog, problems) = with(
            "epitaph.watchdog=300",
            "RuntimeWatchdogSec=20\nRuntimeWatchdogSec=soon\nRebootWatchdogSec=default",
        );
        assert_eq!(watchdog.seconds(), Some(20));
        assert_eq!(watchdog.end(true), Some(40));
        assert_eq!(
            problems,
            [
                "system.conf: RuntimeWatchdogSec=soon: not a time span",
                "system.conf: RebootWatchdogSec=default is not supported",
            ]
        );
    }

    #[test]
    fn a_restart_may_have_its_own_time() {
        let (watchdog, _) = with("epitaph.watchdog=300", "RebootWatchdogSec=1min");
        assert_eq!(watchdog.end(true), Some(60));
        assert_eq!(watchdog.end(false), Some(600));
        // It holds without a watchdog of the running system.
        let (watchdog, _) = with("", "ShutdownWatchdogSec=1min");
        assert_eq!(watchdog.seconds(), None);
        assert_eq!(watchdog.end(true), Some(60));
        assert_eq!(watchdog.end(false), None);
    }

    #[test]
    fn a_time_that_is_gone_is_taken_back() {
        let (mut watchdog, _) = with("", "RuntimeWatchdogSec=1min");
        assert_eq!(watchdog.renew(SEC), Some(60));
        watchdog.configure(&conf("RuntimeWatchdogSec=20"));
        // At once, as the time may be shorter.
        assert_eq!(watchdog.renew(2 * SEC), Some(20));
        watchdog.configure(&conf("RuntimeWatchdogSec=off"));
        assert_eq!(watchdog.next(), Some(0));
        assert_eq!(watchdog.renew(3 * SEC), Some(0));
        assert_eq!(watchdog.renew(4 * SEC), None);
        assert_eq!(watchdog.next(), None);
    }
}
