//! Who may count what, by `kernel.perf_event_paranoid`.

use abi::Errno;

/// What `kernel.perf_event_paranoid` says. The higher it is, the less may those
/// do who have no capability for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Level(pub i32);

/// What an event shows besides what the caller's own threads do in their
/// programs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wants {
    /// What happens in the kernel.
    pub kernel: bool,
    /// What everybody does on a CPU.
    pub whole_cpu: bool,
}

impl Level {
    /// `EACCES` unless whoever has no capability may have an event that `wants`
    /// this.
    pub fn check(self, wants: Wants) -> Result<(), Errno> {
        match wants.kernel && self.0 > 1 || wants.whole_cpu && self.0 > 0 {
            true => Err(Errno::EACCES),
            false => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_level_takes_one_more_away() {
        let may = |level, kernel, whole_cpu| {
            let wants = Wants { kernel, whole_cpu };
            Level(level).check(wants).is_ok()
        };
        for level in [-1, 0, 1, 2, 3] {
            assert!(may(level, false, false));
            assert_eq!(may(level, true, false), level <= 1);
            assert_eq!(may(level, false, true), level <= 0);
            assert_eq!(may(level, true, true), level <= 0);
        }
    }
}
