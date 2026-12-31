//! What the kernel counts itself, without a counter of the processor.

use abi::Errno;

/// A counter of the kernel's own, by its number in `config`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Software {
    /// The time that goes by, in nanoseconds.
    CpuClock,
    /// The time that a thread runs, in nanoseconds. On a whole CPU that is the
    /// time that goes by.
    TaskClock,
    PageFaults,
    Switches,
    Migrations,
    MinorFaults,
    MajorFaults,
    /// Counts nothing, as what it is for never happens here: the kernel makes
    /// up for no instruction and no address that the processor refuses.
    Never,
    /// Counts nothing, for a program that wants what comes beside the counts.
    Dummy,
}

/// Something that happens and counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Occurs {
    Fault { has_read: bool },
    Switch,
    Migration,
}

impl Software {
    /// `ENOENT` for one that there is not: a program that asks for the output of
    /// a filter program or for switches between control groups goes without.
    pub fn numbered(config: u64) -> Result<Software, Errno> {
        Ok(match config {
            0 => Software::CpuClock,
            1 => Software::TaskClock,
            2 => Software::PageFaults,
            3 => Software::Switches,
            4 => Software::Migrations,
            5 => Software::MinorFaults,
            6 => Software::MajorFaults,
            7 | 8 => Software::Never,
            9 => Software::Dummy,
            _ => return Err(Errno::ENOENT),
        })
    }

    /// Whether the count is the time that the event runs.
    pub fn is_clock(self) -> bool {
        matches!(self, Software::CpuClock | Software::TaskClock)
    }

    pub fn counts_faults(self) -> bool {
        self.counts(Occurs::Fault { has_read: true }) || self == Software::MinorFaults
    }

    pub fn counts(self, what: Occurs) -> bool {
        match what {
            Occurs::Fault { has_read } => match self {
                Software::PageFaults => true,
                Software::MajorFaults => has_read,
                Software::MinorFaults => !has_read,
                _ => false,
            },
            Occurs::Switch => self == Software::Switches,
            Occurs::Migration => self == Software::Migrations,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_past_the_last_are_not_there() {
        assert_eq!(Software::numbered(0), Ok(Software::CpuClock));
        assert_eq!(Software::numbered(9), Ok(Software::Dummy));
        for number in [10, 11, 12, u64::MAX] {
            assert_eq!(Software::numbered(number), Err(Errno::ENOENT));
        }
    }

    #[test]
    fn a_fault_counts_for_all_and_for_its_kind() {
        let counting = |has_read| {
            (0..10)
                .filter(|&number| {
                    let event = Software::numbered(number).unwrap();
                    event.counts(Occurs::Fault { has_read })
                })
                .collect::<alloc::vec::Vec<_>>()
        };
        assert_eq!(counting(false), [2, 5]);
        assert_eq!(counting(true), [2, 6]);
        let of_faults = (0..10).filter(|&number| {
            let event = Software::numbered(number).unwrap();
            event.counts_faults()
        });
        assert!(of_faults.eq([2, 5, 6]));
    }
}
