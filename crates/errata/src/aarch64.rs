//! By `MIDR_EL1` and the ID registers.

use crate::leaks::{NOT_AFFECTED, VULNERABLE};

const ARM: u64 = 0x41;
const BROADCOM: u64 = 0x42;
const CAVIUM: u64 = 0x43;
const HISILICON: u64 = 0x48;
const NVIDIA: u64 = 0x4e;
const QUALCOMM: u64 = 0x51;

/// What a CPU says of itself.
#[derive(Clone, Copy, Debug)]
pub struct Cpu {
    pub midr: u64,
    /// `ID_AA64PFR0_EL1`.
    pub pfr0: u64,
    /// `ID_AA64MMFR1_EL1`.
    pub mmfr1: u64,
}

/// What another program can have the branch predictor do in the kernel, the
/// least first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Branches {
    Nothing,
    /// An exception clears the history of branches.
    HistoryCleared,
    /// It chooses among the kernel's own targets, by the history that it
    /// leaves.
    History,
    /// It gives the kernel's branches targets.
    Targets,
}

impl Branches {
    pub const fn text(self) -> &'static str {
        match self {
            Branches::Nothing => NOT_AFFECTED,
            Branches::HistoryCleared => "Mitigation: CSV2, BHB",
            Branches::History => "Mitigation: CSV2, but not BHB",
            Branches::Targets => VULNERABLE,
        }
    }
}

impl Cpu {
    const fn part(&self) -> (u64, u64) {
        (self.midr >> 24 & 0xff, self.midr >> 4 & 0xfff)
    }

    /// Whether a program reads the kernel's memory through its own addresses.
    pub const fn has_meltdown(&self) -> bool {
        let csv3 = self.pfr0 >> 60 & 0xf;
        let is_safe = matches!(
            self.part(),
            // Cortex-A35, A53, A55, A57, A72 and A73, Brahma-B53, Vulcan and
            // ThunderX2, TSV110, Carmel, and those of Kryo.
            (ARM, 0xd03 | 0xd04 | 0xd05 | 0xd07 | 0xd08 | 0xd09)
                | (BROADCOM, 0x100 | 0x516)
                | (CAVIUM, 0x0af)
                | (HISILICON, 0xd01)
                | (NVIDIA, 0x004)
                | (QUALCOMM, 0x800 | 0x801 | 0x803 | 0x805)
        );
        csv3 == 0 && !is_safe
    }

    /// What nobody asks is the firmware, which knows of some CPUs without
    /// `CSV2` that they are safe.
    pub const fn branches(&self) -> Branches {
        let csv2 = self.pfr0 >> 56 & 0xf;
        let has_safe_targets = csv2 != 0
            || matches!(
                self.part(),
                (ARM, 0xd03..=0xd05)
                    | (BROADCOM, 0x100)
                    | (HISILICON, 0xd01)
                    | (QUALCOMM, 0x801 | 0x803 | 0x805)
            );
        let has_safe_history = csv2 == 3
            || matches!(
                self.part(),
                (ARM, 0xd03..=0xd05 | 0xd46 | 0xd80)
                    | (BROADCOM, 0x100)
                    | (QUALCOMM, 0x801 | 0x803 | 0x805)
            );
        let clears_history = self.mmfr1 >> 60 & 0xf != 0;
        if !has_safe_targets {
            Branches::Targets
        } else if has_safe_history {
            Branches::Nothing
        } else if clears_history {
            Branches::HistoryCleared
        } else {
            Branches::History
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CSV2: u64 = 1 << 56;
    const CSV2_3: u64 = 3 << 56;
    const CSV3: u64 = 1 << 60;
    const ECBHB: u64 = 1 << 60;

    #[test]
    fn leaks() {
        for (name, midr, pfr0, mmfr1, meltdown, branches) in [
            ("A53", 0x410f_d034, 0, 0, false, Branches::Nothing),
            ("A72 r0p3", 0x410f_d083, 0, 0, false, Branches::Targets),
            ("A72 r1p0", 0x411f_d080, CSV2, 0, false, Branches::History),
            ("A75", 0x410f_d0a0, 0, 0, true, Branches::Targets),
            ("N1", 0x414f_d0c1, CSV2 | CSV3, 0, false, Branches::History),
            ("V2", 0x410f_d4f0, CSV2 | CSV3, 0, false, Branches::History),
            (
                "V3",
                0x410f_d840,
                CSV2 | CSV3,
                ECBHB,
                false,
                Branches::HistoryCleared,
            ),
            (
                "one with CSV2_3",
                0x610f_0000,
                CSV2_3 | CSV3,
                0,
                false,
                Branches::Nothing,
            ),
            ("one that says nothing", 0, 0, 0, true, Branches::Targets),
        ] {
            let cpu = Cpu { midr, pfr0, mmfr1 };
            assert_eq!(cpu.has_meltdown(), meltdown, "{name}");
            assert_eq!(cpu.branches(), branches, "{name}");
        }
    }
}
