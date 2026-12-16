//! Linux AArch64 ELF capabilities and the fields visible through MRS.
//! Words are numbered as in AT_HWCAP, AT_HWCAP2 and AT_HWCAP3.

/// ID_AA64 registers, indexed by CRm (starting at 4) and op2.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(usize)]
pub enum Register {
    Pfr0 = 0,
    Pfr1,
    Pfr2,
    Zfr0 = 4,
    Smfr0,
    Fpfr0 = 7,
    Dfr0 = 8,
    Isar0 = 16,
    Isar1,
    Isar2,
    Isar3,
    Mmfr0 = 24,
    Mmfr1,
    Mmfr2,
    Mmfr3,
}

use Register::*;

/// Each field gives its register, low bit and least implemented level.
/// Managed features need additional kernel support before EL0 can use them.
#[derive(Clone, Copy, Debug)]
pub enum Source {
    Id(Register, u8, u8),
    Managed(Register, u8, u8),
    EventStream,
    Cpuid,
    PacAddress,
    PacGeneric,
}

use Source::*;

pub struct Feature {
    pub word: usize,
    pub bit: u8,
    pub name: &'static str,
    pub source: Source,
}

const fn cap(word: usize, bit: u8, name: &'static str, source: Source) -> Feature {
    Feature {
        word,
        bit,
        name,
        source,
    }
}

pub const FEATURES: &[Feature] = &[
    cap(1, 0, "fp", Id(Pfr0, 16, 0)),
    cap(1, 1, "asimd", Id(Pfr0, 20, 0)),
    cap(1, 2, "evtstrm", EventStream),
    cap(1, 3, "aes", Id(Isar0, 4, 1)),
    cap(1, 4, "pmull", Id(Isar0, 4, 2)),
    cap(1, 5, "sha1", Id(Isar0, 8, 1)),
    cap(1, 6, "sha2", Id(Isar0, 12, 1)),
    cap(1, 7, "crc32", Id(Isar0, 16, 1)),
    cap(1, 8, "atomics", Id(Isar0, 20, 2)),
    cap(1, 9, "fphp", Id(Pfr0, 16, 1)),
    cap(1, 10, "asimdhp", Id(Pfr0, 20, 1)),
    cap(1, 11, "cpuid", Cpuid),
    cap(1, 12, "asimdrdm", Id(Isar0, 28, 1)),
    cap(1, 13, "jscvt", Id(Isar1, 12, 1)),
    cap(1, 14, "fcma", Id(Isar1, 16, 1)),
    cap(1, 15, "lrcpc", Id(Isar1, 20, 1)),
    cap(1, 16, "dcpop", Id(Isar1, 0, 1)),
    cap(1, 17, "sha3", Id(Isar0, 32, 1)),
    cap(1, 18, "sm3", Id(Isar0, 36, 1)),
    cap(1, 19, "sm4", Id(Isar0, 40, 1)),
    cap(1, 20, "asimddp", Id(Isar0, 44, 1)),
    cap(1, 21, "sha512", Id(Isar0, 12, 2)),
    cap(1, 22, "sve", Managed(Pfr0, 32, 1)),
    cap(1, 23, "asimdfhm", Id(Isar0, 48, 1)),
    cap(1, 24, "dit", Id(Pfr0, 48, 1)),
    cap(1, 25, "uscat", Id(Mmfr2, 32, 1)),
    cap(1, 26, "ilrcpc", Id(Isar1, 20, 2)),
    cap(1, 27, "flagm", Id(Isar0, 52, 1)),
    cap(1, 28, "ssbs", Id(Pfr1, 4, 2)),
    cap(1, 29, "sb", Id(Isar1, 36, 1)),
    cap(1, 30, "paca", PacAddress),
    cap(1, 31, "pacg", PacGeneric),
    cap(1, 32, "gcs", Managed(Pfr1, 44, 1)),
    cap(1, 33, "cmpbr", Id(Isar2, 52, 2)),
    cap(1, 34, "fprcvt", Id(Isar3, 28, 1)),
    cap(1, 35, "f8mm8", Managed(Fpfr0, 27, 1)),
    cap(1, 36, "f8mm4", Managed(Fpfr0, 26, 1)),
    cap(1, 37, "svef16mm", Managed(Zfr0, 48, 1)),
    cap(1, 38, "sveeltperm", Managed(Zfr0, 12, 1)),
    cap(1, 39, "sveaes2", Managed(Zfr0, 4, 3)),
    cap(1, 40, "svebfscale", Managed(Zfr0, 24, 2)),
    cap(1, 41, "sve2p2", Managed(Zfr0, 0, 3)),
    cap(1, 42, "sme2p2", Managed(Smfr0, 56, 3)),
    cap(1, 43, "smesbitperm", Managed(Smfr0, 25, 1)),
    cap(1, 44, "smeaes", Managed(Smfr0, 24, 1)),
    cap(1, 45, "smesfexpa", Managed(Smfr0, 23, 1)),
    cap(1, 46, "smestmop", Managed(Smfr0, 16, 1)),
    cap(1, 47, "smesmop4", Managed(Smfr0, 0, 1)),
    cap(2, 0, "dcpodp", Id(Isar1, 0, 2)),
    cap(2, 1, "sve2", Managed(Zfr0, 0, 1)),
    cap(2, 2, "sveaes", Managed(Zfr0, 4, 1)),
    cap(2, 3, "svepmull", Managed(Zfr0, 4, 2)),
    cap(2, 4, "svebitperm", Managed(Zfr0, 16, 1)),
    cap(2, 5, "svesha3", Managed(Zfr0, 32, 1)),
    cap(2, 6, "svesm4", Managed(Zfr0, 40, 1)),
    cap(2, 7, "flagm2", Id(Isar0, 52, 2)),
    cap(2, 8, "frint", Id(Isar1, 32, 1)),
    cap(2, 9, "svei8mm", Managed(Zfr0, 44, 1)),
    cap(2, 10, "svef32mm", Managed(Zfr0, 52, 1)),
    cap(2, 11, "svef64mm", Managed(Zfr0, 56, 1)),
    cap(2, 12, "svebf16", Managed(Zfr0, 20, 1)),
    cap(2, 13, "i8mm", Id(Isar1, 52, 1)),
    cap(2, 14, "bf16", Id(Isar1, 44, 1)),
    cap(2, 15, "dgh", Id(Isar1, 48, 1)),
    cap(2, 16, "rng", Id(Isar0, 60, 1)),
    cap(2, 17, "bti", Managed(Pfr1, 0, 1)),
    cap(2, 18, "mte", Managed(Pfr1, 8, 2)),
    cap(2, 19, "ecv", Id(Mmfr0, 60, 1)),
    cap(2, 20, "afp", Id(Mmfr1, 44, 1)),
    cap(2, 21, "rpres", Id(Isar2, 4, 1)),
    cap(2, 22, "mte3", Managed(Pfr1, 8, 3)),
    cap(2, 23, "sme", Managed(Pfr1, 24, 1)),
    cap(2, 24, "smei16i64", Managed(Smfr0, 52, 15)),
    cap(2, 25, "smef64f64", Managed(Smfr0, 48, 1)),
    cap(2, 26, "smei8i32", Managed(Smfr0, 36, 15)),
    cap(2, 27, "smef16f32", Managed(Smfr0, 35, 1)),
    cap(2, 28, "smeb16f32", Managed(Smfr0, 34, 1)),
    cap(2, 29, "smef32f32", Managed(Smfr0, 32, 1)),
    cap(2, 30, "smefa64", Managed(Smfr0, 63, 1)),
    cap(2, 31, "wfxt", Id(Isar2, 0, 2)),
    cap(2, 32, "ebf16", Id(Isar1, 44, 2)),
    cap(2, 33, "sveebf16", Managed(Zfr0, 20, 2)),
    cap(2, 34, "cssc", Id(Isar2, 52, 1)),
    cap(2, 35, "rprfm", Id(Isar2, 48, 1)),
    cap(2, 36, "sve2p1", Managed(Zfr0, 0, 2)),
    cap(2, 37, "sme2", Managed(Smfr0, 56, 1)),
    cap(2, 38, "sme2p1", Managed(Smfr0, 56, 2)),
    cap(2, 39, "smei16i32", Managed(Smfr0, 44, 5)),
    cap(2, 40, "smebi32i32", Managed(Smfr0, 33, 1)),
    cap(2, 41, "smeb16b16", Managed(Smfr0, 43, 1)),
    cap(2, 42, "smef16f16", Managed(Smfr0, 42, 1)),
    cap(2, 43, "mops", Managed(Isar2, 16, 1)),
    cap(2, 44, "hbc", Id(Isar2, 20, 1)),
    cap(2, 45, "sveb16b16", Managed(Zfr0, 24, 1)),
    cap(2, 46, "lrcpc3", Id(Isar1, 20, 3)),
    cap(2, 47, "lse128", Id(Isar0, 20, 3)),
    cap(2, 48, "fpmr", Managed(Pfr2, 32, 1)),
    cap(2, 49, "lut", Id(Isar2, 56, 1)),
    cap(2, 50, "faminmax", Id(Isar3, 4, 1)),
    cap(2, 51, "f8cvt", Managed(Fpfr0, 31, 1)),
    cap(2, 52, "f8fma", Managed(Fpfr0, 30, 1)),
    cap(2, 53, "f8dp4", Managed(Fpfr0, 29, 1)),
    cap(2, 54, "f8dp2", Managed(Fpfr0, 28, 1)),
    cap(2, 55, "f8e4m3", Managed(Fpfr0, 1, 1)),
    cap(2, 56, "f8e5m2", Managed(Fpfr0, 0, 1)),
    cap(2, 57, "smelutv2", Managed(Smfr0, 60, 1)),
    cap(2, 58, "smef8f16", Managed(Smfr0, 41, 1)),
    cap(2, 59, "smef8f32", Managed(Smfr0, 40, 1)),
    cap(2, 60, "smesf8fma", Managed(Smfr0, 30, 1)),
    cap(2, 61, "smesf8dp4", Managed(Smfr0, 29, 1)),
    cap(2, 62, "smesf8dp2", Managed(Smfr0, 28, 1)),
    cap(2, 63, "poe", Managed(Mmfr3, 16, 1)),
    cap(3, 0, "mtefar", Managed(Pfr2, 8, 1)),
    cap(3, 1, "mtestoreonly", Managed(Pfr2, 4, 1)),
    cap(3, 2, "lsfe", Id(Isar3, 16, 1)),
    cap(3, 3, "ls64", Managed(Isar1, 60, 1)),
    cap(3, 4, "sveb16mm", Managed(Zfr0, 24, 3)),
    cap(3, 5, "sve2p3", Managed(Zfr0, 0, 4)),
    cap(3, 6, "smelut6", Managed(Smfr0, 61, 1)),
    cap(3, 7, "sme2p3", Managed(Smfr0, 56, 4)),
    cap(3, 8, "f16mm", Id(Fpfr0, 15, 1)),
    cap(3, 9, "f16f32dot", Id(Isar0, 48, 2)),
    cap(3, 10, "f16f32mm", Id(Isar0, 48, 3)),
    cap(3, 11, "svelut6", Managed(Isar2, 56, 2)),
];

/// The ID_AA64 registers at S3_0_C0_C{4..7}_{0..7}.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Registers(pub [u64; 32]);

impl Registers {
    pub fn set(&mut self, reg: Register, value: u64) {
        self.0[reg as usize] = value;
    }

    fn level(&self, reg: Register, shift: u8) -> i8 {
        let mask = match (reg, shift) {
            (Fpfr0, _) => 1,
            (Smfr0, 36 | 44 | 52 | 56) => 15,
            (Smfr0, _) => 1,
            _ => 15,
        };
        let value = (self.0[reg as usize] >> shift & mask) as i8;
        // FP and AdvSIMD are signed. Minus one means absent, zero means present.
        if reg == Pfr0 && matches!(shift, 16 | 20) {
            value << 4 >> 4
        } else {
            value
        }
    }

    /// The common EL0 view. Leave out all fields without a usable capability,
    /// even when they share a register with visible fields.
    pub fn common<'a>(cpus: impl IntoIterator<Item = &'a Self, IntoIter: Clone>) -> Self {
        let cpus = cpus.into_iter();
        let mut ids = Self::default();
        // EL0 and EL1 run AArch64.
        ids.set(Pfr0, 0x11);
        // Linux uses the baseline DebugVer and the six granule fields'
        // encodings for "not supported" when hiding these registers.
        ids.set(Dfr0, 6);
        ids.set(Mmfr0, 0x0111_ff00_0000);
        for feature in FEATURES {
            if let Id(reg, shift, _) = feature.source {
                let level = cpus.clone().map(|cpu| cpu.level(reg, shift)).min().unwrap();
                ids.0[reg as usize] |= (level as u64 & 15) << shift;
            }
        }
        ids
    }

    /// What a program can infer from MRS alone. The timer's event stream
    /// depends on a control register and is advertised separately.
    pub fn supports(&self, source: Source) -> bool {
        match source {
            Cpuid => true,
            EventStream => false,
            PacAddress => {
                self.level(Isar1, 4) > 0 || self.level(Isar1, 8) > 0 || self.level(Isar2, 12) > 0
            }
            PacGeneric => {
                self.level(Isar1, 24) > 0 || self.level(Isar1, 28) > 0 || self.level(Isar2, 8) > 0
            }
            Managed(Zfr0, _, _) | Managed(Isar2, 56, _) if self.level(Pfr0, 32) == 0 => false,
            Managed(Smfr0, _, _) if self.level(Pfr1, 24) == 0 => false,
            Id(reg, shift, min) | Managed(reg, shift, min) => self.level(reg, shift) >= min as i8,
        }
    }

    pub fn hwcaps(&self) -> [u64; 3] {
        let mut words = [0; 3];
        for feature in FEATURES {
            if self.supports(feature.source) {
                words[feature.word - 1] |= 1 << feature.bit;
            }
        }
        words
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_levels_are_numeric_and_signed_where_required() {
        let mut a = Registers::default();
        let mut b = Registers::default();
        a.set(Pfr0, 0x11_0000);
        b.set(Pfr0, 0x0f_0000);
        a.set(Isar0, 0x20_2020);
        b.set(Isar0, 0x30_1010);
        a.set(Isar1, 2 << 20);
        b.set(Isar1, 1 << 20);
        let ids = Registers::common(&[a, b]);
        assert_eq!(ids, Registers::common(&[b, a]));
        assert_eq!(ids.0[Pfr0 as usize], 0x0f_0011);
        assert_eq!(ids.0[Isar0 as usize], 0x20_1010);
        assert_eq!(ids.0[Isar1 as usize], 1 << 20);
        assert_eq!(ids.hwcaps(), [0x894a, 0, 0]);
    }

    #[test]
    fn fields_that_need_kernel_state_stay_hidden() {
        let ids = Registers::common(&[Registers([u64::MAX; 32])]);
        assert_eq!(ids.0[Isar0 as usize], 0xf0ff_ffff_f0ff_fff0);
        assert_eq!(ids.0[Fpfr0 as usize], 1 << 15);
        assert_eq!(ids.0[Isar2 as usize] & 0x000f_ff00, 0);
        for feature in FEATURES {
            if !matches!(feature.source, Id(..) | Cpuid) {
                assert!(!ids.supports(feature.source), "{}", feature.name);
            }
        }
        let [first, second, third] = ids.hwcaps();
        assert_ne!(first & (1 << 33), 0);
        assert_ne!(second & (1 << 47), 0);
        assert_eq!(third, 0x704);
    }
}
