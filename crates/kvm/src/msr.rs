//! The model-specific registers of a guest. Some it has for itself, as the CPU
//! switches them. Some are only kept here. All others it does not have.

use crate::{cpuid::Allowed, is_canonical, Refused};

/// The banks of machine checks, which nothing ever fills but the owner.
pub const BANKS: usize = 32;
/// Besides the number of banks, what an owner may say of them: that there is
/// one register to turn them on.
pub const BANKS_HAVE_CONTROL: u64 = 1 << 8;

const TSC: u32 = 0x10;
pub const APIC_BASE: u32 = 0x1b;
const TSC_ADJUST: u32 = 0x3b;
const SPEC_CTRL: u32 = 0x48;
const PRED_CMD: u32 = 0x49;
const MICROCODE: u32 = 0x8b;
const MTRR_CAP: u32 = 0xfe;
const MCG_CAP: u32 = 0x179;
const MCG_STATUS: u32 = 0x17a;
const MCG_CTL: u32 = 0x17b;
const MISC_ENABLE: u32 = 0x1a0;
const MTRR_VARIABLE: u32 = 0x200;
const PAT: u32 = 0x277;
const MTRR_DEFAULT: u32 = 0x2ff;
const BANK: u32 = 0x400;
/// The time at which the timer of a CPU's interrupt controller ends. Whoever
/// has the controller has this as well.
pub const TSC_DEADLINE: u32 = 0x6e0;
pub const EFER: u32 = 0xc000_0080;
const TSC_AUX: u32 = 0xc000_0103;
const HWCR: u32 = 0xc001_0015;
const DE_CFG: u32 = 0xc001_1029;

/// Eight ranges and the fixed ones, of which each may be written through.
const MTRR_CAP_VALUE: u64 = 1 << 10 | 1 << 8 | (VARIABLE as u64 / 2);
const VARIABLE: usize = 16;
const FIXED: usize = 11;
/// The first microcode of a CPU of family 6, as Linux has it.
const MICROCODE_AT_FIRST: u64 = 0x0100_0065;
/// `lfence` waits for all instructions before it.
const FENCES: u64 = 1 << 1;

const APIC_IS_FIRST: u64 = 1 << 8;
const APIC_IS_ON: u64 = 1 << 11;

/// Those of AMD's chipset and caches that firmware and kernels look at with
/// nothing to catch a fault. They are 0 and take 0.
const ZEROS: [u32; 8] = [
    0xc001_0010,
    0xc001_001f,
    0xc001_0055,
    0xc001_0058,
    0xc001_0112,
    0xc001_0113,
    0xc001_1022,
    0xc001_102a,
];

/// Those that an owner saves and restores, but for the ranges and banks.
pub const LIST: [u32; 22] = [
    TSC,
    APIC_BASE,
    TSC_ADJUST,
    SPEC_CTRL,
    MICROCODE,
    MCG_STATUS,
    MCG_CTL,
    0x174,
    0x175,
    0x176,
    MISC_ENABLE,
    PAT,
    TSC_DEADLINE,
    EFER,
    0xc000_0081,
    0xc000_0082,
    0xc000_0083,
    0xc000_0084,
    0xc000_0102,
    TSC_AUX,
    HWCR,
    MTRR_DEFAULT,
];

/// A register that the CPU switches, so that the guest needs no exit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Own {
    SysenterCs,
    SysenterEsp,
    SysenterEip,
    SpecCtrl,
    Star,
    LongStar,
    CompatStar,
    FlagMask,
    FsBase,
    GsBase,
    KernelGsBase,
}

impl Own {
    pub const ALL: [(u32, Own); 11] = [
        (0x174, Own::SysenterCs),
        (0x175, Own::SysenterEsp),
        (0x176, Own::SysenterEip),
        (SPEC_CTRL, Own::SpecCtrl),
        (0xc000_0081, Own::Star),
        (0xc000_0082, Own::LongStar),
        (0xc000_0083, Own::CompatStar),
        (0xc000_0084, Own::FlagMask),
        (0xc000_0100, Own::FsBase),
        (0xc000_0101, Own::GsBase),
        (0xc000_0102, Own::KernelGsBase),
    ];

    pub fn at(number: u32) -> Option<Own> {
        let found = Self::ALL.iter().find(|(at, _)| *at == number);
        found.map(|(_, own)| *own)
    }

    /// Whether the guest has it, as all but one it has on every CPU.
    pub fn is_there(self, allowed: &Allowed) -> bool {
        self != Own::SpecCtrl || allowed.speculation != 0
    }

    /// Whether `value` can be there. The CPU does not check what it loads for
    /// a guest.
    pub fn check(self, value: u64, allowed: &Allowed) -> Result<(), Refused> {
        let is_fine = match self {
            Own::SysenterCs | Own::Star | Own::FlagMask => true,
            Own::SpecCtrl => self.is_there(allowed) && value & !allowed.speculation == 0,
            _ => is_canonical(value),
        };
        is_fine.then_some(()).ok_or(Refused)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who {
    Guest,
    Owner,
}

/// What a write asks for besides that the value is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    None,
    /// The guest's TSC is another one: [`Msrs::tsc_offset`].
    Tsc,
    /// `rdtscp` reads another value: [`Msrs::tsc_aux`].
    TscAux,
    /// The CPU has its interrupt controller or not: [`Msrs::has_apic`].
    Apic,
    /// The CPU forgets the targets of branches, by this value of `PRED_CMD`.
    Forget(u64),
}

/// Those that the kernel keeps for a guest.
pub struct Msrs {
    /// What the guest's TSC is ahead of the CPU's.
    pub tsc_offset: u64,
    pub tsc_aux: u32,
    pub apic_base: u64,
    pub pat: u64,
    tsc_adjust: u64,
    misc_enable: u64,
    hwcr: u64,
    microcode: u64,
    mtrr_default: u64,
    mtrr_fixed: [u64; FIXED],
    mtrr_variable: [u64; VARIABLE],
    mcg_cap: u64,
    mcg_status: u64,
    mcg_ctl: u64,
    /// `CTL`, `STATUS`, `ADDR` and `MISC` of each.
    banks: [[u64; 4]; BANKS],
    /// Of the CPU that runs the guest.
    lfence_waits: bool,
}

impl Msrs {
    /// As after a reset, of the guest's first CPU or another.
    pub fn new(is_first: bool, lfence_waits: bool) -> Msrs {
        Msrs {
            tsc_offset: 0,
            tsc_aux: 0,
            apic_base: 0xfee0_0000 | APIC_IS_ON | if is_first { APIC_IS_FIRST } else { 0 },
            pat: 0x0007_0406_0007_0406,
            tsc_adjust: 0,
            misc_enable: 1,
            hwcr: 0,
            microcode: MICROCODE_AT_FIRST,
            mtrr_default: 0,
            mtrr_fixed: [0; FIXED],
            mtrr_variable: [0; VARIABLE],
            mcg_cap: 0,
            mcg_status: 0,
            mcg_ctl: 0,
            banks: [[0; 4]; BANKS],
            lfence_waits,
        }
    }

    pub fn has_apic(&self) -> bool {
        self.apic_base & APIC_IS_ON != 0
    }

    /// Makes as many banks of machine checks as `cap` says, all of them on.
    pub fn set_up_banks(&mut self, cap: u64) -> Result<(), Refused> {
        let count = cap as usize & 0xff;
        // Linux takes a field that nothing reads.
        let known = 0xff | BANKS_HAVE_CONTROL | 0xff_0000;
        if !(1..=BANKS).contains(&count) || cap & !known != 0 {
            return Err(Refused);
        }
        self.mcg_cap = cap;
        self.mcg_ctl = if self.has_mcg_ctl() { !0 } else { 0 };
        self.banks = [[!0, 0, 0, 0]; BANKS];
        Ok(())
    }

    fn has_mcg_ctl(&self) -> bool {
        self.mcg_cap & BANKS_HAVE_CONTROL != 0
    }

    /// The register of a bank that `number` is, if there is such a bank.
    fn bank(&self, number: u32) -> Option<(usize, usize)> {
        let at = number.checked_sub(BANK)? as usize;
        let count = self.mcg_cap as usize & 0xff;
        (at / 4 < count).then_some((at / 4, at % 4))
    }

    /// What `who` reads when the TSC of the CPU is `tsc`.
    pub fn read(&self, who: Who, number: u32, tsc: u64, allowed: &Allowed) -> Result<u64, Refused> {
        if let Some((bank, register)) = self.bank(number) {
            return Ok(self.banks[bank][register]);
        }
        if let Some(at) = fixed(number) {
            return Ok(self.mtrr_fixed[at]);
        }
        if let Some(at) = variable(number) {
            return Ok(self.mtrr_variable[at]);
        }
        Ok(match number {
            TSC => tsc.wrapping_add(self.tsc_offset),
            APIC_BASE => self.apic_base,
            TSC_ADJUST => self.tsc_adjust,
            MICROCODE => self.microcode,
            MTRR_CAP => MTRR_CAP_VALUE,
            MCG_CAP => self.mcg_cap,
            MCG_STATUS => self.mcg_status,
            MCG_CTL if self.has_mcg_ctl() => self.mcg_ctl,
            MISC_ENABLE => self.misc_enable,
            PAT => self.pat,
            MTRR_DEFAULT => self.mtrr_default,
            TSC_AUX if allowed.tsc_aux || who == Who::Owner => self.tsc_aux.into(),
            HWCR => self.hwcr,
            DE_CFG if self.lfence_waits => FENCES,
            DE_CFG => 0,
            _ if ZEROS.contains(&number) => 0,
            _ => return Err(Refused),
        })
    }

    pub fn write(
        &mut self,
        who: Who,
        number: u32,
        value: u64,
        tsc: u64,
        allowed: &Allowed,
    ) -> Result<Effect, Refused> {
        let when = |is_fine: bool| is_fine.then_some(()).ok_or(Refused);
        let is_owner = who == Who::Owner;
        if let Some((bank, register)) = self.bank(number) {
            // The guest turns a bank on or off, and clears what it found.
            let is_fine = match register {
                0 => value == 0 || value == !0,
                1 => value == 0 || self.hwcr & MAY_WRITE_STATUS != 0,
                _ => true,
            };
            when(is_owner || is_fine)?;
            self.banks[bank][register] = value;
            return Ok(Effect::None);
        }
        if let Some(at) = fixed(number) {
            when(value.to_le_bytes().into_iter().all(is_memory_type))?;
            self.mtrr_fixed[at] = value;
            return Ok(Effect::None);
        }
        if let Some(at) = variable(number) {
            let is_base = at % 2 == 0;
            let unused = if is_base { 0xf00 } else { 0x7ff };
            when(
                value >> allowed.address_bits == 0
                    && value & unused == 0
                    && (!is_base || is_memory_type(value as u8)),
            )?;
            self.mtrr_variable[at] = value;
            return Ok(Effect::None);
        }
        match number {
            TSC => {
                let offset = value.wrapping_sub(tsc);
                if !is_owner {
                    let moved = offset.wrapping_sub(self.tsc_offset);
                    self.tsc_adjust = self.tsc_adjust.wrapping_add(moved);
                }
                self.tsc_offset = offset;
                return Ok(Effect::Tsc);
            }
            // An owner sets both, and the TSC has it in it already.
            TSC_ADJUST if is_owner => self.tsc_adjust = value,
            TSC_ADJUST => {
                let moved = value.wrapping_sub(self.tsc_adjust);
                self.tsc_adjust = value;
                self.tsc_offset = self.tsc_offset.wrapping_add(moved);
                return Ok(Effect::Tsc);
            }
            APIC_BASE => {
                let flags = APIC_IS_FIRST | APIC_IS_ON;
                when(value & 0xfff & !flags == 0 && value >> allowed.address_bits == 0)?;
                self.apic_base = value;
                return Ok(Effect::Apic);
            }
            PRED_CMD => {
                when(allowed.prediction != 0 && value & !allowed.prediction == 0)?;
                if value != 0 {
                    return Ok(Effect::Forget(value));
                }
            }
            MICROCODE if is_owner => self.microcode = value,
            // Nobody loads any into a guest.
            MICROCODE => {}
            MCG_STATUS => {
                when(is_owner || value == 0)?;
                self.mcg_status = value;
            }
            MCG_CTL => {
                when(self.has_mcg_ctl() && (is_owner || value == 0 || value == !0))?;
                self.mcg_ctl = value;
            }
            MISC_ENABLE => self.misc_enable = value,
            PAT => {
                let is_type = |byte: u8| is_memory_type(byte) || byte == 7;
                when(value.to_le_bytes().into_iter().all(is_type))?;
                self.pat = value;
            }
            MTRR_DEFAULT => {
                when(value & !0xcff == 0 && is_memory_type(value as u8))?;
                self.mtrr_default = value;
            }
            TSC_AUX => {
                when(allowed.tsc_aux || is_owner && value == 0)?;
                // AMD's CPUs drop the upper half.
                self.tsc_aux = value as u32;
                return Ok(Effect::TscAux);
            }
            HWCR => {
                let value = value & !HWCR_IGNORED;
                when(value & !(MAY_WRITE_STATUS | HAS_ONE_SPEED) == 0)?;
                self.hwcr = value;
            }
            _ => when(ZEROS.contains(&number) && value == 0)?,
        }
        Ok(Effect::None)
    }
}

/// In `HWCR`: the status of a bank takes any value.
const MAY_WRITE_STATUS: u64 = 1 << 18;
/// In `HWCR`: the TSC counts at the speed of the highest state.
const HAS_ONE_SPEED: u64 = 1 << 24;
/// In `HWCR`: ways to work around errors of the first CPUs with 64 bits, which
/// kernels set and nothing here needs.
const HWCR_IGNORED: u64 = 1 << 3 | 1 << 6 | 1 << 8;

/// Whether memory can be so in an MTRR.
fn is_memory_type(byte: u8) -> bool {
    matches!(byte, 0 | 1 | 4 | 5 | 6)
}

fn fixed(number: u32) -> Option<usize> {
    Some(match number {
        0x250 => 0,
        0x258 | 0x259 => number as usize - 0x257,
        0x268..=0x26f => number as usize - 0x265,
        _ => return None,
    })
}

fn variable(number: u32) -> Option<usize> {
    let at = number.checked_sub(MTRR_VARIABLE)? as usize;
    (at < VARIABLE).then_some(at)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;
    use Who::{Guest, Owner};

    const ALLOWED: Allowed = Allowed {
        cr4: 0,
        efer: 0,
        xcr0: 0,
        speculation: 0b11,
        prediction: 1,
        tsc_aux: true,
        address_bits: 40,
    };

    fn msrs() -> Msrs {
        let mut msrs = Msrs::new(true, true);
        msrs.set_up_banks(BANKS_HAVE_CONTROL | 10).unwrap();
        msrs
    }

    fn is_there(msrs: &Msrs, number: u32) -> bool {
        Own::at(number).is_some() || msrs.read(Guest, number, 0, &ALLOWED).is_ok()
    }

    #[test]
    fn a_guest_has_no_others() {
        let mut msrs = msrs();
        // SMM's memory, debug control, counters, sampling, the states of
        // power, all of SVM, and what programs the CPU itself.
        for number in [
            0x9e,
            0x1d9,
            0xc1,
            0x186,
            0x38f,
            0x600,
            0x6e0,
            0x802,
            0xda0,
            0xc000_0104,
            0xc000_0e80,
            0xc001_0000,
            0xc001_0020,
            0xc001_0061,
            0xc001_0114,
            0xc001_0117,
            0xc001_0131,
            0xc001_0200,
            0xc001_1020,
            0xc001_1030,
        ] {
            for who in [Guest, Owner] {
                let read = msrs.read(who, number, 0, &ALLOWED);
                let write = msrs.write(who, number, 0, 0, &ALLOWED);
                assert_eq!((read, write), (Err(Refused), Err(Refused)), "{number:#x}");
            }
        }
        // `EFER` is the control registers' to check, and the deadline is at the
        // interrupt controller.
        let elsewhere = [EFER, TSC_DEADLINE];
        let all = [0, 0x4000_0000, 0xc000_0000, 0xc001_0000, 0xc001_1000];
        let all = all.into_iter().flat_map(|first| first..first + 0x1000);
        let count = all.filter(|&number| is_there(&msrs, number)).count();
        let single =
            LIST.len() - Own::ALL.len() + 2 - elsewhere.len() + [MTRR_CAP, MCG_CAP, DE_CFG].len();
        assert_eq!(
            count,
            Own::ALL.len() + single + FIXED + VARIABLE + 40 + ZEROS.len()
        );
        for number in LIST {
            let is_known = is_there(&msrs, number) || elsewhere.contains(&number);
            assert!(is_known, "{number:#x}");
        }
        // How `lfence` works and the microcode are the CPU's.
        assert_eq!(msrs.read(Guest, DE_CFG, 0, &ALLOWED), Ok(FENCES));
        for value in [0, FENCES] {
            let write = msrs.write(Guest, DE_CFG, value, 0, &ALLOWED);
            assert_eq!(write, Err(Refused));
        }
        assert_eq!(
            msrs.write(Guest, MICROCODE, 7, 0, &ALLOWED),
            Ok(Effect::None)
        );
        let microcode = msrs.read(Guest, MICROCODE, 0, &ALLOWED);
        assert_eq!(microcode, Ok(MICROCODE_AT_FIRST));
    }

    #[test]
    fn values_are_checked() {
        let mut msrs = msrs();
        let wrong_everywhere = 1 << 40;
        for (number, right, wrong) in [
            (PAT, 0x0007_0406_0107_0506, 0x0302),
            (MTRR_VARIABLE, 0xff_c000_0006, wrong_everywhere),
            (MTRR_VARIABLE, 0xc000_0005, 0xc000_0002),
            (MTRR_VARIABLE + 1, 0xff_c000_0800, 0x400),
            (0x250, 0x0606_0606_0606_0606, 7),
            (0x26f, 0x0501, 0x03),
            (MTRR_DEFAULT, 0xc06, 0x1006),
            (APIC_BASE, 0xfee0_0900, 0xfee0_0d00),
            (APIC_BASE, 0x1_0000, wrong_everywhere),
            (HWCR, HAS_ONE_SPEED, 1 << 4),
            (MCG_STATUS, 0, 1),
            (MCG_CTL, !0, 1),
            (BANK, 0, 1),
            (BANK + 37, 0, 1),
            (ZEROS[0], 0, 1),
        ] {
            assert!(
                msrs.write(Guest, number, right, 0, &ALLOWED).is_ok(),
                "{number:#x}"
            );
            let write = msrs.write(Guest, number, wrong, 0, &ALLOWED);
            assert_eq!(write, Err(Refused), "{number:#x}");
            let read = msrs.read(Guest, number, 0, &ALLOWED);
            assert_eq!(read, Ok(right), "{number:#x}");
        }
        for number in [MTRR_CAP, MCG_CAP] {
            let write = msrs.write(Guest, number, 0, 0, &ALLOWED);
            assert_eq!(write, Err(Refused));
        }
        // What works around old errors is taken and forgotten.
        assert_eq!(
            msrs.write(Guest, HWCR, 0x148, 0, &ALLOWED),
            Ok(Effect::None)
        );
        assert_eq!(msrs.read(Guest, HWCR, 0, &ALLOWED), Ok(0));
    }

    #[test]
    fn a_guest_has_as_many_banks_as_the_owner_said() {
        let mut msrs = Msrs::new(false, false);
        let has = |msrs: &Msrs, bank: u32| msrs.read(Guest, BANK + 4 * bank, 0, &ALLOWED);
        assert_eq!(has(&msrs, 0), Err(Refused));
        for cap in [0, BANKS as u64 + 1, 1 << 24 | 1] {
            assert_eq!(msrs.set_up_banks(cap), Err(Refused));
        }
        msrs.set_up_banks(2).unwrap();
        assert_eq!(
            [0, 1, 2].map(|bank| has(&msrs, bank)),
            [Ok(!0), Ok(!0), Err(Refused)]
        );
        assert_eq!(msrs.read(Guest, MCG_CTL, 0, &ALLOWED), Err(Refused));
        // The owner reports an error, which the guest reads and clears.
        let status = BANK + 5;
        assert!(msrs.write(Owner, status, 0xbd00, 0, &ALLOWED).is_ok());
        assert_eq!(msrs.read(Guest, status, 0, &ALLOWED), Ok(0xbd00));
        assert_eq!(msrs.write(Guest, status, 5, 0, &ALLOWED), Err(Refused));
        assert!(msrs
            .write(Guest, HWCR, MAY_WRITE_STATUS, 0, &ALLOWED)
            .is_ok());
        assert!(msrs.write(Guest, status, 5, 0, &ALLOWED).is_ok());
    }

    #[test]
    fn the_clock_and_its_correction_move_together() {
        let mut msrs = msrs();
        let read = |msrs: &Msrs, tsc: u64| {
            [TSC, TSC_ADJUST].map(|number| msrs.read(Guest, number, tsc, &ALLOWED).unwrap())
        };
        let write = |msrs: &mut Msrs, who, number, value, tsc| {
            msrs.write(who, number, value, tsc, &ALLOWED).unwrap()
        };
        assert_eq!(write(&mut msrs, Owner, TSC, 0, 1000), Effect::Tsc);
        assert_eq!(read(&msrs, 1010), [10, 0]);
        assert_eq!(write(&mut msrs, Guest, TSC, 5, 1010), Effect::Tsc);
        assert_eq!(read(&msrs, 1010), [5, (-5i64) as u64]);
        assert_eq!(write(&mut msrs, Guest, TSC_ADJUST, 20, 1010), Effect::Tsc);
        assert_eq!(read(&msrs, 1010), [30, 20]);
        assert_eq!(write(&mut msrs, Owner, TSC_ADJUST, 1, 1010), Effect::None);
        assert_eq!(read(&msrs, 1010), [30, 1]);
    }

    #[test]
    fn a_guest_gets_only_what_it_was_told_of() {
        let mut msrs = msrs();
        let forget = |msrs: &mut Msrs, value, allowed: &Allowed| {
            msrs.write(Guest, PRED_CMD, value, 0, allowed)
        };
        assert_eq!(forget(&mut msrs, 1, &ALLOWED), Ok(Effect::Forget(1)));
        assert_eq!(forget(&mut msrs, 0, &ALLOWED), Ok(Effect::None));
        assert_eq!(forget(&mut msrs, 0x80, &ALLOWED), Err(Refused));
        assert_eq!(msrs.read(Guest, PRED_CMD, 0, &ALLOWED), Err(Refused));
        let none = Allowed {
            address_bits: 40,
            ..Allowed::default()
        };
        assert_eq!(forget(&mut msrs, 0, &none), Err(Refused));
        assert_eq!(msrs.read(Guest, TSC_AUX, 0, &none), Err(Refused));
        assert_eq!(msrs.write(Guest, TSC_AUX, 0, 0, &none), Err(Refused));
        let written = msrs.write(Guest, TSC_AUX, 7 << 32 | 5, 0, &ALLOWED);
        assert_eq!(written, Ok(Effect::TscAux));
        assert_eq!(msrs.read(Guest, TSC_AUX, 0, &ALLOWED), Ok(5));
        // An owner may write back what it read.
        msrs.tsc_aux = 0;
        assert_eq!(msrs.read(Owner, TSC_AUX, 0, &none), Ok(0));
        assert!(msrs.write(Owner, TSC_AUX, 0, 0, &none).is_ok());

        let high = 0xffff_8000_0000_0000;
        for (own, value, is_fine) in [
            (Own::LongStar, high, true),
            (Own::LongStar, 1 << 47, false),
            (Own::KernelGsBase, 1 << 63, false),
            (Own::SysenterEip, high - 1, false),
            (Own::Star, 1 << 63, true),
            (Own::SpecCtrl, 0b10, true),
            (Own::SpecCtrl, 0b100, false),
        ] {
            assert_eq!(own.check(value, &ALLOWED).is_ok(), is_fine, "{own:?}");
        }
        assert_eq!(Own::SpecCtrl.check(0, &none), Err(Refused));
        let there: Vec<Own> = Own::ALL.map(|(_, own)| own).into();
        assert_eq!(there.iter().filter(|own| own.is_there(&none)).count(), 10);
    }
}
