//! What a guest may set in its control registers. The CPU refuses most of it
//! itself, but knows nothing of what the kernel does not switch.

use crate::{cpuid::Allowed, Refused};

pub const CR0_PE: u64 = 1 << 0;
pub const CR0_WP: u64 = 1 << 16;
/// Always on.
pub const CR0_ET: u64 = 1 << 4;
const CR0_NW: u64 = 1 << 29;
const CR0_CD: u64 = 1 << 30;
pub const CR0_PG: u64 = 1 << 31;

/// Those that there are. A write to another one does nothing.
const CR0_BITS: u64 =
    CR0_PE | 0b1110 | CR0_ET | 1 << 5 | CR0_WP | 1 << 18 | CR0_NW | CR0_CD | CR0_PG;

pub const CR4_PSE: u64 = 1 << 4;
pub const CR4_PAE: u64 = 1 << 5;
pub const CR4_UMIP: u64 = 1 << 11;
pub const CR4_FSGSBASE: u64 = 1 << 16;
pub const CR4_PCIDE: u64 = 1 << 17;
pub const CR4_OSXSAVE: u64 = 1 << 18;
pub const CR4_SMEP: u64 = 1 << 20;
pub const CR4_SMAP: u64 = 1 << 21;
/// The bits of what every CPU with 64 bits has, from virtual interrupts of
/// 8086 programs to exceptions of SSE. Programs may read counters, of which
/// there are none.
pub const CR4_ALWAYS: u64 = 0x7ff;

pub const EFER_SCE: u64 = 1 << 0;
pub const EFER_LME: u64 = 1 << 8;
/// On once `EFER_LME` and `CR0_PG` are.
pub const EFER_LMA: u64 = 1 << 10;
pub const EFER_NXE: u64 = 1 << 11;
pub const EFER_FFXSR: u64 = 1 << 14;
pub const EFER_AIBRSE: u64 = 1 << 21;

/// The bits of `XCR0`. Those of AVX-512 go on and off together.
pub const X87: u64 = 1 << 0;
pub const SSE: u64 = 1 << 1;
pub const AVX: u64 = 1 << 2;
pub const AVX512: u64 = 0b111 << 5;

/// The registers that decide how the CPU reads addresses and code.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Control {
    pub cr0: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub efer: u64,
}

impl Control {
    pub fn has_long_mode(&self) -> bool {
        self.efer & EFER_LMA != 0
    }

    /// Whether the owner may set all of them at once, with code of 64 bits if
    /// `is_long_code`.
    pub fn check(&self, is_long_code: bool, allowed: &Allowed) -> Result<(), Refused> {
        let Control {
            cr0,
            cr3,
            cr4,
            efer,
        } = *self;
        let has = |register: u64, bits: u64| register & bits == bits;
        let is_long = has(efer, EFER_LME) && has(cr0, CR0_PG);
        let is_wrong = cr0 >> 32 != 0
            || has(cr0, CR0_NW) && !has(cr0, CR0_CD)
            || has(cr0, CR0_PG) && !has(cr0, CR0_PE)
            || cr4 & !allowed.cr4 != 0
            || efer & !allowed.efer != 0
            || is_long != self.has_long_mode()
            || is_long && (!has(cr4, CR4_PAE) || cr3 >> allowed.address_bits != 0)
            || !is_long && (is_long_code || has(cr4, CR4_PCIDE));
        refuse_if(is_wrong)
    }

    /// What the guest has once it writes `value` to `CR0`, from code of 64
    /// bits if `is_long_code`.
    pub fn write_cr0(&self, value: u64, is_long_code: bool) -> Result<Control, Refused> {
        let has = |bits: u64| value & bits == bits;
        let turns_paging = (value ^ self.cr0) & CR0_PG != 0;
        let is_long = has(CR0_PG) && self.efer & EFER_LME != 0;
        let is_wrong = value >> 32 != 0
            || has(CR0_NW) && !has(CR0_CD)
            || has(CR0_PG) && !has(CR0_PE)
            || turns_paging && is_long_code
            || turns_paging && is_long && self.cr4 & CR4_PAE == 0
            || !has(CR0_PG) && self.cr4 & CR4_PCIDE != 0;
        refuse_if(is_wrong)?;
        Ok(Control {
            cr0: value & CR0_BITS | CR0_ET,
            efer: self.efer & !EFER_LMA | if is_long { EFER_LMA } else { 0 },
            ..*self
        })
    }

    /// What the guest gets in `CR4` when it writes `value`.
    pub fn write_cr4(&self, value: u64, allowed: &Allowed) -> Result<u64, Refused> {
        let turns = |bit: u64| (value ^ self.cr4) & bit != 0;
        let is_wrong = value & !allowed.cr4 != 0
            || self.has_long_mode() && value & CR4_PAE == 0
            // The first address space has to have the number 0.
            || turns(CR4_PCIDE)
                && value & CR4_PCIDE != 0
                && (!self.has_long_mode() || self.cr3 & 0xfff != 0);
        refuse_if(is_wrong).map(|()| value)
    }

    /// What the guest gets in `EFER` when it writes `value`.
    pub fn write_efer(&self, value: u64, allowed: &Allowed) -> Result<u64, Refused> {
        let turns_long = (value ^ self.efer) & EFER_LME != 0;
        refuse_if(value & !allowed.efer != 0 || turns_long && self.cr0 & CR0_PG != 0)?;
        // This one the CPU sets.
        Ok(value & !EFER_LMA | self.efer & EFER_LMA)
    }
}

/// Whether `value` can be in `XCR0`.
pub fn check_xcr0(value: u64, allowed: &Allowed) -> Result<(), Refused> {
    let has_any = |bits: u64| value & bits != 0;
    let is_wrong = value & !allowed.xcr0 != 0
        || !has_any(X87)
        || has_any(AVX) && !has_any(SSE)
        || has_any(AVX512) && value & (AVX512 | AVX) != AVX512 | AVX;
    refuse_if(is_wrong)
}

fn refuse_if(is_wrong: bool) -> Result<(), Refused> {
    match is_wrong {
        true => Err(Refused),
        false => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LONG: u64 = EFER_LME | EFER_LMA;
    const ALLOWED: Allowed = Allowed {
        cr4: CR4_ALWAYS | CR4_PCIDE | CR4_OSXSAVE,
        efer: EFER_SCE | EFER_NXE | LONG,
        xcr0: X87 | SSE | AVX | AVX512,
        speculation: 0,
        prediction: 0,
        tsc_aux: false,
        address_bits: 40,
    };

    fn control(cr0: u64, cr3: u64, cr4: u64, efer: u64) -> Control {
        Control {
            cr0,
            cr3,
            cr4,
            efer,
        }
    }

    #[test]
    fn registers_have_to_fit_each_other() {
        const ON: u64 = CR0_PG | CR0_PE;
        for (is_fine, is_long_code, registers) in [
            // After a reset, protected mode, and 32 bits with and without PAE.
            (true, false, control(0x6000_0010, 0, 0, 0)),
            (true, false, control(CR0_PE, 0, 0, EFER_LME)),
            (true, false, control(ON, 0x1000, 0, 0)),
            (true, false, control(ON, 0x1000, CR4_PAE, EFER_NXE)),
            (true, true, control(ON, 0x1000, CR4_PAE, LONG)),
            (true, false, control(ON, 0x1000, CR4_PAE, LONG)),
            (true, true, control(ON, 0x1001, CR4_PAE | CR4_PCIDE, LONG)),
            (false, false, control(1 << 32, 0, 0, 0)),
            (false, false, control(CR0_NW, 0, 0, 0)),
            (false, false, control(CR0_PG, 0, 0, 0)),
            (false, false, control(CR0_PE, 0, CR4_SMEP, 0)),
            (false, false, control(CR0_PE, 0, 0, 1 << 12)),
            (false, false, control(CR0_PE, 0, CR4_PCIDE, 0)),
            (false, true, control(CR0_PE, 0, 0, 0)),
            // Long mode that is half on.
            (false, false, control(ON, 0, CR4_PAE, EFER_LME)),
            (false, false, control(CR0_PE, 0, CR4_PAE, LONG)),
            (false, true, control(ON, 0, 0, LONG)),
            (false, true, control(ON, 1 << 40, CR4_PAE, LONG)),
        ] {
            let result = registers.check(is_long_code, &ALLOWED);
            assert_eq!(result.is_ok(), is_fine, "{registers:x?}");
        }
    }

    #[test]
    fn a_guest_writes_one_after_the_other() {
        let long = control(CR0_PE | CR0_PG, 0x1000, CR4_PAE, LONG);
        let short = control(CR0_PE, 0x1000, CR4_PAE, 0);
        let cr4 = |from: Control, value: u64| from.write_cr4(value, &ALLOWED);
        assert_eq!(cr4(long, CR4_PAE | CR4_PCIDE), Ok(CR4_PAE | CR4_PCIDE));
        assert_eq!(cr4(long, 0), Err(Refused));
        assert_eq!(cr4(short, 0), Ok(0));
        assert_eq!(cr4(short, CR4_PCIDE), Err(Refused));
        assert_eq!(cr4(long, CR4_PAE | CR4_SMAP), Err(Refused));
        let numbered = Control {
            cr3: 0x1001,
            ..long
        };
        assert_eq!(cr4(numbered, CR4_PAE | CR4_PCIDE), Err(Refused));
        let on = Control {
            cr4: CR4_PAE | CR4_PCIDE,
            ..numbered
        };
        assert_eq!(cr4(on, on.cr4 | CR4_OSXSAVE), Ok(on.cr4 | CR4_OSXSAVE));

        let efer = |from: Control, value: u64| from.write_efer(value, &ALLOWED);
        assert_eq!(efer(short, EFER_LME), Ok(EFER_LME));
        assert_eq!(efer(short, LONG), Ok(EFER_LME));
        assert_eq!(efer(long, EFER_LME | EFER_NXE), Ok(LONG | EFER_NXE));
        assert_eq!(efer(long, 0), Err(Refused));
        assert_eq!(efer(short, 1 << 12), Err(Refused));
    }

    #[test]
    fn vectors_come_with_what_they_are_built_on() {
        for (value, is_fine) in [
            (X87, true),
            (X87 | SSE, true),
            (X87 | SSE | AVX, true),
            (X87 | SSE | AVX | AVX512, true),
            (0, false),
            (SSE, false),
            (X87 | AVX, false),
            (X87 | SSE | AVX512, false),
            (X87 | SSE | AVX | 1 << 5, false),
            (X87 | 1 << 9, false),
        ] {
            assert_eq!(check_xcr0(value, &ALLOWED).is_ok(), is_fine, "{value:b}");
        }
    }

    #[test]
    fn paging_turns_64_bits_on_and_off() {
        const ON: u64 = CR0_PG | CR0_PE | CR0_ET;
        let off = control(CR0_PE | CR0_ET, 0x1000, CR4_PAE, EFER_LME);
        let on = control(ON, 0x1000, CR4_PAE, LONG);
        assert_eq!(off.write_cr0(ON, false), Ok(on));
        assert_eq!(on.write_cr0(CR0_PE, false), Ok(off));
        // Without `LME` it is paging of 32 bits, and this bit takes no write.
        let short = control(0, 0x1000, 0, 0);
        let paged = control(ON, 0x1000, 0, 0);
        assert_eq!(short.write_cr0(CR0_PG | CR0_PE | 1 << 8, false), Ok(paged));

        let without_pae = control(CR0_PE, 0x1000, 0, EFER_LME);
        let numbered = control(ON, 0x1000, CR4_PAE | CR4_PCIDE, LONG);
        for (control, value, is_long_code) in [
            (off, 1 << 32 | CR0_PE, false),
            (off, CR0_NW, false),
            (off, CR0_PG, false),
            (without_pae, ON, false),
            // The next instruction would have no address.
            (on, CR0_PE, true),
            (numbered, CR0_PE, false),
        ] {
            assert_eq!(control.write_cr0(value, is_long_code), Err(Refused));
        }
    }
}
