use crate::{
    arch::contract::mmu::{self, TranslationState},
    memory::physical::PhysicalAddress,
};

pub struct Mmu;

const SCTLR_EL1_M_BIT: u64 = 1;
const TTBR0_EL1_QEMU_BADDR_MASK: u64 = 0x0000_ffff_ffff_f000;

impl Mmu {
    pub fn translation_state(self) -> TranslationState {
        <Self as mmu::Mmu>::translation_state(self)
    }
}

impl mmu::Mmu for Mmu {
    fn translation_state(self) -> TranslationState {
        let sctlr_el1 = read_sctlr_el1();
        let enabled = sctlr_el1 & SCTLR_EL1_M_BIT != 0;
        let root_table = enabled.then(|| PhysicalAddress::new(mask_ttbr0_el1(read_ttbr0_el1())));

        TranslationState {
            enabled,
            root_table,
        }
    }
}

fn read_sctlr_el1() -> u64 {
    let value: u64;
    unsafe {
        core::arch::asm!("mrs {}, sctlr_el1", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

fn read_ttbr0_el1() -> u64 {
    let value: u64;
    unsafe {
        core::arch::asm!("mrs {}, ttbr0_el1", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

const fn mask_ttbr0_el1(value: u64) -> u64 {
    value & TTBR0_EL1_QEMU_BADDR_MASK
}

#[cfg(test)]
mod tests {
    use super::mask_ttbr0_el1;

    #[test]
    fn clears_ttbr0_metadata_bits() {
        assert_eq!(mask_ttbr0_el1(0xabcd_1234_5678_9fff), 0x0000_1234_5678_9000);
    }
}
