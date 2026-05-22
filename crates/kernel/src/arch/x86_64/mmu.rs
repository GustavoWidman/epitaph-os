use crate::{
    arch::contract::mmu::{self, TranslationState},
    memory::physical::PhysicalAddress,
};

pub struct Mmu;

const CR0_PG_BIT: u64 = 1 << 31;
const PAGE_MASK: u64 = !0xfff;

impl Mmu {
    pub fn translation_state(self) -> TranslationState {
        <Self as mmu::Mmu>::translation_state(self)
    }
}

impl mmu::Mmu for Mmu {
    fn translation_state(self) -> TranslationState {
        let cr0 = read_cr0();
        let enabled = cr0 & CR0_PG_BIT != 0;
        let root_table = enabled.then(|| PhysicalAddress::new(mask_cr3(read_cr3())));

        TranslationState {
            enabled,
            root_table,
        }
    }
}

fn read_cr0() -> u64 {
    let value: u64;
    unsafe {
        core::arch::asm!("mov {}, cr0", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

fn read_cr3() -> u64 {
    let value: u64;
    unsafe {
        core::arch::asm!("mov {}, cr3", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

const fn mask_cr3(value: u64) -> u64 {
    value & PAGE_MASK
}

#[cfg(test)]
mod tests {
    use super::mask_cr3;

    #[test]
    fn masks_cr3_to_page_boundary() {
        assert_eq!(mask_cr3(0x1234_5678_9abc_def0), 0x1234_5678_9abc_d000);
    }
}
