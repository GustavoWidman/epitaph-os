//! Addressing forms used for guest memory. Ordered forms have their own
//! displacement limits and a plain instruction for alignment retries.
use super::{Arm, Ordered, DMB_ISH};

impl Arm {
    pub(in crate::emit::arm) fn word_pair(
        &mut self,
        load: bool,
        base: u32,
        x: u32,
        y: u32,
        offset: i16,
    ) {
        const STP: u32 = 0xa9000000;
        const LOAD: u32 = 1 << 22;
        debug_assert!((0..=504).contains(&offset) && offset % 8 == 0);
        self.word(
            STP | (u32::from(load) * LOAD) | (offset as u32 / 8) << 15 | y << 10 | base << 5 | x,
        );
    }

    pub(in crate::emit::arm) fn stack_pair(&mut self, pop: bool, sp: u32, first: u32, second: u32) {
        const STP_PRE_MINUS_16: u32 = 0xa9bf0000;
        const LDP_POST_16: u32 = 0xa8c10000;
        let word = if pop {
            LDP_POST_16 | second << 10 | first
        } else {
            STP_PRE_MINUS_16 | first << 10 | second
        };
        self.word(word | sp << 5);
    }
    pub(in crate::emit::arm) fn return_stack_limit(&mut self) {
        const SUB_X26_SP_4096: u32 = 0xd14007fa;
        self.word(SUB_X26_SP_4096);
    }
    pub(in crate::emit::arm) fn return_stack_room(&mut self) -> usize {
        const SUB_X3_SP_X26: u32 = 0xcb3a63e3;
        self.word(SUB_X3_SP_X26);
        self.branch_zero(3, false)
    }
    pub(in crate::emit::arm) fn reset_returns(&mut self) {
        const ADD_SP_X26_4096: u32 = 0x9140075f;
        self.word(ADD_SP_X26_4096);
    }

    pub(in crate::emit::arm) fn store_quad_post(&mut self, data: u32, base: u32) {
        const STR_Q_POST: u32 = 0x3c800400;
        self.word(STR_Q_POST | 16 << 12 | base << 5 | data);
    }

    pub(in crate::emit::arm) fn store_pre(&mut self, data: u32, base: u32, offset: i16) {
        const STR_PRE: u32 = 0xf8000c00;
        self.word(STR_PRE | ((offset as u32 & 511) << 12) | base << 5 | data);
    }

    pub(in crate::emit::arm) fn load_post(&mut self, data: u32, base: u32, offset: u32) {
        const LDR_POST: u32 = 0xf8400400;
        self.word(LDR_POST | offset << 12 | base << 5 | data);
    }

    pub(in crate::emit::arm) fn indexed_load(
        &mut self,
        bits: u8,
        scaled: bool,
        data: u32,
        base: u32,
        index: u32,
    ) {
        const LDR_REG: u32 = 0x38606800;
        let size = bits.trailing_zeros() - 3;
        self.word(LDR_REG | size << 30 | index << 16 | u32::from(scaled) << 12 | base << 5 | data);
    }

    pub(in crate::emit::arm) fn access(
        &mut self,
        features: crate::Features,
        bits: u8,
        load: bool,
        addr: u32,
        data: u32,
        offset: i16,
    ) {
        let size = bits.trailing_zeros() - 3;
        let operands = size << 30 | addr << 5 | data;
        let unscaled = operands | (u32::from(load) << 22) | ((offset as u32 & 511) << 12);
        let plain = if offset >= 0 && (offset as u32).is_multiple_of(1 << size) {
            const UNSIGNED: u32 = 0x39000000;
            let imm = (offset as u32) >> size;
            debug_assert!(imm < 4096);
            UNSIGNED | operands | (u32::from(load) << 22) | (imm << 10)
        } else {
            debug_assert!((-256..=255).contains(&offset));
            unscaled | 0x38000000
        };
        if (features.rcpc || features.rcpc2) && !features.tso {
            let ordered = if offset != 0 {
                debug_assert!(features.rcpc2);
                unscaled | 0x19000000
            } else {
                operands | if load { 0x38bfc000 } else { 0x089ffc00 }
            };
            if self.epilogue.is_some() && size != 0 {
                self.ordered.push(Ordered {
                    offset: self.code.len(),
                    load,
                    plain,
                });
                self.word(ordered);
                return;
            }
            // A standalone C function has no signal handler.
            if size != 0 {
                self.word(0xf240001f | (size - 1) << 10 | addr << 5);
                self.word(0x54000061);
            }
            self.word(ordered);
            if size == 0 {
                return;
            }
            self.word(0x14000003);
        }
        if !features.tso && !load {
            self.word(DMB_ISH)
        }
        self.word(plain);
        if !features.tso && load {
            self.word(DMB_ISH)
        }
    }
}
