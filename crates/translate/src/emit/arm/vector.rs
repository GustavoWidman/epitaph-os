//! A single guest transfer uses one Q-register memory instruction.
//! RCpc scalar transfers have no 128-bit form, so an x86 guest needs
//! the ordinary ordering barrier around a vector transfer.

use super::{Arm, ARM_VECTOR_BASE, DMB_ISH, VECTOR};

impl Arm {
    fn quad(&mut self, load: bool, reg: u32, base: u32) {
        self.word(0x3d800000 | (u32::from(load) << 22) | base << 5 | reg);
    }

    pub(super) fn transfer_vector(&mut self, addr: u32, slot: u8, load: bool, tso: bool) {
        let index = (slot - VECTOR) / 2;
        let pinned = self.epilogue.is_some() && index < 16;
        let reg = if pinned {
            u32::from(ARM_VECTOR_BASE + index)
        } else {
            self.word(0x91000002 | (u32::from(slot) * 8) << 10); // ADD X2,X0,#home
            if !load {
                self.quad(true, 0, 2);
            }
            0
        };
        if !tso && !load {
            self.word(DMB_ISH);
        }
        self.quad(load, reg, addr);
        if !tso && load {
            self.word(DMB_ISH);
        }
        if load && !pinned {
            self.quad(false, 0, 2);
        }
    }
}
