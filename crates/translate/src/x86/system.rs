//! Instructions for the kernel.

use super::*;

impl Reader<'_> {
    /// Raise #GP with this error code, which the fault address carries.
    pub(super) fn protection_fault(&self, error: u64) {
        let address = crate::GENERAL_PROTECTION | error;
        self.b.load(Imm(address), 8);
    }

    /// INT n reaches only the gates that the kernel opens to programs.
    pub(super) fn interrupt(&self, vector: u8) {
        const BREAKPOINT: u8 = 3;
        const FROM_TABLE: u64 = 2;
        if vector == BREAKPOINT {
            self.b.exit.set(Some(Exit::Breakpoint));
        } else {
            self.protection_fault(u64::from(vector) << 3 | FROM_TABLE);
        }
    }

    /// MOV to and from control and debug registers. The mode bits of the
    /// operand have no meaning, and a missing register is #UD.
    pub(super) fn control_register(&mut self, op: u8) -> Option<()> {
        let operand = self.byte()?;
        let register = (operand >> 3 & 7) | (self.rex & 4) << 1;
        let known = if op & 1 == 0 {
            matches!(register, 0 | 2 | 3 | 4 | 8)
        } else {
            register < 8
        };
        known.then(|| self.protection_fault(0))
    }

    /// LLDT and LTR, and VERR and VERW for programs.
    pub(super) fn descriptor(&mut self) -> Option<()> {
        let (group, rm) = self.modrm(16)?;
        match group & 7 {
            2 | 3 => self.protection_fault(0),
            4 | 5 => self.verify_selector(rm, group & 7 == 5),
            _ => return None,
        }
        Some(())
    }

    /// LGDT, LIDT, LMSW, INVLPG and SWAPGS.
    pub(super) fn descriptor_table(&mut self) -> Option<()> {
        const SWAPGS: u8 = 0xf8;
        let operand = *self.bytes.get(self.pos)?;
        let (group, rm) = self.modrm(16)?;
        let memory = matches!(rm, Operand::Memory(..));
        let privileged = match group & 7 {
            2 | 3 | 7 => memory || operand == SWAPGS,
            6 => true,
            _ => false,
        };
        privileged.then(|| self.protection_fault(0))
    }
}
