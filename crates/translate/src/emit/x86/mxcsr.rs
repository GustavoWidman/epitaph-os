//! Keep the caller's environment on the stack outside the return records.
//! Linked code inherits the hardware MXCSR across direct and indirect edges.

use super::X86;
use crate::MXCSR;

const LDMXCSR: u8 = 2 << 3;
const STMXCSR: u8 = 3 << 3;

impl X86 {
    fn stack_mxcsr(&mut self, op: u8) {
        self.0.extend([0x0f, 0xae, op | 4, 0x24]);
    }

    fn state_mxcsr(&mut self, op: u8) {
        self.0.extend([0x0f, 0xae, op | 0x87]);
        self.0.extend((u32::from(MXCSR) * 8).to_le_bytes());
    }

    pub(super) fn sse_environment(&mut self, enter: bool) {
        if enter {
            self.push(1);
            self.stack_mxcsr(STMXCSR);
            self.state_mxcsr(LDMXCSR);
        } else {
            self.state_mxcsr(STMXCSR);
            self.stack_mxcsr(LDMXCSR);
            self.pop(1);
        }
    }

    pub(super) fn read_mxcsr(&mut self) {
        self.state_mxcsr(STMXCSR);
        self.load(32, 0, 7, None, i32::from(MXCSR) * 8);
    }

    pub(super) fn write_mxcsr(&mut self) {
        self.push(0);
        self.stack_mxcsr(LDMXCSR);
        self.pop(0);
        self.state_mxcsr(STMXCSR);
    }
}

impl X86 {
    pub(super) fn sse_operation(&mut self, op: crate::simd::Sse, bits: u8) {
        use crate::simd::Sse;
        let rex = if bits == 64 { 0x48 } else { 0x40 };
        let prefix = if bits == 64 { 0xf2 } else { 0xf3 };
        self.0.extend([0x66, rex, 0x0f, 0x6e, 0xc0]); // MOVD/Q XMM0,RAX
        match op {
            Sse::Compare(signaling) => {
                self.0.extend([0x66, rex, 0x0f, 0x6e, 0xc9]);
                if bits == 64 {
                    self.0.push(0x66);
                }
                self.0.extend([0x0f, 0x2e | u8::from(signaling), 0xc1]);
            }
            Sse::Reciprocal { root } => {
                const RSQRTSS: u8 = 0x52;
                const RCPSS: u8 = 0x53;
                self.0
                    .extend([0xf3, 0x0f, if root { RSQRTSS } else { RCPSS }, 0xc0]);
                self.0.extend([0x66, 0x0f, 0x7e, 0xc0]);
            }
            Sse::Precision => {
                self.0.extend([prefix, 0x0f, 0x5a, 0xc0]);
                self.0.extend([0x66, rex ^ 8, 0x0f, 0x7e, 0xc0]);
            }
            Sse::Integer { width, truncate } => {
                let dest = if width == 64 { 0x48 } else { 0x40 };
                self.0
                    .extend([prefix, dest, 0x0f, 0x2c | u8::from(!truncate), 0xc0]);
            }
        }
    }
}
