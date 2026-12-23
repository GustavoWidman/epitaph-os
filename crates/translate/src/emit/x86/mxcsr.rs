//! Keep the caller's environment on the stack outside the return records.
//! Linked code inherits the hardware MXCSR across direct and indirect edges.
//!
//! An Arm guest runs with the rounding mode of its FPCR and collects its
//! exceptions in the hardware flags. The way out folds them into FPSR.
//! Flush-to-zero mode differs between the two, so an instruction under it
//! sets up an environment of its own.

use super::{Machine, X86};
use crate::MXCSR;

const LDMXCSR: u8 = 2 << 3;
const STMXCSR: u8 = 3 << 3;

impl X86 {
    fn stack_mxcsr(&mut self, op: u8) {
        self.code.extend([0x0f, 0xae, op | 4, 0x24]);
    }

    fn state_mxcsr(&mut self, op: u8) {
        self.code.extend([0x0f, 0xae, op | 0x87]);
        self.code.extend((u32::from(MXCSR) * 8).to_le_bytes());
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

    /// RAX holds the exit token on the way out.
    pub(super) fn arm_gate(&mut self, enter: bool) {
        self.push(1);
        self.stack_mxcsr(STMXCSR);
        if enter {
            self.arm_rounding();
            self.push(0);
            self.stack_mxcsr(LDMXCSR);
            self.pop(0);
        } else {
            self.pop(1);
            self.code.extend([0x89, 0xca]); // MOV EDX,ECX
            self.code
                .extend([0x83, 0xe1, 1, 0xd1, 0xea, 0x83, 0xe2, 0x1e]);
            self.code.extend([0x09, 0xd1, 0x09, 0x8f]); // OR [RDI+FPSR],ECX
            self.code.extend((u32::from(crate::FPSR) * 8).to_le_bytes());
            self.stack_mxcsr(LDMXCSR);
            self.pop(1);
        }
    }

    // EAX receives an MXCSR with the rounding mode of FPCR, every
    // exception masked and no flag set.
    fn arm_rounding(&mut self) {
        self.load(32, 0, 7, None, i32::from(crate::FPCR) * 8);
        // RMode[0] maps to RC[1], RMode[1] to RC[0].
        self.code.extend([0xc1, 0xe8, 0x16, 0x89, 0xc1]); // SHR EAX,22; MOV ECX,EAX
        self.code.extend([0x83, 0xe0, 1, 0xc1, 0xe0, 14]);
        self.code
            .extend([0x83, 0xe1, 2, 0xc1, 0xe1, 12, 0x09, 0xc8]);
        self.code.extend([0x0d, 0x80, 0x1f, 0, 0]);
    }

    pub(super) fn read_mxcsr(&mut self) {
        if self.arm {
            self.code.extend([0x31, 0xc0]); // XOR EAX,EAX
            self.push(0);
            self.stack_mxcsr(STMXCSR);
            self.pop(0);
            return;
        }
        self.state_mxcsr(STMXCSR);
        self.load(32, 0, 7, None, i32::from(MXCSR) * 8);
    }

    pub(super) fn write_mxcsr(&mut self) {
        self.push(0);
        self.stack_mxcsr(LDMXCSR);
        self.pop(0);
        if !self.arm {
            self.state_mxcsr(STMXCSR);
        }
    }
}

impl X86 {
    pub(super) fn sse_operation(&mut self, op: crate::simd::Sse, bits: u8) {
        use crate::simd::Sse;
        let rex = if bits == 64 { 0x48 } else { 0x40 };
        let prefix = if bits == 64 { 0xf2 } else { 0xf3 };
        self.code.extend([0x66, rex, 0x0f, 0x6e, 0xc0]); // MOVD/Q XMM0,RAX
        match op {
            Sse::Compare(signaling) => {
                self.code.extend([0x66, rex, 0x0f, 0x6e, 0xc9]);
                if bits == 64 {
                    self.code.push(0x66);
                }
                self.code.extend([0x0f, 0x2e | u8::from(signaling), 0xc1]);
            }
            Sse::Reciprocal { root } => {
                const RSQRTSS: u8 = 0x52;
                const RCPSS: u8 = 0x53;
                self.code
                    .extend([0xf3, 0x0f, if root { RSQRTSS } else { RCPSS }, 0xc0]);
                self.code.extend([0x66, 0x0f, 0x7e, 0xc0]);
            }
            Sse::Precision => {
                self.code.extend([prefix, 0x0f, 0x5a, 0xc0]);
                if !self.sse && bits == 64 {
                    self.arm_tininess(32, 0x5a);
                }
                self.code.extend([0x66, rex ^ 8, 0x0f, 0x7e, 0xc0]);
            }
            Sse::Integer { width, truncate } => {
                let dest = if width == 64 { 0x48 } else { 0x40 };
                self.code
                    .extend([prefix, dest, 0x0f, 0x2c | u8::from(!truncate), 0xc0]);
            }
        }
    }
}

impl X86 {
    // With FZ enabled the ordinary expression records IDC before
    // discarding a denormal. DAZ alone would silently discard it.
    pub(super) fn flush_enabled(&mut self) -> usize {
        self.code.extend([0xf6, 0x87]); // TEST byte [RDI+FPCR+3],1
        self.code
            .extend((u32::from(crate::FPCR) * 8 + 3).to_le_bytes());
        self.code.push(1);
        self.condition(Some(5))
    }

    // On the fast path only multiply and divide can round a tiny
    // exact result up to the smallest normal. Sums and differences
    // in this range are exact multiples of the least subnormal.
    pub(super) fn boundary_lanes(&mut self, double: bool) -> usize {
        // Isolate each biased exponent, then compare against one.
        // MOVMSKPD samples only the high dword of each double.
        self.code.extend([0x66, 0x0f, 0x6f, 0xc8]); // MOVDQA XMM1,XMM0
        self.code.extend([0x66, 0x0f, 0x72, 0xf1, 1]); // PSLLD
        self.code
            .extend([0x66, 0x0f, 0x72, 0xd1, if double { 21 } else { 24 }]); // PSRLD
        self.code.extend([0x66, 0x0f, 0x76, 0xd2]); // PCMPEQD XMM2,XMM2
        self.code.extend([0x66, 0x0f, 0x72, 0xd2, 31]);
        self.code.extend([0x66, 0x0f, 0x76, 0xca]); // PCMPEQD XMM1,XMM2
        if double {
            self.code.push(0x66);
        }
        self.code.extend([0x0f, 0x50, 0xc1, 0x85, 0xc0]);
        self.condition(Some(5))
    }

    // RAX still holds the first input. Repeat only a least-normal
    // result toward zero. A zero exponent on that probe means the
    // exact magnitude was below normal, even if SSE never raised UE.
    // Preserve the original rounding and exceptions across the probe.
    pub(super) fn arm_tininess(&mut self, bits: u8, opcode: u8) {
        let narrow = opcode == 0x5a;
        let double = bits == 64;
        let rex = if double { 0x48 } else { 0x40 };
        let shift = if double { 53 } else { 24 };
        self.code.extend([0x66, rex, 0x0f, 0x7e, 0xc1]); // MOVD/Q RCX,XMM0
        self.code.extend([rex, 0x01, 0xc9, rex, 0xc1, 0xc9, shift]); // Drop sign, rotate minimum to one.
        self.code.extend([rex, 0x83, 0xf9, 1]);
        let other = self.jump_equal(false);
        self.push(0);
        self.stack_mxcsr(STMXCSR);
        self.code
            .extend([0x8b, 0x0c, 0x24, 0x81, 0xc9, 0, 0x60, 0, 0]); // OR ECX,RC
        self.push(1);
        self.stack_mxcsr(LDMXCSR);
        self.pop(1);
        let wide = double || narrow;
        self.code
            .extend([0x66, if wide { 0x48 } else { 0x40 }, 0x0f, 0x6e, 0xd0]); // MOVD/Q XMM2,RAX
        self.code.extend([
            if wide { 0xf2 } else { 0xf3 },
            0x0f,
            opcode,
            if narrow { 0xd2 } else { 0xd1 },
        ]);
        self.code.extend([0x66, rex, 0x0f, 0x7e, 0xd1]);
        self.code.extend([rex, 0x01, 0xc9, rex, 0xc1, 0xe9, shift]); // Shift out sign and fraction.
        let normal = self.jump_equal(false);
        self.code.extend([0x80, 0x0c, 0x24, 0x10]); // OR byte [RSP],UE
        self.code.extend([0xf6, 0x44, 0x24, 1, 0x80]); // TEST FTZ
        let gradual = self.jump_equal(true);
        let packed = if double { 0x73 } else { 0x72 };
        self.code.extend([
            0x66,
            0x0f,
            packed,
            0xd0,
            bits - 1,
            0x66,
            0x0f,
            packed,
            0xf0,
            bits - 1,
        ]); // Signed zero.
        self.bind_short(gradual);
        self.bind_short(normal);
        self.stack_mxcsr(LDMXCSR);
        self.pop(1);
        self.bind_short(other);
    }

    fn arm_sticky(&mut self) {
        // A flushed Arm result raises UFC alone. Discard PE only
        // for this operation, leaving earlier cumulative IXC intact.
        self.code.extend([0xa9, 0, 0x80, 0, 0]); // TEST EAX,FTZ
        let gradual = self.jump_equal(true);
        self.code.extend([0xa8, 0x10]); // TEST AL,UE
        let normal = self.jump_equal(true);
        self.code.extend([0x24, 0xdf]); // AND AL,~PE
        self.bind_short(normal);
        self.bind_short(gradual);
        self.code.extend([0x66, 0x0f, 0x7e, 0xe9, 0x09, 0xc8]); // MOVD ECX,XMM5 / OR EAX,ECX
    }

    // Keep the precision flag of an earlier lane separate from the
    // underflow flag of a later lane until each has been normalized.
    pub(super) fn accumulate_status(&mut self) {
        self.push(0);
        self.push(1);
        self.push(0);
        self.stack_mxcsr(STMXCSR);
        self.code.extend([0x8b, 0x04, 0x24]); // MOV EAX,[RSP]
        self.code.extend([0x80, 0x24, 0x24, 0xc0]); // AND byte [RSP],~63
        self.stack_mxcsr(LDMXCSR);
        self.pop(1);
        self.arm_sticky();
        self.code.extend([0x66, 0x0f, 0x6e, 0xe8]); // MOVD XMM5,EAX
        self.pop(1);
        self.pop(0);
    }

    /// The mode cannot change within an instruction, so both ends and
    /// each lane between them take the same side.
    pub(super) fn arm_flushed(&mut self, part: impl FnOnce(&mut Self)) {
        self.code.extend([0xf6, 0x87]); // TEST byte [RDI+FPCR+3],1
        self.code
            .extend((u32::from(crate::FPCR) * 8 + 3).to_le_bytes());
        self.code.push(1);
        let gradual = self.jump_equal(true);
        part(self);
        self.bind_short(gradual);
    }

    pub(super) fn arm_control(&mut self, enter: bool) {
        if enter {
            self.push(0);
            self.stack_mxcsr(STMXCSR);
            self.pop(0);
            self.code.extend([0x66, 0x0f, 0xef, 0xed]); // PXOR XMM5,XMM5
            self.code.extend([0x66, 0x0f, 0x6e, 0xe0]); // MOVD XMM4,EAX
            self.arm_rounding();
            self.code.extend([0x0d, 0, 0x80, 0, 0]); // FTZ
            self.push(0);
            self.stack_mxcsr(LDMXCSR);
            self.pop(0);
        } else {
            self.push(0);
            self.stack_mxcsr(STMXCSR);
            self.pop(0);
            self.arm_sticky();
            self.code.extend([
                0x89, 0xc1, 0x83, 0xe1, 1, 0xd1, 0xe8, 0x83, 0xe0, 0x1e, 0x09, 0xc8,
            ]);
            self.code.extend([0x09, 0x87]); // OR [RDI+FPSR],EAX
            self.code.extend((u32::from(crate::FPSR) * 8).to_le_bytes());
            self.code.extend([0x66, 0x0f, 0x7e, 0xe0]); // MOVD EAX,XMM4
            self.push(0);
            self.stack_mxcsr(LDMXCSR);
            self.pop(0);
        }
    }
}
