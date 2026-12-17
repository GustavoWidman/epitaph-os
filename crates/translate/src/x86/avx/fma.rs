//! Capture the memory operand before the fused operation commits.
use super::*;
use crate::Fma;

impl Reader<'_> {
    pub(super) fn fused(&mut self, v: &Vex) -> Option<()> {
        let (dst, rm) = self.modrm(64)?;
        let bits = if self.rex & 8 == 0 { 32 } else { 64 };
        let scalar = v.op & 15 >= 8 && v.op & 1 != 0;
        let width = if scalar {
            u16::from(bits)
        } else if v.long {
            256
        } else {
            128
        };
        let input = self.vector_input(rm, width)?;
        for (i, value) in input.into_iter().enumerate() {
            self.b
                .step(Op::Commit(crate::FMA_INPUT + i as u8), value, Imm(0));
        }
        self.b.jump(
            Imm(self.next()),
            Exit::Fma(Fma {
                dst,
                operands: crate::simd::fused::Operands::X86 {
                    input: v.input,
                    opcode: v.op,
                },
                bits,
                count: (width / u16::from(bits)) as u8,
            }),
        );
        Some(())
    }
}
