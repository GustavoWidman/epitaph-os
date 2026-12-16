//! Moves between different register classes. The VEX input supplies
//! preserved lanes on register moves, while scalar loads clear them.
use super::*;

impl Reader<'_> {
    pub(super) fn scalar_move(&mut self, v: &Vex) -> Option<()> {
        let (r, rm) = self.modrm(64)?;
        let bits = if v.prefix == 2 { 32 } else { 64 };
        let b = self.b;
        let (dst, mut result, scalar) = match (v.op, rm) {
            (0x2a, _) => {
                let width = if self.rex & 8 != 0 { 64 } else { 32 };
                (
                    r,
                    pair(v.input, false),
                    b.int_float(bits, self.get(rm, width), width, false),
                )
            }
            (0x10, Operand::Register(src)) => (r, pair(v.input, false), pair(src, false)[0]),
            (0x11, Operand::Register(dst)) => (dst, pair(v.input, false), pair(r, false)[0]),
            _ if v.input != 0 => return None,
            (0x10, _) => (r, [Imm(0); 2], self.get(rm, bits)),
            _ => {
                self.put(rm, bits, pair(r, false)[0]);
                return Some(());
            }
        };
        result[0] = b.alu(
            Or,
            b.alu(And, result[0], Imm(!mask(bits))),
            b.low(scalar, bits),
        );
        b.write_xmm(dst, result);
        Some(())
    }

    pub(super) fn half_move(&mut self, v: &Vex) -> Option<()> {
        let (r, rm) = self.modrm(64)?;
        let half = usize::from(v.op >> 2 & 1);
        if v.op & 1 != 0 {
            if v.input != 0 || matches!(rm, Operand::Register(_)) {
                return None;
            }
            self.put(rm, 64, pair(r, false)[half]);
        } else {
            let mut result = pair(v.input, false);
            result[half] = match rm {
                Operand::Register(n) if v.prefix == 0 => pair(n, false)[half ^ 1],
                Operand::Register(_) => return None,
                _ => self.get(rm, 64),
            };
            self.b.write_xmm(r, result);
        }
        Some(())
    }

    pub(super) fn integer_move(&mut self, v: &Vex) -> Option<()> {
        let (r, rm) = self.modrm(64)?;
        let width = if self.rex & 8 != 0 { 64 } else { 32 };
        let b = self.b;
        let low = pair(r, false)[0];
        match (v.prefix, v.op, rm) {
            (_, 0x6e, _) => b.write_xmm(r, [self.get(rm, width), Imm(0)]),
            (1, 0x7e, _) => self.put(rm, width, low),
            (2, 0x7e, _) => b.write_xmm(r, [self.vector_input(rm, 64)?[0], Imm(0)]),
            (_, 0xd6, Operand::Register(n)) => b.write_xmm(n, [low, Imm(0)]),
            (_, 0xd6, _) => self.put(rm, 64, low),
            _ => return None,
        }
        Some(())
    }

    pub(super) fn duplicate(&mut self, v: &Vex) -> Option<()> {
        let (r, rm) = self.modrm(64)?;
        let words = self.vector_input(rm, if v.long { 256 } else { 64 })?;
        self.b
            .lanes_to(r, v.long, |hi| Some([words[usize::from(hi) * 2]; 2]))
    }
}

impl Builder {
    pub(super) fn write_xmm(&self, r: u8, value: Pair) {
        self.write_vector(r, false, value);
        self.write_vector(r, true, [Imm(0); 2]);
    }
}
