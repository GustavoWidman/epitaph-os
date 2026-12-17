//! Address selection for scalar loads, including faultable loop prefixes.

use super::*;

impl X86 {
    // A load on a loop back edge must leave RFLAGS intact even while
    // forming its address. Restrict this path to MOV and indexed MOV.
    pub(super) fn loop_load(&mut self, i: &Instruction) -> bool {
        let &[(dst, Value::Temp(t))] = i.writes.as_slice() else {
            return false;
        };
        if dst >= 32
            || i.steps
                .iter()
                .enumerate()
                .any(|(n, s)| n != t && s.live && !matches!(s.op, Op::Compute(_)))
        {
            return false;
        }
        let Op::Load(bits, 0) = i.steps[t].op else {
            return false;
        };
        let addr = i.steps[t].args[0];
        if let Value::Reg(base @ 0..=31) = addr {
            let b = self.input(base, 0);
            let target = Place::State(dst);
            self.load(bits, self.reg(target).unwrap_or(0), b, None, 0);
            if self.reg(target).is_none() {
                self.write(target)
            }
            true
        } else {
            self.indexed_load(i, dst, bits, addr)
        }
    }

    // A scalar load can use a pinned base and index even when the
    // destination still lives in State. RAX and RCX are scratch.
    pub(super) fn input(&mut self, slot: u8, scratch: u8) -> u8 {
        let place = Place::State(slot);
        self.reg(place).unwrap_or_else(|| {
            self.materialize(scratch, place);
            scratch
        })
    }
    pub(super) fn indexed_load(
        &mut self,
        i: &Instruction,
        dst: u8,
        bits: u8,
        address: Value,
    ) -> bool {
        use Value::*;
        let Temp(t) = address else { return false };
        let address = &i.steps[t];
        let (Op::Compute(Add), [Reg(base), offset]) = (address.op, address.args) else {
            return false;
        };
        let (index, disp) = match offset {
            Imm(k) => {
                let Ok(d) = i32::try_from(k as i64) else {
                    return false;
                };
                (None, d)
            }
            _ => {
                let (scale, arg) = match offset {
                    Temp(t) if matches!(i.steps[t].op, Op::Compute(Shl)) => {
                        let [v, Imm(n @ 1..=3)] = i.steps[t].args else {
                            return false;
                        };
                        (n as u8, v)
                    }
                    v => (0, v),
                };
                let index = match arg {
                    Reg(r) => self.input(r, 1),
                    Temp(t) if matches!(i.steps[t].op, Op::Compute(And)) => {
                        let [Reg(r), Imm(0xffff_ffff)] = i.steps[t].args else {
                            return false;
                        };
                        // MOV ECX clears the high half for UXTW. Like
                        // the SIB load it preserves a preceding CMP.
                        self.binary_source(LOAD, 32, 1, Place::State(r));
                        1
                    }
                    _ => return false,
                };
                (Some((scale, index)), 0)
            }
        };
        let b = self.input(base, 0);
        let target = Place::State(dst);
        self.load(bits, self.reg(target).unwrap_or(0), b, index, disp);
        if self.reg(target).is_none() {
            self.write(target)
        }
        true
    }
}
