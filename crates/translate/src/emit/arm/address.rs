use super::{Add, AddShift, And, Op, Sar, Shl, SignExtend};

/// Fold displacements only after liveness has fixed the fault boundaries.
/// The incoming base remains live until the transfer itself.
pub(crate) fn addresses(i: &mut crate::ir::Instruction, features: crate::Features) {
    use crate::ir::{self, Value::*};
    let mut changed = false;
    for index in (0..i.steps.len()).rev() {
        let (before, rest) = i.steps.split_at_mut(index);
        let s = &mut rest[0];
        if !s.live {
            continue;
        }
        match (s.op, s.args) {
            // Sign extension discards every bit above the source.
            // A preceding width mask on those bits is redundant.
            (Op::Compute(Sar), [Temp(t), Imm(shift @ 1..=63)]) => {
                let (Op::Compute(Shl), [mut src, amount]) = (before[t].op, before[t].args) else {
                    continue;
                };
                if amount != Imm(shift) {
                    continue;
                }
                let bits = (64 - shift) as u8;
                if let Temp(n) = src {
                    if matches!(before[n].op, Op::Compute(And))
                        && before[n].args[1] == Imm(ir::mask(bits))
                    {
                        src = before[n].args[0];
                    }
                }
                s.op = Op::Compute(SignExtend(bits));
                s.args = [src, Imm(0)];
                changed = true;
            }
            (Op::Compute(Add), [_, Temp(t)]) => {
                if let (Op::Compute(Shl), [r, Imm(shift @ 1..=63)]) = (before[t].op, before[t].args)
                {
                    s.op = Op::Compute(AddShift(shift as u8));
                    s.args[1] = r;
                    changed = true;
                }
            }
            (Op::Load(bits, 0) | Op::Store(bits, 0), [Temp(t), _])
                if features.tso || features.rcpc2 || !features.rcpc =>
            {
                let (Op::Compute(Add), [base, rhs]) = (before[t].op, before[t].args) else {
                    continue;
                };
                let bytes = u64::from(bits / 8);
                let Imm(d) = rhs else {
                    if features.tso && matches!(s.op, Op::Load(..)) {
                        let (index, scaled) = match rhs {
                            Temp(n)
                                if matches!(before[n].op, Op::Compute(Shl))
                                    && before[n].args[1] == Imm(u64::from(bytes.ilog2())) =>
                            {
                                (before[n].args[0], true)
                            }
                            _ => (rhs, false),
                        };
                        s.op = Op::IndexedLoad(bits, scaled);
                        s.args = [base, index];
                        changed = true;
                    }
                    continue;
                };
                let scaled = features.tso && d.is_multiple_of(bytes) && d / bytes < 4096;
                if scaled || (-256..=255).contains(&(d as i64)) {
                    s.op = if matches!(s.op, Op::Load(..)) {
                        Op::Load(bits, d as i16)
                    } else {
                        Op::Store(bits, d as i16)
                    };
                    s.args[0] = base;
                    changed = true;
                }
            }
            _ => {}
        }
    }
    if changed {
        ir::liveness(core::slice::from_mut(i), ir::ALL, true);
    }
}
