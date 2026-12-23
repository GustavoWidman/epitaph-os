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

#[cfg(test)]
mod tests {
    use crate::{unit, Arch, Features};

    #[test]
    fn private_accesses_fit_one_instruction_only_at_encodable_offsets() {
        for (bytes, words) in [
            (&[0x8b, 0x0c, 0x8e][..], 1), // MOV ECX,[RSI+RCX*4]
            (&[0x8b, 0x0c, 0xce], 2),     // scale eight on a word
            (&[0x48, 0x8b, 0x86, 0xf8, 0x7f, 0, 0], 1),
            (&[0x48, 0x89, 0x86, 0xf8, 0x7f, 0, 0], 1),
            (&[0x48, 0x8b, 0x86, 0, 0x80, 0, 0], 3),
            (&[0x48, 0x89, 0x86, 1, 1, 0, 0], 2),
        ] {
            let features = Features {
                tso: true,
                rcpc2: true,
                ..Features::default()
            };
            let code = [bytes, &[0x0f, 0x05]].concat();
            let u = unit(Arch::X86, Arch::Arm, features, 0, 0, |pc| {
                code.get(pc as usize..)
            })
            .unwrap();
            assert!(u.alignment.is_empty());
            assert_eq!(
                u.text.sites[1].offset - u.text.sites[0].offset,
                4 * words,
                "{bytes:x?}"
            );
        }
    }

    #[test]
    fn scalar_moves_use_vector_registers_only_where_no_order_is_needed() {
        for (bytes, words) in [
            (&[0xf2, 0x0f, 0x10, 0x4e, 8][..], [1, 2]), // MOVSD XMM1,[RSI+8]
            (&[0xf3, 0x0f, 0x10, 0x4e, 8], [1, 2]),     // MOVSS XMM1,[RSI+8]
            (&[0xf3, 0x0f, 0x7e, 0x4e, 8], [1, 2]),     // MOVQ XMM1,[RSI+8]
            (&[0xf2, 0x0f, 0x11, 0x4e, 8], [1, 2]),     // MOVSD [RSI+8],XMM1
            (&[0xf3, 0x0f, 0x11, 0x4e, 8], [1, 2]),     // MOVSS [RSI+8],XMM1
            (&[0x66, 0x0f, 0xd6, 0x4e, 8], [1, 2]),     // MOVQ [RSI+8],XMM1
        ] {
            for (private_memory, words) in [true, false].into_iter().zip(words) {
                let features = Features {
                    private_memory,
                    rcpc: true,
                    rcpc2: true,
                    ..Features::default()
                };
                let code = [bytes, &[0x0f, 0x05]].concat();
                let u = unit(Arch::X86, Arch::Arm, features, 0, 0, |pc| {
                    code.get(pc as usize..)
                })
                .unwrap();
                // An ordered access is on the list of those that may turn
                // out to be misaligned.
                assert_eq!(u.alignment.len(), usize::from(!private_memory));
                assert_eq!(
                    u.text.sites[1].offset - u.text.sites[0].offset,
                    4 * words,
                    "{bytes:x?}"
                );
            }
        }
    }
}
