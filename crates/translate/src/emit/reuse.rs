//! Reuse a common effective address when the allocator leaves it in
//! the same scratch register. Nothing crosses a branch, a helper or a
//! write to either input. Each access retains its own fault site.

use super::{Instruction, Op, Place, Value};
use crate::ir::Alu;

#[derive(Default)]
pub(super) struct Address(Option<(Alu, [Value; 2])>);

impl Address {
    pub(super) fn repeated(
        &mut self,
        i: &Instruction,
        map: &[Place],
        temp: Place,
    ) -> Option<usize> {
        if i.forms.scalar.is_some() || i.arithmetic.is_some() {
            self.0 = None;
            return None;
        }
        let mut skip = None;
        for (t, step) in i.steps.iter().enumerate().filter(|(_, s)| s.live) {
            match step.op {
                Op::Compute(_)
                | Op::Load(..)
                | Op::IndexedLoad(..)
                | Op::Store(..)
                | Op::Transfer { .. } => {}
                _ => {
                    self.0 = None;
                    return None;
                }
            }
            if map[t] != temp {
                continue;
            }
            let candidate = match step.op {
                Op::Compute(op @ (Alu::Add | Alu::AddShift(_)))
                    if matches!(
                        step.args,
                        [Value::Reg(0..=15), Value::Reg(0..=15) | Value::Imm(_)]
                    ) =>
                {
                    Some((op, step.args))
                }
                _ => None,
            };
            if candidate.is_some() && self.0 == candidate {
                skip = Some(t);
            }
            self.0 = candidate;
        }
        if let Some((_, args)) = self.0 {
            if i.writes
                .iter()
                .any(|(slot, _)| args.contains(&Value::Reg(*slot)))
            {
                self.0 = None;
            }
        }
        skip
    }
}

#[test]
fn reuse_an_address_only_while_its_inputs_survive() {
    use crate::Arch::{Arm, X86};
    let bytes = [
        0x0f, 0x10, 0x04, 0x06, // MOVUPS XMM0,[RSI+RAX]
        0x0f, 0x10, 0x0c, 0x06, // MOVUPS XMM1,[RSI+RAX]
        0xb8, 8, 0, 0, 0, // MOV EAX,8
        0x0f, 0x10, 0x14, 0x06, // MOVUPS XMM2,[RSI+RAX]
        0x0f, 0x05,
    ];
    let u = crate::unit(
        X86,
        Arm,
        crate::Features {
            private_memory: true,
            ..Default::default()
        },
        0,
        0,
        |pc| bytes.get(pc as usize..),
    )
    .unwrap();
    let sites = &u.text.sites;
    assert_eq!(sites[1].offset - sites[0].offset, 8);
    assert_eq!(sites[2].offset - sites[1].offset, 4);
    assert_eq!(sites[4].offset - sites[3].offset, 8);
}
