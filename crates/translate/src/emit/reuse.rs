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
        if i.scalar.is_some() || i.arithmetic.is_some() {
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
