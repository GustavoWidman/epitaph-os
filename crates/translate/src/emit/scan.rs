//! Linear scan over the temporaries of one guest instruction.
use super::{Instruction, Op, Place, Value, Vec};
/// Only the final locations survive until emission. Lifetime and
/// occupancy scratch space can serve every instruction of the block.
#[derive(Default)]
pub(super) struct Scan {
    end: Vec<usize>,
    busy: Vec<usize>,
}

impl Scan {
    pub(super) fn allocate(
        &mut self,
        i: &Instruction,
        registers: &[u8],
        places: &mut [Place],
    ) -> usize {
        let Self { end, busy } = self;
        end.clear();
        end.resize(i.steps.len(), 0);
        for (index, s) in i.steps.iter().enumerate().filter(|(_, s)| s.live) {
            for v in s.inputs() {
                if let Value::Temp(t) = v {
                    end[t] = index;
                }
            }
        }
        for &(_, v) in &i.writes {
            if let Value::Temp(t) = v {
                end[t] = i.steps.len()
            }
        }
        if let Some(arith) = i.arithmetic.filter(|a| a.live != 0) {
            for v in arith.args {
                if let Value::Temp(t) = v {
                    end[t] = i.steps.len();
                }
            }
        }
        busy.clear();
        busy.resize(registers.len(), 0);
        for (t, s) in i.steps.iter().enumerate() {
            if !s.live
                || matches!(
                    s.op,
                    Op::Store(..)
                        | Op::MaskedStore { .. }
                        | Op::ProbeWrite
                        | Op::StoreQuad(_)
                        | Op::Commit(_)
                        | Op::SkipZero(_)
                        | Op::Fence { .. }
                        | Op::ComparePair(_)
                        | Op::Transfer { .. }
                )
            {
                continue;
            }
            // Inputs have moved to the operand registers before the output
            // needs a home, so a last use can make room for the result.
            let n = busy
                .iter()
                .position(|&until| until <= t)
                .unwrap_or_else(|| {
                    busy.push(0);
                    busy.len() - 1
                });
            busy[n] = end[t];
            places[t] = match registers.get(n) {
                Some(&r) => Place::Register(r),
                None => Place::Stack((n - registers.len()) * 8),
            };
        }
        (busy.len() - registers.len()) * 8
    }
}
