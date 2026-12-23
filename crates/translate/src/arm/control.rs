//! FPCR and FPSR of a guest whose host is x86. MXCSR has the same five
//! exceptions, with one for denormal inputs between the first two, and
//! the two bits of the rounding mode in the other order.

use crate::ir::{Alu::*, Builder, Op, Value, Value::Imm};

const FLAGS: u64 = 63;

/// The exceptions since the last write to FPSR, or the last way in.
pub(super) fn raised(b: &Builder) -> Value {
    let host = b.step(Op::ReadMxcsr, Imm(0), Imm(0));
    let invalid = b.alu(And, host, Imm(1));
    b.alu(Or, invalid, b.alu(And, b.alu(Shr, host, Imm(1)), Imm(0x1e)))
}

pub(super) fn clear(b: &Builder) {
    let host = b.step(Op::ReadMxcsr, Imm(0), Imm(0));
    b.step(Op::WriteMxcsr, b.alu(And, host, Imm(!FLAGS)), Imm(0));
}

/// Takes the rounding mode of a new FPCR and keeps the exceptions.
pub(super) fn round(b: &Builder, control: Value) {
    let host = b.step(Op::ReadMxcsr, Imm(0), Imm(0));
    let mut value = b.alu(And, host, Imm(FLAGS));
    value = b.alu(Or, value, Imm(0x1f80));
    for (from, to) in [(22, 14), (23, 13)] {
        let bit = b.alu(And, b.alu(Shr, control, Imm(from)), Imm(1));
        value = b.alu(Or, value, b.alu(Shl, bit, Imm(to)));
    }
    b.step(Op::WriteMxcsr, value, Imm(0));
}
