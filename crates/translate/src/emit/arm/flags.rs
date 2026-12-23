//! Flag consumers share NZCV and the same carry convention as branches.
use super::*;
use crate::ir::{Carry, Selection};
use crate::unit::{replay::Operand, Replay};

pub(super) fn condition(code: u8) -> u8 {
    (match code >> 1 {
        0 => 6,
        1 => 3,
        2 => 0,
        3 => 9,
        4 => 4,
        6 => 11,
        7 => 13,
        _ => unreachable!(),
    }) ^ (code & 1)
}

impl Arm {
    pub(super) fn choose(&mut self, select: Selection) {
        let reg = |r| self.reg(Place::State(r)).unwrap();
        match select {
            Selection::Move {
                code,
                dst,
                src,
                bits,
            } => {
                let (src, dst) = (reg(src), reg(dst));
                let result = if bits == 16 { 1 } else { dst };
                self.conditional_select(bits, result, src, dst, condition(code));
                if bits == 16 {
                    self.insert_bits(dst, result, 0, bits);
                }
            }
            Selection::Set { code, dst, high } => {
                let dst = reg(dst);
                self.conditional_bit(1, condition(code).into());
                self.insert_bits(dst, 1, u8::from(high) * 8, 8);
            }
        }
    }

    pub(super) fn deferred_flags(
        &self,
        op: crate::ir::Arithmetic,
        rest: &[crate::ir::Instruction],
    ) -> FlagSource {
        let source = match op.op {
            Add if op.bits >= 32
                && op.carry != Carry::Preserve
                && op.live & (1 << crate::C) != 0 =>
            {
                FlagSource::Direct
            }
            Mul if op.bits >= 32 && op.live & ((1 << crate::C) | (1 << crate::V)) != 0 => {
                if op.bits == 32 {
                    FlagSource::Product
                } else {
                    FlagSource::WideProduct
                }
            }
            Xor | Sub if op.bits >= 32 && op.args[0] == op.args[1] && op.carry == Carry::Output => {
                FlagSource::Zero
            }
            _ => return FlagSource::Inverted,
        };
        self.until_overwrite(source, rest)
    }
    pub(super) fn until_overwrite(
        &self,
        source: FlagSource,
        rest: &[crate::ir::Instruction],
    ) -> FlagSource {
        use crate::ir::Value::Reg;
        // The next full flag writer must be reachable without observing
        // flags, using X4 as scratch, or taking an early exit. Loads and
        // stores are safe because their signal sites retain this recipe.
        for i in rest {
            if matches!(
                source,
                FlagSource::Shift(_)
                    | FlagSource::WideProduct
                    | FlagSource::Product
                    | FlagSource::Zero
            ) {
                // A masked count of zero also needs the old NZCV.
                // Restrict the window to plain moves and addressing.
                let variable =
                    matches!(source,FlagSource::Shift(recipe) if recipe.0.count.is_none());
                if variable && i.writes.iter().any(|w|w.0==1)
                    || self.specialized(i)
                    || i.forms.scalar.is_some()
                    || i.steps.iter().filter(|s| s.live).any(|s| {
                        matches!(s.op, Op::Compute(op) if !matches!(op, Add | AddShift(_) | Sub | And | Shl | Shr))
                    })
                {
                    break;
                }
            }
            if i.condition.is_some()
                || i.steps.iter().filter(|s| s.live).any(|s| {
                    !matches!(
                        s.op,
                        Op::Compute(_) | Op::Load(..) | Op::IndexedLoad(..) | Op::Store(..)
                    ) || s.args.iter().any(|v| matches!(v, Reg(crate::C..=crate::A)))
                })
                || i.writes.iter().any(|(r, v)| {
                    (crate::C..=crate::A).contains(r) || matches!(v, Reg(crate::C..=crate::A))
                })
            {
                break;
            }
            if let Some(next) = i.arithmetic.filter(|a| a.live != 0) {
                if next.carry == Carry::Output
                    && next.op != Mul
                    && !next
                        .args
                        .iter()
                        .any(|v| matches!(v, Reg(crate::C..=crate::A)))
                {
                    return source;
                }
                break;
            }
        }
        FlagSource::Inverted
    }
    pub(super) fn integer_arithmetic(
        &mut self,
        op: crate::ir::Arithmetic,
        args: [Place; 2],
        source: FlagSource,
    ) {
        if op.bits < 32 {
            return self.narrow_arithmetic(op, args);
        }
        let [lhs, rhs] = args;
        // Register SUB accepts XZR, whereas immediate SUB interprets
        // register 31 as SP. NEG always has a register right operand.
        let a = if lhs == Place::Immediate(0)
            && matches!(rhs, Place::Register(_) | Place::State(_))
            && op.op == Sub
        {
            31
        } else {
            self.operand(lhs, false)
        };

        let aux = op.live & (1 << crate::A) != 0;
        let parity = op.live & (1 << crate::P) != 0;
        let preserve = op.carry == Carry::Preserve && op.live & (1 << crate::C) != 0;
        let flags = op.live & ((if preserve { 14 } else { 15 }) << crate::C) != 0;
        if preserve && !flags && !aux && !parity && op.dst.is_none() {
            return;
        }
        // TEST r,r has no destination. The input itself is both
        // deferred flag operands, including for a 32-bit test.
        if lhs == rhs && op.op == And && op.dst.is_none() {
            if flags {
                self.compare_zero(op.bits, a)
            } // CMP r,#0
            if parity {
                self.mov(27, a)
            }
            if aux {
                self.mov(28, a)
            }
            return;
        }
        if lhs == rhs && matches!(op.op, Xor | Sub) && op.carry == Carry::Output {
            let dst = op.dst.map(|r| self.reg(Place::State(r)).unwrap());
            if flags && source != FlagSource::Zero {
                self.zero_with_flags(dst.unwrap_or(31));
            } else if let Some(dst) = dst {
                self.mov(dst, 31);
            }
            if source == FlagSource::Zero {
                return;
            }
            if parity {
                self.mov(27, 31)
            }
            if aux {
                self.mov(28, 31)
            }
            return;
        }
        let dst = op
            .dst
            .map(|r| self.reg(Place::State(r)).unwrap())
            .unwrap_or(if parity {
                27
            } else if aux || !matches!(op.op, Add | Sub) {
                3
            } else {
                31
            });
        let imm = match rhs {
            Place::Immediate(k)
                if matches!(op.op, Add | Sub)
                    && op.carry != Carry::InputOutput
                    && (k <= 4095 || (k.is_multiple_of(4096) && k >> 12 <= 4095)) =>
            {
                Some(k as u32)
            }
            _ => None,
        };
        let mask = match rhs {
            Place::Immediate(k) if matches!(op.op, And | Or | Xor) => Self::mask_field(k, op.bits),
            _ => None,
        };
        let b = if imm.is_some() || mask.is_some() {
            0
        } else {
            self.operand(rhs, true)
        };
        // The IR defines AF as bit four of a ^ b ^ result. For logic
        // this reduces to OR, AND or zero, computed before aliasing dst.
        let logical_aux = matches!(op.op, And | Or | Xor);
        if aux && logical_aux {
            match op.op {
                Xor => self.mov(28, 31),
                And | Or => {
                    let aux_op = if op.op == And { Or } else { And };
                    if let Place::Immediate(k) = rhs {
                        match (aux_op, k & 16) {
                            (Or, 16) => self.constant(28, 16),
                            (And, 0) => self.mov(28, 31),
                            _ => self.mov(28, a),
                        }
                    } else {
                        self.logical(aux_op, 64, 28, a, b);
                    }
                }
                _ => unreachable!(),
            }
        } else if aux {
            if let Place::Immediate(k) = rhs {
                // Only bit four of the deferred auxiliary carry matters.
                if k & 16 == 0 {
                    self.mov(28, a)
                } else {
                    self.alu(Xor, 28, a, Place::Immediate(16))
                }
            } else {
                self.logical(Xor, 64, 28, a, b)
            }
        }
        match op.op {
            Add | Sub => {
                if op.carry == Carry::InputOutput && op.op == Add {
                    self.invert_carry()
                }
                if preserve && flags {
                    self.read_nzcv(5)
                }
                self.sum(op, dst, a, b, imm, flags);
                if preserve {
                    if flags {
                        self.restore_carry()
                    }
                } else if op.op == Add
                    && op.live & (1 << crate::C) != 0
                    && source != FlagSource::Direct
                {
                    self.invert_carry()
                }
            }
            Mul => {
                // A signed multiply overflows when the discarded half
                // differs from the sign extension of the retained half.
                if !flags {
                    self.multiply(op.bits, dst, a, b);
                    return;
                }
                if source == FlagSource::WideProduct {
                    self.signed_high_product(4, a, b);
                    self.multiply(64, dst, a, b);
                    self.product_overflow(dst);
                    return;
                }
                if source == FlagSource::Product {
                    self.signed_long_product(4, a, b); // SMULL X4,Wa,Wb
                    if op.dst.is_some() {
                        self.mov_word(dst, 4)
                    }
                    return;
                }
                self.read_nzcv(5); // MRS X5,NZCV
                if op.bits == 32 {
                    self.signed_long_product(3, a, b); // SMULL X3,Wa,Wb
                    self.compare_sign_extended_word(3, 3); // CMP X3,W3,SXTW
                    self.mov_word(dst, 3);
                } else {
                    self.signed_high_product(4, a, b); // SMULH X4,Xa,Xb
                    self.multiply(64, 3, a, b);
                    self.compare_sign(4, 3); // CMP X4,X3,ASR #63
                    self.mov(dst, 3)
                }
                // C:V is 10 when the product fits and 01 otherwise.
                self.conditional_bit(4, 0); // CSET W4,EQ
                self.add_immediate(4, 4, 1); // ADD W4,W4,#1
                self.insert_bits(5, 4, 28, 2); // BFI X5,X4,#28,#2
                self.write_nzcv(5);
            }
            And | Or | Xor => {
                if let Some(field) = mask {
                    self.logical_mask(op.op, op.bits, dst, a, field);
                } else {
                    self.logical(op.op, op.bits, dst, a, b);
                }
                if flags {
                    self.compare_zero(op.bits, dst)
                } // CMP result,#0
            }
            _ => unreachable!(),
        }
        if parity {
            self.mov(27, dst)
        }
        if aux && !logical_aux {
            self.logical(Xor, 64, 28, 28, dst)
        }
    }
}

impl Arm {
    /// Repeats an instruction for the flags that it has left out. X4 holds an
    /// operand that the result has replaced.
    pub(super) fn replay_flags(&mut self, r: Replay) {
        let rhs = match r.rhs {
            Operand::Register(r) => Place::State(r),
            Operand::Immediate(k) => {
                Place::Immediate(i64::from(k) as u64 & crate::ir::mask(r.bits))
            }
        };
        let mut lhs = Place::State(r.lhs);
        if r.undo {
            let result = self.reg(lhs).unwrap();
            self.alu(r.inverse(), 4, result, rhs);
            lhs = Place::Register(4);
        }
        let first = if r.whole { crate::C } else { crate::P };
        let repeated = crate::ir::Arithmetic {
            high_byte: false,
            carry: Carry::Output,
            op: r.op,
            // Only the places count.
            args: [crate::ir::Value::Imm(0); 2],
            bits: r.bits,
            dst: None,
            live: (first..=crate::A).fold(0, |live, flag| live | 1 << flag),
        };
        self.integer_arithmetic(repeated, [lhs, rhs], FlagSource::Inverted);
    }

    // Keep inverted carry at links. A subtraction already has the
    // required polarity, so unsigned comparisons map directly to B.cond.
    pub(super) fn invert_carry(&mut self) {
        if self.flagm {
            self.cfinv(); // CFINV
            return;
        }
        self.read_nzcv(5); // MRS X5,NZCV
        self.flip_carry_bit(5, 5); // EOR X5,X5,#1<<29
        self.write_nzcv(5); // MSR NZCV,X5
    }

    pub(super) fn restore_carry(&mut self) {
        if self.flagm {
            self.rotate_carry_in(5); // RMIF X5,#28,#2
        } else {
            self.extract(5, 5, 29, 1); // UBFX X5,X5,#29,#1
            self.read_nzcv(4); // MRS X4,NZCV
            self.insert_bits(4, 5, 29, 1); // BFI X4,X5,#29,#1
            self.write_nzcv(4); // MSR NZCV,X4
        }
    }

    pub(super) fn get_flag(&mut self, slot: u8, d: u32) {
        match slot {
            crate::P => {
                self.mov(d, 27);
                for shift in [4, 2, 1] {
                    self.eor_lsr(d, d, d, shift);
                }
                self.invert_low_bit(d, d);
                self.and_low(d, d, 0);
            }
            crate::A => self.extract(d, 28, 4, 1), // UBFX Xd,X28,#4,#1
            _ => {
                let cc = match slot {
                    crate::C => 3,
                    crate::Z => 0,
                    crate::N => 4,
                    crate::V => 6,
                    _ => unreachable!(),
                };
                self.conditional_bit(d, cc);
            }
        }
    }

    pub(super) fn set_flag(&mut self, slot: u8, r: u32) {
        match slot {
            crate::P => self.invert_low_bit(27, r), // Parity of !P as a single bit.
            crate::A => self.ubfm(28, r, 60, 59),   // LSL X28,Xr,#4
            _ => {
                let bit = match slot {
                    crate::C => 29,
                    crate::Z => 30,
                    crate::N => 31,
                    crate::V => 28,
                    _ => unreachable!(),
                };
                self.read_nzcv(5);
                let source = if slot == crate::C {
                    self.invert_low_bit(4, r);
                    4
                } else {
                    r
                };
                self.insert_bits(5, source, bit, 1); // BFI X5,Xs,#bit,#1
                self.write_nzcv(5);
            }
        }
    }

    pub(super) fn transfer_flags(&mut self, load: bool) {
        if !self.native_flags {
            return;
        }
        for slot in crate::C..=crate::A {
            if load {
                self.raw_memory(true, 3, Place::State(slot));
                self.set_flag(slot, 3)
            } else {
                self.get_flag(slot, 3);
                self.raw_memory(false, 3, Place::State(slot))
            }
        }
    }
}
