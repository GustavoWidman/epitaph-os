//! Hoist the signed stride out of the loop. A zero count takes the
//! edge without touching memory. Both pointers and the count commit
//! only after the last possible fault.

use super::{Arm, Machine, Place};
use crate::{
    ir::{
        Alu::{Or, Xor},
        Repeat,
        ShiftKind::Right,
    },
    Features, D,
};

const AX: u32 = 6;
const CX: u32 = 7;
const SI: u32 = 12;
const DI: u32 = 13;

impl Arm {
    /// Form the signed increment as size - 2 * size * DF.
    fn string_step(&mut self, bits: u8) {
        let bytes = u32::from(bits / 8);
        self.mov_zero(3, bytes); // MOV X3,#bytes
        self.sub_shifted(3, 3, 2, bytes.ilog2() + 1); // SUB X3,X3,X2,LSL #shift
    }

    fn advance_index(&mut self, reg: u32) {
        self.add_shifted(reg, reg, 3, 0); // ADD Xr,Xr,X3
    }

    /// Aligned groups never cross a page. Otherwise prove that the
    /// entire source and destination each stay on one page, so a fault
    /// cannot expose part of a group. A forward copy must not read a
    /// byte it has yet to write within the same group.
    /// Keep RCX and RSI unchanged until the store commits RDI.
    fn copy_groups(&mut self, bits: u8, pc: u64, signal: Option<u16>) -> usize {
        let elements = 128 / bits;
        let backward = self.branch_zero(2, false);
        self.logical(Or, 64, 3, SI, DI);
        self.and_low(3, 3, 3);
        let aligned = self.branch_zero(3, true);

        // Bound the count before scaling so the end cannot wrap
        // back into the original page on a very large transfer.
        let shift = (bits / 8).ilog2() as u8;
        self.shift_immediate(Right, 64, 3, CX, 12 - shift);
        let large = self.branch_zero(3, false);
        self.sub_shifted(3, DI, SI, 0);
        self.extract(3, 3, 4, 8);
        let overlap = self.branch_zero(3, true);
        let crosses = [SI, DI].map(|ptr| {
            self.add_shifted(3, ptr, CX, shift.into());
            self.sub_immediate(3, 3, 1);
            self.logical(Xor, 64, 3, 3, ptr);
            self.shift_immediate(Right, 64, 3, 3, 12);
            self.branch_zero(3, false)
        });
        self.bind(aligned);
        let count = |m: &mut Arm| m.shift_immediate(Right, 64, 3, CX, elements.ilog2() as u8);
        count(self);
        let short = self.branch_zero(3, true);
        let top = self.code.len();
        #[cfg(feature = "profile")]
        {
            self.iterations.wide = Some((top, elements));
        }
        self.repeat_poll(pc, signal);
        self.quad(true, 0, SI);
        self.store_quad_post(0, DI);
        self.add_immediate(SI, SI, 16);
        self.sub_immediate(CX, CX, elements.into());
        count(self);
        let more = self.branch_zero(3, false);
        self.patch(more, top);
        let done = self.branch_zero(CX, true);
        self.bind(short);
        for fallback in [backward, large, overlap, crosses[0], crosses[1]] {
            self.bind(fallback);
        }
        done
    }

    // Here the indices and remaining count describe the next element.
    // A handler resumes at the original REP instruction, including when
    // a wide copy has already committed several groups.
    fn repeat_poll(&mut self, pc: u64, signal: Option<u16>) {
        if let Some(offset) = signal {
            let branch = self.poll(offset);
            self.repeat_polls.push((branch, pc, None));
        }
    }

    pub(super) fn repeat(&mut self, pc: u64, op: Repeat, features: Features) {
        let empty = op.counted.then(|| self.branch_zero(CX, true));
        #[cfg(feature = "profile")]
        {
            self.iterations = Default::default();
        }
        self.raw_memory(true, 2, Place::State(D));
        let done = (features.private_memory && op.copy && op.counted)
            .then(|| self.copy_groups(op.bits, pc, features.signal));
        self.string_step(op.bits);
        let top = self.code.len();
        #[cfg(feature = "profile")]
        {
            self.iterations.scalar = top;
        }
        if op.counted {
            self.repeat_poll(pc, features.signal);
        }
        let source = if op.copy {
            self.access(features, op.bits, true, SI, 1, 0);
            1
        } else {
            AX
        };
        self.access(features, op.bits, false, DI, source, 0);
        if op.copy {
            self.advance_index(SI);
        }
        self.advance_index(DI);
        if let Some(empty) = empty {
            self.sub_immediate(CX, CX, 1); // SUB X7,X7,#1
            let back = self.branch_zero(CX, false);
            self.patch(back, top);
            if let Some(done) = done {
                self.bind(done);
            }
            self.bind(empty);
        }
    }
}
