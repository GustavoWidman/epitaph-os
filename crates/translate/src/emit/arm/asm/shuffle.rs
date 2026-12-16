//! Register shuffles and aligned memory operands of legacy SSE.
use super::super::{Arm, Place, ARM_VECTOR_BASE};
use crate::{
    ir::{Alu::Add, Shuffle, SseForm},
    Features,
};

impl Arm {
    pub(in crate::emit::arm) fn sse_form(&mut self, form: SseForm, features: Features) {
        let reg = |r| u32::from(ARM_VECTOR_BASE + r);
        match form {
            SseForm::Shuffle { dst, src, kind } => self.shuffle(reg(dst), reg(src), kind),
            SseForm::AddMemory {
                dst,
                base,
                offset,
                bits,
            } => {
                let addr = self.reg(Place::State(base)).unwrap();
                self.alu(Add, 1, addr, Place::Immediate(offset));
                // Mirror the legacy 16-byte alignment fault before
                // touching the destination or any guest flag.
                self.extract(2, 1, 0, 4);
                const ORR_X1_X1_X2_LSL52: u32 = 0xaa02d021;
                self.word(ORR_X1_X1_X2_LSL52);
                self.quad(true, 0, 1);
                if !features.tso {
                    self.barrier();
                }
                const ADD: u32 = 0x4e208400;
                self.word(ADD | ((bits.ilog2() - 3) << 22) | reg(dst) << 5 | reg(dst));
            }
        }
    }

    fn shuffle(&mut self, d: u32, s: u32, kind: Shuffle) {
        const EXT: u32 = 0x6e000000;
        const ZERO: u32 = 7;
        match kind {
            Shuffle::Bytes => {
                // TBL returns zero for every index above 15. Keep bit
                // seven as the out-of-range marker and ignore bits 4..6.
                const MOVI_MASK: u32 = 0x4f04e5e0;
                const AND: u32 = 0x4e201c00;
                const TBL: u32 = 0x4e000000;
                self.word(MOVI_MASK);
                self.word(AND | s << 16);
                self.word(TBL | d << 5 | d);
            }
            Shuffle::Align(n) => {
                let (lo, hi) = match n {
                    0..16 => (s, d),
                    16..32 => (d, ZERO),
                    _ => (ZERO, ZERO),
                };
                self.word(EXT | hi << 16 | u32::from(n % 16) << 11 | lo << 5 | d);
            }
            Shuffle::Words { mixed, control } => {
                let first = if mixed { d } else { s };
                // A half swap optionally duplicates the first word
                // of the second source in the final lane.
                if matches!(control, 0x0e | 0x4e) {
                    self.word(EXT | s << 16 | 8 << 11 | first << 5 | d);
                    if control == 0x0e {
                        self.insert_word(d, 3, d, 2);
                    }
                    return;
                }
                // Materialize in V0 so neither aliased input changes
                // before its last selected word.
                for i in 0..4 {
                    self.insert_word(
                        0,
                        i,
                        if i < 2 { first } else { s },
                        u32::from(control) >> (2 * i) & 3,
                    );
                }
                const MOV_V0: u32 = 0x4ea01c00;
                self.word(MOV_V0 | d);
            }
        }
    }

    fn insert_word(&mut self, d: u32, to: u32, s: u32, from: u32) {
        const INS_S: u32 = 0x6e040400;
        self.word(INS_S | to << 19 | from << 13 | s << 5 | d);
    }
}
