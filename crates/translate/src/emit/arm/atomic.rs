//! Atomic compare-exchange, read-modify-write and pair sequences.

use super::*;

impl Arm {
    pub(super) fn compare_pair(&mut self, bits: u8) {
        self.mov(3, 1);
        for r in 0..4 {
            self.memory(true, 6 + r, Place::State(r as u8));
        }
        self.word(DMB_ISH);
        let retry = self.code.len();
        let wide = u32::from(bits == 64);
        let pair = wide << 30;
        let word = wide << 31;
        self.word(pair | 0x887f8861); // LDAXP
        self.word(word | 0x4a060024); // EOR R4,R1,R6
        self.word(word | 0x4a080045); // EOR R5,R2,R8
        self.word(0xaa050084); // ORR X4,X4,X5
        let mismatch = self.branch_zero(4, false);
        self.word(pair | 0x88249c69); // STLXP W4,R9,R7,[X3]
        self.retry_pair(retry);
        if bits == 32 {
            // A successful CMPXCHG8B preserves the upper halves of
            // RAX and RDX. Only a mismatch writes EAX and EDX.
            self.mov(1, 6);
            self.mov(2, 8);
        }
        self.word(0xd2800025); // MOV X5,#1
        self.word(0x14000004);
        self.bind(mismatch);
        // A failed comparison still has a write cycle. A successful
        // store-exclusive also validates the pair read on Armv8.0.
        self.word(pair | 0x88248861); // STLXP W4,R1,R2,[X3]
        self.retry_pair(retry);
        self.mov(5, 31);
        self.word(DMB_ISH);
        self.memory(false, 1, Place::State(0));
        self.memory(false, 2, Place::State(2));
        self.mov(3, 5);
        self.memory(false, 3, Place::State(crate::Z));
    }
    fn retry_pair(&mut self, retry: usize) {
        let back = (self.code.len() - retry) / 4;
        self.word(0x35000004 | ((0x80000 - back as u32) << 5))
    }
    /// The address is X1 and the new value X2. X3 receives the old
    /// value. Both paths include the full ordering of a locked operation.
    pub(super) fn atomic(&mut self, kind: Atomic, bits: u8, lse: bool) {
        let size = (bits.trailing_zeros() - 3) << 30;
        self.word(DMB_ISH);
        if lse {
            match kind {
                Atomic::Add => self.word(size | 0x38e20023),
                Atomic::And => {
                    self.word(0xaa2203e2); // LDCLR takes the inverse mask
                    self.word(size | 0x38e21023)
                }
                Atomic::Xor => self.word(size | 0x38e22023),
                Atomic::Or => self.word(size | 0x38e23023),
                Atomic::Swap => self.word(size | 0x38e28023),
                Atomic::Compare(r) => {
                    self.memory(true, 3, Place::State(r));
                    self.word(size | 0x08e3fc22)
                }
            }
        } else {
            if let Atomic::Compare(r) = kind {
                self.memory(true, 5, Place::State(r));
                if bits != 64 {
                    self.word(0xd34000a5 | (u32::from(bits - 1) << 10))
                }
            }
            self.word(size | 0x085ffc23); // LDAXR
            let (source, back) = match kind {
                Atomic::Add | Atomic::And | Atomic::Xor | Atomic::Or => {
                    self.word(match kind {
                        Atomic::Add => 0x8b020065,
                        Atomic::And => 0x8a020065,
                        Atomic::Or => 0xaa020065,
                        Atomic::Xor => 0xca020065,
                        _ => unreachable!(),
                    });
                    (5, 3)
                }
                Atomic::Swap => (2, 2),
                Atomic::Compare(_) => {
                    self.word(0xca050064); // EOR X4,X3,X5
                    self.word(0xb5000064); // CBNZ X4,CLREX
                    (2, 4)
                }
            };
            self.word(size | 0x0804fc20 | source); // STLXR W4,Xs,[X1]
            self.word(0x35000004 | ((0x80000 - back) << 5)); // CBNZ W4,LDAXR
            if matches!(kind, Atomic::Compare(_)) {
                self.word(0xd5033f5f)
            }
        }
        self.word(0xaa0303e1); // MOV X1,X3
        self.word(DMB_ISH);
    }
}
