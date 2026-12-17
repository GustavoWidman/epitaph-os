//! Atomic compare-exchange, read-modify-write and pair sequences.

use super::*;

impl Arm {
    pub(super) fn compare_pair(&mut self, bits: u8) {
        self.mov(3, 1);
        for r in 0..4 {
            self.memory(true, 6 + r, Place::State(r as u8));
        }
        self.barrier();
        let retry = self.code.len();
        self.compare_pair_load(bits);
        self.logical(Xor, bits, 4, 1, 6);
        self.logical(Xor, bits, 5, 2, 8);
        self.logical(Or, 64, 4, 4, 5);
        let mismatch = self.branch_zero(4, false);
        self.compare_pair_store(bits, 9, 7); // STLXP W4,R9,R7,[X3]
        self.retry_exclusive(retry);
        if bits == 32 {
            // A successful CMPXCHG8B preserves the upper halves of
            // RAX and RDX. Only a mismatch writes EAX and EDX.
            self.mov(1, 6);
            self.mov(2, 8);
        }
        self.mov_zero(5, 1); // MOV X5,#1
        let success = self.jump(false);
        self.bind(mismatch);
        // A failed comparison still has a write cycle. A successful
        // store-exclusive also validates the pair read on Armv8.0.
        self.compare_pair_store(bits, 1, 2); // STLXP W4,R1,R2,[X3]
        self.retry_exclusive(retry);
        self.mov(5, 31);
        self.bind(success);
        self.barrier();
        self.memory(false, 1, Place::State(0));
        self.memory(false, 2, Place::State(2));
        self.mov(3, 5);
        self.memory(false, 3, Place::State(crate::Z));
    }
    /// The address is X1 and the new value X2. X3 receives the old
    /// value. Both paths include the full ordering of a locked operation.
    pub(super) fn atomic(&mut self, kind: Atomic, bits: u8, lse: bool) {
        self.barrier();
        if lse && !matches!(kind, Atomic::Negate) {
            match kind {
                Atomic::And => self.not_register(2, 2),
                Atomic::Compare(31) => self.mov(3, 31),
                Atomic::Compare(r) => self.memory(true, 3, Place::State(r)),
                _ => {}
            }
            self.lse(kind, bits);
        } else {
            if let Atomic::Compare(r) = kind {
                if r == 31 {
                    self.mov(5, 31)
                } else {
                    self.memory(true, 5, Place::State(r));
                }
                if bits != 64 {
                    self.extend_low(5, 5, bits, false);
                }
            }
            let retry = self.code.len();
            self.exclusive_load(bits);
            let mut mismatch = None;
            let source = match kind {
                Atomic::Swap => 2,
                Atomic::Negate => {
                    self.alu(Sub, 5, 31, Place::Register(3));
                    5
                }
                Atomic::Compare(_) => {
                    self.logical(Xor, 64, 4, 3, 5);
                    mismatch = Some(self.branch_zero(4, false));
                    2
                }
                _ => {
                    let op = match kind {
                        Atomic::Add => Add,
                        Atomic::And => And,
                        Atomic::Or => Or,
                        Atomic::Xor => Xor,
                        _ => unreachable!(),
                    };
                    self.alu(op, 5, 3, Place::Register(2));
                    5
                }
            };
            self.exclusive_store(bits, source);
            self.retry_exclusive(retry);
            if let Some(at) = mismatch {
                self.bind(at);
                self.clear_exclusive();
            }
        }
        self.mov(1, 3);
        self.barrier();
    }
}

impl Arm {
    /// Validate both halves with a single exclusive transaction. An
    /// interrupted transaction retries only while both values still match.
    pub(super) fn store_exclusive_pair(&mut self, first: u8, second: u8) {
        let top = self.code.len();
        self.acquire_pair();
        self.raw_memory(true, 4, Place::State(crate::EXPECTED));
        self.raw_memory(true, 5, Place::State(crate::EXPECTED_HIGH));
        self.logical(Xor, 64, 2, 2, 4);
        self.logical(Xor, 64, 3, 3, 5);
        self.logical(Or, 64, 2, 2, 3);
        for (src, dst) in [(first, 4), (second, 5)] {
            if src == 31 {
                self.mov(dst, 31)
            } else {
                self.memory(true, dst, Place::State(src))
            }
        }
        let mismatch = self.branch_zero(2, false);
        self.release_pair();
        let retry = self.branch_zero(2, false);
        self.patch(retry, top);
        self.mov(1, 2);
        let done = self.jump(false);
        self.bind(mismatch);
        self.clear_exclusive();
        self.mov_zero(1, 1);
        self.bind(done);
    }
}
