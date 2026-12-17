//! Atomic compare-exchange, read-modify-write and pair sequences.

use super::*;

impl X86 {
    /// A locked logical instruction alone would lose the old value.
    /// CMPXCHG gives the next candidate in the accumulator on failure.
    fn logic(&mut self, kind: Atomic, bits: u8) {
        self.mov(2, 0);
        self.load(bits, 0, 2, None, 0);
        let retry = self.code.len();
        self.mov(6, 0);
        self.logic_candidate(kind);
        self.locked_candidate(bits);
        self.retry_mismatch(retry)
    }
    pub(super) fn compare_pair(&mut self, bits: u8) {
        self.mov(6, 0); // Keep the effective address in RSI.
        self.push(3);
        for r in [0, 1, 2, 3] {
            self.materialize(r, Place::State(r));
        }
        self.locked_pair(bits);
        self.pop(3);
        self.memory(STORE, 0, Place::State(0));
        self.memory(STORE, 2, Place::State(2));
        self.set_condition(crate::Z, 4);
    }
    pub(super) fn atomic(&mut self, kind: Atomic, bits: u8) {
        if matches!(
            kind,
            Atomic::And | Atomic::Or | Atomic::Xor | Atomic::Negate
        ) {
            self.logic(kind, bits);
            return;
        }
        if let Atomic::Compare(r) = kind {
            self.mov(2, 0);
            if r == 31 {
                self.materialize(0, Place::Immediate(0));
            } else {
                self.memory(LOAD, 0, Place::State(r));
            }
        }
        self.atomic_source(kind, bits);
        if !matches!(kind, Atomic::Compare(_)) {
            self.mov(0, 1);
        }
        self.zero_extend_accumulator(bits);
    }
}

impl X86 {
    /// CMPXCHG16B reads RDX:RAX and RCX:RBX. The fault map records
    /// R10 as the temporary home of the guest value pinned to RBX.
    pub(super) fn store_exclusive_pair(&mut self, first: u8, second: u8) {
        self.mov(6, 0);
        self.mov(10, 3);
        for (src, dst) in [(second, 1), (first, 3)] {
            let place = if src == 31 {
                Place::Immediate(0)
            } else {
                Place::State(src)
            };
            self.materialize(dst, place);
        }
        self.raw_memory(LOAD, 0, Place::State(crate::EXPECTED));
        self.raw_memory(LOAD, 2, Place::State(crate::EXPECTED_HIGH));
        self.locked_pair(64);
        self.mov(3, 10);
        self.not_equal_accumulator();
    }
}
