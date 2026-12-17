//! The register contract keeps the guest dividend in R8:R9. A host
//! divide error therefore sees both guest registers before commit.

use super::{Place, X86};
use crate::Division;
use alloc::{vec, vec::Vec};

impl X86 {
    pub(super) fn integer_division(&mut self, div: Division) -> Vec<usize> {
        use super::Machine;
        // Use the dispatcher's divide-by-zero diagnostic. Overflow
        // traps at the host DIV with the guest PC in the site map.
        self.test_accumulator(); // TEST RAX,RAX
        let zero = self.condition(Some(4));
        self.mov(1, 0);
        self.materialize(0, Place::State(0));
        if div.bits != 8 {
            self.materialize(2, Place::State(2));
        }
        self.divide_by_cx(div.bits, div.signed);
        self.mov(9, 0);
        if div.bits != 8 {
            self.mov(8, 2);
        }
        vec![zero]
    }
}
