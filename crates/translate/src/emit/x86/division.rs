//! The register contract keeps the guest dividend in R8:R9. A host
//! divide error therefore sees both guest registers before commit.

use super::{Place, X86};
use crate::Division;
use alloc::{vec, vec::Vec};

impl X86 {
    fn divide_by_cx(&mut self, bits: u8, signed: bool) {
        match bits {
            16 => self.0.push(0x66),
            64 => self.0.push(0x48),
            _ => {}
        }
        let group = if signed { 0xf9 } else { 0xf1 };
        self.bytes(&[if bits == 8 { 0xf6 } else { 0xf7 }, group]);
    }

    pub(super) fn integer_division(&mut self, div: Division) -> Vec<usize> {
        use super::Machine;
        // Use the dispatcher's divide-by-zero diagnostic. Overflow
        // traps at the host DIV with the guest PC in the site map.
        self.bytes(&[0x48, 0x85, 0xc0]); // TEST RAX,RAX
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
