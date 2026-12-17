//! Arm adds the key before substitution. Using zero for that key
//! leaves the x86 round key for the final XOR.

use super::Arm;
use crate::simd::Aes;

const AESE: u32 = 0x4e284800;
const AESD: u32 = 0x4e285800;
const AESMC: u32 = 0x4e286800;
const AESIMC: u32 = 0x4e287800;
const EOR: u32 = 0x6e201c00;
const TBL: u32 = 0x4e000000;

// V7 is caller-saved and reserved across guest links.
const ZERO: u32 = 7;

impl Arm {
    pub(in crate::emit::arm) fn clear_round_key(&mut self) {
        self.word(EOR | ZERO << 16 | ZERO << 5 | ZERO);
    }

    pub(super) fn aes(&mut self, dst: u32, src: u32, op: Aes) {
        match op {
            Aes::InverseMix => self.word(AESIMC | src << 5 | dst),
            Aes::Round { decrypt, last } => {
                // A destructive AESE must preserve an aliased round key.
                let key = if dst == src {
                    self.word(EOR | ZERO << 16 | src << 5);
                    0
                } else {
                    src
                };
                self.word((if decrypt { AESD } else { AESE }) | ZERO << 5 | dst);
                if !last {
                    self.word((if decrypt { AESIMC } else { AESMC }) | dst << 5 | dst);
                }
                self.word(EOR | key << 16 | dst << 5 | dst);
            }
            Aes::Keygen(rc) => {
                self.word(EOR);
                self.word(AESE | src << 5);
                // Pick columns one and three after ShiftRows, with a
                // second copy of each rotated forward by one byte.
                for (lane, [a, b, c, d]) in [[4, 1, 14, 11], [12, 9, 6, 3]].into_iter().enumerate()
                {
                    self.constant(2, u64::from_le_bytes([a, b, c, d, b, c, d, a]));
                    self.vector_half(false, 2, 1, lane as u32);
                }
                self.word(TBL | 1 << 16 | dst);
                if rc != 0 {
                    self.constant(2, u64::from(rc) << 32);
                    for lane in 0..2 {
                        self.vector_half(false, 2, 0, lane);
                    }
                    self.word(EOR | dst << 5 | dst);
                }
            }
        }
    }
}
