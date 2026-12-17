//! Intel packs SHA-1 state from the high lane down. SHA-256 state
//! interleaves the two halves of the digest in pairs instead.

use super::{Arm, Machine};
use crate::simd::Sha;
use crate::ARM_VECTOR_BASE;
use crate::{
    ir::{Instruction, Shuffle, SseForm},
    simd::Packed,
    Features, FlagSource, Site, PC, VECTOR,
};
use alloc::vec::Vec;

const SHA1C: u32 = 0x5e000000;
const SHA1P: u32 = 0x5e001000;
const SHA1M: u32 = 0x5e002000;
const SHA1SU1: u32 = 0x5e281800;
const SHA256H: u32 = 0x5e004000;
const SHA256H2: u32 = 0x5e005000;
const SHA256SU0: u32 = 0x5e282800;
const SHA256SU1: u32 = 0x5e006000;
const EXT8: u32 = 0x6e004000;
const REV64: u32 = 0x4ea00800;
const ZIP_LOW: u32 = 0x4ec03800;
const ZIP_HIGH: u32 = 0x4ec07800;
const EOR: u32 = 0x6e201c00;
const ADD: u32 = 0x4ea08400;
const SUB: u32 = 0x6ea08400;
const DUP_W2: u32 = 0x4e040c40;
const INSERT_HIGH_WORD: u32 = 0x6e1c0400;

impl Arm {
    fn reverse_words(&mut self, dst: u32, src: u32) {
        self.word(REV64 | src << 5 | dst);
        self.word(EXT8 | dst << 16 | dst << 5 | dst);
    }

    pub(super) fn sha(&mut self, dst: u32, src: u32, op: Sha) {
        match op {
            Sha::Rounds(group) => {
                self.reverse_words(0, dst);
                self.reverse_words(2, src);
                self.constant(2, Sha::K[group as usize].into());
                self.word(DUP_W2 | 1);
                self.word(ADD | 1 << 16 | 2 << 5 | 2);
                self.word(EOR | 1 << 16 | 1 << 5 | 1);
                let round = [SHA1C, SHA1P, SHA1M, SHA1P][group as usize];
                self.word(round | 2 << 16 | 1 << 5);
                self.reverse_words(dst, 0);
            }
            Sha::Message1 => {
                self.word(EXT8 | dst << 16 | src << 5);
                self.word(EOR | dst << 16 | dst);
            }
            Sha::Message2 => {
                self.reverse_words(0, dst);
                self.reverse_words(1, src);
                self.word(SHA1SU1 | 1 << 5);
                self.reverse_words(dst, 0);
            }
            Sha::Rounds256 => self.rounds256(dst, src, false),
            Sha::Schedule1 => self.word(SHA256SU0 | src << 5 | dst),
            Sha::Schedule2 => {
                // Cancel the extra W[t-7] term added by SHA256SU1 to
                // lane three. Keep src intact when the operands alias.
                self.word(EOR);
                self.word(INSERT_HIGH_WORD | src << 5);
                self.word(SUB | dst << 5 | 1);
                self.word(EOR);
                self.word(SHA256SU1 | src << 16 | 1);
                self.word(EOR | 1 << 16 | dst);
            }
            Sha::Next => unreachable!(),
        }
    }

    fn rounds256(&mut self, dst: u32, src: u32, continued: bool) {
        let wk = u32::from(ARM_VECTOR_BASE);
        if !continued {
            self.word(REV64 | src << 5);
            self.word(REV64 | dst << 5 | 1);
            self.word(ZIP_HIGH | 1 << 16 | 2);
            self.word(ZIP_LOW | 1 << 16 | 3);
        }
        // Both halves of the transform read the original E,F,G,H.
        const MOV_V1_V3: u32 = 0x4ea31c61;
        self.word(MOV_V1_V3);
        self.word(SHA256H2 | wk << 16 | 2 << 5 | 3);
        self.word(SHA256H | wk << 16 | 1 << 5 | 2);
        // After four rounds C,D,G,H hold A,B,E,F from round
        // two. The upper two message words cannot affect them.
        self.word(ZIP_HIGH | 2 << 16 | 3 << 5);
        self.word(REV64 | dst);
    }

    /// A reversed pair with a half swap of XMM0 consumes the remaining
    /// two rounds. Keep ABCD and EFGH in V2 and V3 across instructions
    /// whose scratch registers are confined to V0 and V1. Guest register
    /// homes still receive both results at their individual PCs.
    pub(in crate::emit::arm) fn sha_run(
        &mut self,
        insns: &[Instruction],
        features: Features,
        flags: FlagSource,
        sites: &mut Vec<Site>,
    ) -> usize {
        let Some(first) = insns[0].forms.vector else {
            return 0;
        };
        if !self.native_flags
            || !matches!(first.op, Packed::Sha(Sha::Rounds256))
            || first.dst == first.y
            || [first.dst, first.y].contains(&VECTOR)
        {
            return 0;
        }
        enum Phase {
            Start,
            Low,
            High,
            Complete,
        }
        use Phase::*;
        let mut phase = Start;
        let mut count = 0;
        for i in insns {
            if i.writes.iter().any(|&(r, _)| r == PC) {
                break;
            }
            let offset = self.code.len();
            let state = |r| [first.dst, first.y].contains(&r);
            match (i.forms.vector, i.forms.sse) {
                (Some(v), _) if matches!(v.op, Packed::Sha(Sha::Rounds256)) => {
                    let reg = |slot| u32::from(ARM_VECTOR_BASE + (slot - VECTOR) / 2);
                    match phase {
                        Start | Complete if v.dst == first.dst && v.y == first.y => {
                            self.rounds256(reg(v.dst), reg(v.y), matches!(phase, Complete));
                            phase = Low;
                        }
                        High if v.dst == first.y && v.y == first.dst => {
                            self.word(ZIP_LOW | 2 << 16 | 3 << 5);
                            self.word(REV64 | reg(v.dst));
                            phase = Complete;
                        }
                        _ => break,
                    }
                }
                (
                    _,
                    Some(SseForm::Shuffle {
                        dst: 0,
                        src: 0,
                        kind:
                            Shuffle::Words {
                                control: 0x0e | 0x4e,
                                ..
                            },
                    }),
                ) if matches!(phase, Low) => {
                    self.instruction(i, features);
                    phase = High;
                }
                (Some(v), _)
                    if matches!(
                        v.op,
                        Packed::Copy | Packed::Add | Packed::Sha(Sha::Schedule1 | Sha::Schedule2)
                    ) =>
                {
                    if state(v.dst) || (v.dst == VECTOR && !matches!(phase, Complete)) {
                        break;
                    }
                    self.instruction(i, features);
                }
                (_, Some(SseForm::Shuffle { dst, .. } | SseForm::AddMemory { dst, .. })) => {
                    if state(VECTOR + dst * 2) || (dst == 0 && !matches!(phase, Complete)) {
                        break;
                    }
                    self.instruction(i, features);
                }
                _ if i.steps.is_empty() && i.writes.is_empty() => {}
                _ => break,
            }
            sites.push(Site {
                pc: i.pc,
                flags,
                offset,
            });
            count += 1;
        }
        count
    }
}
